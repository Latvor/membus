//! Durable Raft append, commit, and ordered apply for one embedded three-voter shard.
//!
//! A deployment supplies peer delivery and election scheduling. The elected leader
//! must send only append messages produced by its own journal. Typed votes and
//! acknowledgements are produced by the receiving replica after synchronized
//! writes. An authenticated peer transport must preserve that provenance.
//!
//! Shard state is accessed through this interface. Membership is fixed for a
//! lineage. The embedder assigns distinct durable failure domains and routes
//! each transaction to its owning shard. Resident KV, index, lease and mesh
//! paths use their own storage contracts.

use std::collections::BTreeSet;

use serde::{de::DeserializeOwned, Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::storage::{
    decode_restore_lineage, MetaCasGuard, OwnedSnapshot, StorageEngine, META_KEY_RESTORE_LINEAGE,
};
use crate::types::{
    validate_key, validate_namespace, ExpectedVersion, MembusError, MutationOp, ShardLineage,
    ShardPosition, ShardRefusal, VersionGuard, WriteMutation,
};

const MAX_ID_BYTES: usize = 128;
const MAX_BATCH_BYTES: usize = 512 * 1024;
const MAX_BATCH_ITEMS: usize = 256;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LogPoint {
    index: u64,
    term: u64,
    sha256: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct HardState {
    voter: u64,
    members: [u64; 3],
    term: u64,
    voted_for: Option<u64>,
    tail: LogPoint,
    committed: LogPoint,
    applied: LogPoint,
    /// Storage `db_epoch` incarnation that created this hard state (`0` for pre-fence legacy rows).
    #[serde(default)]
    incarnation: u64,
}

/// A request to elect one voter, at its exact persisted log tip.
#[derive(Clone, Debug)]
pub struct VoteRequest {
    lineage: ShardLineage,
    members: [u64; 3],
    candidate: u64,
    term: u64,
    tail: LogPoint,
}

/// A vote granted after the voter persisted its term and vote.
#[derive(Clone, Debug)]
pub struct DurableVote {
    request: VoteRequest,
    voter: u64,
}

/// Authority established by a durable majority, including the elected voter.
#[derive(Clone, Debug)]
pub struct ShardLeadership(VoteRequest);

impl VoteRequest {
    pub fn elect(&self, votes: &[DurableVote]) -> Result<ShardLeadership, MembusError> {
        let mut voters = BTreeSet::new();
        for vote in votes {
            if vote.request.lineage != self.lineage
                || vote.request.members != self.members
                || vote.request.candidate != self.candidate
                || vote.request.term != self.term
                || vote.request.tail != self.tail
                || !self.members.contains(&vote.voter)
            {
                return Err(refused("vote belongs to another election"));
            }
            voters.insert(vote.voter);
        }
        if voters.len() < 2 || !voters.contains(&self.candidate) {
            return Err(refused("election lacks a durable voting majority"));
        }
        Ok(ShardLeadership(self.clone()))
    }
}

/// A single-shard guarded KV transaction. The authenticated caller supplies a
/// stable operation ID within its principal's keyspace and reuses it on retry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShardTransaction {
    pub principal: String,
    pub operation_id: String,
    pub guards: Vec<VersionGuard>,
    pub mutations: Vec<WriteMutation>,
}

impl ShardTransaction {
    fn validate(&self) -> Result<(), MembusError> {
        if self.principal.is_empty()
            || self.principal.len() > MAX_ID_BYTES
            || self.operation_id.is_empty()
            || self.operation_id.len() > MAX_ID_BYTES
            || self.mutations.is_empty()
            || self.mutations.len().saturating_add(self.guards.len()) > MAX_BATCH_ITEMS
        {
            return Err(invalid("invalid shard transaction identity or item count"));
        }
        let mut bytes = 0usize;
        let mut targets = BTreeSet::new();
        for mutation in &self.mutations {
            validate_namespace(&mutation.namespace)?;
            validate_key(&mutation.key)?;
            if !targets.insert((&mutation.namespace, &mutation.key)) {
                return Err(invalid("duplicate shard mutation target"));
            }
            bytes = bytes.saturating_add(mutation.namespace.len() + mutation.key.len());
            if let MutationOp::Put { value } = &mutation.op {
                bytes = bytes.saturating_add(value.len());
            }
        }
        for guard in &self.guards {
            validate_namespace(&guard.namespace)?;
            validate_key(&guard.key)?;
            bytes = bytes.saturating_add(guard.namespace.len() + guard.key.len());
        }
        if bytes > MAX_BATCH_BYTES {
            return Err(invalid("shard transaction exceeds the batch byte limit"));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LogEntry {
    previous: LogPoint,
    term: u64,
    transaction: Option<ShardTransaction>,
}

impl LogEntry {
    fn point(&self) -> Result<LogPoint, MembusError> {
        let index = self
            .previous
            .index
            .checked_add(1)
            .ok_or_else(|| refused("shard log index exhausted"))?;
        Ok(LogPoint {
            index,
            term: self.term,
            sha256: Sha256::digest(encode(self)?).into(),
        })
    }
}

/// A leader's persisted append, or an inherited entry read back from its journal.
#[derive(Clone, Debug)]
pub struct ShardAppend {
    leadership: ShardLeadership,
    entry: LogEntry,
    point: LogPoint,
}

/// A matching append acknowledged only after persistence on the named voter.
#[derive(Clone, Debug)]
pub struct DurableAppend {
    voter: u64,
    lineage: ShardLineage,
    members: [u64; 3],
    leader: u64,
    election_term: u64,
    point: LogPoint,
}

/// A current-term entry and its preceding prefix persisted on a majority.
#[derive(Clone, Debug)]
pub struct ShardCommit {
    lineage: ShardLineage,
    members: [u64; 3],
    point: LogPoint,
}

impl ShardCommit {
    pub fn position(&self) -> ShardPosition {
        position(self.lineage, self.point)
    }
}

/// The stored outcome and position are stable for retries of the original payload.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShardOutcome {
    pub position: ShardPosition,
    pub result: ShardResult,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ShardResult {
    Applied,
    ReusedOperationId,
    GuardConflict {
        namespace: String,
        key: Vec<u8>,
        expected: ExpectedVersion,
        actual: Option<u64>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RememberedOutcome {
    fingerprint: [u8; 32],
    outcome: ShardOutcome,
}

/// A replica using the existing storage engine's synchronous atomic metadata
/// transaction for its journal, hard state, data and replay receipts.
pub struct ShardReplica<'a> {
    storage: &'a dyn StorageEngine,
    lineage: ShardLineage,
    prefix: Vec<u8>,
    voter: u64,
    members: [u64; 3],
    quarantined: bool,
}

impl<'a> ShardReplica<'a> {
    pub fn open(
        storage: &'a dyn StorageEngine,
        lineage: ShardLineage,
        voter: u64,
        mut members: [u64; 3],
    ) -> Result<Self, MembusError> {
        members.sort_unstable();
        if members[0] == 0
            || members[0] == members[1]
            || members[1] == members[2]
            || !members.contains(&voter)
            || lineage.generation == 0
        {
            return Err(invalid(
                "shard requires three distinct configured voters and a generation",
            ));
        }
        let mut prefix = b"sys:shard-raft:v1:".to_vec();
        prefix.extend_from_slice(&lineage.group.0.to_be_bytes());
        prefix.extend_from_slice(&lineage.generation.to_be_bytes());
        let mut replica = Self {
            storage,
            lineage,
            prefix,
            voter,
            members,
            quarantined: false,
        };
        let current_epoch = storage.epoch();
        let restore_lineage = match storage.meta_get(META_KEY_RESTORE_LINEAGE)? {
            Some(raw) => decode_restore_lineage(&raw)?,
            None => Vec::new(),
        };
        let key = replica.key(b'H', &[]);
        if replica.storage.meta_get(&key)?.is_none() {
            let max_restored_gen = restore_lineage
                .iter()
                .map(|entry| entry.max_shard_generation_at_cut)
                .max()
                .unwrap_or(0);
            if !restore_lineage.is_empty() && lineage.generation <= max_restored_gen {
                // This lineage generation existed before a clean-room restore; refuse amnesia
                // initialization. The embedder must rejoin under a newly minted generation.
                replica.quarantined = true;
                return Ok(replica);
            }
            let initial = HardState {
                voter,
                members,
                term: 0,
                voted_for: None,
                tail: LogPoint::default(),
                committed: LogPoint::default(),
                applied: LogPoint::default(),
                incarnation: current_epoch,
            };
            match replica.save(None, &initial, Vec::new(), Vec::new()) {
                Ok(()) | Err(MembusError::TxConflict(_)) => {}
                Err(err) => return Err(err),
            }
        } else {
            let (raw, mut state) = replica.load()?;
            if state.incarnation == 0 {
                if !restore_lineage.is_empty() {
                    replica.quarantined = true;
                    return Ok(replica);
                }
                // One-time upgrade for pre-fence legacy HardState on an un-restored store.
                state.incarnation = current_epoch;
                replica.save(Some(raw), &state, Vec::new(), Vec::new())?;
            } else if state.incarnation != current_epoch {
                // HardState came from an earlier storage incarnation (e.g., backup restore).
                // Quarantine this replica so it cannot vote, append, or lead; rejoining
                // requires a fresh lineage.generation chosen by the embedder.
                replica.quarantined = true;
                return Ok(replica);
            }
        }
        replica.recover()?;
        Ok(replica)
    }

    /// True when this replica's persisted hard state belongs to an earlier storage incarnation
    /// (such as a clean-room restore) and cannot safely vote, append, or lead. Rejoining requires
    /// opening a fresh `lineage.generation` via embedder membership change.
    pub fn is_quarantined(&self) -> bool {
        self.quarantined
    }

    fn check_not_quarantined(&self) -> Result<(), MembusError> {
        if self.quarantined {
            return Err(MembusError::ShardRefused {
                class: ShardRefusal::Quarantined,
                reason:
                    "restored shard replica is quarantined and must rejoin under a new generation"
                        .to_owned(),
            });
        }
        Ok(())
    }

    pub fn campaign(&self) -> Result<VoteRequest, MembusError> {
        self.check_not_quarantined()?;
        let (_, state) = self.load()?;
        let term = state
            .term
            .checked_add(1)
            .ok_or_else(|| refused("shard term exhausted"))?;
        Ok(VoteRequest {
            lineage: self.lineage,
            members: self.members,
            candidate: self.voter,
            term,
            tail: state.tail,
        })
    }

    /// Persist a new term even when the candidate's log is too old.
    pub fn vote(&self, request: &VoteRequest) -> Result<Option<DurableVote>, MembusError> {
        self.check_not_quarantined()?;
        self.check_scope(request)?;
        let (raw, mut state) = self.load()?;
        let previous = state.clone();
        if request.term < state.term {
            return Ok(None);
        }
        if request.term > state.term {
            state.term = request.term;
            state.voted_for = None;
        }
        let candidate_tip = (request.tail.term, request.tail.index);
        let voter_tip = (state.tail.term, state.tail.index);
        let log_matches = candidate_tip > voter_tip || request.tail == state.tail;
        let granted = log_matches
            && state
                .voted_for
                .is_none_or(|voter| voter == request.candidate);
        if granted {
            state.voted_for = Some(request.candidate);
        }
        if state != previous {
            self.save(Some(raw), &state, Vec::new(), Vec::new())?;
        }
        Ok(granted.then(|| DurableVote {
            request: request.clone(),
            voter: self.voter,
        }))
    }

    /// Synchronously append a transaction, or a no-op to commit a current-term barrier.
    pub fn propose(
        &self,
        leadership: &ShardLeadership,
        transaction: Option<ShardTransaction>,
    ) -> Result<ShardAppend, MembusError> {
        self.check_not_quarantined()?;
        if let Some(transaction) = &transaction {
            transaction.validate()?;
        }
        let (raw, mut state) = self.load()?;
        self.check_leader(leadership, &state)?;
        let entry = LogEntry {
            previous: state.tail,
            term: state.term,
            transaction,
        };
        let point = entry.point()?;
        state.tail = point;
        self.save(
            Some(raw),
            &state,
            vec![(self.log_key(point.index), encode(&entry)?)],
            Vec::new(),
        )?;
        Ok(ShardAppend {
            leadership: leadership.clone(),
            entry,
            point,
        })
    }

    /// Read a persisted entry to catch up a follower, including inherited entries.
    pub fn replication_entry(
        &self,
        leadership: &ShardLeadership,
        index: u64,
    ) -> Result<ShardAppend, MembusError> {
        self.check_not_quarantined()?;
        let (raw, state) = self.load()?;
        self.check_leader(leadership, &state)?;
        let entry = self.entry(&state, index)?;
        if self.load()?.0 != raw {
            return Err(refused("shard journal changed during replication read"));
        }
        let point = entry.point()?;
        Ok(ShardAppend {
            leadership: leadership.clone(),
            entry,
            point,
        })
    }

    /// Persist a prefix append. A gap, a different parent, or a conflict with the
    /// committed prefix refuses. An uncommitted conflicting suffix can be replaced.
    pub fn append(&self, append: &ShardAppend) -> Result<DurableAppend, MembusError> {
        self.check_not_quarantined()?;
        let leader = &append.leadership.0;
        self.check_scope(leader)?;
        let (mut raw, mut state) = self.load()?;
        if state.term < leader.term {
            state.term = leader.term;
            state.voted_for = None;
            self.save(Some(raw), &state, Vec::new(), Vec::new())?;
            (raw, state) = self.load()?;
        }
        if state.term != leader.term {
            return Err(refused("voter has advanced to a newer term"));
        }
        let point = append.point;
        let previous = append.entry.previous;
        if self.point(&state, previous.index)? != previous {
            return Err(refused("append does not match the persisted predecessor"));
        }
        let matching = point.index <= state.tail.index && self.point(&state, point.index)? == point;
        if !matching {
            if point.index <= state.committed.index || leader.candidate == self.voter {
                return Err(refused(
                    "append would change the committed prefix or leader journal",
                ));
            }
            state.tail = point;
            self.save(
                Some(raw),
                &state,
                vec![(self.log_key(point.index), encode(&append.entry)?)],
                Vec::new(),
            )?;
        }
        Ok(DurableAppend {
            voter: self.voter,
            lineage: self.lineage,
            members: self.members,
            leader: leader.candidate,
            election_term: leader.term,
            point,
        })
    }

    /// Advance the commit index and apply it locally before returning a result.
    /// A client retry submits the same transaction at a fresh log index so it
    /// passes the active term's majority gate before resolving the prior receipt.
    pub fn commit(
        &self,
        append: &ShardAppend,
        acknowledgements: &[DurableAppend],
    ) -> Result<(ShardCommit, Option<ShardOutcome>), MembusError> {
        self.check_not_quarantined()?;
        let leader = &append.leadership.0;
        let (raw, mut state) = self.load()?;
        self.check_leader(&append.leadership, &state)?;
        let point = append.point;
        if point.term != state.term || self.point(&state, point.index)? != point {
            return Err(refused(
                "commit requires a matching entry from the current term",
            ));
        }
        let mut voters = BTreeSet::new();
        for ack in acknowledgements {
            if ack.lineage != self.lineage
                || ack.members != self.members
                || ack.election_term != leader.term
                || ack.leader != leader.candidate
                || ack.point != point
                || !self.members.contains(&ack.voter)
            {
                return Err(refused(
                    "append acknowledgement belongs to another entry or election",
                ));
            }
            voters.insert(ack.voter);
        }
        // The leader's matching journal entry is already persisted synchronously.
        voters.insert(self.voter);
        if voters.len() < 2 {
            return Err(refused("commit lacks a durable majority"));
        }
        self.mark_committed(raw, &mut state, point)?;
        self.recover()?;

        let (_, current) = self.load()?;
        self.check_leader(&append.leadership, &current)?;
        if current.applied.index < point.index {
            return Err(refused("local apply has not reached the committed entry"));
        }
        let outcome = append
            .entry
            .transaction
            .as_ref()
            .map(|tx| self.outcome(tx, point))
            .transpose()?;
        Ok((
            ShardCommit {
                lineage: self.lineage,
                members: self.members,
                point,
            },
            outcome,
        ))
    }

    /// Apply a committed prefix on a follower after catching up its journal.
    pub fn apply(&self, commit: &ShardCommit) -> Result<(), MembusError> {
        self.check_not_quarantined()?;
        if commit.lineage != self.lineage || commit.members != self.members {
            return Err(refused("commit belongs to another shard lineage"));
        }
        let (raw, mut state) = self.load()?;
        self.mark_committed(raw, &mut state, commit.point)?;
        self.recover()
    }

    /// Resume committed entries after a restart or transient write failure.
    pub fn recover(&self) -> Result<(), MembusError> {
        loop {
            let (raw, mut state) = self.load()?;
            if state.applied == state.committed {
                return Ok(());
            }
            let entry = self.entry(&state, state.applied.index + 1)?;
            if entry.previous != state.applied {
                return Err(corrupt("applied head does not match journal"));
            }
            let point = entry.point()?;
            let (puts, deletes) = self.stage(entry.transaction.as_ref(), point)?;
            state.applied = point;
            self.save(Some(raw), &state, puts, deletes)?;
        }
    }

    /// Inspect committed local state at one pinned cut. The caller supplies any
    /// ReadIndex or bounded-staleness admission needed for its read semantics.
    pub fn read_local(&self, keys: &[(&str, &[u8])]) -> Result<ShardLocalView, MembusError> {
        let snapshot = self.storage.open_snapshot()?;
        let raw = self
            .snapshot_value(&snapshot, b'H', &[])?
            .ok_or_else(|| corrupt("missing shard hard state in snapshot"))?;
        let state: HardState = decode(&raw)?;
        let records = keys
            .iter()
            .map(|(namespace, key)| {
                self.snapshot_value(&snapshot, b'K', &key_digest(namespace, key))?
                    .map(|raw| decode_value(&raw))
                    .transpose()
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(ShardLocalView {
            position: position(self.lineage, state.applied),
            records,
        })
    }

    fn check_scope(&self, request: &VoteRequest) -> Result<(), MembusError> {
        if request.lineage != self.lineage
            || request.members != self.members
            || !self.members.contains(&request.candidate)
        {
            return Err(refused("authority belongs to another shard configuration"));
        }
        Ok(())
    }

    fn check_leader(
        &self,
        leadership: &ShardLeadership,
        state: &HardState,
    ) -> Result<(), MembusError> {
        let leader = &leadership.0;
        self.check_scope(leader)?;
        if leader.candidate != self.voter
            || state.term != leader.term
            || state.voted_for != Some(self.voter)
        {
            return Err(refused("voter is not the current elected leader"));
        }
        Ok(())
    }

    fn mark_committed(
        &self,
        raw: Vec<u8>,
        state: &mut HardState,
        point: LogPoint,
    ) -> Result<(), MembusError> {
        if self.point(state, point.index)? != point {
            return Err(refused("commit does not match the local journal"));
        }
        if point.index > state.committed.index {
            state.committed = point;
            self.save(Some(raw), state, Vec::new(), Vec::new())?;
        }
        Ok(())
    }

    fn stage(
        &self,
        transaction: Option<&ShardTransaction>,
        point: LogPoint,
    ) -> Result<(Vec<crate::storage::RawKeyValue>, Vec<Vec<u8>>), MembusError> {
        let mut puts = Vec::new();
        let mut deletes = Vec::new();
        let Some(tx) = transaction else {
            return Ok((puts, deletes));
        };
        let receipt_key = self.key(b'R', &key_digest(&tx.principal, tx.operation_id.as_bytes()));
        if self.storage.meta_get(&receipt_key)?.is_some() {
            // Keep the first outcome even when this command reused the ID with
            // another payload. The leader reports that mismatch after apply.
            return Ok((puts, deletes));
        }
        let mut result = ShardResult::Applied;
        for guard in &tx.guards {
            let data_key = self.key(b'K', &key_digest(&guard.namespace, &guard.key));
            let actual = self
                .storage
                .meta_get(&data_key)?
                .as_deref()
                .map(value_version)
                .transpose()?;
            let matched = match guard.expected {
                ExpectedVersion::Any => true,
                ExpectedVersion::Absent => actual.is_none(),
                ExpectedVersion::Version(expected) => actual == Some(expected),
            };
            if !matched {
                result = ShardResult::GuardConflict {
                    namespace: guard.namespace.clone(),
                    key: guard.key.clone(),
                    expected: guard.expected,
                    actual,
                };
                break;
            }
        }
        if result == ShardResult::Applied {
            for mutation in &tx.mutations {
                let key = self.key(b'K', &key_digest(&mutation.namespace, &mutation.key));
                match &mutation.op {
                    MutationOp::Put { value } => {
                        let mut stored = point.index.to_be_bytes().to_vec();
                        stored.extend_from_slice(value);
                        puts.push((key, stored));
                    }
                    MutationOp::Remove => deletes.push(key),
                }
            }
        }
        let outcome = ShardOutcome {
            position: position(self.lineage, point),
            result,
        };
        puts.push((
            receipt_key,
            encode(&RememberedOutcome {
                fingerprint: digest(tx)?,
                outcome,
            })?,
        ));
        Ok((puts, deletes))
    }

    fn outcome(&self, tx: &ShardTransaction, point: LogPoint) -> Result<ShardOutcome, MembusError> {
        let key = self.key(b'R', &key_digest(&tx.principal, tx.operation_id.as_bytes()));
        let raw = self
            .storage
            .meta_get(&key)?
            .ok_or_else(|| corrupt("applied receipt is missing"))?;
        let remembered: RememberedOutcome = decode(&raw)?;
        if remembered.fingerprint != digest(tx)? {
            return Ok(ShardOutcome {
                position: position(self.lineage, point),
                result: ShardResult::ReusedOperationId,
            });
        }
        Ok(remembered.outcome)
    }

    fn entry(&self, state: &HardState, index: u64) -> Result<LogEntry, MembusError> {
        if index == 0 || index > state.tail.index {
            return Err(refused(
                "shard journal does not contain the requested index",
            ));
        }
        let raw = self
            .storage
            .meta_get(&self.log_key(index))?
            .ok_or_else(|| corrupt("missing entry in shard journal"))?;
        let entry: LogEntry = decode(&raw)?;
        if entry.point()?.index != index {
            return Err(corrupt("shard journal entry index differs from its key"));
        }
        Ok(entry)
    }

    fn point(&self, state: &HardState, index: u64) -> Result<LogPoint, MembusError> {
        if index == 0 {
            return Ok(LogPoint::default());
        }
        self.entry(state, index)?.point()
    }

    fn load(&self) -> Result<(Vec<u8>, HardState), MembusError> {
        let raw = self
            .storage
            .meta_get(&self.key(b'H', &[]))?
            .ok_or_else(|| corrupt("missing shard hard state"))?;
        let state: HardState = decode(&raw)?;
        if state.voter != self.voter || state.members != self.members {
            return Err(refused(
                "persisted shard configuration differs from the requested one",
            ));
        }
        if state.applied.index > state.committed.index || state.committed.index > state.tail.index {
            return Err(corrupt("shard indexes are out of order"));
        }
        Ok((raw, state))
    }

    fn save(
        &self,
        expected: Option<Vec<u8>>,
        state: &HardState,
        mut puts: Vec<crate::storage::RawKeyValue>,
        deletes: Vec<Vec<u8>>,
    ) -> Result<(), MembusError> {
        let key = self.key(b'H', &[]);
        puts.push((key.clone(), encode(state)?));
        self.storage
            .meta_cas_batch(&[MetaCasGuard { key, expected }], &puts, &deletes, true)
    }

    fn snapshot_value(
        &self,
        snapshot: &OwnedSnapshot,
        kind: u8,
        suffix: &[u8],
    ) -> Result<Option<Vec<u8>>, MembusError> {
        self.storage
            .meta_get_in_snapshot(snapshot, &self.key(kind, suffix))
    }

    fn log_key(&self, index: u64) -> Vec<u8> {
        self.key(b'L', &index.to_be_bytes())
    }

    fn key(&self, kind: u8, suffix: &[u8]) -> Vec<u8> {
        let mut key = self.prefix.clone();
        key.push(kind);
        key.extend_from_slice(suffix);
        key
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShardValue {
    pub version: u64,
    pub value: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShardLocalView {
    pub position: ShardPosition,
    pub records: Vec<Option<ShardValue>>,
}

fn position(lineage: ShardLineage, point: LogPoint) -> ShardPosition {
    ShardPosition {
        group: lineage.group,
        generation: lineage.generation,
        term: point.term,
        index: point.index,
        pin: 0,
    }
}

fn key_digest(namespace: &str, key: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update((namespace.len() as u64).to_be_bytes());
    hash.update(namespace.as_bytes());
    hash.update(key);
    hash.finalize().into()
}

fn digest<T: Serialize>(value: &T) -> Result<[u8; 32], MembusError> {
    Ok(Sha256::digest(encode(value)?).into())
}

fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>, MembusError> {
    serde_json::to_vec(value).map_err(|err| corrupt(&err.to_string()))
}

fn decode<T: DeserializeOwned>(raw: &[u8]) -> Result<T, MembusError> {
    serde_json::from_slice(raw).map_err(|err| corrupt(&err.to_string()))
}

fn value_version(raw: &[u8]) -> Result<u64, MembusError> {
    let bytes = raw
        .first_chunk::<8>()
        .ok_or_else(|| corrupt("truncated shard value"))?;
    Ok(u64::from_be_bytes(*bytes))
}

fn decode_value(raw: &[u8]) -> Result<ShardValue, MembusError> {
    Ok(ShardValue {
        version: value_version(raw)?,
        value: raw[8..].to_vec(),
    })
}

fn refused(message: &str) -> MembusError {
    MembusError::Busy {
        retry_after_ms: 0,
        reason: message.to_owned(),
    }
}
fn invalid(message: &str) -> MembusError {
    MembusError::InvalidArgument(message.to_owned())
}
fn corrupt(message: &str) -> MembusError {
    MembusError::Corruption(message.to_owned())
}

#[cfg(test)]
mod tests;
