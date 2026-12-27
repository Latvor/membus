use std::collections::{BTreeMap, BTreeSet};
use std::io;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::storage::{snapshot::OwnedSnapshot, StorageEngine};
use crate::types::{encode_sha256_hex, validate_key, MembusError, StoredRecord};

use super::pressure::ReadCost;

pub(super) const CAPABILITY: &str = "graph-plan/1";
pub(super) const SHAPE: &str = "json-pointers/1";
pub(super) const MAX_HEADS: usize = 64;
pub(super) const MAX_FIELDS: usize = 16;
pub(super) const MAX_STORED_BYTES: usize = 4 * 1024 * 1024;
pub(super) const MAX_PROOF_BYTES: usize = 1024 * 1024;

/// Budget names reported by `size_budget_too_small` refusals.
pub(super) const STORED_BUDGET: &str = "max_stored_bytes";
pub(super) const PROOF_BUDGET: &str = "max_proof_bytes";

fn too_small(budget: &str, required: usize, max: usize) -> MembusError {
    MembusError::SizeBudgetTooSmall {
        budget: budget.to_owned(),
        required_bytes: required as u64,
        max_bytes: max as u64,
    }
}

pub(super) fn invalid(message: &str) -> MembusError {
    MembusError::InvalidArgument(message.to_owned())
}

pub(super) fn require_capability(capability: &str) -> Result<(), MembusError> {
    if capability != CAPABILITY {
        return Err(invalid("unsupported graph plan capability"));
    }
    Ok(())
}

pub(super) fn bound(value: usize, max: usize) -> Result<(), MembusError> {
    if !(1..=max).contains(&value) {
        return Err(invalid("graph plan limit is out of range"));
    }
    Ok(())
}

pub(super) fn digest(raw: &[u8]) -> String {
    encode_sha256_hex(&Sha256::digest(raw).into())
}

pub(super) fn key(encoded: &str) -> Result<Vec<u8>, MembusError> {
    let key = STANDARD
        .decode(encoded)
        .map_err(|_| invalid("invalid graph plan base64 key"))?;
    validate_key(&key)?;
    Ok(key)
}

pub(super) fn encode(value: &impl Serialize) -> Result<Vec<u8>, MembusError> {
    serde_json::to_vec(value).map_err(|_| MembusError::Protocol("encode graph proof".to_owned()))
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Cut {
    pub(super) storage_epoch: u64,
    pub(super) rocksdb_seq: u64,
    pub(super) snapshot_seq: u64,
}

pub(super) struct GraphSnapshot {
    pub(super) inner: OwnedSnapshot,
    pub(super) cut: Cut,
}

/// Attempts to bracket a snapshot between two equal RocksDB sequence reads.
const EXACT_CUT_ATTEMPTS: usize = 256;

/// Open a snapshot whose RocksDB sequence is known exactly.
///
/// A commit to any key between the two sequence reads makes the bracket inexact. That says
/// nothing about the caller's keys, so it is retried here instead of being reported as a
/// conflict. Only sustained failure to bracket is reported, as a retryable `busy`.
pub(super) fn exact_snapshot(
    storage: &dyn StorageEngine,
) -> Result<(OwnedSnapshot, u64), MembusError> {
    for attempt in 0..EXACT_CUT_ATTEMPTS {
        let rocksdb_seq = storage.rocksdb_latest_sequence();
        let snapshot = storage.open_snapshot()?;
        if rocksdb_seq == storage.rocksdb_latest_sequence() {
            return Ok((snapshot, rocksdb_seq));
        }
        drop(snapshot);
        if attempt % 16 == 15 {
            std::thread::sleep(std::time::Duration::from_micros(50));
        } else {
            std::thread::yield_now();
        }
    }
    Err(MembusError::Busy {
        retry_after_ms: 1,
        reason: "writes kept advancing while an exact read cut was taken".to_owned(),
    })
}

pub(super) fn snapshot(storage: &dyn StorageEngine) -> Result<GraphSnapshot, MembusError> {
    let (snapshot, rocksdb_seq) = exact_snapshot(storage)?;
    let cut = Cut {
        storage_epoch: storage.epoch(),
        rocksdb_seq,
        snapshot_seq: snapshot.snapshot_seq(),
    };
    Ok(GraphSnapshot {
        inner: snapshot,
        cut,
    })
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Predicate {
    pointer: String,
    equals: Value,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Projection {
    pub(super) fields: Vec<String>,
    pub(super) filter: Option<Predicate>,
}

impl Projection {
    pub(super) fn validate(&self) -> Result<(), MembusError> {
        bound(self.fields.len(), MAX_FIELDS)?;
        let unique: BTreeSet<_> = self.fields.iter().collect();
        if unique.len() != self.fields.len() {
            return Err(invalid("duplicate graph projection pointer"));
        }
        for pointer in unique
            .into_iter()
            .chain(self.filter.iter().map(|p| &p.pointer))
        {
            if !pointer.starts_with('/')
                || pointer.len() > 256
                || pointer
                    .split('~')
                    .skip(1)
                    .any(|s| !s.starts_with(['0', '1']))
            {
                return Err(invalid("invalid graph JSON pointer"));
            }
        }
        Ok(())
    }

    pub(super) fn project(
        &self,
        key: &[u8],
        occurrence: Option<(u64, &[u8])>,
        budget: &mut ProofBudget,
    ) -> Result<Option<Proof>, MembusError> {
        let value: Value;
        let mut proof = Proof {
            key_b64: STANDARD.encode(key),
            version: None,
            value_sha256: None,
            fields: BTreeMap::new(),
        };
        if let Some((version, raw)) = occurrence {
            budget.decode(raw.len())?;
            value = serde_json::from_slice(raw)
                .map_err(|_| invalid("graph projection requires JSON values"))?;
            if self
                .filter
                .as_ref()
                .is_some_and(|p| value.pointer(&p.pointer) != Some(&p.equals))
            {
                return Ok(None);
            }
            proof.version = Some(version);
            proof.value_sha256 = Some(digest(raw));
            for pointer in &self.fields {
                if let Some(field) = value.pointer(pointer) {
                    proof.fields.insert(pointer.as_str(), field);
                }
            }
        } else if self.filter.is_some() {
            return Ok(None);
        }
        // Measure the entire wire row while its fields still borrow the decoded
        // value. Overlapping pointers can expand far beyond the page budget.
        let mut size = ProofSize(0);
        serde_json::to_writer(&mut size, &proof)
            .map_err(|_| MembusError::Protocol("encode graph proof".to_owned()))?;
        budget.add_proof(size.0)?;
        if budget.measure_only {
            return Ok(None);
        }
        Ok(Some(Proof {
            key_b64: proof.key_b64,
            version: proof.version,
            value_sha256: proof.value_sha256,
            fields: proof
                .fields
                .into_iter()
                .map(|(pointer, field)| (pointer.to_owned(), field.clone()))
                .collect(),
        }))
    }
}

struct ProofSize(usize);

impl io::Write for ProofSize {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0 += buf.len();
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[derive(Serialize)]
pub(super) struct Proof<Fields = BTreeMap<String, Value>> {
    pub(super) key_b64: String,
    pub(super) version: Option<u64>,
    pub(super) value_sha256: Option<String>,
    fields: Fields,
}

/// Fetch at most one speculative head. Consume results in request order so a
/// refused entry or mismatched pin takes precedence over a bad later row.
pub(super) struct HeadReader<'a, I> {
    storage: &'a dyn StorageEngine,
    snapshot: &'a OwnedSnapshot,
    namespace: &'a str,
    keys: I,
    pending: Option<Result<Option<StoredRecord>, MembusError>>,
}

impl<'a, I: Iterator<Item = &'a Vec<u8>>> HeadReader<'a, I> {
    pub(super) fn new(
        storage: &'a dyn StorageEngine,
        snapshot: &'a OwnedSnapshot,
        namespace: &'a str,
        keys: I,
    ) -> Self {
        Self {
            storage,
            snapshot,
            namespace,
            keys,
            pending: None,
        }
    }

    pub(super) fn read(
        &mut self,
        key: &[u8],
        budget: &mut ProofBudget,
    ) -> Result<Option<StoredRecord>, MembusError> {
        let record = match self.pending.take() {
            Some(row) => row?,
            None => self.fetch(budget)?,
        };
        if record.as_ref().is_some_and(|r| r.key != key) {
            return Err(MembusError::Corruption("graph head key differs".to_owned()));
        }
        Ok(record)
    }

    fn fetch(&mut self, budget: &mut ProofBudget) -> Result<Option<StoredRecord>, MembusError> {
        let keys: Vec<_> = self.keys.by_ref().take(2).cloned().collect();
        if keys.is_empty() {
            return Err(MembusError::Corruption(
                "graph head list exhausted".to_owned(),
            ));
        }
        let result = self
            .storage
            .get_many_in_snapshot(self.snapshot, self.namespace, &keys);
        budget.record_fetch(keys.len(), result.iter().flatten().flatten());
        match result {
            Ok(rows) => {
                if rows.len() != keys.len() {
                    return Err(MembusError::Corruption(
                        "graph head count differs".to_owned(),
                    ));
                }
                let mut rows = rows.into_iter();
                let first = rows.next().expect("nonempty batch with checked length");
                self.pending = rows.next().map(Ok);
                Ok(first)
            }
            Err(err) if keys.len() == 2 => {
                // Multi-get has no per-row errors. Only the first row can
                // establish an earlier stop. Never turn a failed pair into
                // two successful reads, even if the fault is transient.
                self.pending = Some(Err(err));
                let first = self
                    .storage
                    .get_in_snapshot(self.snapshot, self.namespace, &keys[0]);
                budget.record_fetch(1, first.iter().flatten());
                first
            }
            Err(err) => Err(err),
        }
    }
}

pub(super) struct ProofBudget {
    /// Admitted page cost used for per-page budget enforcement and emitted witness bytes.
    pub(super) cost: ReadCost,
    /// Monotonic cumulative attempted storage/decode work never rolled back by `try_fit`.
    attempted: ReadCost,
    max_stored_bytes: usize,
    max_proof_bytes: usize,
    measure_only: bool,
}

impl ProofBudget {
    pub(super) fn new(max_stored_bytes: usize, max_proof_bytes: usize) -> Self {
        Self {
            cost: ReadCost::default(),
            attempted: ReadCost::default(),
            max_stored_bytes,
            max_proof_bytes,
            measure_only: false,
        }
    }

    /// Physical work includes unused lookahead, misses and failed attempts.
    pub(super) fn record_fetch<'a>(
        &mut self,
        count: usize,
        records: impl IntoIterator<Item = &'a StoredRecord>,
    ) {
        self.attempted.reads += count;
        for record in records {
            self.attempted.stored_bytes += record.key.len() + record.value.len();
        }
    }

    /// Admit only the current row, independently of the fetch window.
    pub(super) fn admit(&mut self, record: Option<&StoredRecord>) -> Result<(), MembusError> {
        self.cost.reads += 1;
        if let Some(record) = record {
            self.admit_bytes(record.key.len() + record.value.len())?;
        }
        Ok(())
    }

    /// Diagnose the first entry of a paginated source without copying its fields.
    pub(super) fn measurement() -> Self {
        Self {
            measure_only: true,
            ..Self::new(usize::MAX, usize::MAX)
        }
    }

    pub(super) fn store(&mut self, bytes: usize) -> Result<(), MembusError> {
        self.attempted.stored_bytes = self.attempted.stored_bytes.saturating_add(bytes);
        self.admit_bytes(bytes)
    }

    fn admit_bytes(&mut self, bytes: usize) -> Result<(), MembusError> {
        self.cost.stored_bytes = self.cost.stored_bytes.saturating_add(bytes);
        if self.cost.stored_bytes > self.max_stored_bytes {
            return Err(too_small(
                STORED_BUDGET,
                self.cost.stored_bytes,
                self.max_stored_bytes,
            ));
        }
        Ok(())
    }

    fn decode(&mut self, bytes: usize) -> Result<(), MembusError> {
        self.attempted.decoded_bytes = self.attempted.decoded_bytes.saturating_add(bytes);
        self.cost.decoded_bytes = self.cost.decoded_bytes.saturating_add(bytes);
        if self.cost.decoded_bytes > self.max_stored_bytes {
            return Err(too_small(
                STORED_BUDGET,
                self.cost.decoded_bytes,
                self.max_stored_bytes,
            ));
        }
        Ok(())
    }

    /// Record extra JSON decode bytes performed while diagnosing a first-entry refusal.
    pub(super) fn record_diagnostic_decode(&mut self, bytes: usize) {
        self.attempted.decoded_bytes = self.attempted.decoded_bytes.saturating_add(bytes);
    }

    /// Telemetry cost reported to `Meter`: reflects actual attempted reads/stored/decoded
    /// work while keeping `proof_bytes` strictly equal to the emitted witness payload.
    pub(super) fn report_cost(&self) -> ReadCost {
        ReadCost {
            reads: self.attempted.reads.max(self.cost.reads),
            stored_bytes: self.attempted.stored_bytes.max(self.cost.stored_bytes),
            decoded_bytes: self.attempted.decoded_bytes.max(self.cost.decoded_bytes),
            proof_bytes: self.cost.proof_bytes,
            revalidations: self.cost.revalidations,
        }
    }

    fn add_proof(&mut self, bytes: usize) -> Result<(), MembusError> {
        let needed = self.cost.proof_bytes.saturating_add(bytes);
        if needed > self.max_proof_bytes {
            return Err(too_small(PROOF_BUDGET, needed, self.max_proof_bytes));
        }
        self.cost.proof_bytes = needed;
        Ok(())
    }
}
