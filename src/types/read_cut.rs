//! Read-cut contract: linearizable ReadIndex barriers and distinct bounded-staleness tokens.
//!
//! A scalar sequence number only orders reads inside one shard lineage. Every position therefore
//! carries its group, generation (lineage), election term and log index. Two read paths exist:
//!
//! * **Linearizable** ([`ReadBarrier`]): the leader proves a committed entry in its current term,
//!   confirms leadership with a quorum round ([`ReadIndexRound::confirm`]) and hands out its commit
//!   index as a barrier. Any replica of the same lineage may serve the read once its applied index
//!   reaches the barrier ([`ReplicaState::serve_linearizable`]). A lease fast path
//!   ([`ReplicaState::try_lease_read`]) skips the round only while clock uncertainty and drift stay
//!   inside a measured [`LeaseContract`]; otherwise the caller must fall back to ReadIndex.
//! * **Bounded staleness** ([`StalenessToken`]): a follower may serve without contacting the leader
//!   if it belongs to the token's lineage, has applied at least the token's minimum index and its
//!   closed time is within the staleness bound after accounting for clock uncertainty.
//!
//! Cross-shard reads use a [`ReadCut`] taken at one closed timestamp so a transaction spanning
//! shards is never observed half-applied.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::types::core::MembusError;
use crate::types::routing::GroupId;

/// Version of the read-cut contract carried by cuts and tokens.
pub const READ_CUT_CONTRACT_VERSION: u16 = 1;

/// Group identity plus the generation of its log lineage. Positions from different lineages are
/// incomparable (e.g. after a restore or a split creates a new log).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ShardLineage {
    pub group: GroupId,
    pub generation: u64,
}

/// A point in one shard's log.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ShardPosition {
    pub group: GroupId,
    pub generation: u64,
    pub term: u64,
    /// Committed and applied log index visible at this position.
    pub index: u64,
    /// Opaque handle of the retained MVCC view serving this position (`0` = not retained).
    #[serde(default)]
    pub pin: u64,
}

impl ShardPosition {
    pub fn lineage(&self) -> ShardLineage {
        ShardLineage {
            group: self.group,
            generation: self.generation,
        }
    }
}

/// A consistent multi-shard read point bound to the map epoch that planned it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadCut {
    pub contract_version: u16,
    pub map_epoch: u64,
    /// Closed timestamp shared by every member, when the cut was taken by timestamp.
    #[serde(default)]
    pub cut_ts_ms: Option<u64>,
    /// One position per group, sorted by group.
    pub members: Vec<ShardPosition>,
}

impl ReadCut {
    pub fn new(
        map_epoch: u64,
        cut_ts_ms: Option<u64>,
        mut members: Vec<ShardPosition>,
    ) -> Result<Self, MembusError> {
        members.sort_by_key(|m| m.group);
        let cut = Self {
            contract_version: READ_CUT_CONTRACT_VERSION,
            map_epoch,
            cut_ts_ms,
            members,
        };
        cut.validate()?;
        Ok(cut)
    }

    pub fn validate(&self) -> Result<(), MembusError> {
        if self.contract_version != READ_CUT_CONTRACT_VERSION {
            return Err(MembusError::InvalidArgument(format!(
                "unsupported read cut version {}",
                self.contract_version
            )));
        }
        if self.members.windows(2).any(|w| w[0].group >= w[1].group) {
            return Err(MembusError::InvalidArgument(
                "read cut members must have unique groups".to_owned(),
            ));
        }
        Ok(())
    }

    pub fn member(&self, group: GroupId) -> Option<&ShardPosition> {
        self.members
            .binary_search_by_key(&group, |m| m.group)
            .ok()
            .map(|idx| &self.members[idx])
    }

    /// The member for `group`, or [`MembusError::CutExpired`] when the cut does not cover it.
    pub fn require(&self, group: GroupId) -> Result<&ShardPosition, MembusError> {
        self.member(group).ok_or_else(|| {
            MembusError::CutExpired(format!(
                "read cut at map epoch {} has no position for {group}",
                self.map_epoch
            ))
        })
    }
}

/// Raft-style replica role.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReplicaRole {
    Leader,
    Follower,
    Candidate,
}

/// The read-relevant state of one replica.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplicaState {
    pub node_id: u64,
    pub lineage: ShardLineage,
    pub role: ReplicaRole,
    pub term: u64,
    pub commit_index: u64,
    pub applied_index: u64,
    /// Index of the first entry the current leader appended in `term`.
    pub term_start_index: u64,
    /// Every write with a commit timestamp `<=` this value has been applied locally.
    pub closed_time_ms: u64,
}

/// A leadership confirmation round started by a leader for one ReadIndex request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadIndexRound {
    pub lineage: ShardLineage,
    pub leader: u64,
    pub term: u64,
    pub round: u64,
    pub read_index: u64,
}

/// A heartbeat response observed during a ReadIndex round.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuorumAck {
    pub node_id: u64,
    pub term: u64,
    pub round: u64,
}

/// Linearizable read token: serve only after applying through `read_index`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadBarrier {
    pub lineage: ShardLineage,
    pub term: u64,
    pub read_index: u64,
}

/// A clock reading with its error bound. `None` means the bound is unknown (e.g. unsynchronized or
/// possibly paused) and disables every time-based shortcut.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClockReading {
    pub now_ms: u64,
    pub uncertainty_ms: Option<u64>,
}

/// Measured bounds the lease fast path may rely on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseContract {
    /// Largest clock uncertainty for which lease reads are allowed.
    pub max_uncertainty_ms: u64,
    /// Bound on relative drift between replicas over one lease interval.
    pub max_drift_ms: u64,
}

/// A quorum-backed leader lease. `expires_at_ms` is measured from the start of the quorum round
/// that granted it, so delays in receiving acks only shorten the usable lease.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaderLease {
    pub lineage: ShardLineage,
    pub term: u64,
    pub expires_at_ms: u64,
}

/// Result of the lease fast path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LeaseReadDecision {
    Granted(ReadBarrier),
    /// The lease cannot be trusted. Run a ReadIndex round instead.
    UseReadIndex(String),
}

/// Bounded-staleness read token. Distinct from [`ReadBarrier`]: it never proves recency, only
/// that the result is no older than `max_staleness_ms` and includes `min_index`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StalenessToken {
    pub contract_version: u16,
    pub lineage: ShardLineage,
    /// Session minimum: the replica must have applied at least this index.
    pub min_index: u64,
    pub max_staleness_ms: u64,
    /// Extra uncertainty the issuer attaches (e.g. its own clock error).
    pub uncertainty_ms: u64,
}

/// A bounded-staleness read admitted by a replica.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoundedRead {
    pub position: ShardPosition,
    pub closed_time_ms: u64,
    /// Worst-case age of the served data, including clock uncertainty.
    pub staleness_bound_ms: u64,
}

fn refuse(msg: String) -> MembusError {
    MembusError::ReadRefused(msg)
}

impl ReplicaState {
    /// Position served at the local applied index.
    pub fn position(&self) -> ShardPosition {
        ShardPosition {
            group: self.lineage.group,
            generation: self.lineage.generation,
            term: self.term,
            index: self.applied_index,
            pin: 0,
        }
    }

    fn require_current_leader(&self) -> Result<(), MembusError> {
        if self.role != ReplicaRole::Leader {
            return Err(refuse(format!(
                "node {} is not the leader of {}",
                self.node_id, self.lineage.group
            )));
        }
        if self.commit_index < self.term_start_index {
            return Err(refuse(format!(
                "leader of {} has not committed an entry in term {}",
                self.lineage.group, self.term
            )));
        }
        Ok(())
    }

    /// Start a ReadIndex round. The barrier only becomes valid after [`ReadIndexRound::confirm`].
    pub fn begin_read_index(&self, round: u64) -> Result<ReadIndexRound, MembusError> {
        self.require_current_leader()?;
        Ok(ReadIndexRound {
            lineage: self.lineage,
            leader: self.node_id,
            term: self.term,
            round,
            read_index: self.commit_index,
        })
    }

    fn require_lineage(&self, lineage: ShardLineage) -> Result<(), MembusError> {
        if self.lineage != lineage {
            return Err(refuse(format!(
                "lineage mismatch: replica {}@{}, token {}@{}",
                self.lineage.group, self.lineage.generation, lineage.group, lineage.generation
            )));
        }
        Ok(())
    }

    /// Apply barrier: admit a linearizable read once `applied_index >= read_index`.
    pub fn serve_linearizable(&self, barrier: &ReadBarrier) -> Result<ShardPosition, MembusError> {
        self.require_lineage(barrier.lineage)?;
        if self.applied_index < barrier.read_index {
            return Err(refuse(format!(
                "applied index {} is behind read barrier {}",
                self.applied_index, barrier.read_index
            )));
        }
        Ok(self.position())
    }

    /// Lease fast path. Never refuses outright: anything doubtful falls back to ReadIndex.
    pub fn try_lease_read(
        &self,
        lease: &LeaderLease,
        clock: ClockReading,
        contract: &LeaseContract,
    ) -> LeaseReadDecision {
        if let Err(err) = self.require_current_leader() {
            return LeaseReadDecision::UseReadIndex(err.to_string());
        }
        if lease.lineage != self.lineage || lease.term != self.term {
            return LeaseReadDecision::UseReadIndex("lease belongs to another term".to_owned());
        }
        let Some(uncertainty) = clock.uncertainty_ms else {
            return LeaseReadDecision::UseReadIndex("clock uncertainty is unknown".to_owned());
        };
        if uncertainty > contract.max_uncertainty_ms {
            return LeaseReadDecision::UseReadIndex(format!(
                "clock uncertainty {uncertainty}ms exceeds contract {}ms",
                contract.max_uncertainty_ms
            ));
        }
        let latest_now = clock
            .now_ms
            .saturating_add(uncertainty)
            .saturating_add(contract.max_drift_ms);
        if latest_now >= lease.expires_at_ms {
            return LeaseReadDecision::UseReadIndex(format!(
                "lease may have expired (latest now {latest_now}ms >= {}ms)",
                lease.expires_at_ms
            ));
        }
        LeaseReadDecision::Granted(ReadBarrier {
            lineage: self.lineage,
            term: self.term,
            read_index: self.commit_index,
        })
    }

    /// Admit a bounded-staleness read on any replica of the token's lineage.
    pub fn serve_bounded(
        &self,
        token: &StalenessToken,
        clock: ClockReading,
    ) -> Result<BoundedRead, MembusError> {
        if token.contract_version != READ_CUT_CONTRACT_VERSION {
            return Err(MembusError::InvalidArgument(format!(
                "unsupported staleness token version {}",
                token.contract_version
            )));
        }
        self.require_lineage(token.lineage)?;
        if self.applied_index < token.min_index {
            return Err(refuse(format!(
                "applied index {} is below session minimum {}",
                self.applied_index, token.min_index
            )));
        }
        let Some(uncertainty) = clock.uncertainty_ms else {
            return Err(refuse("clock uncertainty is unknown".to_owned()));
        };
        let latest_now = clock
            .now_ms
            .saturating_add(uncertainty)
            .saturating_add(token.uncertainty_ms);
        let staleness = latest_now.saturating_sub(self.closed_time_ms);
        if staleness > token.max_staleness_ms {
            return Err(refuse(format!(
                "closed time {}ms is {staleness}ms behind, bound is {}ms",
                self.closed_time_ms, token.max_staleness_ms
            )));
        }
        Ok(BoundedRead {
            position: self.position(),
            closed_time_ms: self.closed_time_ms,
            staleness_bound_ms: staleness,
        })
    }

    /// Admit a read at `cut_ts_ms` only if every write at or before it has been applied here.
    pub fn serve_at_timestamp(&self, cut_ts_ms: u64) -> Result<ShardPosition, MembusError> {
        if self.closed_time_ms < cut_ts_ms {
            return Err(refuse(format!(
                "{} closed time {}ms is before cut {cut_ts_ms}ms",
                self.lineage.group, self.closed_time_ms
            )));
        }
        Ok(self.position())
    }
}

impl ReadIndexRound {
    /// Confirm leadership with a strict majority of `voters` acking this round in this term.
    /// Any ack from a newer term deposes the leader and refuses the read.
    pub fn confirm(&self, voters: &[u64], acks: &[QuorumAck]) -> Result<ReadBarrier, MembusError> {
        if !voters.contains(&self.leader) {
            return Err(refuse(format!("leader {} is not a voter", self.leader)));
        }
        if let Some(newer) = acks.iter().find(|a| a.term > self.term) {
            return Err(refuse(format!(
                "leader deposed: node {} reports term {} > {}",
                newer.node_id, newer.term, self.term
            )));
        }
        let mut confirmed: Vec<u64> = acks
            .iter()
            .filter(|a| a.term == self.term && a.round == self.round)
            .map(|a| a.node_id)
            .filter(|id| voters.contains(id))
            .chain(std::iter::once(self.leader))
            .collect();
        confirmed.sort_unstable();
        confirmed.dedup();
        let mut distinct_voters = voters.to_vec();
        distinct_voters.sort_unstable();
        distinct_voters.dedup();
        if confirmed.len() * 2 <= distinct_voters.len() {
            return Err(refuse(format!(
                "read index round {} confirmed by {} of {} voters",
                self.round,
                confirmed.len(),
                distinct_voters.len()
            )));
        }
        Ok(ReadBarrier {
            lineage: self.lineage,
            term: self.term,
            read_index: self.read_index,
        })
    }
}

/// Per-session read-your-writes floors, one per shard lineage.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionFloor {
    floors: BTreeMap<GroupId, (u64, u64)>,
}

impl SessionFloor {
    /// Raise the floor to `position`. A new generation replaces the old floor.
    pub fn observe(&mut self, position: &ShardPosition) {
        let entry = self
            .floors
            .entry(position.group)
            .or_insert((position.generation, 0));
        if entry.0 != position.generation {
            *entry = (position.generation, position.index);
        } else {
            entry.1 = entry.1.max(position.index);
        }
    }

    pub fn floor(&self, group: GroupId) -> Option<(u64, u64)> {
        self.floors.get(&group).copied()
    }

    /// A staleness token that preserves the session floor for `group`.
    pub fn token(
        &self,
        group: GroupId,
        max_staleness_ms: u64,
        uncertainty_ms: u64,
    ) -> Option<StalenessToken> {
        self.floor(group)
            .map(|(generation, min_index)| StalenessToken {
                contract_version: READ_CUT_CONTRACT_VERSION,
                lineage: ShardLineage { group, generation },
                min_index,
                max_staleness_ms,
                uncertainty_ms,
            })
    }
}

/// Assemble a cross-shard cut at `cut_ts_ms`. Fails if any replica has not closed the timestamp,
/// which is what prevents fractured reads of cross-shard transactions.
pub fn read_cut_at_timestamp(
    map_epoch: u64,
    cut_ts_ms: u64,
    replicas: &[ReplicaState],
) -> Result<ReadCut, MembusError> {
    let members = replicas
        .iter()
        .map(|replica| replica.serve_at_timestamp(cut_ts_ms))
        .collect::<Result<Vec<_>, _>>()?;
    ReadCut::new(map_epoch, Some(cut_ts_ms), members)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leader() -> ReplicaState {
        ReplicaState {
            node_id: 1,
            lineage: ShardLineage {
                group: GroupId(7),
                generation: 3,
            },
            role: ReplicaRole::Leader,
            term: 5,
            commit_index: 40,
            applied_index: 40,
            term_start_index: 38,
            closed_time_ms: 1_000,
        }
    }

    #[test]
    fn duplicate_acks_do_not_form_a_quorum() {
        let round = leader().begin_read_index(9).expect("round");
        let ack = QuorumAck {
            node_id: 2,
            term: 5,
            round: 9,
        };
        let err = round
            .confirm(&[1, 2, 3, 4, 5], &[ack, ack, ack])
            .expect_err("two of five");
        assert!(matches!(err, MembusError::ReadRefused(_)));
        let barrier = round
            .confirm(
                &[1, 2, 3, 4, 5],
                &[
                    ack,
                    QuorumAck {
                        node_id: 3,
                        ..ack
                    },
                ],
            )
            .expect("three of five");
        assert_eq!(barrier.read_index, 40);
    }

    #[test]
    fn stale_round_acks_are_ignored() {
        let round = leader().begin_read_index(9).expect("round");
        let old = QuorumAck {
            node_id: 2,
            term: 5,
            round: 8,
        };
        assert!(round
            .confirm(&[1, 2, 3], &[old, QuorumAck { node_id: 3, ..old }])
            .is_err());
    }

    #[test]
    fn cut_requires_sorted_unique_members() {
        let pos = leader().position();
        assert!(ReadCut::new(1, None, vec![pos, pos]).is_err());
        let cut = ReadCut::new(1, None, vec![pos]).expect("cut");
        assert!(cut.require(GroupId(7)).is_ok());
        assert!(matches!(
            cut.require(GroupId(8)),
            Err(MembusError::CutExpired(_))
        ));
    }
}
