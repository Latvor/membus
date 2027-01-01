use std::collections::{hash_map::RandomState, BTreeSet, VecDeque};
use std::hash::BuildHasher;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize};
use std::sync::Arc;
use std::time::Instant;

use parking_lot::{Mutex as FastMutex, MutexGuard as FastMutexGuard, RwLock};
use rocksdb::{BoundColumnFamily, OptimisticTransactionDB};

use crate::storage::admission::AdmissionGate;
use crate::storage::config::StorageConfig;
use crate::storage::constants::{
    ALL_COLUMN_FAMILIES, CF_IDX_EDGE, CF_IDX_ORD, CF_IDX_REV, CF_KV, CF_LOG,
};
use crate::storage::hlc::HlcClock;
use crate::storage::rocksdb_kv::key_directory::{self, KeyDirectoryOpen};
use crate::storage::sequencer::PublishSequencer;
use crate::storage::snapshot_admission::SnapshotAdmissionGate;
use crate::storage::wal_sync::BackgroundWalSync;
use crate::types::{MembusError, ReplicationStamp};

/// Number of lock stripes serializing per-resource `CF_LEASE` mutations against
/// lease-guarded transactions (`T_L`) in canonical ascending stripe order.
pub(crate) const LEASE_LOCK_STRIPES: usize = 64;

/// Each successful lease CAS consumes exactly one RocksDB sequence. Concurrent
/// commits can widen its observed interval, so only count intervals wholly
/// contained in the requested cut. A missing observation makes the proof fail.
#[derive(Default)]
pub(super) struct RecentLeaseWrites(VecDeque<(u64, u64, String)>);

impl RecentLeaseWrites {
    const LIMIT: usize = 64;

    pub(super) fn record(&mut self, before: u64, after: u64, namespace: &str) {
        // Different stripes can report out of order. Keep the newest lower
        // bounds: an interval starting before a cut cannot certify that cut,
        // even if a delayed writer sampled its upper bound much later.
        if self.0.len() == Self::LIMIT {
            if before < self.0[0].0 {
                return;
            }
            self.0.pop_front();
        }
        let pos = self.0.partition_point(|&(start, _, _)| start <= before);
        self.0.insert(pos, (before, after, namespace.to_owned()));
    }

    pub(super) fn covers(&self, namespace: &str, before: u64, after: u64) -> bool {
        let Some(gap) = after.checked_sub(before) else {
            return false;
        };
        if gap > self.0.len() as u64 {
            return false;
        }
        let certified = self
            .0
            .iter()
            .filter(|(start, end, owner)| *start >= before && *end <= after && owner != namespace);
        certified.count() as u64 == gap
    }
}

/// Inclusive local `CF_LOG` sequence span authored by a prior resident `--node-id`.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct LocalNodeIdentitySpan {
    pub(crate) node_id: String,
    pub(crate) first_seq: u64,
    pub(crate) last_seq: u64,
}

/// Durable lineage of local replication `--node-id`s that have owned this store.
///
/// Bounding each historical `node_id` to the inclusive local sequence range `[first_seq, last_seq]`
/// committed before a rename/checkpoint guarantees two invariants simultaneously:
/// 1. Renaming a returning resident's `--node-id` across restart preserves echo suppression and
///    original LWW tie-break identity for all pre-rename sequences on full reverse catch-up.
/// 2. Bootstrapping a warm Shadow slot from a Primary checkpoint under a new `--node-id` still
///    accepts all post-checkpoint writes from the Primary (`origin_seq > checkpoint_seq`).
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct LocalNodeIdentityHistory {
    pub(crate) current_node_id: Option<String>,
    pub(crate) current_start_seq: u64,
    #[serde(default)]
    pub(crate) historical_spans: Vec<LocalNodeIdentitySpan>,
}

impl LocalNodeIdentityHistory {
    pub(crate) fn register(&mut self, node_id: &str, latest_seq: u64) -> bool {
        if self.current_node_id.as_deref() == Some(node_id) {
            return false;
        }
        match self.current_node_id.replace(node_id.to_owned()) {
            None => {
                self.current_start_seq = 1;
            }
            Some(prev_node_id) => {
                if self.current_start_seq > 0 && latest_seq >= self.current_start_seq {
                    if let Some(last) = self.historical_spans.last_mut() {
                        if last.node_id == prev_node_id
                            && last.last_seq.saturating_add(1) == self.current_start_seq
                        {
                            last.last_seq = latest_seq;
                        } else {
                            self.historical_spans.push(LocalNodeIdentitySpan {
                                node_id: prev_node_id,
                                first_seq: self.current_start_seq,
                                last_seq: latest_seq,
                            });
                        }
                    } else {
                        self.historical_spans.push(LocalNodeIdentitySpan {
                            node_id: prev_node_id,
                            first_seq: self.current_start_seq,
                            last_seq: latest_seq,
                        });
                    }
                }
                self.current_start_seq = latest_seq.saturating_add(1);
            }
        }
        true
    }

    pub(crate) fn is_local_origin_stamp(
        &self,
        local_node_id: &str,
        stamp: &ReplicationStamp,
    ) -> bool {
        if stamp.origin_node_id == local_node_id {
            return true;
        }
        self.historical_spans.iter().any(|span| {
            span.node_id == stamp.origin_node_id
                && stamp.origin_seq >= span.first_seq
                && stamp.origin_seq <= span.last_seq
        })
    }

    pub(crate) fn origin_node_id_for_local_seq(
        &self,
        seq: u64,
        fallback_local_node_id: &str,
    ) -> String {
        if let Some(span) = self
            .historical_spans
            .iter()
            .rev()
            .find(|span| seq >= span.first_seq && seq <= span.last_seq)
        {
            return span.node_id.clone();
        }
        fallback_local_node_id.to_owned()
    }

    pub(crate) fn historical_origin_node_id_for_local_seq(
        &self,
        seq: u64,
        current_local_node_id: &str,
    ) -> Option<String> {
        self.historical_spans
            .iter()
            .rev()
            .find(|span| {
                seq >= span.first_seq
                    && seq <= span.last_seq
                    && span.node_id != current_local_node_id
            })
            .map(|span| span.node_id.clone())
    }
}

/// Multi-threaded RocksDB storage engine backed by `OptimisticTransactionDB`.
pub struct RocksDbStorage {
    pub(crate) data_dir: PathBuf,
    pub(crate) db: Arc<OptimisticTransactionDB>,
    pub(crate) config: StorageConfig,
    pub(crate) epoch: u64,
    pub(crate) log_horizon: AtomicU64,
    pub(super) trim_lock: RwLock<()>,
    pub(super) compaction_lock: FastMutex<()>,
    pub(crate) pruning: std::sync::atomic::AtomicBool,
    pub(crate) kv_hash: RandomState,
    pub(crate) kv_stripes: Box<[FastMutex<()>]>,
    pub(crate) lease_stripes: Vec<FastMutex<()>>,
    pub(super) recent_lease_writes: FastMutex<RecentLeaseWrites>,
    pub(crate) boot_wall_ms: u64,
    pub(crate) boot_instant: Instant,
    pub(crate) idempotency_entry_count: AtomicUsize,
    pub(crate) hlc: HlcClock,
    // Shared by local ticks, exclusive for WAL reservation, replication and trim.
    pub(super) hlc_reserved_through: RwLock<u64>,
    pub(super) recent_timestamps: Box<[FastMutex<(u64, u64)>]>,
    pub(super) namespace_cache: RwLock<Option<(u64, Vec<String>)>>,
    pub(crate) sequencer: Arc<PublishSequencer>,
    pub(crate) admission: AdmissionGate,
    pub(crate) snapshot_gate: SnapshotAdmissionGate,
    pub(crate) bg_sync: Option<BackgroundWalSync>,
    pub(crate) key_directory: KeyDirectoryOpen,
    pub(crate) tiered_blobs: Option<crate::storage::tiered_blob::TieredBlobs>,
    pub(crate) local_node_history: RwLock<LocalNodeIdentityHistory>,
}

impl Drop for RocksDbStorage {
    fn drop(&mut self) {
        // A missing or stale seal only costs a reconciliation on the next open.
        let _ = key_directory::seal(&self.db);
    }
}

impl RocksDbStorage {
    pub fn column_family_names(&self) -> Vec<&'static str> {
        ALL_COLUMN_FAMILIES
            .iter()
            .copied()
            .filter(|name| self.db.cf_handle(name).is_some())
            .collect()
    }

    /// Number of background WAL sync failures observed since opening this instance.
    pub fn background_wal_sync_errors(&self) -> u64 {
        self.bg_sync
            .as_ref()
            .map_or(0, BackgroundWalSync::error_count)
    }

    /// Trigger manual RocksDB flush and full range compaction for KV, log and indexes.
    pub fn compact_all(&self) -> Result<(), MembusError> {
        let _guard = self.compaction_lock.lock();
        for cf_name in [CF_KV, CF_LOG, CF_IDX_ORD, CF_IDX_EDGE, CF_IDX_REV] {
            let cf = self.cf(cf_name)?;
            self.db
                .flush_cf(&cf)
                .map_err(|e| MembusError::Storage(e.into_string()))?;
            self.db.compact_range_cf(&cf, None::<&[u8]>, None::<&[u8]>);
        }
        Ok(())
    }

    pub(crate) fn cf(&self, name: &str) -> Result<Arc<BoundColumnFamily<'_>>, MembusError> {
        self.db
            .cf_handle(name)
            .ok_or_else(|| MembusError::Storage(format!("missing column family '{name}'")))
    }

    pub(crate) fn build_value_hint(&self, value: &[u8]) -> Option<Vec<u8>> {
        if value.len() <= self.config.max_signal_hint_bytes {
            Some(value.to_vec())
        } else {
            None
        }
    }

    pub(crate) fn query_deadline(&self) -> Option<Instant> {
        self.config
            .query_timeout
            .and_then(|d| Instant::now().checked_add(d))
    }

    pub(crate) fn check_query_deadline(deadline: Option<Instant>) -> Result<(), MembusError> {
        if let Some(dl) = deadline {
            if Instant::now() >= dl {
                return Err(MembusError::Busy {
                    retry_after_ms: 50,
                    reason: "query timeout exceeded".to_owned(),
                });
            }
        }
        Ok(())
    }

    pub(crate) fn monotonic_now_ms_impl(&self) -> u64 {
        let elapsed_ms = u64::try_from(self.boot_instant.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.boot_wall_ms.saturating_add(elapsed_ms)
    }

    pub(super) fn kv_stripe_index(&self, encoded: &[u8]) -> usize {
        self.kv_hash.hash_one(encoded) as usize % self.kv_stripes.len()
    }

    pub(super) fn lock_kv(&self, encoded: &[u8]) -> FastMutexGuard<'_, ()> {
        self.kv_stripes[self.kv_stripe_index(encoded)].lock()
    }

    pub(crate) fn lease_stripe_index(encoded_lease_key: &[u8]) -> usize {
        // FNV-1a 64-bit hash for deterministic, fast lock-stripe partitioning.
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for &b in encoded_lease_key {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        (h as usize) % LEASE_LOCK_STRIPES
    }

    pub(crate) fn lock_lease_stripe(&self, encoded_lease_key: &[u8]) -> FastMutexGuard<'_, ()> {
        self.lease_stripes[Self::lease_stripe_index(encoded_lease_key)].lock()
    }

    /// Acquire lease-serialization locks for all referenced lease keys in canonical
    /// ascending stripe-index order (deadlock-free for multi-lease transactions).
    pub(crate) fn lock_lease_stripes(
        &self,
        encoded_lease_keys: &[Vec<u8>],
    ) -> Vec<FastMutexGuard<'_, ()>> {
        let mut indices = BTreeSet::new();
        for key in encoded_lease_keys {
            indices.insert(Self::lease_stripe_index(key));
        }
        indices
            .into_iter()
            .map(|idx| self.lease_stripes[idx].lock())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::RecentLeaseWrites;

    #[test]
    fn late_lease_reports_preserve_the_newest_complete_window() {
        let mut writes = RecentLeaseWrites::default();
        for start in (100..164).rev() {
            writes.record(start, start + 1, "other");
        }
        assert!(writes.covers("reader", 100, 164));
        for end in [100, 164] {
            writes.record(99, end, "other");
            assert!(writes.covers("reader", 100, 164));
        }
        assert!(!writes.covers("reader", 99, 164));
        writes.record(164, 165, "other");
        assert!(writes.covers("reader", 101, 165));
        assert!(!writes.covers("reader", 100, 165));
    }

    #[test]
    fn older_foreign_reports_cannot_fill_a_gap_or_hide_a_local_write() {
        for local in [false, true] {
            let mut writes = RecentLeaseWrites::default();
            if local {
                writes.record(100, 101, "reader");
            }
            for start in 101..164 {
                writes.record(start, start + 1, "other");
            }
            writes.record(99, 100, "other");
            assert!(!writes.covers("reader", 100, 164));
            assert!(writes.covers("reader", 101, 164));
        }
    }

    #[test]
    fn overlapping_commit_intervals_must_account_for_every_sequence() {
        let mut writes = RecentLeaseWrites::default();
        writes.record(8, 10, "left");
        writes.record(8, 10, "right");
        assert!(writes.covers("reader", 8, 10));
        assert!(!writes.covers("reader", 9, 10));
        assert!(!writes.covers("left", 8, 10));
        assert!(!writes.covers("reader", 8, 11));
        assert!(!writes.covers("reader", 10, 8));
    }
}
