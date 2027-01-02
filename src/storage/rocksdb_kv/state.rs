use std::collections::{hash_map::RandomState, BTreeSet, VecDeque};
use std::hash::BuildHasher;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize};
use std::sync::Arc;
use std::time::Instant;

use parking_lot::{Mutex as FastMutex, MutexGuard as FastMutexGuard, RwLock};
use rocksdb::{BoundColumnFamily, OptimisticTransactionDB, DEFAULT_COLUMN_FAMILY_NAME};

use crate::storage::admission::AdmissionGate;
use crate::storage::config::StorageConfig;
use crate::storage::constants::{ALL_COLUMN_FAMILIES, CF_BLOB};
use crate::storage::hlc::HlcClock;
use crate::storage::rocksdb_kv::key_directory::{self, KeyDirectoryOpen};
use crate::storage::sequencer::PublishSequencer;
use crate::storage::snapshot_admission::SnapshotAdmissionGate;
use crate::storage::wal_sync::BackgroundWalSync;
use crate::types::{MembusError, ReplicationStamp};

/// Number of lock stripes serializing per-resource `CF_LEASE` mutations against
/// lease-guarded transactions (`T_L`) in canonical ascending stripe order.
pub(crate) const LEASE_LOCK_STRIPES: usize = 512;

/// Number of lock stripes serializing per-`(namespace, index_id)` ordered-index version
/// counter (`ordver:`) updates so disjoint keys sharing an ordered index never suffer
/// optimistic `TxConflict` aborts, `SeqTicket` holes, or `503 Busy` retry exhaustion.
pub(crate) const ORDERED_INDEX_LOCK_STRIPES: usize = 256;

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
    pub(crate) ordered_index_stripes: Box<[FastMutex<()>]>,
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

    /// Flush every column family (including quiet CFs like `meta`, `lease`, and `default`)
    /// so RocksDB can immediately retire obsolete WAL `.log` files.
    pub fn flush_all(&self) -> Result<(), MembusError> {
        let _guard = self.compaction_lock.lock();
        for cf_name in std::iter::once(DEFAULT_COLUMN_FAMILY_NAME).chain(ALL_COLUMN_FAMILIES) {
            let cf = self.cf(cf_name)?;
            self.db
                .flush_cf(&cf)
                .map_err(|e| MembusError::Storage(e.into_string()))?;
        }
        Ok(())
    }

    /// Trigger manual RocksDB flush across all column families and full range compaction.
    pub fn compact_all(&self) -> Result<(), MembusError> {
        let _guard = self.compaction_lock.lock();
        for cf_name in std::iter::once(DEFAULT_COLUMN_FAMILY_NAME).chain(ALL_COLUMN_FAMILIES) {
            let cf = self.cf(cf_name)?;
            self.db
                .flush_cf(&cf)
                .map_err(|e| MembusError::Storage(e.into_string()))?;
        }
        for cf_name in ALL_COLUMN_FAMILIES {
            let cf = self.cf(cf_name)?;
            self.db.compact_range_cf(&cf, None::<&[u8]>, None::<&[u8]>);
        }
        Ok(())
    }

    /// Flush and compact only `CF_BLOB` so RocksDB BlobDB GC reclaims deleted blob files.
    pub fn compact_cas(&self) -> Result<(), MembusError> {
        let _guard = self.compaction_lock.lock();
        let cf = self.cf(CF_BLOB)?;
        self.db
            .flush_cf(&cf)
            .map_err(|e| MembusError::Storage(e.into_string()))?;
        self.db.compact_range_cf(&cf, None::<&[u8]>, None::<&[u8]>);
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

    pub(crate) fn ordered_index_stripe_index(namespace: &str, index_id: &str) -> usize {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for &b in namespace
            .as_bytes()
            .iter()
            .chain(&[0u8])
            .chain(index_id.as_bytes())
        {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        (h as usize) % ORDERED_INDEX_LOCK_STRIPES
    }

    /// Acquire ordered-index serialization locks in canonical ascending stripe order
    /// (deadlock-free for multi-index transactions). Lock hierarchy:
    /// `kv_stripes` -> `lease_stripes` -> `ordered_index_stripes` -> `hlc_reserved_through`.
    pub(crate) fn lock_ordered_index_stripes<'a, I>(
        &self,
        targets: I,
    ) -> Vec<FastMutexGuard<'_, ()>>
    where
        I: IntoIterator<Item = (&'a str, &'a str)>,
    {
        let mut indices = BTreeSet::new();
        for (ns, idx) in targets {
            indices.insert(Self::ordered_index_stripe_index(ns, idx));
        }
        indices
            .into_iter()
            .map(|idx| self.ordered_index_stripes[idx].lock())
            .collect()
    }

    /// Peek `CF_IDX_REV` for existing ordered `index_id`s owned by `enc_key` so callers can
    /// pre-lock the corresponding ordered-index stripes before taking a transaction snapshot.
    pub(crate) fn existing_ordered_index_ids(
        &self,
        namespace: &str,
        enc_key: &[u8],
    ) -> Vec<String> {
        let Ok(rev_cf) = self.cf(crate::storage::constants::CF_IDX_REV) else {
            return Vec::new();
        };
        let Ok(Some(raw)) = self.db.get_pinned_cf(&rev_cf, enc_key) else {
            return Vec::new();
        };
        let Ok(prev) = crate::index::ReversePostings::decode(raw.as_ref()) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for ord_key in &prev.ord_keys {
            if let Ok(id) =
                crate::storage::rocksdb_kv::helpers::extract_ordered_index_id(namespace, ord_key)
            {
                if !out.iter().any(|existing: &String| existing == id) {
                    out.push(id.to_owned());
                }
            }
        }
        out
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

    #[test]
    fn max_total_wal_size_flushes_quiet_cfs_and_reclaims_wal_files() {
        use std::sync::Arc;

        use crate::storage::{NoopPublisher, RocksDbStorage, StorageConfig, StorageEngine};
        use crate::types::Ack;

        let dir = tempfile::tempdir().unwrap();
        let wal_bytes = || -> u64 {
            std::fs::read_dir(dir.path())
                .unwrap()
                .filter_map(Result::ok)
                .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("log"))
                .map(|e| e.metadata().map(|m| m.len()).unwrap_or(0))
                .sum()
        };

        let cfg = StorageConfig {
            write_buffer_size: 256 * 1024,
            max_write_buffer_number: 2,
            total_write_buffer_bytes: 2 * 1024 * 1024,
            wal_size_limit_mb: 1,
            wal_ttl_seconds: 1,
            max_total_wal_size_bytes: 1024 * 1024,
            bg_sync_interval: None,
            ..StorageConfig::default()
        };
        let storage =
            RocksDbStorage::open(dir.path(), cfg.clone(), Arc::new(NoopPublisher)).unwrap();

        // Seed quiet column families (meta + lease) once so their memtables pin early WAL seqs.
        storage.meta_put(b"quiet:marker", b"alive", true).unwrap();
        storage
            .lease_cas(b"quiet:lease", None, b"lease-state")
            .unwrap();

        // Churn ~6 MiB through CF_BLOB (well above the 1 MiB max_total_wal_size cap).
        for i in 0u32..48 {
            let mut blob = vec![(i & 0xff) as u8; 128 * 1024];
            blob[0..4].copy_from_slice(&i.to_le_bytes());
            storage.put_cas_blob("hot", &blob, Ack::Fast).unwrap();
        }

        // RocksDB must have automatically flushed the quiet CFs and reclaimed old WAL files
        // rather than pinning all ~6 MiB of WAL.
        let after_churn = wal_bytes();
        assert!(
            after_churn < 4 * 1024 * 1024,
            "expected max_total_wal_size to bound live WAL bytes, got {after_churn}"
        );

        // Explicit flush_all flushes every CF cleanly and preserves all quiet & hot data.
        storage.flush_all().unwrap();
        drop(storage);

        let reopened = RocksDbStorage::open(dir.path(), cfg, Arc::new(NoopPublisher)).unwrap();
        assert_eq!(
            reopened.meta_get(b"quiet:marker").unwrap().as_deref(),
            Some(b"alive".as_slice())
        );
        assert_eq!(
            reopened.lease_get(b"quiet:lease").unwrap().as_deref(),
            Some(b"lease-state".as_slice())
        );
    }

    #[test]
    fn delete_cas_blobs_and_compact_cas_reclaim_blobdb_disk_space() {
        use std::sync::Arc;

        use crate::storage::rocksdb_kv::placement_key;
        use crate::storage::{NoopPublisher, RocksDbStorage, StorageConfig, StorageEngine};
        use crate::types::Ack;

        let dir = tempfile::tempdir().unwrap();
        let blob_bytes = || -> u64 {
            std::fs::read_dir(dir.path())
                .unwrap()
                .filter_map(Result::ok)
                .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("blob"))
                .map(|e| e.metadata().map(|m| m.len()).unwrap_or(0))
                .sum()
        };

        let cfg = StorageConfig {
            write_buffer_size: 256 * 1024,
            max_write_buffer_number: 2,
            total_write_buffer_bytes: 2 * 1024 * 1024,
            blob_min_size: 16 * 1024,
            bg_sync_interval: None,
            ..StorageConfig::default()
        };
        let storage =
            RocksDbStorage::open(dir.path(), cfg.clone(), Arc::new(NoopPublisher)).unwrap();

        // Generate incompressible pseudo-random 128 KiB blobs so BlobDB writes real .blob files.
        let make_blob = |seed: u64| -> Vec<u8> {
            let mut out = Vec::with_capacity(128 * 1024);
            let mut x = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
            for _ in 0..(128 * 1024 / 8) {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                out.extend_from_slice(&x.to_le_bytes());
            }
            out
        };

        let mut doomed = Vec::new();
        for i in 0u64..40 {
            let payload = make_blob(i + 1);
            let digest = storage
                .put_cas_blob("journal", &payload, Ack::Fast)
                .unwrap();
            // Also seed a CF_META tier placement marker on the first blob to prove cleanup.
            if i == 0 {
                let mk = placement_key("journal", &digest).unwrap();
                storage.meta_put(&mk, b"cold-ref", true).unwrap();
            }
            doomed.push(digest);
        }
        // Keep 2 blobs in "journal" and 1 copy of doomed[0] in a different namespace "other".
        let keep_a_bytes = make_blob(1001);
        let keep_b_bytes = make_blob(1002);
        let keep_a = storage
            .put_cas_blob("journal", &keep_a_bytes, Ack::Fast)
            .unwrap();
        let keep_b = storage
            .put_cas_blob("journal", &keep_b_bytes, Ack::Fast)
            .unwrap();
        let other_bytes = make_blob(1);
        let other_digest = storage
            .put_cas_blob("other", &other_bytes, Ack::Fast)
            .unwrap();
        assert_eq!(other_digest, doomed[0]);

        storage.flush_all().unwrap();
        let before = blob_bytes();
        assert!(
            before > 4 * 1024 * 1024,
            "expected >4 MiB in BlobDB .blob files before deletion, got {before}"
        );

        let (deleted, missing) = storage.delete_cas_blobs("journal", &doomed).unwrap();
        assert_eq!((deleted, missing), (40, 0));
        // Placement record in CF_META was also removed.
        assert!(storage
            .meta_get(&placement_key("journal", &doomed[0]).unwrap())
            .unwrap()
            .is_none());
        // Idempotent retry deletes nothing.
        assert_eq!(
            storage.delete_cas_blobs("journal", &doomed).unwrap(),
            (0, 40)
        );

        // Run BlobDB compaction (two passes guarantee L0 -> bottommost + GC rewrite).
        storage.compact_cas().unwrap();
        storage.compact_cas().unwrap();
        let after = blob_bytes();
        assert!(
            after < before / 2,
            "expected BlobDB GC to reclaim >50% of blob bytes (before={before}, after={after})"
        );

        // Deleted blobs are absent in "journal", while retained blobs and "other" remain intact.
        for d in &doomed {
            assert!(!storage.has_cas_blob("journal", d).unwrap());
        }
        assert_eq!(
            storage.get_cas_blob("journal", &keep_a).unwrap(),
            Some(keep_a_bytes)
        );
        assert_eq!(
            storage.get_cas_blob("journal", &keep_b).unwrap(),
            Some(keep_b_bytes)
        );
        assert_eq!(
            storage.get_cas_blob("other", &other_digest).unwrap(),
            Some(other_bytes)
        );
    }
}
