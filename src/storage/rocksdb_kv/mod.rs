mod batch_neighbors;
mod graph_metadata;
pub(crate) mod helpers;
mod index_apply;
pub(crate) mod key_directory;
mod log_meta;
mod log_reclamation;
mod opening;
mod query;
mod reclamation_types;
mod replication;
pub(crate) mod state;
mod tier_placement;
mod tx;

use std::path::Path;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Instant;

use crate::index::{
    BatchNeighborOptions, BfsOptions, GraphPostingQueryOptions, NeighborQueryOptions,
    OrderedQueryOptions,
};
use crate::storage::admission::{AdmissionGate, AdmissionObservation};
use crate::storage::contract::{MetaCasGuard, RawKeyValue, StorageConfig, StorageEngine};
use crate::storage::hlc::HlcClock;
use crate::storage::publisher::SignalPublisher;
use crate::storage::rocksdb_kv::replication::TierSwapReq;
use crate::storage::rocksdb_kv::tx::SingleMutationReq;
use crate::storage::sequencer::{PublicationObservation, PublishSequencer};
use crate::storage::snapshot::OwnedSnapshot;
use crate::storage::snapshot_admission::SnapshotAdmissionGate;
use crate::storage::wal_sync::BackgroundWalSync;
use crate::types::{
    Ack, BatchNeighborPage, BfsResult, CommitResult, DeltaLogPage, ExpectedVersion,
    GraphPostingPage, IdempotencyContext, IndexMutations, IndexedMutation, LeaseGuard, LogScanPage,
    LogWatermark, MembusError, MutationOp, NeighborPage, OrderedIndexPage,
    OrderedIndexVersionGuard, ReplicatedApplyResult, ReplicatedDelta, ReplicationStamp,
    ScanOptions, ScanPage, SearchLogOp, SearchLogPage, StoredRecord, VersionGuard, WalBatch,
    WriteMutation,
};
use parking_lot::{Mutex as FastMutex, RwLock};

pub use helpers::META_KEY_RESTORE_LINEAGE;
pub use key_directory::KeyDirectoryOpen;
pub use log_reclamation::{
    LogCompactionReceipt, LogFlushReceipt, LogReclamationReceipt, LogTrimReceipt,
};
pub use opening::{accepted_lineage_epochs, decode_restore_lineage, RestoreLineageEntry};
pub(crate) use opening::{generate_unique_epoch, rotate_restored_incarnation};
pub use state::RocksDbStorage;
use state::{LEASE_LOCK_STRIPES, ORDERED_INDEX_LOCK_STRIPES};
pub(crate) use tier_placement::placement_key;

impl RocksDbStorage {
    pub fn open(
        path: &Path,
        config: StorageConfig,
        publisher: Arc<dyn SignalPublisher>,
    ) -> Result<Self, MembusError> {
        Self::open_inner(path, config, publisher, None, false)
    }

    /// Open a store with per-instance write admission and ordered publication
    /// metrics enabled from the first operation.
    pub fn open_observed(
        path: &Path,
        config: StorageConfig,
        publisher: Arc<dyn SignalPublisher>,
    ) -> Result<Self, MembusError> {
        Self::open_inner(path, config, publisher, None, true)
    }

    /// Read cumulative counters and occupancy at the write admission gate.
    pub fn admission_observation(&self) -> Option<AdmissionObservation> {
        self.admission.observation()
    }

    /// Read a cut of the contiguous publication queue and callback totals.
    pub fn publication_observation(&self) -> Option<PublicationObservation> {
        self.sequencer.observation()
    }

    /// Open the unmodified RocksDB hot layout with opt-in immutable replicas.
    pub fn open_tiered(
        tiers: crate::storage::StorageTierConfig,
        config: StorageConfig,
        publisher: Arc<dyn SignalPublisher>,
    ) -> Result<Self, MembusError> {
        let hot = tiers.hot_wal_root.clone();
        let tiered = crate::storage::tiered_blob::TieredBlobs::new(tiers)?;
        Self::open_inner(&hot, config, publisher, tiered, false)
    }

    fn open_inner(
        path: &Path,
        config: StorageConfig,
        publisher: Arc<dyn SignalPublisher>,
        tiered_blobs: Option<crate::storage::tiered_blob::TieredBlobs>,
        observe: bool,
    ) -> Result<Self, MembusError> {
        let (db, metadata) = opening::open(path, &config)?;
        let key_directory = key_directory::prepare(&db)?;

        let bg_sync = match config.bg_sync_interval {
            Some(interval) if !interval.is_zero() => Some(BackgroundWalSync::spawn(&db, interval)?),
            _ => None,
        };

        let mut sequencer = PublishSequencer::new(metadata.initial_seq, publisher);
        let admission = if observe {
            sequencer.enable_observation();
            AdmissionGate::new_observed(config.admission)
        } else {
            AdmissionGate::new(config.admission)
        };

        Ok(Self {
            data_dir: path.to_path_buf(),
            db,
            admission,
            snapshot_gate: SnapshotAdmissionGate::new(config.max_active_snapshots),
            config,
            epoch: metadata.epoch,
            log_horizon: AtomicU64::new(metadata.log_horizon_seq),
            trim_lock: RwLock::new(()),
            compaction_lock: FastMutex::new(()),
            pruning: false.into(),
            kv_hash: Default::default(),
            kv_stripes: (0..4096).map(|_| FastMutex::new(())).collect(),
            lease_stripes: (0..LEASE_LOCK_STRIPES)
                .map(|_| FastMutex::new(()))
                .collect(),
            ordered_index_stripes: (0..ORDERED_INDEX_LOCK_STRIPES)
                .map(|_| FastMutex::new(()))
                .collect(),
            hlc_reserved_through: RwLock::new(metadata.initial_hlc_ms),
            recent_timestamps: (0..256).map(|_| FastMutex::new((0, 0))).collect(),
            namespace_cache: RwLock::new(None),
            recent_lease_writes: Default::default(),
            boot_wall_ms: crate::types::now_unix_ms(),
            boot_instant: Instant::now(),
            idempotency_entry_count: AtomicUsize::new(metadata.idem_count),
            hlc: HlcClock::new(metadata.initial_hlc_ms),
            sequencer: Arc::new(sequencer),
            bg_sync,
            key_directory,
            tiered_blobs,
            local_node_history: RwLock::new(metadata.local_node_history),
        })
    }

    // Internal metadata is independent of the configured user-value size limit.
    fn write_hlc_floor(&self, floor: u64, sync: bool) -> Result<(), MembusError> {
        let meta_cf = self.cf(crate::storage::constants::CF_META)?;
        let mut options = rocksdb::WriteOptions::default();
        options.set_sync(sync);
        self.db
            .put_cf_opt(
                &meta_cf,
                helpers::META_KEY_HLC_FLOOR,
                floor.to_be_bytes(),
                &options,
            )
            .map_err(helpers::map_rocksdb_err)
    }

    // Reserve a short run of ticks in the same WAL before any covered
    // mutation commits. A Flush write syncs its reservation too. On restart
    // any unused tail becomes a gap of at most 31 ticks, never a reused tick.
    fn durable_tick(&self) -> Result<u64, MembusError> {
        let tick = {
            let reserved = self.hlc_reserved_through.read();
            let tick = self.hlc.tick();
            if tick <= *reserved {
                return Ok(tick);
            }
            tick
        };
        // Several callers can exhaust the range together. Recheck after
        // acquiring the exclusive guard, including after a remote observation.
        let mut reserved = self.hlc_reserved_through.write();
        if tick > *reserved {
            let through = tick.saturating_add(31);
            self.write_hlc_floor(through, false)?;
            *reserved = through;
        }
        Ok(tick)
    }

    fn persist_trim_floor(&self) -> Result<(), MembusError> {
        let mut reserved = self.hlc_reserved_through.write();
        let floor = self.hlc.current();
        self.hlc.observe(floor);
        self.write_hlc_floor(floor, true)?;
        *reserved = floor;
        Ok(())
    }

    // Capture only successful local commits. A collision or an old
    // idempotent replay falls back to the authoritative log entry.
    fn remember_timestamp(&self, seq: u64, ts_ms: u64) {
        *self.recent_timestamps[seq as usize % self.recent_timestamps.len()].lock() = (seq, ts_ms);
    }

    /// How the keys-only directory was made current when this store opened.
    pub fn key_directory_open(&self) -> key_directory::KeyDirectoryOpen {
        self.key_directory
    }

    pub(crate) fn register_local_node_id_impl(&self, node_id: &str) -> Result<(), MembusError> {
        crate::storage::mesh_replication::validate_replication_node_id(node_id, "local_node_id")?;
        let latest_seq = self.latest_seq();
        let mut hist = self.local_node_history.write();
        let mut next = hist.clone();
        if !next.register(node_id, latest_seq) {
            return Ok(());
        }
        let encoded = serde_json::to_vec(&next).map_err(|err| {
            MembusError::Storage(format!("encode local_node_history failed: {err}"))
        })?;
        let meta_cf = self.cf(crate::storage::constants::CF_META)?;
        let mut wo = rocksdb::WriteOptions::default();
        wo.set_sync(true);
        self.db
            .put_cf_opt(
                &meta_cf,
                helpers::META_KEY_LOCAL_NODE_HISTORY,
                &encoded,
                &wo,
            )
            .map_err(helpers::map_rocksdb_err)?;
        *hist = next;
        Ok(())
    }

    pub(crate) fn is_local_origin_stamp_impl(
        &self,
        local_node_id: &str,
        stamp: &ReplicationStamp,
    ) -> bool {
        self.local_node_history
            .read()
            .is_local_origin_stamp(local_node_id, stamp)
    }

    pub(crate) fn historical_origin_node_id_for_local_seq_impl(
        &self,
        seq: u64,
        current_local_node_id: &str,
    ) -> Option<String> {
        self.local_node_history
            .read()
            .historical_origin_node_id_for_local_seq(seq, current_local_node_id)
    }
}

impl StorageEngine for RocksDbStorage {
    fn data_dir(&self) -> Option<&Path> {
        Some(&self.data_dir)
    }

    fn cold_backup_root(&self) -> Option<&Path> {
        self.storage_tiers()?.cold_blob_root.as_deref()
    }

    fn os_cache_stats(&self) -> Option<crate::storage::OsCacheStats> {
        self.tiered_blobs.as_ref().map(|t| t.os_stats())
    }

    fn tier_read_stats(&self) -> Option<crate::storage::TierReadStats> {
        self.tiered_blobs.as_ref().map(|t| t.stats())
    }

    fn epoch(&self) -> u64 {
        self.epoch
    }

    fn latest_seq(&self) -> u64 {
        self.sequencer.published_seq()
    }

    fn subscribe_published_seq(&self) -> Option<tokio::sync::watch::Receiver<u64>> {
        Some(self.sequencer.subscribe_published_seq())
    }

    fn commit_timestamp(&self, seq: u64) -> Option<u64> {
        if seq <= self.log_horizon_seq() {
            return None;
        }
        let (saved_seq, ts_ms) =
            *self.recent_timestamps[seq as usize % self.recent_timestamps.len()].lock();
        if saved_seq == seq {
            return Some(ts_ms);
        }
        // A concurrent earlier ticket may still be settling. The point lookup sees our
        // committed record even when a published-range scan cannot reach it yet.
        let cf = self.cf(crate::storage::constants::CF_LOG).ok()?;
        let raw = self
            .db
            .get_pinned_cf(&cf, crate::storage::codec::encode_log_seq(seq))
            .ok()??;
        crate::storage::codec::decode_log_entry_delta(&raw)
            .ok()
            .map(|entry| entry.ts_ms)
    }

    fn log_horizon_seq(&self) -> u64 {
        self.log_horizon.load(Ordering::Acquire)
    }

    fn rocksdb_latest_sequence(&self) -> u64 {
        self.db.latest_sequence_number()
    }

    fn only_foreign_leases_since(&self, namespace: &str, before: u64, after: u64) -> bool {
        self.recent_lease_writes
            .lock()
            .covers(namespace, before, after)
    }

    fn list_namespaces(&self) -> Result<Vec<String>, MembusError> {
        // Use the physical sequence: a committed insert or last-key delete
        // may already be visible while an earlier publication ticket stalls.
        let before = self.db.latest_sequence_number();
        if let Some((seq, names)) = &*self.namespace_cache.read() {
            if *seq == before {
                return Ok(names.clone());
            }
        }
        let names = key_directory::list_namespaces(&self.db)?;
        if before == self.db.latest_sequence_number() {
            *self.namespace_cache.write() = Some((before, names.clone()));
        }
        Ok(names)
    }

    fn in_flight_ops(&self) -> usize {
        self.admission.in_flight_ops()
    }

    fn in_flight_bytes(&self) -> usize {
        self.admission.in_flight_bytes()
    }

    fn active_snapshots(&self) -> usize {
        self.snapshot_gate.active()
    }

    fn hlc_now_ms(&self) -> u64 {
        let _guard = self.hlc_reserved_through.read();
        self.hlc.current()
    }

    fn monotonic_now_ms(&self) -> u64 {
        self.monotonic_now_ms_impl()
    }

    fn get(&self, namespace: &str, key: &[u8]) -> Result<Option<StoredRecord>, MembusError> {
        self.get_impl(namespace, key)
    }

    fn get_many(
        &self,
        namespace: &str,
        keys: &[Vec<u8>],
    ) -> Result<Vec<Option<StoredRecord>>, MembusError> {
        self.get_many_impl(namespace, keys)
    }

    fn atomic_kv(
        &self,
        namespace: &str,
        key: &[u8],
        op: &crate::types::AtomicKvOp,
        ack: Ack,
        idempotency: Option<&IdempotencyContext>,
    ) -> Result<(crate::types::AtomicKvResult, bool), MembusError> {
        self.atomic_kv_impl(namespace, key, op, ack, idempotency)
    }

    fn put(
        &self,
        namespace: &str,
        key: &[u8],
        value: &[u8],
        ack: Ack,
        expected: ExpectedVersion,
    ) -> Result<CommitResult, MembusError> {
        self.put_indexed(namespace, key, value, ack, expected, None, None)
    }

    fn put_with_flags(
        &self,
        namespace: &str,
        key: &[u8],
        value: &[u8],
        flags: u8,
        preserve_indexes: bool,
        ack: Ack,
        expected: ExpectedVersion,
    ) -> Result<CommitResult, MembusError> {
        self.execute_single_mutation(SingleMutationReq {
            namespace,
            key,
            op: MutationOp::Put {
                value: value.to_vec(),
            },
            flags,
            preserve_indexes,
            ack,
            expected,
            indexes: None,
            search_op: None,
            idempotency: None,
            lease_guard: None,
        })
        .map(|(res, _)| res)
    }

    fn tier_swap_record(
        &self,
        namespace: &str,
        key: &[u8],
        new_value: &[u8],
        set_cold_flag: bool,
        logical_value_sha256: [u8; 32],
        ack: Ack,
        expected: ExpectedVersion,
    ) -> Result<CommitResult, MembusError> {
        self.tier_swap_record_impl(TierSwapReq {
            namespace,
            key,
            new_value,
            set_cold_flag,
            logical_value_sha256,
            ack,
            expected,
        })
    }

    fn apply_replicated_delta(
        &self,
        local_node_id: &str,
        delta: &ReplicatedDelta,
        ack: Ack,
    ) -> Result<ReplicatedApplyResult, MembusError> {
        self.apply_replicated_delta_impl(local_node_id, delta, ack)
    }

    fn append_replicated_search_ops(
        &self,
        origin_stamp: &ReplicationStamp,
        ops: &[SearchLogOp],
        ack: Ack,
    ) -> Result<ReplicatedApplyResult, MembusError> {
        self.append_replicated_search_ops_impl(origin_stamp, ops, ack)
    }

    fn register_local_node_id(&self, node_id: &str) -> Result<(), MembusError> {
        self.register_local_node_id_impl(node_id)
    }

    fn is_local_origin_stamp(&self, local_node_id: &str, stamp: &ReplicationStamp) -> bool {
        self.is_local_origin_stamp_impl(local_node_id, stamp)
    }

    fn historical_origin_node_id_for_local_seq(
        &self,
        seq: u64,
        current_local_node_id: &str,
    ) -> Option<String> {
        self.historical_origin_node_id_for_local_seq_impl(seq, current_local_node_id)
    }

    fn put_indexed(
        &self,
        namespace: &str,
        key: &[u8],
        value: &[u8],
        ack: Ack,
        expected: ExpectedVersion,
        indexes: Option<&IndexMutations>,
        search_op: Option<&SearchLogOp>,
    ) -> Result<CommitResult, MembusError> {
        self.put_indexed_idempotent(
            namespace, key, value, ack, expected, indexes, search_op, None,
        )
        .map(|(res, _)| res)
    }

    fn put_indexed_idempotent(
        &self,
        namespace: &str,
        key: &[u8],
        value: &[u8],
        ack: Ack,
        expected: ExpectedVersion,
        indexes: Option<&IndexMutations>,
        search_op: Option<&SearchLogOp>,
        idempotency: Option<&IdempotencyContext>,
    ) -> Result<(CommitResult, bool), MembusError> {
        self.execute_single_mutation(SingleMutationReq {
            namespace,
            key,
            op: MutationOp::Put {
                value: value.to_vec(),
            },
            flags: 0,
            preserve_indexes: false,
            ack,
            expected,
            indexes,
            search_op,
            idempotency,
            lease_guard: None,
        })
    }

    fn put_indexed_idempotent_with_lease(
        &self,
        namespace: &str,
        key: &[u8],
        value: &[u8],
        ack: Ack,
        expected: ExpectedVersion,
        indexes: Option<&IndexMutations>,
        search_op: Option<&SearchLogOp>,
        idempotency: Option<&IdempotencyContext>,
        lease_guard: Option<&LeaseGuard>,
    ) -> Result<(CommitResult, bool), MembusError> {
        self.execute_single_mutation(SingleMutationReq {
            namespace,
            key,
            op: MutationOp::Put {
                value: value.to_vec(),
            },
            flags: 0,
            preserve_indexes: false,
            ack,
            expected,
            indexes,
            search_op,
            idempotency,
            lease_guard,
        })
    }

    fn remove(
        &self,
        namespace: &str,
        key: &[u8],
        ack: Ack,
        expected: ExpectedVersion,
    ) -> Result<CommitResult, MembusError> {
        self.remove_indexed(namespace, key, ack, expected, None)
    }

    fn remove_indexed(
        &self,
        namespace: &str,
        key: &[u8],
        ack: Ack,
        expected: ExpectedVersion,
        search_op: Option<&SearchLogOp>,
    ) -> Result<CommitResult, MembusError> {
        self.remove_indexed_idempotent(namespace, key, ack, expected, search_op, None)
            .map(|(res, _)| res)
    }

    fn remove_indexed_idempotent(
        &self,
        namespace: &str,
        key: &[u8],
        ack: Ack,
        expected: ExpectedVersion,
        search_op: Option<&SearchLogOp>,
        idempotency: Option<&IdempotencyContext>,
    ) -> Result<(CommitResult, bool), MembusError> {
        self.execute_single_mutation(SingleMutationReq {
            namespace,
            key,
            op: MutationOp::Remove,
            flags: 0,
            preserve_indexes: false,
            ack,
            expected,
            indexes: None,
            search_op,
            idempotency,
            lease_guard: None,
        })
    }

    fn remove_indexed_idempotent_with_lease(
        &self,
        namespace: &str,
        key: &[u8],
        ack: Ack,
        expected: ExpectedVersion,
        search_op: Option<&SearchLogOp>,
        idempotency: Option<&IdempotencyContext>,
        lease_guard: Option<&LeaseGuard>,
    ) -> Result<(CommitResult, bool), MembusError> {
        self.execute_single_mutation(SingleMutationReq {
            namespace,
            key,
            op: MutationOp::Remove,
            flags: 0,
            preserve_indexes: false,
            ack,
            expected,
            indexes: None,
            search_op,
            idempotency,
            lease_guard,
        })
    }

    fn commit_tx(
        &self,
        guards: &[VersionGuard],
        mutations: &[WriteMutation],
        ack: Ack,
    ) -> Result<CommitResult, MembusError> {
        let wrapped: Vec<IndexedMutation> = mutations
            .iter()
            .cloned()
            .map(|mutation| IndexedMutation {
                mutation,
                indexes: None,
                search_op: None,
            })
            .collect();
        self.commit_indexed_tx(guards, &wrapped, ack)
    }

    fn commit_indexed_tx(
        &self,
        guards: &[VersionGuard],
        mutations: &[IndexedMutation],
        ack: Ack,
    ) -> Result<CommitResult, MembusError> {
        self.commit_indexed_tx_idempotent(guards, mutations, ack, None)
            .map(|(res, _)| res)
    }

    fn commit_indexed_tx_idempotent(
        &self,
        guards: &[VersionGuard],
        mutations: &[IndexedMutation],
        ack: Ack,
        idempotency: Option<&IdempotencyContext>,
    ) -> Result<(CommitResult, bool), MembusError> {
        self.commit_indexed_tx_idempotent_impl(guards, mutations, ack, idempotency)
    }

    fn commit_indexed_tx_idempotent_with_leases(
        &self,
        guards: &[VersionGuard],
        lease_guards: &[LeaseGuard],
        mutations: &[IndexedMutation],
        ack: Ack,
        idempotency: Option<&IdempotencyContext>,
    ) -> Result<(CommitResult, bool), MembusError> {
        self.commit_indexed_tx_idempotent_with_leases_impl(
            guards,
            lease_guards,
            mutations,
            ack,
            idempotency,
        )
    }

    fn commit_indexed_tx_idempotent_with_guards(
        &self,
        guards: &[VersionGuard],
        lease_guards: &[LeaseGuard],
        ordered_index_guards: &[OrderedIndexVersionGuard],
        mutations: &[IndexedMutation],
        ack: Ack,
        idempotency: Option<&IdempotencyContext>,
    ) -> Result<(CommitResult, bool), MembusError> {
        self.commit_indexed_tx_idempotent_with_guards_impl(
            guards,
            lease_guards,
            ordered_index_guards,
            mutations,
            ack,
            idempotency,
        )
    }

    fn open_snapshot(&self) -> Result<OwnedSnapshot, MembusError> {
        self.open_snapshot_impl()
    }

    fn get_in_snapshot(
        &self,
        snapshot: &OwnedSnapshot,
        namespace: &str,
        key: &[u8],
    ) -> Result<Option<StoredRecord>, MembusError> {
        self.get_in_snapshot_impl(snapshot, namespace, key)
    }

    fn get_many_in_snapshot(
        &self,
        snapshot: &OwnedSnapshot,
        namespace: &str,
        keys: &[Vec<u8>],
    ) -> Result<Vec<Option<StoredRecord>>, MembusError> {
        self.get_many_in_snapshot_impl(snapshot, namespace, keys)
    }

    fn scan_prefix(
        &self,
        snapshot: &OwnedSnapshot,
        namespace: &str,
        prefix: &[u8],
        options: &ScanOptions,
    ) -> Result<ScanPage, MembusError> {
        self.scan_prefix_impl(snapshot, namespace, prefix, options)
    }

    fn scan_prefix_keys(
        &self,
        snapshot: &OwnedSnapshot,
        namespace: &str,
        prefix: &[u8],
        options: &ScanOptions,
    ) -> Result<ScanPage<Vec<u8>>, MembusError> {
        self.scan_prefix_keys_impl(snapshot, namespace, prefix, options)
    }

    fn scan_range(
        &self,
        snapshot: &OwnedSnapshot,
        namespace: &str,
        start_key: &[u8],
        end_key: &[u8],
        options: &ScanOptions,
    ) -> Result<ScanPage, MembusError> {
        self.scan_range_impl(snapshot, namespace, start_key, end_key, options)
    }

    fn query_ordered_index(
        &self,
        snapshot: &OwnedSnapshot,
        namespace: &str,
        index_id: &str,
        options: &OrderedQueryOptions,
    ) -> Result<OrderedIndexPage, MembusError> {
        self.query_ordered_index_impl(snapshot, namespace, index_id, options)
    }

    fn query_neighbors(
        &self,
        snapshot: &OwnedSnapshot,
        namespace: &str,
        index_id: &str,
        node_id: &[u8],
        options: &NeighborQueryOptions,
    ) -> Result<NeighborPage, MembusError> {
        self.query_neighbors_impl(snapshot, namespace, index_id, node_id, options)
    }

    fn query_graph_postings(
        &self,
        snapshot: &OwnedSnapshot,
        namespace: &str,
        index_id: &str,
        node_id: &[u8],
        options: &GraphPostingQueryOptions,
    ) -> Result<GraphPostingPage, MembusError> {
        self.query_graph_postings_impl(snapshot, namespace, index_id, node_id, options)
    }

    fn batch_neighbors(
        &self,
        snapshot: &OwnedSnapshot,
        namespace: &str,
        index_id: &str,
        frontier: &[Vec<u8>],
        options: &BatchNeighborOptions,
        owner_visible: &dyn Fn(&[u8]) -> bool,
    ) -> Result<BatchNeighborPage, MembusError> {
        self.batch_neighbors_impl(
            snapshot,
            namespace,
            index_id,
            frontier,
            options,
            owner_visible,
        )
    }

    fn bfs_traverse(
        &self,
        snapshot: &OwnedSnapshot,
        namespace: &str,
        index_id: &str,
        seed_node: &[u8],
        options: &BfsOptions,
    ) -> Result<BfsResult, MembusError> {
        self.bfs_traverse_impl(snapshot, namespace, index_id, seed_node, options)
    }

    fn bfs_traverse_with_owners(
        &self,
        snapshot: &OwnedSnapshot,
        namespace: &str,
        index_id: &str,
        seed_node: &[u8],
        options: &BfsOptions,
    ) -> Result<(BfsResult, Vec<Vec<u8>>), MembusError> {
        self.bfs_traverse_with_owners_impl(snapshot, namespace, index_id, seed_node, options)
    }

    fn put_blob(&self, digest: &[u8], data: &[u8], ack: Ack) -> Result<(), MembusError> {
        self.put_blob_impl(digest, data, ack)
    }

    fn get_blob(&self, digest: &[u8]) -> Result<Option<Vec<u8>>, MembusError> {
        self.get_blob_impl(digest)
    }

    fn put_cas_blob(
        &self,
        namespace: &str,
        data: &[u8],
        ack: Ack,
    ) -> Result<[u8; 32], MembusError> {
        self.put_cas_blob_impl(namespace, data, ack)
    }

    fn get_cas_blob(
        &self,
        namespace: &str,
        sha256: &[u8; 32],
    ) -> Result<Option<Vec<u8>>, MembusError> {
        self.get_cas_blob_impl(namespace, sha256)
    }

    fn get_cas_blob_with_source(
        &self,
        namespace: &str,
        sha256: &[u8; 32],
    ) -> Result<Option<(Vec<u8>, crate::storage::contract::CasReadSource)>, MembusError> {
        self.get_placed_cas_blob(namespace, sha256)
    }

    fn has_cas_blob(&self, namespace: &str, sha256: &[u8; 32]) -> Result<bool, MembusError> {
        self.has_cas_blob_impl(namespace, sha256)
    }

    fn list_cas_blobs(
        &self,
        namespace: &str,
        after: Option<&[u8; 32]>,
        limit: usize,
    ) -> Result<Vec<[u8; 32]>, MembusError> {
        self.list_cas_blobs_impl(namespace, after, limit)
    }

    fn place_cas_blob(&self, namespace: &str, sha256: &[u8; 32]) -> Result<bool, MembusError> {
        RocksDbStorage::place_cas_blob(self, namespace, sha256)
    }

    fn scan_log_after(&self, after_seq: u64, limit: usize) -> Result<LogScanPage, MembusError> {
        self.scan_log_after_impl(after_seq, limit)
    }

    fn append_search_log_op(&self, op: SearchLogOp, ack: Ack) -> Result<CommitResult, MembusError> {
        self.append_search_log_op_impl(op, ack)
    }

    fn scan_search_log_after(
        &self,
        after_seq: u64,
        limit: usize,
    ) -> Result<SearchLogPage, MembusError> {
        self.scan_search_log_after_impl(after_seq, limit)
    }

    fn scan_deltas_after(&self, after_seq: u64, limit: usize) -> Result<DeltaLogPage, MembusError> {
        self.scan_deltas_after_impl(after_seq, limit)
    }

    fn trim_log_before(&self, keep_from_seq: u64) -> Result<(), MembusError> {
        self.trim_log_before_impl(keep_from_seq)
    }

    fn list_log_watermarks(&self) -> Result<Vec<LogWatermark>, MembusError> {
        self.list_log_watermarks_impl()
    }

    fn safe_trim_log_before(&self, keep_from_seq: u64, force: bool) -> Result<(), MembusError> {
        self.safe_trim_log_before_impl(keep_from_seq, force)
    }

    fn flush_all(&self) -> Result<(), MembusError> {
        RocksDbStorage::flush_all(self)
    }

    fn compact_all(&self) -> Result<(), MembusError> {
        RocksDbStorage::compact_all(self)
    }

    fn compact_cas(&self) -> Result<(), MembusError> {
        RocksDbStorage::compact_cas(self)
    }

    fn delete_cas_blobs(
        &self,
        namespace: &str,
        digests: &[[u8; 32]],
    ) -> Result<(usize, usize), MembusError> {
        self.delete_cas_blobs_impl(namespace, digests)
    }

    fn meta_get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, MembusError> {
        self.meta_get_impl(key)
    }

    fn meta_get_in_snapshot(
        &self,
        snapshot: &OwnedSnapshot,
        key: &[u8],
    ) -> Result<Option<Vec<u8>>, MembusError> {
        snapshot.verify_owner(&self.db)?;
        snapshot.meta_get(key)
    }

    fn index_rev_manifest_in_snapshot(
        &self,
        snapshot: &OwnedSnapshot,
        namespace: &str,
        key: &[u8],
    ) -> Result<Option<Vec<u8>>, MembusError> {
        snapshot.verify_owner(&self.db)?;
        let enc = crate::storage::codec::encode_kv_key(namespace, key);
        snapshot.index_rev_get(&enc)
    }

    fn stream_namespace_xor_digest(
        &self,
        snapshot: &OwnedSnapshot,
        namespace: &str,
        key_prefix: &[u8],
        mode: crate::types::ParityDigestMode,
        deadline: Option<Instant>,
        include_index_digest: bool,
    ) -> Result<Option<crate::storage::contract::StreamedNamespaceDigest>, MembusError> {
        snapshot.verify_owner(&self.db)?;
        crate::storage::parity::stream_snapshot_xor_digest(
            snapshot,
            namespace,
            key_prefix,
            mode,
            deadline,
            include_index_digest,
        )
        .map(Some)
    }

    fn meta_put(&self, key: &[u8], value: &[u8], sync: bool) -> Result<(), MembusError> {
        self.meta_put_impl(key, value, sync)
    }

    fn meta_scan_prefix(&self, prefix: &[u8]) -> Result<Vec<RawKeyValue>, MembusError> {
        self.meta_scan_prefix_impl(prefix)
    }

    fn meta_cas_batch(
        &self,
        guards: &[MetaCasGuard],
        puts: &[(Vec<u8>, Vec<u8>)],
        deletes: &[Vec<u8>],
        sync: bool,
    ) -> Result<(), MembusError> {
        self.meta_cas_batch_impl(guards, puts, deletes, sync)
    }

    fn lease_get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, MembusError> {
        self.lease_get_impl(key)
    }

    fn lease_cas(
        &self,
        key: &[u8],
        expected: Option<&[u8]>,
        new_value: &[u8],
    ) -> Result<(), MembusError> {
        self.lease_cas_impl(key, expected, new_value)
    }

    fn lease_scan_after(
        &self,
        after_key: Option<&[u8]>,
        limit: usize,
    ) -> Result<Vec<RawKeyValue>, MembusError> {
        self.lease_scan_after_impl(after_key, limit)
    }

    fn merge_replicated_lease(&self, key: &[u8], raw_record: &[u8]) -> Result<bool, MembusError> {
        self.merge_replicated_lease_impl(key, raw_record)
    }

    fn create_checkpoint(&self, dest_dir: &Path) -> Result<u64, MembusError> {
        self.create_checkpoint_impl(dest_dir)
    }

    fn read_wal_since(&self, rocksdb_seq: u64, limit: usize) -> Result<Vec<WalBatch>, MembusError> {
        self.read_wal_since_impl(rocksdb_seq, limit)
    }

    fn flush_wal(&self, sync: bool) -> Result<(), MembusError> {
        self.flush_wal_impl(sync)
    }
}
