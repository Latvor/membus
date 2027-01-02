use std::path::Path;

use crate::index::{
    BatchNeighborOptions, BfsOptions, GraphPostingQueryOptions, NeighborQueryOptions,
    OrderedQueryOptions,
};
use crate::storage::metadata::{
    decode_idempotent_commit, encode_idempotency_key, validate_idempotency_context,
};
use crate::storage::snapshot::OwnedSnapshot;
use crate::types::{
    Ack, BatchNeighborPage, BfsResult, CommitResult, DeltaLogPage, ExpectedVersion,
    GraphPostingPage, IdempotencyContext, IndexMutations, IndexedMutation, LeaseGuard, LogScanPage,
    LogWatermark, MembusError, NeighborPage, OrderedIndexPage, OrderedIndexVersionGuard,
    ReplicatedApplyResult, ReplicatedDelta, ReplicationStamp, ScanOptions, ScanPage, SearchLogOp,
    SearchLogPage, StoredRecord, VersionGuard, WalBatch, WriteMutation,
};

pub use crate::storage::config::StorageConfig;
pub use crate::storage::metadata::{MetaCasGuard, RawKeyValue};
pub use crate::storage::publisher::{NoopPublisher, SignalPublisher};

/// The source that supplied the bytes for one CAS read.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CasReadSource {
    Unreported,
    Hot,
    Cold,
    OsCache,
    HotFallback,
}

/// Result of a streaming MVCC namespace XOR support-digest scan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamedNamespaceDigest {
    pub entry_count: u64,
    pub xor_digest: [u8; 32],
    pub index_xor_digest: [u8; 32],
}

/// Core storage engine contract implemented by [`crate::storage::RocksDbStorage`].
pub trait StorageEngine: Send + Sync {
    fn data_dir(&self) -> Option<&Path>;
    /// Root for explicit verified historical backups, if configured.
    fn cold_backup_root(&self) -> Option<&Path> {
        None
    }
    /// OS cache admission stats when storage tiers are configured.
    fn os_cache_stats(&self) -> Option<crate::storage::OsCacheStats> {
        None
    }
    /// Tiered CAS read routing stats when storage tiers are configured.
    fn tier_read_stats(&self) -> Option<crate::storage::TierReadStats> {
        None
    }
    fn epoch(&self) -> u64;
    fn latest_seq(&self) -> u64;
    /// Subscribe to monotonic updates of [`Self::latest_seq`] whenever a contiguous
    /// commit becomes visible. Engines without push notification return `None` and
    /// callers fall back to bounded polling.
    fn subscribe_published_seq(&self) -> Option<tokio::sync::watch::Receiver<u64>> {
        None
    }
    /// Timestamp attached to an already committed log entry, used for shadow ordering.
    fn commit_timestamp(&self, seq: u64) -> Option<u64> {
        if seq == 0 {
            return None;
        }
        let page = self.scan_deltas_after(seq.saturating_sub(1), 1).ok()?;
        page.entries
            .first()
            .filter(|e| e.seq == seq)
            .map(|e| e.ts_ms)
    }
    fn log_horizon_seq(&self) -> u64;
    fn rocksdb_latest_sequence(&self) -> u64;
    /// Certify that every sequence in (before, after] was a lease write outside
    /// the selected namespace. Engines without this evidence require an exact cut.
    fn only_foreign_leases_since(&self, _namespace: &str, before: u64, after: u64) -> bool {
        before == after
    }
    /// Namespaces that currently hold at least one key-value record, sorted by name.
    /// Namespaces that exist only as leases, blobs or search documents are not listed.
    fn list_namespaces(&self) -> Result<Vec<String>, MembusError> {
        Err(MembusError::InvalidArgument(
            "namespace listing is not supported by this storage engine".to_owned(),
        ))
    }
    fn in_flight_ops(&self) -> usize;
    fn in_flight_bytes(&self) -> usize;
    /// Number of currently pinned MVCC snapshots held against this storage instance.
    fn active_snapshots(&self) -> usize {
        0
    }
    /// Current monotonic HLC timestamp in milliseconds.
    fn hlc_now_ms(&self) -> u64;

    /// Monotonically advancing millisecond clock anchored to wall-clock time at engine startup.
    /// Shared by [`crate::auth::LeaseManager`] and lease-guarded transactions (`T_L`) so expiry
    /// checks at the serialized admission point cannot drift or be spoofed by callers.
    fn monotonic_now_ms(&self) -> u64 {
        crate::types::now_unix_ms()
    }

    fn get(&self, namespace: &str, key: &[u8]) -> Result<Option<StoredRecord>, MembusError>;
    fn get_many(
        &self,
        namespace: &str,
        keys: &[Vec<u8>],
    ) -> Result<Vec<Option<StoredRecord>>, MembusError>;

    /// Execute one linearizable read/modify/write and return its observation and resulting version.
    /// A supplied idempotency context replays the result of a previously committed exchange.
    fn atomic_kv(
        &self,
        _namespace: &str,
        _key: &[u8],
        _op: &crate::types::AtomicKvOp,
        _ack: Ack,
        _idempotency: Option<&IdempotencyContext>,
    ) -> Result<(crate::types::AtomicKvResult, bool), MembusError> {
        Err(MembusError::InvalidArgument(
            "atomic KV operations are unsupported by this engine".into(),
        ))
    }

    fn put(
        &self,
        namespace: &str,
        key: &[u8],
        value: &[u8],
        ack: Ack,
        expected: ExpectedVersion,
    ) -> Result<CommitResult, MembusError>;

    /// Put a record with explicit header `flags` (e.g. during backup delta replay),
    /// optionally preserving existing secondary index postings untouched.
    // Public trait signature preserved for API compatibility.
    #[allow(clippy::too_many_arguments)]
    fn put_with_flags(
        &self,
        namespace: &str,
        key: &[u8],
        value: &[u8],
        flags: u8,
        preserve_indexes: bool,
        ack: Ack,
        expected: ExpectedVersion,
    ) -> Result<CommitResult, MembusError>;

    /// Atomically transition a record between hot bytes and a compact `ColdRef` tombstone:
    /// - Bitwise sets or clears `RECORD_FLAG_COLD_REF` only (preserving other flag bits)
    /// - Preserves original logical `timestamp_ms`, LWW stamp, and secondary indexes
    /// - Emits NO signal events and marks the `CF_LOG` delta `is_tier_swap = true` so
    ///   it is never broadcast over the mesh.
    // Public trait signature preserved for API compatibility.
    #[allow(clippy::too_many_arguments)]
    fn tier_swap_record(
        &self,
        namespace: &str,
        key: &[u8],
        new_value: &[u8],
        set_cold_flag: bool,
        logical_value_sha256: [u8; 32],
        ack: Ack,
        expected: ExpectedVersion,
    ) -> Result<CommitResult, MembusError>;

    /// Atomically apply one replicated delta under deterministic LWW tie-breaking
    /// (`(timestamp_ms, origin_node_id, origin_seq, value_sha256)`), advancing the
    /// monotonic HLC and persisting `origin_stamp` in `CF_LOG` for transitive relay.
    fn apply_replicated_delta(
        &self,
        local_node_id: &str,
        delta: &ReplicatedDelta,
        ack: Ack,
    ) -> Result<ReplicatedApplyResult, MembusError>;

    /// Atomically append replicated standalone search ops (e.g. `index_document`,
    /// `delete_document`, `revoke_search_prefix`), deduplicated by `(origin_node_id, origin_seq)`.
    fn append_replicated_search_ops(
        &self,
        origin_stamp: &ReplicationStamp,
        ops: &[SearchLogOp],
        ack: Ack,
    ) -> Result<ReplicatedApplyResult, MembusError>;

    /// Persist and track this resident's local replication `node_id` across restarts so
    /// pre-rename local `CF_LOG` sequences retain their originating identity for echo
    /// suppression and LWW stamp resolution (while post-checkpoint peer sequences still apply).
    fn register_local_node_id(&self, _node_id: &str) -> Result<(), MembusError> {
        Ok(())
    }

    /// Return `true` when `stamp` originated from this store under `local_node_id` or under a
    /// persisted historical local `node_id` sequence span covering `stamp.origin_seq`.
    fn is_local_origin_stamp(&self, local_node_id: &str, stamp: &ReplicationStamp) -> bool {
        stamp.origin_node_id == local_node_id
    }

    /// Return the persisted historical `node_id` that authored local `seq` when `seq` predates
    /// a resident `--node-id` rename (or `None` when `seq` belongs to `current_local_node_id`).
    fn historical_origin_node_id_for_local_seq(
        &self,
        _seq: u64,
        _current_local_node_id: &str,
    ) -> Option<String> {
        None
    }

    // Public trait signature preserved for API compatibility.
    #[allow(clippy::too_many_arguments)]
    fn put_indexed(
        &self,
        namespace: &str,
        key: &[u8],
        value: &[u8],
        ack: Ack,
        expected: ExpectedVersion,
        indexes: Option<&IndexMutations>,
        search_op: Option<&SearchLogOp>,
    ) -> Result<CommitResult, MembusError>;

    fn remove(
        &self,
        namespace: &str,
        key: &[u8],
        ack: Ack,
        expected: ExpectedVersion,
    ) -> Result<CommitResult, MembusError>;

    fn remove_indexed(
        &self,
        namespace: &str,
        key: &[u8],
        ack: Ack,
        expected: ExpectedVersion,
        search_op: Option<&SearchLogOp>,
    ) -> Result<CommitResult, MembusError>;

    fn commit_tx(
        &self,
        guards: &[VersionGuard],
        mutations: &[WriteMutation],
        ack: Ack,
    ) -> Result<CommitResult, MembusError>;

    fn commit_indexed_tx(
        &self,
        guards: &[VersionGuard],
        mutations: &[IndexedMutation],
        ack: Ack,
    ) -> Result<CommitResult, MembusError>;

    /// Atomically commit an indexed `PUT` with optional transactional idempotency enforcement.
    /// Returns `(commit, replayed)` where `replayed == true` indicates an idempotent replay.
    // Public trait signature preserved for API compatibility.
    #[allow(clippy::too_many_arguments)]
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
        if idempotency.is_some() {
            return Err(MembusError::InvalidArgument(
                "idempotent writes are not supported by this storage backend".to_owned(),
            ));
        }
        Ok((
            self.put_indexed(namespace, key, value, ack, expected, indexes, search_op)?,
            false,
        ))
    }

    /// Atomically commit an indexed `PUT` with optional idempotency and atomic [`LeaseGuard`] fence.
    #[allow(clippy::too_many_arguments)]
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
        if lease_guard.is_some() {
            return Err(MembusError::InvalidArgument(
                "lease-guarded single-key writes are not supported by this storage backend"
                    .to_owned(),
            ));
        }
        self.put_indexed_idempotent(
            namespace,
            key,
            value,
            ack,
            expected,
            indexes,
            search_op,
            idempotency,
        )
    }

    /// Atomically commit an indexed `REMOVE` with optional transactional idempotency enforcement.
    // Public trait signature preserved for API compatibility.
    #[allow(clippy::too_many_arguments)]
    fn remove_indexed_idempotent(
        &self,
        namespace: &str,
        key: &[u8],
        ack: Ack,
        expected: ExpectedVersion,
        search_op: Option<&SearchLogOp>,
        idempotency: Option<&IdempotencyContext>,
    ) -> Result<(CommitResult, bool), MembusError> {
        if idempotency.is_some() {
            return Err(MembusError::InvalidArgument(
                "idempotent writes are not supported by this storage backend".to_owned(),
            ));
        }
        Ok((
            self.remove_indexed(namespace, key, ack, expected, search_op)?,
            false,
        ))
    }

    /// Atomically commit an indexed `REMOVE` with optional idempotency and atomic [`LeaseGuard`] fence.
    #[allow(clippy::too_many_arguments)]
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
        if lease_guard.is_some() {
            return Err(MembusError::InvalidArgument(
                "lease-guarded single-key removes are not supported by this storage backend"
                    .to_owned(),
            ));
        }
        self.remove_indexed_idempotent(namespace, key, ack, expected, search_op, idempotency)
    }

    /// Atomically commit a multi-key indexed transaction with optional transactional idempotency enforcement.
    fn commit_indexed_tx_idempotent(
        &self,
        guards: &[VersionGuard],
        mutations: &[IndexedMutation],
        ack: Ack,
        idempotency: Option<&IdempotencyContext>,
    ) -> Result<(CommitResult, bool), MembusError> {
        if idempotency.is_some() {
            return Err(MembusError::InvalidArgument(
                "idempotent writes are not supported by this storage backend".to_owned(),
            ));
        }
        Ok((self.commit_indexed_tx(guards, mutations, ack)?, false))
    }

    /// Look up a retained commit for this exact request fingerprint without writing.
    fn lookup_idempotent_commit(
        &self,
        idempotency: &IdempotencyContext,
        ack: Ack,
    ) -> Result<Option<CommitResult>, MembusError> {
        validate_idempotency_context(idempotency)?;
        let Some(raw) = self.meta_get(&encode_idempotency_key(idempotency))? else {
            return Ok(None);
        };
        let commit = decode_idempotent_commit(&raw, idempotency)?;
        if ack == Ack::Flush {
            self.flush_wal(true)?;
        }
        Ok(Some(commit))
    }

    /// Atomically commit a multi-key indexed transaction with both KV [`VersionGuard`]s
    /// and [`LeaseGuard`]s (`T_L`) verified under the engine's monotonic lease clock
    /// and per-resource lease serialization inside the same WAL-flushed transaction.
    fn commit_indexed_tx_idempotent_with_leases(
        &self,
        guards: &[VersionGuard],
        lease_guards: &[LeaseGuard],
        mutations: &[IndexedMutation],
        ack: Ack,
        idempotency: Option<&IdempotencyContext>,
    ) -> Result<(CommitResult, bool), MembusError> {
        if !lease_guards.is_empty() {
            return Err(MembusError::InvalidArgument(
                "lease-guarded transactions are not supported by this storage backend".to_owned(),
            ));
        }
        self.commit_indexed_tx_idempotent(guards, mutations, ack, idempotency)
    }

    /// Atomically commit a multi-key indexed transaction with KV [`VersionGuard`]s,
    /// [`LeaseGuard`]s (`T_L`), and server-maintained [`OrderedIndexVersionGuard`]s verified
    /// under RocksDB optimistic conflict detection in the same WAL-flushed transaction.
    #[allow(clippy::too_many_arguments)]
    fn commit_indexed_tx_idempotent_with_guards(
        &self,
        guards: &[VersionGuard],
        lease_guards: &[LeaseGuard],
        ordered_index_guards: &[OrderedIndexVersionGuard],
        mutations: &[IndexedMutation],
        ack: Ack,
        idempotency: Option<&IdempotencyContext>,
    ) -> Result<(CommitResult, bool), MembusError> {
        if !ordered_index_guards.is_empty() {
            return Err(MembusError::InvalidArgument(
                "ordered-index version guards are not supported by this storage backend".to_owned(),
            ));
        }
        self.commit_indexed_tx_idempotent_with_leases(
            guards,
            lease_guards,
            mutations,
            ack,
            idempotency,
        )
    }

    fn open_snapshot(&self) -> Result<OwnedSnapshot, MembusError>;

    fn get_in_snapshot(
        &self,
        snapshot: &OwnedSnapshot,
        namespace: &str,
        key: &[u8],
    ) -> Result<Option<StoredRecord>, MembusError>;

    fn get_many_in_snapshot(
        &self,
        snapshot: &OwnedSnapshot,
        namespace: &str,
        keys: &[Vec<u8>],
    ) -> Result<Vec<Option<StoredRecord>>, MembusError>;

    fn scan_prefix(
        &self,
        snapshot: &OwnedSnapshot,
        namespace: &str,
        prefix: &[u8],
        options: &ScanOptions,
    ) -> Result<ScanPage, MembusError>;

    /// Enumerate matching keys without materializing stored records.
    fn scan_prefix_keys(
        &self,
        snapshot: &OwnedSnapshot,
        namespace: &str,
        prefix: &[u8],
        options: &ScanOptions,
    ) -> Result<ScanPage<Vec<u8>>, MembusError>;

    fn scan_range(
        &self,
        snapshot: &OwnedSnapshot,
        namespace: &str,
        start_key: &[u8],
        end_key: &[u8],
        options: &ScanOptions,
    ) -> Result<ScanPage, MembusError>;

    fn query_ordered_index(
        &self,
        snapshot: &OwnedSnapshot,
        namespace: &str,
        index_id: &str,
        options: &OrderedQueryOptions,
    ) -> Result<OrderedIndexPage, MembusError>;

    fn query_neighbors(
        &self,
        snapshot: &OwnedSnapshot,
        namespace: &str,
        index_id: &str,
        node_id: &[u8],
        options: &NeighborQueryOptions,
    ) -> Result<NeighborPage, MembusError>;

    /// Read graph postings with owner keys so callers can verify the emitting records in
    /// the same snapshot. Keep the snapshot and query scope fixed when resuming a cursor.
    fn query_graph_postings(
        &self,
        _snapshot: &OwnedSnapshot,
        _namespace: &str,
        _index_id: &str,
        _node_id: &[u8],
        _options: &GraphPostingQueryOptions,
    ) -> Result<GraphPostingPage, MembusError> {
        Err(MembusError::InvalidArgument(
            "storage engine does not support graph posting queries".to_owned(),
        ))
    }

    /// Expand a deduplicated frontier at one snapshot. Each returned logical edge is listed once
    /// with both its `Out` and `In` traversal views, and `owner_visible` redacts postings whose
    /// owning record the caller may not read.
    fn batch_neighbors(
        &self,
        _snapshot: &OwnedSnapshot,
        _namespace: &str,
        _index_id: &str,
        _frontier: &[Vec<u8>],
        _options: &BatchNeighborOptions,
        _owner_visible: &dyn Fn(&[u8]) -> bool,
    ) -> Result<BatchNeighborPage, MembusError> {
        Err(MembusError::InvalidArgument(
            "storage engine does not support batch neighbor queries".to_owned(),
        ))
    }

    fn bfs_traverse(
        &self,
        snapshot: &OwnedSnapshot,
        namespace: &str,
        index_id: &str,
        seed_node: &[u8],
        options: &BfsOptions,
    ) -> Result<BfsResult, MembusError>;

    /// Execute BFS traversal returning both the traversal result and per-edge `owner_key`s
    /// aligned 1:1 with `result.traversed_edges`.
    fn bfs_traverse_with_owners(
        &self,
        snapshot: &OwnedSnapshot,
        namespace: &str,
        index_id: &str,
        seed_node: &[u8],
        options: &BfsOptions,
    ) -> Result<(BfsResult, Vec<Vec<u8>>), MembusError> {
        let res = self.bfs_traverse(snapshot, namespace, index_id, seed_node, options)?;
        if !res.traversed_edges.is_empty() {
            return Err(MembusError::InvalidArgument(
                "storage engine does not support bfs owner_key attribution".to_owned(),
            ));
        }
        Ok((res, Vec::new()))
    }

    fn put_blob(&self, digest: &[u8], data: &[u8], ack: Ack) -> Result<(), MembusError>;
    fn get_blob(&self, digest: &[u8]) -> Result<Option<Vec<u8>>, MembusError>;

    fn put_cas_blob(&self, namespace: &str, data: &[u8], ack: Ack)
        -> Result<[u8; 32], MembusError>;
    fn get_cas_blob(
        &self,
        namespace: &str,
        sha256: &[u8; 32],
    ) -> Result<Option<Vec<u8>>, MembusError>;

    /// Return the blob with its per-read provenance when the engine reports it.
    fn get_cas_blob_with_source(
        &self,
        namespace: &str,
        sha256: &[u8; 32],
    ) -> Result<Option<(Vec<u8>, CasReadSource)>, MembusError> {
        self.get_cas_blob(namespace, sha256)
            .map(|value| value.map(|bytes| (bytes, CasReadSource::Unreported)))
    }
    fn has_cas_blob(&self, namespace: &str, sha256: &[u8; 32]) -> Result<bool, MembusError>;

    /// List up to `limit` CAS blob digests of `namespace` in ascending byte order, strictly
    /// after `after`. A/B parity uses this inventory to find chunks a shadow slot lacks.
    fn list_cas_blobs(
        &self,
        _namespace: &str,
        _after: Option<&[u8; 32]>,
        _limit: usize,
    ) -> Result<Vec<[u8; 32]>, MembusError> {
        Err(MembusError::InvalidArgument(
            "this storage engine does not list CAS blobs".into(),
        ))
    }

    /// Explicitly publish a verified replica of a read-mostly CAS blob.
    fn place_cas_blob(&self, _namespace: &str, _sha256: &[u8; 32]) -> Result<bool, MembusError> {
        Err(MembusError::InvalidArgument(
            "storage tiers are disabled".into(),
        ))
    }

    fn scan_log_after(&self, after_seq: u64, limit: usize) -> Result<LogScanPage, MembusError>;

    fn append_search_log_op(&self, op: SearchLogOp, ack: Ack) -> Result<CommitResult, MembusError>;

    fn scan_search_log_after(
        &self,
        after_seq: u64,
        limit: usize,
    ) -> Result<SearchLogPage, MembusError>;

    fn scan_deltas_after(&self, after_seq: u64, limit: usize) -> Result<DeltaLogPage, MembusError>;

    fn trim_log_before(&self, keep_from_seq: u64) -> Result<(), MembusError>;

    /// List active consumer log watermarks persisted in `CF_META` (search, backup, mesh).
    fn list_log_watermarks(&self) -> Result<Vec<LogWatermark>, MembusError>;

    /// Coordinate log trimming against active search, backup, and mesh watermarks unless `force == true`.
    fn safe_trim_log_before(&self, keep_from_seq: u64, force: bool) -> Result<(), MembusError>;

    /// Flush all column family memtables (including quiet CFs) so obsolete WAL files can be retired.
    fn flush_all(&self) -> Result<(), MembusError> {
        Err(MembusError::InvalidArgument(
            "this storage engine does not support flush_all".into(),
        ))
    }

    /// Flush and compact all column families to reclaim tombstones and disk space.
    fn compact_all(&self) -> Result<(), MembusError> {
        Err(MembusError::InvalidArgument(
            "this storage engine does not support compact_all".into(),
        ))
    }

    /// Flush and compact only `CF_BLOB` so RocksDB BlobDB GC reclaims deleted blob files.
    fn compact_cas(&self) -> Result<(), MembusError> {
        Err(MembusError::InvalidArgument(
            "this storage engine does not support compact_cas".into(),
        ))
    }

    /// Synchronously delete up to [`crate::reclamation::MAX_RECLAMATION_CANDIDATES`] CAS blobs
    /// (and their `CF_META` tier placement records) in `namespace`, returning `(deleted, missing)`.
    fn delete_cas_blobs(
        &self,
        _namespace: &str,
        _digests: &[[u8; 32]],
    ) -> Result<(usize, usize), MembusError> {
        Err(MembusError::InvalidArgument(
            "this storage engine does not support delete_cas_blobs".into(),
        ))
    }

    fn meta_get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, MembusError>;
    /// Read metadata from the same pinned MVCC cut as snapshot KV reads.
    fn meta_get_in_snapshot(
        &self,
        snapshot: &OwnedSnapshot,
        key: &[u8],
    ) -> Result<Option<Vec<u8>>, MembusError> {
        snapshot.meta_get(key)
    }
    /// Read a key's raw `CF_IDX_REV` reverse-postings manifest from the same pinned MVCC cut.
    fn index_rev_manifest_in_snapshot(
        &self,
        snapshot: &OwnedSnapshot,
        namespace: &str,
        key: &[u8],
    ) -> Result<Option<Vec<u8>>, MembusError> {
        let enc = crate::storage::codec::encode_kv_key(namespace, key);
        snapshot.index_rev_get(&enc)
    }
        /// Optional fast-path streaming XOR support-digest directly from the pinned MVCC snapshot.
    /// Returns `Ok(None)` when the backend delegates to paged `scan_prefix` / `scan_prefix_keys`.
    fn stream_namespace_xor_digest(
        &self,
        _snapshot: &OwnedSnapshot,
        _namespace: &str,
        _key_prefix: &[u8],
        _mode: crate::types::ParityDigestMode,
        _deadline: Option<std::time::Instant>,
        _include_index_digest: bool,
    ) -> Result<Option<StreamedNamespaceDigest>, MembusError> {
        Ok(None)
    }
    fn meta_put(&self, key: &[u8], value: &[u8], sync: bool) -> Result<(), MembusError>;
    fn meta_scan_prefix(&self, prefix: &[u8]) -> Result<Vec<RawKeyValue>, MembusError>;
    fn meta_cas_batch(
        &self,
        guards: &[MetaCasGuard],
        puts: &[(Vec<u8>, Vec<u8>)],
        deletes: &[Vec<u8>],
        sync: bool,
    ) -> Result<(), MembusError>;

    fn lease_get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, MembusError>;
    fn lease_cas(
        &self,
        key: &[u8],
        expected: Option<&[u8]>,
        new_value: &[u8],
    ) -> Result<(), MembusError>;
    /// Scan raw `CF_LEASE` records in ascending key order strictly after `after_key`.
    fn lease_scan_after(
        &self,
        _after_key: Option<&[u8]>,
        _limit: usize,
    ) -> Result<Vec<RawKeyValue>, MembusError> {
        Ok(Vec::new())
    }
    /// Monotonically merge a replicated `CF_LEASE` record (never regressing `generation` or
    /// resurrecting a released lease at the same generation). Returns `true` if updated.
    fn merge_replicated_lease(&self, _key: &[u8], _raw_record: &[u8]) -> Result<bool, MembusError> {
        Err(MembusError::InvalidArgument(
            "replicated lease merge is not supported by this storage backend".to_owned(),
        ))
    }

    fn create_checkpoint(&self, dest_dir: &Path) -> Result<u64, MembusError>;
    fn read_wal_since(&self, rocksdb_seq: u64, limit: usize) -> Result<Vec<WalBatch>, MembusError>;
    fn flush_wal(&self, sync: bool) -> Result<(), MembusError>;
}
