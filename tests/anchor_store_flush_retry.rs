//! Instrumented StorageEngine tests for AnchorStore Ack::Flush retry durability barriers.

use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;

use membus::anchor::{
    AnchorStore, ByteRange, ChunkSpec, Digest, Modality, RevisionSpec, SelectRequest, UnitSpec,
};
use membus::storage::{MetaCasGuard, OwnedSnapshot, RawKeyValue, StorageEngine};
use membus::{
    Ack, BfsOptions, BfsResult, CommitResult, DeltaLogPage, ExpectedVersion, IndexMutations,
    IndexedMutation, LogScanPage, LogWatermark, MembusError, NeighborPage, NeighborQueryOptions,
    NoopPublisher, OrderedIndexPage, OrderedQueryOptions, ReplicatedApplyResult, ReplicatedDelta,
    ReplicationStamp, RocksDbStorage, ScanOptions, ScanPage, SearchLogOp, SearchLogPage,
    StorageConfig, StoredRecord, VersionGuard, WalBatch, WriteMutation,
};
use tempfile::TempDir;

struct InstrumentedStorage {
    inner: Arc<RocksDbStorage>,
    flush_sync_calls: AtomicUsize,
    inject_put_conflict_once: AtomicBool,
    inject_tx_conflict_once: AtomicBool,
}

impl InstrumentedStorage {
    fn new(inner: Arc<RocksDbStorage>) -> Self {
        Self {
            inner,
            flush_sync_calls: AtomicUsize::new(0),
            inject_put_conflict_once: AtomicBool::new(false),
            inject_tx_conflict_once: AtomicBool::new(false),
        }
    }

    fn take_flush_sync_calls(&self) -> usize {
        self.flush_sync_calls.swap(0, Ordering::SeqCst)
    }
}

impl StorageEngine for InstrumentedStorage {
    fn data_dir(&self) -> Option<&Path> {
        self.inner.data_dir()
    }
    fn epoch(&self) -> u64 {
        self.inner.epoch()
    }
    fn latest_seq(&self) -> u64 {
        self.inner.latest_seq()
    }
    fn log_horizon_seq(&self) -> u64 {
        self.inner.log_horizon_seq()
    }
    fn rocksdb_latest_sequence(&self) -> u64 {
        self.inner.rocksdb_latest_sequence()
    }
    fn in_flight_ops(&self) -> usize {
        self.inner.in_flight_ops()
    }
    fn in_flight_bytes(&self) -> usize {
        self.inner.in_flight_bytes()
    }
    fn hlc_now_ms(&self) -> u64 {
        self.inner.hlc_now_ms()
    }
    fn get(&self, namespace: &str, key: &[u8]) -> Result<Option<StoredRecord>, MembusError> {
        self.inner.get(namespace, key)
    }
    fn get_many(
        &self,
        namespace: &str,
        keys: &[Vec<u8>],
    ) -> Result<Vec<Option<StoredRecord>>, MembusError> {
        self.inner.get_many(namespace, keys)
    }
    fn put(
        &self,
        namespace: &str,
        key: &[u8],
        value: &[u8],
        ack: Ack,
        expected: ExpectedVersion,
    ) -> Result<CommitResult, MembusError> {
        if self.inject_put_conflict_once.swap(false, Ordering::SeqCst) {
            // Simulate an equal concurrent winner that wrote with Ack::Fast before our put raced.
            let _ = self
                .inner
                .put(namespace, key, value, Ack::Fast, ExpectedVersion::Absent)?;
            return Err(MembusError::Conflict {
                namespace: namespace.to_owned(),
                key: key.to_vec(),
                expected,
                actual: Some(1),
            });
        }
        self.inner.put(namespace, key, value, ack, expected)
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
        self.inner.put_with_flags(
            namespace,
            key,
            value,
            flags,
            preserve_indexes,
            ack,
            expected,
        )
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
        self.inner.tier_swap_record(
            namespace,
            key,
            new_value,
            set_cold_flag,
            logical_value_sha256,
            ack,
            expected,
        )
    }
    fn apply_replicated_delta(
        &self,
        local_node_id: &str,
        delta: &ReplicatedDelta,
        ack: Ack,
    ) -> Result<ReplicatedApplyResult, MembusError> {
        self.inner.apply_replicated_delta(local_node_id, delta, ack)
    }
    fn append_replicated_search_ops(
        &self,
        origin_stamp: &ReplicationStamp,
        ops: &[SearchLogOp],
        ack: Ack,
    ) -> Result<ReplicatedApplyResult, MembusError> {
        self.inner
            .append_replicated_search_ops(origin_stamp, ops, ack)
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
        self.inner
            .put_indexed(namespace, key, value, ack, expected, indexes, search_op)
    }
    fn remove(
        &self,
        namespace: &str,
        key: &[u8],
        ack: Ack,
        expected: ExpectedVersion,
    ) -> Result<CommitResult, MembusError> {
        self.inner.remove(namespace, key, ack, expected)
    }
    fn remove_indexed(
        &self,
        namespace: &str,
        key: &[u8],
        ack: Ack,
        expected: ExpectedVersion,
        search_op: Option<&SearchLogOp>,
    ) -> Result<CommitResult, MembusError> {
        self.inner
            .remove_indexed(namespace, key, ack, expected, search_op)
    }
    fn commit_tx(
        &self,
        guards: &[VersionGuard],
        mutations: &[WriteMutation],
        ack: Ack,
    ) -> Result<CommitResult, MembusError> {
        if self.inject_tx_conflict_once.swap(false, Ordering::SeqCst) {
            let _ = self.inner.commit_tx(guards, mutations, Ack::Fast)?;
            return Err(MembusError::TxConflict(
                "simulated equal race winner".into(),
            ));
        }
        self.inner.commit_tx(guards, mutations, ack)
    }
    fn commit_indexed_tx(
        &self,
        guards: &[VersionGuard],
        mutations: &[IndexedMutation],
        ack: Ack,
    ) -> Result<CommitResult, MembusError> {
        self.inner.commit_indexed_tx(guards, mutations, ack)
    }
    fn open_snapshot(&self) -> Result<OwnedSnapshot, MembusError> {
        self.inner.open_snapshot()
    }
    fn get_in_snapshot(
        &self,
        snapshot: &OwnedSnapshot,
        namespace: &str,
        key: &[u8],
    ) -> Result<Option<StoredRecord>, MembusError> {
        self.inner.get_in_snapshot(snapshot, namespace, key)
    }
    fn get_many_in_snapshot(
        &self,
        snapshot: &OwnedSnapshot,
        namespace: &str,
        keys: &[Vec<u8>],
    ) -> Result<Vec<Option<StoredRecord>>, MembusError> {
        self.inner.get_many_in_snapshot(snapshot, namespace, keys)
    }
    fn scan_prefix(
        &self,
        snapshot: &OwnedSnapshot,
        namespace: &str,
        prefix: &[u8],
        options: &ScanOptions,
    ) -> Result<ScanPage, MembusError> {
        self.inner.scan_prefix(snapshot, namespace, prefix, options)
    }
    fn scan_prefix_keys(
        &self,
        snapshot: &OwnedSnapshot,
        namespace: &str,
        prefix: &[u8],
        options: &ScanOptions,
    ) -> Result<ScanPage<Vec<u8>>, MembusError> {
        self.inner
            .scan_prefix_keys(snapshot, namespace, prefix, options)
    }
    fn scan_range(
        &self,
        snapshot: &OwnedSnapshot,
        namespace: &str,
        start_key: &[u8],
        end_key: &[u8],
        options: &ScanOptions,
    ) -> Result<ScanPage, MembusError> {
        self.inner
            .scan_range(snapshot, namespace, start_key, end_key, options)
    }
    fn query_ordered_index(
        &self,
        snapshot: &OwnedSnapshot,
        namespace: &str,
        index_id: &str,
        options: &OrderedQueryOptions,
    ) -> Result<OrderedIndexPage, MembusError> {
        self.inner
            .query_ordered_index(snapshot, namespace, index_id, options)
    }
    fn query_neighbors(
        &self,
        snapshot: &OwnedSnapshot,
        namespace: &str,
        index_id: &str,
        node_id: &[u8],
        options: &NeighborQueryOptions,
    ) -> Result<NeighborPage, MembusError> {
        self.inner
            .query_neighbors(snapshot, namespace, index_id, node_id, options)
    }
    fn bfs_traverse(
        &self,
        snapshot: &OwnedSnapshot,
        namespace: &str,
        index_id: &str,
        seed_node: &[u8],
        options: &BfsOptions,
    ) -> Result<BfsResult, MembusError> {
        self.inner
            .bfs_traverse(snapshot, namespace, index_id, seed_node, options)
    }
    fn put_blob(&self, digest: &[u8], data: &[u8], ack: Ack) -> Result<(), MembusError> {
        self.inner.put_blob(digest, data, ack)
    }
    fn get_blob(&self, digest: &[u8]) -> Result<Option<Vec<u8>>, MembusError> {
        self.inner.get_blob(digest)
    }
    fn put_cas_blob(
        &self,
        namespace: &str,
        data: &[u8],
        ack: Ack,
    ) -> Result<[u8; 32], MembusError> {
        self.inner.put_cas_blob(namespace, data, ack)
    }
    fn get_cas_blob(
        &self,
        namespace: &str,
        sha256: &[u8; 32],
    ) -> Result<Option<Vec<u8>>, MembusError> {
        self.inner.get_cas_blob(namespace, sha256)
    }
    fn has_cas_blob(&self, namespace: &str, sha256: &[u8; 32]) -> Result<bool, MembusError> {
        self.inner.has_cas_blob(namespace, sha256)
    }
    fn scan_log_after(&self, after_seq: u64, limit: usize) -> Result<LogScanPage, MembusError> {
        self.inner.scan_log_after(after_seq, limit)
    }
    fn append_search_log_op(&self, op: SearchLogOp, ack: Ack) -> Result<CommitResult, MembusError> {
        self.inner.append_search_log_op(op, ack)
    }
    fn scan_search_log_after(
        &self,
        after_seq: u64,
        limit: usize,
    ) -> Result<SearchLogPage, MembusError> {
        self.inner.scan_search_log_after(after_seq, limit)
    }
    fn scan_deltas_after(&self, after_seq: u64, limit: usize) -> Result<DeltaLogPage, MembusError> {
        self.inner.scan_deltas_after(after_seq, limit)
    }
    fn trim_log_before(&self, keep_from_seq: u64) -> Result<(), MembusError> {
        self.inner.trim_log_before(keep_from_seq)
    }
    fn list_log_watermarks(&self) -> Result<Vec<LogWatermark>, MembusError> {
        self.inner.list_log_watermarks()
    }
    fn safe_trim_log_before(&self, keep_from_seq: u64, force: bool) -> Result<(), MembusError> {
        self.inner.safe_trim_log_before(keep_from_seq, force)
    }
    fn meta_get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, MembusError> {
        self.inner.meta_get(key)
    }
    fn meta_put(&self, key: &[u8], value: &[u8], sync: bool) -> Result<(), MembusError> {
        self.inner.meta_put(key, value, sync)
    }
    fn meta_scan_prefix(&self, prefix: &[u8]) -> Result<Vec<RawKeyValue>, MembusError> {
        self.inner.meta_scan_prefix(prefix)
    }
    fn meta_cas_batch(
        &self,
        guards: &[MetaCasGuard],
        puts: &[(Vec<u8>, Vec<u8>)],
        deletes: &[Vec<u8>],
        sync: bool,
    ) -> Result<(), MembusError> {
        self.inner.meta_cas_batch(guards, puts, deletes, sync)
    }
    fn lease_get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, MembusError> {
        self.inner.lease_get(key)
    }
    fn lease_cas(
        &self,
        key: &[u8],
        expected: Option<&[u8]>,
        new_value: &[u8],
    ) -> Result<(), MembusError> {
        self.inner.lease_cas(key, expected, new_value)
    }
    fn create_checkpoint(&self, dest_dir: &Path) -> Result<u64, MembusError> {
        self.inner.create_checkpoint(dest_dir)
    }
    fn read_wal_since(&self, rocksdb_seq: u64, limit: usize) -> Result<Vec<WalBatch>, MembusError> {
        self.inner.read_wal_since(rocksdb_seq, limit)
    }
    fn flush_wal(&self, sync: bool) -> Result<(), MembusError> {
        if sync {
            self.flush_sync_calls.fetch_add(1, Ordering::SeqCst);
        }
        self.inner.flush_wal(sync)
    }
}

fn stored_spec(rev: &str, digest: Digest, text: &str) -> RevisionSpec {
    RevisionSpec {
        artifact: "flush-retry".into(),
        revision: rev.into(),
        modality: Modality::new("text").unwrap(),
        settings: Default::default(),
        chunks: vec![ChunkSpec::stored("doc", digest)],
        units: vec![UnitSpec::text("p1", "para", 0, 0, text.len() as u64)],
    }
}

#[test]
fn anchor_flush_retry_enforces_wal_sync_barrier_across_reuse_and_race_paths() {
    let dir = TempDir::new().unwrap();
    let raw = Arc::new(
        RocksDbStorage::open(
            dir.path(),
            StorageConfig {
                bg_sync_interval: None,
                ..Default::default()
            },
            Arc::new(NoopPublisher),
        )
        .unwrap(),
    );
    let storage = Arc::new(InstrumentedStorage::new(raw));
    let store = AnchorStore::new(Arc::clone(&storage), "anchor-flush").unwrap();

    let text = "Anchor flush retry durability proof sentence.";
    let digest = store.put_chunk(text.as_bytes(), Ack::Fast).unwrap();
    assert_eq!(storage.take_flush_sync_calls(), 0);

    // 1. All-stored revision: initial Fast write, then Fast retry (no sync), then Flush retry (sync!).
    store
        .commit_revision(stored_spec("r1", digest, text), Ack::Fast)
        .unwrap();
    assert_eq!(storage.take_flush_sync_calls(), 0);

    store
        .commit_revision(stored_spec("r1", digest, text), Ack::Fast)
        .unwrap();
    assert_eq!(
        storage.take_flush_sync_calls(),
        0,
        "Ack::Fast retry must not trigger WAL sync"
    );

    store
        .commit_revision(stored_spec("r1", digest, text), Ack::Flush)
        .unwrap();
    assert_eq!(
        storage.take_flush_sync_calls(),
        1,
        "Ack::Flush retry on all-stored revision must enforce WAL sync barrier"
    );

    // 2. Equal concurrent race winner on commit_revision with Ack::Flush triggers WAL sync.
    storage
        .inject_put_conflict_once
        .store(true, Ordering::SeqCst);
    store
        .commit_revision(stored_spec("r2", digest, text), Ack::Flush)
        .unwrap();
    assert_eq!(
        storage.take_flush_sync_calls(),
        1,
        "Ack::Flush equal race winner on commit_revision must enforce WAL sync barrier"
    );

    // 3. Existing selector reuse: initial Fast write, Fast retry (no sync), Flush retry (sync!).
    let req = SelectRequest::TextSpan {
        unit: "p1".into(),
        bytes: Some(ByteRange { start: 0, end: 16 }),
    };
    let selector = store.select("flush-retry", "r1", &req).unwrap();
    store.put_selector(&selector, Ack::Fast).unwrap();
    assert_eq!(storage.take_flush_sync_calls(), 0);

    store.put_selector(&selector, Ack::Fast).unwrap();
    assert_eq!(storage.take_flush_sync_calls(), 0);

    store.put_selector(&selector, Ack::Flush).unwrap();
    assert_eq!(
        storage.take_flush_sync_calls(),
        1,
        "Ack::Flush retry on existing selector must enforce WAL sync barrier"
    );

    // 4. Equal concurrent race winner on put_selector with Ack::Flush triggers WAL sync.
    let selector_r2 = store.select("flush-retry", "r2", &req).unwrap();
    storage
        .inject_tx_conflict_once
        .store(true, Ordering::SeqCst);
    store.put_selector(&selector_r2, Ack::Flush).unwrap();
    assert_eq!(
        storage.take_flush_sync_calls(),
        1,
        "Ack::Flush equal race winner on put_selector must enforce WAL sync barrier"
    );
}
