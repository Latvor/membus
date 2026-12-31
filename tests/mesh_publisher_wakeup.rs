use std::net::TcpListener;
use std::path::Path;
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use membus::{
    Ack, BfsOptions, BfsResult, CommitResult, DeltaLogPage, ExpectedVersion, IndexMutations,
    IndexedMutation, LogScanPage, LogWatermark, MembusError, MeshConfig, MeshNode, MetaCasGuard,
    NeighborPage, NeighborQueryOptions, NoopPublisher, OrderedIndexPage, OrderedQueryOptions,
    OwnedSnapshot, ReplicatedApplyResult, ReplicatedDelta, ReplicationStamp, RocksDbStorage,
    ScanOptions, ScanPage, SearchLogOp, SearchLogPage, SignalEvent, SignalPublisher, StorageConfig,
    StorageEngine, StoredRecord, VersionGuard, WalBatch, WriteMutation,
};
use tempfile::TempDir;

fn free_tcp_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral tcp port");
    listener.local_addr().unwrap().port()
}

fn open_storage(dir: &Path) -> Arc<RocksDbStorage> {
    let cfg = StorageConfig {
        bg_sync_interval: None,
        ..Default::default()
    };
    Arc::new(RocksDbStorage::open(dir, cfg, Arc::new(NoopPublisher)).expect("open rocksdb"))
}

async fn wait_for_peering(node_a: &MeshNode, node_b: &MeshNode, ns: &str) {
    for _ in 0..80 {
        if node_a
            .query_peer_digest(node_b.node_id(), ns, b"")
            .await
            .is_ok()
            && node_b
                .query_peer_digest(node_a.node_id(), ns, b"")
                .await
                .is_ok()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    // Allow Zenoh subscriber interest propagation after queryables are reachable.
    tokio::time::sleep(Duration::from_millis(150)).await;
}

async fn wait_for_key(
    storage: &dyn StorageEngine,
    ns: &str,
    key: &[u8],
    expected: &[u8],
    timeout: Duration,
) -> Duration {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if let Some(rec) = storage.get(ns, key).unwrap() {
            if rec.value == expected {
                return start.elapsed();
            }
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    panic!(
        "timed out after {:?} waiting for key {:?} in namespace {}",
        timeout,
        String::from_utf8_lossy(key),
        ns
    );
}

async fn wait_for_peer_watermark(
    node: &MeshNode,
    peer_id: &str,
    target_seq: u64,
    timeout: Duration,
) {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if let Some(wm) = node.peer_watermark(peer_id).unwrap() {
            if wm.last_origin_seq >= target_seq {
                return;
            }
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!(
        "timed out waiting for peer watermark '{}' >= {}; current={:?}",
        peer_id,
        target_seq,
        node.peer_watermark(peer_id).unwrap()
    );
}

/// Wrapper delegating every `StorageEngine` method to `RocksDbStorage` while
/// opting out of `subscribe_published_seq` to test bounded-poll fallback.
struct PollOnlyStorage {
    inner: Arc<RocksDbStorage>,
}

impl StorageEngine for PollOnlyStorage {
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
    fn active_snapshots(&self) -> usize {
        self.inner.active_snapshots()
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
    fn meta_scan_prefix(&self, prefix: &[u8]) -> Result<Vec<(Vec<u8>, Vec<u8>)>, MembusError> {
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
        self.inner.flush_wal(sync)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn immediate_wakeup_beats_long_poll_interval_with_zero_idle_wakeups() {
    let dir_a = TempDir::new().unwrap();
    let dir_b = TempDir::new().unwrap();
    let storage_a = open_storage(dir_a.path());
    let storage_b = open_storage(dir_b.path());

    let port_a = free_tcp_port();
    let port_b = free_tcp_port();
    let cluster = format!("membus/test_wake_immediate_{port_a}");

    // Deliberately set a 5-second fallback poll interval so replication can only be prompt
    // if the publisher wakes immediately from `PublishSequencer::settle`.
    let node_a = MeshNode::start(
        MeshConfig {
            node_id: "node-a".to_owned(),
            cluster_prefix: cluster.clone(),
            listen_endpoints: vec![format!("tcp/127.0.0.1:{port_a}")],
            connect_endpoints: vec![format!("tcp/127.0.0.1:{port_b}")],
            publish_poll_interval_ms: 5_000,
            ..Default::default()
        },
        Arc::clone(&storage_a) as Arc<dyn StorageEngine>,
        None,
    )
    .await
    .unwrap();

    let node_b = MeshNode::start(
        MeshConfig {
            node_id: "node-b".to_owned(),
            cluster_prefix: cluster,
            listen_endpoints: vec![format!("tcp/127.0.0.1:{port_b}")],
            connect_endpoints: vec![format!("tcp/127.0.0.1:{port_a}")],
            publish_poll_interval_ms: 5_000,
            ..Default::default()
        },
        Arc::clone(&storage_b) as Arc<dyn StorageEngine>,
        None,
    )
    .await
    .unwrap();

    wait_for_peering(&node_a, &node_b, "wake").await;

    // Idle check: zero wakeups and zero log scans while no writes arrive.
    let idle_before = node_a.publisher_wake_stats();
    tokio::time::sleep(Duration::from_millis(120)).await;
    let idle_after = node_a.publisher_wake_stats();
    assert_eq!(idle_before, idle_after);
    assert_eq!(idle_after.notified_wakes, 0);
    assert_eq!(idle_after.poll_wakes, 0);
    assert_eq!(idle_after.drain_batches, 0);

    // Single write without calling `flush_outbound()`.
    storage_a
        .put("wake", b"k1", b"instant", Ack::Fast, ExpectedVersion::Any)
        .unwrap();
    let elapsed = wait_for_key(
        storage_b.as_ref(),
        "wake",
        b"k1",
        b"instant",
        Duration::from_secs(1),
    )
    .await;
    assert!(
        elapsed < Duration::from_millis(1_000),
        "expected immediate notification wakeup, took {elapsed:?}"
    );
    wait_for_peer_watermark(&node_b, "node-a", 1, Duration::from_secs(1)).await;

    let stats = node_a.publisher_wake_stats();
    assert!(
        stats.notified_wakes >= 1,
        "expected notification wakeup, got {stats:?}"
    );
    assert_eq!(
        stats.poll_wakes, 0,
        "5s fallback poll must not have fired: {stats:?}"
    );
    assert_eq!(node_a.published_seq(), 1);
    assert_eq!(
        node_b
            .peer_watermark("node-a")
            .unwrap()
            .unwrap()
            .last_origin_seq,
        1
    );

    node_a.shutdown().await.unwrap();
    node_b.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn idle_to_burst_coalesces_wakes_and_maintains_contiguous_watermarks() {
    let dir_a = TempDir::new().unwrap();
    let dir_b = TempDir::new().unwrap();
    let storage_a = open_storage(dir_a.path());
    let storage_b = open_storage(dir_b.path());

    let port_a = free_tcp_port();
    let port_b = free_tcp_port();
    let cluster = format!("membus/test_wake_burst_{port_a}");

    let node_a = MeshNode::start(
        MeshConfig {
            node_id: "node-a".to_owned(),
            cluster_prefix: cluster.clone(),
            listen_endpoints: vec![format!("tcp/127.0.0.1:{port_a}")],
            connect_endpoints: vec![format!("tcp/127.0.0.1:{port_b}")],
            publish_poll_interval_ms: 5_000,
            ..Default::default()
        },
        Arc::clone(&storage_a) as Arc<dyn StorageEngine>,
        None,
    )
    .await
    .unwrap();

    let node_b = MeshNode::start(
        MeshConfig {
            node_id: "node-b".to_owned(),
            cluster_prefix: cluster,
            listen_endpoints: vec![format!("tcp/127.0.0.1:{port_b}")],
            connect_endpoints: vec![format!("tcp/127.0.0.1:{port_a}")],
            publish_poll_interval_ms: 5_000,
            ..Default::default()
        },
        Arc::clone(&storage_b) as Arc<dyn StorageEngine>,
        None,
    )
    .await
    .unwrap();

    wait_for_peering(&node_a, &node_b, "burst").await;

    // 4 concurrent writers emit 60 mutations each (240 total) from an idle baseline.
    let writers: Vec<_> = (0..4usize)
        .map(|worker| {
            let st = Arc::clone(&storage_a);
            thread::spawn(move || {
                for i in 0..60usize {
                    let key = format!("w{worker}/k{i:03}");
                    let val = format!("v{worker}-{i:03}");
                    st.put(
                        "burst",
                        key.as_bytes(),
                        val.as_bytes(),
                        Ack::Fast,
                        ExpectedVersion::Any,
                    )
                    .unwrap();
                }
            })
        })
        .collect();
    for handle in writers {
        handle.join().unwrap();
    }

    let total_seq = 240u64;
    assert_eq!(storage_a.latest_seq(), total_seq);
    wait_for_peer_watermark(&node_b, "node-a", total_seq, Duration::from_secs(3)).await;

    let digest_a = node_a.local_digest("burst", b"").unwrap();
    let digest_b = node_b.local_digest("burst", b"").unwrap();
    assert_eq!(digest_a.entry_count, total_seq);
    assert_eq!(digest_a.xor_digest, digest_b.xor_digest);
    assert_eq!(node_a.published_seq(), total_seq);

    let stats_after_burst = node_a.publisher_wake_stats();
    assert_eq!(stats_after_burst.poll_wakes, 0);
    assert!(stats_after_burst.notified_wakes >= 1);
    assert!(
        stats_after_burst.notified_wakes < total_seq,
        "expected coalesced wakes across 240 concurrent writes, got {stats_after_burst:?}"
    );
    assert!(
        stats_after_burst.drain_batches < total_seq,
        "expected batched log drains across 240 concurrent writes, got {stats_after_burst:?}"
    );

    // After returning to idle, wake counters must remain completely flat.
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(node_a.publisher_wake_stats(), stats_after_burst);

    node_a.shutdown().await.unwrap();
    node_b.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restart_resumes_contiguous_watermark_and_immediate_wakeup() {
    let dir_a = TempDir::new().unwrap();
    let dir_b = TempDir::new().unwrap();
    let storage_a = open_storage(dir_a.path());
    let storage_b = open_storage(dir_b.path());

    let port_a = free_tcp_port();
    let port_b = free_tcp_port();
    let cluster = format!("membus/test_wake_restart_{port_a}");

    let node_a = MeshNode::start(
        MeshConfig {
            node_id: "node-a".to_owned(),
            cluster_prefix: cluster.clone(),
            listen_endpoints: vec![format!("tcp/127.0.0.1:{port_a}")],
            connect_endpoints: vec![format!("tcp/127.0.0.1:{port_b}")],
            publish_poll_interval_ms: 5_000,
            ..Default::default()
        },
        Arc::clone(&storage_a) as Arc<dyn StorageEngine>,
        None,
    )
    .await
    .unwrap();

    let node_b = MeshNode::start(
        MeshConfig {
            node_id: "node-b".to_owned(),
            cluster_prefix: cluster.clone(),
            listen_endpoints: vec![format!("tcp/127.0.0.1:{port_b}")],
            connect_endpoints: vec![format!("tcp/127.0.0.1:{port_a}")],
            publish_poll_interval_ms: 5_000,
            ..Default::default()
        },
        Arc::clone(&storage_b) as Arc<dyn StorageEngine>,
        None,
    )
    .await
    .unwrap();

    wait_for_peering(&node_a, &node_b, "restart").await;

    for i in 1..=10u64 {
        storage_a
            .put(
                "restart",
                format!("k{i}").as_bytes(),
                format!("v{i}").as_bytes(),
                Ack::Flush,
                ExpectedVersion::Any,
            )
            .unwrap();
    }
    wait_for_peer_watermark(&node_b, "node-a", 10, Duration::from_secs(2)).await;

    // Shut down Node A and reopen its RocksDB store cleanly.
    node_a.shutdown().await.unwrap();
    drop(storage_a);

    let storage_a2 = open_storage(dir_a.path());
    for i in 11..=15u64 {
        storage_a2
            .put(
                "restart",
                format!("k{i}").as_bytes(),
                format!("v{i}").as_bytes(),
                Ack::Flush,
                ExpectedVersion::Any,
            )
            .unwrap();
    }

    let node_a2 = MeshNode::start(
        MeshConfig {
            node_id: "node-a".to_owned(),
            cluster_prefix: cluster,
            listen_endpoints: vec![format!("tcp/127.0.0.1:{port_a}")],
            connect_endpoints: vec![format!("tcp/127.0.0.1:{port_b}")],
            publish_poll_interval_ms: 5_000,
            ..Default::default()
        },
        Arc::clone(&storage_a2) as Arc<dyn StorageEngine>,
        None,
    )
    .await
    .unwrap();

    wait_for_peering(&node_a2, &node_b, "restart").await;

    // Reconcile any offline writes published before peering completed, then verify live
    // post-restart commits wake immediately via notification with contiguous watermarks.
    let rep = node_b
        .reconcile_with_peer("node-a", "restart", b"")
        .await
        .unwrap();
    assert!(rep.converged);
    assert_eq!(
        node_b
            .peer_watermark("node-a")
            .unwrap()
            .unwrap()
            .last_origin_seq,
        15
    );

    for i in 16..=20u64 {
        storage_a2
            .put(
                "restart",
                format!("k{i}").as_bytes(),
                format!("v{i}").as_bytes(),
                Ack::Fast,
                ExpectedVersion::Any,
            )
            .unwrap();
    }
    wait_for_peer_watermark(&node_b, "node-a", 20, Duration::from_secs(2)).await;

    let stats_a2 = node_a2.publisher_wake_stats();
    assert!(stats_a2.notified_wakes >= 1);
    assert_eq!(stats_a2.poll_wakes, 0);
    assert_eq!(
        node_a2.local_digest("restart", b"").unwrap().xor_digest,
        node_b.local_digest("restart", b"").unwrap().xor_digest
    );

    node_a2.shutdown().await.unwrap();
    node_b.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn trimmed_gap_recovery_advances_cursor_and_resumes_immediate_wakeup() {
    let dir_a = TempDir::new().unwrap();
    let dir_b = TempDir::new().unwrap();
    let storage_a = open_storage(dir_a.path());
    let storage_b = open_storage(dir_b.path());

    // Write 3 entries and force-trim before seq 3 before starting the mesh publisher,
    // so initial `mesh:pub_seq = 0` sits behind `log_horizon = 2`.
    for i in 1..=3u64 {
        storage_a
            .put(
                "gap",
                format!("k{i}").as_bytes(),
                format!("v{i}").as_bytes(),
                Ack::Flush,
                ExpectedVersion::Any,
            )
            .unwrap();
    }
    storage_a.safe_trim_log_before(3, true).unwrap();

    let port_a = free_tcp_port();
    let port_b = free_tcp_port();
    let cluster = format!("membus/test_wake_gap_{port_a}");

    let node_a = MeshNode::start(
        MeshConfig {
            node_id: "node-a".to_owned(),
            cluster_prefix: cluster.clone(),
            listen_endpoints: vec![format!("tcp/127.0.0.1:{port_a}")],
            connect_endpoints: vec![format!("tcp/127.0.0.1:{port_b}")],
            publish_poll_interval_ms: 5_000,
            ..Default::default()
        },
        Arc::clone(&storage_a) as Arc<dyn StorageEngine>,
        None,
    )
    .await
    .unwrap();

    // Startup drain must recover past the trimmed gap immediately without waiting 5s.
    let start = Instant::now();
    while node_a.published_seq() < 3 && start.elapsed() < Duration::from_secs(1) {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(node_a.published_seq(), 3);

    let node_b = MeshNode::start(
        MeshConfig {
            node_id: "node-b".to_owned(),
            cluster_prefix: cluster,
            listen_endpoints: vec![format!("tcp/127.0.0.1:{port_b}")],
            connect_endpoints: vec![format!("tcp/127.0.0.1:{port_a}")],
            publish_poll_interval_ms: 5_000,
            ..Default::default()
        },
        Arc::clone(&storage_b) as Arc<dyn StorageEngine>,
        None,
    )
    .await
    .unwrap();
    wait_for_peering(&node_a, &node_b, "gap").await;

    // Catch up from the trimmed horizon (seq 2 -> gets seq 3), establishing contiguous watermark 3.
    let stats = node_b.catchup_from_peer("node-a", Some(2)).await.unwrap();
    assert_eq!(stats.deltas_applied, 1);
    assert_eq!(
        node_b
            .peer_watermark("node-a")
            .unwrap()
            .unwrap()
            .last_origin_seq,
        3
    );

    // Subsequent live writes wake immediately and advance contiguous peer watermark to 5.
    storage_a
        .put("gap", b"k4", b"v4", Ack::Fast, ExpectedVersion::Any)
        .unwrap();
    storage_a
        .put("gap", b"k5", b"v5", Ack::Fast, ExpectedVersion::Any)
        .unwrap();
    wait_for_peer_watermark(&node_b, "node-a", 5, Duration::from_secs(1)).await;
    assert_eq!(storage_b.get("gap", b"k4").unwrap().unwrap().value, b"v4");
    assert_eq!(storage_b.get("gap", b"k5").unwrap().unwrap().value, b"v5");
    assert_eq!(node_a.published_seq(), 5);
    assert_eq!(node_a.publisher_wake_stats().poll_wakes, 0);

    node_a.shutdown().await.unwrap();
    node_b.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fallback_poll_serves_engine_without_push_notifications() {
    let dir_a = TempDir::new().unwrap();
    let dir_b = TempDir::new().unwrap();
    let inner_a = open_storage(dir_a.path());
    let storage_a: Arc<dyn StorageEngine> = Arc::new(PollOnlyStorage {
        inner: Arc::clone(&inner_a),
    });
    let storage_b = open_storage(dir_b.path());

    let port_a = free_tcp_port();
    let port_b = free_tcp_port();
    let cluster = format!("membus/test_wake_poll_fallback_{port_a}");

    let node_a = MeshNode::start(
        MeshConfig {
            node_id: "node-a".to_owned(),
            cluster_prefix: cluster.clone(),
            listen_endpoints: vec![format!("tcp/127.0.0.1:{port_a}")],
            connect_endpoints: vec![format!("tcp/127.0.0.1:{port_b}")],
            publish_poll_interval_ms: 20,
            ..Default::default()
        },
        storage_a,
        None,
    )
    .await
    .unwrap();

    let node_b = MeshNode::start(
        MeshConfig {
            node_id: "node-b".to_owned(),
            cluster_prefix: cluster,
            listen_endpoints: vec![format!("tcp/127.0.0.1:{port_b}")],
            connect_endpoints: vec![format!("tcp/127.0.0.1:{port_a}")],
            publish_poll_interval_ms: 20,
            ..Default::default()
        },
        Arc::clone(&storage_b) as Arc<dyn StorageEngine>,
        None,
    )
    .await
    .unwrap();

    wait_for_peering(&node_a, &node_b, "fallback").await;

    inner_a
        .put(
            "fallback",
            b"k1",
            b"via-poll",
            Ack::Fast,
            ExpectedVersion::Any,
        )
        .unwrap();
    wait_for_key(
        storage_b.as_ref(),
        "fallback",
        b"k1",
        b"via-poll",
        Duration::from_secs(1),
    )
    .await;

    let stats = node_a.publisher_wake_stats();
    assert_eq!(stats.notified_wakes, 0);
    assert!(stats.poll_wakes >= 1);

    node_a.shutdown().await.unwrap();
    node_b.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shutdown_interrupts_notification_wait_promptly() {
    let dir = TempDir::new().unwrap();
    let storage = open_storage(dir.path());
    let port = free_tcp_port();

    let node = MeshNode::start(
        MeshConfig {
            node_id: "node-solo".to_owned(),
            cluster_prefix: format!("membus/test_wake_shutdown_{port}"),
            listen_endpoints: vec![format!("tcp/127.0.0.1:{port}")],
            publish_poll_interval_ms: 60_000,
            ..Default::default()
        },
        storage as Arc<dyn StorageEngine>,
        None,
    )
    .await
    .unwrap();

    tokio::time::sleep(Duration::from_millis(50)).await;
    let start = Instant::now();
    node.shutdown().await.unwrap();
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "shutdown should interrupt long poll/notification wait promptly, took {:?}",
        start.elapsed()
    );
}

struct PausedSignalPublisher {
    entered: mpsc::Sender<u64>,
    resume: Mutex<mpsc::Receiver<()>>,
}

impl SignalPublisher for PausedSignalPublisher {
    fn publish_ordered(&self, events: &[SignalEvent]) {
        if events.first().is_some_and(|ev| ev.key == b"first") {
            let _ = self.entered.send(events[0].seq);
            let _ = self
                .resume
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(10));
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_settlement_wakes_immediately_when_contiguous_visibility_advances() {
    let dir_a = TempDir::new().unwrap();
    let dir_b = TempDir::new().unwrap();
    let (entered_tx, entered_rx) = mpsc::channel();
    let (resume_tx, resume_rx) = mpsc::channel();
    let paused_pub = Arc::new(PausedSignalPublisher {
        entered: entered_tx,
        resume: Mutex::new(resume_rx),
    });
    let storage_a = Arc::new(
        RocksDbStorage::open(
            dir_a.path(),
            StorageConfig {
                bg_sync_interval: None,
                ..Default::default()
            },
            paused_pub,
        )
        .unwrap(),
    );
    let storage_b = open_storage(dir_b.path());

    let port_a = free_tcp_port();
    let port_b = free_tcp_port();
    let cluster = format!("membus/test_wake_concurrent_{port_a}");

    let node_a = MeshNode::start(
        MeshConfig {
            node_id: "node-a".to_owned(),
            cluster_prefix: cluster.clone(),
            listen_endpoints: vec![format!("tcp/127.0.0.1:{port_a}")],
            connect_endpoints: vec![format!("tcp/127.0.0.1:{port_b}")],
            publish_poll_interval_ms: 5_000,
            ..Default::default()
        },
        Arc::clone(&storage_a) as Arc<dyn StorageEngine>,
        None,
    )
    .await
    .unwrap();

    let node_b = MeshNode::start(
        MeshConfig {
            node_id: "node-b".to_owned(),
            cluster_prefix: cluster,
            listen_endpoints: vec![format!("tcp/127.0.0.1:{port_b}")],
            connect_endpoints: vec![format!("tcp/127.0.0.1:{port_a}")],
            publish_poll_interval_ms: 5_000,
            ..Default::default()
        },
        Arc::clone(&storage_b) as Arc<dyn StorageEngine>,
        None,
    )
    .await
    .unwrap();

    wait_for_peering(&node_a, &node_b, "conc").await;

    // Writer 1 commits `first` and pauses inside its SignalPublisher callback after
    // `published_seq` becomes 1.
    let st1 = Arc::clone(&storage_a);
    let t1 = thread::spawn(move || {
        st1.put("conc", b"first", b"v1", Ack::Fast, ExpectedVersion::Any)
            .unwrap();
    });
    let first_seq = entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(first_seq, 1);

    // Even while `SignalPublisher` is paused on seq 1, mesh publisher already woke and
    // replicated `first` without waiting for the 5s poll timer.
    wait_for_key(
        storage_b.as_ref(),
        "conc",
        b"first",
        b"v1",
        Duration::from_secs(1),
    )
    .await;

    // Commit `second` and `third` while drain is held by `first`.
    storage_a
        .put("conc", b"second", b"v2", Ack::Fast, ExpectedVersion::Any)
        .unwrap();
    storage_a
        .put("conc", b"third", b"v3", Ack::Fast, ExpectedVersion::Any)
        .unwrap();
    assert_eq!(storage_a.latest_seq(), 1);

    // Resume `first`: sequencer drains 2 and 3 contiguously and wakes mesh publisher.
    resume_tx.send(()).unwrap();
    t1.join().unwrap();
    assert_eq!(storage_a.latest_seq(), 3);

    wait_for_peer_watermark(&node_b, "node-a", 3, Duration::from_secs(1)).await;
    assert_eq!(
        storage_b.get("conc", b"second").unwrap().unwrap().value,
        b"v2"
    );
    assert_eq!(
        storage_b.get("conc", b"third").unwrap().unwrap().value,
        b"v3"
    );
    assert_eq!(node_a.publisher_wake_stats().poll_wakes, 0);

    node_a.shutdown().await.unwrap();
    node_b.shutdown().await.unwrap();
}
