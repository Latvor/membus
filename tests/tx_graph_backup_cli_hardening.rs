use std::net::SocketAddr;
use std::sync::Arc;

use base64::Engine as _;
use membus::backup::{export_incremental_delta, BACKUP_META_KEY_LAST_SEQ};
use membus::cli::parse_args;
use membus::{
    Ack, AtomicKvOp, BfsOptions, ExpectedVersion, GraphDirection, GraphEdgeEntry, IndexMutations,
    MembusError, MembusServer, MutationOp, NeighborQueryOptions, NoopPublisher, OrderedIndexEntry,
    OrderedQueryOptions, ReplicatedDelta, ReplicationStamp, RocksDbStorage, ServerConfig,
    SignalBroker, SignalConfig, SignalRing, StorageConfig, StorageEngine,
};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

fn open_test_storage(dir: &TempDir) -> Arc<RocksDbStorage> {
    let cfg = StorageConfig {
        bg_sync_interval: None,
        ..Default::default()
    };
    Arc::new(RocksDbStorage::open(dir.path(), cfg, Arc::new(NoopPublisher)).expect("open storage"))
}

async fn http_post_json(addr: SocketAddr, path: &str, body: &serde_json::Value) -> (u16, String) {
    let payload = serde_json::to_vec(body).unwrap();
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        payload.len()
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    stream.write_all(&payload).await.unwrap();
    stream.flush().await.unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let text = String::from_utf8(raw).unwrap();
    let (head, body_part) = text.split_once("\r\n\r\n").unwrap();
    let status: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    (status, body_part.to_owned())
}

#[test]
fn atomic_kv_preserves_graph_and_ordered_indexes_locally_and_on_replica() {
    let dir_primary = TempDir::new().unwrap();
    let dir_replica = TempDir::new().unwrap();
    let primary = open_test_storage(&dir_primary);
    let replica = open_test_storage(&dir_replica);

    let indexes = IndexMutations {
        ordered: vec![OrderedIndexEntry {
            index_id: "by_rank".to_owned(),
            sort_key: b"0001".to_vec(),
            summary: b"s1".to_vec(),
        }],
        edges: vec![GraphEdgeEntry {
            index_id: "deps".to_owned(),
            src_id: b"node-a".to_vec(),
            rel_label: b"uses".to_vec(),
            dst_id: b"node-b".to_vec(),
            meta: b"m1".to_vec(),
        }],
    };

    let put_res = primary
        .put_indexed(
            "ns",
            b"node-a",
            b"v1",
            Ack::Flush,
            ExpectedVersion::Any,
            Some(&indexes),
            None,
        )
        .expect("indexed put");

    // Replicate the initial indexed put onto the replica.
    let initial_page = primary.scan_deltas_after(0, 16).unwrap();
    let init_m = &initial_page.entries[0].mutations[0];
    let init_delta = ReplicatedDelta {
        stamp: ReplicationStamp {
            timestamp_ms: initial_page.entries[0].ts_ms,
            origin_node_id: "primary".to_owned(),
            origin_seq: initial_page.entries[0].seq,
            value_sha256: Sha256::digest(b"v1").into(),
        },
        namespace: init_m.namespace.clone(),
        key: init_m.key.clone(),
        op: init_m.op.clone(),
        preserve_indexes: init_m.preserve_indexes,
        indexes: init_m.indexes.clone(),
        search_op: init_m.search_op.clone(),
        idempotency_receipt: None,
    };
    assert!(
        replica
            .apply_replicated_delta("replica", &init_delta, Ack::Flush)
            .unwrap()
            .applied
    );

    // Perform an atomic KV swap on the same indexed key.
    let (swap, replayed) = primary
        .atomic_kv(
            "ns",
            b"node-a",
            &AtomicKvOp::Swap {
                value: b"v2".to_vec(),
            },
            Ack::Flush,
            None,
        )
        .expect("atomic swap");
    assert!(!replayed);
    assert!(swap.swapped);
    assert_eq!(swap.actual.as_deref(), Some(b"v1".as_slice()));
    assert_eq!(swap.value.as_deref(), Some(b"v2".as_slice()));

    // Local graph and ordered index postings MUST remain intact after atomic swap.
    let snap = primary.open_snapshot().unwrap();
    let neighbors = primary
        .query_neighbors(
            &snap,
            "ns",
            "deps",
            b"node-a",
            &NeighborQueryOptions::default(),
        )
        .unwrap();
    assert_eq!(neighbors.edges.len(), 1);
    assert_eq!(neighbors.edges[0].dst_id, b"node-b");

    let ord = primary
        .query_ordered_index(&snap, "ns", "by_rank", &OrderedQueryOptions::default())
        .unwrap();
    assert_eq!(ord.entries.len(), 1);
    assert_eq!(ord.entries[0].primary_key, b"node-a");

    // Replicate the atomic swap delta onto the replica and verify replica keeps indexes too.
    let swap_page = primary.scan_deltas_after(put_res.seq, 16).unwrap();
    assert_eq!(swap_page.entries.len(), 1);
    let swap_m = &swap_page.entries[0].mutations[0];
    assert!(swap_m.preserve_indexes);
    let swap_delta = ReplicatedDelta {
        stamp: ReplicationStamp {
            timestamp_ms: swap_page.entries[0].ts_ms.saturating_add(1),
            origin_node_id: "primary".to_owned(),
            origin_seq: swap_page.entries[0].seq,
            value_sha256: Sha256::digest(b"v2").into(),
        },
        namespace: swap_m.namespace.clone(),
        key: swap_m.key.clone(),
        op: MutationOp::Put {
            value: b"v2".to_vec(),
        },
        preserve_indexes: swap_m.preserve_indexes,
        indexes: swap_m.indexes.clone(),
        search_op: swap_m.search_op.clone(),
        idempotency_receipt: None,
    };
    assert!(
        replica
            .apply_replicated_delta("replica", &swap_delta, Ack::Flush)
            .unwrap()
            .applied
    );

    let rep_snap = replica.open_snapshot().unwrap();
    let rep_rec = replica.get("ns", b"node-a").unwrap().unwrap();
    assert_eq!(rep_rec.value, b"v2");
    let rep_neighbors = replica
        .query_neighbors(
            &rep_snap,
            "ns",
            "deps",
            b"node-a",
            &NeighborQueryOptions::default(),
        )
        .unwrap();
    assert_eq!(rep_neighbors.edges.len(), 1);
    assert_eq!(rep_neighbors.edges[0].dst_id, b"node-b");
    let rep_ord = replica
        .query_ordered_index(&rep_snap, "ns", "by_rank", &OrderedQueryOptions::default())
        .unwrap();
    assert_eq!(rep_ord.entries.len(), 1);
}

#[test]
fn local_put_clears_superseded_mesh_tombstone() {
    let dir = TempDir::new().unwrap();
    let storage = open_test_storage(&dir);

    for i in 0..5u32 {
        let key = format!("churn/{i}");
        storage
            .put(
                "ns",
                key.as_bytes(),
                b"v1",
                Ack::Flush,
                ExpectedVersion::Any,
            )
            .unwrap();
        storage
            .remove("ns", key.as_bytes(), Ack::Flush, ExpectedVersion::Any)
            .unwrap();
        // Re-creating the key locally must clear the superseded mesh:tomb:<enc_key> row.
        storage
            .put(
                "ns",
                key.as_bytes(),
                b"v2",
                Ack::Flush,
                ExpectedVersion::Any,
            )
            .unwrap();
    }

    // Verify zero mesh:tomb: entries remain in CF_META after all removed keys were re-put.
    let tombs = storage.meta_scan_prefix(b"mesh:tomb:").unwrap();
    assert!(
        tombs.is_empty(),
        "expected superseded local mesh tombstones to be cleared on Put, found {}",
        tombs.len()
    );
}

#[test]
fn bfs_both_deduplicates_logical_edges() {
    let dir = TempDir::new().unwrap();
    let storage = open_test_storage(&dir);

    for (src, dst) in [(b"a", b"b"), (b"b", b"c"), (b"c", b"a")] {
        let idx = IndexMutations {
            ordered: vec![],
            edges: vec![GraphEdgeEntry {
                index_id: "g".to_owned(),
                src_id: src.to_vec(),
                rel_label: b"link".to_vec(),
                dst_id: dst.to_vec(),
                meta: vec![],
            }],
        };
        storage
            .put_indexed(
                "ns",
                src,
                b"1",
                Ack::Flush,
                ExpectedVersion::Any,
                Some(&idx),
                None,
            )
            .unwrap();
    }

    let snap = storage.open_snapshot().unwrap();
    let bfs_out = storage
        .bfs_traverse(
            &snap,
            "ns",
            "g",
            b"a",
            &BfsOptions {
                direction: GraphDirection::Out,
                rel_filter: None,
                max_hops: 3,
                max_nodes: 32,
                max_bytes: None,
            },
        )
        .unwrap();
    assert_eq!(bfs_out.traversed_edges.len(), 3);

    let bfs_both = storage
        .bfs_traverse(
            &snap,
            "ns",
            "g",
            b"a",
            &BfsOptions {
                direction: GraphDirection::Both,
                rel_filter: None,
                max_hops: 3,
                max_nodes: 32,
                max_bytes: None,
            },
        )
        .unwrap();
    assert_eq!(
        bfs_both.traversed_edges.len(),
        3,
        "Direction::Both must list each logical edge once, not twice"
    );
    assert_eq!(bfs_both.visited_nodes.len(), 3);
}

#[test]
fn export_incremental_delta_rejects_future_since_seq_without_advancing_watermark() {
    let dir = TempDir::new().unwrap();
    let out_dir = TempDir::new().unwrap();
    let storage = open_test_storage(&dir);

    let c1 = storage
        .put("ns", b"k1", b"v1", Ack::Flush, ExpectedVersion::Any)
        .unwrap();
    let delta_path = out_dir.path().join("future.json");
    let err = export_incremental_delta(storage.as_ref(), c1.seq + 50, &delta_path)
        .expect_err("since_seq > published_seq must fail closed");
    assert!(matches!(err, MembusError::InvalidArgument(_)));
    assert!(!delta_path.exists());
    assert!(
        storage
            .meta_get(BACKUP_META_KEY_LAST_SEQ)
            .unwrap()
            .is_none(),
        "backup:last_seq watermark must remain unset after rejected export"
    );
}

#[test]
fn cli_serve_validates_mesh_flags_and_node_identity() {
    // Mesh listener without --mesh-node-id must fail closed.
    let err = parse_args([
        "serve",
        "--data-dir",
        "tmp",
        "--http-listen",
        "127.0.0.1:0",
        "--mesh-listen",
        "tcp/127.0.0.1:7447",
    ])
    .expect_err("mesh-listen without mesh-node-id must be rejected");
    assert!(matches!(err, MembusError::InvalidArgument(_)));

    // Divergent --node-id and --mesh-node-id must fail closed.
    let err = parse_args([
        "serve",
        "--data-dir",
        "tmp",
        "--http-listen",
        "127.0.0.1:0",
        "--node-id",
        "node-a",
        "--mesh-node-id",
        "node-b",
    ])
    .expect_err("divergent node-id and mesh-node-id must be rejected");
    assert!(matches!(err, MembusError::InvalidArgument(_)));

    // Matching --node-id and --mesh-node-id is accepted.
    parse_args([
        "serve",
        "--data-dir",
        "tmp",
        "--http-listen",
        "127.0.0.1:0",
        "--node-id",
        "node-a",
        "--mesh-node-id",
        "node-a",
        "--mesh-listen",
        "tcp/127.0.0.1:7447",
    ])
    .expect("matching node-id and mesh-node-id should succeed");
}

#[tokio::test]
async fn http_neighbors_honors_max_bytes_and_pages_to_completion() {
    let dir = TempDir::new().unwrap();
    let storage = open_test_storage(&dir);
    let edges: Vec<GraphEdgeEntry> = (0..6)
        .map(|i| GraphEdgeEntry {
            index_id: "deps".to_owned(),
            src_id: b"hub".to_vec(),
            rel_label: b"links".to_vec(),
            dst_id: format!("dst-{i:02}").into_bytes(),
            meta: vec![b'x'; 200],
        })
        .collect();
    storage
        .put_indexed(
            "ns",
            b"hub",
            b"val",
            Ack::Flush,
            ExpectedVersion::Any,
            Some(&IndexMutations {
                ordered: vec![],
                edges,
            }),
            None,
        )
        .unwrap();

    let ring = Arc::new(SignalRing::new(SignalConfig::default()));
    let broker = Arc::new(SignalBroker::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        ring,
        SignalConfig::default(),
    ));
    let server = MembusServer::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        broker,
        ServerConfig::default(),
    );
    let handle = server
        .bind_http("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let addr = match handle.endpoint() {
        membus::Endpoint::Http(a) => *a,
        other => panic!("unexpected endpoint: {other:?}"),
    };

    // max_bytes = 0 must fail with 400 invalid_argument.
    let (status, _) = http_post_json(
        addr,
        "/v2/index/graph/neighbors",
        &serde_json::json!({
            "namespace": "ns",
            "index_id": "deps",
            "node_id_utf8": "hub",
            "direction": "Out",
            "limit": 64,
            "max_bytes": 0
        }),
    )
    .await;
    assert_eq!(status, 400);

    // Small max_bytes forces multi-page traversal that recovers all 6 edges.
    let mut collected = Vec::new();
    let mut after_cursor_b64: Option<String> = None;
    let mut pages = 0usize;
    loop {
        let mut body = serde_json::json!({
            "namespace": "ns",
            "index_id": "deps",
            "node_id_utf8": "hub",
            "direction": "Out",
            "limit": 64,
            "max_bytes": 500
        });
        if let Some(cur) = &after_cursor_b64 {
            body["after_cursor_b64"] = serde_json::json!(cur);
        }
        let (status, raw_body) = http_post_json(addr, "/v2/index/graph/neighbors", &body).await;
        assert_eq!(status, 200, "unexpected body: {raw_body}");
        let page: serde_json::Value = serde_json::from_str(&raw_body).unwrap();
        pages += 1;
        for edge in page["edges"].as_array().unwrap() {
            let dst: Vec<u8> = edge["dst_id"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_u64().unwrap() as u8)
                .collect();
            collected.push(String::from_utf8(dst).unwrap());
        }
        if !page["truncated"].as_bool().unwrap() {
            break;
        }
        let next_bytes: Vec<u8> = page["next_cursor"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_u64().unwrap() as u8)
            .collect();
        after_cursor_b64 = Some(base64::engine::general_purpose::STANDARD.encode(next_bytes));
        assert!(pages < 20, "pagination failed to converge");
    }
    assert!(
        pages > 1,
        "expected max_bytes=500 to split into multiple pages"
    );
    assert_eq!(collected.len(), 6);

    handle.shutdown().await;
}

#[tokio::test]
async fn graph_read_routes_refuse_readable_locators_and_report_direction_completeness() {
    use base64::Engine as _;

    let dir = TempDir::new().unwrap();
    let storage = open_test_storage(&dir);

    // Seed 2 Out edges and 2 In edges around "center", plus a literal edge under raw bytes
    // "graph:ns:literal" so we verify *_b64 preserves opaque literal-byte lookup.
    let edges = vec![
        GraphEdgeEntry {
            index_id: "deps".to_owned(),
            src_id: b"center".to_vec(),
            rel_label: b"calls".to_vec(),
            dst_id: b"out_1".to_vec(),
            meta: b"m".to_vec(),
        },
        GraphEdgeEntry {
            index_id: "deps".to_owned(),
            src_id: b"center".to_vec(),
            rel_label: b"calls".to_vec(),
            dst_id: b"out_2".to_vec(),
            meta: b"m".to_vec(),
        },
        GraphEdgeEntry {
            index_id: "deps".to_owned(),
            src_id: b"in_1".to_vec(),
            rel_label: b"depends_on".to_vec(),
            dst_id: b"center".to_vec(),
            meta: b"m".to_vec(),
        },
        GraphEdgeEntry {
            index_id: "deps".to_owned(),
            src_id: b"in_2".to_vec(),
            rel_label: b"depends_on".to_vec(),
            dst_id: b"center".to_vec(),
            meta: b"m".to_vec(),
        },
        GraphEdgeEntry {
            index_id: "deps".to_owned(),
            src_id: b"graph:ns:literal".to_vec(),
            rel_label: b"uses".to_vec(),
            dst_id: b"target".to_vec(),
            meta: b"m".to_vec(),
        },
    ];
    storage
        .put_indexed(
            "ns",
            b"owner",
            b"v",
            Ack::Flush,
            ExpectedVersion::Any,
            Some(&IndexMutations {
                ordered: vec![],
                edges,
            }),
            None,
        )
        .unwrap();

    let ring = Arc::new(SignalRing::new(SignalConfig::default()));
    let broker = Arc::new(SignalBroker::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        ring,
        SignalConfig::default(),
    ));
    let server = MembusServer::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        broker,
        ServerConfig::default(),
    );
    let handle = server
        .bind_http("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let addr = match handle.endpoint() {
        membus::Endpoint::Http(a) => *a,
        other => panic!("unexpected endpoint: {other:?}"),
    };

    let readable = "graph:repo-a:mod-b";
    for (route, payload, field) in [
        (
            "/v2/index/graph/neighbors",
            serde_json::json!({
                "namespace": "ns",
                "index_id": "deps",
                "node_id_utf8": readable,
                "direction": "Both",
                "limit": 10
            }),
            "node_id_utf8",
        ),
        (
            "/v2/index/graph/postings",
            serde_json::json!({
                "namespace": "ns",
                "index_id": "deps",
                "node_id_utf8": readable,
                "direction": "Both",
                "limit": 10
            }),
            "node_id_utf8",
        ),
        (
            "/v2/index/graph/bfs",
            serde_json::json!({
                "namespace": "ns",
                "index_id": "deps",
                "seed_node_utf8": readable,
                "direction": "Both"
            }),
            "seed_node_utf8",
        ),
        (
            "/v2/index/graph/batch-neighbors",
            serde_json::json!({
                "namespace": "ns",
                "index_id": "deps",
                "frontier": [{"utf8": readable}],
                "direction": "Both",
                "limit": 10
            }),
            "frontier[].utf8",
        ),
    ] {
        let (status, raw) = http_post_json(addr, route, &payload).await;
        assert_eq!(status, 400, "{route} should refuse readable locator: {raw}");
        let body: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(body["error"], "invalid_argument", "{route}: {body}");
        assert_eq!(body["detail"]["unsupported_locator"], readable);
        assert_eq!(body["detail"]["locator_scheme"], "graph");
        assert_eq!(body["detail"]["field"], field);
    }

    // Passing literal bytes starting with "graph:" via *_b64 remains accepted.
    let literal_b64 = base64::engine::general_purpose::STANDARD.encode(b"graph:ns:literal");
    let (status, raw) = http_post_json(
        addr,
        "/v2/index/graph/neighbors",
        &serde_json::json!({
            "namespace": "ns",
            "index_id": "deps",
            "node_id_b64": literal_b64,
            "direction": "Out",
            "limit": 10
        }),
    )
    .await;
    assert_eq!(status, 200, "b64 literal should succeed: {raw}");
    let literal_page: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(literal_page["edges"].as_array().unwrap().len(), 1);
    assert_eq!(
        literal_page["completed_directions"],
        serde_json::json!(["Out"])
    );
    assert_eq!(literal_page["incomplete_directions"], serde_json::json!([]));

    // Both-direction pagination: page 1 (limit=1) stops in Out -> neither Out nor In is complete.
    let (status, raw) = http_post_json(
        addr,
        "/v2/index/graph/neighbors",
        &serde_json::json!({
            "namespace": "ns",
            "index_id": "deps",
            "node_id_utf8": "center",
            "direction": "Both",
            "limit": 1
        }),
    )
    .await;
    assert_eq!(status, 200, "{raw}");
    let p1: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(p1["truncated"], true);
    assert_eq!(p1["direction"], "Both");
    assert_eq!(p1["completed_directions"], serde_json::json!([]));
    assert_eq!(
        p1["incomplete_directions"],
        serde_json::json!(["Out", "In"])
    );
    let c1 = p1["next_cursor_b64"]
        .as_str()
        .expect("next_cursor_b64")
        .to_owned();

    // Page 2 (limit=2) finishes Out (out_2) and reads first In (in_1), truncating inside In:
    // Out is now complete while In remains incomplete.
    let (status, raw) = http_post_json(
        addr,
        "/v2/index/graph/neighbors",
        &serde_json::json!({
            "namespace": "ns",
            "index_id": "deps",
            "node_id_utf8": "center",
            "direction": "Both",
            "after_cursor_b64": c1,
            "limit": 2
        }),
    )
    .await;
    assert_eq!(status, 200, "{raw}");
    let p2: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(p2["truncated"], true);
    assert_eq!(p2["completed_directions"], serde_json::json!(["Out"]));
    assert_eq!(p2["incomplete_directions"], serde_json::json!(["In"]));
    let c2 = p2["next_cursor_b64"]
        .as_str()
        .expect("next_cursor_b64")
        .to_owned();

    // Page 3 finishes remaining In edge -> truncated=false, both directions complete.
    let (status, raw) = http_post_json(
        addr,
        "/v2/index/graph/neighbors",
        &serde_json::json!({
            "namespace": "ns",
            "index_id": "deps",
            "node_id_utf8": "center",
            "direction": "Both",
            "after_cursor_b64": c2,
            "limit": 10
        }),
    )
    .await;
    assert_eq!(status, 200, "{raw}");
    let p3: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(p3["truncated"], false);
    assert_eq!(p3["completed_directions"], serde_json::json!(["Out", "In"]));
    assert_eq!(p3["incomplete_directions"], serde_json::json!([]));
    assert!(p3["next_cursor_b64"].is_null());

    handle.shutdown().await;
}
