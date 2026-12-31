use std::net::SocketAddr;
use std::path::Path;
use std::process::Command as ProcessCommand;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Barrier, Mutex};
use std::thread;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Empty, Full};
use hyper::header::CONTENT_TYPE;
use hyper::{Method, Request, StatusCode};
use hyper_util::rt::TokioIo;
use membus::catalog::CollectionCatalog;
use membus::cli::{parse_args, shutdown_resident, Command};
use membus::index::{BfsOptions, NeighborQueryOptions, OrderedQueryOptions};
use membus::mesh::{validate_mesh_listen_endpoints, MeshConfig, MeshNode};
use membus::transport::tls::build_tls_connector;
use membus::{
    validate_listener_bind_security, Ack, AclGrant, AuthConfig, BfsResult, Client, CommitResult,
    DeltaLogPage, Endpoint, ExpectedVersion, IndexMutations, IndexedMutation, LogScanPage,
    LogWatermark, MembusError, MembusServer, MetaCasGuard, NeighborPage, NoopPublisher,
    OrderedIndexPage, OwnedSnapshot, Permission, Principal, ReplicatedApplyResult, ReplicatedDelta,
    ReplicationStamp, RocksDbStorage, ScanOptions, ScanPage, SearchConfig, SearchDocument,
    SearchEngine, SearchLogOp, SearchLogPage, SearchMode, SearchQuery, SearchVisibility,
    ServerConfig, SignalBroker, SignalConfig, SignalPublisher, SignalRing, StorageConfig,
    StorageEngine, StoredRecord, TlsClientConfig, TlsServerConfig, TokenBinding, VersionGuard,
    WalBatch, WriteMutation,
};
use rcgen::{
    BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tokio::net::TcpStream;

fn open_test_stack(
    dir: &TempDir,
    storage_cfg: StorageConfig,
    server_cfg: ServerConfig,
) -> (Arc<RocksDbStorage>, Arc<SearchEngine>, MembusServer) {
    let signal_cfg = SignalConfig::default();
    let ring = Arc::new(SignalRing::new(signal_cfg));
    let storage = Arc::new(
        RocksDbStorage::open(
            dir.path(),
            storage_cfg,
            Arc::clone(&ring) as Arc<dyn SignalPublisher>,
        )
        .expect("open storage"),
    );
    let broker = Arc::new(SignalBroker::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        ring,
        signal_cfg,
    ));
    let search = Arc::new(
        SearchEngine::open(
            dir.path(),
            Arc::clone(&storage) as Arc<dyn StorageEngine>,
            SearchConfig {
                commit_interval_ms: 60_000,
                ..SearchConfig::default()
            },
        )
        .expect("open search"),
    );
    let server = MembusServer::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        broker,
        server_cfg,
    )
    .with_search(Arc::clone(&search));
    (storage, search, server)
}

async fn http1_call_with_headers(
    addr: SocketAddr,
    method: Method,
    path: &str,
    body: Option<serde_json::Value>,
) -> (StatusCode, hyper::HeaderMap, Bytes) {
    http1_call(addr, method, path, body, None).await
}

#[tokio::test]
async fn graph_posting_pages_carry_scope_budget_and_guarded_head_evidence() {
    use membus::{GraphDirection, GraphEdgeEntry, MutationOp, OrderedIndexEntry};
    use serde_json::{json, Value};

    let dir = TempDir::new().expect("tempdir");
    let (storage, _search, server) =
        open_test_stack(&dir, StorageConfig::default(), ServerConfig::default());
    let handle = server
        .bind_http("127.0.0.1:0".parse().unwrap())
        .await
        .expect("bind HTTP");
    let Endpoint::Http(addr) = *handle.endpoint() else {
        panic!("expected HTTP");
    };
    let post = |path, body| http1_call(addr, Method::POST, path, Some(body), None);
    let put = |key: &[u8], bucket: &[u8], rank, value: &[u8]| IndexedMutation {
        mutation: WriteMutation {
            namespace: "catalog".to_owned(),
            key: key.to_vec(),
            op: MutationOp::Put {
                value: value.to_vec(),
            },
        },
        indexes: Some(IndexMutations {
            ordered: vec![OrderedIndexEntry {
                index_id: "consolidation".to_owned(),
                sort_key: vec![rank],
                summary: Vec::new(),
            }],
            edges: vec![GraphEdgeEntry {
                index_id: "edition-a".to_owned(),
                src_id: b"document".to_vec(),
                rel_label: b"footprint".to_vec(),
                dst_id: bucket.to_vec(),
                meta: b"m".to_vec(),
            }],
        }),
        search_op: None,
    };
    let guard = |key: &[u8], expected| VersionGuard {
        namespace: "catalog".to_owned(),
        key: key.to_vec(),
        expected,
    };
    let (status, _, _) = post("/v2/tx", json!({
        "ack": Ack::Flush,
        "guards": [guard(b"head-a", ExpectedVersion::Absent), guard(b"head-b", ExpectedVersion::Absent)],
        "mutations": [
            put(b"head-a", b"shared", 5, b"first"),
            put(b"head-b", b"shared", 2, b"second")
        ]
    })).await;
    assert_eq!(status, StatusCode::OK);
    let path = "/v2/index/graph/postings";
    // One posting is 8 + 9 + 6 + 6 + 1 bytes. The byte budget, independently of
    // the row limit, gives two pages and preserves the distinct owners.
    let request = json!({
        "namespace": "catalog",
        "index_id": "edition-a",
        "node_id_utf8": "shared",
        "rel_filter_utf8": "footprint",
        "direction": "In",
        "limit": 10,
        "max_bytes": 30
    });
    let (status, _, data) = post(path, request.clone()).await;
    assert_eq!(status, StatusCode::OK);
    let first: Value = serde_json::from_slice(&data).unwrap();
    assert_eq!(first["scope"]["namespace"], "catalog");
    assert_eq!(first["scope"]["index_id"], "edition-a");
    assert_eq!(first["scope"]["direction"], "In");
    assert_eq!(first["limit"], 10);
    assert_eq!(first["max_bytes"], 30);
    assert_eq!(first["posting_bytes"], 30);
    assert_eq!(first["truncated"], true);
    assert_eq!(first["completed_directions"], json!([]));
    assert_eq!(first["incomplete_directions"], json!(["In"]));
    assert_eq!(first["postings"][0]["owner_key"], json!(b"head-a"));
    assert_eq!(first["postings"][0]["edge"]["src_id"], json!(b"document"));
    assert_eq!(first["postings"][0]["edge"]["dst_id"], json!(b"shared"));
    let mut next = request.clone();
    next["after_cursor_b64"] = first["next_cursor_b64"].clone();
    let (status, _, data) = post(path, next.clone()).await;
    assert_eq!(status, StatusCode::OK);
    let second: Value = serde_json::from_slice(&data).unwrap();
    assert_eq!(second["storage_epoch"], first["storage_epoch"]);
    assert_eq!(second["rocksdb_seq"], first["rocksdb_seq"]);
    assert_eq!(second["postings"][0]["owner_key"], json!(b"head-b"));
    assert_eq!(second["truncated"], false);
    assert_eq!(second["completed_directions"], json!(["In"]));
    assert_eq!(second["incomplete_directions"], json!([]));
    assert!(second["next_cursor_b64"].is_null());

    for (field, value) in [
        ("namespace", "another"),
        ("index_id", "edition-b"),
        ("node_id_utf8", "different"),
        ("rel_filter_utf8", "other"),
        ("direction", "Both"),
    ] {
        let mut wrong = next.clone();
        wrong[field] = json!(value);
        assert_eq!(post(path, wrong).await.0, StatusCode::BAD_REQUEST);
    }
    let mut too_small = request.clone();
    too_small["max_bytes"] = json!(29);
    let (status, _, body) = post(path, too_small).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let refusal: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(refusal["error"], "size_budget_too_small");
    assert_eq!(refusal["detail"]["max_bytes"], 29);
    assert!(refusal["detail"]["required_bytes"].as_u64().unwrap() > 29);

    let head = storage.get("catalog", b"head-a").unwrap().unwrap();
    let updated = put(b"head-a", b"fresh", 1, b"changed");
    for (version, expected_status) in [
        (head.meta.version + 1, StatusCode::CONFLICT),
        (head.meta.version, StatusCode::OK),
    ] {
        let (status, _, _) = post(
            "/v2/tx",
            json!({
                "ack": Ack::Flush,
                "guards": [guard(b"head-a", ExpectedVersion::Version(version))],
                "mutations": [&updated]
            }),
        )
        .await;
        assert_eq!(status, expected_status);
        if status == StatusCode::CONFLICT {
            assert_eq!(post(path, next.clone()).await.0, StatusCode::OK);
            assert_eq!(
                storage.get("catalog", b"head-a").unwrap().unwrap().value,
                b"first"
            );
        }
    }
    assert_eq!(post(path, next).await.0, StatusCode::CONFLICT);
    let (_, _, data) = post(path, request.clone()).await;
    let old: Value = serde_json::from_slice(&data).unwrap();
    assert_eq!(old["postings"].as_array().unwrap().len(), 1);
    assert_eq!(old["postings"][0]["owner_key"], json!(b"head-b"));
    let mut forward = request.clone();
    forward["direction"] = json!("Out");
    forward["node_id_utf8"] = json!("document");
    forward["max_bytes"] = json!(128);
    let (_, _, data) = post(path, forward.clone()).await;
    let page: Value = serde_json::from_slice(&data).unwrap();
    assert_eq!(page["postings"][0]["edge"]["dst_id"], json!(b"fresh"));
    assert_eq!(
        page["postings"][0]["edge"]["direction"],
        json!(GraphDirection::Out)
    );
    assert_eq!(page["postings"][1]["owner_key"], json!(b"head-b"));

    let snap = storage.open_snapshot().expect("snapshot");
    let priorities = storage
        .query_ordered_index(
            &snap,
            "catalog",
            "consolidation",
            &OrderedQueryOptions::default(),
        )
        .expect("priority index");
    assert_eq!(priorities.entries.len(), 2);
    assert_eq!(priorities.entries[0].primary_key, b"head-a");
    assert_eq!(priorities.entries[1].primary_key, b"head-b");
    let current = storage
        .get_in_snapshot(&snap, "catalog", b"head-a")
        .unwrap()
        .unwrap();
    assert_eq!(current.value, b"changed");
    drop(snap);

    let removed = WriteMutation {
        namespace: "catalog".to_owned(),
        key: b"head-a".to_vec(),
        op: MutationOp::Remove,
    };
    let (status, _, _) = post(
        "/v2/tx",
        json!({
            "ack": Ack::Flush,
            "guards": [guard(b"head-a", ExpectedVersion::Version(current.meta.version))],
            "mutations": [IndexedMutation { mutation: removed, indexes: None, search_op: None }]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    forward["direction"] = json!("In");
    forward["node_id_utf8"] = json!("fresh");
    let (_, _, data) = post(path, forward).await;
    let deleted: Value = serde_json::from_slice(&data).unwrap();
    assert_eq!(deleted["postings"], json!([]));
    assert!(storage.get("catalog", b"head-a").unwrap().is_none());
    handle.shutdown().await;
}

async fn http1_call(
    addr: SocketAddr,
    method: Method,
    path: &str,
    body: Option<serde_json::Value>,
    idempotency_key: Option<&str>,
) -> (StatusCode, hyper::HeaderMap, Bytes) {
    http1_request(addr, method, path, body, idempotency_key, &[]).await
}

async fn http1_request(
    addr: SocketAddr,
    method: Method,
    path: &str,
    body: Option<serde_json::Value>,
    idempotency_key: Option<&str>,
    extra: &[(&str, &str)],
) -> (StatusCode, hyper::HeaderMap, Bytes) {
    let stream = TcpStream::connect(addr).await.expect("connect");
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .expect("http1 handshake");
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header("host", addr.to_string());
    for &(name, value) in extra {
        builder = builder.header(name, value);
    }
    if let Some(key) = idempotency_key {
        builder = builder.header("x-membus-idempotency-key", key);
    }
    let req = if let Some(val) = body {
        builder = builder.header(CONTENT_TYPE, "application/json");
        builder
            .body(Full::new(Bytes::from(val.to_string())).boxed())
            .expect("req")
    } else {
        builder
            .body(
                Empty::<Bytes>::new()
                    .map_err(|never| match never {})
                    .boxed(),
            )
            .expect("req")
    };
    let resp = sender.send_request(req).await.expect("send");
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = resp
        .into_body()
        .collect()
        .await
        .expect("collect")
        .to_bytes();
    (status, headers, bytes)
}

// ============================================================================
// 1. Post-Commit Secondary Search Ingestion Decoupling (HTTP + Binary RPC)
// ============================================================================

#[tokio::test]
async fn http_post_commit_search_ingest_failure_returns_ok_deferred_and_recovers_from_log() {
    let dir = TempDir::new().expect("tempdir");
    let (_storage, search, server) =
        open_test_stack(&dir, StorageConfig::default(), ServerConfig::default());

    let handle = server
        .bind_http("127.0.0.1:0".parse().unwrap())
        .await
        .expect("bind http");
    let Endpoint::Http(addr) = *handle.endpoint() else {
        panic!("expected Http endpoint");
    };

    // Inject deterministic post-commit secondary search ingestion failure.
    search.inject_ingest_failure(1);

    let (st, headers, body) = http1_call_with_headers(
        addr,
        Method::PUT,
        "/v2/kv/orders/o1",
        Some(serde_json::json!({
            "value_utf8": "authoritative-order-payload",
            "ack": "Flush",
            "search_op": {
                "Index": {
                    "namespace": "orders",
                    "doc_id": "o1",
                    "kind": "order",
                    "title": "Deferred Recovery Order",
                    "tags": ["hardening"],
                    "body": "UniqueToken_Deferred_8821",
                    "visibility": "Public"
                }
            }
        })),
    )
    .await;

    // (a) Client receives authoritative commit success (200 OK) with explicit `deferred` marker.
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        headers
            .get("x-membus-search-sync")
            .and_then(|v| v.to_str().ok()),
        Some("deferred")
    );
    let commit_json: serde_json::Value = serde_json::from_slice(&body).expect("json");
    let committed_seq = commit_json["seq"].as_u64().expect("seq");
    assert!(committed_seq >= 1);
    assert_eq!(commit_json["search_sync"].as_str(), Some("deferred"));

    // (b) Storage holds the committed record authoritatively.
    let (st, _, rec_body) =
        http1_call_with_headers(addr, Method::GET, "/v2/kv/orders/o1", None).await;
    assert_eq!(st, StatusCode::OK);
    let rec: StoredRecord = serde_json::from_slice(&rec_body).expect("record");
    assert_eq!(rec.value, b"authoritative-order-payload");
    assert_eq!(rec.meta.version, committed_seq);

    // Health exposes deferred counter and dirty flag.
    let (st, _, health_body) = http1_call_with_headers(addr, Method::GET, "/v2/health", None).await;
    assert_eq!(st, StatusCode::OK);
    let health: serde_json::Value = serde_json::from_slice(&health_body).expect("health");
    assert_eq!(health["search_ingest_deferred_total"].as_u64(), Some(1));
    assert_eq!(health["search_dirty"].as_bool(), Some(true));

    // Before CF_LOG catch-up, search does not yet have the deferred doc in overlay.
    let before = search
        .search(&SearchQuery {
            query: "UniqueToken_Deferred_8821".to_owned(),
            mode: SearchMode::LiteralSubstring,
            namespace: Some("orders".to_owned()),
            kind: None,
            limit: 10,
        })
        .expect("search before catchup");
    assert!(before.hits.is_empty());

    // (c) Catch-up replay from CF_LOG restores searchability and clears dirty flag.
    let flushed_seq = search.catch_up_from_log().expect("catch_up_from_log");
    assert!(flushed_seq >= committed_seq);

    let after = search
        .search(&SearchQuery {
            query: "UniqueToken_Deferred_8821".to_owned(),
            mode: SearchMode::LiteralSubstring,
            namespace: Some("orders".to_owned()),
            kind: None,
            limit: 10,
        })
        .expect("search after catchup");
    assert_eq!(after.hits.len(), 1);
    assert_eq!(after.hits[0].doc_id, "o1");

    let (st, _, health_body) = http1_call_with_headers(addr, Method::GET, "/v2/health", None).await;
    assert_eq!(st, StatusCode::OK);
    let health: serde_json::Value = serde_json::from_slice(&health_body).expect("health");
    assert_eq!(health["search_ingest_deferred_total"].as_u64(), Some(1));
    assert_eq!(health["search_dirty"].as_bool(), Some(false));

    handle.shutdown().await;
}

#[tokio::test]
async fn http_idempotent_replay_reports_search_projection_for_put_delete_and_tx() {
    let dir = TempDir::new().expect("tempdir");
    let (storage, search, server) =
        open_test_stack(&dir, StorageConfig::default(), ServerConfig::default());
    let handle = server
        .bind_http("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let Endpoint::Http(addr) = *handle.endpoint() else {
        panic!("expected HTTP endpoint");
    };

    let delete_op = |id| serde_json::json!({"Delete": {"namespace": "orders", "doc_id": id}});
    let requests = [
        (
            Method::PUT,
            "/v2/kv/orders/put",
            serde_json::json!({
                "value_utf8": "value", "search_op": delete_op("put"), "ack": "Flush"
            }),
        ),
        (
            Method::DELETE,
            "/v2/kv/orders/delete",
            serde_json::json!({
                "search_op": delete_op("delete"), "ack": "Flush"
            }),
        ),
        (
            Method::POST,
            "/v2/tx",
            serde_json::json!({
                "ack": "Flush",
                "guards": [],
                "mutations": [
                    {"mutation": {"namespace": "orders", "key": [65], "op": "Remove"},
                     "search_op": delete_op("A")},
                    {"mutation": {"namespace": "orders", "key": [66], "op": "Remove"},
                     "search_op": delete_op("B")}
                ]
            }),
        ),
    ];
    for (i, (method, path, payload)) in requests.into_iter().enumerate() {
        let key = format!("write-{i}");
        let call = || {
            http1_call(
                addr,
                method.clone(),
                path,
                Some(payload.clone()),
                Some(&key),
            )
        };
        search.inject_ingest_failure(1);

        let (status, headers, body) = call().await;
        assert_eq!(status, StatusCode::OK, "{body:?}");
        assert_eq!(headers["x-membus-search-sync"], "deferred");
        let first: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let seq = first["seq"].as_u64().unwrap();
        assert!(search.committed_seq() < seq);
        assert_eq!(first["search_committed_seq"], search.committed_seq());
        assert_eq!(first["idempotent_replay"], false);

        let (status, headers, body) = call().await;
        assert_eq!(status, StatusCode::OK, "{body:?}");
        assert_eq!(headers["x-membus-idempotent-replay"], "true");
        assert_eq!(headers["x-membus-search-sync"], "deferred");
        let replay: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(replay["search_sync"], "deferred");
        assert_eq!(
            replay["search_committed_seq"],
            first["search_committed_seq"]
        );
        assert_eq!(replay["idempotent_replay"], true);
        for field in ["seq", "epoch", "versions"] {
            assert_eq!(first[field], replay[field]);
        }

        let indexed = search.catch_up_from_log().unwrap();
        assert!(indexed >= seq);
        let (status, headers, body) = call().await;
        assert_eq!(status, StatusCode::OK, "{body:?}");
        assert_eq!(headers["x-membus-idempotent-replay"], "true");
        assert_eq!(headers["x-membus-search-sync"], "synced");
        let replay: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(replay["search_sync"], "synced");
        assert_eq!(replay["seq"], seq);
        assert_eq!(replay["search_committed_seq"], indexed);
        assert_eq!(storage.latest_seq(), seq);
    }

    // A successful overlay ingest is already synced even before its durable checkpoint.
    let payload = serde_json::json!({
        "value_utf8": "visible", "search_op": delete_op("overlay"), "ack": "Flush"
    });
    let call = || {
        http1_call(
            addr,
            Method::PUT,
            "/v2/kv/orders/overlay",
            Some(payload.clone()),
            Some("overlay"),
        )
    };
    let (status, headers, body) = call().await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["x-membus-search-sync"], "synced");
    let first: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let seq = first["seq"].as_u64().unwrap();
    assert!(search.committed_seq() < seq);
    let (_, headers, body) = call().await;
    assert_eq!(headers["x-membus-search-sync"], "synced");
    let replay: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(replay["seq"], seq);
    assert_eq!(
        replay["search_committed_seq"],
        first["search_committed_seq"]
    );

    handle.shutdown().await;
}

#[tokio::test]
async fn binary_rpc_post_commit_search_ingest_failure_returns_commit_and_recovers_from_log() {
    let dir = TempDir::new().expect("tempdir");
    let (_storage, search, server) =
        open_test_stack(&dir, StorageConfig::default(), ServerConfig::default());

    let handle = server
        .bind_tcp("127.0.0.1:0".parse().unwrap())
        .await
        .expect("bind tcp");
    let Endpoint::Tcp(addr) = *handle.endpoint() else {
        panic!("expected Tcp endpoint");
    };
    let client = Client::connect_tcp(addr).await.expect("connect");

    search.inject_ingest_failure(1);
    let doc = SearchDocument {
        namespace: "bin_ns".to_owned(),
        doc_id: "b1".to_owned(),
        kind: "doc".to_owned(),
        title: "Binary Deferred Title".to_owned(),
        tags: vec!["rpc".to_owned()],
        body: "BinaryToken_4490".to_owned(),
        visibility: SearchVisibility::Public,
    };

    // (a) Binary RPC returns authoritative CommitResult (NOT an error!).
    let commit = client
        .put_indexed(
            "bin_ns",
            b"b1",
            b"binary-committed-val",
            Ack::Flush,
            ExpectedVersion::Absent,
            None,
            Some(SearchLogOp::Index(doc)),
        )
        .await
        .expect("put_indexed must succeed despite secondary search failure");
    assert!(commit.seq >= 1);

    // (b) Storage holds committed record; health reflects deferred count + dirty flag.
    let rec = client
        .get("bin_ns", b"b1")
        .await
        .expect("get")
        .expect("present");
    assert_eq!(rec.value, b"binary-committed-val");
    assert_eq!(rec.meta.version, commit.seq);

    let health_legacy = client.health().await.expect("legacy health");
    assert_eq!(health_legacy.epoch, commit.epoch);
    let health = client.health_v2().await.expect("health_v2");
    assert_eq!(health.search_ingest_deferred_total, 1);
    assert!(health.search_dirty);

    // (c) CF_LOG catch-up restores searchability and clears dirty flag.
    search.catch_up_from_log().expect("catch up");
    let page = client
        .search(SearchQuery {
            query: "BinaryToken_4490".to_owned(),
            mode: SearchMode::LiteralSubstring,
            namespace: Some("bin_ns".to_owned()),
            kind: None,
            limit: 10,
        })
        .await
        .expect("search");
    assert_eq!(page.hits.len(), 1);
    assert_eq!(page.hits[0].doc_id, "b1");

    let health_after = client.health_v2().await.expect("health_v2 after");
    assert!(!health_after.search_dirty);
    assert_eq!(health_after.search_ingest_deferred_total, 1);

    handle.shutdown().await;
}

#[test]
fn search_dirty_never_clears_prematurely_before_dirty_through_seq_is_committed() {
    let dir = TempDir::new().expect("tempdir");
    let storage = Arc::new(
        RocksDbStorage::open(
            dir.path(),
            StorageConfig {
                bg_sync_interval: None,
                ..StorageConfig::default()
            },
            Arc::new(NoopPublisher),
        )
        .expect("open storage"),
    );
    let search = SearchEngine::open(
        dir.path(),
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        SearchConfig {
            commit_interval_ms: 20,
            ..SearchConfig::default()
        },
    )
    .expect("open search");

    let c1 = storage
        .put("dirty", b"k1", b"v1", Ack::Flush, ExpectedVersion::Any)
        .expect("put 1");
    search.flush_sync().expect("initial flush");
    assert!(!search.is_dirty());

    // Simulate a higher sequence being deferred while storage has only settled up to c1.seq.
    let future_seq = c1.seq + 3;
    search.record_deferred_ingest(
        future_seq,
        &MembusError::Storage("simulated concurrent deferred seq".to_owned()),
    );
    assert!(search.is_dirty());

    // Wait past commit_interval so the background worker wakes while settled_seq <= committed_seq.
    thread::sleep(Duration::from_millis(80));
    assert!(
        search.is_dirty(),
        "background commit worker must not prematurely clear search_dirty when dirty_through_seq > committed_seq"
    );

    // Advance storage through `future_seq` and flush; only now should search_dirty clear.
    for i in 0..3u32 {
        storage
            .put(
                "dirty",
                format!("k_extra_{i}").as_bytes(),
                b"v",
                Ack::Flush,
                ExpectedVersion::Any,
            )
            .expect("advance seq");
    }
    let flushed = search
        .catch_up_from_log()
        .expect("catch up through future_seq");
    assert!(flushed >= future_seq);
    assert!(
        !search.is_dirty(),
        "search_dirty should clear once committed_seq covers dirty_through_seq"
    );
}

#[test]
fn binary_resp_health_preserves_legacy_7_u64_wire_format_and_health_v2_roundtrips_gauges() {
    use membus::protocol::{decode_response, encode_response, Response};
    use membus::HealthStatus;

    let full = HealthStatus {
        node_id: Some("node-health-v2".to_owned()),
        epoch: 42,
        latest_seq: 100,
        log_horizon_seq: 10,
        in_flight_ops: 3,
        in_flight_bytes: 4096,
        active_connections: 7,
        active_subscriptions: 5,
        active_snapshots: 9,
        active_streams: 4,
        search_ingest_deferred_total: 2,
        search_dirty: true,
        search_overlay_entries: Some(11),
        os_cache_sampler: None,
        os_cache_stats: None,
        tier_read_stats: None,
        lease_renewal_refusals: 4,
        slot_role: membus::SlotRole::Shadow,
        slot_role_flag_ignored: None,
        role_epoch: 7,
        unknown_request_fields_total: 3,
        unknown_request_fields: [("PUT /v2/kv/{ns}/{*key} expected_version".to_owned(), 3)]
            .into_iter()
            .collect(),
        unknown_request_fields_admitted: [("PUT /v2/kv/{ns}/{*key}".to_owned(), 2)]
            .into_iter()
            .collect(),
        posting_gap_writes_total: 4,
        posting_gap_writes: [("ns-x".to_owned(), 4)].into_iter().collect(),
    };

    // Legacy RESP_HEALTH MUST stay strictly 1 tag byte + 7 * 8 bytes = 57 bytes.
    let legacy_bytes = encode_response(&Response::Health(full.clone()));
    assert_eq!(
        legacy_bytes.len(),
        1 + 7 * 8,
        "legacy RESP_HEALTH must remain 57 bytes for wire compatibility"
    );
    let decoded_legacy = decode_response(&legacy_bytes).expect("decode legacy health");
    assert_eq!(
        decoded_legacy,
        Response::Health(HealthStatus {
            node_id: None,
            epoch: 42,
            latest_seq: 100,
            log_horizon_seq: 10,
            in_flight_ops: 3,
            in_flight_bytes: 4096,
            active_connections: 7,
            active_subscriptions: 5,
            active_snapshots: 0,
            active_streams: 0,
            search_ingest_deferred_total: 0,
            search_dirty: false,
            search_overlay_entries: None,
            os_cache_sampler: None,
            os_cache_stats: None,
            tier_read_stats: None,
            lease_renewal_refusals: 0,
            slot_role: membus::SlotRole::Active,
            slot_role_flag_ignored: None,
            role_epoch: 0,
            unknown_request_fields_total: 0,
            unknown_request_fields: Default::default(),
            unknown_request_fields_admitted: Default::default(),
            posting_gap_writes_total: 0,
            posting_gap_writes: Default::default(),
        })
    );

    // RESP_HEALTH_V2 preserves all extended gauges.
    let v2_bytes = encode_response(&Response::HealthV2(full.clone()));
    let decoded_v2 = decode_response(&v2_bytes).expect("decode health_v2");
    assert_eq!(decoded_v2, Response::HealthV2(full));
}

async fn health_cli_with_peer(
    replies: Vec<(membus::protocol::Request, membus::protocol::Response)>,
) -> std::process::Output {
    use bytes::BytesMut;
    use membus::protocol::{
        decode_request, encode_frame_into, encode_response, read_frame, Frame, FrameKind,
        DEFAULT_MAX_FRAME_BODY,
    };
    use tokio::io::AsyncWriteExt;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind isolated health peer");
    let address = listener.local_addr().expect("health peer address");
    let cli = tokio::task::spawn_blocking(move || {
        let mut command = ProcessCommand::new(env!("CARGO_BIN_EXE_membus"));
        #[cfg(windows)]
        std::os::windows::process::CommandExt::creation_flags(&mut command, 0x08000000);
        command
            .args(["health", "--tcp"])
            .arg(address.to_string())
            .output()
            .expect("run membus health")
    });
    let peer = tokio::spawn(async move {
        tokio::time::timeout(Duration::from_secs(15), async move {
            let (mut stream, _) = listener.accept().await.expect("accept health CLI");
            drop(listener);
            let mut inbox = BytesMut::new();
            let mut outbox = BytesMut::new();
            for (expected, reply) in replies {
                let frame = read_frame(&mut stream, &mut inbox, DEFAULT_MAX_FRAME_BODY)
                    .await
                    .expect("read health request")
                    .expect("health request before EOF");
                assert_eq!(frame.kind, FrameKind::Request);
                assert_eq!(
                    decode_request(&frame.payload).expect("decode request"),
                    expected
                );
                let response = Frame::new(
                    FrameKind::Response,
                    frame.stream_id,
                    encode_response(&reply),
                );
                outbox.clear();
                encode_frame_into(&response, &mut outbox, DEFAULT_MAX_FRAME_BODY)
                    .expect("frame health reply");
                stream.write_all(&outbox).await.expect("send health reply");
            }
            assert!(
                read_frame(&mut stream, &mut inbox, DEFAULT_MAX_FRAME_BODY)
                    .await
                    .expect("read health connection through EOF")
                    .is_none(),
                "unexpected extra health request"
            );
        })
        .await
        .expect("health peer timed out");
    });
    let (output, peer_result) = tokio::join!(cli, peer);
    let output = output.expect("join health CLI");
    peer_result.expect("join health peer");
    output
}

#[tokio::test]
async fn native_cli_health_displays_unavailable_legacy_gauges() {
    use membus::protocol::{Request as NativeRequest, Response};
    use membus::{HealthStatus, SlotRole};

    const MEASURED: &str = "ok epoch=42 latest_seq=100 log_horizon_seq=10 in_flight_ops=3 in_flight_bytes=4096 active_connections=7 active_subscriptions=5";
    let zero = HealthStatus {
        epoch: 42,
        latest_seq: 100,
        log_horizon_seq: 10,
        in_flight_ops: 3,
        in_flight_bytes: 4096,
        active_connections: 7,
        active_subscriptions: 5,
        ..HealthStatus::default()
    };
    let nonzero = HealthStatus {
        active_snapshots: 9,
        active_streams: 4,
        search_ingest_deferred_total: 2,
        search_dirty: true,
        slot_role: SlotRole::Shadow,
        role_epoch: 8,
        ..zero.clone()
    };
    let cases = [
        (
            vec![
                (
                    NativeRequest::HealthV2,
                    Response::Error(MembusError::Protocol("unsupported health v2".into())),
                ),
                (NativeRequest::Health, Response::Health(nonzero.clone())),
            ],
            " active_snapshots=unknown active_streams=unknown search_ingest_deferred_total=unknown search_dirty=unknown slot_role=unknown role_epoch=unknown fallback=v1",
        ),
        (
            vec![(NativeRequest::HealthV2, Response::HealthV2(zero))],
            " active_snapshots=0 active_streams=0 search_ingest_deferred_total=0 search_dirty=false slot_role=active role_epoch=0",
        ),
        (
            vec![(NativeRequest::HealthV2, Response::HealthV2(nonzero))],
            " active_snapshots=9 active_streams=4 search_ingest_deferred_total=2 search_dirty=true slot_role=shadow role_epoch=8",
        ),
    ];
    for (replies, suffix) in cases {
        let output = health_cli_with_peer(replies).await;
        assert!(output.status.success(), "{output:?}");
        assert!(output.stderr.is_empty(), "{output:?}");
        assert_eq!(
            String::from_utf8(output.stdout).expect("health stdout"),
            format!("{MEASURED}{suffix}\n")
        );
    }

    let output = health_cli_with_peer(vec![(
        NativeRequest::HealthV2,
        Response::Error(MembusError::Unauthorized(
            "health unavailable to caller".into(),
        )),
    )])
    .await;
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty(), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("health unavailable to caller"),
        "{output:?}"
    );
}

// ============================================================================
// 2. Resident Lifecycle: Clean Shutdown & Observable Error Propagation
// ============================================================================

type StoragePause = (tokio::sync::oneshot::Sender<()>, mpsc::Receiver<()>);

fn pause_storage_call(slot: &Mutex<Option<StoragePause>>) {
    let pause = slot.lock().unwrap().take();
    wait_on_storage_pause(pause);
}

fn wait_on_storage_pause(pause: Option<StoragePause>) {
    if let Some((entered, resume)) = pause {
        entered.send(()).expect("storage test receiver alive");
        resume
            .recv_timeout(Duration::from_secs(15))
            .expect("resume storage test call");
    }
}

#[derive(Debug, PartialEq)]
enum GraphCall {
    Lookup,
    Open(u64),
    Many(u64, String, Vec<Vec<u8>>),
    Scalar(u64, Vec<u8>),
    Postings(usize),
    Commit(Vec<Vec<u8>>),
}

#[derive(Clone, Copy)]
enum BatchFault {
    Pass,
    Short,
    Excess,
    Swapped,
    MissingTail,
    WrongTail,
    WrongFirst,
    Crc,
    Delay,
    UnrelatedWrite,
}

#[derive(Default)]
struct GraphTrace {
    calls: Vec<GraphCall>,
    faults: std::collections::VecDeque<BatchFault>,
    miss_lookup: bool,
    fail_open: bool,
}

struct SpyStorage {
    graph: Mutex<GraphTrace>,
    inner: Arc<RocksDbStorage>,
    wal_flush_called: Arc<AtomicBool>,
    fail_wal_flush: bool,
    get_barrier: Option<Arc<Barrier>>,
    scan_pause: Mutex<Option<StoragePause>>,
    after_truncated_scan_pause: Mutex<Option<StoragePause>>,
    write_pauses: Mutex<Vec<StoragePause>>,
}

impl StorageEngine for SpyStorage {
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
        if let Some(barrier) = &self.get_barrier {
            if key == b"hold" {
                barrier.wait();
                barrier.wait();
            }
        }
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
        if ack == Ack::Flush {
            let pause = self.write_pauses.lock().unwrap().pop();
            wait_on_storage_pause(pause);
        }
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
    fn commit_indexed_tx_idempotent_with_leases(
        &self,
        guards: &[VersionGuard],
        lease_guards: &[membus::LeaseGuard],
        mutations: &[IndexedMutation],
        ack: Ack,
        idempotency: Option<&membus::IdempotencyContext>,
    ) -> Result<(CommitResult, bool), MembusError> {
        let pause = self.write_pauses.lock().unwrap().pop();
        wait_on_storage_pause(pause);
        self.graph.lock().unwrap().calls.push(GraphCall::Commit(
            guards.iter().map(|guard| guard.key.clone()).collect(),
        ));
        self.inner.commit_indexed_tx_idempotent_with_leases(
            guards,
            lease_guards,
            mutations,
            ack,
            idempotency,
        )
    }
    fn lookup_idempotent_commit(
        &self,
        idempotency: &membus::IdempotencyContext,
        ack: Ack,
    ) -> Result<Option<CommitResult>, MembusError> {
        let mut trace = self.graph.lock().unwrap();
        trace.calls.push(GraphCall::Lookup);
        if std::mem::take(&mut trace.miss_lookup) {
            return Ok(None);
        }
        drop(trace);
        self.inner.lookup_idempotent_commit(idempotency, ack)
    }
    fn open_snapshot(&self) -> Result<OwnedSnapshot, MembusError> {
        if std::mem::take(&mut self.graph.lock().unwrap().fail_open) {
            return Err(MembusError::Storage("injected failed cut".to_owned()));
        }
        let snapshot = self.inner.open_snapshot()?;
        self.graph
            .lock()
            .unwrap()
            .calls
            .push(GraphCall::Open(snapshot.snapshot_seq()));
        Ok(snapshot)
    }
    fn query_graph_postings(
        &self,
        snapshot: &OwnedSnapshot,
        namespace: &str,
        index_id: &str,
        node_id: &[u8],
        options: &membus::GraphPostingQueryOptions,
    ) -> Result<membus::GraphPostingPage, MembusError> {
        self.graph
            .lock()
            .unwrap()
            .calls
            .push(GraphCall::Postings(options.neighbors.limit));
        self.inner
            .query_graph_postings(snapshot, namespace, index_id, node_id, options)
    }
    fn get_in_snapshot(
        &self,
        snapshot: &OwnedSnapshot,
        namespace: &str,
        key: &[u8],
    ) -> Result<Option<StoredRecord>, MembusError> {
        self.graph
            .lock()
            .unwrap()
            .calls
            .push(GraphCall::Scalar(snapshot.snapshot_seq(), key.to_vec()));
        self.inner.get_in_snapshot(snapshot, namespace, key)
    }
    fn get_many_in_snapshot(
        &self,
        snapshot: &OwnedSnapshot,
        namespace: &str,
        keys: &[Vec<u8>],
    ) -> Result<Vec<Option<StoredRecord>>, MembusError> {
        let fault = {
            let mut trace = self.graph.lock().unwrap();
            trace.calls.push(GraphCall::Many(
                snapshot.snapshot_seq(),
                namespace.to_owned(),
                keys.to_vec(),
            ));
            trace.faults.pop_front().unwrap_or(BatchFault::Pass)
        };
        let mut rows = self.inner.get_many_in_snapshot(snapshot, namespace, keys)?;
        match fault {
            BatchFault::Pass => {}
            BatchFault::Short => {
                rows.pop();
            }
            BatchFault::Excess => rows.push(None),
            BatchFault::Swapped => rows.swap(0, 1),
            BatchFault::MissingTail => rows[1] = None,
            BatchFault::WrongTail => rows[1].as_mut().unwrap().key = b"other".to_vec(),
            BatchFault::WrongFirst => rows[0].as_mut().unwrap().key = b"other".to_vec(),
            BatchFault::Crc => {
                return Err(MembusError::Corruption(
                    "second row CRC mismatch".to_owned(),
                ))
            }
            BatchFault::Delay => thread::sleep(Duration::from_millis(300)),
            BatchFault::UnrelatedWrite => {
                self.inner.put(
                    namespace,
                    b"unrelated",
                    b"{}",
                    Ack::Fast,
                    ExpectedVersion::Any,
                )?;
            }
        }
        Ok(rows)
    }
    fn scan_prefix(
        &self,
        snapshot: &OwnedSnapshot,
        namespace: &str,
        prefix: &[u8],
        options: &ScanOptions,
    ) -> Result<ScanPage, MembusError> {
        pause_storage_call(&self.scan_pause);
        let page = self
            .inner
            .scan_prefix(snapshot, namespace, prefix, options)?;
        if page.truncated {
            pause_storage_call(&self.after_truncated_scan_pause);
        }
        Ok(page)
    }

    fn scan_prefix_keys(
        &self,
        snapshot: &OwnedSnapshot,
        namespace: &str,
        prefix: &[u8],
        options: &ScanOptions,
    ) -> Result<ScanPage<Vec<u8>>, MembusError> {
        pause_storage_call(&self.scan_pause);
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
    fn list_cas_blobs(
        &self,
        namespace: &str,
        after: Option<&[u8; 32]>,
        limit: usize,
    ) -> Result<Vec<[u8; 32]>, MembusError> {
        self.inner.list_cas_blobs(namespace, after, limit)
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
        self.wal_flush_called.store(true, Ordering::Release);
        if self.fail_wal_flush {
            return Err(MembusError::Io("injected WAL flush error".to_owned()));
        }
        self.inner.flush_wal(sync)
    }
}

#[tokio::test]
async fn resident_shutdown_propagates_flush_errors_and_completes_clean_shutdown() {
    // 1. Clean shutdown flushes search and WAL and returns Ok(()).
    {
        let dir = TempDir::new().expect("tempdir");
        let (storage, search, server) =
            open_test_stack(&dir, StorageConfig::default(), ServerConfig::default());
        let http_h = server
            .bind_http("127.0.0.1:0".parse().unwrap())
            .await
            .expect("bind http");
        let tcp_h = server
            .bind_tcp("127.0.0.1:0".parse().unwrap())
            .await
            .expect("bind tcp");

        let commit = search
            .index_document(
                SearchDocument {
                    namespace: "sd".to_owned(),
                    doc_id: "d1".to_owned(),
                    kind: "k".to_owned(),
                    title: "Clean Shutdown".to_owned(),
                    tags: vec![],
                    body: "Body".to_owned(),
                    visibility: SearchVisibility::Public,
                },
                Ack::Fast,
            )
            .expect("index");

        shutdown_resident(
            None,
            vec![http_h, tcp_h],
            Some(Arc::clone(&search)),
            storage as Arc<dyn StorageEngine>,
            // The durability floor reserves min(drain, 5s); a 5s drain would leave the
            // listeners a 0ns budget and make graceful shutdown a race.
            Duration::from_secs(10),
        )
        .await
        .expect("clean shutdown should succeed");
        assert!(search.committed_seq() >= commit.seq);
    }

    // 2. Search flush failure returns Err(...) while STILL executing WAL flush!
    {
        let dir = TempDir::new().expect("tempdir");
        let raw_storage = Arc::new(
            RocksDbStorage::open(
                dir.path(),
                StorageConfig::default(),
                Arc::new(NoopPublisher),
            )
            .expect("open storage"),
        );
        let wal_called = Arc::new(AtomicBool::new(false));
        let spy = Arc::new(SpyStorage {
            inner: Arc::clone(&raw_storage),
            wal_flush_called: Arc::clone(&wal_called),
            fail_wal_flush: false,
            get_barrier: None,
            scan_pause: Mutex::new(None),
            after_truncated_scan_pause: Mutex::new(None),
            graph: Mutex::default(),
            write_pauses: Mutex::default(),
        });
        let search = Arc::new(
            SearchEngine::open(
                dir.path(),
                Arc::clone(&raw_storage) as Arc<dyn StorageEngine>,
                SearchConfig::default(),
            )
            .expect("open search"),
        );
        search.inject_flush_failure(1);

        let err = shutdown_resident(
            None,
            Vec::new(),
            Some(search),
            spy as Arc<dyn StorageEngine>,
            Duration::from_secs(5),
        )
        .await
        .expect_err("search flush failure must fail shutdown");
        assert!(
            err.to_string().contains("search flush failed"),
            "unexpected error: {err}"
        );
        assert!(
            wal_called.load(Ordering::Acquire),
            "WAL flush must still run even after search flush fails"
        );
    }

    // 3. WAL flush failure returns Err(...) while search flush still completes!
    {
        let dir = TempDir::new().expect("tempdir");
        let raw_storage = Arc::new(
            RocksDbStorage::open(
                dir.path(),
                StorageConfig::default(),
                Arc::new(NoopPublisher),
            )
            .expect("open storage"),
        );
        let wal_called = Arc::new(AtomicBool::new(false));
        let spy = Arc::new(SpyStorage {
            inner: Arc::clone(&raw_storage),
            wal_flush_called: Arc::clone(&wal_called),
            fail_wal_flush: true,
            get_barrier: None,
            scan_pause: Mutex::new(None),
            after_truncated_scan_pause: Mutex::new(None),
            graph: Mutex::default(),
            write_pauses: Mutex::default(),
        });
        let search = Arc::new(
            SearchEngine::open(
                dir.path(),
                Arc::clone(&raw_storage) as Arc<dyn StorageEngine>,
                SearchConfig::default(),
            )
            .expect("open search"),
        );

        let err = shutdown_resident(
            None,
            Vec::new(),
            Some(search),
            spy as Arc<dyn StorageEngine>,
            Duration::from_secs(5),
        )
        .await
        .expect_err("WAL flush failure must fail shutdown");
        assert!(
            err.to_string().contains("WAL flush failed"),
            "unexpected error: {err}"
        );
        assert!(wal_called.load(Ordering::Acquire));
    }
}

// ============================================================================
// 3. Security: HTTP TLS/mTLS + Fail-Closed Non-Loopback Guard
// ============================================================================

#[tokio::test]
async fn router_parity_uses_one_snapshot_for_kv_and_catalogue() {
    use membus::router::{AbRouterServer, RouterConfig, SlotEndpointConfig};
    use membus::types::{
        CollectionDescriptor, MigrationState, ParityDigestMode, SlotRole, StoreProfile,
    };

    let mut dirs = Vec::new();
    let mut handles = Vec::new();
    let mut addrs = Vec::new();
    let mut catalogs = Vec::new();
    let mut first_storage = None;
    for role in [SlotRole::Active, SlotRole::Shadow] {
        let dir = TempDir::new().unwrap();
        let config = SignalConfig::default();
        let ring = Arc::new(SignalRing::new(config));
        let storage = Arc::new(SpyStorage {
            inner: Arc::new(
                RocksDbStorage::open(
                    dir.path(),
                    StorageConfig::default(),
                    Arc::clone(&ring) as Arc<dyn SignalPublisher>,
                )
                .unwrap(),
            ),
            wal_flush_called: Arc::new(AtomicBool::new(false)),
            fail_wal_flush: false,
            get_barrier: None,
            scan_pause: Mutex::new(None),
            after_truncated_scan_pause: Mutex::new(None),
            graph: Mutex::default(),
            write_pauses: Mutex::default(),
        });
        storage
            .put("orders", b"key", b"value", Ack::Flush, ExpectedVersion::Any)
            .unwrap();
        let catalog = CollectionCatalog::new(Arc::clone(&storage) as Arc<dyn StorageEngine>);
        let descriptor = |version| {
            let schema = format!("schema-v{version}").into_bytes();
            CollectionDescriptor {
                namespace: "orders".into(),
                store_profile: StoreProfile::Kv,
                schema_version: version,
                schema_sha256: Sha256::digest(&schema).into(),
                schema_bytes: schema,
                declared_indexes: Vec::new(),
                retention_policy: Default::default(),
                migration_state: MigrationState::Active,
                compatible_versions: Vec::new(),
                compatibility_mode: Default::default(),
            }
        };
        catalog.register_collection(None, descriptor(1)).unwrap();
        catalogs.push((catalog, descriptor(2)));
        let storage_dyn = Arc::clone(&storage) as Arc<dyn StorageEngine>;
        let broker = Arc::new(SignalBroker::new(Arc::clone(&storage_dyn), ring, config));
        let server = MembusServer::new(
            storage_dyn,
            broker,
            ServerConfig {
                initial_slot_role: role,
                ..ServerConfig::default()
            },
        );
        let handle = server
            .bind_http("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let Endpoint::Http(addr) = *handle.endpoint() else {
            panic!("expected HTTP endpoint");
        };
        if first_storage.is_none() {
            first_storage = Some(storage);
        }
        addrs.push(addr);
        handles.push(handle);
        dirs.push(dir);
    }
    let router = AbRouterServer::start(RouterConfig {
        data_listen: "127.0.0.1:0".parse().unwrap(),
        admin_listen: "127.0.0.1:0".parse().unwrap(),
        slot_a: SlotEndpointConfig::new(format!("http://{}", addrs[0])),
        slot_b: SlotEndpointConfig::new(format!("http://{}", addrs[1])),
        ..RouterConfig::default()
    })
    .await
    .unwrap();
    let runtime = router.runtime();
    let namespaces = ["orders".to_owned()];
    let (pinned_tx, pinned_rx) = tokio::sync::oneshot::channel();
    let (resume_tx, resume_rx) = mpsc::channel();
    *first_storage.as_ref().unwrap().scan_pause.lock().unwrap() = Some((pinned_tx, resume_rx));

    let transition = async {
        tokio::time::timeout(Duration::from_secs(10), pinned_rx)
            .await
            .unwrap()
            .unwrap();
        let (catalog, next) = &catalogs[0];
        catalog.register_collection(Some(1), next.clone()).unwrap();
        resume_tx.send(()).unwrap();
    };
    let (report, ()) = tokio::join!(
        runtime.verify_parity(&namespaces, ParityDigestMode::Full, None),
        transition
    );
    let report = report.unwrap();
    let compared = &report.namespaces[0];
    assert_eq!(compared.slot_a.entry_count, 1);
    assert_eq!(
        compared.slot_a.xor_digest_hex,
        compared.slot_b.xor_digest_hex
    );
    assert_eq!(compared.slot_a.catalog_schema_version, Some(1));
    assert_eq!(compared.slot_b.catalog_schema_version, Some(1));
    assert!(report.matched);

    let after = runtime
        .verify_parity(&namespaces, ParityDigestMode::Full, None)
        .await
        .unwrap();
    assert!(!after.matched);
    assert_eq!(after.namespaces[0].slot_a.catalog_schema_version, Some(2));
    assert_eq!(
        after.namespaces[0].slot_a.xor_digest_hex,
        compared.slot_a.xor_digest_hex
    );

    router.shutdown().await;
    for handle in handles {
        handle.shutdown().await;
    }
}

struct TestPki {
    ca_pem: std::path::PathBuf,
    server_cert_pem: std::path::PathBuf,
    server_key_pem: std::path::PathBuf,
    client_cert_pem: std::path::PathBuf,
    client_key_pem: std::path::PathBuf,
}

fn generate_test_pki(dir: &Path) -> TestPki {
    let mut ca_params = CertificateParams::new(vec!["membus-test-ca".to_owned()]).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let issuer = Issuer::from_params(&ca_params, &ca_key);

    let mut srv_params = CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
    srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let srv_key = KeyPair::generate().unwrap();
    let srv_cert = srv_params.signed_by(&srv_key, &issuer).unwrap();

    let mut cli_params = CertificateParams::new(vec!["membus-client".to_owned()]).unwrap();
    cli_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let cli_key = KeyPair::generate().unwrap();
    let cli_cert = cli_params.signed_by(&cli_key, &issuer).unwrap();

    let ca_pem = dir.join("ca.pem");
    let server_cert_pem = dir.join("server.pem");
    let server_key_pem = dir.join("server.key");
    let client_cert_pem = dir.join("client.pem");
    let client_key_pem = dir.join("client.key");

    std::fs::write(&ca_pem, ca_cert.pem()).unwrap();
    std::fs::write(&server_cert_pem, srv_cert.pem()).unwrap();
    std::fs::write(&server_key_pem, srv_key.serialize_pem()).unwrap();
    std::fs::write(&client_cert_pem, cli_cert.pem()).unwrap();
    std::fs::write(&client_key_pem, cli_key.serialize_pem()).unwrap();

    TestPki {
        ca_pem,
        server_cert_pem,
        server_key_pem,
        client_cert_pem,
        client_key_pem,
    }
}

#[tokio::test]
async fn http_tls_and_mtls_enforce_client_cert_and_serve_health() {
    let dir = TempDir::new().expect("tempdir");
    let pki = generate_test_pki(dir.path());
    let (_storage, _search, server) =
        open_test_stack(&dir, StorageConfig::default(), ServerConfig::default());

    let tls_cfg = TlsServerConfig {
        cert_pem_path: pki.server_cert_pem.clone(),
        key_pem_path: pki.server_key_pem.clone(),
        client_ca_pem_path: Some(pki.ca_pem.clone()),
    };
    let handle = server
        .bind_http_tls("127.0.0.1:0".parse().unwrap(), &tls_cfg)
        .await
        .expect("bind_http_tls");
    let Endpoint::HttpTls(addr) = *handle.endpoint() else {
        panic!("expected HttpTls endpoint");
    };

    // 1. Valid mTLS client succeeds on HTTPS /v2/health.
    let (connector, server_name) = build_tls_connector(&TlsClientConfig {
        ca_pem_path: pki.ca_pem.clone(),
        server_name: "localhost".to_owned(),
        client_cert_pem_path: Some(pki.client_cert_pem.clone()),
        client_key_pem_path: Some(pki.client_key_pem.clone()),
    })
    .expect("build connector");

    let tcp = TcpStream::connect(addr).await.expect("connect");
    let tls_stream = connector
        .connect(server_name, tcp)
        .await
        .expect("mTLS handshake");
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls_stream))
        .await
        .expect("http1 handshake over TLS");
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .method(Method::GET)
        .uri("/v2/health")
        .header("host", "localhost")
        .body(Empty::<Bytes>::new())
        .unwrap();
    let resp = sender.send_request(req).await.expect("send https request");
    assert_eq!(resp.status(), StatusCode::OK);

    // 2. Client WITHOUT client certificate fails mTLS authentication.
    let (no_cert_connector, server_name_2) = build_tls_connector(&TlsClientConfig {
        ca_pem_path: pki.ca_pem.clone(),
        server_name: "localhost".to_owned(),
        client_cert_pem_path: None,
        client_key_pem_path: None,
    })
    .expect("build no-cert connector");
    let tcp2 = TcpStream::connect(addr).await.expect("connect 2");
    let hs = no_cert_connector.connect(server_name_2, tcp2).await;
    // In TLS 1.3 the server sends CertificateRequired alert either during handshake or first read.
    if let Ok(tls_stream2) = hs {
        let res = hyper::client::conn::http1::handshake(TokioIo::new(tls_stream2)).await;
        if let Ok((mut sender2, conn2)) = res {
            tokio::spawn(async move {
                let _ = conn2.await;
            });
            let req2 = Request::builder()
                .method(Method::GET)
                .uri("/v2/health")
                .header("host", "localhost")
                .body(Empty::<Bytes>::new())
                .unwrap();
            assert!(
                sender2.send_request(req2).await.is_err(),
                "mTLS server must reject client without certificate"
            );
        }
    }

    handle.shutdown().await;
}

#[tokio::test]
async fn non_loopback_bind_fails_closed_unless_auth_and_tls_or_break_glass() {
    let loopback_v4: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let loopback_v6: SocketAddr = "[::1]:0".parse().unwrap();
    let any_v4: SocketAddr = "0.0.0.0:0".parse().unwrap();
    let lan_v4: SocketAddr = "192.168.1.50:8080".parse().unwrap();

    // Loopback is always zero-friction.
    assert!(validate_listener_bind_security("HTTP", loopback_v4, false, false, false).is_ok());
    assert!(validate_listener_bind_security("HTTP", loopback_v6, false, false, false).is_ok());

    // Non-loopback without BOTH auth & TLS fails closed.
    assert!(validate_listener_bind_security("HTTP", any_v4, false, false, false).is_err());
    assert!(validate_listener_bind_security("HTTP", any_v4, true, false, false).is_err());
    assert!(validate_listener_bind_security("HTTP", any_v4, false, true, false).is_err());
    assert!(validate_listener_bind_security("binary TCP", lan_v4, false, false, false).is_err());

    // Non-loopback with BOTH auth AND TLS succeeds.
    assert!(validate_listener_bind_security("HTTPS", any_v4, true, true, false).is_ok());

    // Break-glass override succeeds.
    assert!(validate_listener_bind_security("HTTP", any_v4, false, false, true).is_ok());

    // Zenoh mesh listen endpoints fail closed on non-loopback, metadata, or malformed hosts.
    assert!(validate_mesh_listen_endpoints(&["tcp/127.0.0.1:7447".to_owned()], false).is_ok());
    assert!(validate_mesh_listen_endpoints(&["tcp/[::1]:7447".to_owned()], false).is_ok());
    assert!(validate_mesh_listen_endpoints(&["tcp/localhost:7447".to_owned()], false).is_ok());
    assert!(validate_mesh_listen_endpoints(&["tcp/localhost:notaport".to_owned()], false).is_err());
    assert!(validate_mesh_listen_endpoints(&["tcp/[::1]extra".to_owned()], false).is_err());
    assert!(
        validate_mesh_listen_endpoints(&["tcp/127.0.0.1:7447#iface=eth0".to_owned()], false)
            .is_err()
    );
    assert!(
        validate_mesh_listen_endpoints(&["tcp/127.0.0.1:7447?rel=0".to_owned()], false).is_err()
    );
    assert!(validate_mesh_listen_endpoints(&["tcp/0.0.0.0:7447".to_owned()], false).is_err());
    assert!(validate_mesh_listen_endpoints(&["quic/10.0.0.2:7447".to_owned()], false).is_err());
    assert!(validate_mesh_listen_endpoints(&["tcp/0.0.0.0:7447".to_owned()], true).is_ok());

    // Verify end-to-end MembusServer + MeshNode enforcement.
    let dir = TempDir::new().expect("tempdir");
    let pki = generate_test_pki(dir.path());
    let (storage, _search, server) =
        open_test_stack(&dir, StorageConfig::default(), ServerConfig::default());

    assert!(server.bind_http(any_v4).await.is_err());
    assert!(server.bind_tcp(any_v4).await.is_err());

    let tls_cfg = TlsServerConfig {
        cert_pem_path: pki.server_cert_pem.clone(),
        key_pem_path: pki.server_key_pem.clone(),
        client_ca_pem_path: None,
    };
    // TLS alone without auth still fails on non-loopback.
    assert!(server.bind_http_tls(any_v4, &tls_cfg).await.is_err());
    assert!(server.bind_tcp_tls(any_v4, &tls_cfg).await.is_err());

    // MeshNode::start refuses non-loopback without break-glass.
    let mesh_err = MeshNode::start(
        MeshConfig {
            node_id: "node-nonloop".to_owned(),
            listen_endpoints: vec!["tcp/0.0.0.0:0".to_owned()],
            ..Default::default()
        },
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        None,
    )
    .await;
    assert!(mesh_err.is_err());

    // Auth + TLS succeeds on non-loopback.
    let auth = AuthConfig::enforced(vec![TokenBinding {
        token: "secret-tok".to_owned(),
        principal: Principal {
            id: "admin".to_owned(),
            grants: vec![AclGrant {
                namespace_pattern: "*".to_owned(),
                key_prefix: Vec::new(),
                permissions: vec![Permission::Admin],
            }],
        },
    }]);
    let secured_server = server.with_auth(auth);
    let h = secured_server
        .bind_http_tls(any_v4, &tls_cfg)
        .await
        .expect("auth + TLS must allow non-loopback bind");
    h.shutdown().await;
}

// ============================================================================
// 4. Global Resource Admission Saturation Tests
// ============================================================================

#[tokio::test]
async fn global_snapshot_stream_http_and_scan_admission_limits_enforce_caps() {
    // 4a. Global MVCC snapshot cap + /v2/health gauge.
    {
        let dir = TempDir::new().expect("tempdir");
        let storage_cfg = StorageConfig {
            max_active_snapshots: 2,
            max_scan_limit: 5,
            ..StorageConfig::default()
        };
        let (storage, _search, server) =
            open_test_stack(&dir, storage_cfg, ServerConfig::default());
        let handle = server
            .bind_http("127.0.0.1:0".parse().unwrap())
            .await
            .expect("bind http");
        let Endpoint::Http(addr) = *handle.endpoint() else {
            panic!("expected Http");
        };

        let s1 = storage.open_snapshot().expect("snap 1");
        let s2 = storage.open_snapshot().expect("snap 2");
        assert_eq!(storage.active_snapshots(), 2);

        let (st, _, hb) = http1_call_with_headers(addr, Method::GET, "/v2/health", None).await;
        assert_eq!(st, StatusCode::OK);
        let h: serde_json::Value = serde_json::from_slice(&hb).unwrap();
        assert_eq!(h["active_snapshots"].as_u64(), Some(2));

        // 3rd snapshot fails closed with Busy.
        let busy = storage
            .open_snapshot()
            .err()
            .expect("3rd snapshot must fail");
        assert!(matches!(busy, MembusError::Busy { .. }));

        // Scan limit bound check (> max_scan_limit rejected cleanly).
        let over_limit = storage.scan_prefix(
            &s1,
            "ns",
            b"",
            &ScanOptions {
                after_key: None,
                limit: 6,
                max_bytes: 1024,
            },
        );
        assert!(matches!(over_limit, Err(MembusError::InvalidArgument(_))));

        drop(s1);
        assert_eq!(storage.active_snapshots(), 1);
        let s3 = storage.open_snapshot().expect("snap 3 after drop");
        drop(s2);
        drop(s3);
        assert_eq!(storage.active_snapshots(), 0);
        handle.shutdown().await;
    }

    // 4b. Global active streams cap (SSE) + 503 on saturation + /v2/health gauge.
    {
        let dir = TempDir::new().expect("tempdir");
        let server_cfg = ServerConfig {
            max_active_streams: 2,
            ..ServerConfig::default()
        };
        let (_storage, _search, server) =
            open_test_stack(&dir, StorageConfig::default(), server_cfg);
        let handle = server
            .bind_http("127.0.0.1:0".parse().unwrap())
            .await
            .expect("bind http");
        let Endpoint::Http(addr) = *handle.endpoint() else {
            panic!("expected Http");
        };

        // Open 2 live SSE streams (keep response bodies alive so streams stay open).
        async fn open_sse(
            addr: SocketAddr,
        ) -> (
            StatusCode,
            hyper::body::Incoming,
            tokio::task::JoinHandle<()>,
        ) {
            let stream = TcpStream::connect(addr).await.expect("connect");
            let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
                .await
                .expect("handshake");
            let task = tokio::spawn(async move {
                let _ = conn.await;
            });
            let req = Request::builder()
                .method(Method::GET)
                .uri("/v2/signals/s/stream?mode=live")
                .header("host", addr.to_string())
                .body(Empty::<Bytes>::new())
                .unwrap();
            let resp = sender.send_request(req).await.expect("sse req");
            (resp.status(), resp.into_body(), task)
        }

        let (st1, _body1, _t1) = open_sse(addr).await;
        let (st2, _body2, _t2) = open_sse(addr).await;
        assert_eq!(st1, StatusCode::OK);
        assert_eq!(st2, StatusCode::OK);

        let (st_h, _, hb) = http1_call_with_headers(addr, Method::GET, "/v2/health", None).await;
        assert_eq!(st_h, StatusCode::OK);
        let h: serde_json::Value = serde_json::from_slice(&hb).unwrap();
        assert_eq!(h["active_streams"].as_u64(), Some(2));

        // 3rd SSE stream MUST be rejected with 503 Service Unavailable.
        let (st3, _body3, _t3) = open_sse(addr).await;
        assert_eq!(st3, StatusCode::SERVICE_UNAVAILABLE);

        handle.shutdown().await;
    }

    // 4c. Global HTTP in-flight request cap returns 503 while /v2/health stays 200 OK.
    {
        let dir = TempDir::new().expect("tempdir");
        let raw_storage = Arc::new(
            RocksDbStorage::open(
                dir.path(),
                StorageConfig::default(),
                Arc::new(NoopPublisher),
            )
            .expect("open"),
        );
        raw_storage
            .put("cap", b"hold", b"val", Ack::Flush, ExpectedVersion::Any)
            .expect("put");
        let barrier = Arc::new(Barrier::new(2));
        let spy = Arc::new(SpyStorage {
            inner: raw_storage,
            wal_flush_called: Arc::new(AtomicBool::new(false)),
            fail_wal_flush: false,
            get_barrier: Some(Arc::clone(&barrier)),
            scan_pause: Mutex::new(None),
            after_truncated_scan_pause: Mutex::new(None),
            graph: Mutex::default(),
            write_pauses: Mutex::default(),
        });
        let signal_cfg = SignalConfig::default();
        let ring = Arc::new(SignalRing::new(signal_cfg));
        let broker = Arc::new(SignalBroker::new(
            Arc::clone(&spy) as Arc<dyn StorageEngine>,
            ring,
            signal_cfg,
        ));
        let server = MembusServer::new(
            spy as Arc<dyn StorageEngine>,
            broker,
            ServerConfig {
                max_http_in_flight: 1,
                ..ServerConfig::default()
            },
        );
        let handle = server
            .bind_http("127.0.0.1:0".parse().unwrap())
            .await
            .expect("bind");
        let Endpoint::Http(addr) = *handle.endpoint() else {
            panic!("expected Http");
        };

        // Start request #1 which blocks inside SpyStorage::get("cap", b"hold").
        let req1_task = tokio::spawn(async move {
            http1_call_with_headers(addr, Method::GET, "/v2/kv/cap/hold", None).await
        });

        // Synchronize until request #1 is definitely inside the handler holding the sole permit.
        let b_enter = Arc::clone(&barrier);
        tokio::task::spawn_blocking(move || b_enter.wait())
            .await
            .expect("enter barrier");

        // Request #2 on data-plane MUST receive 503 Service Unavailable.
        let (st2, _, _) =
            http1_call_with_headers(addr, Method::GET, "/v2/kv/cap/other", None).await;
        assert_eq!(st2, StatusCode::SERVICE_UNAVAILABLE);

        // /v2/health remains 200 OK during data-plane saturation!
        let (st_health, _, _) =
            http1_call_with_headers(addr, Method::GET, "/v2/health", None).await;
        assert_eq!(st_health, StatusCode::OK);

        // Release request #1 and verify completion.
        let b_exit = Arc::clone(&barrier);
        tokio::task::spawn_blocking(move || b_exit.wait())
            .await
            .expect("exit barrier");
        let (st1, _, _) = req1_task.await.expect("req1 join");
        assert_eq!(st1, StatusCode::OK);

        handle.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_write_dispatch_refuses_without_mutation_and_drains_after_disconnect() {
    use membus::{GraphEdgeEntry, MutationOp};
    use tokio::io::AsyncWriteExt;
    use tokio::sync::oneshot;
    use tokio::time::timeout;

    let dir = TempDir::new().unwrap();
    let storage = Arc::new(
        RocksDbStorage::open_observed(
            dir.path(),
            StorageConfig {
                admission: membus::storage::AdmissionConfig {
                    max_in_flight_bytes: 4 * 1024,
                    retry_after_ms: 7,
                    ..Default::default()
                },
                ..StorageConfig::default()
            },
            Arc::new(NoopPublisher),
        )
        .unwrap(),
    );
    let (first_entered, first_ready) = oneshot::channel();
    let (second_entered, second_ready) = oneshot::channel();
    let (release_first, first_barrier) = mpsc::channel();
    let (release_second, second_barrier) = mpsc::channel();
    let spy: Arc<dyn StorageEngine> = Arc::new(SpyStorage {
        inner: Arc::clone(&storage),
        wal_flush_called: Arc::new(AtomicBool::new(false)),
        fail_wal_flush: false,
        get_barrier: None,
        scan_pause: Mutex::default(),
        after_truncated_scan_pause: Mutex::default(),
        graph: Mutex::default(),
        write_pauses: Mutex::new(vec![
            (second_entered, second_barrier),
            (first_entered, first_barrier),
        ]),
    });
    let signals = SignalConfig::default();
    let broker = Arc::new(SignalBroker::new(
        Arc::clone(&spy),
        Arc::new(SignalRing::new(signals)),
        signals,
    ));
    let server = MembusServer::new(
        spy,
        broker,
        ServerConfig {
            max_http_write_workers: 2,
            ..ServerConfig::default()
        },
    );
    let handle = server
        .bind_http("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let Endpoint::Http(addr) = *handle.endpoint() else {
        panic!("expected HTTP");
    };
    let initial_seq = storage.latest_seq();
    let initial_admission = storage.admission_observation().unwrap();
    let mutation = |key: &[u8]| IndexedMutation {
        mutation: WriteMutation {
            namespace: "dispatch".into(),
            key: key.to_vec(),
            op: MutationOp::Put {
                value: b"value".to_vec(),
            },
        },
        indexes: None,
        search_op: None,
    };
    let body = json!({"ack": "Flush", "mutations": [mutation(b"once")]});
    let raw_body = body.to_string();
    let mut disconnected = TcpStream::connect(addr).await.unwrap();
    disconnected
        .write_all(
            format!(
                "POST /v2/tx HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\n\
             X-Membus-Idempotency-Key: once\r\nContent-Length: {}\r\n\r\n{raw_body}",
                raw_body.len(),
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    timeout(Duration::from_secs(5), first_ready)
        .await
        .unwrap()
        .unwrap();

    let peer = tokio::spawn(http1_call(
        addr,
        Method::POST,
        "/v2/tx",
        Some(body.clone()),
        Some("once"),
    ));
    timeout(Duration::from_secs(5), second_ready)
        .await
        .unwrap()
        .unwrap();
    let assert_refused = |method, path, body| {
        let storage = &storage;
        async move {
            let (status, headers, reply) = timeout(
                Duration::from_millis(100),
                http1_call(addr, method, path, Some(body), None),
            )
            .await
            .expect("saturated write must be refused without waiting for a worker");
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(headers["retry-after"], "1");
            assert_eq!(headers["x-membus-retry-after-ms"], "10");
            let reply: Value = serde_json::from_slice(&reply).unwrap();
            assert_eq!(reply["error"], "busy");
            assert_eq!(
                reply["detail"],
                json!({"gate": "write_dispatch", "retry_after_ms": 10})
            );
            assert!(storage.get("dispatch", b"refused").unwrap().is_none());
            assert_eq!(storage.latest_seq(), initial_seq);
        }
    };
    assert_refused(
        Method::POST,
        "/v2/tx",
        json!({"ack": "Flush", "mutations": [mutation(b"refused")]}),
    )
    .await;
    drop(disconnected);
    // Hold both workers beyond the queue deadline. The disconnected one still owns its slot.
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_refused(
        Method::PUT,
        "/v2/kv/dispatch/refused",
        json!({"ack": "Flush", "value_utf8": "forbidden"}),
    )
    .await;
    assert_eq!(
        http1_call_with_headers(addr, Method::GET, "/v2/health", None)
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        http1_call_with_headers(addr, Method::GET, "/v2/kv/dispatch/once", None)
            .await
            .0,
        StatusCode::NOT_FOUND
    );

    release_first.send(()).unwrap();
    let original_seq = timeout(Duration::from_secs(5), async {
        loop {
            if let Some(record) = storage.get("dispatch", b"once").unwrap() {
                break record.meta.version;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("the disconnected worker must finish its Flush commit");
    release_second.send(()).unwrap();
    let (status, headers, result) = timeout(Duration::from_secs(5), peer)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["x-membus-idempotent-replay"], "true");
    let result: Value = serde_json::from_slice(&result).unwrap();
    assert_eq!(result["seq"], original_seq);
    assert_eq!(original_seq, initial_seq + 1);
    let gate = timeout(Duration::from_secs(5), async {
        loop {
            let cut = storage.admission_observation().unwrap();
            if cut.in_flight_ops == 0 && cut.in_flight_bytes == 0 {
                break cut;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("both workers must release their storage permits");
    assert_eq!(gate.granted - initial_admission.granted, 2);
    assert_eq!(gate.released - initial_admission.released, 2);
    assert_eq!(
        gate.idempotent_replays - initial_admission.idempotent_replays,
        1
    );
    assert_eq!(storage.latest_seq(), original_seq);
    assert_eq!(
        storage
            .scan_deltas_after(initial_seq, 4)
            .unwrap()
            .entries
            .len(),
        1
    );
    assert!(storage.get("dispatch", b"refused").unwrap().is_none());

    let (status, headers, _) = http1_call(
        addr,
        Method::POST,
        "/v2/tx",
        Some(json!({"ack": "Flush", "mutations": [mutation(b"different")]})),
        Some("once"),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(!headers.contains_key("retry-after"));

    let (status, headers, reply) = http1_call_with_headers(
        addr,
        Method::PUT,
        "/v2/kv/dispatch/too-large",
        Some(json!({"ack": "Flush", "value_utf8": "x".repeat(4096)})),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(headers["retry-after"], "1");
    assert_eq!(headers["x-membus-retry-after-ms"], "7");
    let reply: Value = serde_json::from_slice(&reply).unwrap();
    assert_eq!(
        reply["detail"],
        json!({"gate": "storage_bytes", "retry_after_ms": 7})
    );
    assert_eq!(storage.latest_seq(), original_seq);

    let mut mixed = mutation(b"mixed");
    mixed.indexes = Some(IndexMutations {
        ordered: vec![],
        edges: vec![GraphEdgeEntry {
            index_id: "edges".into(),
            src_id: b"mixed".to_vec(),
            rel_label: b"links".to_vec(),
            dst_id: b"once".to_vec(),
            meta: vec![],
        }],
    });
    mixed.search_op = Some(SearchLogOp::Index(SearchDocument {
        namespace: "dispatch".into(),
        doc_id: "mixed".into(),
        kind: "fixture".into(),
        title: "dispatch".into(),
        body: "follow up".into(),
        tags: vec![],
        visibility: SearchVisibility::Public,
    }));
    let (status, _, reply) = http1_call(
        addr,
        Method::POST,
        "/v2/tx",
        Some(json!({"ack": "Flush", "mutations": [mixed]})),
        Some("follow-up"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reply:?}");
    let result: Value = serde_json::from_slice(&reply).unwrap();
    assert_eq!(result["seq"], original_seq + 1);
    let delta = storage.scan_deltas_after(original_seq, 1).unwrap();
    assert_eq!(delta.entries[0].mutations.len(), 1);
    assert_eq!(result["search_sync"], "deferred");
    let change = &delta.entries[0].mutations[0];
    assert_eq!(change.key, b"mixed");
    assert_eq!(change.indexes.as_ref().unwrap().edges[0].dst_id, b"once");
    assert!(matches!(change.search_op, Some(SearchLogOp::Index(_))));
    assert_eq!((storage.in_flight_ops(), storage.in_flight_bytes()), (0, 0));
    handle.shutdown().await;
}

#[test]
fn http_lease_renewal_stays_responsive_during_prefix_and_flush_saturation() {
    use serde_json::{json, Value};
    use tokio::sync::oneshot;
    use tokio::time::timeout;

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(2)
        .enable_all()
        .build()
        .expect("test runtime");
    runtime.block_on(async {
        // With two permits the bulk gate is full. With three, the shared blocking pool
        // alone is full, so merely bypassing the bulk gate would still leave renewal waiting.
        for max_http_in_flight in [2, 3] {
            let dir = TempDir::new().expect("tempdir");
            let raw_storage = Arc::new(
                RocksDbStorage::open(
                    dir.path(),
                    StorageConfig::default(),
                    Arc::new(NoopPublisher),
                )
                .expect("open storage"),
            );
            let seed = vec![b'x'; 64 * 1024];
            for i in 0..16 {
                raw_storage
                    .put(
                        "saturation",
                        format!("scan/{i:02}").as_bytes(),
                        &seed,
                        Ack::Fast,
                        ExpectedVersion::Absent,
                    )
                    .expect("seed span");
            }
            let (scan_entered, scan_ready) = oneshot::channel();
            let (write_entered, write_ready) = oneshot::channel();
            let (resume_scan, scan_pause) = mpsc::channel();
            let (resume_write, write_pause) = mpsc::channel();
            let spy: Arc<dyn StorageEngine> = Arc::new(SpyStorage {
                inner: Arc::clone(&raw_storage),
                wal_flush_called: Arc::new(AtomicBool::new(false)),
                fail_wal_flush: false,
                get_barrier: None,
                scan_pause: Mutex::new(Some((scan_entered, scan_pause))),
                after_truncated_scan_pause: Mutex::new(None),
                graph: Mutex::default(),
                write_pauses: Mutex::new(vec![(write_entered, write_pause)]),
            });
            let signals = SignalConfig::default();
            let broker = Arc::new(SignalBroker::new(
                Arc::clone(&spy),
                Arc::new(SignalRing::new(signals)),
                signals,
            ));
            let server = MembusServer::new(
                spy,
                broker,
                ServerConfig {
                    max_http_in_flight,
                    ..ServerConfig::default()
                },
            );
            let handle = server
                .bind_http("127.0.0.1:0".parse().unwrap())
                .await
                .expect("bind HTTP");
            let Endpoint::Http(addr) = *handle.endpoint() else {
                panic!("expected HTTP");
            };
            let lease = json!({
                "namespace": "saturation", "resource": "task", "holder": "worker",
                "ttl_ms": 30_000
            });
            let (status, _, body) =
                http1_call_with_headers(addr, Method::POST, "/v2/leases/acquire", Some(lease))
                    .await;
            assert_eq!(status, StatusCode::OK);
            let original: Value = serde_json::from_slice(&body).expect("original lease");

            let scan = tokio::spawn(http1_call_with_headers(
                addr,
                Method::POST,
                "/v2/scan/prefix",
                Some(json!({
                    "namespace": "saturation", "prefix_utf8": "scan/", "limit": 16,
                    "max_bytes": 2 * 1024 * 1024, "projection": "records-base64/1"
                })),
            ));
            let value = "w".repeat(256 * 1024);
            let write = tokio::spawn(http1_call_with_headers(
                addr,
                Method::PUT,
                "/v2/kv/saturation/durable",
                Some(json!({"value_utf8": value, "ack": "Flush", "expected": "Absent"})),
            ));
            timeout(Duration::from_secs(5), async {
                scan_ready.await.expect("scan entered with a snapshot");
                write_ready
                    .await
                    .expect("Flush write entered the storage path");
            })
            .await
            .expect("both bulk workers occupied");

            let renewal = json!({
                "namespace": original["namespace"], "resource": original["resource"],
                "holder": original["holder"], "generation": original["generation"],
                "token": original["token"], "ttl_ms": 60_000
            });
            let started = std::time::Instant::now();
            let response = timeout(
                Duration::from_secs(2),
                http1_call_with_headers(addr, Method::POST, "/v2/leases/renew", Some(renewal)),
            )
            .await;
            eprintln!(
                "bulk limit {max_http_in_flight}, renewal {:?}",
                started.elapsed()
            );

            if max_http_in_flight == 2 {
                let (status, _, _) =
                    http1_call_with_headers(addr, Method::GET, "/v2/kv/saturation/durable", None)
                        .await;
                assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
            }
            resume_scan.send(()).expect("release scan");
            resume_write.send(()).expect("release write");

            let (status, _, body) = response.expect("renewal timed out behind bulk workers");
            assert_eq!(status, StatusCode::OK, "renewal blocked by bulk admission");
            let renewed: Value = serde_json::from_slice(&body).expect("renewed lease");
            assert_eq!(renewed["generation"], original["generation"]);
            assert_eq!(renewed["token"], original["token"]);
            assert!(renewed["expires_at_ms"].as_u64() > original["expires_at_ms"].as_u64());
            let (scan_status, _, scan_body) = scan.await.expect("scan task");
            assert_eq!(scan_status, StatusCode::OK);
            let page: Value = serde_json::from_slice(&scan_body).expect("prefix page");
            assert_eq!(page["records"].as_array().unwrap().len(), 16);
            assert_eq!(write.await.expect("write task").0, StatusCode::OK);
            assert_eq!(
                raw_storage
                    .get("saturation", b"durable")
                    .unwrap()
                    .unwrap()
                    .value,
                value.as_bytes(),
            );
            handle.shutdown().await;
        }
    });
}

// ============================================================================
// 5. Multi-Threaded OwnedSnapshot Lifetime / Concurrency / Compaction Stress
// ============================================================================

#[test]
fn owned_snapshot_multithreaded_concurrency_compaction_and_outliving_storage() {
    let dir = TempDir::new().expect("tempdir");
    let storage = Arc::new(
        RocksDbStorage::open(
            dir.path(),
            StorageConfig {
                bg_sync_interval: None,
                ..StorageConfig::default()
            },
            Arc::new(NoopPublisher),
        )
        .expect("open storage"),
    );

    // Seed baseline v0 dataset.
    for i in 0..100u32 {
        let key = format!("k{i:04}");
        let val = format!("baseline-v0-{i:04}");
        storage
            .put(
                "stress",
                key.as_bytes(),
                val.as_bytes(),
                Ack::Fast,
                ExpectedVersion::Any,
            )
            .expect("seed put");
    }

    // Pin 8 concurrent MVCC snapshots at baseline state.
    let snapshots: Vec<OwnedSnapshot> = (0..8)
        .map(|_| storage.open_snapshot().expect("open snapshot"))
        .collect();
    assert_eq!(storage.active_snapshots(), 8);

    let start_barrier = Arc::new(Barrier::new(12)); // 8 readers + 4 writers
    let done_writing = Arc::new(AtomicBool::new(false));

    // Spawn 4 writers hammering overwrites and manual RocksDB compactions.
    let mut writer_handles = Vec::new();
    for w in 0..4u32 {
        let st = Arc::clone(&storage);
        let b = Arc::clone(&start_barrier);
        writer_handles.push(thread::spawn(move || {
            b.wait();
            for round in 0..25u32 {
                for i in 0..100u32 {
                    let key = format!("k{i:04}");
                    let val = format!("writer-{w}-round-{round}-{i:04}");
                    st.put(
                        "stress",
                        key.as_bytes(),
                        val.as_bytes(),
                        Ack::Fast,
                        ExpectedVersion::Any,
                    )
                    .expect("concurrent put");
                }
                if round % 8 == 0 {
                    st.compact_all().expect("manual compaction");
                }
            }
        }));
    }

    // Spawn 8 snapshot readers continuously verifying snapshot isolation under heavy compaction,
    // returning their OwnedSnapshot handles so we can drop them AFTER RocksDbStorage is dropped.
    let mut reader_handles = Vec::new();
    for snap in snapshots {
        let st = Arc::clone(&storage);
        let b = Arc::clone(&start_barrier);
        let done = Arc::clone(&done_writing);
        reader_handles.push(thread::spawn(move || {
            b.wait();
            let mut iterations = 0usize;
            while !done.load(Ordering::Acquire) || iterations < 5 {
                let page = st
                    .scan_prefix(
                        &snap,
                        "stress",
                        b"k",
                        &ScanOptions {
                            after_key: None,
                            limit: 200,
                            max_bytes: 1024 * 1024,
                        },
                    )
                    .expect("scan_prefix in snapshot");
                assert_eq!(page.records.len(), 100);
                for (idx, rec) in page.records.iter().enumerate() {
                    let expected = format!("baseline-v0-{idx:04}");
                    assert_eq!(rec.value, expected.as_bytes());
                }
                iterations += 1;
            }
            snap
        }));
    }

    for wh in writer_handles {
        wh.join().expect("writer thread");
    }
    done_writing.store(true, Ordering::Release);

    let surviving_snaps: Vec<OwnedSnapshot> = reader_handles
        .into_iter()
        .map(|rh| rh.join().expect("reader thread"))
        .collect();
    assert_eq!(surviving_snaps.len(), 8);

    // Drop the final RocksDbStorage handle COMPLETELY while all 8 OwnedSnapshots are still alive!
    drop(storage);

    // Concurrently drop all 8 surviving snapshots across 8 threads after RocksDbStorage is gone.
    let drop_barrier = Arc::new(Barrier::new(8));
    let drop_threads: Vec<_> = surviving_snaps
        .into_iter()
        .map(|snap| {
            let b = Arc::clone(&drop_barrier);
            thread::spawn(move || {
                b.wait();
                assert!(snap.snapshot_seq() >= 100);
                drop(snap);
            })
        })
        .collect();
    for dt in drop_threads {
        dt.join().expect("snapshot drop thread");
    }
}

// ============================================================================
// 6. CLI Help Exit Code 0 + New Hardening Flag Parsing
// ============================================================================

#[test]
fn cli_help_exits_zero_to_stdout_and_new_serve_flags_parse() {
    let bin = env!("CARGO_BIN_EXE_membus");
    for args in [
        vec!["--help"],
        vec!["-h"],
        vec!["help"],
        vec!["serve", "--help"],
        vec!["health", "--help"],
        vec!["checkpoint", "--help"],
        vec!["diag", "--help"],
    ] {
        let mut command = ProcessCommand::new(bin);
        #[cfg(windows)]
        std::os::windows::process::CommandExt::creation_flags(&mut command, 0x08000000);
        let out = command.args(&args).output().expect("spawn membus --help");
        assert!(
            out.status.success(),
            "membus {:?} should exit 0, got {:?}; stderr={}",
            args,
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains("Usage:"),
            "membus {:?} stdout missing Usage header: {stdout}",
            args
        );
        assert!(
            out.stderr.is_empty(),
            "membus {:?} wrote unexpected stderr: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // `diag inspect --data-dir help` must NOT treat positional "help" as a help flag.
    let diag_help_dir = parse_args(["diag", "inspect", "--data-dir", "help"])
        .expect("parse diag inspect --data-dir help");
    assert!(matches!(
        diag_help_dir,
        Command::Diag(membus::cli::diag::DiagCommand::Inspect { ref data_dir })
            if data_dir == Path::new("help")
    ));
    assert!(matches!(
        parse_args(["diag", "help"]).expect("parse diag help"),
        Command::Help(_)
    ));

    let parsed = parse_args([
        "serve",
        "--data-dir",
        "state",
        "--http-listen",
        "0.0.0.0:8443",
        "--http-tls-cert",
        "srv.pem",
        "--http-tls-key",
        "srv.key",
        "--http-tls-client-ca",
        "ca.pem",
        "--allow-insecure-non-loopback",
        "--public-health-probe",
        "--max-http-in-flight",
        "512",
        "--max-active-streams",
        "256",
        "--max-active-snapshots",
        "128",
        "--query-timeout-ms",
        "15000",
    ])
    .expect("parse hardened serve flags");
    match parsed {
        Command::Serve(a) => {
            assert_eq!(a.http_tls_cert.as_deref(), Some(Path::new("srv.pem")));
            assert_eq!(a.http_tls_key.as_deref(), Some(Path::new("srv.key")));
            assert_eq!(a.http_tls_client_ca.as_deref(), Some(Path::new("ca.pem")));
            assert!(a.allow_insecure_non_loopback);
            assert!(a.public_health_probe);
            assert_eq!(a.max_http_in_flight, Some(512));
            assert_eq!(a.max_active_streams, Some(256));
            assert_eq!(a.max_active_snapshots, Some(128));
            assert_eq!(a.query_timeout_ms, Some(15000));
        }
        other => panic!("expected Serve, got {other:?}"),
    }
}

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde_json::{json, Value};

#[tokio::test]
async fn graph_chain_counts_posting_gaps_per_attempt_without_changing_readback() {
    let dir = TempDir::new().unwrap();
    let (storage, _search, server) =
        open_test_stack(&dir, StorageConfig::default(), ServerConfig::default());
    let handle = server
        .bind_http("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let Endpoint::Http(addr) = *handle.endpoint() else {
        panic!("expected HTTP");
    };
    let value = br#"{"relations":[{"relation":"links","target":"b"}]}"#;
    let put = |key: &str, body: &[u8], indexes: Value| {
        json!({
            "mutation": {"namespace": "project", "key": key.as_bytes(), "op": {"Put": {"value": body}}},
            "indexes": indexes,
        })
    };
    let indexes = |source: &str| {
        json!({"ordered": [], "edges": [{
            "index_id": "links", "src_id": source.as_bytes(), "rel_label": b"links", "dst_id": b"b", "meta": []
        }]})
    };
    let previous = storage
        .put_indexed(
            "project",
            b"a",
            b"{}",
            Ack::Fast,
            ExpectedVersion::Absent,
            Some(&serde_json::from_value(indexes("a")).unwrap()),
            None,
        )
        .unwrap();
    let chain = json!({
        "capability": "graph-plan/1", "namespace": "project", "storage_epoch": storage.epoch(),
        "heads": [
            {"key_b64": STANDARD.encode("a"), "version": previous.seq,
             "value_sha256": membus::types::encode_sha256_hex(&Sha256::digest(b"{}").into())},
            {"key_b64": STANDARD.encode("b")}, {"key_b64": STANDARD.encode("c")},
        ],
        "mutations": [
            put("a", value, Value::Null),
            put("b", br#"{"relations":[]}"#, Value::Null),
            put("c", value, indexes("c")),
        ],
        "fields": ["/relations"], "max_stored_bytes": 8192, "max_proof_bytes": 4096,
    });
    let post = |body| {
        http1_call(
            addr,
            Method::POST,
            "/v2/graph/chain",
            Some(body),
            Some("gap"),
        )
    };
    let mut invalid = chain.clone();
    invalid["heads"].as_array_mut().unwrap().pop();
    assert_eq!(post(invalid).await.0, StatusCode::BAD_REQUEST);

    let mut committed_seq = None;
    for attempt in 1..=2 {
        let (status, headers, body) = post(chain.clone()).await;
        assert_eq!(status, StatusCode::OK, "{body:?}");
        if attempt == 2 {
            assert_eq!(headers["x-membus-idempotent-replay"], "true");
        }
        let receipt: Value = serde_json::from_slice(&body).unwrap();
        let seq = receipt["seq"].as_u64().unwrap();
        assert_eq!(*committed_seq.get_or_insert(seq), seq);
        assert_eq!(receipt["readback"]["status"], "verified");
        assert_eq!(
            receipt["readback"]["records"][0]["fields"]["/relations"][0]["target"],
            "b"
        );

        let (status, _, body) =
            http1_call_with_headers(addr, Method::GET, "/v2/health", None).await;
        assert_eq!(status, StatusCode::OK);
        let health: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(health["posting_gap_writes_total"], attempt);
        assert_eq!(health["posting_gap_writes"], json!({"project": attempt}));
    }
    handle.shutdown().await;
}

#[tokio::test]
async fn graph_plan_projects_posting_owners_and_guards_the_complete_write_set() {
    use membus::{GraphEdgeEntry, MutationOp};

    let dir = TempDir::new().expect("tempdir");
    let (storage, _search, server) =
        open_test_stack(&dir, StorageConfig::default(), ServerConfig::default());
    let handle = server
        .bind_http("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let Endpoint::Http(addr) = *handle.endpoint() else {
        panic!("expected HTTP");
    };
    let payload = br#"{"title":"first","nullable":null,"private":"payload"}"#;
    let put = |key: &[u8], value: &[u8]| IndexedMutation {
        mutation: WriteMutation {
            namespace: "project".to_owned(),
            key: key.to_vec(),
            op: MutationOp::Put {
                value: value.to_vec(),
            },
        },
        indexes: Some(IndexMutations {
            ordered: Vec::new(),
            edges: vec![GraphEdgeEntry {
                index_id: "editions".to_owned(),
                src_id: key.to_vec(),
                rel_label: b"belongs".to_vec(),
                dst_id: b"root".to_vec(),
                meta: Vec::new(),
            }],
        }),
        search_op: None,
    };
    let seeded = storage
        .commit_indexed_tx(&[], &[put(b"a", payload), put(b"b", payload)], Ack::Fast)
        .unwrap();
    let post = |path, body, idempotency_key| {
        http1_call(addr, Method::POST, path, Some(body), idempotency_key)
    };
    let source = json!({
        "kind": "postings", "index_id": "editions", "direction": "In",
        "node_b64": STANDARD.encode("root"), "relation_b64": STANDARD.encode("belongs"),
    });
    let request = json!({
        "capability": "graph-plan/1", "namespace": "project", "source": source,
        "projection": {"fields": ["/title", "/nullable", "/missing"]},
        "limit": 2, "max_stored_bytes": 8192, "max_proof_bytes": 4096,
    });
    let (status, _, response) = post("/v2/graph/select", request.clone(), None).await;
    assert_eq!(status, StatusCode::OK);
    let page: Value = serde_json::from_slice(&response).unwrap();
    let sha = membus::types::encode_sha256_hex(&Sha256::digest(payload).into());
    assert_eq!(page["complete"], true);
    assert_eq!(
        page["records"],
        json!([
            {"key_b64": STANDARD.encode("a"), "version": seeded.seq, "value_sha256": sha,
             "fields": {"/title": "first", "/nullable": null}},
            {"key_b64": STANDARD.encode("b"), "version": seeded.seq, "value_sha256": sha,
             "fields": {"/title": "first", "/nullable": null}},
        ])
    );
    let mut chain = json!({
        "capability": "graph-plan/1", "namespace": "project", "storage_epoch": seeded.epoch,
        "heads": [
            {"key_b64": STANDARD.encode("a"), "version": seeded.seq, "value_sha256": sha},
            {"key_b64": STANDARD.encode("b"), "version": seeded.seq, "value_sha256": "0".repeat(64)}
        ],
        "mutations": [put(b"a", br#"{"title":"second"}"#), put(b"b", br#"{"title":"third"}"#)],
        "fields": ["/title"], "max_stored_bytes": 8192, "max_proof_bytes": 4096,
    });
    let (status, _, _) = post("/v2/graph/chain", chain.clone(), Some("stale")).await;
    assert_eq!(status, StatusCode::CONFLICT);
    for key in [b"a", b"b"] {
        assert_eq!(storage.get("project", key).unwrap().unwrap().value, payload);
    }

    chain["heads"][1]["value_sha256"] = json!(sha);
    let (status, _, echoed) = post("/v2/graph/chain", chain.clone(), Some("operation")).await;
    assert_eq!(status, StatusCode::OK);
    let first: Value = serde_json::from_slice(&echoed).unwrap();
    assert_eq!(first["readback"]["status"], "verified");
    assert_eq!(
        first["readback"]["records"][0]["fields"],
        json!({"/title":"second"})
    );
    assert_eq!(
        first["readback"]["records"][1]["fields"],
        json!({"/title":"third"})
    );

    storage
        .put(
            "project",
            b"a",
            br#"{"title":"later"}"#,
            Ack::Fast,
            ExpectedVersion::Any,
        )
        .unwrap();
    let (status, headers, echoed) = post("/v2/graph/chain", chain, Some("operation")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["x-membus-idempotent-replay"], "true");
    let replay: Value = serde_json::from_slice(&echoed).unwrap();
    assert_eq!(replay["seq"], first["seq"]);
    assert_eq!(
        replay["readback"],
        json!({"status":"unverified","reason":"head_changed"})
    );
    handle.shutdown().await;
}

#[test]
fn hardening_bounds_reject_unbounded_replication_cas_list_and_batch_options() {
    let dir = TempDir::new().unwrap();
    let cfg = StorageConfig {
        bg_sync_interval: None,
        ..StorageConfig::default()
    };
    let max_scan_limit = cfg.max_scan_limit;
    let storage = RocksDbStorage::open(dir.path(), cfg, Arc::new(NoopPublisher)).unwrap();

    // 1. Replication rejects u64::MAX HLC-pinning timestamps and malformed node IDs.
    let bad_ts_delta = ReplicatedDelta {
        stamp: ReplicationStamp {
            timestamp_ms: u64::MAX,
            origin_node_id: "peer-a".to_owned(),
            origin_seq: 1,
            value_sha256: [0u8; 32],
        },
        namespace: "ns".to_owned(),
        key: b"k".to_vec(),
        op: membus::MutationOp::Put {
            value: b"v".to_vec(),
        },
        preserve_indexes: false,
        indexes: None,
        search_op: None,
        idempotency_receipt: None,
    };
    assert!(matches!(
        storage.apply_replicated_delta("local-node", &bad_ts_delta, Ack::Fast),
        Err(MembusError::InvalidArgument(_))
    ));

    let bad_node_stamp = ReplicationStamp {
        timestamp_ms: 100,
        origin_node_id: "bad\0node".to_owned(),
        origin_seq: 2,
        value_sha256: [0u8; 32],
    };
    assert!(matches!(
        storage.append_replicated_search_ops(&bad_node_stamp, &[], Ack::Fast),
        Err(MembusError::InvalidArgument(_))
    ));

    let max_ts_stamp = ReplicationStamp {
        timestamp_ms: u64::MAX,
        origin_node_id: "peer-a".to_owned(),
        origin_seq: 3,
        value_sha256: [0u8; 32],
    };
    assert!(matches!(
        storage.append_replicated_search_ops(&max_ts_stamp, &[], Ack::Fast),
        Err(MembusError::InvalidArgument(_))
    ));

    // 2. CAS inventory listing rejects limit == 0 and limit > max_scan_limit.
    assert!(matches!(
        storage.list_cas_blobs("ns", None, 0),
        Err(MembusError::InvalidArgument(_))
    ));
    assert!(matches!(
        storage.list_cas_blobs("ns", None, max_scan_limit + 1),
        Err(MembusError::InvalidArgument(_))
    ));

    // 3. Batch neighbor queries cap max_bytes above 64 MiB.
    let snap = storage.open_snapshot().unwrap();
    let huge_opts = membus::BatchNeighborOptions {
        max_bytes: 128 * 1024 * 1024,
        ..membus::BatchNeighborOptions::default()
    };
    assert!(matches!(
        storage.batch_neighbors(&snap, "ns", "idx", &[b"n1".to_vec()], &huge_opts, &|_| true),
        Err(MembusError::InvalidArgument(_))
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn timed_out_first_pages_leave_no_retained_views() {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine as _;
    use serde_json::{json, Value};
    use tokio::sync::oneshot;

    async fn active_snapshots(addr: SocketAddr) -> u64 {
        let (status, _, body) =
            http1_call_with_headers(addr, Method::GET, "/v2/health", None).await;
        assert_eq!(status, StatusCode::OK);
        let health: Value = serde_json::from_slice(&body).expect("health json");
        health["active_snapshots"]
            .as_u64()
            .expect("active_snapshots gauge")
    }

    let dir = TempDir::new().expect("tempdir");
    let signal_cfg = SignalConfig::default();
    let ring = Arc::new(SignalRing::new(signal_cfg));
    let raw_storage = Arc::new(
        RocksDbStorage::open(
            dir.path(),
            StorageConfig::default(),
            Arc::clone(&ring) as Arc<dyn SignalPublisher>,
        )
        .expect("open storage"),
    );
    raw_storage
        .put(
            "inventory",
            b"to-k00000",
            b"v0",
            Ack::Fast,
            ExpectedVersion::Absent,
        )
        .expect("seed first row");
    raw_storage
        .put(
            "inventory",
            b"to-k00001",
            b"v1",
            Ack::Fast,
            ExpectedVersion::Absent,
        )
        .expect("seed second row");

    let (truncated_entered, mut truncated_ready) = oneshot::channel();
    let (resume_tx, resume_rx) = mpsc::channel();
    let spy: Arc<dyn StorageEngine> = Arc::new(SpyStorage {
        inner: Arc::clone(&raw_storage),
        wal_flush_called: Arc::new(AtomicBool::new(false)),
        fail_wal_flush: false,
        get_barrier: None,
        scan_pause: Mutex::new(None),
        after_truncated_scan_pause: Mutex::new(Some((truncated_entered, resume_rx))),
        graph: Mutex::default(),
        write_pauses: Mutex::default(),
    });
    let broker = Arc::new(SignalBroker::new(Arc::clone(&spy), ring, signal_cfg));
    let server = MembusServer::new(
        spy,
        broker,
        ServerConfig {
            query_timeout: Some(Duration::from_millis(200)),
            ..ServerConfig::default()
        },
    );
    let handle = server
        .bind_http("127.0.0.1:0".parse().expect("addr"))
        .await
        .expect("bind http");
    let Endpoint::Http(addr) = *handle.endpoint() else {
        panic!("expected http endpoint");
    };

    // Negative control: a non-truncated pinned scan must not trip the truncated-scan barrier
    // and must release its snapshot immediately upon completion.
    let (status, _, body) = http1_call_with_headers(
        addr,
        Method::POST,
        "/v2/scan/prefix",
        Some(json!({
            "namespace": "inventory",
            "prefix_utf8": "to-",
            "limit": 2,
            "pin": true,
            "projection": "records-base64/1"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let full_page: Value = serde_json::from_slice(&body).expect("full page json");
    assert_eq!(full_page["truncated"], json!(false));
    assert_eq!(full_page["records"].as_array().unwrap().len(), 2);
    assert!(full_page.get("snapshot_pin").is_none());
    assert!(
        matches!(
            truncated_ready.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ),
        "non-truncated scan must not satisfy the truncated-scan barrier"
    );
    assert_eq!(active_snapshots(addr).await, 0);

    // Abandoned truncated first page: hold the worker after producing a truncated page until the
    // server reports the specific scan_prefix query timeout, then verify disposal releases the pin
    // well before DEFAULT_SCAN_RETAIN_MS (30 s).
    let first_page_req = json!({
        "namespace": "inventory",
        "prefix_utf8": "to-",
        "limit": 1,
        "pin": true,
        "projection": "records-base64/1"
    });
    let timed_out_req = tokio::spawn(http1_call_with_headers(
        addr,
        Method::POST,
        "/v2/scan/prefix",
        Some(first_page_req.clone()),
    ));
    tokio::time::timeout(Duration::from_secs(5), truncated_ready)
        .await
        .expect("truncated first-page worker reached barrier")
        .expect("truncated barrier sender alive");
    assert_eq!(
        active_snapshots(addr).await,
        1,
        "blocked truncated first page must hold an active retained snapshot"
    );

    let (status, _, body) = timed_out_req.await.expect("timed-out request task");
    let timeout_body: Value = serde_json::from_slice(&body).expect("timeout json");
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{timeout_body}");
    assert_eq!(timeout_body["error"], json!("busy"), "{timeout_body}");
    let message = timeout_body["message"].as_str().unwrap_or("");
    assert!(
        message.contains("scan_prefix query timeout exceeded"),
        "expected specific scan_prefix timeout reason, got: {timeout_body}"
    );
    assert_eq!(
        active_snapshots(addr).await,
        1,
        "detached worker still holds the unsettled snapshot until released"
    );

    resume_tx.send(()).expect("release timed-out scan worker");

    let drained = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if active_snapshots(addr).await == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await;
    assert!(
        drained.is_ok(),
        "abandoned truncated first page must release its retained snapshot before expiry"
    );

    // Delivered truncated first page control: the exact same request without the barrier retains
    // a resumable snapshot handle until the final continuation completes.
    let (status, _, body) =
        http1_call_with_headers(addr, Method::POST, "/v2/scan/prefix", Some(first_page_req)).await;
    assert_eq!(status, StatusCode::OK);
    let first: Value = serde_json::from_slice(&body).expect("first page json");
    assert_eq!(first["projection"], json!("records-base64/1"));
    assert_eq!(first["truncated"], json!(true));
    assert_eq!(first["records"].as_array().unwrap().len(), 1);
    assert_eq!(
        STANDARD
            .decode(first["records"][0]["key"].as_str().expect("first key"))
            .expect("decode first key"),
        b"to-k00000"
    );
    let snapshot_seq = first["snapshot_seq"].as_u64().expect("snapshot_seq");
    let snapshot_pin = first["snapshot_pin"].as_u64().expect("snapshot_pin");
    let next_cursor = first["next_cursor"].as_str().expect("compact next_cursor");
    assert_eq!(
        active_snapshots(addr).await,
        1,
        "delivered truncated first page must retain its snapshot until continuation"
    );

    let continuation_req = json!({
        "namespace": "inventory",
        "prefix_utf8": "to-",
        "limit": 1,
        "after_key_b64": next_cursor,
        "snapshot_seq": snapshot_seq,
        "snapshot_pin": snapshot_pin,
        "projection": "records-base64/1"
    });
    let (status, _, body) = http1_call_with_headers(
        addr,
        Method::POST,
        "/v2/scan/prefix",
        Some(continuation_req.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let second: Value = serde_json::from_slice(&body).expect("second page json");
    assert_eq!(second["truncated"], json!(false));
    assert!(second.get("snapshot_pin").is_none());
    assert_eq!(second["records"].as_array().unwrap().len(), 1);
    assert_eq!(
        STANDARD
            .decode(second["records"][0]["key"].as_str().expect("second key"))
            .expect("decode second key"),
        b"to-k00001"
    );
    assert_eq!(
        active_snapshots(addr).await,
        0,
        "final continuation must release the retained snapshot"
    );

    let (status, _, body) = http1_call_with_headers(
        addr,
        Method::POST,
        "/v2/scan/prefix",
        Some(continuation_req),
    )
    .await;
    let expired: Value = serde_json::from_slice(&body).expect("expired json");
    assert_eq!(status, StatusCode::GONE, "{expired}");
    assert_eq!(expired["error"], json!("cut_expired"), "{expired}");

    handle.shutdown().await;
}

mod http_heads {
    use super::*;
    use membus::{GraphEdgeEntry, ServerHandle};
    use BatchFault::*;
    use GraphCall::*;

    const NS: &str = "heads";
    const PRESSURE: &str = "x-membus-rpc-pressure";
    const A: &[u8] = br#"{"n":1,"v":null}"#;
    const B: &[u8] = br#"{"n":2,"v":null}"#;

    struct Fixture {
        spy: Arc<SpyStorage>,
        addr: SocketAddr,
        _handle: ServerHandle,
        _dir: TempDir,
    }

    impl Fixture {
        async fn start(config: ServerConfig, auth: Option<AuthConfig>) -> Self {
            let dir = TempDir::new().unwrap();
            let signal = SignalConfig::default();
            let ring = Arc::new(SignalRing::new(signal));
            let spy = Arc::new(SpyStorage {
                inner: Arc::new(
                    RocksDbStorage::open(dir.path(), StorageConfig::default(), ring.clone())
                        .unwrap(),
                ),
                graph: Mutex::default(),
                wal_flush_called: Arc::default(),
                fail_wal_flush: false,
                get_barrier: None,
                scan_pause: Mutex::default(),
                after_truncated_scan_pause: Mutex::default(),
                write_pauses: Mutex::default(),
            });
            let broker = Arc::new(SignalBroker::new(spy.clone(), ring, signal));
            let mut server = MembusServer::new(spy.clone(), broker, config);
            if let Some(auth) = auth {
                server = server.with_auth(auth);
            }
            let handle = server
                .bind_http("127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();
            let Endpoint::Http(addr) = *handle.endpoint() else {
                panic!("expected HTTP")
            };
            Self {
                spy,
                addr,
                _handle: handle,
                _dir: dir,
            }
        }

        async fn new() -> Self {
            Self::start(ServerConfig::default(), None).await
        }

        fn put(&self, key: &[u8], value: &[u8]) -> u64 {
            self.spy
                .inner
                .put(NS, key, value, Ack::Fast, ExpectedVersion::Any)
                .unwrap()
                .seq
        }

        fn calls(&self) -> Vec<GraphCall> {
            std::mem::take(&mut self.spy.graph.lock().unwrap().calls)
        }

        fn inject(&self, faults: &[BatchFault]) {
            self.spy.graph.lock().unwrap().faults.extend(faults);
        }

        async fn request(
            &self,
            req: &Value,
            idem: Option<&str>,
            expected: StatusCode,
        ) -> (Value, Value, hyper::HeaderMap) {
            let path = if idem.is_some() {
                "/v2/graph/chain"
            } else {
                "/v2/graph/select"
            };
            let (status, headers, bytes) = http1_request(
                self.addr,
                Method::POST,
                path,
                Some(req.clone()),
                idem,
                &[(PRESSURE, "1")],
            )
            .await;
            let body: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(status, expected, "{body}");
            let pressure: Value = serde_json::from_slice(headers[PRESSURE].as_bytes()).unwrap();
            (body, pressure["cost"].clone(), headers)
        }
    }

    fn many(seq: u64, keys: &[&[u8]]) -> GraphCall {
        Many(
            seq,
            NS.to_owned(),
            keys.iter().map(|k| k.to_vec()).collect(),
        )
    }

    fn select(source: Value) -> Value {
        json!({
            "capability":"graph-plan/1", "namespace":NS, "source":source,
            "projection":{"fields":["/v","/n","/missing"]},
            "limit":64, "max_stored_bytes":8192, "max_proof_bytes":65536,
        })
    }

    fn keys(raw: &[&[u8]]) -> Value {
        select(
            json!({"kind":"keys","keys_b64":raw.iter().map(|k|STANDARD.encode(k)).collect::<Vec<_>>() }),
        )
    }

    fn sha(value: &[u8]) -> String {
        membus::types::encode_sha256_hex(&Sha256::digest(value).into())
    }

    #[tokio::test]
    async fn keys_preserve_order_misses_filters_and_exact_budgets() {
        let f = Fixture::new().await;
        let z = f.put(b"z", B);
        let a = f.put(b"a", A);
        let mut req = keys(&[b"z", b"m", b"a"]);
        let (page, cost, _) = f.request(&req, None, StatusCode::OK).await;
        assert_eq!(
            page["records"],
            json!([
                {"key_b64":"YQ==","version":a,"value_sha256":sha(A),"fields":{"/n":1,"/v":null}},
                {"key_b64":"bQ==","version":null,"value_sha256":null,"fields":{}},
                {"key_b64":"eg==","version":z,"value_sha256":sha(B),"fields":{"/n":2,"/v":null}},
            ])
        );
        assert_eq!(page["fields"], req["projection"]["fields"]);
        assert_eq!(page["complete"], true);
        assert!(page["continuation"].is_null());
        assert_eq!(
            f.calls(),
            [Open(a), many(a, &[b"a", b"m"]), many(a, &[b"z"])]
        );
        let stored = A.len() + B.len() + 2;
        let proof: usize = page["records"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p.to_string().len())
            .sum();
        assert_eq!(cost["internal_reads"], 3);
        assert_eq!(cost["stored_bytes"], stored);
        assert_eq!(cost["proof_bytes"], proof);
        req["max_stored_bytes"] = json!(stored);
        req["max_proof_bytes"] = json!(proof);
        assert_eq!(f.request(&req, None, StatusCode::OK).await.0, page);
        for (field, limit) in [("max_stored_bytes", stored), ("max_proof_bytes", proof)] {
            let mut short = req.clone();
            short[field] = json!(limit - 1);
            let (body, _, _) = f
                .request(&short, None, StatusCode::UNPROCESSABLE_ENTITY)
                .await;
            assert_eq!(body["detail"]["budget"], field);
            assert!(body.get("records").is_none());
        }
        req["projection"]["filter"] = json!({"pointer":"/n","equals":2});
        let filtered = f.request(&req, None, StatusCode::OK).await.0;
        assert_eq!(filtered["records"], json!([page["records"][2]]));
        f.calls();
        f.request(&keys(&[b"a", b"a"]), None, StatusCode::BAD_REQUEST)
            .await;
        req["continuation"] = json!(STANDARD.encode(
            json!({
                "scope_sha256":filtered["scope_sha256"],"cut":filtered["cut"],"after":[1]
            })
            .to_string()
        ));
        f.request(&req, None, StatusCode::BAD_REQUEST).await;
        assert!(f.calls().is_empty());
        f.put(b"a", b"{");
        assert_eq!(
            f.request(&keys(&[b"a"]), None, StatusCode::BAD_REQUEST)
                .await
                .0["error"],
            "invalid_argument"
        );
    }

    #[tokio::test]
    async fn key_refusal_counts_whole_witnesses_through_the_first_failure_only() {
        let f = Fixture::new().await;
        let z = f.put(b"z", B);
        let a = f.put(b"a", A);
        let seq = f.put(b"zz", b"{"); // Malformed lookahead must not replace the earlier error.
        let first = json!({"key_b64":"YQ==","version":a,"value_sha256":sha(A),
                           "fields":{"/n":1,"/v":null}});
        let missing = json!({"key_b64":"bQ==","version":null,"value_sha256":null,"fields":{}});
        let last = json!({"key_b64":"eg==","version":z,"value_sha256":sha(B),
                          "fields":{"/n":2,"/v":null}});
        let prefix = first.to_string().len() + missing.to_string().len();
        let total = prefix + last.to_string().len();
        let stored = A.len() + B.len() + 2;
        for fields in [
            json!(["/n", "/v", "/missing"]),
            json!(["/missing", "/v", "/n"]),
        ] {
            let mut req = keys(&[b"z", b"m", b"a"]);
            req["projection"]["fields"] = fields;
            req["max_proof_bytes"] = json!(total);
            req["max_stored_bytes"] = json!(stored);
            let (page, cost, _) = f.request(&req, None, StatusCode::OK).await;
            assert_eq!(page["records"], json!([first, missing, last]));
            assert_eq!(cost["proof_bytes"], total);
            assert_eq!(
                f.calls(),
                [Open(seq), many(seq, &[b"a", b"m"]), many(seq, &[b"z"])]
            );

            for (name, cap, needed) in [
                ("max_proof_bytes", 1, first.to_string().len()),
                ("max_proof_bytes", prefix, total),
                ("max_proof_bytes", total - 1, total),
                ("max_stored_bytes", stored - 1, stored),
            ] {
                for suffix in [false, true] {
                    let mut short = req.clone();
                    if suffix {
                        short["source"] =
                            keys(&[b"a", b"m", b"z", b"zz", b"zzz"])["source"].clone();
                    }
                    short[name] = json!(cap);
                    let (err, cost, _) = f
                        .request(&short, None, StatusCode::UNPROCESSABLE_ENTITY)
                        .await;
                    assert_eq!(err["error"], "size_budget_too_small");
                    assert_eq!(
                        err["detail"],
                        json!({"budget":name,"max_bytes":cap,"required_bytes":needed})
                    );
                    assert!(err.get("records").is_none());
                    assert_eq!(cost["proof_bytes"], 0);
                    let mut calls = vec![Open(seq), many(seq, &[b"a", b"m"])];
                    let mut fetched = 1 + A.len();
                    let mut decoded = A.len();
                    if cap != 1 {
                        calls.push(if suffix {
                            many(seq, &[b"z", b"zz"])
                        } else {
                            many(seq, &[b"z"])
                        });
                        fetched = stored + if suffix { 3 } else { 0 };
                        if name == "max_proof_bytes" {
                            decoded += B.len();
                        }
                    }
                    assert_eq!(f.calls(), calls);
                    assert_eq!(
                        cost["internal_reads"],
                        if cap == 1 {
                            2
                        } else if suffix {
                            4
                        } else {
                            3
                        }
                    );
                    assert_eq!(cost["stored_bytes"], fetched);
                    assert_eq!(cost["decoded_bytes"], decoded);
                }
            }
            req["projection"]["filter"] = json!({"pointer":"/n","equals":2});
            req["max_proof_bytes"] = json!(total - prefix);
            let (page, cost, _) = f.request(&req, None, StatusCode::OK).await;
            assert_eq!(page["records"], json!([last]));
            assert_eq!(cost["proof_bytes"], total - prefix);
            f.calls();
        }
    }

    #[tokio::test]
    async fn key_refusal_sizes_overlapping_fields_before_copying_them() {
        let f = Fixture::new().await;
        let text = "a\"b\n".repeat(1024);
        let value = json!({"nested":{"s":text}}).to_string();
        let version = f.put(b"k", value.as_bytes());
        let expected = json!({"key_b64":"aw==","version":version,"value_sha256":sha(value.as_bytes()),
                              "fields":{"/nested":{"s":text},"/nested/s":text}});
        let size = expected.to_string().len();
        let mut req = keys(&[b"k"]);
        for fields in [
            json!(["/nested", "/nested/s"]),
            json!(["/nested/s", "/nested"]),
        ] {
            req["projection"]["fields"] = fields;
            req["max_proof_bytes"] = json!(size);
            assert_eq!(
                f.request(&req, None, StatusCode::OK).await.0["records"],
                json!([expected])
            );
            req["max_proof_bytes"] = json!(1);
            let (err, cost, _) = f
                .request(&req, None, StatusCode::UNPROCESSABLE_ENTITY)
                .await;
            assert_eq!(err["detail"]["required_bytes"], size);
            assert_eq!(cost["proof_bytes"], 0);
            assert_eq!(cost["decoded_bytes"], value.len());
        }
    }

    #[tokio::test]
    async fn bounded_windows_and_batch_faults_do_not_truncate_or_reorder_keys() {
        let f = Fixture::new().await;
        f.put(b"a", A);
        let seq = f.put(b"b", B);
        let req = keys(&[b"b", b"a"]);
        f.request(&req, None, StatusCode::OK).await;
        assert_eq!(f.calls(), [Open(seq), many(seq, &[b"a", b"b"])]);
        for fault in [Short, Excess, Swapped, WrongTail, Crc] {
            f.inject(&[fault]);
            let (body, _, _) = f
                .request(&req, None, StatusCode::INTERNAL_SERVER_ERROR)
                .await;
            assert_eq!(body["error"], "corruption");
        }
        f.calls();
        let all: Vec<_> = (0..64u8).map(|i| vec![255, i]).collect();
        let req = keys(&all.iter().rev().map(Vec::as_slice).collect::<Vec<_>>());
        let (page, cost, _) = f.request(&req, None, StatusCode::OK).await;
        assert_eq!(page["records"].as_array().unwrap().len(), 64);
        assert_eq!(cost["internal_reads"], 64);
        let mut expected = vec![Open(seq)];
        expected.extend(
            all.chunks(2)
                .map(|pair| Many(seq, NS.to_owned(), pair.to_vec())),
        );
        assert_eq!(f.calls(), expected);
    }

    #[tokio::test]
    async fn permission_checks_precede_projection_validation_and_mixed_key_reads() {
        let auth = AuthConfig::enforced(vec![TokenBinding {
            token: "reader-token".to_owned(),
            principal: Principal {
                id: "reader".to_owned(),
                grants: vec![AclGrant {
                    namespace_pattern: NS.to_owned(),
                    key_prefix: b"a".to_vec(),
                    permissions: vec![Permission::Read],
                }],
            },
        }]);
        let f = Fixture::start(ServerConfig::default(), Some(auth)).await;
        let auth = [("authorization", "Bearer reader-token")];
        for uri in [
            "/v2/kv/heads/b?projection=keys-base64/1",
            "/v2/kv/heads/b?projection=records-base64/1",
        ] {
            assert_eq!(
                http1_request(f.addr, Method::GET, uri, None, None, &auth)
                    .await
                    .0,
                StatusCode::UNAUTHORIZED
            );
        }
        let select = "/v2/graph/select";
        assert_eq!(
            http1_request(
                f.addr,
                Method::POST,
                select,
                Some(keys(&[b"a", b"b"])),
                None,
                &auth
            )
            .await
            .0,
            StatusCode::UNAUTHORIZED
        );
        assert!(f.calls().is_empty());
        assert_eq!(
            http1_request(
                f.addr,
                Method::POST,
                select,
                Some(keys(&[b"a"])),
                None,
                &auth
            )
            .await
            .0,
            StatusCode::OK
        );
    }

    // Each posting is four bytes: node, relation, destination and owner.
    fn postings(f: &Fixture, owners: &[u8]) -> Value {
        for key in owners
            .iter()
            .copied()
            .collect::<std::collections::BTreeSet<_>>()
        {
            let edges = owners
                .iter()
                .enumerate()
                .filter(|(_, owner)| **owner == key)
                .map(|(i, _)| GraphEdgeEntry {
                    index_id: "links".to_owned(),
                    src_id: vec![b'x'],
                    rel_label: vec![b'r'],
                    dst_id: vec![b'0' + i as u8],
                    meta: vec![],
                })
                .collect();
            let value = if key == b'a' { A } else { B };
            f.spy
                .inner
                .put_indexed(
                    NS,
                    &[key],
                    value,
                    Ack::Fast,
                    ExpectedVersion::Any,
                    Some(&IndexMutations {
                        ordered: vec![],
                        edges,
                    }),
                    None,
                )
                .unwrap();
        }
        select(
            json!({"kind":"postings","index_id":"links","direction":"Out",
            "node_b64":STANDARD.encode("x"),"relation_b64":STANDARD.encode("r")}),
        )
    }

    #[tokio::test]
    async fn owner_prefetch_does_not_advance_or_poison_the_cursor() {
        let f = Fixture::new().await;
        let mut req = postings(&f, b"abacd");
        let seq = f.spy.latest_seq();
        req["projection"]["filter"] = json!({"pointer":"/n","equals":2});
        let (all, _, _) = f.request(&req, None, StatusCode::OK).await;
        assert_eq!(all["records"].as_array().unwrap().len(), 3);
        assert_eq!(
            f.calls(),
            [
                Open(seq),
                Postings(64),
                many(seq, &[b"a", b"b"]),
                many(seq, &[b"c", b"d"])
            ]
        );
        let proof = all["records"][0].to_string().len();
        req["max_proof_bytes"] = json!(proof);
        for fault in [Pass, MissingTail, WrongTail, Crc] {
            f.inject(&[Pass, fault]);
            let (page, cost, _) = f.request(&req, None, StatusCode::OK).await;
            assert_eq!(page["records"], json!([all["records"][0]]));
            assert_eq!(page["records"][0]["key_b64"], STANDARD.encode("b"));
            assert_eq!(page["complete"], false);
            assert_eq!(cost["proof_bytes"], proof);
            assert_eq!(cost["decoded_bytes"], A.len() + 2 * B.len());
            let calls = f.calls();
            assert_eq!(calls.last(), Some(&Postings(3)));
            if matches!(fault, Pass) {
                assert_eq!(cost["internal_reads"], 4);
                assert_eq!(cost["stored_bytes"], 4 * 4 + 4 * (1 + B.len()));
            }
            let mut resume = req.clone();
            resume["continuation"] = page["continuation"].clone();
            let (next, _, _) = f.request(&resume, None, StatusCode::OK).await;
            assert_eq!(next["records"][0]["key_b64"], STANDARD.encode("c"));
            assert_eq!(next["cut"], page["cut"]);
            assert_ne!(next["continuation"], page["continuation"]);
            f.calls();
        }
        req["projection"]["filter"]["equals"] = json!(9);
        let (empty, cost, _) = f.request(&req, None, StatusCode::OK).await;
        assert_eq!(empty["records"], json!([]));
        assert_eq!(empty["complete"], true);
        assert_eq!(cost["stored_bytes"], 5 * 4 + 4 * (1 + B.len()));
        req["source"]["node_b64"] = json!(STANDARD.encode("empty"));
        let (empty, cost, _) = f.request(&req, None, StatusCode::OK).await;
        assert_eq!(empty["records"], json!([]));
        assert_eq!(cost["internal_reads"], 0);
    }

    #[tokio::test]
    async fn duplicate_posting_boundary_and_cut_are_based_on_consumed_entries() {
        let f = Fixture::new().await;
        let mut req = postings(&f, b"aa");
        let required = 4 + 1 + A.len();
        req["max_stored_bytes"] = json!(required + 4);
        let (both, cost, _) = f.request(&req, None, StatusCode::OK).await;
        assert_eq!(both["records"].as_array().unwrap().len(), 1);
        assert_eq!(both["complete"], true);
        assert_eq!(cost["stored_bytes"], required + 4);
        assert_eq!(cost["internal_reads"], 1);
        req["max_stored_bytes"] = json!(required + 3);
        let (first, _, _) = f.request(&req, None, StatusCode::OK).await;
        assert_eq!(first["complete"], false);
        let mut resume = req.clone();
        resume["continuation"] = first["continuation"].clone();
        let (second, _, _) = f.request(&resume, None, StatusCode::OK).await;
        assert_eq!(first["records"], second["records"]);
        assert_eq!(second["complete"], true);
        let mut wrong = resume.clone();
        wrong["projection"]["fields"] = json!(["/n"]);
        f.request(&wrong, None, StatusCode::BAD_REQUEST).await;
        req["max_stored_bytes"] = json!(required - 1);
        let (err, cost, _) = f
            .request(&req, None, StatusCode::UNPROCESSABLE_ENTITY)
            .await;
        assert_eq!(
            err["detail"],
            json!({"budget":"max_stored_bytes","required_bytes":required,"max_bytes":required-1})
        );
        assert_eq!(cost["decoded_bytes"], A.len());
        assert_eq!(cost["proof_bytes"], 0);
        f.put(b"other", B);
        f.request(&resume, None, StatusCode::CONFLICT).await;
    }

    #[tokio::test]
    async fn posting_errors_surface_only_when_reached() {
        let f = Fixture::new().await;
        let mut req = postings(&f, b"ba");
        let seq = f.spy.latest_seq();
        let (all, _, _) = f.request(&req, None, StatusCode::OK).await;
        assert_eq!(
            f.calls(),
            [Open(seq), Postings(64), many(seq, &[b"b", b"a"])]
        );
        let required = all["records"][0].to_string().len();
        for fault in [MissingTail, Crc, WrongTail] {
            f.inject(&[fault]);
            let (err, _, _) = f
                .request(&req, None, StatusCode::INTERNAL_SERVER_ERROR)
                .await;
            assert_eq!(err["error"], "corruption");
        }
        req["max_proof_bytes"] = json!(required - 1);
        f.inject(&[Crc]);
        let (err, cost, _) = f
            .request(&req, None, StatusCode::UNPROCESSABLE_ENTITY)
            .await;
        assert_eq!(
            err["detail"],
            json!({"budget":"max_proof_bytes","required_bytes":required,"max_bytes":required-1})
        );
        assert_eq!(cost["internal_reads"], 3);
        assert_eq!(cost["stored_bytes"], 4 + 1 + B.len());
        assert_eq!(cost["decoded_bytes"], 2 * B.len());
    }

    fn chain(f: &Fixture, a: u64) -> Value {
        json!({
            "capability":"graph-plan/1", "namespace":NS,"storage_epoch":f.spy.epoch(),
            "heads":[{"key_b64":"Yg=="},{"key_b64":"YQ==","version":a,"value_sha256":sha(A)}],
            "mutations":[
                {"mutation":{"namespace":NS,"key":b"b","op":{"Put":{"value":B}}}},
                {"mutation":{"namespace":NS,"key":b"a","op":"Remove"}}
            ],
            "fields":["/n"],"max_stored_bytes":8192,"max_proof_bytes":4096,"ack":"Fast"
        })
    }

    #[tokio::test]
    async fn chain_orders_pins_and_writes_independently_and_replays_only_readback() {
        let f = Fixture::new().await;
        let a = f.put(b"a", A);
        let req = chain(&f, a);
        let idem = Some("ordered");
        f.inject(&[UnrelatedWrite]);
        let (receipt, cost, headers) = f.request(&req, idem, StatusCode::OK).await;
        let seq = receipt["seq"].as_u64().unwrap();
        assert!(seq > a);
        assert_eq!(headers["x-membus-search-sync"], "synced");
        assert_eq!(receipt["idempotent_replay"], false);
        assert_eq!(receipt["readback"]["status"], "verified");
        assert_eq!(receipt["readback"]["cut"]["snapshot_seq"], seq);
        assert_eq!(
            receipt["readback"]["records"],
            json!([
                {"key_b64":"Yg==","version":receipt["versions"][0],"value_sha256":sha(B),"fields":{"/n":2}},
                {"key_b64":"YQ==","version":null,"value_sha256":null,"fields":{}}
            ])
        );
        assert_eq!(cost["internal_reads"], 4);
        assert_eq!(cost["revalidations"], 2);
        assert_eq!(cost["stored_bytes"], A.len() + B.len() + 2);
        assert_eq!(
            f.calls(),
            [
                Lookup,
                Open(a),
                many(a, &[b"a", b"b"]),
                Commit(vec![b"a".to_vec(), b"b".to_vec()]),
                Open(seq),
                many(seq, &[b"b", b"a"])
            ]
        );
        let (replay, cost, headers) = f.request(&req, idem, StatusCode::OK).await;
        assert_eq!(headers["x-membus-idempotent-replay"], "true");
        assert_eq!(replay["seq"], seq);
        assert_eq!(replay["readback"], receipt["readback"]);
        assert_eq!(cost["internal_reads"], 2);
        assert_eq!(cost["revalidations"], 2);
        assert_eq!(f.calls(), [Lookup, Open(seq), many(seq, &[b"b", b"a"])]);

        // Simulate a delivery becoming visible between lookup and pin verification.
        f.spy.graph.lock().unwrap().miss_lookup = true;
        let (racing, _, _) = f.request(&req, idem, StatusCode::OK).await;
        assert_eq!(racing["seq"], seq);
        assert_eq!(racing["idempotent_replay"], true);
        assert_eq!(
            f.calls(),
            [
                Lookup,
                Open(seq),
                many(seq, &[b"a", b"b"]),
                Lookup,
                Open(seq),
                many(seq, &[b"b", b"a"])
            ]
        );
        let mut changed = req.clone();
        changed["fields"] = json!(["/v"]);
        assert_eq!(
            f.request(&changed, idem, StatusCode::CONFLICT).await.0["error"],
            "idempotency_conflict"
        );
        assert_eq!(f.calls(), [Lookup]);

        let later = f.put(b"b", A);
        f.inject(&[Crc]);
        let (replay, cost, _) = f.request(&req, idem, StatusCode::OK).await;
        assert_eq!(replay["seq"], seq);
        assert_eq!(
            replay["readback"],
            json!({"status":"unverified","reason":"head_changed"})
        );
        assert_eq!(cost["revalidations"], 1);
        assert_eq!(cost["proof_bytes"], 0);
        assert_eq!(
            f.calls(),
            [
                Lookup,
                Open(later),
                many(later, &[b"b", b"a"]),
                Scalar(later, b"b".to_vec())
            ]
        );
        assert_eq!(f.spy.latest_seq(), later);
    }

    #[tokio::test]
    async fn failed_readback_retains_the_commit_without_partial_proofs() {
        let f = Fixture::new().await;
        let req = chain(&f, f.put(b"a", A));
        let idem = Some("retained");
        f.inject(&[Pass, Crc]);
        let (first, cost, _) = f.request(&req, idem, StatusCode::OK).await;
        let seq = f.spy.latest_seq();
        let unavailable = json!({"status":"unverified","reason":"readback_unavailable"});
        assert_eq!(first["seq"], seq);
        assert_eq!(first["readback"], unavailable);
        assert_eq!(cost["proof_bytes"], 0);
        assert_eq!(cost["internal_reads"], 5);
        assert_eq!(cost["revalidations"], 1);
        assert_eq!(f.spy.inner.get(NS, b"b").unwrap().unwrap().value, B);
        assert!(f.spy.inner.get(NS, b"a").unwrap().is_none());
        f.spy.graph.lock().unwrap().fail_open = true;
        assert_eq!(
            f.request(&req, idem, StatusCode::OK).await.0["readback"],
            unavailable
        );
        for fault in [Short, Excess, WrongFirst] {
            f.inject(&[fault]);
            let (replay, cost, headers) = f.request(&req, idem, StatusCode::OK).await;
            assert_eq!(headers["x-membus-idempotent-replay"], "true");
            assert_eq!(replay["seq"], seq);
            assert_eq!(replay["versions"], first["versions"]);
            assert_eq!(replay["readback"], unavailable);
            assert_eq!(cost["proof_bytes"], 0);
        }
        assert_eq!(
            f.request(&req, idem, StatusCode::OK).await.0["readback"]["status"],
            "verified"
        );
        assert_eq!(f.spy.latest_seq(), seq);
        assert_eq!(
            f.calls().iter().filter(|x| matches!(x, Commit(_))).count(),
            1
        );
    }

    #[tokio::test]
    async fn pin_errors_stop_before_mutation_and_budget_precedes_mismatch() {
        let f = Fixture::new().await;
        let a = f.put(b"a", A);
        let mut req = chain(&f, a);
        let idem = Some("pins");
        for fault in [Short, Excess, WrongFirst, Crc] {
            f.inject(&[fault]);
            let (err, _, _) = f
                .request(&req, idem, StatusCode::INTERNAL_SERVER_ERROR)
                .await;
            assert_eq!(err["error"], "corruption");
            assert!(!f.calls().iter().any(|c| matches!(c, Commit(_))));
        }
        let mut wrong = req.clone();
        wrong["heads"][1]["value_sha256"] = json!("0".repeat(64));
        f.inject(&[Crc]);
        let (err, _, _) = f.request(&wrong, idem, StatusCode::CONFLICT).await;
        assert_eq!(err["error"], "tx_conflict");
        assert_eq!(
            f.calls(),
            [
                Lookup,
                Open(a),
                many(a, &[b"a", b"b"]),
                Scalar(a, b"a".to_vec()),
                Lookup
            ]
        );
        wrong = req.clone();
        wrong["heads"][1]["version"] = json!(a + 10);
        f.request(&wrong, idem, StatusCode::CONFLICT).await;
        assert_eq!(f.calls(), [Lookup, Open(a), many(a, &[b"a", b"b"]), Lookup]);

        // A support pin that is not written must still participate.
        let mut support = req.clone();
        support["mutations"].as_array_mut().unwrap().pop();
        f.put(b"a", A);
        f.request(&support, idem, StatusCode::CONFLICT).await;
        assert!(f.spy.inner.get(NS, b"b").unwrap().is_none());
        req["heads"][1]["version"] = json!(f.spy.latest_seq());
        let seq = f.put(b"b", B);
        f.request(&req, idem, StatusCode::CONFLICT).await;
        f.calls();
        let max = 1 + A.len();
        req["max_stored_bytes"] = json!(max);
        let (err, cost, _) = f
            .request(&req, idem, StatusCode::UNPROCESSABLE_ENTITY)
            .await;
        assert_eq!(
            err["detail"],
            json!({"budget":"max_stored_bytes","required_bytes":2*max,"max_bytes":max})
        );
        assert_eq!(cost["stored_bytes"], 2 * max);
        assert_eq!(f.calls(), [Lookup, Open(seq), many(seq, &[b"a", b"b"])]);
        assert_eq!(f.spy.latest_seq(), seq);
    }

    #[tokio::test]
    async fn expired_pin_mismatch_never_rechecks_the_receipt() {
        let f = Fixture::start(
            ServerConfig {
                query_timeout: Some(Duration::from_millis(150)),
                ..ServerConfig::default()
            },
            None,
        )
        .await;
        let a = f.put(b"a", A);
        let req = chain(&f, a + 1);
        f.inject(&[Delay]);
        let (err, _, _) = f
            .request(&req, Some("expired"), StatusCode::SERVICE_UNAVAILABLE)
            .await;
        assert_eq!(err["error"], "busy");
        assert_eq!(f.calls(), [Lookup, Open(a), many(a, &[b"a", b"b"])]);
        assert_eq!(f.spy.latest_seq(), a);
    }
}
