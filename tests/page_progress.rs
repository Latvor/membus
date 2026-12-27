//! Byte-budgeted pages either advance their cursor or refuse with `size_budget_too_small`.
//!
//! Every fixture posting is exactly 301 bytes (endpoints, relation, owner and metadata) and
//! every projected proof is exactly 301 bytes, so a 300-byte budget cannot carry one entry
//! and a 301-byte budget carries exactly one.

use std::net::SocketAddr;
use std::sync::Arc;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::header::CONTENT_TYPE;
use hyper::{Method, Request, StatusCode};
use hyper_util::rt::TokioIo;
use membus::{
    Ack, BatchNeighborOptions, Endpoint, ExpectedVersion, GraphDirection, GraphEdgeEntry,
    GraphPostingQueryOptions, IndexMutations, MembusError, MembusServer, NeighborQueryOptions,
    RocksDbStorage, ServerConfig, ServerHandle, SignalBroker, SignalConfig, SignalPublisher,
    SignalRing, StorageConfig, StorageEngine,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tokio::net::TcpStream;

const NS: &str = "nav";
const IDX: &str = "links";
const REL: &str = "links";
const ENTRY: u64 = 301;
const SHORT: u64 = 300;

async fn start(dir: &TempDir) -> (ServerHandle, SocketAddr, Arc<RocksDbStorage>) {
    let signal_cfg = SignalConfig::default();
    let ring = Arc::new(SignalRing::new(signal_cfg));
    let storage = Arc::new(
        RocksDbStorage::open(
            dir.path(),
            StorageConfig::default(),
            Arc::clone(&ring) as Arc<dyn SignalPublisher>,
        )
        .expect("open storage"),
    );
    let broker = Arc::new(SignalBroker::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        ring,
        signal_cfg,
    ));
    let handle = MembusServer::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        broker,
        ServerConfig::default(),
    )
    .bind_http("127.0.0.1:0".parse().expect("addr"))
    .await
    .expect("bind http");
    let Endpoint::Http(addr) = *handle.endpoint() else {
        panic!("expected http endpoint");
    };
    (handle, addr, storage)
}

async fn post(addr: SocketAddr, path: &str, body: Value) -> (StatusCode, Value) {
    let stream = TcpStream::connect(addr).await.expect("connect");
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .expect("handshake");
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .method(Method::POST)
        .uri(path)
        .header("host", addr.to_string())
        .header(CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(body.to_string())).boxed())
        .expect("request");
    let resp = sender.send_request(req).await.expect("send");
    let status = resp.status();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// Size of the proof `graph/select` projects for `{"title": title}` with field `/title`.
fn proof_bytes(owner: &str, version: u64, value: &[u8], title: &str) -> u64 {
    let sha = membus::types::encode_sha256_hex(&Sha256::digest(value).into());
    let proof = json!({
        "key_b64": STANDARD.encode(owner),
        "version": version,
        "value_sha256": sha,
        "fields": {"/title": title},
    });
    serde_json::to_vec(&proof).expect("encode").len() as u64
}

/// Write `owner` with one 301-byte posting `src -links-> dst` and a 301-byte proof.
fn put_neighbor(storage: &dyn StorageEngine, src: &str, dst: &str, owner: &str) {
    let fixed = src.len() + REL.len() + dst.len() + owner.len();
    let edge = GraphEdgeEntry {
        index_id: IDX.to_owned(),
        src_id: src.as_bytes().to_vec(),
        rel_label: REL.as_bytes().to_vec(),
        dst_id: dst.as_bytes().to_vec(),
        meta: vec![b'm'; ENTRY as usize - fixed],
    };
    let indexes = IndexMutations {
        ordered: Vec::new(),
        edges: vec![edge],
    };
    let mut title = String::from("t");
    // The version is the commit sequence, so settle the title length against it.
    for _ in 0..8 {
        let value = serde_json::to_vec(&json!({ "title": title })).expect("encode");
        let commit = storage
            .put_indexed(
                NS,
                owner.as_bytes(),
                &value,
                Ack::Fast,
                ExpectedVersion::Any,
                Some(&indexes),
                None,
            )
            .expect("put owner");
        let size = proof_bytes(owner, commit.seq, &value, &title);
        if size == ENTRY {
            return;
        }
        let len = (title.len() as i64 + ENTRY as i64 - size as i64).max(1) as usize;
        title = "t".repeat(len);
    }
    panic!("proof size did not settle at {ENTRY} bytes");
}

/// `lonely` has no neighbors, `seed` has one, `pair` has two.
fn seed_graph(storage: &dyn StorageEngine) {
    put_neighbor(storage, "seed", "n1", "own1");
    put_neighbor(storage, "pair", "n2", "own2");
    put_neighbor(storage, "pair", "n3", "own3");
}

fn too_small(err: MembusError, required: u64, max: u64) {
    assert_eq!(
        err,
        MembusError::SizeBudgetTooSmall {
            budget: "max_bytes".to_owned(),
            required_bytes: required,
            max_bytes: max,
        }
    );
}

fn postings(
    storage: &dyn StorageEngine,
    node: &str,
    after: Option<Vec<u8>>,
    max_bytes: u64,
) -> Result<membus::GraphPostingPage, MembusError> {
    let snap = storage.open_snapshot().expect("snapshot");
    storage.query_graph_postings(
        &snap,
        NS,
        IDX,
        node.as_bytes(),
        &GraphPostingQueryOptions {
            neighbors: NeighborQueryOptions {
                direction: GraphDirection::Out,
                rel_filter: None,
                after_cursor: after,
                limit: 16,
                max_bytes: None,
            },
            max_bytes: max_bytes as usize,
        },
    )
}

fn batch(
    storage: &dyn StorageEngine,
    node: &str,
    after: Option<Vec<u8>>,
    max_bytes: u64,
) -> Result<membus::BatchNeighborPage, MembusError> {
    let snap = storage.open_snapshot().expect("snapshot");
    storage.batch_neighbors(
        &snap,
        NS,
        IDX,
        &[node.as_bytes().to_vec()],
        &BatchNeighborOptions {
            direction: GraphDirection::Out,
            after_cursor: after,
            max_bytes: max_bytes as usize,
            ..BatchNeighborOptions::default()
        },
        &|_| true,
    )
}

#[tokio::test]
async fn storage_posting_pages_progress_or_refuse_at_300_and_301_bytes() {
    let dir = TempDir::new().expect("tempdir");
    let (handle, _, storage) = start(&dir).await;
    seed_graph(storage.as_ref());
    let s = storage.as_ref();

    for budget in [SHORT, ENTRY] {
        // Zero neighbors: a complete empty page at either budget, never a cursor.
        let page = postings(s, "lonely", None, budget).expect("lonely postings");
        assert!(page.postings.is_empty() && !page.truncated && page.next_cursor.is_none());
        let page = batch(s, "lonely", None, budget).expect("lonely batch");
        assert!(page.views.is_empty() && !page.truncated && page.next_cursor.is_none());
    }

    // One neighbor: 300 bytes cannot carry it, so refuse with the size that can.
    too_small(postings(s, "seed", None, SHORT).unwrap_err(), ENTRY, SHORT);
    too_small(batch(s, "seed", None, SHORT).unwrap_err(), ENTRY, SHORT);
    let page = postings(s, "seed", None, ENTRY).expect("seed postings");
    assert_eq!(
        (page.postings.len(), page.truncated, page.posting_bytes),
        (1, false, 301)
    );
    let page = batch(s, "seed", None, ENTRY).expect("seed batch");
    assert_eq!(
        (page.views.len(), page.truncated, page.posting_bytes),
        (1, false, 301)
    );

    // Two neighbors at 301 bytes: one per page, and the cursor strictly advances.
    too_small(postings(s, "pair", None, SHORT).unwrap_err(), ENTRY, SHORT);
    let first = postings(s, "pair", None, ENTRY).expect("pair page 1");
    let cursor = first.next_cursor.clone().expect("page 1 continues");
    assert_eq!((first.postings.len(), first.truncated), (1, true));
    let second = postings(s, "pair", Some(cursor.clone()), ENTRY).expect("pair page 2");
    assert_eq!((second.postings.len(), second.truncated), (1, false));
    assert_ne!(first.postings[0].owner_key, second.postings[0].owner_key);

    let first = batch(s, "pair", None, ENTRY).expect("pair batch 1");
    let cursor = first.next_cursor.clone().expect("batch page 1 continues");
    assert_eq!((first.views.len(), first.truncated), (1, true));
    let second = batch(s, "pair", Some(cursor.clone()), ENTRY).expect("pair batch 2");
    assert_eq!((second.views.len(), second.truncated), (1, false));
    assert_ne!(first.views[0].neighbor_id, second.views[0].neighbor_id);
    handle.shutdown().await;
}

#[tokio::test]
async fn http_batch_neighbors_refuses_an_undersized_budget_with_its_minimum() {
    let dir = TempDir::new().expect("tempdir");
    let (handle, addr, storage) = start(&dir).await;
    seed_graph(storage.as_ref());
    let request = |node: &str, max_bytes: u64, after: Option<&str>| {
        json!({
            "namespace": NS, "index_id": IDX, "frontier": [{"utf8": node}],
            "direction": "Out", "max_bytes": max_bytes, "after_cursor": after,
        })
    };
    let path = "/v2/index/graph/batch-neighbors";

    for budget in [SHORT, ENTRY] {
        let (status, page) = post(addr, path, request("lonely", budget, None)).await;
        assert_eq!(status, StatusCode::OK, "{page}");
        assert_eq!(page["views"], json!([]));
        assert_eq!(
            (page["truncated"].clone(), page["next_cursor"].clone()),
            (json!(false), Value::Null)
        );
    }

    let (status, body) = post(addr, path, request("seed", SHORT, None)).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(body["error"], "size_budget_too_small");
    assert_eq!(
        body["detail"],
        json!({"budget": "max_bytes", "required_bytes": 301, "max_bytes": 300})
    );
    let (status, page) = post(addr, path, request("seed", ENTRY, None)).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(page["views"].as_array().map(Vec::len), Some(1));
    assert_eq!(page["truncated"], false);

    let (status, first) = post(addr, path, request("pair", ENTRY, None)).await;
    assert_eq!(status, StatusCode::OK);
    let cursor = first["next_cursor"].as_str().expect("continues").to_owned();
    let (status, second) = post(addr, path, request("pair", ENTRY, Some(&cursor))).await;
    assert_eq!(status, StatusCode::OK, "{second}");
    assert_eq!(second["truncated"], false);
    assert_ne!(
        first["views"][0]["neighbor_id"],
        second["views"][0]["neighbor_id"]
    );
    handle.shutdown().await;
}

#[tokio::test]
async fn graph_select_pages_carry_whole_proofs_and_never_repeat_a_continuation() {
    let dir = TempDir::new().expect("tempdir");
    let (handle, addr, storage) = start(&dir).await;
    seed_graph(storage.as_ref());
    let request = |node: &str, max_proof_bytes: u64, continuation: Option<&str>| {
        json!({
            "capability": "graph-plan/1", "namespace": NS,
            "source": {"kind": "postings", "index_id": IDX, "direction": "Out",
                       "node_b64": STANDARD.encode(node), "relation_b64": STANDARD.encode(REL)},
            "projection": {"fields": ["/title"]},
            "limit": 8, "max_stored_bytes": 8192, "max_proof_bytes": max_proof_bytes,
            "continuation": continuation,
        })
    };
    let path = "/v2/graph/select";

    for budget in [SHORT, ENTRY] {
        let (status, page) = post(addr, path, request("lonely", budget, None)).await;
        assert_eq!(status, StatusCode::OK, "{page}");
        assert_eq!(
            (page["records"].clone(), page["complete"].clone()),
            (json!([]), json!(true))
        );
        assert_eq!(page["continuation"], Value::Null);
    }

    // One neighbor whose proof is 301 bytes.
    let (status, body) = post(addr, path, request("seed", SHORT, None)).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(body["error"], "size_budget_too_small");
    assert_eq!(
        body["detail"],
        json!({"budget": "max_proof_bytes", "required_bytes": 301, "max_bytes": 300})
    );
    let (status, page) = post(addr, path, request("seed", ENTRY, None)).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(page["records"].as_array().map(Vec::len), Some(1));
    assert_eq!(
        (page["complete"].clone(), page["continuation"].clone()),
        (json!(true), Value::Null)
    );

    // A posting larger than the stored-byte budget is refused under that budget's name.
    let mut stored_short = request("seed", 4096, None);
    stored_short["max_stored_bytes"] = json!(SHORT);
    let (status, body) = post(addr, path, stored_short).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(
        body["detail"],
        json!({"budget": "max_stored_bytes", "required_bytes": 301, "max_bytes": 300})
    );

    // Two neighbors that fit only one at a time used to fail the whole page. Now each page
    // carries one whole proof and resumes strictly after it.
    let (status, body) = post(addr, path, request("pair", SHORT, None)).await;
    assert_eq!(
        (status, body["error"].clone()),
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            json!("size_budget_too_small")
        )
    );
    let mut seen = Vec::new();
    let mut continuation: Option<String> = None;
    for _ in 0..3 {
        let (status, page) =
            post(addr, path, request("pair", ENTRY, continuation.as_deref())).await;
        assert_eq!(status, StatusCode::OK, "{page}");
        let records = page["records"].as_array().expect("records");
        assert_eq!(records.len(), 1, "one 301-byte proof per 301-byte page");
        seen.push(records[0]["key_b64"].as_str().expect("key").to_owned());
        let next = page["continuation"].as_str().map(str::to_owned);
        assert_ne!(next, continuation, "a continuation must never repeat");
        if page["complete"] == true {
            assert!(next.is_none());
            break;
        }
        continuation = next;
    }
    assert_eq!(seen, [STANDARD.encode("own2"), STANDARD.encode("own3")]);
    handle.shutdown().await;
}

fn prefix_page(namespace: &str) -> Value {
    json!({
        "capability": "graph-plan/1", "namespace": namespace,
        "source": {"kind": "prefix", "prefix_b64": STANDARD.encode("records/")},
        "projection": {"fields": ["/id", "/kind"]}, "limit": 1,
        "max_stored_bytes": 4194304, "max_proof_bytes": 1048576,
    })
}

async fn acquire(addr: SocketAddr, namespace: &str, resource: &str) {
    let (status, body) = post(
        addr,
        "/v2/leases/acquire",
        json!({
            "namespace": namespace, "resource": resource, "holder": "reader-test", "ttl_ms": 30000
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

fn seed_prefix(storage: &dyn StorageEngine, namespace: &str) {
    for id in ["a", "b", "c"] {
        let key = format!("records/{id}");
        let value = json!({"id": id, "kind": namespace}).to_string();
        storage
            .put(
                namespace,
                key.as_bytes(),
                value.as_bytes(),
                Ack::Fast,
                ExpectedVersion::Any,
            )
            .unwrap();
    }
}

#[tokio::test]
async fn standalone_graph_cut_requires_all_three_coordinates() {
    let dir = TempDir::new().unwrap();
    let (handle, addr, storage) = start(&dir).await;
    seed_prefix(storage.as_ref(), NS);
    let path = "/v2/graph/select";
    let mut request = prefix_page(NS);
    let (status, first) = post(addr, path, request.clone()).await;
    assert_eq!(status, StatusCode::OK, "{first}");
    request["cut"] = first["cut"].clone();
    for coordinate in ["storage_epoch", "rocksdb_seq", "snapshot_seq"] {
        assert_eq!(
            post(addr, path, request.clone()).await,
            (status, first.clone())
        );
        let mut changed = request.clone();
        let original = first["cut"][coordinate].as_u64().unwrap();
        changed["cut"][coordinate] = json!(original ^ 1);
        let (code, refusal) = post(addr, path, changed).await;
        assert_eq!(
            post(addr, path, request.clone()).await,
            (status, first.clone())
        );
        assert_eq!(code, StatusCode::CONFLICT, "{coordinate}: {refusal}");
        assert!(refusal.get("records").is_none());
        assert!(refusal.get("cut").is_none());
    }
    handle.shutdown().await;
}

#[tokio::test]
async fn graph_cut_distinguishes_lease_namespaces_and_rejects_changed_data() {
    const PATH: &str = "/v2/graph/select";
    let dir = TempDir::new().unwrap();
    let (handle, addr, storage) = start(&dir).await;
    let a = "managed-ai-coordination-work";
    let b = "oulipoly-ecosystem";
    for ns in [a, b] {
        seed_prefix(storage.as_ref(), ns);
    }
    for (reading, other) in [(a, b), (b, a)] {
        let req = prefix_page(reading);
        let (status, first) = post(addr, PATH, req.clone()).await;
        assert_eq!(status, StatusCode::OK, "{first}");
        assert_eq!(first["records"][0]["fields"]["/kind"], reading);
        let mut resume = req.clone();
        resume["continuation"] = first["continuation"].as_str().unwrap().into();
        let (status, control) = post(addr, PATH, resume.clone()).await;
        assert_eq!(status, StatusCode::OK, "{control}");
        assert_eq!(control["records"][0]["fields"]["/id"], "b");
        acquire(addr, other, "foreign").await;
        let (status, page) = post(addr, PATH, resume.clone()).await;
        assert_eq!(status, StatusCode::OK, "{page}");
        assert_eq!(page, control);
        resume["cut"] = first["cut"].clone();
        assert_eq!(
            post(addr, PATH, resume.clone()).await,
            (status, control.clone())
        );
        let mut exact = req.clone();
        exact["cut"] = first["cut"].clone();
        assert_eq!(post(addr, PATH, exact).await.0, StatusCode::CONFLICT);
        acquire(addr, reading, "local").await;
        assert_eq!(post(addr, PATH, resume).await.0, StatusCode::CONFLICT);
        let (status, fresh) = post(addr, PATH, req.clone()).await;
        assert_eq!(status, StatusCode::OK, "{fresh}");
        assert_eq!(fresh["cut"]["snapshot_seq"], first["cut"]["snapshot_seq"]);
        assert_ne!(fresh["cut"]["rocksdb_seq"], first["cut"]["rocksdb_seq"]);
        storage
            .put(
                reading,
                b"records/c",
                br#"{"id":"changed"}"#,
                Ack::Fast,
                ExpectedVersion::Any,
            )
            .unwrap();
        let mut stale = req;
        stale["continuation"] = fresh["continuation"].as_str().unwrap().into();
        assert_eq!(post(addr, PATH, stale).await.0, StatusCode::CONFLICT);
    }
    handle.shutdown().await;
}

#[tokio::test]
async fn graph_cut_budget_spans_all_continuation_pages() {
    let dir = TempDir::new().unwrap();
    let (handle, addr, storage) = start(&dir).await;
    seed_prefix(storage.as_ref(), "reader");
    let path = "/v2/graph/select";
    let mut req = prefix_page("reader");
    let (status, first) = post(addr, path, req.clone()).await;
    assert_eq!(status, StatusCode::OK, "{first}");
    for n in 0..64 {
        acquire(addr, "other", &format!("lease-{n}")).await;
    }
    req["continuation"] = first["continuation"].as_str().unwrap().into();
    let (status, second) = post(addr, path, req.clone()).await;
    assert_eq!(status, StatusCode::OK, "{second}");
    assert_eq!(second["cut"], first["cut"]);
    assert_eq!(second["records"][0]["fields"]["/id"], "b");
    req["continuation"] = second["continuation"].as_str().unwrap().into();
    acquire(addr, "other", "one-more").await;
    assert_eq!(post(addr, path, req).await.0, StatusCode::CONFLICT);
    handle.shutdown().await;
}
