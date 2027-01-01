//! Integration tests and wire-size benchmark for opt-in compact projections
//! (`edges-base64/1`, `edges-utf8/1`) on `POST /v2/index/graph/batch-neighbors`
//! and `POST /v2/index/graph/bfs` (including optional `include_owner_key` on BFS).

use std::net::SocketAddr;
use std::sync::Arc;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::header::{AUTHORIZATION, CONTENT_TYPE};
use hyper::{Method, Request, StatusCode};
use hyper_util::rt::TokioIo;
use membus::{
    Ack, AclGrant, AuthConfig, Endpoint, ExpectedVersion, GraphEdgeEntry, IndexMutations,
    MembusServer, Permission, Principal, RocksDbStorage, ServerConfig, ServerHandle, SignalBroker,
    SignalConfig, SignalPublisher, SignalRing, StorageConfig, StorageEngine, TokenBinding,
};
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::net::TcpStream;

const NS: &str = "repo-compact-graph";
const IDX: &str = "edges";

async fn start(
    dir: &TempDir,
    auth: Option<AuthConfig>,
) -> (ServerHandle, SocketAddr, Arc<RocksDbStorage>) {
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
    let mut server = MembusServer::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        broker,
        ServerConfig::default(),
    );
    if let Some(auth) = auth {
        server = server.with_auth(auth);
    }
    let handle = server
        .bind_http("127.0.0.1:0".parse().expect("addr"))
        .await
        .expect("bind http");
    let Endpoint::Http(addr) = *handle.endpoint() else {
        panic!("expected http endpoint");
    };
    (handle, addr, storage)
}

async fn post_raw(
    addr: SocketAddr,
    uri: &str,
    token: Option<&str>,
    body: &Value,
) -> (StatusCode, Vec<u8>, Value) {
    let stream = TcpStream::connect(addr).await.expect("connect");
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .expect("handshake");
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let mut builder = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header("host", addr.to_string())
        .header(CONTENT_TYPE, "application/json");
    if let Some(token) = token {
        builder = builder.header(AUTHORIZATION, format!("Bearer {token}"));
    }
    let req = builder
        .body(Full::new(Bytes::from(body.to_string())).boxed())
        .expect("request");
    let resp = sender.send_request(req).await.expect("send");
    let status = resp.status();
    let raw = resp
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes()
        .to_vec();
    let parsed: Value = serde_json::from_slice(&raw).expect("json response");
    (status, raw, parsed)
}

fn put_owner_with_edges(storage: &RocksDbStorage, owner: &[u8], edges: Vec<GraphEdgeEntry>) {
    let idx = IndexMutations {
        ordered: Vec::new(),
        edges,
    };
    storage
        .put_indexed(
            NS,
            owner,
            b"{}",
            Ack::Fast,
            ExpectedVersion::Any,
            Some(&idx),
            None,
        )
        .expect("put_indexed");
}

fn json_byte_array(v: &Value) -> Vec<u8> {
    v.as_array()
        .expect("byte array")
        .iter()
        .map(|n| u8::try_from(n.as_u64().expect("u8")).expect("u8 range"))
        .collect()
}

#[tokio::test]
async fn batch_neighbors_compact_projections_roundtrip_acl_pagination_and_errors() {
    let dir = TempDir::new().expect("tempdir");
    let auth = AuthConfig::enforced(vec![TokenBinding {
        token: "secret-token".to_owned(),
        principal: Principal {
            id: "reader".to_owned(),
            grants: vec![AclGrant {
                namespace_pattern: NS.to_owned(),
                key_prefix: b"records/".to_vec(),
                permissions: vec![Permission::Read],
            }],
        },
    }]);
    let (_handle, addr, storage) = start(&dir, Some(auth)).await;

    put_owner_with_edges(
        &storage,
        b"records/mod-a",
        vec![
            GraphEdgeEntry {
                index_id: IDX.to_owned(),
                src_id: b"records/mod-a".to_vec(),
                rel_label: b"imports".to_vec(),
                dst_id: b"records/mod-b".to_vec(),
                meta: br#"{"relation":"imports","line":12}"#.to_vec(),
            },
            GraphEdgeEntry {
                index_id: IDX.to_owned(),
                src_id: b"records/mod-a".to_vec(),
                rel_label: b"calls".to_vec(),
                dst_id: b"records/mod-c".to_vec(),
                meta: br#"{"relation":"calls","line":28}"#.to_vec(),
            },
        ],
    );
    // Secret owner outside caller's `records/` grant -> redacted view.
    put_owner_with_edges(
        &storage,
        b"private/secret-owner",
        vec![GraphEdgeEntry {
            index_id: IDX.to_owned(),
            src_id: b"records/mod-a".to_vec(),
            rel_label: b"leaks".to_vec(),
            dst_id: b"private/hidden".to_vec(),
            meta: b"secret".to_vec(),
        }],
    );

    let base_req = json!({
        "namespace": NS,
        "index_id": IDX,
        "frontier": [
            {"utf8": "records/mod-a"},
            {"utf8": "private/denied-node"}
        ],
        "direction": "Out"
    });

    // 1. Default legacy raw wire format stays byte-array unchanged and has no `projection` key.
    let (s_raw, raw_bytes, raw_val) = post_raw(
        addr,
        "/v2/index/graph/batch-neighbors",
        Some("secret-token"),
        &base_req,
    )
    .await;
    assert_eq!(s_raw, StatusCode::OK);
    assert!(raw_val.get("projection").is_none());
    assert_eq!(raw_val["redacted_views"], 1);
    assert_eq!(
        json_byte_array(&raw_val["denied_frontier"][0]),
        b"private/denied-node"
    );

    // 2. Opt-in `edges-base64/1` (body) matches raw losslessly with smaller payload.
    let mut b64_req = base_req.clone();
    b64_req["projection"] = json!("edges-base64/1");
    let (s_b64, b64_bytes, b64_val) = post_raw(
        addr,
        "/v2/index/graph/batch-neighbors",
        Some("secret-token"),
        &b64_req,
    )
    .await;
    assert_eq!(s_b64, StatusCode::OK);
    assert_eq!(b64_val["projection"], "edges-base64/1");
    assert_eq!(b64_val["redacted_views"], 1);
    assert_eq!(
        STANDARD.decode(b64_val["denied_frontier"][0].as_str().unwrap()).unwrap(),
        b"private/denied-node"
    );
    assert_eq!(b64_val["edges"].as_array().unwrap().len(), 2);
    for (raw_e, b64_e) in raw_val["edges"]
        .as_array()
        .unwrap()
        .iter()
        .zip(b64_val["edges"].as_array().unwrap())
    {
        for field in ["src_id", "rel_label", "dst_id", "owner_key", "meta"] {
            assert_eq!(
                STANDARD.decode(b64_e[field].as_str().unwrap()).unwrap(),
                json_byte_array(&raw_e[field]),
                "mismatch on {field}"
            );
        }
        assert_eq!(b64_e["out_indexed"], raw_e["out_indexed"]);
        assert_eq!(b64_e["in_indexed"], raw_e["in_indexed"]);
    }
    assert!(b64_bytes.len() < raw_bytes.len());

    // 3. Opt-in `edges-utf8/1` (query param) is even more compact and exact.
    let (s_u8, u8_bytes, u8_val) = post_raw(
        addr,
        "/v2/index/graph/batch-neighbors?projection=edges-utf8%2F1",
        Some("secret-token"),
        &base_req,
    )
    .await;
    assert_eq!(s_u8, StatusCode::OK);
    assert_eq!(u8_val["projection"], "edges-utf8/1");
    assert_eq!(u8_val["frontier"], json!(["records/mod-a"]));
    assert_eq!(u8_val["denied_frontier"], json!(["private/denied-node"]));
    assert_eq!(u8_val["edges"][0]["owner_key"], "records/mod-a");
    assert_eq!(u8_val["views"][0]["frontier_id"], "records/mod-a");
    assert!(u8_bytes.len() < b64_bytes.len());

    // 4. Paginated continuation with `limit: 1` works seamlessly under compact projection.
    let page1_req = json!({
        "namespace": NS,
        "index_id": IDX,
        "frontier": [{"utf8": "records/mod-a"}],
        "direction": "Out",
        "limit": 1,
        "projection": "edges-utf8/1"
    });
    let (sp1, _, p1) = post_raw(
        addr,
        "/v2/index/graph/batch-neighbors",
        Some("secret-token"),
        &page1_req,
    )
    .await;
    assert_eq!(sp1, StatusCode::OK);
    assert_eq!(p1["truncated"], true);
    let cursor = p1["next_cursor"].as_str().expect("next_cursor");
    let page2_req = json!({
        "namespace": NS,
        "index_id": IDX,
        "frontier": [{"utf8": "records/mod-a"}],
        "direction": "Out",
        "limit": 10,
        "after_cursor": cursor,
        "projection": "edges-utf8/1"
    });
    let (sp2, _, p2) = post_raw(
        addr,
        "/v2/index/graph/batch-neighbors",
        Some("secret-token"),
        &page2_req,
    )
    .await;
    assert_eq!(sp2, StatusCode::OK);
    assert_eq!(p2["truncated"], false);
    assert_eq!(
        p1["edges"].as_array().unwrap().len() + p2["edges"].as_array().unwrap().len(),
        2
    );

    // 5. Unknown projection & conflicting body/query projection fail closed with HTTP 400.
    let mut bad_req = base_req.clone();
    bad_req["projection"] = json!("bogus/1");
    let (s_bad, _, _) = post_raw(
        addr,
        "/v2/index/graph/batch-neighbors",
        Some("secret-token"),
        &bad_req,
    )
    .await;
    assert_eq!(s_bad, StatusCode::BAD_REQUEST);

    let (s_conflict, _, _) = post_raw(
        addr,
        "/v2/index/graph/batch-neighbors?projection=edges-utf8%2F1",
        Some("secret-token"),
        &b64_req,
    )
    .await;
    assert_eq!(s_conflict, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn bfs_compact_projections_owner_key_and_non_utf8_handling() {
    let dir = TempDir::new().expect("tempdir");
    let (_handle, addr, storage) = start(&dir, None).await;

    put_owner_with_edges(
        &storage,
        b"records/node-a",
        vec![GraphEdgeEntry {
            index_id: IDX.to_owned(),
            src_id: b"node-a".to_vec(),
            rel_label: b"depends-on".to_vec(),
            dst_id: b"node-b".to_vec(),
            meta: br#"{"weight":1,"relation":"depends-on"}"#.to_vec(),
        }],
    );
    put_owner_with_edges(
        &storage,
        b"records/node-b",
        vec![GraphEdgeEntry {
            index_id: IDX.to_owned(),
            src_id: b"node-b".to_vec(),
            rel_label: b"depends-on".to_vec(),
            dst_id: b"node-c".to_vec(),
            meta: br#"{"weight":2,"relation":"depends-on"}"#.to_vec(),
        }],
    );
    // Binary non-UTF-8 edge for testing `edges-base64/1` success vs `edges-utf8/1` fail-closed.
    put_owner_with_edges(
        &storage,
        b"records/bin-owner",
        vec![GraphEdgeEntry {
            index_id: IDX.to_owned(),
            src_id: b"bin-seed".to_vec(),
            rel_label: b"raw".to_vec(),
            dst_id: vec![0xff, 0x00, 0xfe],
            meta: vec![0x80, 0x81, 0x82],
        }],
    );

    // 1. Default BFS has no `projection` and omits `owner_key` (100% backwards-compatible).
    let (s0, _, raw0) = post_raw(
        addr,
        "/v2/index/graph/bfs",
        None,
        &json!({
            "namespace": NS,
            "index_id": IDX,
            "seed_node_utf8": "node-a",
            "direction": "Out",
            "max_hops": 2
        }),
    )
    .await;
    assert_eq!(s0, StatusCode::OK);
    assert!(raw0.get("projection").is_none());
    assert_eq!(raw0["traversed_edges"].as_array().unwrap().len(), 2);
    assert!(raw0["traversed_edges"][0].get("owner_key").is_none());

    // 2. Raw BFS with `include_owner_key: true` includes byte-array `owner_key` per edge.
    let (s1, _, raw_own) = post_raw(
        addr,
        "/v2/index/graph/bfs",
        None,
        &json!({
            "namespace": NS,
            "index_id": IDX,
            "seed_node_utf8": "node-a",
            "direction": "Out",
            "max_hops": 2,
            "include_owner_key": true
        }),
    )
    .await;
    assert_eq!(s1, StatusCode::OK);
    assert_eq!(
        json_byte_array(&raw_own["traversed_edges"][0]["owner_key"]),
        b"records/node-a"
    );
    assert_eq!(
        json_byte_array(&raw_own["traversed_edges"][1]["owner_key"]),
        b"records/node-b"
    );

    // 3. Compact `edges-utf8/1` with `include_owner_key: true` emits exact UTF-8 strings.
    let (s2, _, u8_own) = post_raw(
        addr,
        "/v2/index/graph/bfs",
        None,
        &json!({
            "namespace": NS,
            "index_id": IDX,
            "seed_node_utf8": "node-a",
            "direction": "Both",
            "max_hops": 2,
            "projection": "edges-utf8/1",
            "include_owner_key": true
        }),
    )
    .await;
    assert_eq!(s2, StatusCode::OK);
    assert_eq!(u8_own["projection"], "edges-utf8/1");
    assert_eq!(u8_own["visited_nodes"], json!(["node-a", "node-b", "node-c"]));
    assert_eq!(u8_own["frontier_nodes"], json!(["node-c"]));
    assert_eq!(u8_own["traversed_edges"][0]["owner_key"], "records/node-a");
    assert_eq!(u8_own["traversed_edges"][1]["owner_key"], "records/node-b");

    // 4. Non-UTF-8 binary graph: `edges-base64/1` succeeds losslessly; `edges-utf8/1` fails closed HTTP 400!
    let (s_bin_b64, _, bin_b64) = post_raw(
        addr,
        "/v2/index/graph/bfs?projection=edges-base64%2F1",
        None,
        &json!({
            "namespace": NS,
            "index_id": IDX,
            "seed_node_utf8": "bin-seed",
            "direction": "Out",
            "max_hops": 1,
            "include_owner_key": true
        }),
    )
    .await;
    assert_eq!(s_bin_b64, StatusCode::OK);
    assert_eq!(bin_b64["projection"], "edges-base64/1");
    assert_eq!(
        STANDARD
            .decode(bin_b64["traversed_edges"][0]["dst_id"].as_str().unwrap())
            .unwrap(),
        vec![0xff, 0x00, 0xfe]
    );
    assert_eq!(
        STANDARD
            .decode(bin_b64["traversed_edges"][0]["meta"].as_str().unwrap())
            .unwrap(),
        vec![0x80, 0x81, 0x82]
    );
    assert_eq!(
        STANDARD
            .decode(bin_b64["traversed_edges"][0]["owner_key"].as_str().unwrap())
            .unwrap(),
        b"records/bin-owner"
    );

    let (s_bin_u8, _, _) = post_raw(
        addr,
        "/v2/index/graph/bfs",
        None,
        &json!({
            "namespace": NS,
            "index_id": IDX,
            "seed_node_utf8": "bin-seed",
            "direction": "Out",
            "max_hops": 1,
            "projection": "edges-utf8/1"
        }),
    )
    .await;
    assert_eq!(s_bin_u8, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn wire_size_benchmark_90_realistic_edges_raw_vs_base64_vs_utf8() {
    let dir = TempDir::new().expect("tempdir");
    let (_handle, addr, storage) = start(&dir, None).await;

    // Seed 90 realistic codegraph-shaped edges (10 hub nodes x 9 outgoing edges each with JSON metadata).
    let mut frontier = Vec::new();
    for h in 0..10usize {
        let src = format!("mod-src-managed_ai_domain_hub_{h:02}-py");
        let owner = format!("records/{src}");
        frontier.push(json!({"utf8": src}));
        let mut edges = Vec::new();
        for k in 0..9usize {
            let dst = format!("mod-src-managed_ai_domain_leaf_{h:02}_{k:02}-py");
            let meta = format!(
                r#"{{"relation":"imports","source":"{src}","target":"{dst}","ordinal":{k},"edition_sha256":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}}"#
            );
            edges.push(GraphEdgeEntry {
                index_id: IDX.to_owned(),
                src_id: src.as_bytes().to_vec(),
                rel_label: b"imports".to_vec(),
                dst_id: dst.into_bytes(),
                meta: meta.into_bytes(),
            });
        }
        put_owner_with_edges(&storage, owner.as_bytes(), edges);
    }

    // Batch-neighbors benchmark across all 90 edges.
    let bn_raw_req = json!({
        "namespace": NS,
        "index_id": IDX,
        "frontier": frontier,
        "direction": "Out",
        "limit": 256
    });
    let (s1, bn_raw, bn_raw_v) = post_raw(
        addr,
        "/v2/index/graph/batch-neighbors",
        None,
        &bn_raw_req,
    )
    .await;
    assert_eq!(s1, StatusCode::OK);
    assert_eq!(bn_raw_v["edges"].as_array().unwrap().len(), 90);

    let (s2, bn_b64, bn_b64_v) = post_raw(
        addr,
        "/v2/index/graph/batch-neighbors?projection=edges-base64%2F1",
        None,
        &bn_raw_req,
    )
    .await;
    assert_eq!(s2, StatusCode::OK);
    assert_eq!(bn_b64_v["edges"].as_array().unwrap().len(), 90);

    let (s3, bn_u8, bn_u8_v) = post_raw(
        addr,
        "/v2/index/graph/batch-neighbors?projection=edges-utf8%2F1",
        None,
        &bn_raw_req,
    )
    .await;
    assert_eq!(s3, StatusCode::OK);
    assert_eq!(bn_u8_v["edges"].as_array().unwrap().len(), 90);

    // Connect a root node to the 10 hubs so BFS traverses 100 edges in 2 hops!
    let root_edges = (0..10usize)
        .map(|h| {
            let dst = format!("mod-src-managed_ai_domain_hub_{h:02}-py");
            GraphEdgeEntry {
                index_id: IDX.to_owned(),
                src_id: b"mod-root-manifest".to_vec(),
                rel_label: b"contains".to_vec(),
                dst_id: dst.into_bytes(),
                meta: br#"{"relation":"contains","role":"module"}"#.to_vec(),
            }
        })
        .collect();
    put_owner_with_edges(&storage, b"records/mod-root-manifest", root_edges);

    let bfs_req = json!({
        "namespace": NS,
        "index_id": IDX,
        "seed_node_utf8": "mod-root-manifest",
        "direction": "Out",
        "max_hops": 2,
        "max_nodes": 256,
        "include_owner_key": true
    });
    let (bs1, bfs_raw, bfs_raw_v) = post_raw(addr, "/v2/index/graph/bfs", None, &bfs_req).await;
    assert_eq!(bs1, StatusCode::OK);
    assert_eq!(bfs_raw_v["traversed_edges"].as_array().unwrap().len(), 100);

    let (bs2, bfs_b64, bfs_b64_v) = post_raw(
        addr,
        "/v2/index/graph/bfs?projection=edges-base64%2F1",
        None,
        &bfs_req,
    )
    .await;
    assert_eq!(bs2, StatusCode::OK);
    assert_eq!(bfs_b64_v["traversed_edges"].as_array().unwrap().len(), 100);

    let (bs3, bfs_u8, bfs_u8_v) = post_raw(
        addr,
        "/v2/index/graph/bfs?projection=edges-utf8%2F1",
        None,
        &bfs_req,
    )
    .await;
    assert_eq!(bs3, StatusCode::OK);
    assert_eq!(bfs_u8_v["traversed_edges"].as_array().unwrap().len(), 100);

    let bn_b64_ratio = bn_raw.len() as f64 / bn_b64.len() as f64;
    let bn_u8_ratio = bn_raw.len() as f64 / bn_u8.len() as f64;
    let bfs_b64_ratio = bfs_raw.len() as f64 / bfs_b64.len() as f64;
    let bfs_u8_ratio = bfs_raw.len() as f64 / bfs_u8.len() as f64;
    eprintln!(
        "BENCH batch-neighbors (90 edges): raw={} B, edges-base64/1={} B ({:.2}x), edges-utf8/1={} B ({:.2}x)",
        bn_raw.len(),
        bn_b64.len(),
        bn_b64_ratio,
        bn_u8.len(),
        bn_u8_ratio
    );
    eprintln!(
        "BENCH bfs (100 edges + owner_key): raw={} B, edges-base64/1={} B ({:.2}x), edges-utf8/1={} B ({:.2}x)",
        bfs_raw.len(),
        bfs_b64.len(),
        bfs_b64_ratio,
        bfs_u8.len(),
        bfs_u8_ratio
    );
    assert!(
        bn_b64_ratio >= 2.1,
        "expected >=2.1x batch-neighbors b64 reduction, got {bn_b64_ratio:.2}x"
    );
    assert!(
        bn_u8_ratio >= 2.5,
        "expected >=2.5x batch-neighbors utf8 reduction, got {bn_u8_ratio:.2}x"
    );
    assert!(
        bfs_b64_ratio >= 2.2,
        "expected >=2.2x bfs b64 reduction, got {bfs_b64_ratio:.2}x"
    );
    assert!(
        bfs_u8_ratio >= 2.7,
        "expected >=2.7x bfs utf8 reduction, got {bfs_u8_ratio:.2}x"
    );
}
