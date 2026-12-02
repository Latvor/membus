//! Strict HTTP request contract, phase 1: unknown top-level JSON request fields are reported in
//! `x-membus-unknown-fields` and counted in `/v2/health`, without changing request outcomes.

use std::net::SocketAddr;
use std::sync::Arc;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use bytes::Bytes;
use http_body_util::{BodyExt, Empty, Full};
use hyper::header::CONTENT_TYPE;
use hyper::{HeaderMap, Method, Request, StatusCode};
use hyper_util::rt::TokioIo;
use membus::{
    Endpoint, MembusServer, RocksDbStorage, ServerConfig, ServerHandle, SignalBroker, SignalConfig,
    SignalPublisher, SignalRing, StorageConfig, StorageEngine,
};
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::net::TcpStream;

const HEADER: &str = "x-membus-unknown-fields";

async fn start(dir: &TempDir, config: ServerConfig) -> (ServerHandle, SocketAddr) {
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
    let server = MembusServer::new(storage as Arc<dyn StorageEngine>, broker, config);
    let handle = server
        .bind_http("127.0.0.1:0".parse().expect("addr"))
        .await
        .expect("bind http");
    let Endpoint::Http(addr) = *handle.endpoint() else {
        panic!("expected http endpoint");
    };
    (handle, addr)
}

async fn send(
    addr: SocketAddr,
    method: Method,
    path: &str,
    body: Option<Bytes>,
) -> (StatusCode, HeaderMap, Value) {
    let stream = TcpStream::connect(addr).await.expect("connect");
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .expect("http1 handshake");
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let builder = Request::builder()
        .method(method)
        .uri(path)
        .header("host", addr.to_string());
    let req = match body {
        Some(body) => builder
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(body).boxed()),
        None => builder.body(
            Empty::<Bytes>::new()
                .map_err(|never| match never {})
                .boxed(),
        ),
    }
    .expect("request");
    let resp = sender.send_request(req).await.expect("send");
    let (parts, body) = resp.into_parts();
    let bytes = body.collect().await.expect("collect").to_bytes();
    let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (parts.status, parts.headers, value)
}

async fn send_json(
    addr: SocketAddr,
    method: Method,
    path: &str,
    body: Value,
) -> (StatusCode, HeaderMap, Value) {
    send(addr, method, path, Some(Bytes::from(body.to_string()))).await
}

fn reported(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(HEADER)
        .map(|v| v.to_str().expect("ascii header"))
}

async fn health(addr: SocketAddr) -> Value {
    let (status, _, body) = send(addr, Method::GET, "/v2/health", None).await;
    assert_eq!(status, StatusCode::OK);
    body
}

fn unknown_total(health: &Value) -> u64 {
    health["unknown_request_fields_total"]
        .as_u64()
        .expect("unknown_request_fields_total")
}

/// The task's falsifier: before phase 2, a misspelled CAS guard is still an unguarded write,
/// but the caller and the operator can now see it.
#[tokio::test]
async fn misspelled_cas_guard_is_reported_not_rejected() {
    let dir = TempDir::new().expect("tempdir");
    let (_handle, addr) = start(&dir, ServerConfig::default()).await;
    let path = "/v2/kv/strict/guarded";

    let (status, headers, body) = send_json(
        addr,
        Method::PUT,
        path,
        json!({"value_utf8": "v1", "expected": "Absent"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(reported(&headers), None);
    let first = body["versions"][0].as_u64().expect("version");

    let (status, headers, body) = send_json(
        addr,
        Method::PUT,
        path,
        json!({"value_utf8": "v2", "expected_version": {"Exact": first + 1000}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "phase 1 must not reject: {body}");
    assert_eq!(reported(&headers), Some("expected_version"));
    assert!(body["versions"][0].as_u64().expect("version") > first);

    let health = health(addr).await;
    assert_eq!(unknown_total(&health), 1);
    assert_eq!(
        health["unknown_request_fields"]["PUT /v2/kv/{ns}/{*key} expected_version"],
        json!(1)
    );
}

#[tokio::test]
async fn scan_prefix_alias_is_reported() {
    let dir = TempDir::new().expect("tempdir");
    let (_handle, addr) = start(&dir, ServerConfig::default()).await;
    for key in ["a/1", "b/1"] {
        let (status, _, _) = send_json(
            addr,
            Method::PUT,
            &format!("/v2/kv/strict/{key}"),
            json!({"value_utf8": "v"}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }

    let (status, headers, body) = send_json(
        addr,
        Method::POST,
        "/v2/scan/prefix",
        json!({"namespace": "strict", "prefix": "a/"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(reported(&headers), Some("prefix"));
    // Phase 1 leaves the outcome unchanged: the ignored prefix still widens the scan.
    assert_eq!(body["records"].as_array().expect("records").len(), 2);

    let (status, headers, body) = send_json(
        addr,
        Method::POST,
        "/v2/scan/prefix",
        json!({"namespace": "strict", "prefix_utf8": "a/"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(reported(&headers), None);
    assert_eq!(body["records"].as_array().expect("records").len(), 1);
}

#[tokio::test]
async fn scan_prefix_refuses_legacy_cursor_and_honors_canonical_continuation() {
    let dir = TempDir::new().expect("tempdir");
    let (_handle, addr) = start(&dir, ServerConfig::default()).await;
    for key in ["a/1", "a/2"] {
        let (status, _, _) = send_json(
            addr,
            Method::PUT,
            &format!("/v2/kv/strict/{key}"),
            json!({"value_utf8": "v"}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }

    for projection in [None, Some("records-base64/1"), Some("keys-base64/1")] {
        let path = "/v2/scan/prefix";
        let mut query = json!({"namespace": "strict", "prefix_utf8": "a/", "limit": 1,
                               "projection": projection});
        let (status, _, first) = send_json(addr, Method::POST, path, query.clone()).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(first["truncated"], true);
        let cursor = STANDARD.encode(b"a/1");
        assert_eq!(
            first["next_cursor"],
            if projection.is_some() {
                json!(cursor)
            } else {
                json!(b"a/1")
            }
        );
        for legacy in [
            first["next_cursor"].clone(),
            Value::Null,
            json!({"bad": true}),
        ] {
            let mut wrong = query.clone();
            wrong["cursor"] = legacy;
            let (status, _, error) = send_json(addr, Method::POST, path, wrong).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
            assert_eq!(error["error"], "invalid_argument");
            assert!(error["message"].as_str().unwrap().contains("after_key_b64"));
            assert!(error.get("records").is_none());
        }
        query["after_key_b64"] = json!(cursor);
        let mut conflicting = query.clone();
        conflicting["cursor"] = first["next_cursor"].clone();
        let (status, _, error) = send_json(addr, Method::POST, path, conflicting).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(error.get("records").is_none());

        let (status, _, second) = send_json(addr, Method::POST, path, query.clone()).await;
        assert_eq!(status, StatusCode::OK);
        let later_key = if projection.is_some() {
            json!(STANDARD.encode(b"a/2"))
        } else {
            json!(b"a/2")
        };
        assert_eq!(second["records"][0]["key"], later_key);
        assert_eq!(second["next_cursor"], Value::Null);
        assert_eq!(second["truncated"], false);

        query["after_key_b64"] = json!(STANDARD.encode(b"a/2"));
        let (status, _, empty) = send_json(addr, Method::POST, path, query.clone()).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(empty["records"], json!([]));
        assert_eq!(empty["truncated"], false);
        query["after_key_b64"] = json!("!");
        let (status, _, error) = send_json(addr, Method::POST, path, query).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(error.get("records").is_none());
    }
}

#[tokio::test]
async fn known_fields_are_silent() {
    let dir = TempDir::new().expect("tempdir");
    let (_handle, addr) = start(&dir, ServerConfig::default()).await;
    let (status, headers, _) = send_json(
        addr,
        Method::PUT,
        "/v2/kv/strict/k",
        json!({"value_utf8": "v", "ack": "Fast", "expected": "Any", "indexes": null, "search_op": null}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(reported(&headers), None);
    let (status, headers, _) = send(addr, Method::DELETE, "/v2/kv/strict/k", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(reported(&headers), None);
    let (status, headers, _) = send_json(
        addr,
        Method::POST,
        "/v2/tx",
        json!({"ack": "Fast", "guards": [], "lease_guards": [], "mutations": []}),
    )
    .await;
    assert!(status.is_success() || status.is_client_error());
    assert_eq!(reported(&headers), None);

    let health = health(addr).await;
    assert_eq!(unknown_total(&health), 0);
    assert!(health.get("unknown_request_fields").is_none());
}

/// Integration coverage per observed route: an unknown field is named in the response and
/// counted under `METHOD route field`, whatever the handler then decides about the body.
#[tokio::test]
async fn every_lax_json_route_reports_an_unknown_field() {
    let dir = TempDir::new().expect("tempdir");
    let (_handle, addr) = start(&dir, ServerConfig::default()).await;
    let routes: &[(Method, &str, &str)] = &[
        (Method::PUT, "/v2/kv/strict/k", "/v2/kv/{ns}/{*key}"),
        (Method::DELETE, "/v2/kv/strict/k", "/v2/kv/{ns}/{*key}"),
        (Method::POST, "/v2/checkpoint", "/v2/checkpoint"),
        (Method::POST, "/v2/tx", "/v2/tx"),
        (Method::POST, "/v2/scan/prefix", "/v2/scan/prefix"),
        (Method::POST, "/v2/scan/range", "/v2/scan/range"),
        (
            Method::POST,
            "/v2/index/ordered/query",
            "/v2/index/ordered/query",
        ),
        (
            Method::POST,
            "/v2/index/graph/neighbors",
            "/v2/index/graph/neighbors",
        ),
        (
            Method::POST,
            "/v2/index/graph/postings",
            "/v2/index/graph/postings",
        ),
        (Method::POST, "/v2/index/graph/bfs", "/v2/index/graph/bfs"),
        (Method::POST, "/v2/leases/acquire", "/v2/leases/acquire"),
        (Method::POST, "/v2/leases/renew", "/v2/leases/renew"),
        (Method::POST, "/v2/leases/release", "/v2/leases/release"),
        (Method::POST, "/v2/leases/validate", "/v2/leases/validate"),
        (
            Method::POST,
            "/v2/catalog/collections",
            "/v2/catalog/collections",
        ),
        (
            Method::POST,
            "/v2/catalog/collections/strict/migrations/begin",
            "/v2/catalog/collections/{ns}/migrations/begin",
        ),
        (
            Method::POST,
            "/v2/catalog/collections/strict/migrations/advance",
            "/v2/catalog/collections/{ns}/migrations/advance",
        ),
        (
            Method::POST,
            "/v2/catalog/collections/strict/migrations/reverse-shadow",
            "/v2/catalog/collections/{ns}/migrations/reverse-shadow",
        ),
        (
            Method::POST,
            "/v2/catalog/collections/strict/migrations/rollback",
            "/v2/catalog/collections/{ns}/migrations/rollback",
        ),
        (
            Method::POST,
            "/v2/catalog/collections/strict/migrations/contract",
            "/v2/catalog/collections/{ns}/migrations/contract",
        ),
        (
            Method::POST,
            "/v2/catalog/collections/strict/migrations/commit",
            "/v2/catalog/collections/{ns}/migrations/commit",
        ),
        (
            Method::POST,
            "/v2/catalog/collections/strict/migrations/abort",
            "/v2/catalog/collections/{ns}/migrations/abort",
        ),
        (
            Method::POST,
            "/v2/namespaces/strict/digest",
            "/v2/namespaces/{ns}/digest",
        ),
        (Method::POST, "/v2/admin/role", "/v2/admin/role"),
        (
            Method::POST,
            "/v2/replication/apply",
            "/v2/replication/apply",
        ),
        (Method::POST, "/v2/search/documents", "/v2/search/documents"),
        (
            Method::POST,
            "/v2/search/revoke-prefix",
            "/v2/search/revoke-prefix",
        ),
        (Method::POST, "/v2/search/query", "/v2/search/query"),
    ];
    for (method, path, _) in routes {
        let (status, headers, body) =
            send_json(addr, method.clone(), path, json!({"zz_unknown": 1})).await;
        assert_eq!(
            reported(&headers),
            Some("zz_unknown"),
            "{method} {path} -> {status} {body}"
        );
    }

    let health = health(addr).await;
    assert_eq!(unknown_total(&health), routes.len() as u64);
    let counters = health["unknown_request_fields"]
        .as_object()
        .expect("counters");
    for (method, _, route) in routes {
        assert_eq!(
            counters.get(&format!("{method} {route} zz_unknown")),
            Some(&json!(1)),
            "{method} {route}"
        );
    }
    assert_eq!(counters.len(), routes.len());
}

#[tokio::test]
async fn already_strict_routes_and_bodyless_requests_are_not_observed() {
    let dir = TempDir::new().expect("tempdir");
    let (_handle, addr) = start(&dir, ServerConfig::default()).await;
    for path in ["/v2/graph/select", "/v2/graph/chain"] {
        let (status, headers, _) =
            send_json(addr, Method::POST, path, json!({"zz_unknown": 1})).await;
        assert!(status.is_client_error(), "{path} -> {status}");
        assert_eq!(reported(&headers), None, "{path}");
    }
    for body in ["", "[1,2]", "{not json"] {
        let (_, headers, _) = send(
            addr,
            Method::POST,
            "/v2/tx",
            Some(Bytes::from_static(body.as_bytes())),
        )
        .await;
        assert_eq!(reported(&headers), None, "{body:?}");
    }
    assert_eq!(unknown_total(&health(addr).await), 0);
}

#[tokio::test]
async fn oversized_bodies_keep_the_body_limit() {
    let dir = TempDir::new().expect("tempdir");
    let config = ServerConfig {
        max_frame_body: 1024,
        ..ServerConfig::default()
    };
    let (_handle, addr) = start(&dir, config).await;
    let body = json!({"value_utf8": "x".repeat(4096), "zz_unknown": 1});
    let (status, headers, _) = send_json(addr, Method::PUT, "/v2/kv/strict/big", body).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(reported(&headers), None);
    assert_eq!(unknown_total(&health(addr).await), 0);
}
