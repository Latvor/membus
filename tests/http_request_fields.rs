//! HTTP request field attribution, compatible defaults, and opt-in rejection.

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
const STRICT_FIELDS: &str = "x-membus-strict-fields";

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
    send_with_strict_header(addr, method, path, body, None).await
}

async fn send_with_strict_header(
    addr: SocketAddr,
    method: Method,
    path: &str,
    body: Option<Bytes>,
    strict: Option<&str>,
) -> (StatusCode, HeaderMap, Value) {
    let (status, headers, bytes) =
        send_raw(addr, method, path, body, strict.map(|v| (STRICT_FIELDS, v))).await;
    let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, headers, value)
}

async fn send_raw(
    addr: SocketAddr,
    method: Method,
    path: &str,
    body: Option<Bytes>,
    header: Option<(&str, &str)>,
) -> (StatusCode, HeaderMap, Bytes) {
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
    if let Some((name, value)) = header {
        builder = builder.header(name, value);
    }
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
    (parts.status, parts.headers, bytes)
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

/// Write routes refuse misspelled CAS guards by default without overwriting the key, while
/// `X-Membus-Strict-Fields: false` admits legacy writes and records the opt-out in `/v2/health`.
#[tokio::test]
async fn misspelled_cas_guard_is_refused_by_default_and_admitted_with_opt_out() {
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

    let bad = json!({"value_utf8": "v2", "expected_version": {"Version": first + 1000}});
    let (status, headers, body) = send_json(addr, Method::PUT, path, bad.clone()).await;
    assert_unknown_fields(status, &body, json!(["expected_version"]));
    assert_eq!(reported(&headers), None);
    assert!(
        body["message"]
            .as_str()
            .unwrap_or_default()
            .contains("nothing was written"),
        "{body}"
    );
    let (get_status, _, stored) = send(addr, Method::GET, path, None).await;
    assert_eq!(get_status, StatusCode::OK);
    assert_eq!(stored["meta"]["version"], json!(first));
    assert_eq!(stored["value"], json!(b"v1".to_vec()));

    let (status, headers, body) = send_with_strict_header(
        addr,
        Method::PUT,
        path,
        Some(Bytes::from(bad.to_string())),
        Some("false"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "opt-out write failed: {body}");
    assert_eq!(reported(&headers), Some("expected_version"));
    assert!(body["versions"][0].as_u64().expect("version") > first);

    let health = health(addr).await;
    assert_eq!(unknown_total(&health), 2);
    assert_eq!(
        health["unknown_request_fields"]["PUT /v2/kv/{ns}/{*key} expected_version"],
        json!(2)
    );
    assert_eq!(
        health["unknown_request_fields_admitted"]["PUT /v2/kv/{ns}/{*key}"],
        json!(1)
    );
}

#[tokio::test]
async fn scan_prefix_alias_is_refused_by_default_and_admitted_with_opt_out() {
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

    // By default, misspelled read-route field `prefix` is refused before scanning.
    let (status, headers, body) = send_json(
        addr,
        Method::POST,
        "/v2/scan/prefix",
        json!({"namespace": "strict", "prefix": "a/"}),
    )
    .await;
    assert_unknown_fields(status, &body, json!(["prefix"]));
    assert_eq!(reported(&headers), None);
    assert!(body.get("records").is_none());
    assert!(!body["message"]
        .as_str()
        .unwrap_or_default()
        .contains("nothing was written"));

    // Opt-out header admits legacy caller and reports the unknown field in the response header.
    let (status, headers, body) = send_with_strict_header(
        addr,
        Method::POST,
        "/v2/scan/prefix",
        Some(Bytes::from(
            json!({"namespace": "strict", "prefix": "a/"}).to_string(),
        )),
        Some("false"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(reported(&headers), Some("prefix"));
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
            // Default read-route observer refuses legacy `cursor` before running the handler.
            let (status, headers, error) = send_json(addr, Method::POST, path, wrong.clone()).await;
            assert_unknown_fields(status, &error, json!(["cursor"]));
            assert_eq!(reported(&headers), None);
            assert!(error.get("records").is_none());

            // Even with strict opt-out, the scan handler itself still refuses legacy `cursor`.
            let (status, headers, error) = send_with_strict_header(
                addr,
                Method::POST,
                path,
                Some(Bytes::from(wrong.to_string())),
                Some("false"),
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
            assert_eq!(reported(&headers), Some("cursor"));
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
async fn every_observed_json_route_reports_and_rejects_unknown_fields() {
    let dir = TempDir::new().expect("tempdir");
    let (_handle, addr) = start(&dir, ServerConfig::default()).await;
    let routes: &[(Method, &str, &str)] = &[
        (Method::PUT, "/v2/kv/strict/k", "/v2/kv/{ns}/{*key}"),
        (Method::DELETE, "/v2/kv/strict/k", "/v2/kv/{ns}/{*key}"),
        (
            Method::PUT,
            "/v2/index/graph/owner/strict/k",
            "/v2/index/graph/owner/{ns}/{*key}",
        ),
        (
            Method::POST,
            "/v2/index/graph/owners",
            "/v2/index/graph/owners",
        ),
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
    let is_strict_by_default = |method: &Method, path: &str| {
        matches!(
            (method.as_str(), path),
            ("PUT", "/v2/kv/strict/k")
                | ("DELETE", "/v2/kv/strict/k")
                | ("POST", "/v2/tx")
                | ("PUT", "/v2/index/graph/owner/strict/k")
                | ("POST", "/v2/index/graph/owners")
                | ("POST", "/v2/scan/prefix")
                | ("POST", "/v2/scan/range")
                | ("POST", "/v2/index/ordered/query")
                | ("POST", "/v2/index/graph/neighbors")
                | ("POST", "/v2/index/graph/postings")
                | ("POST", "/v2/index/graph/bfs")
                | ("POST", "/v2/search/query")
        )
    };
    for (method, path, _) in routes {
        let strict_default = is_strict_by_default(method, path);
        let (status, headers, body) = send_with_strict_header(
            addr,
            method.clone(),
            path,
            Some(Bytes::from_static(br#"{"zz_unknown":1}"#)),
            if strict_default { Some("false") } else { None },
        )
        .await;
        assert_eq!(
            reported(&headers),
            Some("zz_unknown"),
            "{method} {path} -> {status} {body}"
        );
        let (status, _, body) = send_with_strict_header(
            addr,
            method.clone(),
            path,
            Some(Bytes::from_static(br#"{"zz_unknown":1}"#)),
            if strict_default { None } else { Some("1") },
        )
        .await;
        assert_unknown_fields(status, &body, json!(["zz_unknown"]));
        // Routes whose struct cannot be introspected omit the list; a declared field the route
        // refuses (such as the legacy scan `cursor`) is left out of it.
        let introspectable = !matches!(*path, "/v2/index/graph/postings");
        let Some(accepted) = accepted_fields(&body) else {
            assert!(
                !introspectable,
                "{method} {path} lacks accepted_fields: {body}"
            );
            continue;
        };
        assert!(
            introspectable,
            "{method} {path} reports accepted_fields: {body}"
        );
        assert!(!accepted.is_empty(), "{method} {path}");
        assert!(
            accepted.windows(2).all(|pair| pair[0] < pair[1]),
            "{method} {path} accepted_fields not sorted: {accepted:?}"
        );
        assert!(
            !accepted.contains(&"zz_unknown".to_owned()),
            "{method} {path}"
        );
        // Every accepted name passes the observer: a strict body made of them is never refused
        // as unknown, whatever the handler then decides about the values.
        let only_accepted: serde_json::Map<String, Value> = accepted
            .iter()
            .map(|field| (field.clone(), Value::Null))
            .collect();
        let (_, headers, body) = send_with_strict_header(
            addr,
            method.clone(),
            path,
            Some(Bytes::from(Value::Object(only_accepted).to_string())),
            Some("1"),
        )
        .await;
        assert_eq!(reported(&headers), None, "{method} {path}");
        assert!(
            body["detail"].get("unknown_fields").is_none(),
            "{method} {path} refused its own accepted_fields: {body}"
        );
    }

    let (_, _, put) = send_with_strict_header(
        addr,
        Method::PUT,
        "/v2/kv/strict/k",
        Some(Bytes::from_static(br#"{"zz_unknown":1}"#)),
        Some("1"),
    )
    .await;
    assert_eq!(
        put["detail"]["accepted_fields"],
        json!([
            "ack",
            "expected",
            "indexes",
            "lease_guard",
            "search_op",
            "value_b64",
            "value_utf8"
        ])
    );
    let (_, _, checkpoint) = send_with_strict_header(
        addr,
        Method::POST,
        "/v2/checkpoint",
        Some(Bytes::from_static(br#"{"zz_unknown":1}"#)),
        Some("1"),
    )
    .await;
    assert_eq!(checkpoint["detail"]["accepted_fields"], json!(["dest_dir"]));

    let health = health(addr).await;
    assert_eq!(unknown_total(&health), 2 * routes.len() as u64 + 2);
    let counters = health["unknown_request_fields"]
        .as_object()
        .expect("counters");
    for (method, path, route) in routes {
        let extra = match (method.as_str(), *path) {
            ("PUT", "/v2/kv/strict/k") | ("POST", "/v2/checkpoint") => 1,
            _ => 0,
        };
        assert_eq!(
            counters.get(&format!("{method} {route} zz_unknown")),
            Some(&json!(2 + extra)),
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

fn assert_unknown_fields(status: StatusCode, body: &Value, fields: Value) {
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "invalid_argument");
    assert_eq!(body["detail"]["unknown_fields"], fields);
}

/// `detail.accepted_fields` of a strict rejection, or `None` when the route omits it.
fn accepted_fields(body: &Value) -> Option<Vec<String>> {
    let list = body["detail"].get("accepted_fields")?;
    let names = list.as_array().expect("accepted_fields is an array");
    Some(
        names
            .iter()
            .map(|name| name.as_str().expect("accepted field name").to_owned())
            .collect(),
    )
}

#[tokio::test]
async fn strict_scan_header_lists_exact_fields_and_preserves_valid_requests() {
    let dir = TempDir::new().expect("tempdir");
    let (_handle, addr) = start(&dir, ServerConfig::default()).await;
    let path = "/v2/scan/prefix";
    let body = Bytes::from_static(
        br#"{"namespace":"strict","keys_only":true,"cursor":"YQ==","\u00e9,\nfield":0,"keys_only":false}"#,
    );
    let (status, headers, error) =
        send_with_strict_header(addr, Method::POST, path, Some(body), Some("true")).await;
    assert_unknown_fields(
        status,
        &error,
        json!(["keys_only", "cursor", "\u{e9},\nfield"]),
    );
    // The scan route refuses its declared legacy `cursor`, so the list leaves it out.
    let listed = accepted_fields(&error).expect("scan prefix lists its accepted fields");
    assert!(listed.contains(&"prefix_utf8".to_owned()), "{listed:?}");
    assert!(!listed.contains(&"cursor".to_owned()), "{listed:?}");
    assert_eq!(reported(&headers), None);
    assert!(error["message"].as_str().unwrap().contains("keys_only"));

    let counters = health(addr).await;
    assert_eq!(unknown_total(&counters), 3);
    assert_eq!(
        counters["unknown_request_fields"]["POST /v2/scan/prefix cursor"],
        1
    );
    assert_eq!(
        counters["unknown_request_fields"]["POST /v2/scan/prefix keys_only"],
        1
    );

    let known = Bytes::from_static(
        br#"{"namespace":"strict","prefix_utf8":"a/","projection":"keys-base64/1"}"#,
    );
    let (status, headers, found) =
        send_with_strict_header(addr, Method::POST, path, Some(known), Some("1")).await;
    assert_eq!(status, StatusCode::OK, "{found}");
    assert_eq!(reported(&headers), None);

    let legacy = Bytes::from_static(br#"{"namespace":"strict","keys_only":true}"#);
    let (status, headers, body) =
        send_with_strict_header(addr, Method::POST, path, Some(legacy), Some("false")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(reported(&headers), Some("keys_only"));
}

#[tokio::test]
async fn strict_config_refuses_writes_even_with_a_false_header() {
    let dir = TempDir::new().expect("tempdir");
    let config = ServerConfig {
        strict_request_fields: true,
        ..ServerConfig::default()
    };
    let (_handle, addr) = start(&dir, config).await;
    let path = "/v2/kv/strict/missing";
    let bad_put = Bytes::from_static(
        br#"{"value_utf8":"must not be written","expected_version":1,"visibility":"Public"}"#,
    );
    for header in [None, Some("0")] {
        let (status, _, body) =
            send_with_strict_header(addr, Method::PUT, path, Some(bad_put.clone()), header).await;
        assert_unknown_fields(status, &body, json!(["expected_version", "visibility"]));
    }
    let (status, _, _) = send(addr, Method::GET, path, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(unknown_total(&health(addr).await), 4);
}

#[tokio::test]
async fn strict_field_names_are_complete_when_the_health_counters_overflow() {
    let dir = TempDir::new().expect("tempdir");
    let (_handle, addr) = start(&dir, ServerConfig::default()).await;
    let path = "/v2/scan/prefix";
    let long_field = "long".repeat(24);
    let mut fields: Vec<_> = (0..300).map(|i| format!("unknown_{i:03}")).collect();
    fields.push(long_field);
    let mut query = json!({"namespace": "strict"});
    for field in &fields {
        query[field] = json!(true);
    }
    let (status, _, error) = send_with_strict_header(
        addr,
        Method::POST,
        path,
        Some(Bytes::from(query.to_string())),
        Some("1"),
    )
    .await;
    fields.sort();
    assert_unknown_fields(status, &error, json!(fields));

    let (status, headers, body) = send_with_strict_header(
        addr,
        Method::PUT,
        "/v2/kv/strict/k",
        Some(Bytes::from_static(
            br#"{"value_utf8":"v","unknown_000":true}"#,
        )),
        Some("false"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(reported(&headers), Some("unknown_000"));

    let counters = health(addr).await;
    assert_eq!(unknown_total(&counters), 302);
    let fields = counters["unknown_request_fields"].as_object().unwrap();
    assert_eq!(fields.len(), 34);
    // SpaceSaving admits the 255 short fields within the 256-per-request cap; the 1 oversized
    // name ('long...' sorts before 'unknown_*') plus 45 excess names go to <overflow> (46).
    assert_eq!(fields["<overflow>"], 46);
    let scan_named_sum: u64 = fields
        .iter()
        .filter(|(k, _)| k.starts_with("POST /v2/scan/prefix "))
        .map(|(_, v)| v.as_u64().unwrap())
        .sum();
    assert_eq!(scan_named_sum, 255);
    assert_eq!(fields["PUT /v2/kv/{ns}/{*key} unknown_000"], 1);
    assert_eq!(
        counters["unknown_request_fields_admitted"]["PUT /v2/kv/{ns}/{*key}"],
        1
    );
}

#[tokio::test]
async fn kv_put_and_graph_owner_put_require_value_and_allow_explicit_empty() {
    let dir = TempDir::new().expect("tempdir");
    let (_handle, addr) = start(&dir, ServerConfig::default()).await;
    let path = "/v2/kv/strict/valueless";

    let (status, _, body) = send_json(addr, Method::PUT, path, json!({"value_utf8": "keep"})).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    for (target, payload, opt_out) in [
        (path, json!({}), None),
        (path, json!({"ack": "Flush", "expected": "Absent"}), None),
        (path, json!({}), Some("false")),
        ("/v2/index/graph/owner/strict/valueless", json!({}), None),
    ] {
        let (status, _, body) = send_with_strict_header(
            addr,
            Method::PUT,
            target,
            Some(Bytes::from(payload.to_string())),
            opt_out,
        )
        .await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "{target} {payload}: {body}"
        );
        assert_eq!(body["error"], json!("invalid_argument"), "{body}");
        assert_eq!(
            body["detail"]["missing_one_of"],
            json!(["value_utf8", "value_b64"])
        );
        assert_eq!(
            body["detail"]["accepted_fields"],
            json!([
                "ack",
                "expected",
                "indexes",
                "lease_guard",
                "search_op",
                "value_b64",
                "value_utf8"
            ])
        );
        let msg = body["message"].as_str().unwrap_or_default();
        assert!(
            msg.contains("value_utf8") && msg.contains("value_b64"),
            "{body}"
        );
    }

    // Stored value is unchanged after all missing-value refusals.
    let (status, _, body) = send(addr, Method::GET, path, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["value"], json!(b"keep".to_vec()));

    // Both value fields still return the existing mutual-exclusion error.
    let (status, _, body) = send_json(
        addr,
        Method::PUT,
        path,
        json!({"value_utf8": "a", "value_b64": STANDARD.encode("b")}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(body["message"]
        .as_str()
        .unwrap_or_default()
        .contains("specify only one"));

    // Explicit empty value_utf8 and value_b64 both succeed and store 0 bytes.
    for empty_body in [json!({"value_utf8": ""}), json!({"value_b64": ""})] {
        let (status, _, body) = send_json(addr, Method::PUT, path, empty_body).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (status, _, rec) = send(addr, Method::GET, path, None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(rec["value"], json!(Vec::<u8>::new()));
    }
}

#[tokio::test]
async fn write_routes_refuse_record_envelopes_and_allow_conformant_callers() {
    let dir = TempDir::new().expect("tempdir");
    let (_handle, addr) = start(&dir, ServerConfig::default()).await;

    // A sealed record envelope submitted directly to PUT /v2/kv is refused and writes nothing.
    let envelope = json!({
        "active": true,
        "basis": [],
        "content": {"summary": "handoff"},
        "format": "g60-agent-system/0.1",
        "id": "rec-1",
        "kind": "note",
        "previous_object": null,
        "relations": [],
        "revision": 1,
        "sha256": "0".repeat(64)
    });
    let (status, _, body) = send_json(addr, Method::PUT, "/v2/kv/strict/env", envelope).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "invalid_argument");
    assert!(body["detail"]["unknown_fields"]
        .as_array()
        .unwrap()
        .contains(&json!("content")));
    let (get_st, _, _) = send(addr, Method::GET, "/v2/kv/strict/env", None).await;
    assert_eq!(get_st, StatusCode::NOT_FOUND);

    // Conformant Information-style PUT and DELETE bodies succeed cleanly.
    let (status, headers, body) = send_json(
        addr,
        Method::PUT,
        "/v2/kv/strict/info",
        json!({
            "ack": "Flush",
            "expected": "Absent",
            "value_b64": STANDARD.encode(b"payload"),
            "search_op": null
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(reported(&headers), None);

    // Misspelled DELETE guard is refused and leaves the key present.
    let (status, _, body) = send_json(
        addr,
        Method::DELETE,
        "/v2/kv/strict/info",
        json!({"expected_version": 999}),
    )
    .await;
    assert_unknown_fields(status, &body, json!(["expected_version"]));
    let (get_st, _, _) = send(addr, Method::GET, "/v2/kv/strict/info", None).await;
    assert_eq!(get_st, StatusCode::OK);

    // Conformant DELETE body succeeds.
    let (status, headers, body) = send_json(
        addr,
        Method::DELETE,
        "/v2/kv/strict/info",
        json!({"ack": "Fast", "expected": "Any", "search_op": null}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(reported(&headers), None);

    // POST /v2/tx with unknown top-level `namespace` is refused by default and admitted with header 0.
    let tx_bad = json!({
        "namespace": "strict",
        "ack": "Flush",
        "guards": [],
        "mutations": [{
            "mutation": {
                "namespace": "strict",
                "key": b"txk".to_vec(),
                "op": {"Put": {"value": b"v".to_vec()}}
            }
        }]
    });
    let (status, _, body) = send_json(addr, Method::POST, "/v2/tx", tx_bad.clone()).await;
    assert_unknown_fields(status, &body, json!(["namespace"]));
    let (get_st, _, _) = send(addr, Method::GET, "/v2/kv/strict/txk", None).await;
    assert_eq!(get_st, StatusCode::NOT_FOUND);

    let (status, headers, body) = send_with_strict_header(
        addr,
        Method::POST,
        "/v2/tx",
        Some(Bytes::from(tx_bad.to_string())),
        Some("0"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(reported(&headers), Some("namespace"));
    let h = health(addr).await;
    assert_eq!(
        h["unknown_request_fields_admitted"]["POST /v2/tx"],
        json!(1)
    );
}

#[tokio::test]
async fn websocket_put_without_value_is_refused() {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message;

    let dir = TempDir::new().expect("tempdir");
    let (_handle, addr) = start(&dir, ServerConfig::default()).await;
    let url = format!("ws://{addr}/v2/ws");
    let (mut ws, _) = tokio_tungstenite::connect_async(&url)
        .await
        .expect("ws connect");

    let req = json!({
        "id": 1,
        "op": "put",
        "namespace": "strict",
        "key_utf8": "valueless-key"
    });
    ws.send(Message::Text(req.to_string().into()))
        .await
        .expect("ws send");
    let reply = ws.next().await.expect("ws reply").expect("ws frame");
    let parsed: Value = serde_json::from_str(reply.to_text().expect("text")).expect("json");
    assert_eq!(parsed["ok"], json!(false), "{parsed}");
    let err_msg = parsed["error"].as_str().unwrap_or_default();
    assert!(
        err_msg.contains("invalid argument")
            && err_msg.contains("value_utf8")
            && err_msg.contains("value_b64"),
        "{parsed}"
    );

    let (status, _, _) = send(addr, Method::GET, "/v2/kv/strict/valueless-key", None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[test]
fn serve_accepts_the_strict_request_fields_flag() {
    use membus::cli::{parse_args, Command};

    let mut args = vec![
        "serve",
        "--data-dir",
        "state",
        "--http-listen",
        "127.0.0.1:0",
    ];
    let Command::Serve(default) = parse_args(args.clone()).unwrap() else {
        panic!("expected serve command");
    };
    assert!(!default.strict_request_fields);
    args.push("--strict-request-fields");
    let Command::Serve(strict) = parse_args(args).unwrap() else {
        panic!("expected serve command");
    };
    assert!(strict.strict_request_fields);
}

#[tokio::test]
async fn kv_get_version_guard_is_honored_for_the_head_and_refused_otherwise() {
    let dir = TempDir::new().expect("tempdir");
    let (_handle, addr) = start(&dir, ServerConfig::default()).await;
    let put = |value: &'static str| json!({"ack": "Flush", "expected": "Any", "value_utf8": value});

    let (status, _, _) = send_json(addr, Method::PUT, "/v2/kv/ver/k", put("first")).await;
    assert_eq!(status, StatusCode::OK);
    let (_, _, head) = send(addr, Method::GET, "/v2/kv/ver/k", None).await;
    let v1 = head["meta"]["version"].as_u64().expect("first version");

    let (status, _, _) = send_json(addr, Method::PUT, "/v2/kv/ver/k", put("second")).await;
    assert_eq!(status, StatusCode::OK);
    let (_, _, head) = send(addr, Method::GET, "/v2/kv/ver/k", None).await;
    let v2 = head["meta"]["version"].as_u64().expect("second version");
    assert!(v2 > v1);

    let path = format!("/v2/kv/ver/k?version={v2}");
    let (status, _, body) = send(addr, Method::GET, &path, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["meta"]["version"].as_u64(), Some(v2));

    let path = format!("/v2/kv/ver/k?version={v1}");
    let (status, _, body) = send(addr, Method::GET, &path, None).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["detail"]["actual"].as_u64(), Some(v2), "{body}");

    let (status, _, _) = send(addr, Method::GET, "/v2/kv/ver/k?version=abc", None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, _, _) = send(addr, Method::GET, "/v2/kv/ver/missing?version=1", None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn point_projection_preserves_bytes_metadata_guards_and_pressure() {
    const PRESSURE: &str = "x-membus-rpc-pressure";
    let dir = TempDir::new().unwrap();
    let (_handle, addr) = start(&dir, ServerConfig::default()).await;
    let path = "/v2/kv/ver/folder%2Fkey";
    let key = b"folder/key";
    for value in [vec![], vec![0, 255, 128, 1], vec![b'x'; 5700]] {
        let (status, _, _) = send_json(
            addr,
            Method::PUT,
            path,
            json!({"value_b64": STANDARD.encode(&value)}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let (status, headers, raw) = send_raw(addr, Method::GET, path, None, None).await;
        assert_eq!(status, StatusCode::OK);
        assert!(!headers.contains_key(PRESSURE));
        let full: membus::StoredRecord = serde_json::from_slice(&raw).unwrap();
        assert_eq!(raw.as_ref(), serde_json::to_vec(&full).unwrap());
        assert_eq!(full.key, key);
        assert_eq!(full.value, value);
        let version = full.meta.version;
        for measured in [false, true] {
            for projected in [false, true] {
                let query = if projected {
                    "&projection=records-base64%2F1"
                } else {
                    ""
                };
                let uri = format!("{path}?version={version}&unrelated=ok{query}");
                let (status, headers, body) = send_raw(
                    addr,
                    Method::GET,
                    &uri,
                    None,
                    measured.then_some((PRESSURE, "1")),
                )
                .await;
                assert_eq!(status, StatusCode::OK);
                if projected {
                    let compact: Value = serde_json::from_slice(&body).unwrap();
                    assert_eq!(
                        compact,
                        json!({
                            "projection":"records-base64/1", "key":STANDARD.encode(key),
                            "value":STANDARD.encode(&value), "meta":full.meta
                        })
                    );
                    if value.len() == 5700 {
                        assert!(body.len() < raw.len());
                    }
                } else {
                    assert_eq!(body, raw);
                }
                assert_eq!(headers.contains_key(PRESSURE), measured);
                if measured {
                    let p: Value = serde_json::from_slice(headers[PRESSURE].as_bytes()).unwrap();
                    assert_eq!(p["mode"], if projected { "projected" } else { "full" });
                    assert_eq!(p["response_body_bytes"], body.len());
                    assert_eq!(p["cost"]["internal_reads"], 1);
                    assert_eq!(p["cost"]["stored_bytes"], key.len() + value.len());
                }
            }
        }
        let uri = format!("{path}?projection=records-base64/1&version=0");
        let (status, _, body) = send(addr, Method::GET, &uri, None).await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(body["detail"]["actual"], version);
    }
    for projection in ["keys-base64/1", "unknown", ""] {
        let uri = format!("{path}?projection={projection}");
        let (status, _, body) = send(addr, Method::GET, &uri, None).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"], "invalid_argument");
    }
    let bad = format!("{path}?projection=records-base64/1&version=x");
    assert_eq!(
        send(addr, Method::GET, &bad, None).await.0,
        StatusCode::BAD_REQUEST
    );
    let missing = "/v2/kv/ver/missing?projection=records-base64/1";
    assert_eq!(
        send(addr, Method::GET, missing, None).await.0,
        StatusCode::NOT_FOUND
    );
}

fn byte_list(text: &str) -> Value {
    json!(text.as_bytes())
}

fn relations_record(id: &str) -> String {
    json!({
        "id": id,
        "relations": [{"relation": "bears-on", "target": "other"}],
    })
    .to_string()
}

fn one_edge() -> Value {
    json!({
        "ordered": [],
        "edges": [{
            "index_id": "gap-test",
            "src_id": byte_list("a"),
            "rel_label": byte_list("relation:bears-on"),
            "dst_id": byte_list("b"),
            "meta": [],
        }],
    })
}

/// A put whose body declares `relations` but sends no edges is counted per namespace on
/// `/v2/health` through both write handlers, and is still written; a put that sends edges, a body
/// without relations and an empty relations array are not counted.
#[tokio::test]
async fn posting_gap_counter_flags_relations_without_edges_on_put_and_tx() {
    let dir = TempDir::new().expect("tempdir");
    let (_handle, addr) = start(&dir, ServerConfig::default()).await;

    let before = health(addr).await;
    assert_eq!(before["posting_gap_writes_total"].as_u64(), Some(0));
    assert!(before.get("posting_gap_writes").is_none());

    // PUT without edges: counted, and the value is stored unchanged.
    let body = relations_record("r1");
    let (status, _, _) = send_json(
        addr,
        Method::PUT,
        "/v2/kv/gap-ns/records/r1",
        json!({"ack": "Flush", "expected": "Any", "value_utf8": body}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, stored) = send(addr, Method::GET, "/v2/kv/gap-ns/records/r1", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        stored["value"].as_array().expect("value bytes").len(),
        body.len()
    );

    // Retiring an indexed record retracts its edges while retaining its relations.
    let retired = json!({"active": false, "relations": [{"target": "other"}]}).to_string();
    for (key, value, indexes) in [
        ("records/r2", relations_record("r2"), Some(one_edge())),
        ("records/r2", retired.clone(), None),
        ("records/r3", json!({"id": "r3"}).to_string(), None),
        ("records/r4", json!({"relations": []}).to_string(), None),
    ] {
        let mut req = json!({"ack": "Flush", "expected": "Any", "value_utf8": value});
        if let Some(indexes) = indexes {
            req["indexes"] = indexes;
        }
        let (status, _, resp) =
            send_json(addr, Method::PUT, &format!("/v2/kv/gap-ns/{key}"), req).await;
        assert_eq!(status, StatusCode::OK, "{resp}");
    }
    assert_eq!(
        health(addr).await["posting_gap_writes_total"].as_u64(),
        Some(1)
    );

    // The same rule applies to each mutation in a transaction.
    let tx_mutation = |key: &str, value: String, indexes: Value| {
        json!({
            "mutation": {
                "namespace": "gap-tx-ns",
                "key": byte_list(key),
                "op": {"Put": {"value": value.as_bytes()}},
            },
            "indexes": indexes,
            "search_op": null,
        })
    };
    let (status, _, resp) = send_json(
        addr,
        Method::POST,
        "/v2/tx",
        json!({
            "ack": "Flush",
            "mutations": [
                tx_mutation("records/t1", relations_record("t1"), Value::Null),
                tx_mutation("records/t2", relations_record("t2"), one_edge()),
                tx_mutation("records/t3", retired, Value::Null),
            ],
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{resp}");

    let after = health(addr).await;
    assert_eq!(after["posting_gap_writes_total"].as_u64(), Some(2));
    assert_eq!(after["posting_gap_writes"]["gap-ns"].as_u64(), Some(1));
    assert_eq!(after["posting_gap_writes"]["gap-tx-ns"].as_u64(), Some(1));
}

#[tokio::test]
async fn typed_put_preserves_rejections_and_canonical_key_replay() {
    let dir = TempDir::new().unwrap();
    let (handle, addr) = start(&dir, ServerConfig::default()).await;
    let path = "/v2/kv/typed/name";
    for body in [
        r#"{"value_utf8":"a","value_utf8":"b"}"#,
        r#"{"value_utf8":"a"} {}"#,
    ] {
        let (status, _, _) = send(
            addr,
            Method::PUT,
            path,
            Some(Bytes::from_static(body.as_bytes())),
        )
        .await;
        assert!(status.is_client_error(), "{status}");
    }
    assert_eq!(
        send(addr, Method::GET, path, None).await.0,
        StatusCode::NOT_FOUND
    );
    for (body, replay) in [
        (r#"{"value_utf8":"a","expected":"Absent"}"#, false),
        (r#"{ "expected": "Absent", "value_\u0075tf8":"a" }"#, true),
    ] {
        let (status, headers, _) = send_raw(
            addr,
            Method::PUT,
            path,
            Some(Bytes::from_static(body.as_bytes())),
            Some(("x-membus-idempotency-key", "typed-put")),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(reported(&headers), None);
        assert_eq!(
            headers
                .get("x-membus-idempotent-replay")
                .is_some_and(|v| v == "true"),
            replay
        );
    }
    handle.shutdown().await;
}
