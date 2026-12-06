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
    if let Some(value) = strict {
        builder = builder.header(STRICT_FIELDS, value);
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

/// Compatibility mode reports the misspelled guard and preserves the write outcome.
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
    assert_eq!(status, StatusCode::OK, "compatible write failed: {body}");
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
            let (status, headers, error) = send_json(addr, Method::POST, path, wrong).await;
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
        let (status, _, body) = send_with_strict_header(
            addr,
            method.clone(),
            path,
            Some(Bytes::from_static(br#"{"zz_unknown":1}"#)),
            Some("1"),
        )
        .await;
        assert_unknown_fields(status, &body, json!(["zz_unknown"]));
        // Routes whose `is_known` narrows or cannot introspect the declared fields omit the list.
        let introspectable = !matches!(*path, "/v2/scan/prefix" | "/v2/index/graph/postings");
        let Some(accepted) = accepted_fields(&body) else {
            assert!(!introspectable, "{method} {path} lacks accepted_fields: {body}");
            continue;
        };
        assert!(introspectable, "{method} {path} reports accepted_fields: {body}");
        assert!(!accepted.is_empty(), "{method} {path}");
        assert!(
            accepted.windows(2).all(|pair| pair[0] < pair[1]),
            "{method} {path} accepted_fields not sorted: {accepted:?}"
        );
        assert!(!accepted.contains(&"zz_unknown".to_owned()), "{method} {path}");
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
        json!(["ack", "expected", "indexes", "search_op", "value_b64", "value_utf8"])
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
    // The scan route refuses its declared legacy `cursor`, so it lists no accepted fields.
    assert_eq!(accepted_fields(&error), None);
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

    let (status, headers, body) = send_json(
        addr,
        Method::PUT,
        "/v2/kv/strict/k",
        json!({"value_utf8": "v", "unknown_000": true}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(reported(&headers), Some("unknown_000"));

    let counters = health(addr).await;
    assert_eq!(unknown_total(&counters), 302);
    let fields = counters["unknown_request_fields"].as_object().unwrap();
    assert_eq!(fields.len(), 34);
    assert_eq!(fields["<overflow>"], 269);
    assert_eq!(fields["POST /v2/scan/prefix unknown_000"], 1);
    assert_eq!(fields["PUT /v2/kv/{ns}/{*key} unknown_000"], 1);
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
