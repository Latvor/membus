//! Pinned multi-page key scans over HTTP: `"pin": true` on the first page retains its MVCC
//! snapshot, and continuations that send back `snapshot_seq` and `snapshot_pin` read from that
//! same snapshot while other writers commit. Requests without these fields keep reading a fresh
//! snapshot per page, and continuations whose snapshot is gone or ahead fail closed.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::header::CONTENT_TYPE;
use hyper::{Method, Request, StatusCode};
use hyper_util::rt::TokioIo;
use membus::{
    Endpoint, MembusServer, RocksDbStorage, ServerConfig, ServerHandle, SignalBroker, SignalConfig,
    SignalPublisher, SignalRing, StorageConfig, StorageEngine,
};
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::net::TcpStream;

const NS: &str = "inventory";

async fn start(dir: &TempDir) -> (ServerHandle, SocketAddr) {
    start_with_config(dir, ServerConfig::default()).await
}

async fn start_with_config(dir: &TempDir, config: ServerConfig) -> (ServerHandle, SocketAddr) {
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

async fn call(addr: SocketAddr, method: Method, path: &str, body: Value) -> (StatusCode, Value) {
    let stream = TcpStream::connect(addr).await.expect("connect");
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .expect("http1 handshake");
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .method(method)
        .uri(path)
        .header("host", addr.to_string())
        .header(CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(body.to_string())))
        .expect("request");
    let resp = sender.send_request(req).await.expect("send");
    let (parts, body) = resp.into_parts();
    let bytes = body.collect().await.expect("collect").to_bytes();
    (
        parts.status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn post(addr: SocketAddr, path: &str, body: Value) -> (StatusCode, Value) {
    call(addr, Method::POST, path, body).await
}

async fn put(addr: SocketAddr, ns: &str, key: &str, value: &str) {
    let (status, body) = call(
        addr,
        Method::PUT,
        &format!("/v2/kv/{ns}/{key}"),
        json!({"value_utf8": value}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

async fn delete(addr: SocketAddr, ns: &str, key: &str) {
    let (status, body) = call(
        addr,
        Method::DELETE,
        &format!("/v2/kv/{ns}/{key}"),
        json!({}),
    )
    .await;
    // A key deleted by an earlier pass may already be absent.
    assert!(
        status == StatusCode::OK || status == StatusCode::NOT_FOUND,
        "{status} {body}"
    );
}

async fn published_seq(addr: SocketAddr) -> u64 {
    let (status, body) = call(addr, Method::GET, "/v2/health", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body["latest_seq"]
        .as_u64()
        .expect("health reports the published sequence")
}

/// One decoded row: key, value and record version (`0` for keys-only pages).
type Row = (Vec<u8>, Vec<u8>, u64);

fn decode_bytes(value: &Value) -> Vec<u8> {
    match value {
        Value::String(text) => STANDARD.decode(text).expect("base64"),
        Value::Array(items) => items
            .iter()
            .map(|b| u8::try_from(b.as_u64().expect("byte")).expect("byte"))
            .collect(),
        other => panic!("unexpected byte field {other}"),
    }
}

fn decode_rows(page: &Value) -> Vec<Row> {
    page["records"]
        .as_array()
        .expect("records")
        .iter()
        .map(|row| {
            let value = row.get("value").map(decode_bytes).unwrap_or_default();
            let version = row["meta"]["version"].as_u64().unwrap_or(0);
            (decode_bytes(&row["key"]), value, version)
        })
        .collect()
}

fn cursor_b64(page: &Value) -> String {
    STANDARD.encode(decode_bytes(&page["next_cursor"]))
}

/// Pages of one scan and the outcome of each continuation.
struct Scan {
    rows: Vec<Row>,
    seqs: Vec<u64>,
    pins: Vec<u64>,
}

/// Read every page of a pinned scan, running `between` after each truncated page.
async fn pinned_scan<F, Fut>(
    addr: SocketAddr,
    path: &str,
    first: Value,
    mut between: F,
) -> Result<Scan, (StatusCode, Value)>
where
    F: FnMut(usize, Vec<u8>) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    let mut request = first;
    request["pin"] = json!(true);
    let mut scan = Scan {
        rows: Vec::new(),
        seqs: Vec::new(),
        pins: Vec::new(),
    };
    for page_no in 0.. {
        let (status, page) = post(addr, path, request.clone()).await;
        if status != StatusCode::OK {
            return Err((status, page));
        }
        scan.rows.extend(decode_rows(&page));
        scan.seqs
            .push(page["snapshot_seq"].as_u64().expect("snapshot_seq"));
        if !page["truncated"].as_bool().expect("truncated") {
            assert!(
                page.get("snapshot_pin").is_none(),
                "final page keeps no pin: {page}"
            );
            return Ok(scan);
        }
        let pin = page["snapshot_pin"]
            .as_u64()
            .expect("truncated pinned page has a pin");
        scan.pins.push(pin);
        between(page_no, decode_bytes(&page["next_cursor"])).await;
        request.as_object_mut().expect("object").remove("pin");
        request["after_key_b64"] = json!(cursor_b64(&page));
        request["snapshot_seq"] = json!(scan.seqs[0]);
        request["snapshot_pin"] = json!(pin);
    }
    unreachable!()
}

/// Every key and value under `prefix` from a single unpaginated page.
async fn current_rows(addr: SocketAddr, prefix: &str) -> Vec<Row> {
    let (status, page) = post(
        addr,
        "/v2/scan/prefix",
        json!({"namespace": NS, "prefix_utf8": prefix, "limit": 10_000}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(page["truncated"], json!(false));
    decode_rows(&page)
}

fn assert_strictly_ordered(rows: &[Row]) {
    for pair in rows.windows(2) {
        assert!(pair[0].0 < pair[1].0, "duplicate or out-of-order key");
    }
}

/// Interleaved writes between pages: insert a key just past the cursor, edit and delete keys
/// on later pages, and advance the sequence in an unrelated namespace.
async fn disturb(addr: SocketAddr, round: usize, cursor: Vec<u8>) {
    let cursor = String::from_utf8(cursor).expect("utf8 key");
    put(addr, NS, &format!("{cursor}-ins{round}"), "inserted").await;
    let n: usize = cursor["inv-k".len().."inv-k".len() + 4]
        .parse()
        .expect("numbered key");
    put(
        addr,
        NS,
        &format!("inv-k{:04}", n + 3),
        &format!("edited-{round}"),
    )
    .await;
    delete(addr, NS, &format!("inv-k{:04}", n + 5)).await;
    put(addr, "unrelated-churn", &format!("tick-{round}"), "x").await;
}

async fn seed(addr: SocketAddr, count: usize) {
    for i in 0..count {
        put(addr, NS, &format!("inv-k{i:04}"), &format!("v0-{i}")).await;
    }
}

#[tokio::test]
async fn pinned_prefix_scan_returns_one_snapshot_across_interleaved_writes() {
    let dir = TempDir::new().expect("tempdir");
    let (_handle, addr) = start(&dir).await;
    seed(addr, 240).await;

    for projection in [
        Value::Null,
        json!("records-base64/1"),
        json!("keys-base64/1"),
    ] {
        let oracle = current_rows(addr, "inv-").await;
        let mut first = json!({"namespace": NS, "prefix_utf8": "inv-", "limit": 16});
        if !projection.is_null() {
            first["projection"] = projection.clone();
        }
        let scan = pinned_scan(addr, "/v2/scan/prefix", first, |round, cursor| {
            disturb(addr, round, cursor)
        })
        .await
        .expect("pinned scan completes");

        assert!(scan.seqs.len() > 10, "scan spans many pages");
        assert!(
            scan.seqs.iter().all(|seq| *seq == scan.seqs[0]),
            "every page reports the first page's snapshot_seq: {:?}",
            scan.seqs
        );
        assert!(scan.pins.iter().all(|pin| *pin == scan.pins[0]));
        assert_strictly_ordered(&scan.rows);
        if projection == json!("keys-base64/1") {
            let keys: Vec<_> = oracle.iter().map(|row| row.0.clone()).collect();
            let got: Vec<_> = scan.rows.iter().map(|row| row.0.clone()).collect();
            assert_eq!(got, keys, "keys equal the snapshot taken before the scan");
        } else {
            assert_eq!(
                scan.rows, oracle,
                "rows equal the snapshot taken before the scan"
            );
        }
        assert!(
            published_seq(addr).await > scan.seqs[0],
            "writers advanced the sequence"
        );
        assert_ne!(
            current_rows(addr, "inv-").await,
            oracle,
            "the writes are visible afresh"
        );

        // The last page released the retained snapshot.
        let (status, body) = post(
            addr,
            "/v2/scan/prefix",
            json!({
                "namespace": NS, "prefix_utf8": "inv-", "limit": 16,
                "snapshot_seq": scan.seqs[0], "snapshot_pin": scan.pins[0],
            }),
        )
        .await;
        assert_eq!(status, StatusCode::GONE, "{body}");
        assert_eq!(body["error"], json!("cut_expired"));
    }
}

/// Each writer transaction rewrites the whole inventory to one generation, changes which
/// boundary keys exist, and is committed atomically, so a snapshot holds exactly one
/// generation and its key set. A scan that mixed snapshots would show two generations.
fn generation_tx(generation: u64, base: usize) -> Value {
    let key = |k: String| json!(k.into_bytes());
    let value = |v: String| json!({"Put": {"value": v.into_bytes()}});
    let mut mutations = Vec::new();
    for i in 0..base {
        mutations.push(json!({
            "mutation": {"namespace": NS, "key": key(format!("gen-k{i:03}")),
                         "op": value(format!("{generation}"))},
            "indexes": null, "search_op": null,
        }));
    }
    for slot in 0..4u64 {
        let k = key(format!("gen-k{:03}-x{slot}", (slot * 13) % base as u64));
        let op = if (generation + slot).is_multiple_of(2) {
            value(format!("{generation}"))
        } else {
            json!("Remove")
        };
        mutations.push(json!({
            "mutation": {"namespace": NS, "key": k, "op": op},
            "indexes": null, "search_op": null,
        }));
    }
    json!({"mutations": mutations})
}

fn expected_keys(generation: u64, base: usize) -> Vec<Vec<u8>> {
    let mut keys: Vec<Vec<u8>> = (0..base)
        .map(|i| format!("gen-k{i:03}").into_bytes())
        .collect();
    for slot in 0..4u64 {
        if (generation + slot).is_multiple_of(2) {
            keys.push(format!("gen-k{:03}-x{slot}", (slot * 13) % base as u64).into_bytes());
        }
    }
    keys.sort();
    keys
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pinned_scans_stay_consistent_under_concurrent_writers() {
    const BASE: usize = 48;
    let dir = TempDir::new().expect("tempdir");
    let (_handle, addr) = start(&dir).await;
    let (status, body) = post(addr, "/v2/tx", generation_tx(0, BASE)).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let stop = Arc::new(AtomicBool::new(false));
    let committed = Arc::new(AtomicU64::new(0));
    let mut writers = Vec::new();
    for writer in 0..3u64 {
        let stop = Arc::clone(&stop);
        let committed = Arc::clone(&committed);
        writers.push(tokio::spawn(async move {
            let mut generation = writer + 1;
            while !stop.load(Ordering::Acquire) {
                let (status, body) = post(addr, "/v2/tx", generation_tx(generation, BASE)).await;
                // Writers race on the same keys; a refused attempt is retried, not a failure.
                if status == StatusCode::CONFLICT || status == StatusCode::SERVICE_UNAVAILABLE {
                    tokio::task::yield_now().await;
                    continue;
                }
                assert_eq!(status, StatusCode::OK, "{body}");
                committed.fetch_add(1, Ordering::AcqRel);
                generation += 3;
            }
        }));
    }

    let mut seen = BTreeMap::new();
    for round in 0..60 {
        let projection = if round % 2 == 0 {
            json!("records-base64/1")
        } else {
            Value::Null
        };
        let first = json!({
            "namespace": NS, "prefix_utf8": "gen-", "limit": 5, "projection": projection,
        });
        let scan = pinned_scan(addr, "/v2/scan/prefix", first, |_, _| async {
            tokio::task::yield_now().await;
        })
        .await
        .expect("pinned scan completes under concurrent writers");
        assert!(scan.seqs.len() >= 10, "scan spans many pages");
        assert!(scan.seqs.iter().all(|seq| *seq == scan.seqs[0]));
        assert_strictly_ordered(&scan.rows);
        let generations: std::collections::BTreeSet<_> =
            scan.rows.iter().map(|row| row.1.clone()).collect();
        assert_eq!(generations.len(), 1, "one generation per pinned scan");
        let generation: u64 = String::from_utf8(scan.rows[0].1.clone())
            .expect("utf8")
            .parse()
            .expect("generation");
        let keys: Vec<_> = scan.rows.iter().map(|row| row.0.clone()).collect();
        assert_eq!(
            keys,
            expected_keys(generation, BASE),
            "exact key set of that generation"
        );
        *seen.entry(generation).or_insert(0) += 1;
    }
    stop.store(true, Ordering::Release);
    for writer in writers {
        writer.await.expect("writer");
    }
    assert!(
        committed.load(Ordering::Acquire) >= 10,
        "writers committed while the scans ran"
    );
    assert!(
        seen.len() > 1,
        "scans observed several generations: {seen:?}"
    );
}

#[tokio::test]
async fn scans_without_pinning_keep_reading_fresh_snapshots() {
    let dir = TempDir::new().expect("tempdir");
    let (_handle, addr) = start(&dir).await;
    seed(addr, 40).await;

    let (status, page) = post(
        addr,
        "/v2/scan/prefix",
        json!({"namespace": NS, "prefix_utf8": "inv-", "limit": 10}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert!(
        page.get("snapshot_pin").is_none(),
        "no pin unless requested: {page}"
    );
    let first_seq = page["snapshot_seq"].as_u64().expect("seq");
    let cursor = decode_bytes(&page["next_cursor"]);
    let inserted = format!("{}-late", String::from_utf8(cursor.clone()).expect("utf8"));
    put(addr, NS, &inserted, "late").await;

    let (status, next) = post(
        addr,
        "/v2/scan/prefix",
        json!({
            "namespace": NS, "prefix_utf8": "inv-", "limit": 10,
            "after_key_b64": STANDARD.encode(&cursor),
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{next}");
    assert!(next.get("snapshot_pin").is_none());
    assert!(next["snapshot_seq"].as_u64().expect("seq") > first_seq);
    assert_eq!(
        decode_rows(&next)[0].0,
        inserted.into_bytes(),
        "fresh page sees the write"
    );

    // A pinned scan that fits in one page retains nothing.
    let (status, single) = post(
        addr,
        "/v2/scan/prefix",
        json!({"namespace": NS, "prefix_utf8": "inv-", "limit": 1000, "pin": true}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{single}");
    assert_eq!(single["truncated"], json!(false));
    assert!(single.get("snapshot_pin").is_none());

    // Range scans keep their wire shape too.
    let (status, range) = post(
        addr,
        "/v2/scan/range",
        json!({"namespace": NS, "start_key_utf8": "inv-", "end_key_utf8": "inv.", "limit": 5}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{range}");
    assert!(range.get("snapshot_pin").is_none());
    assert_eq!(range["truncated"], json!(true));
}

#[tokio::test]
async fn pinned_range_scan_returns_one_snapshot_across_interleaved_writes() {
    let dir = TempDir::new().expect("tempdir");
    let (_handle, addr) = start(&dir).await;
    seed(addr, 120).await;
    let oracle = current_rows(addr, "inv-").await;
    let first = json!({
        "namespace": NS, "start_key_utf8": "inv-", "end_key_utf8": "inv.", "limit": 12,
    });
    let scan = pinned_scan(addr, "/v2/scan/range", first, |round, cursor| {
        disturb(addr, round, cursor)
    })
    .await
    .expect("pinned range scan completes");
    assert!(scan.seqs.len() >= 10);
    assert!(scan.seqs.iter().all(|seq| *seq == scan.seqs[0]));
    assert_strictly_ordered(&scan.rows);
    assert_eq!(scan.rows, oracle);
}

#[tokio::test]
async fn expired_future_and_unpaired_snapshot_continuations_fail_closed() {
    let dir = TempDir::new().expect("tempdir");
    let (_handle, addr) = start(&dir).await;
    seed(addr, 30).await;
    let base = json!({"namespace": NS, "prefix_utf8": "inv-", "limit": 4});

    let mut first = base.clone();
    first["pin"] = json!(true);
    let (status, page) = post(addr, "/v2/scan/prefix", first.clone()).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    let seq = page["snapshot_seq"].as_u64().expect("seq");
    let pin = page["snapshot_pin"].as_u64().expect("pin");
    let mut next = base.clone();
    next["after_key_b64"] = json!(cursor_b64(&page));
    put(addr, NS, "inv-k0004-new", "x").await;

    // `at_seq` names the same snapshot as `snapshot_seq`.
    let mut aliased = next.clone();
    aliased["at_seq"] = json!(seq);
    aliased["snapshot_pin"] = json!(pin);
    let (status, body) = post(addr, "/v2/scan/prefix", aliased).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["snapshot_seq"].as_u64(), Some(seq));
    assert_ne!(decode_rows(&body)[0].0, b"inv-k0004-new".to_vec());

    // A different pin at the same sequence is not that snapshot.
    let mut wrong_pin = next.clone();
    wrong_pin["snapshot_seq"] = json!(seq);
    wrong_pin["snapshot_pin"] = json!(pin + 1_000);
    let (status, body) = post(addr, "/v2/scan/prefix", wrong_pin).await;
    assert_eq!(status, StatusCode::GONE, "{body}");
    assert_eq!(body["error"], json!("cut_expired"));

    // A sequence the resident has not published yet.
    let mut future = next.clone();
    future["snapshot_seq"] = json!(published_seq(addr).await + 1_000_000);
    future["snapshot_pin"] = json!(pin);
    let (status, body) = post(addr, "/v2/scan/prefix", future).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], json!("invalid_argument"));
    assert!(body["message"]
        .as_str()
        .expect("message")
        .contains("ahead of the published"));

    // `snapshot_seq` alone does not identify a physical snapshot.
    for unpaired in [json!({"snapshot_seq": seq}), json!({"snapshot_pin": pin})] {
        let mut request = next.clone();
        for (field, value) in unpaired.as_object().expect("object") {
            request[field] = value.clone();
        }
        let (status, body) = post(addr, "/v2/scan/prefix", request).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["error"], json!("invalid_argument"));
    }

    // Retention lapses: the continuation fails instead of reading a newer snapshot.
    let mut short = first.clone();
    short["retain_ms"] = json!(1);
    let (status, page) = post(addr, "/v2/scan/prefix", short).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut late = next.clone();
    late["after_key_b64"] = json!(cursor_b64(&page));
    late["snapshot_seq"] = page["snapshot_seq"].clone();
    late["snapshot_pin"] = page["snapshot_pin"].clone();
    let (status, body) = post(addr, "/v2/scan/prefix", late).await;
    assert_eq!(status, StatusCode::GONE, "{body}");
    assert_eq!(body["error"], json!("cut_expired"));
}

#[tokio::test]
async fn retained_scan_snapshots_are_bounded_and_released() {
    const CAP: usize = 64;
    let dir = TempDir::new().expect("tempdir");
    let (_handle, addr) = start_with_config(
        &dir,
        ServerConfig {
            max_cut_pins: CAP,
            ..ServerConfig::default()
        },
    )
    .await;
    seed(addr, 8).await;
    let first = json!({"namespace": NS, "prefix_utf8": "inv-", "limit": 2, "pin": true});

    let mut open = Vec::new();
    loop {
        let (status, page) = post(addr, "/v2/scan/prefix", first.clone()).await;
        if status == StatusCode::SERVICE_UNAVAILABLE {
            assert_eq!(page["error"], json!("busy"), "{page}");
            break;
        }
        assert_eq!(status, StatusCode::OK, "{page}");
        open.push(page);
        assert!(open.len() <= CAP, "pins must not exceed configured max_cut_pins");
    }
    assert_eq!(
        open.len(),
        CAP,
        "retained scan pins must fill exactly configured max_cut_pins slots"
    );

    // All 64 retained cuts at the same MVCC seq share ONE underlying RocksDB snapshot.
    let (h_status, health) = call(addr, Method::GET, "/v2/health", json!({})).await;
    assert_eq!(h_status, StatusCode::OK, "{health}");
    assert_eq!(
        health["active_snapshots"].as_u64(),
        Some(1),
        "shared read cut must deduplicate underlying RocksDB snapshots: {health}"
    );

    // Finishing one scan releases its snapshot pin for the next caller.
    let page = &open[0];
    let request = json!({
        "namespace": NS, "prefix_utf8": "inv-", "limit": 100,
        "after_key_b64": cursor_b64(page),
        "snapshot_seq": page["snapshot_seq"], "snapshot_pin": page["snapshot_pin"],
    });
    let (status, last) = post(addr, "/v2/scan/prefix", request.clone()).await;
    assert_eq!(status, StatusCode::OK, "{last}");
    assert_eq!(last["truncated"], json!(false));
    let (status, page) = post(addr, "/v2/scan/prefix", first.clone()).await;
    assert_eq!(status, StatusCode::OK, "{page}");

    // Retrying a final page after release fails closed.
    let (status, body) = post(addr, "/v2/scan/prefix", request).await;
    assert_eq!(status, StatusCode::GONE, "{body}");
}

// Timed-out truncated first-page abandonment is covered in tests/review_hardening.rs via SpyStorage.

#[tokio::test]
async fn scan_pins_and_batch_neighbors_share_cut_pin_budget() {
    const CAP: usize = 64;
    let dir = TempDir::new().expect("tempdir");
    let (_handle, addr) = start_with_config(
        &dir,
        ServerConfig {
            max_cut_pins: CAP,
            ..ServerConfig::default()
        },
    )
    .await;
    seed(addr, 8).await;
    // Seed 3 graph edges on n0 so limit=1 produces a truncated multi-page cut while limit=10 fits
    // on a single page.
    let (status, body) = call(
        addr,
        Method::PUT,
        &format!("/v2/kv/{NS}/graph-owner"),
        json!({
            "value_utf8": "owner",
            "indexes": {
                "ordered": [],
                "edges": [
                    {"index_id": "g", "src_id": b"n0".to_vec(), "rel_label": b"r".to_vec(), "dst_id": b"n1".to_vec(), "meta": []},
                    {"index_id": "g", "src_id": b"n0".to_vec(), "rel_label": b"r".to_vec(), "dst_id": b"n2".to_vec(), "meta": []},
                    {"index_id": "g", "src_id": b"n0".to_vec(), "rel_label": b"r".to_vec(), "dst_id": b"n3".to_vec(), "meta": []}
                ]
            }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let first_scan = json!({"namespace": NS, "prefix_utf8": "inv-", "limit": 2, "pin": true});
    let mut open = Vec::new();
    for _ in 0..CAP {
        let (status, page) = post(addr, "/v2/scan/prefix", first_scan.clone()).await;
        assert_eq!(status, StatusCode::OK, "{page}");
        open.push(page);
    }

    // Single-page (non-truncated) batch-neighbors needs no retained cut pin and MUST succeed
    // even when all retained pagination slots are occupied.
    let single_page_req = json!({
        "namespace": NS,
        "index_id": "g",
        "frontier": [{"utf8": "n0"}],
        "direction": "Out",
        "limit": 10
    });
    let (status, body) = post(addr, "/v2/index/graph/batch-neighbors", single_page_req).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["truncated"], json!(false));
    assert!(body["read_cut"]["pin"].as_u64().unwrap_or(0) > 0);

    // Truncated (multi-page) batch-neighbors MUST retain a cut pin -> shares CutPins budget and
    // fails 503 busy when all CAP slots are held by scans.
    let truncated_req = json!({
        "namespace": NS,
        "index_id": "g",
        "frontier": [{"utf8": "n0"}],
        "direction": "Out",
        "limit": 1
    });
    let (status, body) =
        post(addr, "/v2/index/graph/batch-neighbors", truncated_req.clone()).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["error"], json!("busy"), "{body}");

    // Completing one pinned scan frees a slot for truncated batch-neighbors immediately.
    let page = &open[0];
    let finish = json!({
        "namespace": NS,
        "prefix_utf8": "inv-",
        "limit": 100,
        "after_key_b64": cursor_b64(page),
        "snapshot_seq": page["snapshot_seq"],
        "snapshot_pin": page["snapshot_pin"],
    });
    let (status, last) = post(addr, "/v2/scan/prefix", finish).await;
    assert_eq!(status, StatusCode::OK, "{last}");
    assert_eq!(last["truncated"], json!(false));

    let (status, body) = post(addr, "/v2/index/graph/batch-neighbors", truncated_req).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["truncated"], json!(true));
}

#[tokio::test]
async fn concurrent_300_batch_neighbors_never_hit_legacy_64_cut_limit_and_share_snapshot() {
    let dir = TempDir::new().expect("tempdir");
    let (_handle, addr) = start(&dir).await;
    let (status, body) = call(
        addr,
        Method::PUT,
        &format!("/v2/kv/{NS}/graph-owner"),
        json!({
            "value_utf8": "owner",
            "indexes": {
                "ordered": [],
                "edges": [
                    {"index_id": "g", "src_id": b"n0".to_vec(), "rel_label": b"r".to_vec(), "dst_id": b"n1".to_vec(), "meta": []},
                    {"index_id": "g", "src_id": b"n0".to_vec(), "rel_label": b"r".to_vec(), "dst_id": b"n2".to_vec(), "meta": []},
                    {"index_id": "g", "src_id": b"n0".to_vec(), "rel_label": b"r".to_vec(), "dst_id": b"n3".to_vec(), "meta": []}
                ]
            }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // Launch 150 single-page + 150 truncated multi-page concurrent batch-neighbors requests
    // (300 total, well past the old 64 limit).
    let mut handles = Vec::with_capacity(300);
    for i in 0..300usize {
        let limit = if i < 150 { 10 } else { 1 };
        handles.push(tokio::spawn(async move {
            let req = json!({
                "namespace": NS,
                "index_id": "g",
                "frontier": [{"utf8": "n0"}],
                "direction": "Out",
                "limit": limit
            });
            let (status, body) = post(addr, "/v2/index/graph/batch-neighbors", req).await;
            (limit, status, body)
        }));
    }

    let mut cursors = Vec::with_capacity(150);
    for h in handles {
        let (limit, status, body) = h.await.expect("join");
        assert_eq!(status, StatusCode::OK, "limit={limit} failed: {body}");
        assert!(body["read_cut"]["pin"].as_u64().unwrap_or(0) > 0);
        if limit == 1 {
            assert_eq!(body["truncated"], json!(true));
            cursors.push(body["next_cursor"].as_str().expect("next_cursor").to_owned());
        } else {
            assert_eq!(body["truncated"], json!(false));
            assert!(body["next_cursor"].is_null());
        }
    }
    assert_eq!(cursors.len(), 150);

    // All 150 retained cuts at the same MVCC seq share ONE RocksDB snapshot handle.
    let (h_status, health) = call(addr, Method::GET, "/v2/health", json!({})).await;
    assert_eq!(h_status, StatusCode::OK, "{health}");
    assert_eq!(
        health["active_snapshots"].as_u64(),
        Some(1),
        "150 concurrent retained cuts should share 1 RocksDB snapshot: {health}"
    );

    // Drain all 150 continuations to completion -> active_snapshots returns cleanly to 0.
    let mut drain = Vec::with_capacity(150);
    for cursor in cursors {
        drain.push(tokio::spawn(async move {
            let req = json!({
                "namespace": NS,
                "index_id": "g",
                "frontier": [{"utf8": "n0"}],
                "direction": "Out",
                "limit": 10,
                "after_cursor": cursor
            });
            post(addr, "/v2/index/graph/batch-neighbors", req).await
        }));
    }
    for h in drain {
        let (status, body) = h.await.expect("join drain");
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["truncated"], json!(false));
    }

    let (h_status, health) = call(addr, Method::GET, "/v2/health", json!({})).await;
    assert_eq!(h_status, StatusCode::OK, "{health}");
    assert_eq!(
        health["active_snapshots"].as_u64(),
        Some(0),
        "draining all retained cuts must release the shared RocksDB snapshot: {health}"
    );
}
