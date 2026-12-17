//! Many writers editing one shared record, and admission against a recovery reserve.
//!
//! Writers that each read a whole record and write it back under a version CAS invalidate
//! each other: with 65 synchronized writers the last one needs 65 attempts although no two
//! of them edit the same entry. `POST /v2/record/patch` applies distinct pointer edits on the
//! server in turn, so each commits on its first attempt, and only a genuine same-pointer
//! conflict is refused. Byte budgets with a recovery reserve are inspectable before admission.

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
    Endpoint, IndexedMutation, MembusServer, MutationOp, RocksDbStorage, ServerConfig,
    ServerHandle, SignalBroker, SignalConfig, SignalPublisher, SignalRing, StorageConfig,
    StorageEngine, WriteMutation,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tokio::net::TcpStream;
use tokio::sync::Barrier;

const NS: &str = "campaigns";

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

async fn post(
    addr: SocketAddr,
    path: &str,
    body: Value,
    idempotency_key: Option<&str>,
) -> (StatusCode, Value) {
    let stream = TcpStream::connect(addr).await.expect("connect");
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .expect("handshake");
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let mut builder = Request::builder()
        .method(Method::POST)
        .uri(path)
        .header("host", addr.to_string())
        .header(CONTENT_TYPE, "application/json");
    if let Some(key) = idempotency_key {
        builder = builder.header("x-membus-idempotency-key", key);
    }
    let req = builder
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

async fn patch(addr: SocketAddr, body: Value) -> (StatusCode, Value) {
    post(addr, "/v2/record/patch", body, None).await
}

fn sha256_json(value: &Value) -> String {
    let raw = serde_json::to_vec(value).expect("encode");
    membus::types::encode_sha256_hex(&Sha256::digest(raw).into())
}

fn stored(storage: &dyn StorageEngine, key: &str) -> (Value, u64, usize) {
    let record = storage
        .get(NS, key.as_bytes())
        .expect("get")
        .expect("present");
    let doc = serde_json::from_slice(&record.value).expect("json record");
    (doc, record.meta.version, record.value.len())
}

/// `writers` synchronized writers per campaign, each adding its own entry, in two disjoint
/// campaigns at once. Returns each campaign's receipts.
async fn synchronized_campaigns(addr: SocketAddr, writers: usize) -> Vec<Vec<Value>> {
    let campaigns = ["campaign/a", "campaign/b"];
    let barrier = Arc::new(Barrier::new(writers * campaigns.len()));
    let mut tasks = Vec::new();
    for campaign in campaigns {
        for writer in 0..writers {
            let barrier = Arc::clone(&barrier);
            tasks.push(tokio::spawn(async move {
                let body = json!({
                    "namespace": NS, "key_utf8": campaign,
                    "ops": [{
                        "op": "set", "pointer": format!("/tasks/w{writer:03}"),
                        "value": {"writer": writer, "campaign": campaign},
                        "expect": "absent",
                    }],
                });
                barrier.wait().await;
                patch(addr, body).await
            }));
        }
    }
    let mut receipts = vec![Vec::new(), Vec::new()];
    for (at, task) in tasks.into_iter().enumerate() {
        let (status, receipt) = task.await.expect("writer task");
        assert_eq!(status, StatusCode::OK, "writer {at}: {receipt}");
        receipts[at / writers].push(receipt);
    }
    receipts
}

async fn every_distinct_edit_commits_first_time(writers: usize) {
    let dir = TempDir::new().expect("tempdir");
    let (handle, addr, storage) = start(&dir).await;
    for campaign in ["campaign/a", "campaign/b"] {
        let (status, body) = patch(
            addr,
            json!({"namespace": NS, "key_utf8": campaign,
                   "ops": [{"op": "set", "pointer": "", "value": {"tasks": {}}, "expect": "absent"}]}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    let receipts = synchronized_campaigns(addr, writers).await;
    for (campaign, receipts) in ["campaign/a", "campaign/b"].into_iter().zip(&receipts) {
        assert_eq!(receipts.len(), writers);
        let mut versions = Vec::new();
        for receipt in receipts {
            assert_eq!(receipt["committed"], true, "{receipt}");
            assert_eq!(receipt["attempts"], 1, "no writer retried: {receipt}");
            versions.push(receipt["version"].as_u64().expect("version"));
        }
        versions.sort_unstable();
        versions.dedup();
        assert_eq!(versions.len(), writers, "each edit is its own commit");

        let (doc, version, _) = stored(storage.as_ref(), campaign);
        assert_eq!(
            version,
            *versions.last().expect("last"),
            "the last commit is current"
        );
        let tasks = doc["tasks"].as_object().expect("tasks");
        assert_eq!(tasks.len(), writers, "every accepted edit is preserved");
        for writer in 0..writers {
            assert_eq!(
                tasks[&format!("w{writer:03}")],
                json!({"writer": writer, "campaign": campaign}),
                "the disjoint campaign never sees the other campaign's writers"
            );
        }
    }
    handle.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn sixty_four_synchronized_distinct_edits_commit_without_retries() {
    every_distinct_edit_commits_first_time(64).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn sixty_five_synchronized_distinct_edits_commit_without_retries() {
    every_distinct_edit_commits_first_time(65).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_same_pointer_edit_gets_a_recoverable_conflict() {
    let dir = TempDir::new().expect("tempdir");
    let (handle, addr, storage) = start(&dir).await;
    let claim = |holder: &str, expect: Value| {
        json!({"namespace": NS, "key_utf8": "campaign/c",
               "ops": [{"op": "set", "pointer": "/tasks/t1/claimant", "value": holder,
                        "expect": expect}]})
    };
    let (status, body) = patch(
        addr,
        json!({"namespace": NS, "key_utf8": "campaign/c",
               "ops": [{"op": "set", "pointer": "", "value": {"tasks": {"t1": {}}}}]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let (status, first) = patch(addr, claim("alpha", json!("absent"))).await;
    assert_eq!(status, StatusCode::OK, "{first}");
    let (status, refused) = patch(addr, claim("beta", json!("absent"))).await;
    assert_eq!(status, StatusCode::CONFLICT, "{refused}");
    assert_eq!(refused["error"], "pointer_conflict");
    // The loser learns which version holds which value, so it can tell a lost race from its
    // own earlier write whose acknowledgement it never received.
    assert_eq!(
        refused["detail"],
        json!({"pointer": "/tasks/t1/claimant", "version": first["version"],
               "actual_sha256": sha256_json(&json!("alpha"))})
    );
    let (doc, version, _) = stored(storage.as_ref(), "campaign/c");
    assert_eq!(
        (doc["tasks"]["t1"]["claimant"].clone(), version),
        (json!("alpha"), first["version"].as_u64().unwrap())
    );

    let (status, handoff) = patch(addr, claim("beta", json!({"equals": "alpha"}))).await;
    assert_eq!(status, StatusCode::OK, "{handoff}");
    assert_eq!(handoff["attempts"], 1);

    // A plain whole-record write between patches is absorbed: the patch re-reads it.
    storage
        .put(
            NS,
            b"campaign/c",
            br#"{"tasks":{"t1":{"claimant":"beta"}},"note":"plain"}"#,
            membus::Ack::Fast,
            membus::ExpectedVersion::Any,
        )
        .expect("plain put");
    let (status, merged) = patch(
        addr,
        json!({"namespace": NS, "key_utf8": "campaign/c",
               "ops": [{"op": "set", "pointer": "/tasks/t2", "value": {}, "expect": "absent"}]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{merged}");
    let (doc, _, _) = stored(storage.as_ref(), "campaign/c");
    assert_eq!(
        doc,
        json!({"tasks": {"t1": {"claimant": "beta"}, "t2": {}}, "note": "plain"})
    );
    handle.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn graph_chains_on_distinct_keys_do_not_falsely_conflict() {
    // Each chain pins and writes only its own head. Commits to other keys used to fail the
    // pin read with `tx_conflict: graph snapshot advanced`.
    let dir = TempDir::new().expect("tempdir");
    let (handle, addr, storage) = start(&dir).await;
    let writers = 65;
    let epoch = storage.epoch();
    let barrier = Arc::new(Barrier::new(writers));
    let mut tasks = Vec::new();
    for writer in 0..writers {
        let barrier = Arc::clone(&barrier);
        tasks.push(tokio::spawn(async move {
            let key = format!("chain/w{writer:03}");
            let mutation = IndexedMutation {
                mutation: WriteMutation {
                    namespace: NS.to_owned(),
                    key: key.clone().into_bytes(),
                    op: MutationOp::Put {
                        value: format!(r#"{{"title":"w{writer:03}"}}"#).into_bytes(),
                    },
                },
                indexes: None,
                search_op: None,
            };
            let chain = json!({
                "capability": "graph-plan/1", "namespace": NS, "storage_epoch": epoch,
                "heads": [{"key_b64": STANDARD.encode(&key), "version": null, "value_sha256": null}],
                "mutations": [mutation], "fields": ["/title"],
                "max_stored_bytes": 8192, "max_proof_bytes": 4096,
            });
            let idem = format!("chain-{writer}");
            barrier.wait().await;
            post(addr, "/v2/graph/chain", chain, Some(&idem)).await
        }));
    }
    for (writer, task) in tasks.into_iter().enumerate() {
        let (status, receipt) = task.await.expect("chain task");
        assert_eq!(status, StatusCode::OK, "writer {writer}: {receipt}");
        assert_eq!(
            receipt["readback"]["status"], "verified",
            "writer {writer}: {receipt}"
        );
    }
    handle.shutdown().await;
}

/// Task entries are equal-sized, so each admitted task grows the record by `ENTRY_BYTES`.
const ITEM_VALUE_BYTES: usize = 606;
const MAX_BYTES: u64 = 128 * 1024;
/// The serialized size at which the 194th task was refused.
const REFUSED_AT: u64 = 119_578;

fn item_pointer(n: usize) -> String {
    format!("/tasks/t{n:03}")
}

fn item_value(n: usize) -> Value {
    let label = format!("task-{n:03}:");
    Value::String(format!(
        "{label}{}",
        "x".repeat(ITEM_VALUE_BYTES - label.len())
    ))
}

/// The record holding `tasks` tasks, serialized exactly as the server stores it.
fn campaign_doc(pad: &str, tasks: usize) -> Value {
    let tasks: serde_json::Map<String, Value> = (0..tasks)
        .map(|n| (item_pointer(n)[7..].to_owned(), item_value(n)))
        .collect();
    json!({"campaign": pad, "tasks": tasks})
}

fn doc_bytes(doc: &Value) -> u64 {
    serde_json::to_vec(doc).expect("encode").len() as u64
}

#[tokio::test]
async fn recovery_reserve_is_inspectable_and_admits_193_tasks_but_not_194() {
    let dir = TempDir::new().expect("tempdir");
    let (handle, addr, storage) = start(&dir).await;

    // Pad the campaign so 194 tasks serialize to exactly the observed 119,578 bytes, and
    // reserve everything above 119,577 bytes for recovery.
    let unpadded = doc_bytes(&campaign_doc("", 194));
    let pad = "p".repeat((REFUSED_AT - unpadded) as usize);
    assert_eq!(doc_bytes(&campaign_doc(&pad, 194)), REFUSED_AT);
    let reserve = MAX_BYTES - (REFUSED_AT - 1);
    let budget =
        |admit: bool| json!({"max_bytes": MAX_BYTES, "reserve_bytes": reserve, "admit": admit});
    let admit_task = |n: usize, dry_run: bool| {
        json!({"namespace": NS, "key_utf8": "campaign/fixture", "dry_run": dry_run,
               "budget": budget(true),
               "ops": [{"op": "set", "pointer": item_pointer(n), "value": item_value(n),
                        "expect": "absent"}]})
    };

    let (status, created) = patch(
        addr,
        json!({"namespace": NS, "key_utf8": "campaign/fixture", "budget": budget(true),
               "ops": [{"op": "set", "pointer": "", "value": campaign_doc(&pad, 0),
                        "expect": "absent"}]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{created}");

    for n in 0..193 {
        let (status, preflight) = patch(addr, admit_task(n, true)).await;
        assert_eq!(status, StatusCode::OK, "{preflight}");
        assert_eq!(
            (
                preflight["committed"].clone(),
                preflight["budget"]["admitted"].clone()
            ),
            (json!(false), json!(true))
        );
        let (status, receipt) = patch(addr, admit_task(n, false)).await;
        assert_eq!(status, StatusCode::OK, "task {n}: {receipt}");
        assert_eq!(
            receipt["after_bytes"].as_u64(),
            Some(doc_bytes(&campaign_doc(&pad, n + 1)))
        );
        assert_eq!(
            receipt["budget"], preflight["budget"],
            "the preflight predicted task {n}"
        );
    }
    let size_193 = doc_bytes(&campaign_doc(&pad, 193));
    let (_, version_193, stored_193) = stored(storage.as_ref(), "campaign/fixture");
    assert_eq!(stored_193 as u64, size_193);

    // Inspection with no ops: how much ordinary headroom is left, and how much reserve.
    let (status, inspect) = patch(
        addr,
        json!({"namespace": NS, "key_utf8": "campaign/fixture", "dry_run": true,
               "budget": budget(true)}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{inspect}");
    let headroom = (REFUSED_AT - 1 - size_193) as i64;
    assert_eq!(inspect["budget"]["remaining_admission_bytes"], headroom);
    assert_eq!(inspect["budget"]["remaining_reserve_bytes"], reserve);
    assert!(
        headroom < (REFUSED_AT - size_193) as i64,
        "one more task does not fit"
    );

    // Item 194 is refused before admission by the preflight, and by the write, identically.
    let expected = json!({
        "max_bytes": MAX_BYTES, "reserve_bytes": reserve,
        "admission_limit_bytes": REFUSED_AT - 1, "admit": true, "limit_bytes": REFUSED_AT - 1,
        "before_bytes": size_193, "after_bytes": REFUSED_AT,
        "delta_bytes": REFUSED_AT - size_193, "remaining_admission_bytes": -1,
        "remaining_reserve_bytes": MAX_BYTES - REFUSED_AT,
        "remaining_total_bytes": MAX_BYTES - REFUSED_AT, "admitted": false,
    });
    let (status, preflight) = patch(addr, admit_task(193, true)).await;
    assert_eq!(status, StatusCode::OK, "{preflight}");
    assert_eq!(preflight["budget"], expected);
    let (status, refused) = patch(addr, admit_task(193, false)).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{refused}");
    assert_eq!(refused["error"], "record_budget_refused");
    assert_eq!(refused["detail"], expected);
    let (doc, version, _) = stored(storage.as_ref(), "campaign/fixture");
    assert_eq!(
        (version, doc["tasks"].as_object().map(|t| t.len())),
        (version_193, Some(193))
    );

    // Recovery still fits: a recovery write may spend the reserve up to max_bytes.
    let recovery = |bytes: usize| {
        json!({"namespace": NS, "key_utf8": "campaign/fixture", "budget": budget(false),
               "ops": [{"op": "set", "pointer": "/recovery", "value": "r".repeat(bytes)}]})
    };
    let fits = (MAX_BYTES - size_193) as usize - r#","recovery":"""#.len();
    let (status, too_big) = patch(addr, recovery(fits + 1)).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{too_big}");
    assert_eq!(too_big["detail"]["remaining_total_bytes"], -1);
    let (status, recovered) = patch(addr, recovery(fits)).await;
    assert_eq!(status, StatusCode::OK, "{recovered}");
    assert_eq!(recovered["after_bytes"], MAX_BYTES);
    assert_eq!(recovered["budget"]["remaining_reserve_bytes"], 0);

    // Above the admission limit, ordinary growth is refused but shrinking always fits.
    let (status, body) = patch(addr, admit_task(193, false)).await;
    assert_eq!(
        (status, body["error"].clone()),
        (
            StatusCode::PAYLOAD_TOO_LARGE,
            json!("record_budget_refused")
        )
    );
    let (status, shrunk) = patch(
        addr,
        json!({"namespace": NS, "key_utf8": "campaign/fixture", "budget": budget(true),
               "ops": [{"op": "remove", "pointer": "/recovery"}]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{shrunk}");
    assert_eq!(shrunk["after_bytes"].as_u64(), Some(size_193));
    handle.shutdown().await;
}
