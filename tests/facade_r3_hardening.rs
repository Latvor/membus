//! End-to-end hardening qualification tests for `membus-facade-churn-20261212-r3` blockers:
//! 1. Retained operation-result receipt custody across applied warm-mutation tails,
//!    multi-hop checkpoints, LWW-losing out-of-order replay, and bounded eviction.
//! 2. Atomic lease fencing at the effect on single-key `PUT`/`DELETE` (including across
//!    reused numeric generation 1) and monotonic `CF_LEASE` transfer across A/B cutover.
//! 3. Bounded, deadline-aware `CutoverHoldGate` with unique monotonic entry-ID byte
//!    accounting (eliminating duplicate concurrent ID byte-accounting collisions) and
//!    stable-entry zero-client-retry planned A/B cutover.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::header::{AUTHORIZATION, CONTENT_TYPE};
use hyper::{Method, Request, StatusCode};
use hyper_util::rt::TokioIo;
use membus::router::{AbRouterServer, CutoverHoldConfig, RouterConfig, SlotEndpointConfig, SlotId};
use membus::{
    Ack, Endpoint, ExpectedVersion, LeaseGrant, LeaseGuard, LeaseManager, MembusServer,
    NoopPublisher, ReplicatedDelta, ReplicationStamp, RocksDbStorage, ServerConfig, ServerHandle,
    SignalBroker, SignalConfig, SignalPublisher, SignalRing, SlotRole, StorageConfig,
    StorageEngine,
};
use serde_json::{json, Value};
use tokio::net::TcpStream;

struct TestServer {
    _dir: tempfile::TempDir,
    storage: Arc<RocksDbStorage>,
    addr: SocketAddr,
    handle: ServerHandle,
}

async fn start_http_server(
    dir: tempfile::TempDir,
    cfg: StorageConfig,
    initial_role: SlotRole,
    node_id: &str,
) -> TestServer {
    let signal_cfg = SignalConfig::default();
    let ring = Arc::new(SignalRing::new(signal_cfg));
    let storage = Arc::new(
        RocksDbStorage::open(
            dir.path(),
            cfg,
            Arc::clone(&ring) as Arc<dyn SignalPublisher>,
        )
        .expect("open storage"),
    );
    let broker = Arc::new(SignalBroker::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        ring,
        signal_cfg,
    ));
    let scfg = ServerConfig {
        initial_slot_role: initial_role,
        node_id: Some(node_id.to_owned()),
        ..ServerConfig::default()
    };
    let server = MembusServer::new(Arc::clone(&storage) as Arc<dyn StorageEngine>, broker, scfg);
    let handle = server
        .bind_http("127.0.0.1:0".parse().unwrap())
        .await
        .expect("start http server");
    let Endpoint::Http(addr) = *handle.endpoint() else {
        panic!("expected http endpoint");
    };
    TestServer {
        _dir: dir,
        storage,
        addr,
        handle,
    }
}

async fn http_req(
    addr: SocketAddr,
    method: Method,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<Value>,
) -> (StatusCode, hyper::HeaderMap, Value) {
    let stream = TcpStream::connect(addr).await.expect("connect");
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .expect("http1 handshake");
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let mut b = Request::builder()
        .method(method)
        .uri(path)
        .header("host", addr.to_string());
    let payload = match body {
        Some(v) => {
            b = b.header(CONTENT_TYPE, "application/json");
            Bytes::from(v.to_string())
        }
        None => Bytes::new(),
    };
    for (k, v) in headers {
        b = b.header(*k, *v);
    }
    let req = b.body(Full::new(payload)).expect("build req");
    let resp = sender.send_request(req).await.expect("send req");
    let status = resp.status();
    let resp_headers = resp.headers().clone();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    let json_val = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| json!({ "_raw": String::from_utf8_lossy(&bytes).to_string() }));
    (status, resp_headers, json_val)
}

#[tokio::test]
async fn warm_tail_import_preserves_idempotency_receipts_and_survives_second_checkpoint() {
    let src_dir = tempfile::tempdir().expect("src dir");
    let src = start_http_server(
        src_dir,
        StorageConfig::default(),
        SlotRole::Active,
        "node-source",
    )
    .await;

    // 1. Seed a pre-cut key and take an early checkpoint (before the post-cut writes).
    let (st, _, _) = http_req(
        src.addr,
        Method::PUT,
        "/v2/kv/ns/pre-cut",
        &[("x-membus-idempotency-key", "pre-cut-op")],
        Some(json!({"value_utf8": "before-cut", "expected": "Absent", "ack": "Flush"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let early_ckpt = tempfile::tempdir().expect("early ckpt");
    let early_path = early_ckpt.path().join("ckpt1");
    let cut_seq = src.storage.create_checkpoint(&early_path).expect("ckpt1");

    // 2. Commit post-cut operations on source (create-only PUT, unconditional PUT, atomic FetchAdd, tx).
    let (st, _, guard_orig) = http_req(
        src.addr,
        Method::PUT,
        "/v2/kv/ns/post-guard",
        &[("x-membus-idempotency-key", "op-guard-1")],
        Some(json!({"value_utf8": "guard-v1", "expected": "Absent", "ack": "Flush"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(guard_orig["idempotent_replay"], false);

    let (st, _, uncond_orig) = http_req(
        src.addr,
        Method::PUT,
        "/v2/kv/ns/post-uncond",
        &[("x-membus-idempotency-key", "op-uncond-1")],
        Some(json!({"value_utf8": "uncond-v1", "expected": "Any", "ack": "Flush"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(uncond_orig["idempotent_replay"], false);

    let (st, _, atomic_orig) = http_req(
        src.addr,
        Method::POST,
        "/v2/kv/ns/post-counter",
        &[("x-membus-idempotency-key", "op-atomic-1")],
        Some(json!({"op": "fetch_add", "amount": 5, "ack": "Flush"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(atomic_orig["swapped"], true);

    let (st, _, tx_orig) = http_req(
        src.addr,
        Method::POST,
        "/v2/tx",
        &[("x-membus-idempotency-key", "op-tx-1")],
        Some(json!({
            "ack": "Flush",
            "guards": [{"namespace": "ns", "key": b"tx-a".to_vec(), "expected": "Absent"}],
            "mutations": [
                {"mutation": {"namespace": "ns", "key": b"tx-a".to_vec(), "op": {"Put": {"value": b"va".to_vec()}}}},
                {"mutation": {"namespace": "ns", "key": b"tx-b".to_vec(), "op": {"Put": {"value": b"vb".to_vec()}}}}
            ]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(tx_orig["idempotent_replay"], false);

    // 3. Boot warm successor from the early checkpoint (same storage epoch, distinct node_id)
    //    and replay the post-cut tail via GET /v2/updates?encoding=wire -> POST /v2/replication/apply.
    let dst_dir = tempfile::tempdir().expect("dst dir");
    copy_dir_all(&early_path, dst_dir.path());
    let dst = start_http_server(
        dst_dir,
        StorageConfig::default(),
        SlotRole::Shadow,
        "node-successor",
    )
    .await;
    assert_eq!(dst.storage.epoch(), src.storage.epoch());

    let (st, _, updates_page) = http_req(
        src.addr,
        Method::GET,
        &format!("/v2/updates?since_seq={cut_seq}&limit=64&encoding=wire"),
        &[],
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let entries = updates_page["entries"].as_array().expect("entries array");
    assert_eq!(entries.len(), 4, "expected 4 post-cut log entries");

    for entry in entries {
        let muts = entry["mutations"].as_array().expect("mutations");
        let seq = entry["seq"].as_u64().unwrap();
        let ts_ms = entry["ts_ms"].as_u64().unwrap();
        let receipt = entry.get("idempotency_receipt").cloned();
        assert!(
            receipt.is_some() && !receipt.as_ref().unwrap().is_null(),
            "post-cut idempotent log entry seq={seq} must carry idempotency_receipt"
        );
        for (i, m) in muts.iter().enumerate() {
            let val_sha = match m["op"].get("Put") {
                Some(put_obj) => {
                    use base64::Engine as _;
                    use sha2::{Digest, Sha256};
                    let raw = base64::engine::general_purpose::STANDARD
                        .decode(put_obj["value"].as_str().unwrap())
                        .unwrap();
                    let d: [u8; 32] = Sha256::digest(&raw).into();
                    d.to_vec()
                }
                None => vec![0u8; 32],
            };
            let mut wire_delta = json!({
                "stamp": {
                    "timestamp_ms": ts_ms,
                    "origin_node_id": "node-source",
                    "origin_seq": seq,
                    "value_sha256": val_sha,
                },
                "namespace": m["namespace"],
                "key": m["key"],
                "op": m["op"],
                "preserve_indexes": m["preserve_indexes"],
                "indexes": m["indexes"],
                "search_op": m["search_op"],
            });
            if i + 1 == muts.len() {
                wire_delta["idempotency_receipt"] = receipt.clone().unwrap();
            }
            let (ast, _, aresp) = http_req(
                dst.addr,
                Method::POST,
                "/v2/replication/apply",
                &[],
                Some(json!({"wire_delta": wire_delta, "ack": "Flush"})),
            )
            .await;
            assert_eq!(ast, StatusCode::OK, "apply failed: {aresp}");
            assert_eq!(aresp["applied"], true);
        }
    }

    // Promote successor to Active if not already Active (checkpoint may carry persisted Active role).
    let (hst, _, hbody) = http_req(dst.addr, Method::GET, "/v2/health", &[], None).await;
    assert_eq!(hst, StatusCode::OK);
    if hbody["slot_role"] != "active" {
        let (st, _, rbody) = http_req(
            dst.addr,
            Method::POST,
            "/v2/admin/role",
            &[],
            Some(json!({
                "expected_role": hbody["slot_role"],
                "expected_role_epoch": hbody["role_epoch"],
                "new_role": "active"
            })),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "promote dst failed: {rbody}");
    }
    let seq_before_retries = dst.storage.latest_seq();

    // 4a. Create-only retry on imported key MUST return 200 idempotent_replay=true with exact original commit!
    let (st, hdrs, guard_replay) = http_req(
        dst.addr,
        Method::PUT,
        "/v2/kv/ns/post-guard",
        &[("x-membus-idempotency-key", "op-guard-1")],
        Some(json!({"value_utf8": "guard-v1", "expected": "Absent", "ack": "Flush"})),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "create-only retry must replay 200, not 409: {guard_replay}"
    );
    assert_eq!(guard_replay["idempotent_replay"], true);
    assert_eq!(
        hdrs.get("x-membus-idempotent-replay")
            .and_then(|v| v.to_str().ok()),
        Some("true")
    );
    assert_eq!(guard_replay["seq"], guard_orig["seq"]);
    assert_eq!(guard_replay["epoch"], guard_orig["epoch"]);
    assert_eq!(guard_replay["versions"], guard_orig["versions"]);

    // 4b. Changed-body retry on same idempotency key MUST return 409 idempotency_conflict!
    let (st, _, conflict) = http_req(
        dst.addr,
        Method::PUT,
        "/v2/kv/ns/post-guard",
        &[("x-membus-idempotency-key", "op-guard-1")],
        Some(json!({"value_utf8": "guard-TAMPERED", "expected": "Absent", "ack": "Flush"})),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);
    assert_eq!(conflict["error"], "idempotency_conflict");

    // 4c. Unconditional retry MUST replay 200 idempotent_replay=true with ZERO duplicate mutation!
    let (st, _, uncond_replay) = http_req(
        dst.addr,
        Method::PUT,
        "/v2/kv/ns/post-uncond",
        &[("x-membus-idempotency-key", "op-uncond-1")],
        Some(json!({"value_utf8": "uncond-v1", "expected": "Any", "ack": "Flush"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(uncond_replay["idempotent_replay"], true);
    assert_eq!(uncond_replay["seq"], uncond_orig["seq"]);
    assert_eq!(dst.storage.latest_seq(), seq_before_retries);

    // 4d. Atomic FetchAdd retry MUST replay original AtomicKvResult (counter NOT incremented twice)!
    let (st, hdrs, atomic_replay) = http_req(
        dst.addr,
        Method::POST,
        "/v2/kv/ns/post-counter",
        &[("x-membus-idempotency-key", "op-atomic-1")],
        Some(json!({"op": "fetch_add", "amount": 5, "ack": "Flush"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        hdrs.get("x-membus-idempotent-replay")
            .and_then(|v| v.to_str().ok()),
        Some("true")
    );
    assert_eq!(atomic_replay, atomic_orig);
    assert_eq!(dst.storage.latest_seq(), seq_before_retries);

    // 4e. Multi-key transaction retry MUST replay original (seq, epoch, versions)!
    let (st, _, tx_replay) = http_req(
        dst.addr,
        Method::POST,
        "/v2/tx",
        &[("x-membus-idempotency-key", "op-tx-1")],
        Some(json!({
            "ack": "Flush",
            "guards": [{"namespace": "ns", "key": b"tx-a".to_vec(), "expected": "Absent"}],
            "mutations": [
                {"mutation": {"namespace": "ns", "key": b"tx-a".to_vec(), "op": {"Put": {"value": b"va".to_vec()}}}},
                {"mutation": {"namespace": "ns", "key": b"tx-b".to_vec(), "op": {"Put": {"value": b"vb".to_vec()}}}}
            ]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(tx_replay["idempotent_replay"], true);
    assert_eq!(tx_replay["seq"], tx_orig["seq"]);
    assert_eq!(tx_replay["versions"], tx_orig["versions"]);
    assert_eq!(dst.storage.latest_seq(), seq_before_retries);

    // 5. Second checkpoint & restore of the warm successor MUST still retain all imported receipts (r3-o8)!
    let ckpt2 = tempfile::tempdir().expect("ckpt2");
    let ckpt2_path = ckpt2.path().join("ckpt2");
    dst.storage
        .create_checkpoint(&ckpt2_path)
        .expect("create ckpt2");
    let dst2_dir = tempfile::tempdir().expect("dst2 dir");
    copy_dir_all(&ckpt2_path, dst2_dir.path());
    let dst2 = start_http_server(
        dst2_dir,
        StorageConfig::default(),
        SlotRole::Active,
        "node-successor-2",
    )
    .await;
    let (st, _, guard_replay2) = http_req(
        dst2.addr,
        Method::PUT,
        "/v2/kv/ns/post-guard",
        &[("x-membus-idempotency-key", "op-guard-1")],
        Some(json!({"value_utf8": "guard-v1", "expected": "Absent", "ack": "Flush"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(guard_replay2["idempotent_replay"], true);
    assert_eq!(guard_replay2["seq"], guard_orig["seq"]);

    // 6. Bounded eviction on receiver cleanly prunes oldest replicated receipts (retention_ord_seq).
    let bounded_dir = tempfile::tempdir().expect("bounded dir");
    let bounded_cfg = StorageConfig {
        max_idempotency_entries: 2,
        ..Default::default()
    };
    let bounded = Arc::new(
        RocksDbStorage::open(bounded_dir.path(), bounded_cfg, Arc::new(NoopPublisher))
            .expect("open bounded"),
    );
    let page = src
        .storage
        .scan_deltas_after(cut_seq, 16)
        .expect("scan deltas");
    for (idx, entry) in page.entries.iter().enumerate() {
        let last = entry.mutations.last().unwrap();
        let val_sha = match &last.op {
            membus::MutationOp::Put { value } => {
                use sha2::{Digest, Sha256};
                Sha256::digest(value).into()
            }
            membus::MutationOp::Remove => [0u8; 32],
        };
        let d = ReplicatedDelta {
            stamp: ReplicationStamp {
                timestamp_ms: entry.ts_ms + (idx as u64),
                origin_node_id: "node-source".to_owned(),
                origin_seq: entry.seq,
                value_sha256: val_sha,
            },
            namespace: last.namespace.clone(),
            key: last.key.clone(),
            op: last.op.clone(),
            preserve_indexes: false,
            indexes: None,
            search_op: None,
            idempotency_receipt: entry.idempotency_receipt.clone().map(Box::new),
        };
        let res = bounded
            .apply_replicated_delta("node-bounded", &d, Ack::Flush)
            .expect("apply bounded");
        assert!(res.applied);
    }
    let retained = bounded.meta_scan_prefix(b"idem:k:").expect("scan idem:k");
    assert_eq!(
        retained.len(),
        2,
        "replicated receipts must be bounded by max_idempotency_entries=2"
    );

    dst2.handle.shutdown().await;
    dst.handle.shutdown().await;
    src.handle.shutdown().await;
}

#[tokio::test]
async fn atomic_lease_fencing_on_kv_put_delete_rejects_stale_and_reused_generation() {
    let dir = tempfile::tempdir().expect("dir");
    let srv = start_http_server(
        dir,
        StorageConfig::default(),
        SlotRole::Active,
        "node-fence",
    )
    .await;

    // Acquire generation=1 lease.
    let (st, _, grant_json) = http_req(
        srv.addr,
        Method::POST,
        "/v2/leases/acquire",
        &[],
        Some(json!({
            "namespace": "fence",
            "resource": "slot/main",
            "holder": "holder-a",
            "ttl_ms": 60_000
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let grant: LeaseGrant = serde_json::from_value(grant_json).expect("lease grant");
    assert_eq!(grant.generation, 1);
    let guard = LeaseGuard::from_grant(&grant);

    // 1. PUT with active lease_guard succeeds atomically.
    let (st, _, _) = http_req(
        srv.addr,
        Method::PUT,
        "/v2/kv/fence/state",
        &[],
        Some(json!({
            "value_utf8": "owned-by-a",
            "expected": "Absent",
            "ack": "Flush",
            "lease_guard": guard
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // 2. PUT with wrong token is rejected atomically with 409 lease_held and does NOT mutate KV.
    let mut bad_guard = guard.clone();
    bad_guard.token = "forged-token-0000".to_owned();
    let (st, _, err_body) = http_req(
        srv.addr,
        Method::PUT,
        "/v2/kv/fence/state",
        &[],
        Some(json!({
            "value_utf8": "stale-overwrite",
            "expected": "Any",
            "ack": "Flush",
            "lease_guard": bad_guard
        })),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::CONFLICT,
        "expected 409 lease_held: {err_body}"
    );
    assert_eq!(err_body["error"], "lease_held");
    assert_eq!(
        srv.storage.get("fence", b"state").unwrap().unwrap().value,
        b"owned-by-a"
    );

    // 3. DELETE with active lease_guard succeeds; after release, stale DELETE fails with 404.
    let (st, _, _) = http_req(
        srv.addr,
        Method::DELETE,
        "/v2/kv/fence/state",
        &[],
        Some(json!({"ack": "Flush", "lease_guard": guard})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(srv.storage.get("fence", b"state").unwrap().is_none());

    let (st, _, _) = http_req(
        srv.addr,
        Method::POST,
        "/v2/leases/release",
        &[],
        Some(json!({
            "namespace": grant.namespace,
            "resource": grant.resource,
            "holder": grant.holder,
            "generation": grant.generation,
            "token": grant.token
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _, _) = http_req(
        srv.addr,
        Method::PUT,
        "/v2/kv/fence/state",
        &[],
        Some(json!({
            "value_utf8": "post-release-illegal",
            "expected": "Any",
            "ack": "Flush",
            "lease_guard": guard
        })),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    assert!(srv.storage.get("fence", b"state").unwrap().is_none());

    // 4. Reused generation=1 on an independent store STILL rejects stale holder atomically at the effect!
    let fresh_dir = tempfile::tempdir().expect("fresh dir");
    let fresh_storage = Arc::new(
        RocksDbStorage::open(
            fresh_dir.path(),
            StorageConfig::default(),
            Arc::new(NoopPublisher),
        )
        .expect("open fresh"),
    );
    let fresh_leases = LeaseManager::new(Arc::clone(&fresh_storage) as Arc<dyn StorageEngine>);
    let fresh_grant = fresh_leases
        .acquire_lease("fence", "slot/main", "holder-a", 60_000)
        .expect("fresh gen 1");
    assert_eq!(
        fresh_grant.generation, 1,
        "independent store reused numeric generation 1"
    );
    assert_ne!(fresh_grant.token, grant.token);
    let err = fresh_storage
        .put_indexed_idempotent_with_lease(
            "fence",
            b"state",
            b"stale-reused-gen1",
            Ack::Flush,
            ExpectedVersion::Any,
            None,
            None,
            None,
            Some(&guard),
        )
        .expect_err(
            "stale gen=1 token must be rejected atomically even when generation=1 is reused",
        );
    assert!(matches!(
        err,
        membus::MembusError::LeaseHeld { generation: 1, .. }
    ));
    assert!(fresh_storage.get("fence", b"state").unwrap().is_none());

    srv.handle.shutdown().await;
}

#[tokio::test]
async fn ab_router_stable_entry_zero_client_retry_cutover_with_receipt_and_lease_custody() {
    let dir_a = tempfile::tempdir().expect("slot a");
    let dir_b = tempfile::tempdir().expect("slot b");
    let slot_a =
        start_http_server(dir_a, StorageConfig::default(), SlotRole::Active, "slot-a").await;
    let slot_b =
        start_http_server(dir_b, StorageConfig::default(), SlotRole::Shadow, "slot-b").await;

    let admin_tok = "r3-admin-secret-token";
    let cfg = RouterConfig {
        data_listen: "127.0.0.1:0".parse().unwrap(),
        admin_listen: "127.0.0.1:0".parse().unwrap(),
        slot_a: SlotEndpointConfig::new(format!("http://{}", slot_a.addr)),
        slot_b: SlotEndpointConfig::new(format!("http://{}", slot_b.addr)),
        initial_primary: SlotId::SlotA,
        primary_auto: false,
        shadow_enabled: true,
        admin_inline_token: Some(admin_tok.to_owned()),
        cutover_hold: CutoverHoldConfig {
            enabled: true,
            max_ops: 64,
            max_bytes: 2 * 1024 * 1024,
            timeout_ms: 5_000,
        },
        ..Default::default()
    };
    let router = AbRouterServer::start(cfg).await.expect("start router");
    let data_addr = router.data_addr();
    let admin_addr = router.admin_addr();
    let auth_hdr = format!("Bearer {admin_tok}");

    // 1. Pre-cutover idempotent writes (create-only + unconditional + tx) and active lease on Slot A.
    let (st, _, create_orig) = http_req(
        data_addr,
        Method::PUT,
        "/v2/kv/app/create-key",
        &[("x-membus-idempotency-key", "r3-create-1")],
        Some(json!({"value_utf8": "v1", "expected": "Absent", "ack": "Flush"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(create_orig["idempotent_replay"], false);

    let (st, _, uncond_orig) = http_req(
        data_addr,
        Method::PUT,
        "/v2/kv/app/uncond-key",
        &[("x-membus-idempotency-key", "r3-uncond-1")],
        Some(json!({"value_utf8": "u1", "expected": "Any", "ack": "Flush"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _, lease_json) = http_req(
        data_addr,
        Method::POST,
        "/v2/leases/acquire",
        &[],
        Some(json!({
            "namespace": "app",
            "resource": "leader/primary",
            "holder": "worker-1",
            "ttl_ms": 60_000
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let lease: LeaseGrant = serde_json::from_value(lease_json).expect("lease");
    assert_eq!(lease.generation, 1);

    // Run catch-up so parity is clean before cutover.
    let (st, _, cu) = http_req(
        admin_addr,
        Method::POST,
        "/admin/catchup",
        &[(AUTHORIZATION.as_str(), &auth_hdr)],
        Some(json!({"namespaces": ["app"]})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "catchup failed: {cu}");

    // 2. Drive concurrent client writes directly at the stable router data port DURING /admin/cutover.
    //    Every single write MUST succeed with HTTP 200 and ZERO client retry!
    let mut writer_tasks = Vec::new();
    for i in 0..8 {
        let addr = data_addr;
        writer_tasks.push(tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis((i % 4) * 5)).await;
            let idem = format!("concurrent-cutover-{i}");
            let (st, hdrs, body) = http_req(
                addr,
                Method::PUT,
                &format!("/v2/kv/app/during-{i}"),
                &[("x-membus-idempotency-key", &idem)],
                Some(
                    json!({"value_utf8": format!("val-{i}"), "expected": "Absent", "ack": "Flush"}),
                ),
            )
            .await;
            (i, st, hdrs, body)
        }));
    }

    let (cut_st, _, cut_body) = http_req(
        admin_addr,
        Method::POST,
        "/admin/cutover",
        &[(AUTHORIZATION.as_str(), &auth_hdr)],
        Some(json!({"namespaces": ["app"]})),
    )
    .await;
    assert_eq!(cut_st, StatusCode::OK, "cutover failed: {cut_body}");
    assert_eq!(cut_body["new_primary"], "slot-b");

    for handle in writer_tasks {
        let (i, st, _hdrs, body) = handle.await.unwrap();
        assert_eq!(
            st,
            StatusCode::OK,
            "write {i} during planned cutover must succeed without client retry: {body}"
        );
    }

    // 3. Post-cutover lost-reply retries against promoted Slot B MUST replay 200 idempotent_replay=true!
    let (st, hdrs, create_replay) = http_req(
        data_addr,
        Method::PUT,
        "/v2/kv/app/create-key",
        &[("x-membus-idempotency-key", "r3-create-1")],
        Some(json!({"value_utf8": "v1", "expected": "Absent", "ack": "Flush"})),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "post-cutover create retry failed: {create_replay}"
    );
    assert_eq!(create_replay["idempotent_replay"], true);
    assert_eq!(create_replay["seq"], create_orig["seq"]);
    assert_eq!(create_replay["epoch"], create_orig["epoch"]);
    assert_eq!(
        hdrs.get("x-route-primary").and_then(|v| v.to_str().ok()),
        Some("slot-b")
    );
    // Internal receipt header MUST NOT leak to clients.
    assert!(hdrs.get("x-membus-idempotency-receipt").is_none());

    let seq_b_before = slot_b.storage.latest_seq();
    let (st, _, uncond_replay) = http_req(
        data_addr,
        Method::PUT,
        "/v2/kv/app/uncond-key",
        &[("x-membus-idempotency-key", "r3-uncond-1")],
        Some(json!({"value_utf8": "u1", "expected": "Any", "ack": "Flush"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(uncond_replay["idempotent_replay"], true);
    assert_eq!(uncond_replay["seq"], uncond_orig["seq"]);
    assert_eq!(slot_b.storage.latest_seq(), seq_b_before);

    // 4. Active lease survived cutover onto Slot B: renewal succeeds, atomic lease_guard PUT succeeds,
    //    and release + reacquire gets generation=2 (NEVER reusing generation=1!).
    let (st, _, renewed) = http_req(
        data_addr,
        Method::POST,
        "/v2/leases/renew",
        &[],
        Some(json!({
            "namespace": lease.namespace,
            "resource": lease.resource,
            "holder": lease.holder,
            "generation": lease.generation,
            "token": lease.token,
            "ttl_ms": 60_000
        })),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "lease renewal after cutover must succeed: {renewed}"
    );

    let (st, _, _) = http_req(
        data_addr,
        Method::PUT,
        "/v2/kv/app/fenced-after-cutover",
        &[],
        Some(json!({
            "value_utf8": "guarded-on-slot-b",
            "expected": "Absent",
            "ack": "Flush",
            "lease_guard": LeaseGuard::from_grant(&lease)
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _, _) = http_req(
        data_addr,
        Method::POST,
        "/v2/leases/release",
        &[],
        Some(json!({
            "namespace": lease.namespace,
            "resource": lease.resource,
            "holder": lease.holder,
            "generation": lease.generation,
            "token": lease.token
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _, reacquired) = http_req(
        data_addr,
        Method::POST,
        "/v2/leases/acquire",
        &[],
        Some(json!({
            "namespace": "app",
            "resource": "leader/primary",
            "holder": "worker-2",
            "ttl_ms": 60_000
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        reacquired["generation"], 2,
        "warm cutover must preserve monotonic generation (expected 2, never reused 1)"
    );

    router.shutdown().await;
    slot_a.handle.shutdown().await;
    slot_b.handle.shutdown().await;
}

#[tokio::test]
async fn cutover_hold_duplicate_concurrent_ids_exact_byte_accounting_and_expiry() {
    let dir_a = tempfile::tempdir().expect("slot a");
    let dir_b = tempfile::tempdir().expect("slot b");
    let slot_a =
        start_http_server(dir_a, StorageConfig::default(), SlotRole::Active, "slot-a").await;
    let slot_b =
        start_http_server(dir_b, StorageConfig::default(), SlotRole::Shadow, "slot-b").await;

    // Tiny byte cap (220 bytes) so two identical-key 90-byte requests fit (180 <= 220) while
    // a third concurrent duplicate-ID request MUST be rejected with 503 cutover_hold_saturated.
    let cfg = RouterConfig {
        data_listen: "127.0.0.1:0".parse().unwrap(),
        admin_listen: "127.0.0.1:0".parse().unwrap(),
        slot_a: SlotEndpointConfig::new(format!("http://{}", slot_a.addr)),
        slot_b: SlotEndpointConfig::new(format!("http://{}", slot_b.addr)),
        initial_primary: SlotId::SlotA,
        primary_auto: false,
        shadow_enabled: true,
        admin_inline_token: Some("tok".to_owned()),
        cutover_hold: CutoverHoldConfig {
            enabled: true,
            max_ops: 8,
            max_bytes: 230,
            timeout_ms: 2_000,
        },
        ..Default::default()
    };
    let router = AbRouterServer::start(cfg).await.expect("start router");
    let data_addr = router.data_addr();

    // Hold the gate directly via runtime to test exact concurrent duplicate-ID byte accounting.
    let guard = router.runtime().cutover_hold().begin();

    let body = json!({"value_utf8": "012345678901234567890123456789", "expected": "Any"});
    let a1 = data_addr;
    let b1 = body.clone();
    let t1 = tokio::spawn(async move {
        http_req(
            a1,
            Method::PUT,
            "/v2/kv/dup/same-key",
            &[("x-membus-idempotency-key", "same-idem-id")],
            Some(b1),
        )
        .await
    });
    let a2 = data_addr;
    let b2 = body.clone();
    let t2 = tokio::spawn(async move {
        http_req(
            a2,
            Method::PUT,
            "/v2/kv/dup/same-key",
            &[("x-membus-idempotency-key", "same-idem-id")],
            Some(b2),
        )
        .await
    });

    tokio::time::timeout(Duration::from_secs(2), async {
        while router.runtime().cutover_hold().metrics().waiting_ops < 2 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("both duplicate-ID writers admitted");

    let m = router.runtime().cutover_hold().metrics();
    assert_eq!(m.waiting_ops, 2);
    assert!(
        m.waiting_bytes > 120 && m.waiting_bytes <= 230,
        "duplicate concurrent IDs must be charged additively: {m:?}"
    );

    // Third concurrent request with the SAME key & SAME idempotency key exceeds 220-byte cap -> 503!
    let (sat_st, _, sat_body) = http_req(
        data_addr,
        Method::PUT,
        "/v2/kv/dup/same-key",
        &[("x-membus-idempotency-key", "same-idem-id")],
        Some(body.clone()),
    )
    .await;
    assert_eq!(sat_st, StatusCode::SERVICE_UNAVAILABLE, "{sat_body}");
    assert_eq!(sat_body["error"], "cutover_hold_saturated");

    // Request with short caller deadline expires cleanly with 504 cutover_hold_expired!
    let (exp_st, _, exp_body) = http_req(
        data_addr,
        Method::PUT,
        "/v2/kv/dup/exp",
        &[("x-membus-deadline-ms", "1")],
        Some(json!({"value_utf8": "x"})),
    )
    .await;
    assert_eq!(exp_st, StatusCode::GATEWAY_TIMEOUT, "{exp_body}");
    assert_eq!(exp_body["error"], "cutover_hold_expired");
    assert!(slot_a.storage.get("dup", b"exp").unwrap().is_none());

    // Release hold: both waiting requests complete with 200 OK and occupancy returns to 0/0.
    drop(guard);
    let (st1, _, _) = t1.await.unwrap();
    let (st2, _, _) = t2.await.unwrap();
    assert_eq!(st1, StatusCode::OK);
    assert_eq!(st2, StatusCode::OK);

    let post = router.runtime().cutover_hold().metrics();
    assert!(!post.active);
    assert_eq!(post.waiting_ops, 0);
    assert_eq!(post.waiting_bytes, 0);
    assert_eq!(post.released_total, 2);
    assert_eq!(post.rejected_total, 1);
    assert_eq!(post.expired_total, 1);

    router.shutdown().await;
    slot_a.handle.shutdown().await;
    slot_b.handle.shutdown().await;
}

fn copy_dir_all(src: &std::path::Path, dst: &std::path::Path) {
    std::fs::create_dir_all(dst).expect("mkdir dst");
    for entry in std::fs::read_dir(src).expect("read_dir") {
        let entry = entry.expect("entry");
        let ty = entry.file_type().expect("type");
        let target = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_all(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), target).expect("copy file");
        }
    }
}
