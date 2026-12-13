//! Discriminating end-to-end integration tests for planned A/B facade cutover hardening:
//! 1. Pre-fence router-admitted write drain and transparent `role_fenced` re-hold / re-route
//!    under both short relay latency and an adversarial fence-barrier relay (with negative
//!    controls for CAS `409 conflict`, deadline expiry `504`, and uncoordinated dual-shadow `409`).
//! 2. Resident `--node-id` origin identity propagation across live shadow write-tee, `CF_LOG`
//!    catch-up, reverse replication, lexicographically smaller (`"A"`) and greater (`"z"`)
//!    resident identities, and warm-checkpoint double swaps (`A -> B -> A`).

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::header::{AUTHORIZATION, CONTENT_TYPE};
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use membus::router::{AbRouterServer, CutoverHoldConfig, RouterConfig, SlotEndpointConfig, SlotId};
use membus::{
    Endpoint, MembusServer, RocksDbStorage, ServerConfig, ServerHandle, SignalBroker, SignalConfig,
    SignalPublisher, SignalRing, SlotRole, StorageConfig, StorageEngine,
};
use serde_json::{json, Value};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;

const ADMIN_TOKEN: &str = "fixture-r4-admin-token-aaaa";

struct TestServer {
    _dir: tempfile::TempDir,
    storage: Arc<RocksDbStorage>,
    addr: SocketAddr,
    handle: ServerHandle,
}

async fn start_http_server(
    dir: tempfile::TempDir,
    initial_role: SlotRole,
    node_id: &str,
) -> TestServer {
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

fn json_value_utf8(body: &Value) -> String {
    let bytes: Vec<u8> = body["value"]
        .as_array()
        .expect("value byte array")
        .iter()
        .map(|b| b.as_u64().expect("u8") as u8)
        .collect();
    String::from_utf8(bytes).expect("utf8 value")
}

fn copy_dir_all(src: &std::path::Path, dst: &std::path::Path) {
    std::fs::create_dir_all(dst).expect("mkdir dst");
    for entry in std::fs::read_dir(src).expect("read_dir") {
        let entry = entry.expect("dir entry");
        let ty = entry.file_type().expect("file type");
        let dst_path = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_all(&entry.path(), &dst_path);
        } else {
            std::fs::copy(entry.path(), dst_path).expect("copy file");
        }
    }
}

/// Fault-injecting loopback HTTP relay sitting between `membus-ab-router` and Slot A.
/// Supports two deterministic modes for matching KV PUT paths:
/// - `timed_delay`: delays forwarding by a fixed duration (tests pre-fence drain).
/// - `hold_until_fenced`: pauses the forwarded KV PUT until `/v2/admin/role` completes on Slot A,
///   then releases the paused PUT so Slot A deterministically returns `409 role_fenced`.
struct FaultRelay {
    addr: SocketAddr,
    armed_prefix: Arc<tokio::sync::RwLock<Option<String>>>,
    timed_delay_ms: Arc<AtomicUsize>,
    hold_until_fenced: Arc<AtomicBool>,
    put_entered_notify: Arc<Notify>,
    fenced_notify: Arc<Notify>,
    fenced_seen: Arc<AtomicBool>,
    delayed_count: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl FaultRelay {
    async fn start(upstream: SocketAddr) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind relay");
        let addr = listener.local_addr().expect("relay addr");
        let armed_prefix = Arc::new(tokio::sync::RwLock::new(None::<String>));
        let timed_delay_ms = Arc::new(AtomicUsize::new(0));
        let hold_until_fenced = Arc::new(AtomicBool::new(false));
        let put_entered_notify = Arc::new(Notify::new());
        let fenced_notify = Arc::new(Notify::new());
        let fenced_seen = Arc::new(AtomicBool::new(false));
        let delayed_count = Arc::new(AtomicUsize::new(0));

        let ap = Arc::clone(&armed_prefix);
        let td = Arc::clone(&timed_delay_ms);
        let huf = Arc::clone(&hold_until_fenced);
        let pen = Arc::clone(&put_entered_notify);
        let fn_ = Arc::clone(&fenced_notify);
        let fs = Arc::clone(&fenced_seen);
        let dc = Arc::clone(&delayed_count);

        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let ap = Arc::clone(&ap);
                let td = Arc::clone(&td);
                let huf = Arc::clone(&huf);
                let pen = Arc::clone(&pen);
                let fn_ = Arc::clone(&fn_);
                let fs = Arc::clone(&fs);
                let dc = Arc::clone(&dc);
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                        let ap = Arc::clone(&ap);
                        let td = Arc::clone(&td);
                        let huf = Arc::clone(&huf);
                        let pen = Arc::clone(&pen);
                        let fn_ = Arc::clone(&fn_);
                        let fs = Arc::clone(&fs);
                        let dc = Arc::clone(&dc);
                        async move {
                            let method = req.method().clone();
                            let uri = req.uri().clone();
                            let path = uri.path().to_owned();
                            let path_and_query = uri
                                .path_and_query()
                                .map(|pq| pq.as_str().to_owned())
                                .unwrap_or_else(|| path.clone());
                            let headers = req.headers().clone();
                            let body_bytes = req
                                .into_body()
                                .collect()
                                .await
                                .map(|c| c.to_bytes())
                                .unwrap_or_default();

                            let is_target_put = method == Method::PUT
                                && ap
                                    .read()
                                    .await
                                    .as_deref()
                                    .is_some_and(|pref| path.starts_with(pref));
                            if is_target_put {
                                dc.fetch_add(1, Ordering::SeqCst);
                                pen.notify_waiters();
                                let delay_ms = td.load(Ordering::SeqCst);
                                if delay_ms > 0 {
                                    tokio::time::sleep(Duration::from_millis(delay_ms as u64))
                                        .await;
                                }
                                if huf.load(Ordering::SeqCst) {
                                    while !fs.load(Ordering::SeqCst) {
                                        let n = fn_.notified();
                                        tokio::pin!(n);
                                        n.as_mut().enable();
                                        if fs.load(Ordering::SeqCst) {
                                            break;
                                        }
                                        let _ = tokio::time::timeout(Duration::from_secs(5), n).await;
                                    }
                                }
                            }

                            let out_stream = TcpStream::connect(upstream).await.expect("relay->up");
                            let (mut sender, conn) =
                                hyper::client::conn::http1::handshake(TokioIo::new(out_stream))
                                    .await
                                    .expect("relay handshake");
                            tokio::spawn(async move {
                                let _ = conn.await;
                            });
                            let mut rb = Request::builder()
                                .method(method.clone())
                                .uri(&path_and_query)
                                .header("host", upstream.to_string());
                            for (k, v) in &headers {
                                if k != hyper::header::HOST {
                                    rb = rb.header(k, v);
                                }
                            }
                            let up_resp = sender
                                .send_request(rb.body(Full::new(body_bytes)).expect("up req"))
                                .await
                                .expect("up send");
                            let st = up_resp.status();
                            let up_hdrs = up_resp.headers().clone();
                            let up_body = up_resp
                                .into_body()
                                .collect()
                                .await
                                .expect("up body")
                                .to_bytes();

                            if method == Method::POST && path == "/v2/admin/role" && st.is_success() {
                                fs.store(true, Ordering::SeqCst);
                                fn_.notify_waiters();
                            }

                            let mut out = Response::builder().status(st);
                            for (k, v) in &up_hdrs {
                                out = out.header(k, v);
                            }
                            Ok::<_, hyper::Error>(out.body(Full::new(up_body)).expect("out resp"))
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });

        Self {
            addr,
            armed_prefix,
            timed_delay_ms,
            hold_until_fenced,
            put_entered_notify,
            fenced_notify,
            fenced_seen,
            delayed_count,
            task,
        }
    }

    async fn arm_timed_delay(&self, prefix: &str, delay_ms: usize) {
        self.fenced_seen.store(false, Ordering::SeqCst);
        self.hold_until_fenced.store(false, Ordering::SeqCst);
        self.timed_delay_ms.store(delay_ms, Ordering::SeqCst);
        self.delayed_count.store(0, Ordering::SeqCst);
        *self.armed_prefix.write().await = Some(prefix.to_owned());
    }

    async fn arm_fence_barrier(&self, prefix: &str) {
        self.fenced_seen.store(false, Ordering::SeqCst);
        self.timed_delay_ms.store(0, Ordering::SeqCst);
        self.hold_until_fenced.store(true, Ordering::SeqCst);
        self.delayed_count.store(0, Ordering::SeqCst);
        *self.armed_prefix.write().await = Some(prefix.to_owned());
    }

    async fn disarm(&self) {
        *self.armed_prefix.write().await = None;
        self.timed_delay_ms.store(0, Ordering::SeqCst);
        self.hold_until_fenced.store(false, Ordering::SeqCst);
        self.fenced_seen.store(true, Ordering::SeqCst);
        self.fenced_notify.notify_waiters();
    }
}

impl Drop for FaultRelay {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn router_config(slot_a_addr: SocketAddr, slot_b_addr: SocketAddr, hold: CutoverHoldConfig) -> RouterConfig {
    RouterConfig {
        data_listen: "127.0.0.1:0".parse().unwrap(),
        admin_listen: "127.0.0.1:0".parse().unwrap(),
        initial_primary: SlotId::SlotA,
        primary_auto: false,
        shadow_enabled: true,
        slot_a: SlotEndpointConfig::new(format!("http://{slot_a_addr}")),
        slot_b: SlotEndpointConfig::new(format!("http://{slot_b_addr}")),
        admin_inline_token: Some(ADMIN_TOKEN.to_owned()),
        cutover_hold: hold,
        ..Default::default()
    }
}

#[tokio::test]
async fn ce1_prefence_inflight_write_drains_and_reroutes_across_cutover_without_409() {
    let dir_a = tempfile::tempdir().expect("dir_a");
    let dir_b = tempfile::tempdir().expect("dir_b");
    let slot_a = start_http_server(dir_a, SlotRole::Active, "slot-a").await;
    let slot_b = start_http_server(dir_b, SlotRole::Shadow, "slot-b").await;
    let relay_a = FaultRelay::start(slot_a.addr).await;

    let hold_cfg = CutoverHoldConfig {
        enabled: true,
        max_ops: 8,
        max_bytes: 64 * 1024,
        timeout_ms: 2_000,
    };
    let router = AbRouterServer::start(router_config(relay_a.addr, slot_b.addr, hold_cfg))
        .await
        .expect("start router");
    let data_addr = router.data_addr();
    let admin_addr = router.admin_addr();
    let admin_hdr = format!("Bearer {ADMIN_TOKEN}");

    // Seed namespace so discovery includes `ce1`.
    let (st, _, _) = http_req(
        data_addr,
        Method::PUT,
        "/v2/kv/ce1/seed",
        &[("x-membus-idempotency-key", "ce1-seed")],
        Some(json!({"value_utf8": "seed", "expected": "Absent", "ack": "Flush"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // --- Sub-case 1A: Short pre-fence relay delay (60ms < 200ms drain budget) ---
    // Write enters dispatch BEFORE cutover begins; pre-fence drain lets it complete on Slot A
    // cleanly before fencing, with ZERO 409 and visible on Slot B after cutover.
    relay_a.arm_timed_delay("/v2/kv/ce1/drain-", 60).await;
    let entered = relay_a.put_entered_notify.notified();
    tokio::pin!(entered);
    entered.as_mut().enable();

    let w_drain = tokio::spawn(async move {
        http_req(
            data_addr,
            Method::PUT,
            "/v2/kv/ce1/drain-k1",
            &[("x-membus-idempotency-key", "ce1-drain-1")],
            Some(json!({"value_utf8": "drained-on-a", "expected": "Absent", "ack": "Flush"})),
        )
        .await
    });
    tokio::time::timeout(Duration::from_secs(2), entered)
        .await
        .expect("drain write reached relay");

    let (cut_st, _, cut_body) = http_req(
        admin_addr,
        Method::POST,
        "/admin/cutover",
        &[(AUTHORIZATION.as_str(), admin_hdr.as_str())],
        Some(json!({"namespaces": ["ce1"]})),
    )
    .await;
    assert_eq!(cut_st, StatusCode::OK, "cutover 1A failed: {cut_body}");
    let (w_st, w_hdrs, w_body) = w_drain.await.expect("join w_drain");
    assert_eq!(w_st, StatusCode::OK, "drain write must succeed without 409: {w_body}");
    assert_eq!(w_body["idempotent_replay"], false);
    assert_eq!(
        w_hdrs.get("x-route-primary").and_then(|v| v.to_str().ok()),
        Some("slot-a"),
        "short pre-fence write should drain cleanly on Slot A before fence"
    );

    // Verify drained key survived onto new primary Slot B.
    let (get_st, _, get_body) = http_req(
        slot_b.addr,
        Method::GET,
        "/v2/kv/ce1/drain-k1",
        &[],
        None,
    )
    .await;
    assert_eq!(get_st, StatusCode::OK);
    assert_eq!(json_value_utf8(&get_body), "drained-on-a");

    // Roll back B -> A so Slot A is primary again for Sub-case 1B.
    relay_a.disarm().await;
    let (rb_st, _, rb_body) = http_req(
        admin_addr,
        Method::POST,
        "/admin/rollback",
        &[(AUTHORIZATION.as_str(), admin_hdr.as_str())],
        Some(json!({"namespaces": ["ce1"]})),
    )
    .await;
    assert_eq!(rb_st, StatusCode::OK, "rollback failed: {rb_body}");

    // --- Sub-case 1B: Adversarial fence-barrier relay (deterministically forces 409 on Slot A) ---
    // Three concurrent pre-fence writes are paused at the relay UNTIL `/v2/admin/role` fences
    // Slot A to Shadow, so Slot A returns 409 role_fenced to all three. The router MUST catch
    // `409 role_fenced`, re-enter CutoverHoldGate, and complete all 3 ONCE on Slot B with 200 OK.
    relay_a.arm_fence_barrier("/v2/kv/ce1/cross-").await;
    let mut handles = Vec::new();
    for i in 0..3 {
        let key = format!("/v2/kv/ce1/cross-{i}");
        let idem = format!("ce1-cross-{i}");
        let val = format!("crossed-value-{i}");
        handles.push(tokio::spawn(async move {
            http_req(
                data_addr,
                Method::PUT,
                &key,
                &[("x-membus-idempotency-key", idem.as_str())],
                Some(json!({"value_utf8": val, "expected": "Absent", "ack": "Flush"})),
            )
            .await
        }));
    }

    tokio::time::timeout(Duration::from_secs(2), async {
        while relay_a.delayed_count.load(Ordering::SeqCst) < 3 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("all 3 crossing writes paused in relay");

    let (cut2_st, _, cut2_body) = http_req(
        admin_addr,
        Method::POST,
        "/admin/cutover",
        &[(AUTHORIZATION.as_str(), admin_hdr.as_str())],
        Some(json!({"namespaces": ["ce1"]})),
    )
    .await;
    assert_eq!(cut2_st, StatusCode::OK, "cutover 1B failed: {cut2_body}");

    for (i, h) in handles.into_iter().enumerate() {
        let (st, hdrs, body) = h.await.expect("join crossing write");
        assert_eq!(
            st,
            StatusCode::OK,
            "crossing write {i} must complete with 200 instead of 409: {body}"
        );
        assert_eq!(body["idempotent_replay"], false);
        assert_eq!(
            hdrs.get("x-route-primary").and_then(|v| v.to_str().ok()),
            Some("slot-b"),
            "fenced write {i} must re-route cleanly to promoted primary slot-b"
        );
    }

    let (st_status, _, status_body) = http_req(
        admin_addr,
        Method::GET,
        "/admin/status",
        &[(AUTHORIZATION.as_str(), admin_hdr.as_str())],
        None,
    )
    .await;
    assert_eq!(st_status, StatusCode::OK);
    assert!(
        status_body["cutover_hold"]["rerouted_total"]
            .as_u64()
            .unwrap_or(0)
            >= 3,
        "expected >= 3 recorded role_fenced reroutes: {status_body}"
    );
    assert_eq!(status_body["cutover_hold"]["in_flight_dispatches"], 0);

    // --- Sub-case 1C: Negative controls ---
    // (i) Genuine CAS 409 conflict (`expected: Absent` on existing key) MUST NOT retry.
    let (cas_st, _, cas_body) = http_req(
        data_addr,
        Method::PUT,
        "/v2/kv/ce1/cross-0",
        &[("x-membus-idempotency-key", "ce1-cas-conflict")],
        Some(json!({"value_utf8": "should-fail", "expected": "Absent", "ack": "Flush"})),
    )
    .await;
    assert_eq!(cas_st, StatusCode::CONFLICT, "CAS conflict must return 409: {cas_body}");
    assert_eq!(cas_body["error"], "conflict");

    // (ii) Expired caller deadline during fence-barrier re-route MUST return 504 with zero write.
    relay_a.disarm().await;
    let (rb2_st, _, _) = http_req(
        admin_addr,
        Method::POST,
        "/admin/rollback",
        &[(AUTHORIZATION.as_str(), admin_hdr.as_str())],
        Some(json!({"namespaces": ["ce1"]})),
    )
    .await;
    assert_eq!(rb2_st, StatusCode::OK);

    relay_a.arm_fence_barrier("/v2/kv/ce1/expired-").await;
    let exp_entered = relay_a.put_entered_notify.notified();
    tokio::pin!(exp_entered);
    exp_entered.as_mut().enable();
    let w_exp = tokio::spawn(async move {
        http_req(
            data_addr,
            Method::PUT,
            "/v2/kv/ce1/expired-k1",
            &[
                ("x-membus-idempotency-key", "ce1-exp-1"),
                ("x-membus-deadline-ms", "40"),
            ],
            Some(json!({"value_utf8": "never-commit", "expected": "Absent", "ack": "Flush"})),
        )
        .await
    });
    tokio::time::timeout(Duration::from_secs(2), exp_entered)
        .await
        .expect("expired write paused in relay");
    tokio::time::sleep(Duration::from_millis(60)).await;
    let (cut3_st, _, _) = http_req(
        admin_addr,
        Method::POST,
        "/admin/cutover",
        &[(AUTHORIZATION.as_str(), admin_hdr.as_str())],
        Some(json!({"namespaces": ["ce1"]})),
    )
    .await;
    assert_eq!(cut3_st, StatusCode::OK);
    let (exp_st, _, exp_body) = w_exp.await.expect("join expired write");
    assert_eq!(
        exp_st,
        StatusCode::GATEWAY_TIMEOUT,
        "expired crossing write must return 504: {exp_body}"
    );
    assert_eq!(exp_body["error"], "cutover_hold_expired");
    let (absent_st, _, _) = http_req(
        slot_b.addr,
        Method::GET,
        "/v2/kv/ce1/expired-k1",
        &[],
        None,
    )
    .await;
    assert_eq!(absent_st, StatusCode::NOT_FOUND, "expired crossing write must never commit");

    // (iii) Uncoordinated manual fence of active primary (no cutover running) returns 409 role_fenced.
    let (_, _, bh) = http_req(slot_b.addr, Method::GET, "/v2/health", &[], None).await;
    let b_epoch = bh["role_epoch"].as_u64().expect("b epoch");
    let (man_st, _, _) = http_req(
        slot_b.addr,
        Method::POST,
        "/v2/admin/role",
        &[],
        Some(json!({
            "expected_role": "active",
            "expected_role_epoch": b_epoch,
            "new_role": "shadow"
        })),
    )
    .await;
    assert_eq!(man_st, StatusCode::OK);
    let (dual_st, _, dual_body) = http_req(
        data_addr,
        Method::PUT,
        "/v2/kv/ce1/manual-fenced",
        &[("x-membus-idempotency-key", "ce1-manual-fenced")],
        Some(json!({"value_utf8": "blocked", "ack": "Flush"})),
    )
    .await;
    assert_eq!(dual_st, StatusCode::CONFLICT, "uncoordinated dual-shadow must return 409: {dual_body}");
    assert_eq!(dual_body["error"], "role_fenced");

    router.shutdown().await;
    slot_a.handle.shutdown().await;
    slot_b.handle.shutdown().await;
}

#[tokio::test]
async fn ce2_reverse_replication_preserves_version_across_arbitrary_resident_node_ids() {
    // --- Sub-case 2A: Lexicographically smaller `--node-id "A"` vs `"slot-a"` (exact r4 counterexample) ---
    let dir_a = tempfile::tempdir().expect("dir_a");
    let dir_b = tempfile::tempdir().expect("dir_b");
    let slot_a = start_http_server(dir_a, SlotRole::Active, "A").await;
    let slot_b = start_http_server(dir_b, SlotRole::Shadow, "B").await;

    let router = AbRouterServer::start(router_config(
        slot_a.addr,
        slot_b.addr,
        CutoverHoldConfig::enabled_defaults(),
    ))
    .await
    .expect("start router");
    let data_addr = router.data_addr();
    let admin_addr = router.admin_addr();
    let admin_hdr = format!("Bearer {ADMIN_TOKEN}");

    let (st_status, _, status_body) = http_req(
        admin_addr,
        Method::GET,
        "/admin/status",
        &[(AUTHORIZATION.as_str(), admin_hdr.as_str())],
        None,
    )
    .await;
    assert_eq!(st_status, StatusCode::OK);
    assert_eq!(status_body["primary_node_id"], "A");
    assert_eq!(status_body["shadow_node_id"], "B");

    // Write key `k1` through router onto Slot A (`--node-id A`).
    let (put_st, _, put_body) = http_req(
        data_addr,
        Method::PUT,
        "/v2/kv/ce2/k1",
        &[("x-membus-idempotency-key", "ce2-k1-op")],
        Some(json!({"value_utf8": "alpha-v1", "expected": "Absent", "ack": "Flush"})),
    )
    .await;
    assert_eq!(put_st, StatusCode::OK, "put k1 failed: {put_body}");
    let orig_version = put_body["seq"].as_u64().expect("k1 seq");

    // Cutover A -> B, write `k2` on B, then rollback B -> A AND force explicit reverse catchup from seq 0.
    let (c1_st, _, c1_body) = http_req(
        admin_addr,
        Method::POST,
        "/admin/cutover",
        &[(AUTHORIZATION.as_str(), admin_hdr.as_str())],
        Some(json!({"namespaces": ["ce2"]})),
    )
    .await;
    assert_eq!(c1_st, StatusCode::OK, "cutover A->B failed: {c1_body}");

    let (put2_st, _, _) = http_req(
        data_addr,
        Method::PUT,
        "/v2/kv/ce2/k2",
        &[("x-membus-idempotency-key", "ce2-k2-op")],
        Some(json!({"value_utf8": "beta-v1", "expected": "Absent", "ack": "Flush"})),
    )
    .await;
    assert_eq!(put2_st, StatusCode::OK);

    // Force reverse catchup from seq 0 while B is primary and A is shadow!
    let (cu_st, _, cu_body) = http_req(
        admin_addr,
        Method::POST,
        "/admin/catchup",
        &[(AUTHORIZATION.as_str(), admin_hdr.as_str())],
        Some(json!({"namespaces": ["ce2"], "from_seq": 0})),
    )
    .await;
    assert_eq!(cu_st, StatusCode::OK, "reverse catchup B->A failed: {cu_body}");

    let (rb_st, _, rb_body) = http_req(
        admin_addr,
        Method::POST,
        "/admin/rollback",
        &[(AUTHORIZATION.as_str(), admin_hdr.as_str())],
        Some(json!({"namespaces": ["ce2"]})),
    )
    .await;
    assert_eq!(rb_st, StatusCode::OK, "rollback B->A failed: {rb_body}");

    // Key `k1` on Slot A MUST retain its exact original version (zero spurious bump!).
    let (get_st, _, get_body) = http_req(
        slot_a.addr,
        Method::GET,
        "/v2/kv/ce2/k1",
        &[],
        None,
    )
    .await;
    assert_eq!(get_st, StatusCode::OK);
    assert_eq!(
        get_body["meta"]["version"].as_u64(),
        Some(orig_version),
        "reverse replication must preserve k1 original version on node 'A': {get_body}"
    );

    // Inspect Slot B's CF_LOG to verify origin_node_id == "A" (NOT "slot-a").
    let (upd_st, _, upd_body) = http_req(
        slot_b.addr,
        Method::GET,
        "/v2/updates?since_seq=0&limit=64&encoding=wire",
        &[],
        None,
    )
    .await;
    assert_eq!(upd_st, StatusCode::OK);
    let saw_origin_a = upd_body["entries"]
        .as_array()
        .expect("entries")
        .iter()
        .flat_map(|e| e["mutations"].as_array().into_iter().flatten())
        .any(|m| {
            m["origin_stamp"]["origin_node_id"]
                .as_str()
                == Some("A")
        });
    assert!(saw_origin_a, "Slot B log must record origin_node_id='A', not 'slot-a': {upd_body}");

    router.shutdown().await;
    slot_a.handle.shutdown().await;
    slot_b.handle.shutdown().await;

    // --- Sub-case 2B: Lexicographically GREATER `--node-id "z"` vs `"slot-a"` ---
    // Proves true echo suppression (NOT silent LWW tie-break loss masking `"slot-a"` vs `"z"`).
    let dir_z = tempfile::tempdir().expect("dir_z");
    let dir_b2 = tempfile::tempdir().expect("dir_b2");
    let slot_z = start_http_server(dir_z, SlotRole::Active, "z").await;
    let slot_b2 = start_http_server(dir_b2, SlotRole::Shadow, "B").await;
    let router_z = AbRouterServer::start(router_config(
        slot_z.addr,
        slot_b2.addr,
        CutoverHoldConfig::enabled_defaults(),
    ))
    .await
    .expect("start router_z");

    let (z_put_st, _, z_put_body) = http_req(
        router_z.data_addr(),
        Method::PUT,
        "/v2/kv/ce2z/kz",
        &[("x-membus-idempotency-key", "ce2-kz-op")],
        Some(json!({"value_utf8": "zeta-v1", "expected": "Absent", "ack": "Flush"})),
    )
    .await;
    assert_eq!(z_put_st, StatusCode::OK);
    let z_orig_ver = z_put_body["seq"].as_u64().expect("kz seq");

    let (cz_st, _, cz_body) = http_req(
        router_z.admin_addr(),
        Method::POST,
        "/admin/cutover",
        &[(AUTHORIZATION.as_str(), admin_hdr.as_str())],
        Some(json!({"namespaces": ["ce2z"]})),
    )
    .await;
    assert_eq!(cz_st, StatusCode::OK, "cutover z->B failed: {cz_body}");

    // Verify Slot B2 recorded origin_node_id == "z" (NOT "slot-a").
    let (updz_st, _, updz_body) = http_req(
        slot_b2.addr,
        Method::GET,
        "/v2/updates?since_seq=0&limit=64&encoding=wire",
        &[],
        None,
    )
    .await;
    assert_eq!(updz_st, StatusCode::OK);
    let z_mutation = updz_body["entries"]
        .as_array()
        .expect("entries")
        .iter()
        .flat_map(|e| e["mutations"].as_array().into_iter().flatten())
        .find(|m| m["origin_stamp"]["origin_node_id"].as_str() == Some("z"))
        .cloned()
        .expect("Slot B2 log must stamp origin_node_id='z', not 'slot-a'");

    // Explicitly apply that exact wire delta back to Slot Z (currently Shadow) and prove
    // echo_rejected == true (not LWW-loss applied:false with echo_rejected:false!).
    let (_, _, zh) = http_req(slot_z.addr, Method::GET, "/v2/health", &[], None).await;
    let z_epoch = zh["role_epoch"].as_u64().expect("z epoch").to_string();
    let (echo_st, _, echo_body) = http_req(
        slot_z.addr,
        Method::POST,
        "/v2/replication/apply",
        &[
            ("x-membus-role-epoch", z_epoch.as_str()),
            ("x-membus-route-origin", "router:B"),
        ],
        Some(json!({
            "wire_delta": {
                "stamp": z_mutation["origin_stamp"],
                "namespace": z_mutation["namespace"],
                "key": z_mutation["key"],
                "op": z_mutation["op"],
                "preserve_indexes": false
            },
            "ack": "Flush"
        })),
    )
    .await;
    assert_eq!(echo_st, StatusCode::OK, "replication apply failed: {echo_body}");
    assert_eq!(
        echo_body["echo_rejected"], true,
        "node 'z' MUST echo-reject its own origin stamp explicitly (not mask via LWW loss): {echo_body}"
    );
    assert_eq!(echo_body["applied"], false);

    let (getz_st, _, getz_body) = http_req(slot_z.addr, Method::GET, "/v2/kv/ce2z/kz", &[], None).await;
    assert_eq!(getz_st, StatusCode::OK);
    assert_eq!(getz_body["meta"]["version"].as_u64(), Some(z_orig_ver));

    router_z.shutdown().await;
    slot_z.handle.shutdown().await;
    slot_b2.handle.shutdown().await;

    // --- Sub-case 2C: Warm-checkpoint double swap (A -> B -> A) preserves both pre- and post-cut versions ---
    let dir_wa = tempfile::tempdir().expect("dir_wa");
    let slot_wa = start_http_server(dir_wa, SlotRole::Active, "A").await;
    let (pre_st, _, pre_body) = http_req(
        slot_wa.addr,
        Method::PUT,
        "/v2/kv/ce2w/pre-ckpt",
        &[("x-membus-idempotency-key", "ce2w-pre")],
        Some(json!({"value_utf8": "before-ckpt", "expected": "Absent", "ack": "Flush"})),
    )
    .await;
    assert_eq!(pre_st, StatusCode::OK);
    let pre_ver = pre_body["seq"].as_u64().expect("pre seq");

    let ckpt_dir = tempfile::tempdir().expect("ckpt_dir");
    let ckpt_path = ckpt_dir.path().join("ckpt");
    slot_wa.storage.create_checkpoint(&ckpt_path).expect("ckpt");

    let dir_wb = tempfile::tempdir().expect("dir_wb");
    copy_dir_all(&ckpt_path, dir_wb.path());
    // Checkpoint persisted Active role; transition Slot WB to Shadow before starting router.
    let slot_wb = start_http_server(dir_wb, SlotRole::Shadow, "B").await;
    let (_, _, wbh) = http_req(slot_wb.addr, Method::GET, "/v2/health", &[], None).await;
    if wbh["slot_role"] == "active" {
        let ep = wbh["role_epoch"].as_u64().expect("wb epoch");
        let (tr_st, _, _) = http_req(
            slot_wb.addr,
            Method::POST,
            "/v2/admin/role",
            &[],
            Some(json!({
                "expected_role": "active",
                "expected_role_epoch": ep,
                "new_role": "shadow"
            })),
        )
        .await;
        assert_eq!(tr_st, StatusCode::OK);
    }

    let router_w = AbRouterServer::start(router_config(
        slot_wa.addr,
        slot_wb.addr,
        CutoverHoldConfig::enabled_defaults(),
    ))
    .await
    .expect("start router_w");

    let (post_st, _, post_body) = http_req(
        router_w.data_addr(),
        Method::PUT,
        "/v2/kv/ce2w/post-ckpt",
        &[("x-membus-idempotency-key", "ce2w-post")],
        Some(json!({"value_utf8": "after-ckpt", "expected": "Absent", "ack": "Flush"})),
    )
    .await;
    assert_eq!(post_st, StatusCode::OK);
    let post_ver = post_body["seq"].as_u64().expect("post seq");

    // Cutover A -> B, then cutover B -> A.
    let (wc1, _, wc1b) = http_req(
        router_w.admin_addr(),
        Method::POST,
        "/admin/cutover",
        &[(AUTHORIZATION.as_str(), admin_hdr.as_str())],
        Some(json!({"namespaces": ["ce2w"]})),
    )
    .await;
    assert_eq!(wc1, StatusCode::OK, "warm cutover A->B failed: {wc1b}");

    let (wc2, _, wc2b) = http_req(
        router_w.admin_addr(),
        Method::POST,
        "/admin/cutover",
        &[(AUTHORIZATION.as_str(), admin_hdr.as_str())],
        Some(json!({"namespaces": ["ce2w"]})),
    )
    .await;
    assert_eq!(wc2, StatusCode::OK, "warm cutover B->A failed: {wc2b}");

    let (_, _, pre_after) = http_req(slot_wa.addr, Method::GET, "/v2/kv/ce2w/pre-ckpt", &[], None).await;
    let (_, _, post_after) = http_req(slot_wa.addr, Method::GET, "/v2/kv/ce2w/post-ckpt", &[], None).await;
    assert_eq!(pre_after["meta"]["version"].as_u64(), Some(pre_ver), "pre-ckpt version drifted: {pre_after}");
    assert_eq!(post_after["meta"]["version"].as_u64(), Some(post_ver), "post-ckpt version drifted: {post_after}");

    router_w.shutdown().await;
    slot_wa.handle.shutdown().await;
    slot_wb.handle.shutdown().await;
}
