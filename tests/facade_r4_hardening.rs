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
                                        let _ =
                                            tokio::time::timeout(Duration::from_secs(5), n).await;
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
                            let role_target = if method == Method::POST && path == "/v2/admin/role"
                            {
                                serde_json::from_slice::<Value>(&body_bytes)
                                    .ok()
                                    .and_then(|v| v["new_role"].as_str().map(ToOwned::to_owned))
                            } else {
                                None
                            };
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

                            if st.is_success() {
                                match role_target.as_deref() {
                                    Some("shadow") => {
                                        fs.store(true, Ordering::SeqCst);
                                        fn_.notify_waiters();
                                    }
                                    Some("active") => {
                                        fs.store(false, Ordering::SeqCst);
                                    }
                                    _ => {}
                                }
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

fn router_config(
    slot_a_addr: SocketAddr,
    slot_b_addr: SocketAddr,
    hold: CutoverHoldConfig,
) -> RouterConfig {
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
    assert_eq!(
        w_st,
        StatusCode::OK,
        "drain write must succeed without 409: {w_body}"
    );
    assert_eq!(w_body["idempotent_replay"], false);
    assert_eq!(
        w_hdrs.get("x-route-primary").and_then(|v| v.to_str().ok()),
        Some("slot-a"),
        "short pre-fence write should drain cleanly on Slot A before fence"
    );

    // Verify drained key survived onto new primary Slot B.
    let (get_st, _, get_body) =
        http_req(slot_b.addr, Method::GET, "/v2/kv/ce1/drain-k1", &[], None).await;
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
    assert_eq!(
        cas_st,
        StatusCode::CONFLICT,
        "CAS conflict must return 409: {cas_body}"
    );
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
    let (absent_st, _, _) =
        http_req(slot_b.addr, Method::GET, "/v2/kv/ce1/expired-k1", &[], None).await;
    assert_eq!(
        absent_st,
        StatusCode::NOT_FOUND,
        "expired crossing write must never commit"
    );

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
    assert_eq!(
        dual_st,
        StatusCode::CONFLICT,
        "uncoordinated dual-shadow must return 409: {dual_body}"
    );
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
    assert_eq!(
        cu_st,
        StatusCode::OK,
        "reverse catchup B->A failed: {cu_body}"
    );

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
    let (get_st, _, get_body) =
        http_req(slot_a.addr, Method::GET, "/v2/kv/ce2/k1", &[], None).await;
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
        .any(|m| m["origin_stamp"]["origin_node_id"].as_str() == Some("A"));
    assert!(
        saw_origin_a,
        "Slot B log must record origin_node_id='A', not 'slot-a': {upd_body}"
    );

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
    assert_eq!(
        echo_st,
        StatusCode::OK,
        "replication apply failed: {echo_body}"
    );
    assert_eq!(
        echo_body["echo_rejected"], true,
        "node 'z' MUST echo-reject its own origin stamp explicitly (not mask via LWW loss): {echo_body}"
    );
    assert_eq!(echo_body["applied"], false);

    let (getz_st, _, getz_body) =
        http_req(slot_z.addr, Method::GET, "/v2/kv/ce2z/kz", &[], None).await;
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

    let (_, _, pre_after) =
        http_req(slot_wa.addr, Method::GET, "/v2/kv/ce2w/pre-ckpt", &[], None).await;
    let (_, _, post_after) = http_req(
        slot_wa.addr,
        Method::GET,
        "/v2/kv/ce2w/post-ckpt",
        &[],
        None,
    )
    .await;
    assert_eq!(
        pre_after["meta"]["version"].as_u64(),
        Some(pre_ver),
        "pre-ckpt version drifted: {pre_after}"
    );
    assert_eq!(
        post_after["meta"]["version"].as_u64(),
        Some(post_ver),
        "post-ckpt version drifted: {post_after}"
    );

    router_w.shutdown().await;
    slot_wa.handle.shutdown().await;
    slot_wb.handle.shutdown().await;
}

#[tokio::test]
async fn ce_r5_1_three_and_four_consecutive_role_fenced_overtakes_succeed_within_deadline_budget() {
    let dir_a = tempfile::tempdir().expect("dir_a");
    let dir_b = tempfile::tempdir().expect("dir_b");
    let slot_a = start_http_server(dir_a, SlotRole::Active, "node-r5-a").await;
    let slot_b = start_http_server(dir_b, SlotRole::Shadow, "node-r5-b").await;

    let relay_a = FaultRelay::start(slot_a.addr).await;
    let relay_b = FaultRelay::start(slot_b.addr).await;

    let router = AbRouterServer::start(router_config(
        relay_a.addr,
        relay_b.addr,
        CutoverHoldConfig::enabled_defaults(),
    ))
    .await
    .expect("start router");
    let data_addr = router.data_addr();
    let admin_addr = router.admin_addr();
    let admin_hdr = format!("Bearer {ADMIN_TOKEN}");

    // Seed namespace so every cutover verifies parity over "r5ce1".
    let (seed_st, _, seed_body) = http_req(
        data_addr,
        Method::PUT,
        "/v2/kv/r5ce1/seed",
        &[("x-membus-idempotency-key", "r5ce1-seed")],
        Some(json!({"value_utf8": "seed-v1", "expected": "Absent", "ack": "Flush"})),
    )
    .await;
    assert_eq!(seed_st, StatusCode::OK, "seed failed: {seed_body}");

    // --- Sub-case A: 4 consecutive planned fences (A -> B -> A -> B -> A) overtake ONE write ---
    // Arm both relays so every dispatched attempt on A and B pauses until `/v2/admin/role` fences
    // that slot, deterministically forcing 4 consecutive `409 role_fenced` overtakes (> old cap 2).
    relay_a.arm_fence_barrier("/v2/kv/r5ce1/multi-").await;
    relay_b.arm_fence_barrier("/v2/kv/r5ce1/multi-").await;

    let write_task = tokio::spawn(async move {
        http_req(
            data_addr,
            Method::PUT,
            "/v2/kv/r5ce1/multi-4x",
            &[("x-membus-idempotency-key", "r5ce1-multi-4x")],
            Some(json!({"value_utf8": "survived-4-fences", "expected": "Absent", "ack": "Flush"})),
        )
        .await
    });

    for swap_idx in 0..4usize {
        let active_relay = if swap_idx % 2 == 0 {
            &relay_a
        } else {
            &relay_b
        };
        let expected_hits = (swap_idx / 2) + 1;
        tokio::time::timeout(Duration::from_secs(3), async {
            while active_relay.delayed_count.load(Ordering::SeqCst) < expected_hits {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("write did not reach active relay on swap {swap_idx}"));

        // Before the 4th swap releases onto Slot A (5th attempt), disarm Slot A so attempt #5 commits!
        if swap_idx == 3 {
            relay_a.disarm().await;
        }

        let (cut_st, _, cut_body) = http_req(
            admin_addr,
            Method::POST,
            "/admin/cutover",
            &[(AUTHORIZATION.as_str(), admin_hdr.as_str())],
            Some(json!({"namespaces": ["r5ce1"]})),
        )
        .await;
        assert_eq!(cut_st, StatusCode::OK, "swap {swap_idx} failed: {cut_body}");
    }

    let (w_st, w_hdrs, w_body) = write_task.await.expect("join 4-fence write");
    assert_eq!(
        w_st,
        StatusCode::OK,
        "write overtaken by 4 consecutive fences must succeed cleanly within budget: {w_body}"
    );
    assert_eq!(w_body["idempotent_replay"], false);
    assert_eq!(
        w_hdrs.get("x-route-primary").and_then(|v| v.to_str().ok()),
        Some("slot-a"),
        "4th swap (B->A) must land final commit on slot-a"
    );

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
            >= 4,
        "expected >= 4 transparent role_fenced reroutes: {status_body}"
    );
    assert_eq!(status_body["cutover_hold"]["in_flight_dispatches"], 0);

    // Verify exact single committed value on Slot A.
    let (get_st, _, get_body) =
        http_req(slot_a.addr, Method::GET, "/v2/kv/r5ce1/multi-4x", &[], None).await;
    assert_eq!(get_st, StatusCode::OK);
    assert_eq!(json_value_utf8(&get_body), "survived-4-fences");

    // --- Sub-case B: Zero caller deadline fails closed with 504 before upstream dispatch ---
    relay_a.disarm().await;
    relay_b.disarm().await;
    let (z_st, _, z_body) = http_req(
        data_addr,
        Method::PUT,
        "/v2/kv/r5ce1/zero-deadline",
        &[
            ("x-membus-idempotency-key", "r5ce1-zero-dl"),
            ("x-membus-deadline-ms", "0"),
        ],
        Some(json!({"value_utf8": "must-not-write", "expected": "Absent", "ack": "Flush"})),
    )
    .await;
    assert_eq!(
        z_st,
        StatusCode::GATEWAY_TIMEOUT,
        "0ms deadline must return 504: {z_body}"
    );
    assert_eq!(z_body["error"], "cutover_hold_expired");
    let (z_get_st, _, _) = http_req(
        slot_a.addr,
        Method::GET,
        "/v2/kv/r5ce1/zero-deadline",
        &[],
        None,
    )
    .await;
    assert_eq!(z_get_st, StatusCode::NOT_FOUND);

    // --- Sub-case C: Non-fenced CAS 409 conflict still fails fast with zero reroutes ---
    let reroutes_before_cas = http_req(
        admin_addr,
        Method::GET,
        "/admin/status",
        &[(AUTHORIZATION.as_str(), admin_hdr.as_str())],
        None,
    )
    .await
    .2["cutover_hold"]["rerouted_total"]
        .as_u64()
        .unwrap_or(0);
    let (cas_st, _, cas_body) = http_req(
        data_addr,
        Method::PUT,
        "/v2/kv/r5ce1/multi-4x",
        &[("x-membus-idempotency-key", "r5ce1-cas-conflict")],
        Some(json!({"value_utf8": "conflict", "expected": "Absent", "ack": "Flush"})),
    )
    .await;
    assert_eq!(
        cas_st,
        StatusCode::CONFLICT,
        "CAS conflict must return 409: {cas_body}"
    );
    assert_eq!(cas_body["error"], "conflict");
    let reroutes_after_cas = http_req(
        admin_addr,
        Method::GET,
        "/admin/status",
        &[(AUTHORIZATION.as_str(), admin_hdr.as_str())],
        None,
    )
    .await
    .2["cutover_hold"]["rerouted_total"]
        .as_u64()
        .unwrap_or(0);
    assert_eq!(reroutes_after_cas, reroutes_before_cas);

    relay_a.task.abort();
    relay_b.task.abort();
    router.shutdown().await;
    slot_a.handle.shutdown().await;
    slot_b.handle.shutdown().await;
}

#[tokio::test]
async fn ce_r5_2_resident_rename_across_restart_preserves_echo_suppression_and_version() {
    let admin_hdr = format!("Bearer {ADMIN_TOKEN}");

    // --- Sub-case A: Lower rename (`node-alpha` -> `0-reopened`) + full reverse catch-up ---
    let dir_a_root = tempfile::tempdir().expect("dir_a_root");
    let path_a = dir_a_root.path().join("store-a");
    std::fs::create_dir_all(&path_a).expect("mkdir store-a");
    let dir_b = tempfile::tempdir().expect("dir_b");

    let start_at_path = |path: std::path::PathBuf, initial_role: SlotRole, node_id: String| async move {
        let signal_cfg = SignalConfig::default();
        let ring = Arc::new(SignalRing::new(signal_cfg));
        let storage = Arc::new(
            RocksDbStorage::open(
                &path,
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
            node_id: Some(node_id),
            ..ServerConfig::default()
        };
        let server =
            MembusServer::new(Arc::clone(&storage) as Arc<dyn StorageEngine>, broker, scfg);
        let handle = server
            .bind_http("127.0.0.1:0".parse().unwrap())
            .await
            .expect("bind http");
        let Endpoint::Http(addr) = *handle.endpoint() else {
            panic!("expected http endpoint");
        };
        (storage, addr, handle)
    };

    let (st_a1, addr_a1, handle_a1) =
        start_at_path(path_a.clone(), SlotRole::Active, "node-alpha".to_owned()).await;
    let slot_b = start_http_server(dir_b, SlotRole::Shadow, "node-beta").await;

    let router1 = AbRouterServer::start(router_config(
        addr_a1,
        slot_b.addr,
        CutoverHoldConfig::enabled_defaults(),
    ))
    .await
    .expect("start router1");

    // 1. Write routed key `k1` and 3 direct updates to `k_direct` on Slot A (`node-alpha`).
    let (p1_st, _, p1_body) = http_req(
        router1.data_addr(),
        Method::PUT,
        "/v2/kv/r5ce2/k1",
        &[("x-membus-idempotency-key", "r5ce2-k1")],
        Some(json!({"value_utf8": "alpha-value", "expected": "Absent", "ack": "Flush"})),
    )
    .await;
    assert_eq!(p1_st, StatusCode::OK, "put k1 failed: {p1_body}");
    let k1_orig_ver = p1_body["seq"].as_u64().expect("k1 seq");

    let mut k_direct_orig_ver = 0u64;
    for i in 1..=3 {
        let (pd_st, _, pd_body) = http_req(
            addr_a1,
            Method::PUT,
            "/v2/kv/r5ce2/k_direct",
            &[],
            Some(json!({"value_utf8": format!("direct-{i}"), "ack": "Flush"})),
        )
        .await;
        assert_eq!(pd_st, StatusCode::OK, "direct put {i} failed: {pd_body}");
        k_direct_orig_ver = pd_body["seq"].as_u64().expect("direct seq");
    }

    // Catch up A -> B and cutover A -> B so B is Primary and A is Shadow.
    let (cu1_st, _, cu1_body) = http_req(
        router1.admin_addr(),
        Method::POST,
        "/admin/catchup",
        &[(AUTHORIZATION.as_str(), admin_hdr.as_str())],
        Some(json!({"namespaces": ["r5ce2"], "from_seq": 0})),
    )
    .await;
    assert_eq!(cu1_st, StatusCode::OK, "catchup A->B failed: {cu1_body}");

    let (cut_st, _, cut_body) = http_req(
        router1.admin_addr(),
        Method::POST,
        "/admin/cutover",
        &[(AUTHORIZATION.as_str(), admin_hdr.as_str())],
        Some(json!({"namespaces": ["r5ce2"]})),
    )
    .await;
    assert_eq!(cut_st, StatusCode::OK, "cutover A->B failed: {cut_body}");

    // 2. Shut down Slot A and reopen the EXACT same RocksDB directory with LOWER `--node-id 0-reopened`!
    router1.shutdown().await;
    handle_a1.shutdown().await;
    drop(st_a1);

    let (st_a2, addr_a2, handle_a2) =
        start_at_path(path_a.clone(), SlotRole::Shadow, "0-reopened".to_owned()).await;

    let mut cfg2 = router_config(addr_a2, slot_b.addr, CutoverHoldConfig::enabled_defaults());
    cfg2.initial_primary = SlotId::SlotB;
    let router2 = AbRouterServer::start(cfg2).await.expect("start router2");

    // Write a new key `kb` on Primary B (`node-beta`) to verify foreign writes still replicate cleanly.
    let (pb_st, _, pb_body) = http_req(
        router2.data_addr(),
        Method::PUT,
        "/v2/kv/r5ce2/kb",
        &[("x-membus-idempotency-key", "r5ce2-kb")],
        Some(json!({"value_utf8": "from-beta", "expected": "Absent", "ack": "Flush"})),
    )
    .await;
    assert_eq!(pb_st, StatusCode::OK, "put kb failed: {pb_body}");

    // 3. Full reverse catch-up B -> A from seq 0!
    let (rev_st, _, rev_body) = http_req(
        router2.admin_addr(),
        Method::POST,
        "/admin/catchup",
        &[(AUTHORIZATION.as_str(), admin_hdr.as_str())],
        Some(json!({"namespaces": ["r5ce2"], "from_seq": 0})),
    )
    .await;
    assert_eq!(
        rev_st,
        StatusCode::OK,
        "reverse catchup B->A failed: {rev_body}"
    );

    let (_, _, k1_after) = http_req(addr_a2, Method::GET, "/v2/kv/r5ce2/k1", &[], None).await;
    let (_, _, kd_after) = http_req(addr_a2, Method::GET, "/v2/kv/r5ce2/k_direct", &[], None).await;
    let (kb_st, _, kb_after) = http_req(addr_a2, Method::GET, "/v2/kv/r5ce2/kb", &[], None).await;
    assert_eq!(
        k1_after["meta"]["version"].as_u64(),
        Some(k1_orig_ver),
        "lower-renamed resident MUST preserve k1 version across full reverse catch-up: {k1_after}"
    );
    assert_eq!(
        kd_after["meta"]["version"].as_u64(),
        Some(k_direct_orig_ver),
        "lower-renamed resident MUST preserve direct key version across full reverse catch-up: {kd_after}"
    );
    assert_eq!(kb_st, StatusCode::OK);
    assert_eq!(json_value_utf8(&kb_after), "from-beta");

    // Extract k1's wire delta from Slot B (`origin_node_id == "node-alpha"`).
    let (_, _, upd_b) = http_req(
        slot_b.addr,
        Method::GET,
        "/v2/updates?since_seq=0&limit=64&encoding=wire",
        &[],
        None,
    )
    .await;
    let k1_mutation = upd_b["entries"]
        .as_array()
        .expect("entries")
        .iter()
        .flat_map(|e| e["mutations"].as_array().into_iter().flatten())
        .find(|m| {
            m["origin_stamp"]["origin_node_id"].as_str() == Some("node-alpha")
                && m["origin_stamp"]["origin_seq"].as_u64() == Some(k1_orig_ver)
        })
        .cloned()
        .expect("expected k1 mutation stamped with node-alpha");

    // Direct replication apply of k1 onto lower-renamed `0-reopened` MUST explicitly echo-reject!
    let (_, _, ah2) = http_req(addr_a2, Method::GET, "/v2/health", &[], None).await;
    let a2_epoch = ah2["role_epoch"].as_u64().expect("a2 epoch").to_string();
    let (echo_lo_st, _, echo_lo_body) = http_req(
        addr_a2,
        Method::POST,
        "/v2/replication/apply",
        &[
            ("x-membus-role-epoch", a2_epoch.as_str()),
            ("x-membus-route-origin", "router:node-beta"),
        ],
        Some(json!({
            "wire_delta": {
                "stamp": k1_mutation["origin_stamp"],
                "namespace": k1_mutation["namespace"],
                "key": k1_mutation["key"],
                "op": k1_mutation["op"],
                "preserve_indexes": false
            },
            "ack": "Flush"
        })),
    )
    .await;
    assert_eq!(echo_lo_st, StatusCode::OK);
    assert_eq!(
        echo_lo_body["echo_rejected"], true,
        "0-reopened must echo-reject node-alpha: {echo_lo_body}"
    );
    assert_eq!(echo_lo_body["applied"], false);

    // --- Sub-case B: Higher rename (`z-reopened`) MUST ALSO explicitly echo-reject (no LWW masking) ---
    // AND when renamed while serving `/v2/updates`, must emit historical `origin_node_id == "node-alpha"`!
    router2.shutdown().await;
    handle_a2.shutdown().await;
    drop(st_a2);

    let (st_a3, addr_a3, handle_a3) =
        start_at_path(path_a.clone(), SlotRole::Shadow, "z-reopened".to_owned()).await;
    let (_, _, ah3) = http_req(addr_a3, Method::GET, "/v2/health", &[], None).await;
    let a3_epoch = ah3["role_epoch"].as_u64().expect("a3 epoch").to_string();
    let (echo_hi_st, _, echo_hi_body) = http_req(
        addr_a3,
        Method::POST,
        "/v2/replication/apply",
        &[
            ("x-membus-role-epoch", a3_epoch.as_str()),
            ("x-membus-route-origin", "router:node-beta"),
        ],
        Some(json!({
            "wire_delta": {
                "stamp": k1_mutation["origin_stamp"],
                "namespace": k1_mutation["namespace"],
                "key": k1_mutation["key"],
                "op": k1_mutation["op"],
                "preserve_indexes": false
            },
            "ack": "Flush"
        })),
    )
    .await;
    assert_eq!(echo_hi_st, StatusCode::OK);
    assert_eq!(
        echo_hi_body["echo_rejected"], true,
        "z-reopened MUST echo-reject node-alpha explicitly instead of silently masking via LWW loss: {echo_hi_body}"
    );
    assert_eq!(echo_hi_body["applied"], false);

    // Verify `/v2/updates?encoding=wire` on `z-reopened` preserves historical `origin_node_id == "node-alpha"`
    // for pre-rename local seq `k1_orig_ver` so forward catch-up never bumps peer versions either!
    let (upd_a3_st, _, upd_a3_body) = http_req(
        addr_a3,
        Method::GET,
        "/v2/updates?since_seq=0&limit=64&encoding=wire",
        &[],
        None,
    )
    .await;
    assert_eq!(upd_a3_st, StatusCode::OK);
    let saw_hist_origin = upd_a3_body["entries"]
        .as_array()
        .expect("entries")
        .iter()
        .find(|e| e["seq"].as_u64() == Some(k1_orig_ver))
        .and_then(|e| e["mutations"].as_array())
        .is_some_and(|muts| {
            muts.iter()
                .any(|m| m["origin_stamp"]["origin_node_id"].as_str() == Some("node-alpha"))
        });
    assert!(
        saw_hist_origin,
        "z-reopened /v2/updates must stamp pre-rename local seq with historical origin 'node-alpha': {upd_a3_body}"
    );

    handle_a3.shutdown().await;
    drop(st_a3);
    slot_b.handle.shutdown().await;

    // --- Sub-case C: Warm checkpoint to LOWER Shadow `--node-id 0-shadow` preserves pre-ckpt version
    // AND still replicates post-checkpoint writes from Primary (`origin_seq > checkpoint_seq`) ---
    let dir_ca = tempfile::tempdir().expect("dir_ca");
    let slot_ca = start_http_server(dir_ca, SlotRole::Active, "node-ckpt-a").await;
    let (pre_st, _, pre_body) = http_req(
        slot_ca.addr,
        Method::PUT,
        "/v2/kv/r5ckpt/pre",
        &[("x-membus-idempotency-key", "r5ckpt-pre")],
        Some(json!({"value_utf8": "before-ckpt", "expected": "Absent", "ack": "Flush"})),
    )
    .await;
    assert_eq!(pre_st, StatusCode::OK);
    let pre_ver = pre_body["seq"].as_u64().expect("pre ver");

    let ckpt_dir = tempfile::tempdir().expect("ckpt_dir");
    let ckpt_path = ckpt_dir.path().join("ckpt");
    slot_ca.storage.create_checkpoint(&ckpt_path).expect("ckpt");

    let dir_cb = tempfile::tempdir().expect("dir_cb");
    copy_dir_all(&ckpt_path, dir_cb.path());
    let slot_cb = start_http_server(dir_cb, SlotRole::Shadow, "0-shadow").await;
    let (_, _, cbh) = http_req(slot_cb.addr, Method::GET, "/v2/health", &[], None).await;
    if cbh["slot_role"] == "active" {
        let ep = cbh["role_epoch"].as_u64().expect("cb epoch");
        let (tr_st, _, _) = http_req(
            slot_cb.addr,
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

    let router_c = AbRouterServer::start(router_config(
        slot_ca.addr,
        slot_cb.addr,
        CutoverHoldConfig::enabled_defaults(),
    ))
    .await
    .expect("start router_c");

    // Post-checkpoint write on Primary (`node-ckpt-a`) MUST replicate to `0-shadow`!
    let (post_st, _, post_body) = http_req(
        router_c.data_addr(),
        Method::PUT,
        "/v2/kv/r5ckpt/post",
        &[("x-membus-idempotency-key", "r5ckpt-post")],
        Some(json!({"value_utf8": "after-ckpt", "expected": "Absent", "ack": "Flush"})),
    )
    .await;
    assert_eq!(post_st, StatusCode::OK, "post-ckpt put failed: {post_body}");

    // Full catch-up from seq 0 MUST preserve `pre` version on `0-shadow` AND deliver `post`!
    let (cu_c_st, _, cu_c_body) = http_req(
        router_c.admin_addr(),
        Method::POST,
        "/admin/catchup",
        &[(AUTHORIZATION.as_str(), admin_hdr.as_str())],
        Some(json!({"namespaces": ["r5ckpt"], "from_seq": 0})),
    )
    .await;
    assert_eq!(cu_c_st, StatusCode::OK, "ckpt catchup failed: {cu_c_body}");

    let (_, _, pre_cb) = http_req(slot_cb.addr, Method::GET, "/v2/kv/r5ckpt/pre", &[], None).await;
    let (post_cb_st, _, post_cb) =
        http_req(slot_cb.addr, Method::GET, "/v2/kv/r5ckpt/post", &[], None).await;
    assert_eq!(
        pre_cb["meta"]["version"].as_u64(),
        Some(pre_ver),
        "0-shadow must echo-reject pre-checkpoint seq without bumping version: {pre_cb}"
    );
    assert_eq!(
        post_cb_st,
        StatusCode::OK,
        "post-ckpt write must replicate to 0-shadow: {post_cb}"
    );
    assert_eq!(json_value_utf8(&post_cb), "after-ckpt");

    router_c.shutdown().await;
    slot_ca.handle.shutdown().await;
    slot_cb.handle.shutdown().await;
}
