//! Integration tests for P0 Slice 1 `a2s-gateway` on `membus-ab-router` and `membus-cli`:
//! - Windows Named Pipe (`--data-pipe`) / Unix UDS (`--data-uds`) zero-TCP downstream listener
//! - Single-flight read coalescing (100 concurrent identical GETs -> 1 upstream read,
//!   bypassed on `X-Membus-Linearizable: 1`, `snapshot_pin`, and isolated across auth tokens)
//! - `--shard-map` namespace-prefix routing + fail-closed cross-shard `/v2/tx` rejection
//! - `membus-cli --pipe` / `--uds` / `MEMBUS_A2S_SOCKET` zero-TCP end-to-end invocation

use std::io::Write;
use std::net::SocketAddr;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http1;
use hyper::{Method, Request};
use hyper_util::rt::TokioIo;
use membus::router::{
    AbRouterServer, CutoverHoldConfig, RouterConfig, ShardRouteConfig, SlotEndpointConfig,
};
use serde_json::{json, Value};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Barrier;

#[derive(Clone)]
struct MockUpstreamState {
    label: &'static str,
    delay: Duration,
    hits: Arc<AtomicUsize>,
}

async fn spawn_mock_upstream(
    label: &'static str,
    delay: Duration,
) -> (SocketAddr, Arc<AtomicUsize>) {
    let hits = Arc::new(AtomicUsize::new(0));
    let state = MockUpstreamState {
        label,
        delay,
        hits: Arc::clone(&hits),
    };
    let app = Router::new()
        .route(
            "/v2/health",
            get(|State(st): State<MockUpstreamState>| async move {
                Json(json!({
                    "node_id": st.label,
                    "epoch": 1,
                    "latest_seq": 42,
                    "log_horizon_seq": 1,
                    "in_flight_ops": 0,
                    "in_flight_bytes": 0,
                    "active_connections": 1,
                    "active_subscriptions": 0,
                    "slot_role": "active",
                    "role_epoch": 1
                }))
            }),
        )
        .route(
            "/v2/kv/{ns}/{*key}",
            get(|State(st): State<MockUpstreamState>, headers: HeaderMap| async move {
                st.hits.fetch_add(1, Ordering::SeqCst);
                if !st.delay.is_zero() {
                    tokio::time::sleep(st.delay).await;
                }
                let auth_present = headers.contains_key("authorization");
                Json(json!({
                    "projection": "records-base64/1",
                    "key": "aG90",
                    "value": "dmFs",
                    "shard": st.label,
                    "auth_present": auth_present,
                    "meta": {"version": 7, "flags": 0, "ts_ms": 1700000000000u64, "crc32": 12345}
                }))
            })
            .put(|State(st): State<MockUpstreamState>, _body: Bytes| async move {
                st.hits.fetch_add(1, Ordering::SeqCst);
                (
                    StatusCode::OK,
                    Json(json!({"seq": 8, "versions": [8], "shard": st.label})),
                )
            }),
        )
        .route(
            "/v2/scan/prefix",
            post(|State(st): State<MockUpstreamState>, _body: Bytes| async move {
                st.hits.fetch_add(1, Ordering::SeqCst);
                if !st.delay.is_zero() {
                    tokio::time::sleep(st.delay).await;
                }
                Json(json!({
                    "projection": "records-base64/1",
                    "records": [],
                    "next_cursor": null,
                    "truncated": false,
                    "snapshot_seq": 7
                }))
            }),
        )
        .route(
            "/v2/tx",
            post(|State(st): State<MockUpstreamState>, _body: Bytes| async move {
                st.hits.fetch_add(1, Ordering::SeqCst);
                (
                    StatusCode::OK,
                    Json(json!({"seq": 9, "versions": [9], "shard": st.label})),
                )
            }),
        )
        .fallback(|State(st): State<MockUpstreamState>| async move {
            (
                StatusCode::NOT_FOUND,
                Json(json!({"error": "not_found", "shard": st.label})),
            )
                .into_response()
        })
        .with_state(state);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (addr, hits)
}

fn single_node_cfg(upstream_addr: SocketAddr) -> RouterConfig {
    RouterConfig {
        data_listen: "127.0.0.1:0".parse().unwrap(),
        admin_listen: "127.0.0.1:0".parse().unwrap(),
        slot_a: SlotEndpointConfig::new(format!("http://{upstream_addr}")),
        single_node: true,
        shadow_enabled: false,
        cutover_hold: CutoverHoldConfig {
            enabled: true,
            ..CutoverHoldConfig::default()
        },
        ..RouterConfig::default()
    }
}

async fn send_http_tcp(
    addr: SocketAddr,
    method: Method,
    path: &str,
    extra_headers: &[(&str, &str)],
    body: Vec<u8>,
) -> (StatusCode, Value) {
    let stream = TcpStream::connect(addr).await.unwrap();
    let _ = stream.set_nodelay(true);
    let (mut sender, conn) = http1::handshake(TokioIo::new(stream)).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header("host", addr.to_string());
    for (k, v) in extra_headers {
        builder = builder.header(*k, *v);
    }
    if !body.is_empty() {
        builder = builder.header("content-type", "application/json");
    }
    let req = builder.body(Full::new(Bytes::from(body))).unwrap();
    let resp = sender.send_request(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let json = serde_json::from_slice(&bytes).unwrap_or_else(|_| json!({}));
    (status, json)
}

#[cfg(windows)]
async fn send_http_pipe(
    pipe_name: &str,
    method: Method,
    path: &str,
    body: Vec<u8>,
) -> (StatusCode, Value) {
    const ERROR_PIPE_BUSY: i32 = 231;
    let pipe = loop {
        match tokio::net::windows::named_pipe::ClientOptions::new().open(pipe_name) {
            Ok(c) => break c,
            Err(err) if err.raw_os_error() == Some(ERROR_PIPE_BUSY) => {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            Err(err) => panic!("failed to open pipe {pipe_name}: {err}"),
        }
    };
    let (mut sender, conn) = http1::handshake(TokioIo::new(pipe)).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header("host", "localhost");
    if !body.is_empty() {
        builder = builder.header("content-type", "application/json");
    }
    let req = builder.body(Full::new(Bytes::from(body))).unwrap();
    let resp = sender.send_request(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let json = serde_json::from_slice(&bytes).unwrap_or_else(|_| json!({}));
    (status, json)
}

#[cfg(unix)]
async fn send_http_uds(
    uds_path: &std::path::Path,
    method: Method,
    path: &str,
    body: Vec<u8>,
) -> (StatusCode, Value) {
    let stream = tokio::net::UnixStream::connect(uds_path).await.unwrap();
    let (mut sender, conn) = http1::handshake(TokioIo::new(stream)).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header("host", "localhost");
    if !body.is_empty() {
        builder = builder.header("content-type", "application/json");
    }
    let req = builder.body(Full::new(Bytes::from(body))).unwrap();
    let resp = sender.send_request(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let json = serde_json::from_slice(&bytes).unwrap_or_else(|_| json!({}));
    (status, json)
}

#[tokio::test]
async fn single_flight_read_coalescing_100_concurrent_and_linearizable_bypass() {
    let (upstream_addr, hits) = spawn_mock_upstream("primary", Duration::from_millis(25)).await;
    let mut cfg = single_node_cfg(upstream_addr);
    cfg.coalesce_enabled = true;
    cfg.coalesce_window_ms = 15;
    let handle = AbRouterServer::start(cfg).await.unwrap();
    let data_addr = handle.data_addr();

    // 1. 100 concurrent identical GETs -> exactly 1 upstream read.
    let barrier = Arc::new(Barrier::new(100));
    let started = Instant::now();
    let mut tasks = Vec::with_capacity(100);
    for _ in 0..100 {
        let b = Arc::clone(&barrier);
        tasks.push(tokio::spawn(async move {
            b.wait().await;
            send_http_tcp(data_addr, Method::GET, "/v2/kv/coalesce/hot", &[], vec![]).await
        }));
    }
    for task in tasks {
        let (status, body) = task.await.unwrap();
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["shard"], "primary");
    }
    let coalesced_elapsed = started.elapsed();
    assert_eq!(
        hits.load(Ordering::SeqCst),
        1,
        "100 concurrent identical GETs must coalesce to 1 upstream read"
    );
    let metrics = handle.coalesce_metrics();
    assert_eq!(metrics.misses_total, 1);
    assert_eq!(metrics.hits_total, 99);
    eprintln!(
        "a2s-gateway single-flight benchmark: 100 concurrent GETs -> 1 upstream read in {:?} (hits={}, misses={})",
        coalesced_elapsed, metrics.hits_total, metrics.misses_total
    );

    // 2. 100 concurrent identical GETs with X-Membus-Linearizable: 1 -> 100 upstream reads (bypass).
    hits.store(0, Ordering::SeqCst);
    let barrier = Arc::new(Barrier::new(100));
    let mut tasks = Vec::with_capacity(100);
    for _ in 0..100 {
        let b = Arc::clone(&barrier);
        tasks.push(tokio::spawn(async move {
            b.wait().await;
            send_http_tcp(
                data_addr,
                Method::GET,
                "/v2/kv/coalesce/hot",
                &[("x-membus-linearizable", "1")],
                vec![],
            )
            .await
        }));
    }
    for task in tasks {
        let (status, _) = task.await.unwrap();
        assert_eq!(status, StatusCode::OK);
    }
    assert_eq!(
        hits.load(Ordering::SeqCst),
        100,
        "X-Membus-Linearizable: 1 must bypass single-flight coalescing"
    );

    // 3. Distinct Authorization headers never coalesce across callers.
    hits.store(0, Ordering::SeqCst);
    let barrier = Arc::new(Barrier::new(2));
    let b1 = Arc::clone(&barrier);
    let b2 = Arc::clone(&barrier);
    let t1 = tokio::spawn(async move {
        b1.wait().await;
        send_http_tcp(
            data_addr,
            Method::GET,
            "/v2/kv/coalesce/auth-key",
            &[("authorization", "Bearer tok-alpha")],
            vec![],
        )
        .await
    });
    let t2 = tokio::spawn(async move {
        b2.wait().await;
        send_http_tcp(
            data_addr,
            Method::GET,
            "/v2/kv/coalesce/auth-key",
            &[("authorization", "Bearer tok-beta")],
            vec![],
        )
        .await
    });
    assert_eq!(t1.await.unwrap().0, StatusCode::OK);
    assert_eq!(t2.await.unwrap().0, StatusCode::OK);
    assert_eq!(hits.load(Ordering::SeqCst), 2);

    // 4. POST /v2/scan/prefix with snapshot_pin bypasses coalescing.
    hits.store(0, Ordering::SeqCst);
    let barrier = Arc::new(Barrier::new(2));
    let mut pin_tasks = Vec::new();
    for _ in 0..2 {
        let b = Arc::clone(&barrier);
        pin_tasks.push(tokio::spawn(async move {
            b.wait().await;
            send_http_tcp(
                data_addr,
                Method::POST,
                "/v2/scan/prefix",
                &[],
                br#"{"namespace":"coalesce","prefix_b64":"","snapshot_pin":"pin-42"}"#.to_vec(),
            )
            .await
        }));
    }
    for t in pin_tasks {
        assert_eq!(t.await.unwrap().0, StatusCode::OK);
    }
    assert_eq!(hits.load(Ordering::SeqCst), 2);

    handle.shutdown().await;
}

#[tokio::test]
async fn shard_map_routes_by_namespace_prefix_and_rejects_cross_shard_tx() {
    let (default_addr, default_hits) = spawn_mock_upstream("default", Duration::ZERO).await;
    let (shard_a_addr, shard_a_hits) = spawn_mock_upstream("shard-a", Duration::ZERO).await;
    let (shard_b_addr, shard_b_hits) = spawn_mock_upstream("shard-b", Duration::ZERO).await;

    let mut cfg = single_node_cfg(default_addr);
    cfg.shard_map = vec![
        ShardRouteConfig {
            prefix: "repo-".to_owned(),
            url: format!("http://{shard_a_addr}"),
        },
        ShardRouteConfig {
            prefix: "telemetry-".to_owned(),
            url: format!("http://{shard_b_addr}"),
        },
    ];
    let handle = AbRouterServer::start(cfg).await.unwrap();
    let data_addr = handle.data_addr();

    let (st, body) = send_http_tcp(data_addr, Method::GET, "/v2/kv/repo-membus/k1", &[], vec![]).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body["shard"], "shard-a");

    let (st, body) =
        send_http_tcp(data_addr, Method::GET, "/v2/kv/telemetry-1/k2", &[], vec![]).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body["shard"], "shard-b");

    let (st, body) = send_http_tcp(data_addr, Method::GET, "/v2/kv/other-ns/k3", &[], vec![]).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body["shard"], "default");

    assert_eq!(shard_a_hits.load(Ordering::SeqCst), 1);
    assert_eq!(shard_b_hits.load(Ordering::SeqCst), 1);
    assert_eq!(default_hits.load(Ordering::SeqCst), 1);

    // Cross-shard /v2/tx must fail closed with 400 and zero upstream hits.
    let cross_tx = serde_json::to_vec(&json!({
        "guards": [],
        "mutations": [
            {"mutation": {"namespace": "repo-membus", "key": [1], "op": {"Put": {"value": [1]}}}},
            {"mutation": {"namespace": "telemetry-1", "key": [2], "op": {"Put": {"value": [2]}}}}
        ]
    }))
    .unwrap();
    let (st, body) = send_http_tcp(data_addr, Method::POST, "/v2/tx", &[], cross_tx).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "cross_shard_tx_unsupported");
    assert_eq!(shard_a_hits.load(Ordering::SeqCst), 1);
    assert_eq!(shard_b_hits.load(Ordering::SeqCst), 1);
    assert_eq!(default_hits.load(Ordering::SeqCst), 1);

    handle.shutdown().await;
}

#[tokio::test]
async fn local_ipc_gateway_and_membus_cli_zero_tcp_end_to_end() {
    let (upstream_addr, hits) = spawn_mock_upstream("ipc-primary", Duration::ZERO).await;
    let mut cfg = single_node_cfg(upstream_addr);

    #[cfg(windows)]
    let socket_target = {
        let pipe = format!(
            r"\\.\pipe\membus-a2s-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        cfg.data_pipe = Some(pipe.clone());
        pipe
    };
    #[cfg(unix)]
    let (_tmp_dir, socket_target) = {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("membus-a2s.sock");
        cfg.data_uds = Some(path.clone());
        (dir, path.to_string_lossy().into_owned())
    };

    let handle = AbRouterServer::start(cfg).await.unwrap();

    // 1. Direct zero-TCP HTTP request over Named Pipe / UDS (PUT + GET + health).
    #[cfg(windows)]
    let (st_health, health_body) =
        send_http_pipe(&socket_target, Method::GET, "/v2/health", vec![]).await;
    #[cfg(unix)]
    let (st_health, health_body) = send_http_uds(
        std::path::Path::new(&socket_target),
        Method::GET,
        "/v2/health",
        vec![],
    )
    .await;
    assert_eq!(st_health, StatusCode::OK);
    assert_eq!(health_body["node_id"], "ipc-primary");

    #[cfg(windows)]
    let (st_put, put_body) = send_http_pipe(
        &socket_target,
        Method::PUT,
        "/v2/kv/demo/hot",
        br#"{"value_b64":"dmFs","expected":"Any","ack":"Flush"}"#.to_vec(),
    )
    .await;
    #[cfg(unix)]
    let (st_put, put_body) = send_http_uds(
        std::path::Path::new(&socket_target),
        Method::PUT,
        "/v2/kv/demo/hot",
        br#"{"value_b64":"dmFs","expected":"Any","ack":"Flush"}"#.to_vec(),
    )
    .await;
    assert_eq!(st_put, StatusCode::OK);
    assert_eq!(put_body["seq"], 8);

    // 2. membus-cli explicit --pipe / --uds flag (health).
    let cli_flag = if cfg!(windows) { "--pipe" } else { "--uds" };
    let target_clone = socket_target.clone();
    let cli_health = tokio::task::spawn_blocking(move || {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_membus-cli"));
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x08000000);
        }
        cmd.args([cli_flag, &target_clone, "health"])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(
        cli_health.status.success(),
        "membus-cli {cli_flag} health failed: {}",
        String::from_utf8_lossy(&cli_health.stdout)
    );
    let parsed_health: Value = serde_json::from_slice(&cli_health.stdout).unwrap();
    assert_eq!(parsed_health["ok"], true);
    assert_eq!(parsed_health["result"]["node_id"], "ipc-primary");

    // 3. membus-cli via MEMBUS_A2S_SOCKET env var (no --origin / --pipe / --uds flag).
    let target_clone = socket_target.clone();
    let cli_get = tokio::task::spawn_blocking(move || {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_membus-cli"));
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x08000000);
        }
        let mut child = cmd
            .env("MEMBUS_A2S_SOCKET", &target_clone)
            .args(["get"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(br#"{"point":{"namespace":"demo","key":"hot"}}"#)
            .unwrap();
        child.wait_with_output().unwrap()
    })
    .await
    .unwrap();
    assert!(
        cli_get.status.success(),
        "membus-cli MEMBUS_A2S_SOCKET get failed: {}",
        String::from_utf8_lossy(&cli_get.stdout)
    );
    let parsed_get: Value = serde_json::from_slice(&cli_get.stdout).unwrap();
    assert_eq!(parsed_get["ok"], true);
    assert_eq!(parsed_get["result"]["meta"]["version"], 7);
    assert!(hits.load(Ordering::SeqCst) >= 2);

    handle.shutdown().await;
}
