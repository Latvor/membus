use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::process::Command as StdCommand;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::body::to_bytes;
use axum::extract::Request as AxumRequest;
use axum::response::{IntoResponse, Response as AxumResponse};
use axum::Router as AxumRouter;
use bytes::Bytes;
use http_body_util::{BodyExt, Empty, Full};
use hyper::header::{AUTHORIZATION, CONTENT_TYPE};
use hyper::{HeaderMap, Method, Request, StatusCode};
use hyper_util::rt::TokioIo;
use membus::router::{
    parse_router_args, router_cli_exit_code, run_router_cli_until, validate_router_bind_security,
    validate_router_config, AbRouterServer, RouterCliCommand, RouterConfig, RouterHandle,
    RouterRuntime, ShadowQueueConfig, SlotEndpointConfig, SlotId, UpstreamClient,
};
use membus::{
    AclGrant, AuthConfig, Endpoint, MembusServer, ParityDigestMode, Permission, Principal,
    RocksDbStorage, ServerConfig, ServerHandle, SignalBroker, SignalConfig, SignalPublisher,
    SignalRing, SlotRole, StorageConfig, StorageEngine, TokenBinding,
};
use tempfile::TempDir;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Notify};
use tower::ServiceExt;

struct EphemeralSlot {
    _dir: TempDir,
    storage: Arc<RocksDbStorage>,
    http_addr: SocketAddr,
    http_handle: ServerHandle,
}

impl EphemeralSlot {
    async fn start(node_id: &str, initial_role: SlotRole, auth: AuthConfig) -> Self {
        Self::start_with_storage(
            node_id,
            initial_role,
            auth,
            StorageConfig {
                bg_sync_interval: None,
                ..StorageConfig::default()
            },
        )
        .await
    }

    async fn start_with_storage(
        node_id: &str,
        initial_role: SlotRole,
        auth: AuthConfig,
        config: StorageConfig,
    ) -> Self {
        Self::start_configured(node_id, initial_role, auth, config, ServerConfig::default()).await
    }

    async fn start_configured(
        node_id: &str,
        initial_role: SlotRole,
        auth: AuthConfig,
        config: StorageConfig,
        server_config: ServerConfig,
    ) -> Self {
        let dir = TempDir::new().expect("tempdir");
        let signal_cfg = SignalConfig::default();
        let ring = Arc::new(SignalRing::new(signal_cfg));
        let storage = Arc::new(
            RocksDbStorage::open(
                dir.path(),
                config,
                Arc::clone(&ring) as Arc<dyn SignalPublisher>,
            )
            .expect("open rocksdb"),
        );
        let broker = Arc::new(SignalBroker::new(
            Arc::clone(&storage) as Arc<dyn StorageEngine>,
            ring,
            signal_cfg,
        ));
        let cfg = ServerConfig {
            initial_slot_role: initial_role,
            node_id: Some(node_id.to_owned()),
            ..server_config
        };
        let server = MembusServer::new(Arc::clone(&storage) as Arc<dyn StorageEngine>, broker, cfg)
            .with_auth(auth);

        let http_handle = server
            .bind_http("127.0.0.1:0".parse::<SocketAddr>().unwrap())
            .await
            .expect("bind http");
        let Endpoint::Http(http_addr) = *http_handle.endpoint() else {
            panic!("expected http endpoint");
        };

        Self {
            _dir: dir,
            storage,
            http_addr,
            http_handle,
        }
    }

    async fn shutdown(self) {
        self.http_handle.shutdown().await;
    }
}

// Hyper sends 100 Continue when the handler polls its body, before parsing.
// Withhold the body to distinguish data admission from post-auth control admission.
async fn hold_http_admission(addr: SocketAddr, request: &str) -> TcpStream {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let headers = format!(
        "{request} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer tok-router-admin\r\nContent-Type: application/json\r\nContent-Length: 2\r\nExpect: 100-continue\r\n\r\n"
    );
    stream.write_all(headers.as_bytes()).await.unwrap();
    let mut reply = [0; 25];
    tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply, b"HTTP/1.1 100 Continue\r\n\r\n");
    stream
}

#[tokio::test]
async fn role_admission_is_independent_bounded_and_epoch_fenced() {
    let slot = EphemeralSlot::start_configured(
        "slot-a",
        SlotRole::Active,
        test_slot_auth(),
        StorageConfig::default(),
        ServerConfig {
            max_http_in_flight: 1,
            max_http_control_in_flight: 1,
            ..ServerConfig::default()
        },
    )
    .await;
    let addr = slot.http_addr;
    let data = hold_http_admission(addr, "PUT /v2/kv/orders/held").await;
    let (status, _, body) = http_json(
        addr,
        Method::GET,
        "/v2/kv/orders/check",
        Some("tok-client"),
        &[],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["detail"]["gate"], "http_requests");
    // An incomplete control body cannot reserve the sole post-auth permit.
    let control = hold_http_admission(addr, "POST /v2/admin/role").await;
    let role = |token, epoch| {
        http_json(
            addr,
            Method::POST,
            "/v2/admin/role",
            token,
            &[],
            Some(serde_json::json!({
                "expected_role":"active","expected_role_epoch":epoch,"new_role":"shadow"
            })),
        )
    };
    assert_eq!(role(None, 1).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(
        role(Some("tok-router-admin"), 2).await.0,
        StatusCode::CONFLICT
    );
    let mut endpoint = SlotEndpointConfig::new(format!("http://{addr}"));
    endpoint.inline_token = Some("tok-router-admin".to_owned());
    let client = UpstreamClient::new(SlotId::SlotA, &endpoint, 65536).unwrap();
    let next = client
        .transition_role(
            SlotRole::Active,
            1,
            SlotRole::Shadow,
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    assert_eq!((next.role, next.role_epoch), (SlotRole::Shadow, 2));
    drop((control, data));
    slot.shutdown().await;
}

#[tokio::test]
async fn role_disconnect_holds_admission_until_blocking_transition_finishes() {
    use std::sync::{mpsc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::oneshot;
    use tokio::time::timeout;

    // Pause a real write before it releases its role fence.
    struct PauseWrite {
        entered: Mutex<Option<oneshot::Sender<()>>>,
        release: Mutex<mpsc::Receiver<()>>,
    }
    impl SignalPublisher for PauseWrite {
        fn publish_ordered(&self, _: &[membus::SignalEvent]) {
            if let Some(entered) = self.entered.lock().unwrap().take() {
                entered.send(()).unwrap();
                let _ = self
                    .release
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(20));
            }
        }
    }
    let (entered, ready) = oneshot::channel();
    let (release, barrier) = mpsc::channel();
    let publisher = Arc::new(PauseWrite {
        entered: Mutex::new(Some(entered)),
        release: Mutex::new(barrier),
    });
    let dir = TempDir::new().unwrap();
    let storage: Arc<dyn StorageEngine> =
        Arc::new(RocksDbStorage::open(dir.path(), StorageConfig::default(), publisher).unwrap());
    let signals = SignalConfig::default();
    let broker = Arc::new(SignalBroker::new(
        storage.clone(),
        Arc::new(SignalRing::new(signals)),
        signals,
    ));
    let server = MembusServer::new(
        storage,
        broker,
        ServerConfig {
            max_http_control_in_flight: 1,
            ..ServerConfig::default()
        },
    )
    .with_auth(test_slot_auth());
    let bind = || server.bind_http("127.0.0.1:0".parse().unwrap());
    let probe = bind().await.unwrap();
    let disposable = bind().await.unwrap();
    let Endpoint::Http(addr) = *probe.endpoint() else {
        panic!("expected HTTP")
    };
    let Endpoint::Http(first) = *disposable.endpoint() else {
        panic!("expected HTTP")
    };
    let write = tokio::spawn(http_json(
        addr,
        Method::PUT,
        "/v2/kv/orders/hold",
        Some("tok-client"),
        &[],
        Some(serde_json::json!({"value_utf8":"held","ack":"Flush"})),
    ));
    let limit = Duration::from_secs(3);
    timeout(limit, ready).await.unwrap().unwrap();

    // Race identical calls. One waits in drain_until, the other proves the gate is full.
    let request = || async {
        let mut stream = TcpStream::connect(first).await.unwrap();
        let body = r#"{"expected_role":"active","expected_role_epoch":1,"new_role":"shadow","drain_timeout_ms":15000}"#;
        let raw = format!(
            "POST /v2/admin/role HTTP/1.1\r\nHost: {first}\r\nConnection: close\r\n\
             Authorization: Bearer tok-router-admin\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(raw.as_bytes()).await.unwrap();
        let mut reply = String::new();
        stream.read_to_string(&mut reply).await.unwrap();
        reply
    };
    let refusal = timeout(limit, async {
        tokio::select! {
            reply = request() => reply,
            reply = request() => reply,
        }
    })
    .await
    .unwrap();
    assert!(
        refusal.starts_with("HTTP/1.1 503") && refusal.contains("http_control"),
        "{refusal}"
    );
    // Both sockets have dropped. Drain their listener to prove no HTTP future is
    // still holding the permit, then probe the same context via its other listener.
    disposable.shutdown_with_timeout(limit).await.unwrap();
    let role = |token| {
        http_json(
            addr,
            Method::POST,
            "/v2/admin/role",
            token,
            &[],
            Some(
                serde_json::json!({"expected_role":"active","expected_role_epoch":1,"new_role":"shadow"}),
            ),
        )
    };
    assert_eq!(role(None).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(role(Some("tok-client")).await.0, StatusCode::UNAUTHORIZED);
    let mut endpoint = SlotEndpointConfig::new(format!("http://{addr}"));
    endpoint.inline_token = Some("tok-router-admin".to_owned());
    let client = UpstreamClient::new(SlotId::SlotA, &endpoint, 65536).unwrap();
    let err = client
        .transition_role(SlotRole::Active, 1, SlotRole::Shadow, limit)
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            membus::MembusError::Busy {
                retry_after_ms: 10,
                ..
            }
        ),
        "{err:?}"
    );
    assert_eq!(server.context().slot_role_state().role_epoch, 1);
    release.send(()).unwrap();
    assert_eq!(write.await.unwrap().0, StatusCode::OK);
    timeout(limit, async {
        loop {
            let (status, _, body) = role(Some("tok-router-admin")).await;
            if status == StatusCode::CONFLICT {
                break;
            }
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(body["detail"]["gate"], "http_control");
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let state = server.context().slot_role_state();
    assert_eq!((state.role, state.role_epoch), (SlotRole::Shadow, 2));
    probe.shutdown().await;
}

#[tokio::test]
async fn role_lost_reply_is_ambiguous_io() {
    use tokio::io::AsyncReadExt;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = SlotEndpointConfig::new(format!("http://{}", listener.local_addr().unwrap()));
    let client = UpstreamClient::new(SlotId::SlotA, &endpoint, 65536).unwrap();
    let drop_reply = async {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut bytes = Vec::new();
        while bytes.last() != Some(&b'}') {
            bytes.push(stream.read_u8().await.unwrap());
            assert!(bytes.len() < 4096);
        }
        assert!(bytes.starts_with(b"POST /v2/admin/role "));
    };
    let (result, ()) = tokio::join!(
        client.transition_role(
            SlotRole::Active,
            1,
            SlotRole::Shadow,
            Duration::from_secs(2)
        ),
        drop_reply
    );
    assert!(
        matches!(result, Err(membus::MembusError::Io(_))),
        "{result:?}"
    );
}

#[tokio::test]
async fn role_cutover_retries_only_admission_and_preserves_cas_epochs() {
    use std::sync::Mutex;
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Fault {
        Once,
        Always,
        Unknown,
        LostAfterCommit,
    }
    type Calls = Arc<Mutex<Vec<(SlotRole, u64, SlotRole)>>>;
    async fn proxy(
        addr: SocketAddr,
        fault: Fault,
    ) -> (SocketAddr, Calls, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local = listener.local_addr().unwrap();
        let calls: Calls = Arc::default();
        let trace = calls.clone();
        let app = AxumRouter::new().fallback(move |req: AxumRequest| {
            let trace = trace.clone();
            async move {
                if req.uri().path() != "/v2/admin/role" {
                    return forward_slot_request(addr, req).await;
                }
                let (parts, body) = req.into_parts();
                let bytes = to_bytes(body, 4096).await.unwrap();
                let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                let cas = (
                    serde_json::from_value(json["expected_role"].clone()).unwrap(),
                    json["expected_role_epoch"].as_u64().unwrap(),
                    serde_json::from_value(json["new_role"].clone()).unwrap(),
                );
                let first = {
                    let mut seen = trace.lock().unwrap();
                    let first = !seen.contains(&cas);
                    seen.push(cas);
                    first
                };
                if fault == Fault::LostAfterCommit {
                    let reply = forward_slot_request(
                        addr,
                        AxumRequest::from_parts(parts, axum::body::Body::from(bytes)),
                    )
                    .await;
                    assert_eq!(reply.status(), StatusCode::OK);
                    // Break the response stream after the resident has applied the CAS.
                    let broken = tokio_stream::once(Err::<Bytes, _>(std::io::Error::other(
                        "lost promotion reply",
                    )));
                    return AxumResponse::new(axum::body::Body::from_stream(broken));
                }
                if first || fault != Fault::Once {
                    let gate = if fault == Fault::Unknown {
                        "other"
                    } else {
                        "http_control"
                    };
                    return (
                        StatusCode::SERVICE_UNAVAILABLE,
                        axum::Json(serde_json::json!({
                            "error":"busy","detail":{"gate":gate,"retry_after_ms":1}
                        })),
                    )
                        .into_response();
                }
                forward_slot_request(
                    addr,
                    AxumRequest::from_parts(parts, axum::body::Body::from(bytes)),
                )
                .await
            }
        });
        let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (local, calls, task)
    }

    use SlotRole::{Active, Shadow};
    for (fault, attempts) in [
        (Fault::Once, 2),
        (Fault::Always, 3),
        (Fault::Unknown, 1),
        (Fault::LostAfterCommit, 1),
    ] {
        let a = EphemeralSlot::start("slot-a", Active, test_slot_auth()).await;
        let b = EphemeralSlot::start("slot-b", Shadow, test_slot_auth()).await;
        let (pa, ca, ta) = proxy(a.http_addr, Fault::Once).await;
        let (pb, cb, tb) = proxy(b.http_addr, fault).await;
        let runtime = parity_test_runtime(pa, pb).await;
        let request = AxumRequest::builder()
            .method(Method::POST)
            .uri("/admin/cutover")
            .body(axum::body::Body::from(r#"{"namespaces":["orders"]}"#))
            .unwrap();
        let response = membus::router::admin::build_admin_router(runtime)
            .oneshot(request)
            .await
            .unwrap();
        let mut expected = vec![(Active, 1, Shadow); 2];
        if matches!(fault, Fault::Once | Fault::LostAfterCommit) {
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(drain_test_role(&b).await["role_epoch"], 2);
        } else {
            assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
            expected.extend([(Shadow, 2, Active); 2]);
            let health = drain_test_role(&a).await;
            assert_eq!(health["slot_role"], "active");
            assert_eq!(health["role_epoch"], 3);
        }
        assert_eq!(*ca.lock().unwrap(), expected);
        assert_eq!(*cb.lock().unwrap(), vec![(Shadow, 1, Active); attempts]);
        ta.abort();
        tb.abort();
        a.shutdown().await;
        b.shutdown().await;
    }
}

fn test_slot_auth() -> AuthConfig {
    AuthConfig::enforced(vec![
        TokenBinding {
            token: "tok-client".to_owned(),
            principal: Principal {
                id: "client".to_owned(),
                grants: vec![AclGrant {
                    namespace_pattern: "*".to_owned(),
                    key_prefix: Vec::new(),
                    permissions: vec![Permission::Read, Permission::Write],
                }],
            },
        },
        TokenBinding {
            token: "tok-router-admin".to_owned(),
            principal: Principal {
                id: "ab-router-control".to_owned(),
                grants: vec![AclGrant {
                    namespace_pattern: "*".to_owned(),
                    key_prefix: Vec::new(),
                    permissions: vec![Permission::Admin],
                }],
            },
        },
    ])
}

async fn connect_loopback(addr: SocketAddr) -> TcpStream {
    for attempt in 0..5 {
        match TcpStream::connect(addr).await {
            Ok(stream) => return stream,
            Err(err) if err.kind() == std::io::ErrorKind::AddrInUse && attempt < 4 => {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            Err(err) => panic!("connect: {err:?}"),
        }
    }
    unreachable!()
}

pub(super) async fn http_json(
    addr: SocketAddr,
    method: Method,
    path: &str,
    bearer: Option<&str>,
    extra_headers: &[(&str, &str)],
    body: Option<serde_json::Value>,
) -> (StatusCode, HeaderMap, serde_json::Value) {
    let stream = connect_loopback(addr).await;
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
        .await
        .expect("http1 handshake");
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header("host", addr.to_string());
    if let Some(tok) = bearer {
        builder = builder.header(AUTHORIZATION, format!("Bearer {tok}"));
    }
    for (k, v) in extra_headers {
        builder = builder.header(*k, *v);
    }
    let req = if let Some(json) = body {
        builder
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(json.to_string())).boxed())
            .expect("req")
    } else {
        builder
            .body(
                Empty::<Bytes>::new()
                    .map_err(|never| match never {})
                    .boxed(),
            )
            .expect("req")
    };

    let resp = sender.send_request(req).await.expect("send");
    let status = resp.status();
    let headers = resp.headers().clone();
    let raw = resp.into_body().collect().await.expect("body").to_bytes();
    let parsed = if raw.is_empty() {
        serde_json::Value::Null
    } else {
        serde_json::from_slice(&raw).unwrap_or_else(|_| {
            serde_json::Value::String(String::from_utf8_lossy(&raw).into_owned())
        })
    };
    (status, headers, parsed)
}

async fn wait_for_status(
    admin_addr: SocketAddr,
    admin_tok: &str,
    predicate: impl Fn(&serde_json::Value) -> bool,
) -> serde_json::Value {
    for _ in 0..80 {
        let (st, _, status) = http_json(
            admin_addr,
            Method::GET,
            "/admin/status",
            Some(admin_tok),
            &[],
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        if predicate(&status) {
            return status;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let (_, _, last) = http_json(
        admin_addr,
        Method::GET,
        "/admin/status",
        Some(admin_tok),
        &[],
        None,
    )
    .await;
    panic!("timed out waiting for router status predicate; last status: {last}");
}

#[test]
fn cli_help_config_validation_and_fail_closed_ipv4_ipv6_bind_guard() {
    for flag in ["--help", "-h", "help"] {
        let parsed = parse_router_args([flag]).expect("help should parse");
        assert!(matches!(parsed, RouterCliCommand::Help(_)));
    }

    // Verify compiled binary exits 0 and writes usage to stdout on --help.
    let bin = env!("CARGO_BIN_EXE_membus-ab-router");
    let mut command = StdCommand::new(bin);
    #[cfg(windows)]
    std::os::windows::process::CommandExt::creation_flags(&mut command, 0x08000000);
    let out = command
        .arg("--help")
        .output()
        .expect("run membus-ab-router --help");
    assert!(out.status.success(), "expected exit 0 on --help");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("--data-listen"));
    assert!(stdout.contains("--admin-listen"));
    assert!(stdout.contains("--allow-insecure-non-loopback"));

    // Fail-closed non-loopback IPv4 & IPv6 listeners without auth.
    for non_loopback in [
        IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    ] {
        let cfg_data = RouterConfig {
            data_listen: SocketAddr::new(non_loopback, 8080),
            ..RouterConfig::default()
        };
        assert!(validate_router_bind_security(&cfg_data).is_err());

        let mut cfg_admin = RouterConfig {
            admin_listen: SocketAddr::new(non_loopback, 8081),
            ..RouterConfig::default()
        };
        assert!(validate_router_bind_security(&cfg_admin).is_err());

        // Non-loopback admin listener without token MUST stay refused even with overrides.
        cfg_admin.allow_insecure_non_loopback = true;
        cfg_admin.allow_insecure_admin_non_loopback = true;
        assert!(validate_router_bind_security(&cfg_admin).is_err());

        // With admin token + per-listener admin override, non-loopback admin validates.
        cfg_admin.admin_inline_token = Some("tok-adm".to_owned());
        assert!(validate_router_bind_security(&cfg_admin).is_ok());
    }

    // Succeeds on IPv6 [::] when auth tokens AND TLS-termination assertion are configured.
    let mut cfg_authed = RouterConfig {
        data_listen: SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 8080),
        admin_listen: SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 8081),
        admin_inline_token: Some("tok-adm".to_owned()),
        tls_terminated_by_proxy: true,
        ..RouterConfig::default()
    };
    cfg_authed.slot_a.inline_token = Some("tok-a".to_owned());
    cfg_authed.slot_b.inline_token = Some("tok-b".to_owned());
    assert!(validate_router_bind_security(&cfg_authed).is_ok());

    // Config validation rejects zero timeouts, identical slot URLs, and query/fragment base URLs.
    let bad_timeout = RouterConfig {
        primary_timeout_ms: 0,
        ..RouterConfig::default()
    };
    assert!(validate_router_config(&bad_timeout).is_err());

    let bad_catchup = RouterConfig {
        shadow: ShadowQueueConfig {
            catchup_interval_ms: 0,
            ..ShadowQueueConfig::default()
        },
        ..RouterConfig::default()
    };
    assert!(validate_router_config(&bad_catchup).is_err());

    let identical_slots = RouterConfig {
        slot_a: SlotEndpointConfig::new("http://127.0.0.1:18080/"),
        slot_b: SlotEndpointConfig::new("http://127.0.0.1:18080"),
        ..RouterConfig::default()
    };
    assert!(validate_router_config(&identical_slots).is_err());

    let query_url = RouterConfig {
        slot_a: SlotEndpointConfig::new("http://127.0.0.1:18080?foo=1"),
        ..RouterConfig::default()
    };
    assert!(validate_router_config(&query_url).is_err());
}

#[tokio::test]
async fn selected_writes_router_forwards_only_caller_authority() {
    let policy = AuthConfig::selected_writes(["orders".into()], test_slot_auth().tokens).unwrap();
    let a = EphemeralSlot::start("slot-a", SlotRole::Active, policy.clone()).await;
    let b = EphemeralSlot::start("slot-b", SlotRole::Shadow, policy).await;
    let router = start_router(a.http_addr, b.http_addr, "adm-selected").await;
    for (path, token, expected) in [
        ("/v2/kv/orders/key", None, StatusCode::UNAUTHORIZED),
        (
            "/v2/kv/orders/key",
            Some("unknown"),
            StatusCode::UNAUTHORIZED,
        ),
        ("/v2/kv/orders-public/key", None, StatusCode::OK),
        ("/v2/kv/orders/key", Some("tok-client"), StatusCode::OK),
    ] {
        let (status, _, _) = http_json(
            router.data_addr(),
            Method::PUT,
            path,
            token,
            &[],
            Some(serde_json::json!({"value_utf8":"item"})),
        )
        .await;
        assert_eq!(status, expected, "{path}");
        if expected == StatusCode::UNAUTHORIZED {
            for slot in [&a, &b] {
                assert!(slot.storage.get("orders", b"key").unwrap().is_none());
            }
        }
    }
    router.shutdown().await;
    a.shutdown().await;
    b.shutdown().await;
}

#[tokio::test]
async fn ab_router_auth_isolation_control_plane_blocking_updates_acl_and_limits() {
    let slot_a = EphemeralSlot::start("slot-a", SlotRole::Active, test_slot_auth()).await;
    let slot_b = EphemeralSlot::start("slot-b", SlotRole::Shadow, test_slot_auth()).await;

    let mut cfg = RouterConfig {
        data_listen: "127.0.0.1:0".parse().unwrap(),
        admin_listen: "127.0.0.1:0".parse().unwrap(),
        slot_a: SlotEndpointConfig::new(format!("http://{}", slot_a.http_addr)),
        slot_b: SlotEndpointConfig::new(format!("http://{}", slot_b.http_addr)),
        initial_primary: SlotId::SlotA,
        shadow_enabled: true,
        admin_inline_token: Some("adm-sec".to_owned()),
        max_body_bytes: 2048,
        ..RouterConfig::default()
    };
    cfg.slot_a.inline_token = Some("tok-router-admin".to_owned());
    cfg.slot_b.inline_token = Some("tok-router-admin".to_owned());

    let router = AbRouterServer::start(cfg).await.expect("start router");

    // 1. Unauthenticated data-plane request MUST return 401 (router NEVER injects admin token!).
    let (st, _, _) = http_json(
        router.data_addr(),
        Method::PUT,
        "/v2/kv/orders/unauth",
        None,
        &[],
        Some(serde_json::json!({ "value_utf8": "should-not-commit" })),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert!(slot_a.storage.get("orders", b"unauth").unwrap().is_none());

    // 2. Control-plane paths MUST be blocked with 403 Forbidden on the :8080 data surface,
    //    and traversal/obfuscated variants MUST be blocked with 400 or 403!
    for (method, path) in [
        (Method::POST, "/v2/admin/role"),
        (Method::POST, "/v2/checkpoint"),
        (Method::POST, "/v2/updates"),
        (Method::POST, "/v2/replication/apply"),
        (Method::POST, "/V2/admin/role"),
        (Method::POST, "/v2/%61dmin/role"),
    ] {
        let (st, _, body) = http_json(
            router.data_addr(),
            method,
            path,
            Some("tok-client"),
            &[],
            None,
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "expected 403 on {path}: {body}");
        assert_eq!(body["error"], "forbidden_control_plane_path");
    }

    for bad_path in [
        "/v2/./admin/role",
        "//v2/updates",
        "/v2/kv/orders%2Fother/key",
        "/v2/kv/orders/a%2F..%2Fb",
        "/v2/kv/orders/a%2f%2E",
        "/v2/kv/orders/%2Fb",
        "/v2/kv/orders/a%2F",
        "/v2/kv/orders/a%2F%2Fb",
        "/v2/kv/orders/a%2F/b",
        "/v2/kv/orders/a%2F%5Cb",
        "/v2/kv/orders/a%2F%00b",
        "/v2/kv/orders/a%2F%7Fb",
        "/v2/kv/orders/a%2F%FF",
        "/v2/kv/orders/a%2F%ZZ",
        "/v2/scan/orders/a%2Fb",
        "/v2/index/graph/owner/orders/a%2Fb",
    ] {
        let (st, _, body) = http_json(
            router.data_addr(),
            Method::GET,
            bad_path,
            Some("tok-client"),
            &[],
            None,
        )
        .await;
        assert_eq!(
            st,
            StatusCode::BAD_REQUEST,
            "expected 400 on {bad_path}: {body}"
        );
        assert_eq!(body["error"], "invalid_argument");
    }

    // 3. Direct GET /v2/updates ACL + limit=0 validation on Slot A.
    let (st, _, _) = http_json(
        slot_a.http_addr,
        Method::GET,
        "/v2/updates?since_seq=0&limit=10",
        Some("tok-client"),
        &[],
        None,
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    let (st, _, bad_limit) = http_json(
        slot_a.http_addr,
        Method::GET,
        "/v2/updates?since_seq=0&limit=0",
        Some("tok-router-admin"),
        &[],
        None,
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(bad_limit["error"], "invalid_argument");

    // 4. WebSocket upgrades fail fast with 501 Not Implemented; signal streams are relayed
    // (see the signal stream relay tests).
    for stream_path in ["/v2/ws"] {
        let (st, _, body) = http_json(
            router.data_addr(),
            Method::GET,
            stream_path,
            Some("tok-client"),
            &[],
            None,
        )
        .await;
        assert_eq!(
            st,
            StatusCode::NOT_IMPLEMENTED,
            "path={stream_path}: {body}"
        );
    }

    // 5. Uppercase X-Membus-Route-Origin triggers 409 echo_loop_rejected; duplicate triggers 400.
    let (st, hdrs, echo_upper) = http_json(
        router.data_addr(),
        Method::PUT,
        "/v2/kv/orders/upper-echo",
        Some("tok-client"),
        &[("X-Membus-Route-Origin", "ROUTER:slot-a")],
        Some(serde_json::json!({ "value_utf8": "blocked" })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);
    assert_eq!(echo_upper["error"], "echo_loop_rejected");
    assert_eq!(hdrs.get("x-membus-echo-loop").unwrap(), "rejected");

    let (st, _, dup_err) = http_json(
        router.data_addr(),
        Method::PUT,
        "/v2/kv/orders/dup-origin",
        Some("tok-client"),
        &[
            ("X-Membus-Route-Origin", "client-a"),
            ("X-Membus-Route-Origin", "client-b"),
        ],
        Some(serde_json::json!({ "value_utf8": "blocked" })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(dup_err["error"], "invalid_argument");

    // 6. Oversized body (> 2048 bytes) rejected with 413 Payload Too Large.
    let oversized = "x".repeat(4096);
    let (st, _, body_err) = http_json(
        router.data_addr(),
        Method::PUT,
        "/v2/kv/orders/huge",
        Some("tok-client"),
        &[],
        Some(serde_json::json!({ "value_utf8": oversized })),
    )
    .await;
    assert_eq!(st, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(body_err["error"], "frame_too_large");

    router.shutdown().await;
    slot_a.shutdown().await;
    slot_b.shutdown().await;
}

#[tokio::test]
async fn encoded_slashes_preserve_key_identity_on_both_slots() {
    let a = EphemeralSlot::start("slot-a", SlotRole::Active, test_slot_auth()).await;
    let b = EphemeralSlot::start("slot-b", SlotRole::Shadow, test_slot_auth()).await;
    let router = start_router(a.http_addr, b.http_addr, "adm-keys").await;
    let addr = router.data_addr();
    let auth = Some("tok-client");
    let value = serde_json::json!({"value_utf8": "item", "ack": "Flush"});
    for path in [
        "/v2/index/graph/owner/orders%2Fx/k",
        "/v2/index/graph/owner/orders/a%2F%2e%2E%2Fb",
        "/v2/index/graph/owner/orders/a%2F%00b",
    ] {
        let (status, _, body) =
            http_json(addr, Method::PUT, path, auth, &[], Some(value.clone())).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{path}: {body}");
        assert_eq!(body["error"], "invalid_argument");
    }

    for (i, (path, key)) in [
        ("/v2/kv/orders/Dir%2Ffile.txt/sub%2fk", "Dir/file.txt/sub/k"),
        (
            "/v2/index/graph/owner/orders/records%2FItem",
            "records/Item",
        ),
        (
            "/v2/kv/orders/Dir%252Ffile.txt/sub/k",
            "Dir%2Ffile.txt/sub/k",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let (status, _, body) =
            http_json(addr, Method::PUT, path, auth, &[], Some(value.clone())).await;
        assert_eq!(status, StatusCode::OK, "{path}: {body}");
        wait_for_status(router.admin_addr(), "adm-keys", |s| {
            s["shadow_applied_total"].as_u64().unwrap_or(0) > i as u64
        })
        .await;
        for slot in [&a, &b] {
            let rec = slot.storage.get("orders", key.as_bytes()).unwrap().unwrap();
            assert_eq!(rec.value, b"item");
        }
    }
    for path in [
        "/v2/kv/orders/Dir%2ffile.txt%2Fsub%2Fk?check=1",
        "/v2/kv/orders/Dir/file.txt/sub/k",
    ] {
        let (status, _, body) = http_json(addr, Method::GET, path, auth, &[], None).await;
        assert_eq!(status, StatusCode::OK, "{path}: {body}");
        assert_eq!(body["key"], serde_json::json!(b"Dir/file.txt/sub/k"));
    }
    let (status, _, body) = http_json(
        addr,
        Method::POST,
        "/v2/kv/orders/Dir%2Ffile.txt/sub%2Fk",
        auth,
        &[],
        Some(serde_json::json!({"op": "swap", "value_utf8": "updated", "ack": "Flush"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    wait_for_status(router.admin_addr(), "adm-keys", |s| {
        s["shadow_applied_total"] == 4
    })
    .await;
    for slot in [&a, &b] {
        let rec = slot
            .storage
            .get("orders", b"Dir/file.txt/sub/k")
            .unwrap()
            .unwrap();
        assert_eq!(rec.value, b"updated");
    }

    let (status, _, body) = http_json(
        addr,
        Method::DELETE,
        "/v2/kv/orders/Dir%2Ffile.txt/sub%2Fk",
        auth,
        &[],
        Some(serde_json::json!({"ack":"Flush"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    wait_for_status(router.admin_addr(), "adm-keys", |s| {
        s["shadow_applied_total"] == 5
    })
    .await;
    for slot in [&a, &b] {
        assert!(slot
            .storage
            .get("orders", b"Dir/file.txt/sub/k")
            .unwrap()
            .is_none());
        assert!(slot
            .storage
            .get("orders", b"Dir%2Ffile.txt/sub/k")
            .unwrap()
            .is_some());
    }
    router.shutdown().await;
    a.shutdown().await;
    b.shutdown().await;
}

#[tokio::test]
async fn ab_router_bounded_queue_shedding_returns_dropped_and_never_fails_primary() {
    let slot_a = EphemeralSlot::start("slot-a", SlotRole::Active, test_slot_auth()).await;

    // Slow mock shadow endpoint holding /v2/replication/apply for 350ms so max_ops=1 saturates.
    let slow_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind slow");
    let slow_addr = slow_listener.local_addr().expect("addr");
    let slow_app = AxumRouter::new().fallback(|_req: AxumRequest| async {
        tokio::time::sleep(Duration::from_millis(350)).await;
        StatusCode::SERVICE_UNAVAILABLE
    });
    let slow_task = tokio::spawn(async move {
        let _ = axum::serve(slow_listener, slow_app).await;
    });

    let mut cfg = RouterConfig {
        data_listen: "127.0.0.1:0".parse().unwrap(),
        admin_listen: "127.0.0.1:0".parse().unwrap(),
        slot_a: SlotEndpointConfig::new(format!("http://{}", slot_a.http_addr)),
        slot_b: SlotEndpointConfig::new(format!("http://{slow_addr}")),
        initial_primary: SlotId::SlotA,
        shadow_enabled: true,
        admin_inline_token: Some("adm-shed".to_owned()),
        shadow: ShadowQueueConfig {
            max_ops: 1,
            max_bytes: 1024 * 1024,
            timeout_ms: 400,
            catchup_interval_ms: 60_000,
            max_backoff_ms: 500,
        },
        ..RouterConfig::default()
    };
    cfg.slot_a.inline_token = Some("tok-router-admin".to_owned());
    cfg.slot_b.inline_token = Some("tok-router-admin".to_owned());

    let router = AbRouterServer::start(cfg).await.expect("start ab-router");

    let mut saw_dropped = false;
    for i in 0..6 {
        let (st, hdrs, body) = http_json(
            router.data_addr(),
            Method::PUT,
            &format!("/v2/kv/orders/burst-{i}"),
            Some("tok-client"),
            &[],
            Some(serde_json::json!({ "value_utf8": format!("val-{i}"), "ack": "Flush" })),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "primary write {i} failed: {body}");
        assert_eq!(hdrs.get("x-route-primary").unwrap(), "slot-a");
        if hdrs
            .get("x-route-shadow-sync")
            .and_then(|v| v.to_str().ok())
            == Some("dropped")
        {
            saw_dropped = true;
        }
    }
    assert!(
        saw_dropped,
        "expected bounded queue (max_ops=1) to emit X-Route-Shadow-Sync: dropped under burst"
    );

    let status = wait_for_status(router.admin_addr(), "adm-shed", |s| {
        s["parity_dirty"] == true && s["shadow_dropped_total"].as_u64().unwrap_or(0) >= 1
    })
    .await;
    assert_eq!(status["parity_dirty"], true);

    let (st, _, cutover_err) = http_json(
        router.admin_addr(),
        Method::POST,
        "/admin/cutover",
        Some("adm-shed"),
        &[],
        Some(serde_json::json!({ "namespaces": ["orders"] })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);
    assert_eq!(cutover_err["error"], "parity_dirty");

    router.shutdown().await;
    slow_task.abort();
    slot_a.shutdown().await;
}

#[tokio::test]
async fn ab_router_idempotent_replay_does_not_resurrect_older_value_on_shadow() {
    let slot_a = EphemeralSlot::start("slot-a", SlotRole::Active, test_slot_auth()).await;
    let slot_b = EphemeralSlot::start("slot-b", SlotRole::Shadow, test_slot_auth()).await;

    let mut cfg = RouterConfig {
        data_listen: "127.0.0.1:0".parse().unwrap(),
        admin_listen: "127.0.0.1:0".parse().unwrap(),
        slot_a: SlotEndpointConfig::new(format!("http://{}", slot_a.http_addr)),
        slot_b: SlotEndpointConfig::new(format!("http://{}", slot_b.http_addr)),
        initial_primary: SlotId::SlotA,
        shadow_enabled: true,
        admin_inline_token: Some("adm-idem".to_owned()),
        ..RouterConfig::default()
    };
    cfg.slot_a.inline_token = Some("tok-router-admin".to_owned());
    cfg.slot_b.inline_token = Some("tok-router-admin".to_owned());

    let router = AbRouterServer::start(cfg).await.expect("start router");

    // 1. Write v1 with idem-k1.
    let (st, _, _) = http_json(
        router.data_addr(),
        Method::PUT,
        "/v2/kv/orders/item",
        Some("tok-client"),
        &[("X-Membus-Idempotency-Key", "idem-k1")],
        Some(serde_json::json!({ "value_utf8": "old-value", "ack": "Flush" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    wait_for_status(router.admin_addr(), "adm-idem", |s| {
        s["shadow_applied_total"].as_u64().unwrap_or(0) >= 1 && s["shadow_queue_depth"] == 0
    })
    .await;

    // 2. Write newer v2 with idem-k2.
    let (st, _, _) = http_json(
        router.data_addr(),
        Method::PUT,
        "/v2/kv/orders/item",
        Some("tok-client"),
        &[("X-Membus-Idempotency-Key", "idem-k2")],
        Some(serde_json::json!({ "value_utf8": "newer-value", "ack": "Flush" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let applied_before_replay = wait_for_status(router.admin_addr(), "adm-idem", |s| {
        s["shadow_applied_total"].as_u64().unwrap_or(0) >= 2 && s["shadow_queue_depth"] == 0
    })
    .await["shadow_applied_total"]
        .as_u64()
        .unwrap();

    // 3. Replay older idem-k1 (old-value). Primary replays idempotently; router MUST NOT enqueue to Shadow!
    let (st, hdrs, _) = http_json(
        router.data_addr(),
        Method::PUT,
        "/v2/kv/orders/item",
        Some("tok-client"),
        &[("X-Membus-Idempotency-Key", "idem-k1")],
        Some(serde_json::json!({ "value_utf8": "old-value", "ack": "Flush" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(hdrs.get("x-membus-idempotent-replay").unwrap(), "true");

    tokio::time::sleep(Duration::from_millis(80)).await;
    let status_after = wait_for_status(router.admin_addr(), "adm-idem", |s| {
        s["shadow_queue_depth"] == 0
    })
    .await;
    assert_eq!(
        status_after["shadow_applied_total"].as_u64().unwrap(),
        applied_before_replay,
        "idempotent replay must not trigger extra shadow apply"
    );

    let rec_b = slot_b
        .storage
        .get("orders", b"item")
        .unwrap()
        .expect("record on slot_b");
    assert_eq!(rec_b.value, b"newer-value");

    router.shutdown().await;
    slot_a.shutdown().await;
    slot_b.shutdown().await;
}

async fn forward_slot_request(addr: SocketAddr, req: AxumRequest) -> AxumResponse {
    let method = req.method().clone();
    let pq = req
        .uri()
        .path_and_query()
        .map(|p| p.as_str().to_owned())
        .unwrap_or_else(|| "/".to_owned());
    let headers = req.headers().clone();
    let body = to_bytes(req.into_body(), 1024 * 1024)
        .await
        .unwrap_or_default();

    let stream = TcpStream::connect(addr).await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let mut b = Request::builder()
        .method(method)
        .uri(pq)
        .header("host", addr.to_string());
    for (k, v) in &headers {
        if k != "host" && k != "content-length" {
            b = b.header(k, v);
        }
    }
    let resp = sender
        .send_request(b.body(Full::new(body)).unwrap())
        .await
        .unwrap();
    let st = resp.status();
    let headers = resp.headers().clone();
    let resp_bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let mut reply = AxumResponse::builder()
        .status(st)
        .header(CONTENT_TYPE, "application/json")
        .body(axum::body::Body::from(resp_bytes))
        .unwrap();
    for name in ["x-membus-commit-ts-ms", "x-membus-idempotent-replay"] {
        if let Some(value) = headers.get(name) {
            reply.headers_mut().insert(name, value.clone());
        }
    }
    reply
}

#[derive(Default)]
struct RequestGate {
    entered: Notify,
    release: Notify,
}

impl RequestGate {
    async fn pause(&self) {
        self.entered.notify_one();
        self.release.notified().await;
    }

    async fn wait_until_entered(&self) {
        tokio::time::timeout(Duration::from_secs(5), self.entered.notified())
            .await
            .expect("request reached the gate");
    }
}

#[tokio::test]
async fn downstream_close_reuses_primary_connections_across_scan_bursts() {
    use axum::extract::ConnectInfo;
    use std::collections::HashSet;
    use tokio::task::JoinSet;

    async fn echo_peer(ConnectInfo(peer): ConnectInfo<SocketAddr>, body: Bytes) -> String {
        assert!(!body.is_empty());
        peer.to_string()
    }
    async fn scan(router: AxumRouter) -> SocketAddr {
        let request = AxumRequest::post("/v2/scan/prefix")
            .header("connection", "close")
            .header(CONTENT_TYPE, "application/json")
            .body(axum::body::Body::from(
                r#"{"namespace":"n","prefix_utf8":""}"#,
            ))
            .unwrap();
        let response = router.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), 128).await.unwrap();
        std::str::from_utf8(&body).unwrap().parse().unwrap()
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = SlotEndpointConfig::new(format!("http://{}", listener.local_addr().unwrap()));
    let server = tokio::spawn(async move {
        let app = AxumRouter::new().route("/v2/scan/prefix", axum::routing::post(echo_peer));
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });
    let cfg = RouterConfig::default();
    let client = |slot| Arc::new(UpstreamClient::new(slot, &endpoint, cfg.max_body_bytes).unwrap());
    let runtime =
        RouterRuntime::new(client(SlotId::SlotA), client(SlotId::SlotB), &cfg, None).unwrap();
    let router = membus::router::proxy::build_data_router(Arc::new(runtime), cfg.max_body_bytes);

    // Each request represents a separate client. Only the upstream TCP peers should persist.
    let first = scan(router.clone()).await;
    assert_eq!(scan(router.clone()).await, first);
    let mut peers = HashSet::from([first]);
    const WIDTH: usize = 90;
    for _ in 0..3 {
        let mut burst = JoinSet::new();
        for _ in 0..WIDTH {
            burst.spawn(scan(router.clone()));
        }
        while let Some(peer) = burst.join_next().await {
            peers.insert(peer.unwrap());
        }
    }
    server.abort();
    assert!(
        peers.len() <= WIDTH,
        "opened {} upstream sockets",
        peers.len()
    );
}

const PARITY_TEST_BODY_LIMIT: usize = 64 * 1024;

async fn parity_test_runtime(primary: SocketAddr, shadow: SocketAddr) -> Arc<RouterRuntime> {
    let cfg = RouterConfig {
        max_body_bytes: PARITY_TEST_BODY_LIMIT,
        shadow: ShadowQueueConfig {
            catchup_interval_ms: 60_000,
            ..ShadowQueueConfig::default()
        },
        ..RouterConfig::default()
    };
    let upstream = |slot, addr| {
        let mut endpoint = SlotEndpointConfig::new(format!("http://{addr}"));
        endpoint.inline_token = Some("tok-router-admin".to_owned());
        Arc::new(UpstreamClient::new(slot, &endpoint, cfg.max_body_bytes).unwrap())
    };
    let runtime = Arc::new(
        RouterRuntime::new(
            upstream(SlotId::SlotA, primary),
            upstream(SlotId::SlotB, shadow),
            &cfg,
            None,
        )
        .unwrap(),
    );
    runtime.reconcile_startup_slots(false).await.unwrap();
    runtime
}

async fn parity_test_put(runtime: Arc<RouterRuntime>, key: &str) -> AxumResponse {
    let req = AxumRequest::builder()
        .method(Method::PUT)
        .uri(format!("/v2/kv/orders/{key}"))
        .header(AUTHORIZATION, "Bearer tok-client")
        .header(CONTENT_TYPE, "application/json")
        .header("x-membus-idempotency-key", key)
        .body(axum::body::Body::from(
            r#"{"value_utf8":"committed","ack":"Flush"}"#,
        ))
        .unwrap();
    membus::router::proxy::build_data_router(runtime, PARITY_TEST_BODY_LIMIT)
        .oneshot(req)
        .await
        .unwrap()
}

async fn mirror_later_write(runtime: &Arc<RouterRuntime>, slot: &EphemeralSlot) -> u64 {
    assert_eq!(
        parity_test_put(Arc::clone(runtime), "later").await.status(),
        StatusCode::OK
    );
    let seq = slot
        .storage
        .get("orders", b"later")
        .unwrap()
        .unwrap()
        .meta
        .version;
    assert!(
        runtime
            .wait_shadow_queue_drain(Duration::from_secs(5))
            .await
    );
    assert_eq!(runtime.metrics_snapshot().last_shadowed_seq, seq);
    seq
}

#[tokio::test]
async fn lost_primary_response_and_idempotent_retry_rewind_shadow_catchup() {
    let primary = EphemeralSlot::start("slot-a", SlotRole::Active, test_slot_auth()).await;
    let shadow = EphemeralSlot::start("slot-b", SlotRole::Shadow, test_slot_auth()).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let primary_addr = primary.http_addr;
    let response_gate = Arc::new(RequestGate::default());
    let first = Arc::new(AtomicBool::new(true));
    let proxy = AxumRouter::new().fallback({
        let gate = Arc::clone(&response_gate);
        move |req: AxumRequest| {
            let gate = Arc::clone(&gate);
            let lose_response =
                req.uri().path() == "/v2/kv/orders/lost" && first.swap(false, Ordering::AcqRel);
            async move {
                let response = forward_slot_request(primary_addr, req).await;
                if lose_response {
                    assert_eq!(response.status(), StatusCode::OK);
                    gate.pause().await;
                    return vec![b'x'; PARITY_TEST_BODY_LIMIT + 1].into_response();
                }
                response
            }
        }
    });
    let proxy_task = tokio::spawn(async move { axum::serve(listener, proxy).await.unwrap() });
    let runtime = parity_test_runtime(addr, shadow.http_addr).await;
    let (shutdown, rx) = watch::channel(false);
    let worker = membus::router::shadow_queue::spawn_shadow_worker(Arc::clone(&runtime), rx);

    let lost = tokio::spawn(parity_test_put(Arc::clone(&runtime), "lost"));
    response_gate.wait_until_entered().await;
    let seq = primary
        .storage
        .get("orders", b"lost")
        .unwrap()
        .unwrap()
        .meta
        .version;
    assert!(mirror_later_write(&runtime, &primary).await > seq);
    response_gate.release.notify_one();
    assert_eq!(lost.await.unwrap().status(), StatusCode::BAD_GATEWAY);
    assert!(runtime.is_parity_dirty());
    assert!(shadow.storage.get("orders", b"lost").unwrap().is_none());

    let report = runtime
        .run_catchup(&["orders".to_owned()], ParityDigestMode::Full, None)
        .await
        .unwrap();
    assert!(report.parity_verified && !report.parity_dirty, "{report:?}");
    assert_eq!(
        shadow
            .storage
            .get("orders", b"lost")
            .unwrap()
            .unwrap()
            .value,
        b"committed"
    );

    let retry = parity_test_put(Arc::clone(&runtime), "lost").await;
    assert_eq!(retry.status(), StatusCode::OK);
    assert_eq!(retry.headers()["x-membus-idempotent-replay"], "true");
    assert_eq!(retry.headers()["x-route-shadow-sync"], "deferred");
    assert!(runtime.is_parity_dirty());
    let report = runtime
        .run_catchup(&["orders".to_owned()], ParityDigestMode::Full, None)
        .await
        .unwrap();
    assert!(
        report.replayed_entries >= 2 && report.parity_verified && !report.parity_dirty,
        "{report:?}"
    );

    shutdown.send(true).unwrap();
    worker.await.unwrap();
    proxy_task.abort();
    primary.shutdown().await;
    shadow.shutdown().await;
}

#[tokio::test]
async fn catchup_rewinds_for_delayed_write_queued_during_health_probe() {
    let primary = EphemeralSlot::start("slot-a", SlotRole::Active, test_slot_auth()).await;
    let shadow = EphemeralSlot::start("slot-b", SlotRole::Shadow, test_slot_auth()).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let primary_addr = primary.http_addr;
    let health_armed = Arc::new(AtomicBool::new(false));
    let health_gate = Arc::new(RequestGate::default());
    let write_gate = Arc::new(RequestGate::default());
    let proxy = AxumRouter::new().fallback({
        let armed = Arc::clone(&health_armed);
        let health = Arc::clone(&health_gate);
        let write = Arc::clone(&write_gate);
        move |req: AxumRequest| {
            let health = Arc::clone(&health);
            let write = Arc::clone(&write);
            let block_health =
                req.uri().path() == "/v2/health" && armed.swap(false, Ordering::AcqRel);
            let block_write = req.uri().path() == "/v2/kv/orders/delayed";
            async move {
                let response = forward_slot_request(primary_addr, req).await;
                if block_health {
                    health.pause().await;
                }
                if block_write {
                    assert_eq!(response.status(), StatusCode::OK);
                    write.pause().await;
                }
                response
            }
        }
    });
    let proxy_task = tokio::spawn(async move { axum::serve(listener, proxy).await.unwrap() });
    let runtime = parity_test_runtime(addr, shadow.http_addr).await;
    let (shutdown, rx) = watch::channel(false);
    let worker = membus::router::shadow_queue::spawn_shadow_worker(Arc::clone(&runtime), rx);

    let delayed = tokio::spawn(parity_test_put(Arc::clone(&runtime), "delayed"));
    write_gate.wait_until_entered().await;
    let seq = primary
        .storage
        .get("orders", b"delayed")
        .unwrap()
        .unwrap()
        .meta
        .version;
    assert!(mirror_later_write(&runtime, &primary).await > seq);
    shutdown.send(true).unwrap();
    worker.await.unwrap();
    runtime.mark_parity_dirty();

    health_armed.store(true, Ordering::Release);
    let catchup = tokio::spawn({
        let runtime = Arc::clone(&runtime);
        async move {
            runtime
                .run_catchup(&["orders".to_owned()], ParityDigestMode::Full, None)
                .await
                .unwrap()
        }
    });
    health_gate.wait_until_entered().await;
    write_gate.release.notify_one();
    assert_eq!(delayed.await.unwrap().status(), StatusCode::OK);
    assert_eq!(runtime.shadow_queue_depth(), 1);
    assert!(shadow.storage.get("orders", b"delayed").unwrap().is_none());
    health_gate.release.notify_one();

    let report = catchup.await.unwrap();
    assert!(
        report.caught_up && report.parity_verified && !report.parity_dirty,
        "{report:?}"
    );
    assert_eq!(runtime.shadow_queue_depth(), 0);
    assert_eq!(
        shadow
            .storage
            .get("orders", b"delayed")
            .unwrap()
            .unwrap()
            .value,
        b"committed"
    );

    proxy_task.abort();
    primary.shutdown().await;
    shadow.shutdown().await;
}

#[tokio::test]
async fn ab_router_stage4_promotion_failure_compensates_and_updates_primary_epoch() {
    let slot_a = EphemeralSlot::start("slot-a", SlotRole::Active, test_slot_auth()).await;
    let slot_b = EphemeralSlot::start("slot-b", SlotRole::Shadow, test_slot_auth()).await;

    // Fault-injecting proxy in front of Slot B: rejects ONLY `POST /v2/admin/role` with 500.
    let fault_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind fault");
    let fault_addr = fault_listener.local_addr().expect("addr");
    let real_b_addr = slot_b.http_addr;
    let fault_app = AxumRouter::new().fallback(move |req: AxumRequest| async move {
        if req.uri().path() == "/v2/admin/role" {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                "injected stage-4 promotion failure",
            )
                .into_response();
        }
        forward_slot_request(real_b_addr, req).await
    });
    let fault_task = tokio::spawn(async move {
        let _ = axum::serve(fault_listener, fault_app).await;
    });

    let mut cfg = RouterConfig {
        data_listen: "127.0.0.1:0".parse().unwrap(),
        admin_listen: "127.0.0.1:0".parse().unwrap(),
        slot_a: SlotEndpointConfig::new(format!("http://{}", slot_a.http_addr)),
        slot_b: SlotEndpointConfig::new(format!("http://{fault_addr}")),
        initial_primary: SlotId::SlotA,
        shadow_enabled: true,
        admin_inline_token: Some("adm-comp".to_owned()),
        ..RouterConfig::default()
    };
    cfg.slot_a.inline_token = Some("tok-router-admin".to_owned());
    cfg.slot_b.inline_token = Some("tok-router-admin".to_owned());

    let router = AbRouterServer::start(cfg).await.expect("start router");

    // Seed and mirror one key cleanly before cutover attempt.
    let (st, _, _) = http_json(
        router.data_addr(),
        Method::PUT,
        "/v2/kv/orders/pre-comp",
        Some("tok-client"),
        &[],
        Some(serde_json::json!({ "value_utf8": "ok", "ack": "Flush" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    wait_for_status(router.admin_addr(), "adm-comp", |s| {
        s["shadow_applied_total"].as_u64().unwrap_or(0) >= 1 && s["shadow_queue_depth"] == 0
    })
    .await;

    // Attempt cutover: Stage 4b fails on Slot B -> router probes Slot B (confirmed Shadow) ->
    // restores Slot A (Active, epoch 3) AND updates cached primary_role_epoch = 3!
    let (st, _, cut_err) = http_json(
        router.admin_addr(),
        Method::POST,
        "/admin/cutover",
        Some("adm-comp"),
        &[],
        Some(serde_json::json!({ "namespaces": ["orders"] })),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::BAD_GATEWAY,
        "expected 502 on injected error: {cut_err}"
    );

    // Verify Slot A was restored to Active at epoch 3 and subsequent writes succeed (not bricked!).
    let (_, _, health_a) = http_json(
        slot_a.http_addr,
        Method::GET,
        "/v2/health",
        Some("tok-router-admin"),
        &[],
        None,
    )
    .await;
    assert_eq!(health_a["slot_role"], "active");
    assert_eq!(health_a["role_epoch"], 3);

    let (st, _, post_write) = http_json(
        router.data_addr(),
        Method::PUT,
        "/v2/kv/orders/post-comp",
        Some("tok-client"),
        &[],
        Some(serde_json::json!({ "value_utf8": "still-writable", "ack": "Flush" })),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "post-compensation write MUST NOT brick with stale role_epoch: {post_write}"
    );

    router.shutdown().await;
    fault_task.abort();
    slot_a.shutdown().await;
    slot_b.shutdown().await;
}

#[tokio::test]
async fn ab_router_full_e2e_multi_ns_shadow_503_catchup_parity_cutover_auto_restart_and_rollback() {
    // Slot A Active, Slot B initially Draining (returns 503 on /v2/replication/apply).
    let slot_a = EphemeralSlot::start("slot-a", SlotRole::Active, test_slot_auth()).await;
    let slot_b = EphemeralSlot::start("slot-b", SlotRole::Draining, test_slot_auth()).await;

    let mut cfg = RouterConfig {
        data_listen: "127.0.0.1:0".parse().unwrap(),
        admin_listen: "127.0.0.1:0".parse().unwrap(),
        slot_a: SlotEndpointConfig::new(format!("http://{}", slot_a.http_addr)),
        slot_b: SlotEndpointConfig::new(format!("http://{}", slot_b.http_addr)),
        initial_primary: SlotId::SlotA,
        shadow_enabled: true,
        admin_inline_token: Some("adm-token-e2e".to_owned()),
        shadow: ShadowQueueConfig {
            max_ops: 64,
            max_bytes: 4 * 1024 * 1024,
            timeout_ms: 1000,
            catchup_interval_ms: 60_000,
            max_backoff_ms: 500,
        },
        ..RouterConfig::default()
    };
    cfg.slot_a.inline_token = Some("tok-router-admin".to_owned());
    cfg.slot_b.inline_token = Some("tok-router-admin".to_owned());

    let router = AbRouterServer::start(cfg.clone())
        .await
        .expect("start ab-router");

    // Admin health probe works without auth; /admin/status enforces admin bearer token.
    let (st, _, health) = http_json(
        router.admin_addr(),
        Method::GET,
        "/admin/health",
        None,
        &[],
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(health["ok"], true);
    assert_eq!(health["primary_slot"], "slot-a");

    let (st, _, _) = http_json(
        router.admin_addr(),
        Method::GET,
        "/admin/status",
        None,
        &[],
        None,
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // (a) Multi-namespace writes (orders + invoices) return 200 OK while Slot B returns 503!
    let (st, hdrs, _) = http_json(
        router.data_addr(),
        Method::PUT,
        "/v2/kv/orders/ord-1",
        Some("tok-client"),
        &[],
        Some(serde_json::json!({ "value_utf8": "order-one", "ack": "Flush" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(hdrs.get("x-route-primary").unwrap(), "slot-a");
    assert!(hdrs.get("x-membus-commit-ts-ms").is_some());

    let (st, _, _) = http_json(
        router.data_addr(),
        Method::PUT,
        "/v2/kv/invoices/inv-1",
        Some("tok-client"),
        &[],
        Some(serde_json::json!({ "value_utf8": "invoice-one", "ack": "Flush" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Multi-key TX + delete in orders.
    let (st, _, _) = http_json(
        router.data_addr(),
        Method::POST,
        "/v2/tx",
        Some("tok-client"),
        &[],
        Some(serde_json::json!({
            "ack": "Flush",
            "guards": [],
            "mutations": [
                {
                    "mutation": {
                        "namespace": "orders",
                        "key": b"ord-2".to_vec(),
                        "op": { "Put": { "value": b"order-two".to_vec() } }
                    },
                    "indexes": null,
                    "search_op": null
                },
                {
                    "mutation": {
                        "namespace": "orders",
                        "key": b"ord-3".to_vec(),
                        "op": { "Put": { "value": b"order-three".to_vec() } }
                    },
                    "indexes": null,
                    "search_op": null
                }
            ]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _, _) = http_json(
        router.data_addr(),
        Method::DELETE,
        "/v2/kv/orders/ord-3",
        Some("tok-client"),
        &[],
        Some(serde_json::json!({ "ack": "Flush" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let dirty_status = wait_for_status(router.admin_addr(), "adm-token-e2e", |s| {
        s["parity_dirty"] == true && s["shadow_errors_total"].as_u64().unwrap_or(0) >= 1
    })
    .await;
    assert_eq!(dirty_status["parity_dirty"], true);

    let (st, _, cutover_blocked) = http_json(
        router.admin_addr(),
        Method::POST,
        "/admin/cutover",
        Some("adm-token-e2e"),
        &[],
        Some(serde_json::json!({ "namespaces": ["orders", "invoices"] })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);
    assert_eq!(cutover_blocked["error"], "parity_dirty");

    // (b) Echo-loop inbound write tagged with router origin MUST be rejected!
    let seq_a_before_echo = slot_a.storage.latest_seq();
    let (st, hdrs, echo_err) = http_json(
        router.data_addr(),
        Method::PUT,
        "/v2/kv/orders/echo-key",
        Some("tok-client"),
        &[("X-Membus-Route-Origin", "router:slot-a")],
        Some(serde_json::json!({ "value_utf8": "looped-write" })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);
    assert_eq!(echo_err["error"], "echo_loop_rejected");
    assert_eq!(hdrs.get("x-membus-echo-loop").unwrap(), "rejected");
    assert_eq!(slot_a.storage.latest_seq(), seq_a_before_echo);

    // (c) Transition Slot B Draining -> Shadow -> Multi-NS Catchup -> Parity -> Cutover!
    let (st, _, _) = http_json(
        slot_b.http_addr,
        Method::POST,
        "/v2/admin/role",
        Some("tok-router-admin"),
        &[],
        Some(serde_json::json!({
            "expected_role": "draining",
            "expected_role_epoch": 1,
            "new_role": "shadow"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _, catchup_resp) = http_json(
        router.admin_addr(),
        Method::POST,
        "/admin/catchup",
        Some("adm-token-e2e"),
        &[],
        Some(serde_json::json!({ "namespaces": ["orders", "invoices"] })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "catchup failed: {catchup_resp}");
    assert_eq!(catchup_resp["caught_up"], true);
    assert_eq!(catchup_resp["parity_verified"], true);
    assert_eq!(catchup_resp["parity_dirty"], false);

    let (st, _, parity_resp) = http_json(
        router.admin_addr(),
        Method::POST,
        "/admin/parity",
        Some("adm-token-e2e"),
        &[],
        Some(serde_json::json!({ "namespaces": ["orders", "invoices"], "mode": "full" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(parity_resp["match"], true);
    assert_eq!(parity_resp["namespaces"].as_array().unwrap().len(), 2);

    let (st, _, cutover_resp) = http_json(
        router.admin_addr(),
        Method::POST,
        "/admin/cutover",
        Some("adm-token-e2e"),
        &[],
        Some(serde_json::json!({ "namespaces": ["orders", "invoices"], "mode": "full" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "cutover failed: {cutover_resp}");
    assert_eq!(cutover_resp["new_primary"], "slot-b");
    assert_eq!(cutover_resp["new_shadow"], "slot-a");

    // Verify startup `--primary auto` discovers `slot-b` as Active (no reversion to slot-a on restart!).
    router.shutdown().await;
    let mut auto_cfg = cfg;
    auto_cfg.primary_auto = true;
    auto_cfg.initial_primary = SlotId::SlotA; // intentionally opposite of live Active slot-b
    let router = AbRouterServer::start(auto_cfg)
        .await
        .expect("restart router with primary_auto");
    assert_eq!(router.runtime().primary_slot(), SlotId::SlotB);

    // Clear any initial seq-difference dirty flag via catchup before reverse-shadow write + rollback.
    if router.runtime().is_parity_dirty() {
        let (st, _, cu) = http_json(
            router.admin_addr(),
            Method::POST,
            "/admin/catchup",
            Some("adm-token-e2e"),
            &[],
            Some(serde_json::json!({ "namespaces": ["orders", "invoices"] })),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "post-restart catchup failed: {cu}");
    }

    // Write NEW data on Slot B -> reverse-shadows back to Slot A.
    let (st, hdrs, _) = http_json(
        router.data_addr(),
        Method::PUT,
        "/v2/kv/orders/ord-4-reverse-shadow",
        Some("tok-client"),
        &[],
        Some(serde_json::json!({ "value_utf8": "written-on-slot-b", "ack": "Flush" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(hdrs.get("x-route-primary").unwrap(), "slot-b");
    assert_eq!(hdrs.get("x-route-shadow-sync").unwrap(), "queued");

    wait_for_status(router.admin_addr(), "adm-token-e2e", |s| {
        s["shadow_queue_depth"] == 0 && s["parity_dirty"] == false
    })
    .await;

    let mirrored_on_a = slot_a
        .storage
        .get("orders", b"ord-4-reverse-shadow")
        .unwrap()
        .expect("reverse-shadow write must exist on slot-a");
    assert_eq!(mirrored_on_a.value, b"written-on-slot-b");

    // Execute POST /admin/rollback -> fences B, promotes A with ZERO lost writes!
    let (st, _, rb_resp) = http_json(
        router.admin_addr(),
        Method::POST,
        "/admin/rollback",
        Some("adm-token-e2e"),
        &[],
        Some(serde_json::json!({ "namespaces": ["orders", "invoices"] })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "rollback failed: {rb_resp}");
    assert_eq!(rb_resp["new_primary"], "slot-a");

    for (ns, key, expected_val) in [
        ("orders", "ord-1", "order-one"),
        ("orders", "ord-2", "order-two"),
        ("orders", "ord-4-reverse-shadow", "written-on-slot-b"),
        ("invoices", "inv-1", "invoice-one"),
    ] {
        let (st, hdrs, rec) = http_json(
            router.data_addr(),
            Method::GET,
            &format!("/v2/kv/{ns}/{key}"),
            Some("tok-client"),
            &[],
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "missing {ns}/{key} after rollback");
        assert_eq!(hdrs.get("x-route-primary").unwrap(), "slot-a");
        let got_bytes: Vec<u8> = rec["value"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_u64().unwrap() as u8)
            .collect();
        assert_eq!(got_bytes, expected_val.as_bytes());
    }

    let (st, _, _) = http_json(
        router.data_addr(),
        Method::GET,
        "/v2/kv/orders/ord-3",
        Some("tok-client"),
        &[],
        None,
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    router.shutdown().await;
    slot_a.shutdown().await;
    slot_b.shutdown().await;
}

struct ReplicationGate {
    addr: SocketAddr,
    open: tokio::sync::watch::Sender<bool>,
    entered: Arc<tokio::sync::Notify>,
    task: tokio::task::JoinHandle<()>,
}

impl ReplicationGate {
    async fn start(slot: &EphemeralSlot) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind proxy");
        let addr = listener.local_addr().expect("proxy address");
        let upstream = slot.http_addr;
        let (open, state) = tokio::sync::watch::channel(true);
        let entered = Arc::new(tokio::sync::Notify::new());
        let entered_handler = Arc::clone(&entered);
        let proxy = AxumRouter::new().fallback(move |req: AxumRequest| {
            let mut state = state.clone();
            let entered = Arc::clone(&entered_handler);
            async move {
                if req.uri().path() == "/v2/replication/apply" && !*state.borrow_and_update() {
                    entered.notify_one();
                    while !*state.borrow_and_update() {
                        state.changed().await.expect("gate is owned by the test");
                    }
                }
                forward_slot_request(upstream, req).await
            }
        });
        let task = tokio::spawn(async move {
            axum::serve(listener, proxy).await.expect("serve proxy");
        });
        Self {
            addr,
            open,
            entered,
            task,
        }
    }

    async fn wait_for_delivery(&self) {
        tokio::time::timeout(Duration::from_secs(5), self.entered.notified())
            .await
            .expect("shadow worker must start applying a queued write");
    }
}

impl Drop for ReplicationGate {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn start_drain_router(
    slot_a: SocketAddr,
    slot_b: SocketAddr,
    budget: Duration,
) -> RouterHandle {
    AbRouterServer::start(drain_router_config(slot_a, slot_b, budget))
        .await
        .expect("start drain test router")
}

fn drain_router_config(slot_a: SocketAddr, slot_b: SocketAddr, budget: Duration) -> RouterConfig {
    let mut cfg = RouterConfig {
        data_listen: "127.0.0.1:0".parse().unwrap(),
        admin_listen: "127.0.0.1:0".parse().unwrap(),
        slot_a: SlotEndpointConfig::new(format!("http://{slot_a}")),
        slot_b: SlotEndpointConfig::new(format!("http://{slot_b}")),
        admin_inline_token: Some("adm-drain".to_owned()),
        shadow: ShadowQueueConfig {
            timeout_ms: budget.as_millis() as u64,
            catchup_interval_ms: 60_000,
            ..ShadowQueueConfig::default()
        },
        ..RouterConfig::default()
    };
    cfg.slot_a.inline_token = Some("tok-router-admin".to_owned());
    cfg.slot_b.inline_token = Some("tok-router-admin".to_owned());
    cfg
}

async fn drain_test_write(router: &RouterHandle, key: &str) -> (StatusCode, serde_json::Value) {
    drain_test_write_to(router.data_addr(), key).await
}

async fn drain_test_write_to(data_addr: SocketAddr, key: &str) -> (StatusCode, serde_json::Value) {
    let (status, _, body) = http_json(
        data_addr,
        Method::PUT,
        &format!("/v2/kv/orders/{key}"),
        Some("tok-client"),
        &[],
        Some(serde_json::json!({ "value_utf8": key, "ack": "Flush" })),
    )
    .await;
    (status, body)
}

async fn drain_test_swap(router: &RouterHandle, path: &str) -> (StatusCode, serde_json::Value) {
    let (status, _, body) = tokio::time::timeout(
        Duration::from_secs(10),
        http_json(
            router.admin_addr(),
            Method::POST,
            path,
            Some("adm-drain"),
            &[],
            Some(serde_json::json!({ "namespaces": ["orders"] })),
        ),
    )
    .await
    .expect("swap must complete within the test's runtime bound");
    (status, body)
}

async fn drain_test_role(slot: &EphemeralSlot) -> serde_json::Value {
    let (status, _, health) = http_json(
        slot.http_addr,
        Method::GET,
        "/v2/health",
        Some("tok-router-admin"),
        &[],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    health
}

#[tokio::test]
async fn ab_router_fences_before_draining_shadow_in_both_directions() {
    let slot_a = EphemeralSlot::start("slot-a", SlotRole::Active, test_slot_auth()).await;
    let slot_b = EphemeralSlot::start("slot-b", SlotRole::Shadow, test_slot_auth()).await;
    let gate_a = ReplicationGate::start(&slot_a).await;
    let gate_b = ReplicationGate::start(&slot_b).await;
    let router = start_drain_router(gate_a.addr, gate_b.addr, Duration::from_secs(2)).await;
    let mut acknowledged = Vec::new();

    for (path, outgoing, shadow_gate, prefix, next_primary) in [
        ("/admin/cutover", &slot_a, &gate_b, "forward", "slot-b"),
        ("/admin/rollback", &slot_b, &gate_a, "reverse", "slot-a"),
    ] {
        shadow_gate.open.send_replace(false);
        // Keep a pending tail even if the first delivery reaches its individual deadline.
        for sequence in 0..3 {
            let key = format!("{prefix}-{sequence}");
            assert_eq!(drain_test_write(&router, &key).await.0, StatusCode::OK);
            acknowledged.push(key);
        }
        shadow_gate.wait_for_delivery().await;
        let swap = drain_test_swap(&router, path);
        tokio::pin!(swap);
        tokio::select! {
            result = &mut swap => panic!("{path} ended before fencing the outgoing slot: {result:?}"),
            () = async {
                while drain_test_role(outgoing).await["slot_role"] != "shadow" {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            } => {}
        }
        let (status, body) = drain_test_write(&router, "during-fence").await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert_eq!(body["error"], "role_fenced");
        shadow_gate.open.send_replace(true);
        let (status, body) = swap.await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["new_primary"], next_primary);
    }

    let status = wait_for_status(router.admin_addr(), "adm-drain", |s| {
        s["shadow_queue_depth"] == 0 && s["parity_dirty"] == false
    })
    .await;
    assert_eq!(status["shadow_errors_total"], 0);
    assert_eq!(status["shadow_dropped_total"], 0);
    for slot in [&slot_a, &slot_b] {
        for key in &acknowledged {
            let record = slot
                .storage
                .get("orders", key.as_bytes())
                .unwrap()
                .expect("mirrored write");
            assert_eq!(record.value, key.as_bytes());
        }
    }
    router.shutdown().await;
    slot_a.shutdown().await;
    slot_b.shutdown().await;
}

#[tokio::test]
async fn ab_router_stalled_shadow_drain_restores_primary() {
    let slot_a = EphemeralSlot::start("slot-a", SlotRole::Active, test_slot_auth()).await;
    let slot_b = EphemeralSlot::start("slot-b", SlotRole::Shadow, test_slot_auth()).await;
    let gate_b = ReplicationGate::start(&slot_b).await;
    let budget = Duration::from_secs(1);
    let router = start_drain_router(slot_a.http_addr, gate_b.addr, budget).await;

    gate_b.open.send_replace(false);
    for key in ["held-a", "held-b", "held-c"] {
        assert_eq!(drain_test_write(&router, key).await.0, StatusCode::OK);
    }
    gate_b.wait_for_delivery().await;
    let started = tokio::time::Instant::now();
    let (status, body) = drain_test_swap(&router, "/admin/cutover").await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"], "shadow_queue_not_empty");
    assert!(started.elapsed() >= budget);

    let restored = drain_test_role(&slot_a).await;
    assert_eq!(restored["slot_role"], "active");
    assert_eq!(
        restored["role_epoch"], 3,
        "fence and compensation each advance the epoch"
    );
    assert_eq!(drain_test_role(&slot_b).await["slot_role"], "shadow");
    gate_b.open.send_replace(true);
    assert_eq!(
        drain_test_write(&router, "after-restore").await.0,
        StatusCode::OK
    );
    wait_for_status(router.admin_addr(), "adm-drain", |s| {
        s["shadow_queue_depth"] == 0
    })
    .await;

    let (status, _, body) = http_json(
        router.admin_addr(),
        Method::POST,
        "/admin/catchup",
        Some("adm-drain"),
        &[],
        Some(serde_json::json!({ "namespaces": ["orders"] })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    for slot in [&slot_a, &slot_b] {
        for key in ["held-a", "held-b", "held-c", "after-restore"] {
            let record = slot
                .storage
                .get("orders", key.as_bytes())
                .unwrap()
                .expect("recovered write");
            assert_eq!(record.value, key.as_bytes());
        }
    }
    router.shutdown().await;
    slot_a.shutdown().await;
    slot_b.shutdown().await;
}

#[tokio::test]
async fn ab_router_shutdown_is_clean_when_shadow_queue_drained() {
    let slot_a = EphemeralSlot::start("slot-a", SlotRole::Active, test_slot_auth()).await;
    let slot_b = EphemeralSlot::start("slot-b", SlotRole::Shadow, test_slot_auth()).await;
    let gate_b = ReplicationGate::start(&slot_b).await;
    let router =
        start_drain_router(slot_a.http_addr, gate_b.addr, Duration::from_millis(200)).await;

    for key in ["clean-1", "clean-2", "clean-3"] {
        assert_eq!(drain_test_write(&router, key).await.0, StatusCode::OK);
    }
    wait_for_status(router.admin_addr(), "adm-drain", |s| {
        s["shadow_queue_depth"] == 0
    })
    .await;
    router
        .shutdown_with_timeout(Duration::from_secs(5))
        .await
        .expect("a delivered queue is a clean shutdown");
    slot_a.shutdown().await;
    slot_b.shutdown().await;
}

#[tokio::test]
async fn ab_router_shutdown_reports_shadow_work_left_undelivered() {
    let slot_a = EphemeralSlot::start("slot-a", SlotRole::Active, test_slot_auth()).await;
    let slot_b = EphemeralSlot::start("slot-b", SlotRole::Shadow, test_slot_auth()).await;
    let gate_b = ReplicationGate::start(&slot_b).await;
    let router =
        start_drain_router(slot_a.http_addr, gate_b.addr, Duration::from_millis(200)).await;

    gate_b.open.send_replace(false);
    for key in ["left-1", "left-2", "left-3", "left-4", "left-5", "left-6"] {
        assert_eq!(drain_test_write(&router, key).await.0, StatusCode::OK);
    }
    gate_b.wait_for_delivery().await;
    let err = router
        .shutdown_with_timeout(Duration::from_millis(500))
        .await
        .expect_err("queued shadow work at the drain deadline must not read as a clean shutdown");
    let message = err.to_string();
    assert!(message.contains("still queued"), "{message}");
    slot_a.shutdown().await;
    slot_b.shutdown().await;
}

#[tokio::test]
async fn ab_router_shutdown_after_failed_delivery_is_recoverable_and_leaves_parity_dirty() {
    let slot_a = EphemeralSlot::start("slot-a", SlotRole::Active, test_slot_auth()).await;
    let slot_b = EphemeralSlot::start("slot-b", SlotRole::Shadow, test_slot_auth()).await;
    let gate_b = ReplicationGate::start(&slot_b).await;
    let router =
        start_drain_router(slot_a.http_addr, gate_b.addr, Duration::from_millis(200)).await;

    gate_b.open.send_replace(false);
    assert_eq!(
        drain_test_write(&router, "failed-1").await.0,
        StatusCode::OK
    );
    gate_b.wait_for_delivery().await;
    wait_for_status(router.admin_addr(), "adm-drain", |s| {
        s["shadow_queue_depth"] == 0 && s["parity_dirty"] == true
    })
    .await;
    // The delivery failed and the queue is empty. The write is in the primary's change log, so
    // the next generation's startup reconciliation and catch-up recover it: shutdown succeeds
    // and parity_dirty (reported on /admin/status and at shutdown) is the signal.
    router
        .shutdown_with_timeout(Duration::from_secs(5))
        .await
        .expect("an empty queue after a failed delivery is recoverable by catch-up");
    slot_a.shutdown().await;
    slot_b.shutdown().await;
}

/// Runs the `membus-ab-router` run command against a drain test router, with `stop` in place of
/// the process signal, and returns the command result and the process exit status it maps to.
async fn run_drain_cli<F, Fut>(
    slot_a: SocketAddr,
    slot_b: SocketAddr,
    drain: Duration,
    stop: F,
) -> (Result<(), membus::MembusError>, u8)
where
    F: FnOnce(SocketAddr, SocketAddr) -> Fut,
    Fut: std::future::Future<Output = Result<&'static str, membus::MembusError>>,
{
    let mut cfg = drain_router_config(slot_a, slot_b, Duration::from_millis(200));
    cfg.shutdown_drain_timeout = drain;
    let result = run_router_cli_until(RouterCliCommand::Run(Box::new(cfg)), stop).await;
    let code = router_cli_exit_code(&result);
    (result, code)
}

#[tokio::test]
async fn ab_router_cli_exits_zero_when_shadow_queue_drained() {
    let slot_a = EphemeralSlot::start("slot-a", SlotRole::Active, test_slot_auth()).await;
    let slot_b = EphemeralSlot::start("slot-b", SlotRole::Shadow, test_slot_auth()).await;
    let gate_b = ReplicationGate::start(&slot_b).await;

    let (result, code) = run_drain_cli(
        slot_a.http_addr,
        gate_b.addr,
        Duration::from_secs(5),
        |data_addr, admin_addr| async move {
            for key in ["cli-clean-1", "cli-clean-2", "cli-clean-3"] {
                assert_eq!(drain_test_write_to(data_addr, key).await.0, StatusCode::OK);
            }
            wait_for_status(admin_addr, "adm-drain", |s| s["shadow_queue_depth"] == 0).await;
            Ok("test stop")
        },
    )
    .await;
    result.expect("a delivered queue is a clean CLI run");
    assert_eq!(code, 0);
    slot_a.shutdown().await;
    slot_b.shutdown().await;
}

#[tokio::test]
async fn ab_router_cli_exits_nonzero_when_shadow_work_left_undelivered() {
    let slot_a = EphemeralSlot::start("slot-a", SlotRole::Active, test_slot_auth()).await;
    let slot_b = EphemeralSlot::start("slot-b", SlotRole::Shadow, test_slot_auth()).await;
    let gate_b = ReplicationGate::start(&slot_b).await;

    let gate = &gate_b;
    let (result, code) = run_drain_cli(
        slot_a.http_addr,
        gate_b.addr,
        Duration::from_millis(500),
        |data_addr, _| async move {
            gate.open.send_replace(false);
            for key in ["cli-left-1", "cli-left-2", "cli-left-3", "cli-left-4"] {
                assert_eq!(drain_test_write_to(data_addr, key).await.0, StatusCode::OK);
            }
            gate.wait_for_delivery().await;
            Ok("test stop")
        },
    )
    .await;
    let message = result
        .expect_err("queued shadow work at the drain deadline must fail the CLI run")
        .to_string();
    assert!(message.contains("still queued"), "{message}");
    assert_eq!(code, 1);
    slot_a.shutdown().await;
    slot_b.shutdown().await;
}

#[tokio::test]
async fn ab_router_cli_exits_zero_after_failed_delivery_with_parity_dirty() {
    let slot_a = EphemeralSlot::start("slot-a", SlotRole::Active, test_slot_auth()).await;
    let slot_b = EphemeralSlot::start("slot-b", SlotRole::Shadow, test_slot_auth()).await;
    let gate_b = ReplicationGate::start(&slot_b).await;

    let gate = &gate_b;
    let (result, code) = run_drain_cli(
        slot_a.http_addr,
        gate_b.addr,
        Duration::from_secs(5),
        |data_addr, admin_addr| async move {
            gate.open.send_replace(false);
            assert_eq!(
                drain_test_write_to(data_addr, "cli-failed-1").await.0,
                StatusCode::OK
            );
            gate.wait_for_delivery().await;
            wait_for_status(admin_addr, "adm-drain", |s| {
                s["shadow_queue_depth"] == 0 && s["parity_dirty"] == true
            })
            .await;
            Ok("test stop")
        },
    )
    .await;
    result.expect("an empty queue after a failed delivery is recoverable by catch-up");
    assert_eq!(code, 0);
    slot_a.shutdown().await;
    slot_b.shutdown().await;
}

/// Opens a server-sent signal stream through the router's data plane and returns its head and
/// body; the returned sender keeps the client connection open.
async fn open_signal_stream(
    data_addr: SocketAddr,
    path: &str,
    token: &str,
) -> (
    StatusCode,
    HeaderMap,
    hyper::body::Incoming,
    hyper::client::conn::http1::SendRequest<Empty<Bytes>>,
) {
    let stream = TcpStream::connect(data_addr)
        .await
        .expect("connect router data plane");
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .expect("stream handshake");
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .method(Method::GET)
        .uri(path)
        .header(hyper::header::HOST, data_addr.to_string())
        .header(AUTHORIZATION, format!("Bearer {token}"))
        .header(hyper::header::ACCEPT, "text/event-stream")
        .body(Empty::<Bytes>::new())
        .expect("stream request");
    let resp = tokio::time::timeout(Duration::from_secs(5), sender.send_request(req))
        .await
        .expect("stream head within the bound")
        .expect("stream head");
    let (parts, body) = resp.into_parts();
    (parts.status, parts.headers, body, sender)
}

/// Complete server-sent events in `text`: everything before the last blank line.
fn complete_events(text: &str) -> Vec<&str> {
    text.rsplit_once("\n\n")
        .map_or(Vec::new(), |(done, _)| done.split("\n\n").collect())
}

/// Ids of the complete `signal` events in `text`, in arrival order.
fn signal_ids(text: &str) -> Vec<u64> {
    complete_events(text)
        .into_iter()
        .filter(|event| event.lines().any(|line| line == "event: signal"))
        .filter_map(|event| event.lines().find_map(|line| line.strip_prefix("id: ")))
        .map(|id| id.parse().expect("numeric event id"))
        .collect()
}

/// Reads a relayed stream until `done` holds for what has arrived, failing if the stream ends
/// first or `limit` passes, and returns what arrived.
async fn read_stream(
    body: &mut hyper::body::Incoming,
    limit: Duration,
    done: impl Fn(&str) -> bool,
) -> String {
    let mut seen = String::new();
    let finished = tokio::time::timeout(limit, async {
        while !done(&seen) {
            match body.frame().await {
                Some(Ok(frame)) => {
                    if let Ok(data) = frame.into_data() {
                        seen.push_str(&String::from_utf8_lossy(&data));
                    }
                }
                _ => return false,
            }
        }
        true
    })
    .await;
    assert_eq!(
        finished,
        Ok(true),
        "relayed stream did not reach the expected state; saw: {seen}"
    );
    seen
}

fn subscribed(text: &str) -> bool {
    complete_events(text)
        .iter()
        .any(|event| event.lines().any(|line| line == "event: subscribed"))
}

/// Whether a relayed stream ends within `limit`.
async fn stream_ends_within(body: &mut hyper::body::Incoming, limit: Duration) -> bool {
    tokio::time::timeout(limit, async {
        while let Some(Ok(_)) = body.frame().await {}
    })
    .await
    .is_ok()
}

async fn slot_active_streams(slot: &EphemeralSlot) -> u64 {
    let (status, _, health) = http_json(
        slot.http_addr,
        Method::GET,
        "/v2/health",
        Some("tok-client"),
        &[],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{health}");
    health["active_streams"]
        .as_u64()
        .expect("active_streams in slot health")
}

#[tokio::test]
async fn ab_router_relays_signal_stream_and_ends_it_when_the_primary_changes() {
    let slot_a = EphemeralSlot::start("slot-a", SlotRole::Active, test_slot_auth()).await;
    let slot_b = EphemeralSlot::start("slot-b", SlotRole::Shadow, test_slot_auth()).await;
    let router =
        start_drain_router(slot_a.http_addr, slot_b.http_addr, Duration::from_secs(2)).await;
    let path = "/v2/signals/orders/stream?mode=each";

    let (status, headers, mut body, _conn) =
        open_signal_stream(router.data_addr(), path, "tok-client").await;
    assert_eq!(status, StatusCode::OK);
    let content_type = headers.get(CONTENT_TYPE).and_then(|v| v.to_str().ok());
    assert!(
        content_type.is_some_and(|v| v.starts_with("text/event-stream")),
        "{headers:?}"
    );
    assert_eq!(
        headers.get("x-route-primary").and_then(|v| v.to_str().ok()),
        Some("slot-a")
    );
    read_stream(&mut body, Duration::from_secs(5), subscribed).await;

    for key in ["streamed-1", "streamed-2", "streamed-3"] {
        assert_eq!(drain_test_write(&router, key).await.0, StatusCode::OK);
    }
    let seen = read_stream(&mut body, Duration::from_secs(5), |t| {
        signal_ids(t).len() >= 3
    })
    .await;
    let ids = signal_ids(&seen);
    assert!(
        ids.windows(2).all(|pair| pair[0] < pair[1]),
        "events out of order: {ids:?}"
    );

    wait_for_status(router.admin_addr(), "adm-drain", |s| {
        s["shadow_queue_depth"] == 0
    })
    .await;
    let (st, cut) = drain_test_swap(&router, "/admin/cutover").await;
    assert_eq!(st, StatusCode::OK, "cutover failed: {cut}");
    assert!(
        stream_ends_within(&mut body, Duration::from_secs(5)).await,
        "a relayed stream must end once its primary is replaced"
    );

    let (status, headers, mut body, _conn) =
        open_signal_stream(router.data_addr(), path, "tok-client").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers.get("x-route-primary").and_then(|v| v.to_str().ok()),
        Some("slot-b")
    );
    read_stream(&mut body, Duration::from_secs(5), subscribed).await;

    router.shutdown().await;
    slot_a.shutdown().await;
    slot_b.shutdown().await;
}

#[tokio::test]
async fn ab_router_signal_stream_never_leaks_post_cutover_replicated_writes_from_demoted_primary() {
    let slot_a = EphemeralSlot::start("slot-a", SlotRole::Active, test_slot_auth()).await;
    let slot_b = EphemeralSlot::start("slot-b", SlotRole::Shadow, test_slot_auth()).await;
    let router =
        start_drain_router(slot_a.http_addr, slot_b.http_addr, Duration::from_secs(2)).await;
    let path = "/v2/signals/orders/stream?mode=each";

    let (status, headers, mut body, _conn) =
        open_signal_stream(router.data_addr(), path, "tok-client").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers.get("x-route-primary").and_then(|v| v.to_str().ok()),
        Some("slot-a")
    );
    read_stream(&mut body, Duration::from_secs(5), subscribed).await;

    assert_eq!(
        drain_test_write(&router, "pre-cutover").await.0,
        StatusCode::OK
    );
    let pre = read_stream(&mut body, Duration::from_secs(5), |t| {
        !signal_ids(t).is_empty()
    })
    .await;
    let pre_key_json = serde_json::to_string(&b"pre-cutover".to_vec()).expect("json key");
    assert!(
        pre.contains(&pre_key_json),
        "missing pre-cutover event: {pre}"
    );

    wait_for_status(router.admin_addr(), "adm-drain", |s| {
        s["shadow_queue_depth"] == 0
    })
    .await;
    let (st, cut) = drain_test_swap(&router, "/admin/cutover").await;
    assert_eq!(st, StatusCode::OK, "cutover failed: {cut}");

    // Writes immediately after cutover commit on slot-b and reverse-shadow onto demoted slot-a,
    // which emits SSE events with slot-a's own sequence numbers. The router must fence the old
    // relay immediately on topology commit so zero post-cutover frames leak from slot-a.
    for key in ["post-cutover-1", "post-cutover-2", "post-cutover-3"] {
        assert_eq!(drain_test_write(&router, key).await.0, StatusCode::OK);
    }
    wait_for_status(router.admin_addr(), "adm-drain", |s| {
        s["shadow_queue_depth"] == 0 && s["shadow_applied_total"].as_u64().unwrap_or(0) >= 4
    })
    .await;

    let mut trailing = String::new();
    let ended = tokio::time::timeout(Duration::from_secs(2), async {
        while let Some(frame) = body.frame().await {
            if let Ok(frame) = frame {
                if let Ok(data) = frame.into_data() {
                    trailing.push_str(&String::from_utf8_lossy(&data));
                }
            }
        }
    })
    .await;
    assert!(
        ended.is_ok(),
        "old relayed stream must terminate promptly after cutover"
    );
    assert!(
        signal_ids(&trailing).is_empty(),
        "old relayed stream leaked post-cutover signal events from demoted slot-a: {trailing:?}"
    );
    for key in ["post-cutover-1", "post-cutover-2", "post-cutover-3"] {
        let key_json = serde_json::to_string(&key.as_bytes().to_vec()).expect("json key");
        assert!(
            !trailing.contains(&key_json),
            "old relayed stream leaked post-cutover key '{key}': {trailing:?}"
        );
    }

    let mut closed = false;
    for _ in 0..40 {
        if slot_active_streams(&slot_a).await == 0 {
            closed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        closed,
        "demoted slot-a still holds an active upstream stream after cutover"
    );

    router.shutdown().await;
    slot_a.shutdown().await;
    slot_b.shutdown().await;
}

#[tokio::test]
async fn ab_router_signal_stream_relays_only_the_callers_credentials() {
    let slot_a = EphemeralSlot::start("slot-a", SlotRole::Active, test_slot_auth()).await;
    let slot_b = EphemeralSlot::start("slot-b", SlotRole::Shadow, test_slot_auth()).await;
    let router =
        start_drain_router(slot_a.http_addr, slot_b.http_addr, Duration::from_secs(2)).await;

    let (status, _, mut body, _conn) = open_signal_stream(
        router.data_addr(),
        "/v2/signals/orders/stream?mode=each",
        "tok-unknown",
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(stream_ends_within(&mut body, Duration::from_secs(5)).await);

    router.shutdown().await;
    slot_a.shutdown().await;
    slot_b.shutdown().await;
}

#[tokio::test]
async fn ab_router_closes_the_upstream_stream_when_the_subscriber_disconnects() {
    let slot_a = EphemeralSlot::start("slot-a", SlotRole::Active, test_slot_auth()).await;
    let slot_b = EphemeralSlot::start("slot-b", SlotRole::Shadow, test_slot_auth()).await;
    let router =
        start_drain_router(slot_a.http_addr, slot_b.http_addr, Duration::from_secs(2)).await;

    let (status, _, mut body, conn) = open_signal_stream(
        router.data_addr(),
        "/v2/signals/orders/stream?mode=each",
        "tok-client",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    read_stream(&mut body, Duration::from_secs(5), subscribed).await;
    assert_eq!(slot_active_streams(&slot_a).await, 1);

    drop(body);
    drop(conn);
    // Writes make each hop notice its closed socket on the next event it relays.
    let mut closed = false;
    for round in 0..50 {
        let key = format!("after-disconnect-{round}");
        assert_eq!(drain_test_write(&router, &key).await.0, StatusCode::OK);
        if slot_active_streams(&slot_a).await == 0 {
            closed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        closed,
        "the primary still holds the stream after the subscriber disconnected"
    );

    router.shutdown().await;
    slot_a.shutdown().await;
    slot_b.shutdown().await;
}

#[tokio::test]
async fn ab_router_shutdown_ends_relayed_signal_streams() {
    let slot_a = EphemeralSlot::start("slot-a", SlotRole::Active, test_slot_auth()).await;
    let slot_b = EphemeralSlot::start("slot-b", SlotRole::Shadow, test_slot_auth()).await;
    let router =
        start_drain_router(slot_a.http_addr, slot_b.http_addr, Duration::from_secs(2)).await;

    let (status, _, mut body, _conn) = open_signal_stream(
        router.data_addr(),
        "/v2/signals/orders/stream?mode=live",
        "tok-client",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    read_stream(&mut body, Duration::from_secs(5), subscribed).await;

    router
        .shutdown_with_timeout(Duration::from_secs(5))
        .await
        .expect("an open relayed stream must not hold up the data listener's drain");
    assert!(stream_ends_within(&mut body, Duration::from_secs(2)).await);
    slot_a.shutdown().await;
    slot_b.shutdown().await;
}

#[tokio::test]
async fn ab_router_relays_exact_updates_reads_to_the_primary() {
    let slot_a = EphemeralSlot::start("slot-a", SlotRole::Active, test_slot_auth()).await;
    let slot_b = EphemeralSlot::start("slot-b", SlotRole::Shadow, test_slot_auth()).await;
    let router =
        start_drain_router(slot_a.http_addr, slot_b.http_addr, Duration::from_secs(2)).await;
    for key in ["updates-1", "updates-2"] {
        assert_eq!(drain_test_write(&router, key).await.0, StatusCode::OK);
    }
    let query = "/v2/updates?since_seq=0&limit=10";

    let (status, headers, via_router) = http_json(
        router.data_addr(),
        Method::GET,
        query,
        Some("tok-router-admin"),
        &[],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{via_router}");
    assert_eq!(
        headers.get("x-route-primary").and_then(|v| v.to_str().ok()),
        Some("slot-a")
    );
    let (status, _, direct) = http_json(
        slot_a.http_addr,
        Method::GET,
        query,
        Some("tok-router-admin"),
        &[],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{direct}");
    assert_eq!(via_router, direct);

    // The slot's own admin check applies to the caller's credentials.
    let (status, _, denied) = http_json(
        router.data_addr(),
        Method::GET,
        query,
        Some("tok-client"),
        &[],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{denied}");
    assert_ne!(denied["error"], "forbidden_control_plane_path");

    router.shutdown().await;
    slot_a.shutdown().await;
    slot_b.shutdown().await;
}

#[tokio::test]
async fn ab_router_live_concurrent_writes_survive_cutover_and_rollback_with_zero_loss() {
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

    let slot_a = EphemeralSlot::start("slot-a", SlotRole::Active, test_slot_auth()).await;
    let slot_b = EphemeralSlot::start("slot-b", SlotRole::Shadow, test_slot_auth()).await;

    let mut cfg = RouterConfig {
        data_listen: "127.0.0.1:0".parse().unwrap(),
        admin_listen: "127.0.0.1:0".parse().unwrap(),
        slot_a: SlotEndpointConfig::new(format!("http://{}", slot_a.http_addr)),
        slot_b: SlotEndpointConfig::new(format!("http://{}", slot_b.http_addr)),
        initial_primary: SlotId::SlotA,
        shadow_enabled: true,
        admin_inline_token: Some("adm-live".to_owned()),
        ..RouterConfig::default()
    };
    cfg.slot_a.inline_token = Some("tok-router-admin".to_owned());
    cfg.slot_b.inline_token = Some("tok-router-admin".to_owned());

    let router = AbRouterServer::start(cfg).await.expect("start router");
    let data_addr = router.data_addr();
    let stop = Arc::new(AtomicBool::new(false));
    let seq = Arc::new(AtomicU64::new(0));
    let acked = Arc::new(tokio::sync::Mutex::new(Vec::<u64>::new()));

    let mut writers = Vec::new();
    for _ in 0..4 {
        let stop = Arc::clone(&stop);
        let seq = Arc::clone(&seq);
        let acked = Arc::clone(&acked);
        writers.push(tokio::spawn(async move {
            let mut sender: Option<hyper::client::conn::http1::SendRequest<Full<Bytes>>> = None;
            while !stop.load(Ordering::Relaxed) {
                let id = seq.fetch_add(1, Ordering::Relaxed) + 1;
                let idem = format!("live-idem-{id}");
                let body_bytes =
                    Bytes::from(serde_json::json!({ "value_utf8": format!("v-{id}") }).to_string());
                let path = format!("/v2/kv/orders/live-{id}");
                for _ in 0..80 {
                    if sender.as_ref().is_none_or(|s| s.is_closed()) {
                        if let Ok(stream) = TcpStream::connect(data_addr).await {
                            if let Ok((s, conn)) =
                                hyper::client::conn::http1::handshake(TokioIo::new(stream)).await
                            {
                                tokio::spawn(async move {
                                    let _ = conn.await;
                                });
                                sender = Some(s);
                            }
                        }
                    }
                    let req = Request::builder()
                        .method(Method::PUT)
                        .uri(&path)
                        .header("host", data_addr.to_string())
                        .header(AUTHORIZATION, "Bearer tok-client")
                        .header(CONTENT_TYPE, "application/json")
                        .header("X-Membus-Idempotency-Key", idem.as_str())
                        .body(Full::new(body_bytes.clone()))
                        .expect("req");
                    let ok = match sender.as_mut() {
                        Some(s) => match s.send_request(req).await {
                            Ok(resp) => {
                                let st = resp.status();
                                let _ = resp.into_body().collect().await;
                                st == StatusCode::OK
                            }
                            Err(_) => {
                                sender = None;
                                false
                            }
                        },
                        None => false,
                    };
                    if ok {
                        acked.lock().await.push(id);
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        }));
    }

    tokio::time::sleep(Duration::from_millis(250)).await;

    let (st, _, cut_body) = http_json(
        router.admin_addr(),
        Method::POST,
        "/admin/cutover",
        Some("adm-live"),
        &[],
        Some(serde_json::json!({ "namespaces": ["orders"] })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "live cutover failed: {cut_body}");
    assert_eq!(cut_body["new_primary"], "slot-b");

    tokio::time::sleep(Duration::from_millis(250)).await;

    let (st, _, rb_body) = http_json(
        router.admin_addr(),
        Method::POST,
        "/admin/rollback",
        Some("adm-live"),
        &[],
        Some(serde_json::json!({ "namespaces": ["orders"] })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "live rollback failed: {rb_body}");
    assert_eq!(rb_body["new_primary"], "slot-a");

    tokio::time::sleep(Duration::from_millis(150)).await;
    stop.store(true, Ordering::Relaxed);
    for w in writers {
        w.await.expect("writer join");
    }

    wait_for_status(router.admin_addr(), "adm-live", |s| {
        s["shadow_queue_depth"] == 0 && s["parity_dirty"] == false
    })
    .await;

    let (st, _, parity) = http_json(
        router.admin_addr(),
        Method::POST,
        "/admin/parity",
        Some("adm-live"),
        &[],
        Some(serde_json::json!({ "namespaces": ["orders"], "mode": "full" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(parity["match"], true, "parity mismatch: {parity}");

    let all_acked = acked.lock().await;
    assert!(
        all_acked.len() >= 20,
        "expected >= 20 live acked writes, got {}",
        all_acked.len()
    );
    for id in all_acked.iter() {
        let key = format!("live-{id}");
        let expected = format!("v-{id}");
        let rec_a = slot_a
            .storage
            .get("orders", key.as_bytes())
            .unwrap()
            .expect("key on A");
        let rec_b = slot_b
            .storage
            .get("orders", key.as_bytes())
            .unwrap()
            .expect("key on B");
        assert_eq!(rec_a.value, expected.as_bytes());
        assert_eq!(rec_b.value, expected.as_bytes());
    }

    router.shutdown().await;
    slot_a.shutdown().await;
    slot_b.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn atomic_quota_and_unconditional_put_under_100_clients_match_shadow() {
    use serde_json::json;
    use tokio::sync::Barrier;
    use tokio::task::JoinSet;

    let a = EphemeralSlot::start_with_storage(
        "a",
        SlotRole::Active,
        test_slot_auth(),
        StorageConfig {
            max_idempotency_entries: 8,
            ..StorageConfig::default()
        },
    )
    .await;
    let b = EphemeralSlot::start("b", SlotRole::Shadow, test_slot_auth()).await;
    let router = start_drain_router(a.http_addr, b.http_addr, Duration::from_secs(5)).await;
    let addr = router.data_addr();
    let mut applied = 0;
    for (method, key, body, expected_writes) in [
        (
            Method::PUT,
            "plain",
            json!({"ack":"Flush","value_utf8":"payload"}),
            100,
        ),
        (
            Method::POST,
            "quota",
            json!({"op":"INC","ack":"Flush","max_cap":23}),
            23,
        ),
        (
            Method::POST,
            "quota",
            json!({"op":"DEC","ack":"Flush","min_floor":0}),
            23,
        ),
    ] {
        let mut tasks = JoinSet::new();
        let barrier = Arc::new(Barrier::new(100));
        for i in 0..100 {
            let barrier = barrier.clone();
            let method = method.clone();
            let mut body = body.clone();
            if method == Method::PUT {
                body["value_utf8"] = json!(i.to_string());
            }
            tasks.spawn(async move {
                barrier.wait().await;
                let start = std::time::Instant::now();
                let (status, _, reply) = http_json(
                    addr,
                    method,
                    &format!("/v2/kv/test/{key}"),
                    Some("tok-client"),
                    &[],
                    Some(body),
                )
                .await;
                assert_eq!(status, StatusCode::OK, "{reply}");
                (reply, start.elapsed())
            });
        }
        let mut latencies = Vec::new();
        let mut versions = std::collections::BTreeSet::new();
        let mut observations = std::collections::BTreeSet::new();
        while let Some(task) = tasks.join_next().await {
            let (reply, elapsed) = task.unwrap();
            latencies.push(elapsed);
            if method == Method::PUT {
                assert!(versions.insert(reply["seq"].as_u64().unwrap()));
            } else if reply["swapped"] == true {
                assert!(versions.insert(reply["version"].as_u64().unwrap()));
                assert!(observations.insert(reply["actual_b64"].as_str().map(str::to_owned)));
            } else {
                assert_eq!(reply["swapped"], false);
                assert_eq!(
                    reply["actual_b64"],
                    if body["op"] == "INC" { "MjM=" } else { "MA==" }
                );
            }
        }
        assert_eq!(versions.len(), expected_writes);
        latencies.sort();
        eprintln!(
            "100 concurrent {method} {}: applied={} p50={:?} p95={:?} max={:?}",
            body["op"],
            versions.len(),
            latencies[49],
            latencies[94],
            latencies[99]
        );
        applied += expected_writes;
        wait_for_status(router.admin_addr(), "adm-drain", |s| {
            s["shadow_applied_total"] == applied && s["shadow_queue_depth"] == 0
        })
        .await;
        let primary = a.storage.get("test", key.as_bytes()).unwrap().unwrap();
        let shadow = b.storage.get("test", key.as_bytes()).unwrap().unwrap();
        assert_eq!(shadow.value, primary.value);
        assert_eq!(shadow.meta.ts_ms, primary.meta.ts_ms);
    }
    assert_eq!(a.storage.meta_scan_prefix(b"idem:ord:").unwrap().len(), 8);
    let request = json!({"op":"CAS","expected_value_utf8":"0","value_b64":"AP8="});
    let (_, _, first) = http_json(
        addr,
        Method::POST,
        "/v2/kv/test/quota",
        Some("tok-client"),
        &[("x-membus-idempotency-key", "exchange")],
        Some(request.clone()),
    )
    .await;
    assert_eq!(first["swapped"], true);
    let (status, _, swapped) = http_json(
        addr,
        Method::POST,
        "/v2/kv/test/quota",
        Some("tok-client"),
        &[],
        Some(json!({"op":"swap","value_utf8":"last"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(swapped["actual_b64"], "AP8=");
    let (_, headers, replay) = http_json(
        addr,
        Method::POST,
        "/v2/kv/test/quota",
        Some("tok-client"),
        &[("x-membus-idempotency-key", "exchange")],
        Some(request),
    )
    .await;
    assert_eq!(headers["x-membus-idempotent-replay"], "true");
    assert_eq!(first, replay);
    let (status, _, miss) = http_json(
        addr,
        Method::POST,
        "/v2/kv/test/quota",
        Some("tok-client"),
        &[],
        Some(json!({"op":"cas","expected_seq":first["version"],"value_utf8":"stale"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(miss["swapped"], false);
    assert_eq!(miss["version"], swapped["version"]);
    let (status, _, _) = http_json(
        addr,
        Method::POST,
        "/v2/kv/test/quota",
        Some("tok-client"),
        &[],
        Some(json!({"op":"inc","max_capp":1})),
    )
    .await;
    assert!(status.is_client_error());
    wait_for_status(router.admin_addr(), "adm-drain", |s| {
        s["shadow_applied_total"] == applied + 2 && s["shadow_queue_depth"] == 0
    })
    .await;
    assert_eq!(
        b.storage.get("test", b"quota").unwrap().unwrap().value,
        b"last"
    );
    router.shutdown().await;
    a.shutdown().await;
    b.shutdown().await;
}

async fn start_router(slot_a: SocketAddr, slot_b: SocketAddr, admin_token: &str) -> RouterHandle {
    let mut cfg = RouterConfig {
        data_listen: "127.0.0.1:0".parse().expect("data addr"),
        admin_listen: "127.0.0.1:0".parse().expect("admin addr"),
        slot_a: SlotEndpointConfig::new(format!("http://{slot_a}")),
        slot_b: SlotEndpointConfig::new(format!("http://{slot_b}")),
        admin_inline_token: Some(admin_token.to_owned()),
        shadow: ShadowQueueConfig {
            timeout_ms: 5_000,
            catchup_interval_ms: 60_000,
            ..ShadowQueueConfig::default()
        },
        ..RouterConfig::default()
    };
    cfg.slot_a.inline_token = Some("tok-router-admin".to_owned());
    cfg.slot_b.inline_token = Some("tok-router-admin".to_owned());
    AbRouterServer::start(cfg).await.expect("start router")
}

mod swap_direction {
    use super::*;
    use serde_json::json;

    #[tokio::test]
    async fn cutover_retry_with_from_primary_is_refused_not_reversed() {
        let auth = test_slot_auth();
        let a = EphemeralSlot::start("dir-a", SlotRole::Active, auth.clone()).await;
        let b = EphemeralSlot::start("dir-b", SlotRole::Shadow, auth).await;
        let router = start_router(a.http_addr, b.http_addr, "adm-dir").await;

        let (st, _, _) = http_json(
            router.data_addr(),
            Method::PUT,
            "/v2/kv/dir_ns/k1",
            Some("tok-client"),
            &[],
            Some(json!({"value_utf8": "v1", "ack": "Flush"})),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        wait_for_status(router.admin_addr(), "adm-dir", |s| {
            s["shadow_applied_total"].as_u64().unwrap_or(0) >= 1 && s["shadow_queue_depth"] == 0
        })
        .await;

        // First directed cutover from slot-a -> slot-b succeeds.
        let (st, _, first) = http_json(
            router.admin_addr(),
            Method::POST,
            "/admin/cutover",
            Some("adm-dir"),
            &[],
            Some(json!({"namespaces": ["dir_ns"], "from_primary": "slot-a"})),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{first}");
        assert_eq!(first["new_primary"], "slot-b");

        // Retrying the exact same directed cutover from slot-a returns 409 primary_mismatch
        // naming current_primary == slot-b and does NOT reverse the swap!
        let (st, _, second) = http_json(
            router.admin_addr(),
            Method::POST,
            "/admin/cutover",
            Some("adm-dir"),
            &[],
            Some(json!({"namespaces": ["dir_ns"], "from_primary": "slot-a"})),
        )
        .await;
        assert_eq!(st, StatusCode::CONFLICT, "{second}");
        assert_eq!(second["error"], "primary_mismatch");
        assert_eq!(second["current_primary"], "slot-b");

        // Directed rollback from slot-a while on slot-b is also refused.
        let (st, _, bad_rb) = http_json(
            router.admin_addr(),
            Method::POST,
            "/admin/rollback",
            Some("adm-dir"),
            &[],
            Some(json!({"namespaces": ["dir_ns"], "from_primary": "slot-a"})),
        )
        .await;
        assert_eq!(st, StatusCode::CONFLICT, "{bad_rb}");
        assert_eq!(bad_rb["error"], "primary_mismatch");
        assert_eq!(bad_rb["current_primary"], "slot-b");

        router.shutdown().await;
        a.shutdown().await;
        b.shutdown().await;
    }

    #[tokio::test]
    async fn rollback_without_from_primary_keeps_legacy_toggle() {
        let auth = test_slot_auth();
        let a = EphemeralSlot::start("leg-a", SlotRole::Active, auth.clone()).await;
        let b = EphemeralSlot::start("leg-b", SlotRole::Shadow, auth).await;
        let router = start_router(a.http_addr, b.http_addr, "adm-leg").await;

        let (st, _, _) = http_json(
            router.data_addr(),
            Method::PUT,
            "/v2/kv/leg_ns/k1",
            Some("tok-client"),
            &[],
            Some(json!({"value_utf8": "v1", "ack": "Flush"})),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        wait_for_status(router.admin_addr(), "adm-leg", |s| {
            s["shadow_applied_total"].as_u64().unwrap_or(0) >= 1 && s["shadow_queue_depth"] == 0
        })
        .await;

        let (st, _, cut) = http_json(
            router.admin_addr(),
            Method::POST,
            "/admin/cutover",
            Some("adm-leg"),
            &[],
            Some(json!({"namespaces": ["leg_ns"]})),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{cut}");
        assert_eq!(cut["new_primary"], "slot-b");

        let (st, _, rb) = http_json(
            router.admin_addr(),
            Method::POST,
            "/admin/rollback",
            Some("adm-leg"),
            &[],
            Some(json!({"namespaces": ["leg_ns"]})),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{rb}");
        assert_eq!(rb["new_primary"], "slot-a");

        router.shutdown().await;
        a.shutdown().await;
        b.shutdown().await;
    }
}

mod swap_detach {
    use super::*;
    use serde_json::json;

    #[tokio::test]
    async fn client_disconnect_mid_swap_completes_or_compensates() {
        let auth = test_slot_auth();
        let a = EphemeralSlot::start("det-a", SlotRole::Active, auth.clone()).await;
        let b = EphemeralSlot::start("det-b", SlotRole::Shadow, auth).await;

        // Place a tiny delaying reverse proxy in front of slot-a so /v2/admin/role fencing
        // completes, and then the next /v2/health poll is delayed long enough for our admin
        // client to drop its TCP socket mid-swap.
        let fenced_seen = Arc::new(AtomicBool::new(false));
        let delay_started = Arc::new(Notify::new());
        let release_delay = Arc::new(Notify::new());
        let target_addr = a.http_addr;
        let fenced_clone = Arc::clone(&fenced_seen);
        let delay_started_clone = Arc::clone(&delay_started);
        let release_clone = Arc::clone(&release_delay);

        let proxy_app = AxumRouter::new().fallback(move |req: AxumRequest| {
            let fenced = Arc::clone(&fenced_clone);
            let started = Arc::clone(&delay_started_clone);
            let release = Arc::clone(&release_clone);
            async move {
                let path = req
                    .uri()
                    .path_and_query()
                    .map(|p| p.as_str())
                    .unwrap_or("/")
                    .to_owned();
                let method = req.method().clone();
                let headers = req.headers().clone();
                let body = to_bytes(req.into_body(), 1024 * 1024)
                    .await
                    .unwrap_or_default();

                if path == "/v2/admin/role" {
                    fenced.store(true, Ordering::SeqCst);
                } else if path == "/v2/health" && fenced.swap(false, Ordering::SeqCst) {
                    started.notify_one();
                    release.notified().await;
                }

                let stream = TcpStream::connect(target_addr)
                    .await
                    .expect("proxy connect");
                let (mut sender, conn) =
                    hyper::client::conn::http1::handshake(TokioIo::new(stream))
                        .await
                        .expect("proxy handshake");
                tokio::spawn(async move {
                    let _ = conn.await;
                });
                let mut builder = Request::builder().method(method).uri(path);
                for (k, v) in headers.iter() {
                    builder = builder.header(k, v);
                }
                let upstream_req = builder.body(Full::new(body)).expect("proxy req");
                let upstream_resp = sender.send_request(upstream_req).await.expect("proxy send");
                let status = upstream_resp.status();
                let resp_headers = upstream_resp.headers().clone();
                let resp_bytes = upstream_resp
                    .into_body()
                    .collect()
                    .await
                    .expect("proxy body")
                    .to_bytes();
                let mut out = AxumResponse::builder().status(status);
                for (k, v) in resp_headers.iter() {
                    out = out.header(k, v);
                }
                out.body(axum::body::Body::from(resp_bytes))
                    .unwrap()
                    .into_response()
            }
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("proxy bind");
        let proxy_addr = listener.local_addr().expect("proxy addr");
        let (stop_tx, mut stop_rx) = watch::channel(false);
        let proxy_task = tokio::spawn(async move {
            let _ = axum::serve(listener, proxy_app)
                .with_graceful_shutdown(async move {
                    let _ = stop_rx.changed().await;
                })
                .await;
        });

        let router = start_router(proxy_addr, b.http_addr, "adm-det").await;

        let (st, _, _) = http_json(
            router.data_addr(),
            Method::PUT,
            "/v2/kv/det_ns/k1",
            Some("tok-client"),
            &[],
            Some(json!({"value_utf8": "v1", "ack": "Flush"})),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        wait_for_status(router.admin_addr(), "adm-det", |s| {
            s["shadow_applied_total"].as_u64().unwrap_or(0) >= 1 && s["shadow_queue_depth"] == 0
        })
        .await;

        // Fire POST /admin/cutover on a raw TCP stream, wait until post-fence health poll hits
        // the delay gate, then abruptly drop the client socket!
        let admin_addr = router.admin_addr();
        let client_task = tokio::spawn(async move {
            let stream = TcpStream::connect(admin_addr).await.expect("admin connect");
            let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
                .await
                .expect("admin hs");
            let conn_task = tokio::spawn(async move {
                let _ = conn.await;
            });
            let body = json!({"namespaces": ["det_ns"], "from_primary": "slot-a"}).to_string();
            let req = Request::builder()
                .method(Method::POST)
                .uri("/admin/cutover")
                .header("host", admin_addr.to_string())
                .header(AUTHORIZATION, "Bearer adm-det")
                .header(CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from(body)))
                .expect("cutover req");
            let _ = sender.send_request(req).await;
            conn_task.abort();
        });

        tokio::time::timeout(Duration::from_secs(5), delay_started.notified())
            .await
            .expect("swap did not reach post-fence health poll");
        // Drop the admin HTTP client while the swap is mid-flight!
        client_task.abort();
        tokio::time::sleep(Duration::from_millis(50)).await;
        release_delay.notify_one();

        // Wait for the detached swap task to finish (slot-b becomes primary and Active, slot-a Shadow).
        wait_for_status(router.admin_addr(), "adm-det", |s| {
            s["primary_slot"] == "slot-b"
        })
        .await;
        let (_, _, ha) = http_json(
            a.http_addr,
            Method::GET,
            "/v2/health",
            Some("tok-router-admin"),
            &[],
            None,
        )
        .await;
        let (_, _, hb) = http_json(
            b.http_addr,
            Method::GET,
            "/v2/health",
            Some("tok-router-admin"),
            &[],
            None,
        )
        .await;
        assert_eq!(ha["slot_role"], "shadow", "slot-a should be Shadow: {ha}");
        assert_eq!(hb["slot_role"], "active", "slot-b should be Active: {hb}");

        let _ = stop_tx.send(true);
        let _ = proxy_task.await;
        router.shutdown().await;
        a.shutdown().await;
        b.shutdown().await;
    }

    struct PostFenceDelayProxy {
        addr: SocketAddr,
        armed: Arc<AtomicBool>,
        delay_started: Arc<Notify>,
        release_delay: Arc<Notify>,
        stop_tx: watch::Sender<bool>,
        task: tokio::task::JoinHandle<()>,
    }

    impl PostFenceDelayProxy {
        async fn start(target_addr: SocketAddr, initially_armed: bool) -> Self {
            let armed = Arc::new(AtomicBool::new(initially_armed));
            let fenced_seen = Arc::new(AtomicBool::new(false));
            let delay_started = Arc::new(Notify::new());
            let release_delay = Arc::new(Notify::new());

            let armed_clone = Arc::clone(&armed);
            let fenced_clone = Arc::clone(&fenced_seen);
            let delay_started_clone = Arc::clone(&delay_started);
            let release_clone = Arc::clone(&release_delay);

            let proxy_app = AxumRouter::new().fallback(move |req: AxumRequest| {
                let armed = Arc::clone(&armed_clone);
                let fenced = Arc::clone(&fenced_clone);
                let started = Arc::clone(&delay_started_clone);
                let release = Arc::clone(&release_clone);
                async move {
                    let path = req
                        .uri()
                        .path_and_query()
                        .map(|p| p.as_str())
                        .unwrap_or("/")
                        .to_owned();
                    let method = req.method().clone();
                    let headers = req.headers().clone();
                    let body = to_bytes(req.into_body(), 1024 * 1024)
                        .await
                        .unwrap_or_default();

                    if path == "/v2/admin/role" && armed.load(Ordering::SeqCst) {
                        fenced.store(true, Ordering::SeqCst);
                    } else if path == "/v2/health" && fenced.swap(false, Ordering::SeqCst) {
                        started.notify_one();
                        release.notified().await;
                    }

                    let stream = connect_loopback(target_addr).await;
                    let (mut sender, conn) =
                        hyper::client::conn::http1::handshake(TokioIo::new(stream))
                            .await
                            .expect("proxy handshake");
                    tokio::spawn(async move {
                        let _ = conn.await;
                    });
                    let mut builder = Request::builder().method(method).uri(path);
                    for (k, v) in headers.iter() {
                        builder = builder.header(k, v);
                    }
                    let upstream_req = builder.body(Full::new(body)).expect("proxy req");
                    let upstream_resp =
                        sender.send_request(upstream_req).await.expect("proxy send");
                    let status = upstream_resp.status();
                    let resp_headers = upstream_resp.headers().clone();
                    let resp_bytes = upstream_resp
                        .into_body()
                        .collect()
                        .await
                        .expect("proxy body")
                        .to_bytes();
                    let mut out = AxumResponse::builder().status(status);
                    for (k, v) in resp_headers.iter() {
                        out = out.header(k, v);
                    }
                    out.body(axum::body::Body::from(resp_bytes))
                        .unwrap()
                        .into_response()
                }
            });

            let listener = TcpListener::bind("127.0.0.1:0").await.expect("proxy bind");
            let addr = listener.local_addr().expect("proxy addr");
            let (stop_tx, mut stop_rx) = watch::channel(false);
            let task = tokio::spawn(async move {
                let _ = axum::serve(listener, proxy_app)
                    .with_graceful_shutdown(async move {
                        let _ = stop_rx.changed().await;
                    })
                    .await;
            });

            Self {
                addr,
                armed,
                delay_started,
                release_delay,
                stop_tx,
                task,
            }
        }

        async fn shutdown(self) {
            let _ = self.stop_tx.send(true);
            let _ = self.task.await;
        }
    }

    async fn send_raw_admin_post(
        admin_addr: SocketAddr,
        token: &str,
        path: &str,
        body: &str,
    ) -> TcpStream {
        use tokio::io::AsyncWriteExt;
        let mut stream = connect_loopback(admin_addr).await;
        let raw = format!(
            "POST {path} HTTP/1.1\r\n\
             Host: {admin_addr}\r\n\
             Authorization: Bearer {token}\r\n\
             Content-Type: application/json\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\r\n\
             {body}",
            body.len()
        );
        stream
            .write_all(raw.as_bytes())
            .await
            .expect("write raw admin post");
        stream.flush().await.expect("flush raw admin post");
        stream
    }

    async fn slot_role_direct(addr: SocketAddr) -> String {
        let (st, _, body) = http_json(
            addr,
            Method::GET,
            "/v2/health",
            Some("tok-router-admin"),
            &[],
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "direct health failed: {body}");
        body["slot_role"]
            .as_str()
            .expect("slot_role string")
            .to_owned()
    }

    async fn wait_for_direct_slot_role(addr: SocketAddr, expected: &str) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let role = slot_role_direct(addr).await;
            if role == expected {
                return;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for {addr} slot_role='{expected}', last='{role}'"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    #[tokio::test]
    async fn detached_cutover_shutdown_errors_at_deadline_and_succeeds_when_released() {
        // Case 1: Detached cutover still blocked at shutdown deadline MUST return an explicit
        // incomplete-drain error (never Ok while both slots are Shadow) and MUST NOT abort
        // the fenced swap.
        let auth = test_slot_auth();
        let a = EphemeralSlot::start("det-cut-dl-a", SlotRole::Active, auth.clone()).await;
        let b = EphemeralSlot::start("det-cut-dl-b", SlotRole::Shadow, auth.clone()).await;
        let proxy_a = PostFenceDelayProxy::start(a.http_addr, true).await;
        let router = start_router(proxy_a.addr, b.http_addr, "adm-det-cut").await;

        let (st, _, _) = http_json(
            router.data_addr(),
            Method::PUT,
            "/v2/kv/det_ns/k1",
            Some("tok-client"),
            &[],
            Some(json!({"value_utf8": "v1", "ack": "Flush"})),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        wait_for_status(router.admin_addr(), "adm-det-cut", |s| {
            s["shadow_applied_total"].as_u64().unwrap_or(0) >= 1 && s["shadow_queue_depth"] == 0
        })
        .await;

        let body = json!({"namespaces": ["det_ns"], "from_primary": "slot-a"}).to_string();
        let stream =
            send_raw_admin_post(router.admin_addr(), "adm-det-cut", "/admin/cutover", &body).await;
        tokio::time::timeout(Duration::from_secs(5), proxy_a.delay_started.notified())
            .await
            .expect("cutover did not reach post-fence health poll");
        assert_eq!(slot_role_direct(a.http_addr).await, "shadow");
        assert_eq!(slot_role_direct(b.http_addr).await, "shadow");

        // Explicitly close the admin TCP connection so the HTTP handler drops and detaches the swap.
        drop(stream);
        tokio::time::sleep(Duration::from_millis(50)).await;

        let started = tokio::time::Instant::now();
        let err = router
            .shutdown_with_timeout(Duration::from_secs(1))
            .await
            .expect_err(
                "shutdown must not report success while a detached cutover is still in flight",
            );
        let elapsed = started.elapsed();
        let msg = err.to_string();
        assert!(
            msg.contains("admitted admin swap") && msg.contains("drain deadline"),
            "unexpected shutdown error: {msg}"
        );
        assert!(
            !msg.contains("admin listener drain timed out"),
            "admin HTTP handler should have already dropped on client disconnect: {msg}"
        );
        assert!(
            elapsed >= Duration::from_millis(800),
            "shutdown returned before waiting to deadline: {elapsed:?}"
        );
        assert_eq!(slot_role_direct(a.http_addr).await, "shadow");
        assert_eq!(slot_role_direct(b.http_addr).await, "shadow");

        // Releasing the gate on the still-running runtime lets the un-aborted swap complete cleanly.
        proxy_a.release_delay.notify_one();
        wait_for_direct_slot_role(b.http_addr, "active").await;
        assert_eq!(slot_role_direct(a.http_addr).await, "shadow");

        proxy_a.shutdown().await;
        a.shutdown().await;
        b.shutdown().await;

        // Case 2: Releasing early (including with a queued lock-waiter swap) completes the swap
        // cleanly and lets shutdown return Ok(()).
        let a2 = EphemeralSlot::start("det-cut-ok-a", SlotRole::Active, auth.clone()).await;
        let b2 = EphemeralSlot::start("det-cut-ok-b", SlotRole::Shadow, auth).await;
        let proxy_a2 = PostFenceDelayProxy::start(a2.http_addr, true).await;
        let router2 = start_router(proxy_a2.addr, b2.http_addr, "adm-det-cut2").await;

        let (st, _, _) = http_json(
            router2.data_addr(),
            Method::PUT,
            "/v2/kv/det_ns/k1",
            Some("tok-client"),
            &[],
            Some(json!({"value_utf8": "v1", "ack": "Flush"})),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        wait_for_status(router2.admin_addr(), "adm-det-cut2", |s| {
            s["shadow_applied_total"].as_u64().unwrap_or(0) >= 1 && s["shadow_queue_depth"] == 0
        })
        .await;

        let s1 = send_raw_admin_post(
            router2.admin_addr(),
            "adm-det-cut2",
            "/admin/cutover",
            &body,
        )
        .await;
        tokio::time::timeout(Duration::from_secs(5), proxy_a2.delay_started.notified())
            .await
            .expect("second cutover did not reach post-fence health poll");

        // Queue a second swap waiting on `cutover_lock` (without `from_primary`) and disconnect both.
        let waiter_body = json!({"namespaces": ["det_ns"]}).to_string();
        let s2 = send_raw_admin_post(
            router2.admin_addr(),
            "adm-det-cut2",
            "/admin/cutover",
            &waiter_body,
        )
        .await;
        let wait_admit_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while router2.runtime().active_admin_swaps() < 2 {
            assert!(
                tokio::time::Instant::now() < wait_admit_deadline,
                "lock waiter swap was not registered"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        drop(s1);
        drop(s2);
        tokio::time::sleep(Duration::from_millis(50)).await;

        let release_clone = Arc::clone(&proxy_a2.release_delay);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(150)).await;
            release_clone.notify_one();
        });

        router2
            .shutdown_with_timeout(Duration::from_secs(5))
            .await
            .expect("releasing before deadline should allow clean shutdown");
        assert_eq!(slot_role_direct(a2.http_addr).await, "shadow");
        assert_eq!(slot_role_direct(b2.http_addr).await, "active");

        proxy_a2.shutdown().await;
        a2.shutdown().await;
        b2.shutdown().await;
    }

    #[tokio::test]
    async fn detached_rollback_shutdown_errors_at_deadline_and_succeeds_when_released() {
        let auth = test_slot_auth();

        // Case 1: Detached rollback blocked at shutdown deadline returns an explicit error
        // while both slots remain Shadow, and still completes once released.
        let a = EphemeralSlot::start("det-rb-dl-a", SlotRole::Active, auth.clone()).await;
        let b = EphemeralSlot::start("det-rb-dl-b", SlotRole::Shadow, auth.clone()).await;
        let proxy_b = PostFenceDelayProxy::start(b.http_addr, false).await;
        let router = start_router(a.http_addr, proxy_b.addr, "adm-det-rb").await;

        let (st, _, _) = http_json(
            router.data_addr(),
            Method::PUT,
            "/v2/kv/det_rb_ns/k1",
            Some("tok-client"),
            &[],
            Some(json!({"value_utf8": "v1", "ack": "Flush"})),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        wait_for_status(router.admin_addr(), "adm-det-rb", |s| {
            s["shadow_applied_total"].as_u64().unwrap_or(0) >= 1 && s["shadow_queue_depth"] == 0
        })
        .await;

        let (st, _, cut) = http_json(
            router.admin_addr(),
            Method::POST,
            "/admin/cutover",
            Some("adm-det-rb"),
            &[],
            Some(json!({"namespaces": ["det_rb_ns"], "from_primary": "slot-a"})),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "initial cutover failed: {cut}");

        // Arm the post-fence delay on slot-b before triggering /admin/rollback.
        proxy_b.armed.store(true, Ordering::SeqCst);
        let rb_body = json!({"namespaces": ["det_rb_ns"], "from_primary": "slot-b"}).to_string();
        let stream = send_raw_admin_post(
            router.admin_addr(),
            "adm-det-rb",
            "/admin/rollback",
            &rb_body,
        )
        .await;
        tokio::time::timeout(Duration::from_secs(5), proxy_b.delay_started.notified())
            .await
            .expect("rollback did not reach post-fence health poll");
        assert_eq!(slot_role_direct(a.http_addr).await, "shadow");
        assert_eq!(slot_role_direct(b.http_addr).await, "shadow");

        drop(stream);
        tokio::time::sleep(Duration::from_millis(50)).await;

        let started = tokio::time::Instant::now();
        let err = router
            .shutdown_with_timeout(Duration::from_secs(1))
            .await
            .expect_err(
                "shutdown must not report success while a detached rollback is still in flight",
            );
        let elapsed = started.elapsed();
        let msg = err.to_string();
        assert!(
            msg.contains("admitted admin swap") && msg.contains("drain deadline"),
            "unexpected shutdown error: {msg}"
        );
        assert!(
            !msg.contains("admin listener drain timed out"),
            "admin HTTP handler should have already dropped on client disconnect: {msg}"
        );
        assert!(
            elapsed >= Duration::from_millis(800),
            "shutdown returned before waiting to deadline: {elapsed:?}"
        );
        assert_eq!(slot_role_direct(a.http_addr).await, "shadow");
        assert_eq!(slot_role_direct(b.http_addr).await, "shadow");

        proxy_b.release_delay.notify_one();
        wait_for_direct_slot_role(a.http_addr, "active").await;
        assert_eq!(slot_role_direct(b.http_addr).await, "shadow");

        proxy_b.shutdown().await;
        a.shutdown().await;
        b.shutdown().await;

        // Case 2: Releasing early lets the detached rollback finish and shutdown return Ok(()).
        let a2 = EphemeralSlot::start("det-rb-ok-a", SlotRole::Active, auth.clone()).await;
        let b2 = EphemeralSlot::start("det-rb-ok-b", SlotRole::Shadow, auth).await;
        let proxy_b2 = PostFenceDelayProxy::start(b2.http_addr, false).await;
        let router2 = start_router(a2.http_addr, proxy_b2.addr, "adm-det-rb2").await;

        let (st, _, _) = http_json(
            router2.data_addr(),
            Method::PUT,
            "/v2/kv/det_rb_ns/k1",
            Some("tok-client"),
            &[],
            Some(json!({"value_utf8": "v1", "ack": "Flush"})),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        wait_for_status(router2.admin_addr(), "adm-det-rb2", |s| {
            s["shadow_applied_total"].as_u64().unwrap_or(0) >= 1 && s["shadow_queue_depth"] == 0
        })
        .await;
        let (st, _, cut) = http_json(
            router2.admin_addr(),
            Method::POST,
            "/admin/cutover",
            Some("adm-det-rb2"),
            &[],
            Some(json!({"namespaces": ["det_rb_ns"], "from_primary": "slot-a"})),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "initial cutover failed: {cut}");

        proxy_b2.armed.store(true, Ordering::SeqCst);
        let stream2 = send_raw_admin_post(
            router2.admin_addr(),
            "adm-det-rb2",
            "/admin/rollback",
            &rb_body,
        )
        .await;
        tokio::time::timeout(Duration::from_secs(5), proxy_b2.delay_started.notified())
            .await
            .expect("second rollback did not reach post-fence health poll");
        drop(stream2);
        tokio::time::sleep(Duration::from_millis(50)).await;

        let release_clone = Arc::clone(&proxy_b2.release_delay);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(150)).await;
            release_clone.notify_one();
        });

        router2
            .shutdown_with_timeout(Duration::from_secs(5))
            .await
            .expect("releasing detached rollback early should allow clean shutdown");
        assert_eq!(slot_role_direct(a2.http_addr).await, "active");
        assert_eq!(slot_role_direct(b2.http_addr).await, "shadow");

        proxy_b2.shutdown().await;
        a2.shutdown().await;
        b2.shutdown().await;
    }
}

mod catalog_mirror {
    use super::*;
    use base64::Engine as _;
    use serde_json::json;
    use sha2::{Digest, Sha256};

    #[tokio::test]
    async fn cutover_succeeds_after_catalog_registration_and_migration_through_router() {
        let auth = test_slot_auth();
        let a = EphemeralSlot::start("cat-a", SlotRole::Active, auth.clone()).await;
        let b = EphemeralSlot::start("cat-b", SlotRole::Shadow, auth).await;
        let router = start_router(a.http_addr, b.http_addr, "adm-cat").await;

        let s1 = br#"{"version":1}"#;
        let s1_sha: Vec<u8> = Sha256::digest(s1).to_vec();
        let s2 = br#"{"version":2}"#;
        let s2_sha: Vec<u8> = Sha256::digest(s2).to_vec();

        // Register a collection through the router -> marks parity_dirty until catchup syncs catalog.
        let (st, _, reg) = http_json(
            router.data_addr(),
            Method::POST,
            "/v2/catalog/collections",
            Some("tok-router-admin"),
            &[],
            Some(json!({
                "descriptor": {
                    "namespace": "cat_ns",
                    "store_profile": "Kv",
                    "schema_version": 1,
                    "schema_sha256": s1_sha,
                    "schema_bytes": base64::engine::general_purpose::STANDARD.encode(s1),
                    "declared_indexes": [],
                    "retention_policy": {"max_age_secs": null, "max_entries": null},
                    "migration_state": "Active"
                }
            })),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "register_collection failed: {reg}");

        // Begin migration through the router -> cutover MUST be blocked while parity_dirty is true.
        let (st, _, mig) = http_json(
            router.data_addr(),
            Method::POST,
            "/v2/catalog/collections/cat_ns/migrations/begin",
            Some("tok-router-admin"),
            &[],
            Some(json!({
                "expected_version": 1,
                "target_version": 2,
                "target_sha256": s2_sha,
                "target_schema_bytes": s2.to_vec()
            })),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "begin_migration failed: {mig}");

        let (st, _, blocked) = http_json(
            router.admin_addr(),
            Method::POST,
            "/admin/cutover",
            Some("adm-cat"),
            &[],
            Some(json!({"namespaces": ["cat_ns"]})),
        )
        .await;
        assert_eq!(
            st,
            StatusCode::CONFLICT,
            "expected parity_dirty block: {blocked}"
        );
        assert_eq!(blocked["error"], "parity_dirty");

        // /admin/catchup replicates catalog + pending migration to shadow and clears parity_dirty!
        let (st, _, catchup) = http_json(
            router.admin_addr(),
            Method::POST,
            "/admin/catchup",
            Some("adm-cat"),
            &[],
            Some(json!({"namespaces": ["cat_ns"]})),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "catchup failed: {catchup}");
        assert_eq!(catchup["parity_verified"], true, "{catchup}");
        assert_eq!(catchup["parity_dirty"], false, "{catchup}");

        // Now /admin/cutover succeeds and slot-b serves the migrated collection descriptor!
        let (st, _, cut) = http_json(
            router.admin_addr(),
            Method::POST,
            "/admin/cutover",
            Some("adm-cat"),
            &[],
            Some(json!({"namespaces": ["cat_ns"], "from_primary": "slot-a"})),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "cutover failed: {cut}");
        assert_eq!(cut["new_primary"], "slot-b");

        let (st, _, col_b) = http_json(
            b.http_addr,
            Method::GET,
            "/v2/catalog/collections/cat_ns",
            Some("tok-router-admin"),
            &[],
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{col_b}");
        assert_eq!(
            col_b["migration_state"]["Migrating"]["target_version"], 2,
            "{col_b}"
        );

        router.shutdown().await;
        a.shutdown().await;
        b.shutdown().await;
    }
}

mod idem_continuity {
    use super::*;
    use serde_json::json;

    #[tokio::test]
    async fn keyed_inc_lost_reply_cutover_resend_replays_receipt() {
        let auth = test_slot_auth();
        let a = EphemeralSlot::start("idem-a", SlotRole::Active, auth.clone()).await;
        let b = EphemeralSlot::start("idem-b", SlotRole::Shadow, auth).await;
        let router = start_router(a.http_addr, b.http_addr, "adm-idem").await;

        let req = json!({"op": "fetch_add", "amount": 1, "ack": "Flush"});
        let (st, hdrs1, first) = http_json(
            router.data_addr(),
            Method::POST,
            "/v2/kv/idem_ns/counter",
            Some("tok-client"),
            &[("x-membus-idempotency-key", "inc-lost-reply-1")],
            Some(req.clone()),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{first}");
        assert_eq!(first["swapped"], true);
        assert!(hdrs1.get("x-membus-idempotent-replay").is_none());

        wait_for_status(router.admin_addr(), "adm-idem", |s| {
            s["shadow_applied_total"].as_u64().unwrap_or(0) >= 1 && s["shadow_queue_depth"] == 0
        })
        .await;

        let (st, _, cut) = http_json(
            router.admin_addr(),
            Method::POST,
            "/admin/cutover",
            Some("adm-idem"),
            &[],
            Some(json!({"namespaces": ["idem_ns"], "from_primary": "slot-a"})),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{cut}");
        assert_eq!(cut["new_primary"], "slot-b");

        // Resend the exact same keyed fetch_add after cutover to slot-b: must replay original receipt!
        let (st, hdrs2, replay) = http_json(
            router.data_addr(),
            Method::POST,
            "/v2/kv/idem_ns/counter",
            Some("tok-client"),
            &[("x-membus-idempotency-key", "inc-lost-reply-1")],
            Some(req),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{replay}");
        assert_eq!(
            hdrs2
                .get("x-membus-idempotent-replay")
                .and_then(|v| v.to_str().ok()),
            Some("true")
        );
        assert_eq!(replay, first);
        assert_eq!(
            b.storage.get("idem_ns", b"counter").unwrap().unwrap().value,
            b"1",
            "counter must remain 1 (not double-applied)"
        );

        router.shutdown().await;
        a.shutdown().await;
        b.shutdown().await;
    }
}

mod kv_atomic_mirror {
    use super::*;
    use serde_json::json;

    #[tokio::test]
    async fn indexed_key_atomic_exchange_keeps_shadow_postings() {
        let auth = test_slot_auth();
        let a = EphemeralSlot::start("atomic-idx-a", SlotRole::Active, auth.clone()).await;
        let b = EphemeralSlot::start("atomic-idx-b", SlotRole::Shadow, auth).await;
        let router = start_router(a.http_addr, b.http_addr, "adm-atomic-idx").await;

        // 1. Indexed PUT creating an ordered index posting on both A and B.
        let (st, _, body) = http_json(
            router.data_addr(),
            Method::PUT,
            "/v2/kv/at_ns/counter",
            Some("tok-client"),
            &[],
            Some(json!({
                "value_utf8": "10",
                "ack": "Flush",
                "indexes": {
                    "ordered": [{"index_id": "ranks", "sort_key": [0, 42], "summary": []}],
                    "edges": []
                }
            })),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{body}");

        wait_for_status(router.admin_addr(), "adm-atomic-idx", |s| {
            s["shadow_applied_total"].as_u64().unwrap_or(0) >= 1 && s["shadow_queue_depth"] == 0
        })
        .await;

        // 2. Swapped atomic KV exchange (fetch_add +5) through router MUST preserve shadow postings!
        let (st, _, swap_body) = http_json(
            router.data_addr(),
            Method::POST,
            "/v2/kv/at_ns/counter",
            Some("tok-client"),
            &[],
            Some(json!({"op": "fetch_add", "amount": 5, "ack": "Flush"})),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{swap_body}");
        assert_eq!(swap_body["swapped"], true);

        wait_for_status(router.admin_addr(), "adm-atomic-idx", |s| {
            s["shadow_applied_total"].as_u64().unwrap_or(0) >= 2 && s["shadow_queue_depth"] == 0
        })
        .await;

        // Verify both A and B retain the ordered index posting for `counter`!
        let snap_a = a.storage.open_snapshot().unwrap();
        let snap_b = b.storage.open_snapshot().unwrap();
        let ord_a = a
            .storage
            .query_ordered_index(
                &snap_a,
                "at_ns",
                "ranks",
                &membus::OrderedQueryOptions::default(),
            )
            .unwrap();
        let ord_b = b
            .storage
            .query_ordered_index(
                &snap_b,
                "at_ns",
                "ranks",
                &membus::OrderedQueryOptions::default(),
            )
            .unwrap();
        assert_eq!(ord_a.entries.len(), 1);
        assert_eq!(ord_b.entries.len(), 1);
        assert_eq!(ord_b.entries[0].primary_key, b"counter");
        assert_eq!(
            b.storage.get("at_ns", b"counter").unwrap().unwrap().value,
            b"15"
        );

        router.shutdown().await;
        a.shutdown().await;
        b.shutdown().await;
    }
}

mod lease_continuity {
    use super::*;
    use serde_json::json;

    #[tokio::test]
    async fn lease_held_on_a_survives_cutover_and_blocks_second_holder() {
        let auth = test_slot_auth();
        let a = EphemeralSlot::start("lease-a", SlotRole::Active, auth.clone()).await;
        let b = EphemeralSlot::start("lease-b", SlotRole::Shadow, auth).await;
        let router = start_router(a.http_addr, b.http_addr, "adm-lease").await;

        // 1. Holder 1 acquires a lease through the router (lands on slot-a).
        let (st, _, grant) = http_json(
            router.data_addr(),
            Method::POST,
            "/v2/leases/acquire",
            Some("tok-client"),
            &[],
            Some(json!({
                "namespace": "lease_ns",
                "resource": "lock-1",
                "holder": "holder-1",
                "ttl_ms": 30000
            })),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{grant}");
        let gen1 = grant["generation"].as_u64().unwrap();
        assert!(gen1 >= 1);

        // 2. Catch-up + cutover A -> B carries CF_LEASE state & generation to slot-b.
        let (st, _, cu) = http_json(
            router.admin_addr(),
            Method::POST,
            "/admin/catchup",
            Some("adm-lease"),
            &[],
            Some(json!({"namespaces": ["lease_ns"]})),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{cu}");

        let (st, _, cut) = http_json(
            router.admin_addr(),
            Method::POST,
            "/admin/cutover",
            Some("adm-lease"),
            &[],
            Some(json!({"namespaces": ["lease_ns"], "from_primary": "slot-a"})),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{cut}");
        assert_eq!(cut["new_primary"], "slot-b");

        // 3. Second holder attempting to acquire the still-live lease on slot-b MUST be refused (409)!
        let (st, _, conflict) = http_json(
            router.data_addr(),
            Method::POST,
            "/v2/leases/acquire",
            Some("tok-client"),
            &[],
            Some(json!({
                "namespace": "lease_ns",
                "resource": "lock-1",
                "holder": "holder-2",
                "ttl_ms": 30000
            })),
        )
        .await;
        assert_eq!(st, StatusCode::CONFLICT, "{conflict}");
        assert_eq!(conflict["error"], "lease_held");

        router.shutdown().await;
        a.shutdown().await;
        b.shutdown().await;
    }
}

mod parity_index {
    use super::*;
    use serde_json::json;

    #[tokio::test]
    async fn posting_divergence_blocks_swap() {
        let auth = test_slot_auth();
        let a = EphemeralSlot::start("pidx-a", SlotRole::Active, auth.clone()).await;
        let b = EphemeralSlot::start("pidx-b", SlotRole::Shadow, auth).await;
        let router = start_router(a.http_addr, b.http_addr, "adm-pidx").await;

        // Indexed write through router mirrors cleanly to both A and B.
        let (st, _, _) = http_json(
            router.data_addr(),
            Method::PUT,
            "/v2/kv/pidx_ns/k1",
            Some("tok-client"),
            &[],
            Some(json!({
                "value_utf8": "same-bytes",
                "ack": "Flush",
                "indexes": {
                    "ordered": [{"index_id": "score", "sort_key": [0, 7], "summary": []}],
                    "edges": []
                }
            })),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        wait_for_status(router.admin_addr(), "adm-pidx", |s| {
            s["shadow_applied_total"].as_u64().unwrap_or(0) >= 1 && s["shadow_queue_depth"] == 0
        })
        .await;

        // Induce posting divergence directly on shadow B via Admin replicated apply with
        // identical value bytes, preserve_indexes=false, and indexes=null.
        let val_sha: [u8; 32] = {
            use sha2::{Digest, Sha256};
            Sha256::digest(b"same-bytes").into()
        };
        let (st, _, aresp) = http_json(
            b.http_addr,
            Method::POST,
            "/v2/replication/apply",
            Some("tok-router-admin"),
            &[],
            Some(json!({
                "delta": {
                    "stamp": {
                        "timestamp_ms": 9_999_999_999_999u64,
                        "origin_node_id": "admin-drift",
                        "origin_seq": 99,
                        "value_sha256": val_sha.to_vec()
                    },
                    "namespace": "pidx_ns",
                    "key": b"k1".to_vec(),
                    "op": {"Put": {"value": b"same-bytes".to_vec()}},
                    "preserve_indexes": false,
                    "indexes": null,
                    "search_op": null
                },
                "ack": "Flush"
            })),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{aresp}");
        assert_eq!(aresp["applied"], true);

        // /admin/parity MUST report match=false despite identical KV bytes!
        let (st, _, par) = http_json(
            router.admin_addr(),
            Method::POST,
            "/admin/parity",
            Some("adm-pidx"),
            &[],
            Some(json!({"namespaces": ["pidx_ns"]})),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{par}");
        assert_eq!(par["match"], false, "{par}");

        // /admin/cutover MUST refuse with 409 conflict due to index-digest parity mismatch!
        let (st, _, cut) = http_json(
            router.admin_addr(),
            Method::POST,
            "/admin/cutover",
            Some("adm-pidx"),
            &[],
            Some(json!({"namespaces": ["pidx_ns"], "from_primary": "slot-a"})),
        )
        .await;
        assert_eq!(st, StatusCode::CONFLICT, "{cut}");
        assert_eq!(cut["error"], "conflict", "{cut}");

        router.shutdown().await;
        a.shutdown().await;
        b.shutdown().await;
    }
}

mod apply_outcome {
    use super::*;
    use serde_json::json;

    #[tokio::test]
    async fn shadow_holding_newer_stamp_marks_parity_dirty() {
        let auth = test_slot_auth();
        let a = EphemeralSlot::start("ao-a", SlotRole::Active, auth.clone()).await;
        let b = EphemeralSlot::start("ao-b", SlotRole::Shadow, auth).await;

        let router = start_router(a.http_addr, b.http_addr, "adm-ao").await;

        // Seed shadow B directly with a far-future LWW stamp for `ao_ns/k1` while router is clean.
        let future_val = b"shadow-newer".to_vec();
        let future_sha: [u8; 32] = {
            use sha2::{Digest, Sha256};
            Sha256::digest(&future_val).into()
        };
        let (st, _, aresp) = http_json(
            b.http_addr,
            Method::POST,
            "/v2/replication/apply",
            Some("tok-router-admin"),
            &[],
            Some(json!({
                "delta": {
                    "stamp": {
                        "timestamp_ms": 9_999_999_999_000u64,
                        "origin_node_id": "future-peer",
                        "origin_seq": 1,
                        "value_sha256": future_sha.to_vec()
                    },
                    "namespace": "ao_ns",
                    "key": b"k1".to_vec(),
                    "op": {"Put": {"value": future_val}},
                    "preserve_indexes": false,
                    "indexes": null,
                    "search_op": null
                },
                "ack": "Flush"
            })),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{aresp}");
        assert_eq!(aresp["outcome"], "applied");

        // Write `ao_ns/k1` through router (Primary A has normal wall-clock HLC < far-future stamp).
        let (st, _, _) = http_json(
            router.data_addr(),
            Method::PUT,
            "/v2/kv/ao_ns/k1",
            Some("tok-client"),
            &[],
            Some(json!({"value_utf8": "primary-older", "ack": "Flush"})),
        )
        .await;
        assert_eq!(st, StatusCode::OK);

        // Shadow rejects as `outcome: "stale"`, incrementing shadow_unapplied_total & setting parity_dirty!
        wait_for_status(router.admin_addr(), "adm-ao", |s| {
            s["shadow_unapplied_total"].as_u64().unwrap_or(0) >= 1 && s["parity_dirty"] == true
        })
        .await;

        router.shutdown().await;
        a.shutdown().await;
        b.shutdown().await;
    }

    #[tokio::test]
    async fn rewind_replay_duplicates_do_not_dirty_parity() {
        let auth = test_slot_auth();
        let a = EphemeralSlot::start("dup-a", SlotRole::Active, auth.clone()).await;
        let b = EphemeralSlot::start("dup-b", SlotRole::Shadow, auth).await;
        let router = start_router(a.http_addr, b.http_addr, "adm-dup").await;

        let (st, _, _) = http_json(
            router.data_addr(),
            Method::PUT,
            "/v2/kv/dup_ns/k1",
            Some("tok-client"),
            &[],
            Some(json!({"value_utf8": "v1", "ack": "Flush"})),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        wait_for_status(router.admin_addr(), "adm-dup", |s| {
            s["shadow_applied_total"].as_u64().unwrap_or(0) >= 1 && s["shadow_queue_depth"] == 0
        })
        .await;

        // Rewind catch-up from seq 0 replays the exact same stamp -> Duplicate outcome -> stays clean!
        let (st, _, cu) = http_json(
            router.admin_addr(),
            Method::POST,
            "/admin/catchup",
            Some("adm-dup"),
            &[],
            Some(json!({"namespaces": ["dup_ns"], "from_seq": 0})),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{cu}");
        assert_eq!(cu["parity_dirty"], false);

        let (st, _, status) = http_json(
            router.admin_addr(),
            Method::GET,
            "/admin/status",
            Some("adm-dup"),
            &[],
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(status["shadow_unapplied_total"], 0);
        assert_eq!(status["parity_dirty"], false);

        router.shutdown().await;
        a.shutdown().await;
        b.shutdown().await;
    }
}

mod bind_guard {
    use super::*;

    #[test]
    fn non_loopback_admin_without_token_refused_even_with_override() {
        let cfg = RouterConfig {
            admin_listen: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 8081),
            allow_insecure_non_loopback: true,
            allow_insecure_admin_non_loopback: true,
            tls_terminated_by_proxy: true,
            ..RouterConfig::default()
        };
        assert!(validate_router_bind_security(&cfg).is_err());

        let mut with_token = cfg.clone();
        with_token.admin_inline_token = Some("adm-secret".to_owned());
        assert!(validate_router_bind_security(&with_token).is_ok());

        let mut no_tls = RouterConfig {
            admin_listen: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 8081),
            admin_inline_token: Some("adm-secret".to_owned()),
            ..RouterConfig::default()
        };
        assert!(validate_router_bind_security(&no_tls).is_err());
        no_tls.allow_insecure_admin_non_loopback = true;
        assert!(validate_router_bind_security(&no_tls).is_ok());
    }

    #[test]
    fn non_loopback_data_requires_tls_assertion_or_data_override() {
        let mut cfg = RouterConfig {
            data_listen: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 8080),
            ..RouterConfig::default()
        };
        cfg.slot_a.inline_token = Some("tok-a".to_owned());
        cfg.slot_b.inline_token = Some("tok-b".to_owned());
        // Upstream slot tokens alone are NOT enough without TLS assertion or data override.
        assert!(validate_router_bind_security(&cfg).is_err());

        let mut with_tls_assert = cfg.clone();
        with_tls_assert.tls_terminated_by_proxy = true;
        assert!(validate_router_bind_security(&with_tls_assert).is_ok());

        let mut with_data_override = cfg;
        with_data_override.allow_insecure_data_non_loopback = true;
        assert!(validate_router_bind_security(&with_data_override).is_ok());
    }
}

mod restart {
    use super::*;
    use membus::{Ack, ExpectedVersion};
    use serde_json::json;

    #[tokio::test]
    async fn fresh_router_starts_dirty_and_clears_after_verified_catchup() {
        let auth = test_slot_auth();
        let a = EphemeralSlot::start("rst-a", SlotRole::Active, auth.clone()).await;
        let b = EphemeralSlot::start("rst-b", SlotRole::Shadow, auth).await;

        // Seed divergent state with EQUAL latest_seq == 1 on both slots!
        a.storage
            .put("rst_ns", b"k1", b"from-a", Ack::Flush, ExpectedVersion::Any)
            .unwrap();
        let b_val = b"from-b".to_vec();
        let b_sha: [u8; 32] = {
            use sha2::{Digest, Sha256};
            Sha256::digest(&b_val).into()
        };
        b.storage
            .apply_replicated_delta(
                "rst-b",
                &membus::ReplicatedDelta {
                    stamp: membus::ReplicationStamp {
                        timestamp_ms: 1,
                        origin_node_id: "seed-old".to_owned(),
                        origin_seq: 1,
                        value_sha256: b_sha,
                    },
                    namespace: "rst_ns".to_owned(),
                    key: b"k1".to_vec(),
                    op: membus::MutationOp::Put { value: b_val },
                    preserve_indexes: false,
                    indexes: None,
                    search_op: None,
                    idempotency_receipt: None,
                },
                Ack::Flush,
            )
            .unwrap();
        assert_eq!(a.storage.latest_seq(), 1);
        assert_eq!(b.storage.latest_seq(), 1);

        // Start a fresh router with long catchup interval so we observe immediate startup state.
        let mut cfg = RouterConfig {
            data_listen: "127.0.0.1:0".parse().unwrap(),
            admin_listen: "127.0.0.1:0".parse().unwrap(),
            slot_a: SlotEndpointConfig::new(format!("http://{}", a.http_addr)),
            slot_b: SlotEndpointConfig::new(format!("http://{}", b.http_addr)),
            initial_primary: SlotId::SlotA,
            admin_inline_token: Some("adm-rst".to_owned()),
            shadow: ShadowQueueConfig {
                catchup_interval_ms: 60_000,
                ..ShadowQueueConfig::default()
            },
            ..RouterConfig::default()
        };
        cfg.slot_a.inline_token = Some("tok-router-admin".to_owned());
        cfg.slot_b.inline_token = Some("tok-router-admin".to_owned());
        let router = AbRouterServer::start(cfg).await.unwrap();

        let (st, _, status) = http_json(
            router.admin_addr(),
            Method::GET,
            "/admin/status",
            Some("adm-rst"),
            &[],
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(status["parity_dirty"], true, "{status}");
        assert_eq!(status["cas_dirty"], true, "{status}");
        assert_eq!(status["dirty_reason"], "startup", "{status}");

        // Cutover MUST be refused while startup parity is dirty.
        let (st, _, cut_err) = http_json(
            router.admin_addr(),
            Method::POST,
            "/admin/cutover",
            Some("adm-rst"),
            &[],
            Some(json!({"namespaces": ["rst_ns"], "from_primary": "slot-a"})),
        )
        .await;
        assert_eq!(st, StatusCode::CONFLICT, "{cut_err}");
        assert_eq!(cut_err["error"], "parity_dirty");

        // Verified catch-up replays A -> B, verifies Full parity, and clears dirty state!
        let (st, _, cu) = http_json(
            router.admin_addr(),
            Method::POST,
            "/admin/catchup",
            Some("adm-rst"),
            &[],
            Some(json!({"namespaces": ["rst_ns"]})),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{cu}");
        assert_eq!(cu["parity_dirty"], false);
        assert_eq!(cu["parity_verified"], true);
        assert_eq!(
            b.storage.get("rst_ns", b"k1").unwrap().unwrap().value,
            b"from-a"
        );

        router.shutdown().await;
        a.shutdown().await;
        b.shutdown().await;
    }

    #[tokio::test]
    async fn catchup_below_log_horizon_reports_log_gap() {
        let auth = test_slot_auth();
        let a = EphemeralSlot::start("gap-a", SlotRole::Active, auth.clone()).await;
        let b = EphemeralSlot::start("gap-b", SlotRole::Shadow, auth).await;

        // Seed 3 commits on A and mirror k1..k3 onto B, then trim A's log past seq 2.
        for i in 1..=3u64 {
            let k = format!("k{i}");
            let v = format!("v{i}");
            a.storage
                .put(
                    "gap_ns",
                    k.as_bytes(),
                    v.as_bytes(),
                    Ack::Flush,
                    ExpectedVersion::Any,
                )
                .unwrap();
            let v_sha: [u8; 32] = {
                use sha2::{Digest, Sha256};
                Sha256::digest(v.as_bytes()).into()
            };
            b.storage
                .apply_replicated_delta(
                    "gap-b",
                    &membus::ReplicatedDelta {
                        stamp: membus::ReplicationStamp {
                            timestamp_ms: 1000 + i,
                            origin_node_id: "gap-a".to_owned(),
                            origin_seq: i,
                            value_sha256: v_sha,
                        },
                        namespace: "gap_ns".to_owned(),
                        key: k.into_bytes(),
                        op: membus::MutationOp::Put {
                            value: v.into_bytes(),
                        },
                        preserve_indexes: false,
                        indexes: None,
                        search_op: None,
                        idempotency_receipt: None,
                    },
                    Ack::Flush,
                )
                .unwrap();
        }
        a.storage.trim_log_before(3).unwrap();

        let mut cfg = RouterConfig {
            data_listen: "127.0.0.1:0".parse().unwrap(),
            admin_listen: "127.0.0.1:0".parse().unwrap(),
            slot_a: SlotEndpointConfig::new(format!("http://{}", a.http_addr)),
            slot_b: SlotEndpointConfig::new(format!("http://{}", b.http_addr)),
            initial_primary: SlotId::SlotA,
            admin_inline_token: Some("adm-gap".to_owned()),
            shadow: ShadowQueueConfig {
                catchup_interval_ms: 60_000,
                ..ShadowQueueConfig::default()
            },
            ..RouterConfig::default()
        };
        cfg.slot_a.inline_token = Some("tok-router-admin".to_owned());
        cfg.slot_b.inline_token = Some("tok-router-admin".to_owned());
        let router = AbRouterServer::start(cfg).await.unwrap();

        // Catch-up from seq 0 hits A's trimmed horizon (2) and MUST return 409 log_gap!
        let (st, _, gap_err) = http_json(
            router.admin_addr(),
            Method::POST,
            "/admin/catchup",
            Some("adm-gap"),
            &[],
            Some(json!({"namespaces": ["gap_ns"]})),
        )
        .await;
        assert_eq!(st, StatusCode::CONFLICT, "{gap_err}");
        assert_eq!(gap_err["error"], "log_gap", "{gap_err}");
        assert!(
            gap_err["message"]
                .as_str()
                .unwrap_or("")
                .contains("earliest_available_seq=3"),
            "{gap_err}"
        );

        // Skipping gap with from_seq=2 WITHOUT full_verify=true MUST be refused (400)!
        let (st, _, bad_skip) = http_json(
            router.admin_addr(),
            Method::POST,
            "/admin/catchup",
            Some("adm-gap"),
            &[],
            Some(json!({"namespaces": ["gap_ns"], "from_seq": 2})),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{bad_skip}");

        // Skipping gap WITH full_verify=true verifies Full digest + CAS and clears parity_dirty!
        let (st, _, ok_skip) = http_json(
            router.admin_addr(),
            Method::POST,
            "/admin/catchup",
            Some("adm-gap"),
            &[],
            Some(json!({"namespaces": ["gap_ns"], "from_seq": 2, "full_verify": true})),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{ok_skip}");
        assert_eq!(ok_skip["parity_dirty"], false);
        assert_eq!(ok_skip["parity_verified"], true);

        router.shutdown().await;
        a.shutdown().await;
        b.shutdown().await;
    }
}

mod search_ops {
    use super::*;
    use serde_json::json;

    #[tokio::test]
    async fn search_write_through_router_then_catchup_then_cutover_succeeds() {
        let auth = test_slot_auth();
        let dir_a = TempDir::new().unwrap();
        let dir_b = TempDir::new().unwrap();

        let make_slot = |dir: &TempDir, node_id: &str, role: SlotRole, auth_cfg: AuthConfig| {
            let signal_cfg = SignalConfig::default();
            let ring = Arc::new(SignalRing::new(signal_cfg));
            let storage = Arc::new(
                RocksDbStorage::open(
                    dir.path(),
                    StorageConfig {
                        bg_sync_interval: None,
                        ..StorageConfig::default()
                    },
                    Arc::clone(&ring) as Arc<dyn SignalPublisher>,
                )
                .unwrap(),
            );
            let search = Arc::new(
                membus::SearchEngine::open(
                    dir.path(),
                    Arc::clone(&storage) as Arc<dyn StorageEngine>,
                    membus::SearchConfig::default(),
                )
                .unwrap(),
            );
            let broker = Arc::new(SignalBroker::new(
                Arc::clone(&storage) as Arc<dyn StorageEngine>,
                ring,
                signal_cfg,
            ));
            let server = MembusServer::new(
                Arc::clone(&storage) as Arc<dyn StorageEngine>,
                broker,
                ServerConfig {
                    initial_slot_role: role,
                    node_id: Some(node_id.to_owned()),
                    ..ServerConfig::default()
                },
            )
            .with_auth(auth_cfg)
            .with_search(Arc::clone(&search));
            (search, server)
        };

        let (_search_a, srv_a) = make_slot(&dir_a, "sops-a", SlotRole::Active, auth.clone());
        let (search_b, srv_b) = make_slot(&dir_b, "sops-b", SlotRole::Shadow, auth);
        let h_a = srv_a
            .bind_http("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let h_b = srv_b
            .bind_http("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let Endpoint::Http(addr_a) = *h_a.endpoint() else {
            panic!()
        };
        let Endpoint::Http(addr_b) = *h_b.endpoint() else {
            panic!()
        };

        let router = start_router(addr_a, addr_b, "adm-sops").await;

        // 1. Standalone POST /v2/search/documents through the router.
        let (st, _, sresp) = http_json(
            router.data_addr(),
            Method::POST,
            "/v2/search/documents",
            Some("tok-client"),
            &[],
            Some(json!({
                "doc": {
                    "namespace": "sops_ns",
                    "doc_id": "standalone-1",
                    "kind": "note",
                    "title": "Standalone Doc",
                    "tags": ["ab"],
                    "body": "StandaloneSearchReplicationToken",
                    "visibility": "Public"
                },
                "ack": "Flush"
            })),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{sresp}");

        // 2. /admin/catchup delivers entry.search_ops via POST /v2/replication/search_ops and clears parity_dirty!
        let (st, _, cu) = http_json(
            router.admin_addr(),
            Method::POST,
            "/admin/catchup",
            Some("adm-sops"),
            &[],
            Some(json!({"namespaces": ["sops_ns"]})),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{cu}");
        assert_eq!(cu["parity_dirty"], false);

        // 3. /admin/cutover succeeds and slot B returns the replicated search document!
        let (st, _, cut) = http_json(
            router.admin_addr(),
            Method::POST,
            "/admin/cutover",
            Some("adm-sops"),
            &[],
            Some(json!({"namespaces": ["sops_ns"], "from_primary": "slot-a"})),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{cut}");
        assert_eq!(cut["new_primary"], "slot-b");

        search_b.flush_sync().unwrap();
        let hits = search_b
            .search(&membus::types::SearchQuery {
                query: "StandaloneSearchReplicationToken".to_owned(),
                mode: membus::types::SearchMode::LiteralSubstring,
                namespace: Some("sops_ns".to_owned()),
                kind: None,
                limit: 10,
            })
            .unwrap();
        assert_eq!(hits.hits.len(), 1);
        assert_eq!(hits.hits[0].doc_id, "standalone-1");

        router.shutdown().await;
        h_a.shutdown().await;
        h_b.shutdown().await;
    }
}

mod swap_scope {
    use super::*;
    use axum::{response::IntoResponse, routing::any, Router};
    use serde_json::json;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[tokio::test]
    async fn swap_refuses_when_primary_catalog_list_fails() {
        let auth = test_slot_auth();
        let a = EphemeralSlot::start("scope-a", SlotRole::Active, auth.clone()).await;
        let b = EphemeralSlot::start("scope-b", SlotRole::Shadow, auth).await;

        let fail_catalog = Arc::new(AtomicBool::new(false));
        let role_called = Arc::new(AtomicBool::new(false));

        // Lightweight HTTP proxy in front of Slot A that can inject 500 on GET /v2/catalog/collections
        // and records whether POST /v2/admin/role was ever invoked.
        let fail_flag = Arc::clone(&fail_catalog);
        let role_flag = Arc::clone(&role_called);
        let upstream_a = a.http_addr;
        let proxy_app = Router::new().fallback(any(move |req: axum::extract::Request| {
            let fail_flag = Arc::clone(&fail_flag);
            let role_flag = Arc::clone(&role_flag);
            async move {
                let path = req.uri().path().to_owned();
                let path_and_query = req
                    .uri()
                    .path_and_query()
                    .map(|pq| pq.as_str().to_owned())
                    .unwrap_or_else(|| path.clone());
                let method = req.method().clone();
                if path == "/v2/admin/role" {
                    role_flag.store(true, Ordering::SeqCst);
                }
                if path == "/v2/catalog/collections" && fail_flag.load(Ordering::SeqCst) {
                    return (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "injected catalog list failure",
                    )
                        .into_response();
                }
                let headers = req.headers().clone();
                let body_bytes = axum::body::to_bytes(req.into_body(), 1024 * 1024)
                    .await
                    .unwrap_or_default();
                let stream = tokio::net::TcpStream::connect(upstream_a).await.unwrap();
                let io = hyper_util::rt::TokioIo::new(stream);
                let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await.unwrap();
                tokio::spawn(async move {
                    let _ = conn.await;
                });
                let mut builder = hyper::Request::builder()
                    .method(method)
                    .uri(path_and_query)
                    .header(hyper::header::HOST, upstream_a.to_string());
                for (k, v) in &headers {
                    if k != hyper::header::HOST && k != hyper::header::CONTENT_LENGTH {
                        builder = builder.header(k, v);
                    }
                }
                let fwd = builder.body(http_body_util::Full::new(body_bytes)).unwrap();
                let resp = sender.send_request(fwd).await.unwrap();
                let status = resp.status();
                let resp_hdrs = resp.headers().clone();
                let resp_body = http_body_util::BodyExt::collect(resp.into_body())
                    .await
                    .unwrap()
                    .to_bytes();
                let mut out = axum::response::Response::builder().status(status);
                for (k, v) in &resp_hdrs {
                    if k != hyper::header::CONTENT_LENGTH && k != hyper::header::TRANSFER_ENCODING {
                        out = out.header(k, v);
                    }
                }
                out.body(axum::body::Body::from(resp_body)).unwrap()
            }
        }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();
        let proxy_task = tokio::spawn(async move {
            let _ = axum::serve(listener, proxy_app).await;
        });

        let router = start_router(proxy_addr, b.http_addr, "adm-scope").await;

        let (st, _, _) = http_json(
            router.data_addr(),
            Method::PUT,
            "/v2/kv/scope_ns/k1",
            Some("tok-client"),
            &[],
            Some(json!({"value_utf8": "v1", "ack": "Flush"})),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        wait_for_status(router.admin_addr(), "adm-scope", |s| {
            s["shadow_applied_total"].as_u64().unwrap_or(0) >= 1 && s["shadow_queue_depth"] == 0
        })
        .await;

        // Inject 500 on primary catalog listing -> cutover MUST return 409 scope_unverifiable BEFORE fencing!
        fail_catalog.store(true, Ordering::SeqCst);
        let (st, _, err_body) = http_json(
            router.admin_addr(),
            Method::POST,
            "/admin/cutover",
            Some("adm-scope"),
            &[],
            Some(json!({"namespaces": ["scope_ns"], "from_primary": "slot-a"})),
        )
        .await;
        assert_eq!(st, StatusCode::CONFLICT, "{err_body}");
        assert_eq!(err_body["error"], "scope_unverifiable", "{err_body}");
        assert!(
            !role_called.load(Ordering::SeqCst),
            "swap must fail closed before fencing outgoing primary"
        );

        router.shutdown().await;
        proxy_task.abort();
        a.shutdown().await;
        b.shutdown().await;
    }

    #[tokio::test]
    async fn cutover_response_reports_mode_and_scope() {
        let auth = test_slot_auth();
        let a = EphemeralSlot::start("mode-a", SlotRole::Active, auth.clone()).await;
        let b = EphemeralSlot::start("mode-b", SlotRole::Shadow, auth).await;
        let router = start_router(a.http_addr, b.http_addr, "adm-mode").await;

        for ns in ["alpha", "beta"] {
            let (st, _, _) = http_json(
                router.data_addr(),
                Method::PUT,
                &format!("/v2/kv/{ns}/k1"),
                Some("tok-client"),
                &[],
                Some(json!({"value_utf8": "v1", "ack": "Flush"})),
            )
            .await;
            assert_eq!(st, StatusCode::OK);
        }
        wait_for_status(router.admin_addr(), "adm-mode", |s| {
            s["shadow_applied_total"].as_u64().unwrap_or(0) >= 2 && s["shadow_queue_depth"] == 0
        })
        .await;

        let (st, _, cut) = http_json(
            router.admin_addr(),
            Method::POST,
            "/admin/cutover",
            Some("adm-mode"),
            &[],
            Some(json!({"namespaces": ["alpha", "beta"], "mode": "full"})),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{cut}");
        assert_eq!(cut["parity_verified"], true);
        assert_eq!(cut["parity_mode"], "full");
        assert_eq!(cut["verified_namespaces"], 2);

        let (st, _, rb) = http_json(
            router.admin_addr(),
            Method::POST,
            "/admin/rollback",
            Some("adm-mode"),
            &[],
            Some(json!({"namespaces": ["alpha", "beta"], "mode": "keys_only"})),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{rb}");
        assert_eq!(rb["parity_verified"], true);
        assert_eq!(rb["parity_mode"], "keys_only");
        assert_eq!(rb["verified_namespaces"], 2);

        router.shutdown().await;
        a.shutdown().await;
        b.shutdown().await;
    }

    #[tokio::test]
    async fn pre_execution_503_busy_refusal_does_not_dirty_parity_while_500_still_dirties() {
        use axum::response::IntoResponse;
        use std::sync::atomic::{AtomicU8, Ordering};

        let auth = test_slot_auth();
        let a = EphemeralSlot::start("busy-a", SlotRole::Active, auth.clone()).await;
        let b = EphemeralSlot::start("busy-b", SlotRole::Shadow, auth).await;

        // Fault mode: 0 = pass through, 1 = pre-execution 503 busy (write_dispatch), 2 = 500 internal error.
        let mode = Arc::new(AtomicU8::new(0));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();
        let upstream = a.http_addr;
        let mode_clone = Arc::clone(&mode);
        let app = AxumRouter::new().fallback(move |req: AxumRequest| {
            let mode = Arc::clone(&mode_clone);
            async move {
                if req.method() == Method::PUT && req.uri().path().starts_with("/v2/kv/") {
                    match mode.load(Ordering::SeqCst) {
                        1 => {
                            let body = json!({
                                "error": "busy",
                                "message": "HTTP write dispatch limit reached",
                                "detail": { "retry_after_ms": 10, "gate": "write_dispatch" }
                            });
                            return (StatusCode::SERVICE_UNAVAILABLE, axum::Json(body))
                                .into_response();
                        }
                        2 => {
                            let body = json!({
                                "error": "storage",
                                "message": "injected post-write failure"
                            });
                            return (StatusCode::INTERNAL_SERVER_ERROR, axum::Json(body))
                                .into_response();
                        }
                        _ => {}
                    }
                }
                forward_slot_request(upstream, req).await
            }
        });
        let proxy_task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let router = start_router(proxy_addr, b.http_addr, "adm-busy").await;

        // Seed 1 clean write so shadow baseline is established and clean.
        let (st, _, _) = http_json(
            router.data_addr(),
            Method::PUT,
            "/v2/kv/busy_ns/k0",
            Some("tok-client"),
            &[],
            Some(json!({"value_utf8": "v0", "ack": "Flush"})),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        wait_for_status(router.admin_addr(), "adm-busy", |s| {
            s["shadow_applied_total"].as_u64().unwrap_or(0) >= 1 && s["shadow_queue_depth"] == 0
        })
        .await;

        // 1. Pre-execution 503 busy (gate=write_dispatch) MUST NOT dirty parity or set min_failed_seq!
        mode.store(1, Ordering::SeqCst);
        let (st, _, body) = http_json(
            router.data_addr(),
            Method::PUT,
            "/v2/kv/busy_ns/k1",
            Some("tok-client"),
            &[],
            Some(json!({"value_utf8": "v1", "ack": "Flush"})),
        )
        .await;
        assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        assert_eq!(body["detail"]["gate"], "write_dispatch");

        let (st, _, status_after_503) = http_json(
            router.admin_addr(),
            Method::GET,
            "/admin/status",
            Some("adm-busy"),
            &[],
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(
            status_after_503["parity_dirty"], false,
            "pre-execution 503 busy refusal must not dirty parity: {status_after_503}"
        );
        assert!(
            status_after_503["min_failed_seq"].is_null(),
            "pre-execution 503 busy refusal must not set min_failed_seq: {status_after_503}"
        );

        // 2. Control: a 500 server error STILL dirties parity!
        mode.store(2, Ordering::SeqCst);
        let (st, _, _) = http_json(
            router.data_addr(),
            Method::PUT,
            "/v2/kv/busy_ns/k2",
            Some("tok-client"),
            &[],
            Some(json!({"value_utf8": "v2", "ack": "Flush"})),
        )
        .await;
        assert_eq!(st, StatusCode::INTERNAL_SERVER_ERROR);

        let (st, _, status_after_500) = http_json(
            router.admin_addr(),
            Method::GET,
            "/admin/status",
            Some("adm-busy"),
            &[],
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(
            status_after_500["parity_dirty"], true,
            "500 server error must still dirty parity: {status_after_500}"
        );

        router.shutdown().await;
        proxy_task.abort();
        a.shutdown().await;
        b.shutdown().await;
    }
}

#[tokio::test]
async fn only_single_node_unkeyed_writes_skip_the_router_receipt() {
    const KEY: &str = "x-membus-idempotency-key";
    async fn echo(headers: HeaderMap) -> String {
        headers
            .get(KEY)
            .map_or("", |h| h.to_str().unwrap())
            .to_string()
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = SlotEndpointConfig::new(format!("http://{}", listener.local_addr().unwrap()));
    let server = tokio::spawn(async move {
        let app = AxumRouter::new()
            .route("/v2/kv/ns/key", axum::routing::put(echo))
            .route("/v2/tx", axum::routing::post(echo));
        axum::serve(listener, app).await.unwrap();
    });
    for single_node in [true, false] {
        let cfg = RouterConfig {
            single_node,
            shadow_enabled: false,
            ..RouterConfig::default()
        };
        let client =
            |slot| Arc::new(UpstreamClient::new(slot, &endpoint, cfg.max_body_bytes).unwrap());
        let runtime =
            RouterRuntime::new(client(SlotId::SlotA), client(SlotId::SlotB), &cfg, None).unwrap();
        let router =
            membus::router::proxy::build_data_router(Arc::new(runtime), cfg.max_body_bytes);
        for (method, path) in [(Method::PUT, "/v2/kv/ns/key"), (Method::POST, "/v2/tx")] {
            for supplied in [true, false] {
                let mut req = AxumRequest::builder().method(method.clone()).uri(path);
                if supplied {
                    req = req.header(KEY, "user-key");
                }
                let response = router
                    .clone()
                    .oneshot(req.body(axum::body::Body::from("{}")).unwrap())
                    .await
                    .unwrap();
                assert_eq!(response.status(), StatusCode::OK);
                let result = to_bytes(response.into_body(), 128).await.unwrap();
                if supplied {
                    assert_eq!(&result[..], b"user-key");
                } else if single_node {
                    assert!(result.is_empty());
                } else {
                    assert!(result.starts_with(b"router-"));
                }
            }
        }
    }
    server.abort();
}
