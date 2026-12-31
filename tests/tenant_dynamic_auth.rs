use std::sync::Arc;

use membus::{
    extract_tenant_id, tenant_namespace, tenant_token_binding, Ack, AuthConfig, AuthStore, Client,
    MembusError, MembusServer, Permission, RocksDbStorage, ServerConfig, SignalBroker,
    SignalConfig, SignalPublisher, SignalRing, StorageConfig, StorageEngine,
};

#[test]
fn tenant_namespace_and_prefix_isolation_validation() {
    assert_eq!(tenant_namespace("acme", "work").unwrap(), "t:acme:work");
    assert_eq!(extract_tenant_id("t:acme:work"), Some("acme"));
    assert_eq!(extract_tenant_id("t:acme:bad:ws"), None);

    for bad_tenant in ["", "a:b", "a*b", "../x", "-bad", "has space"] {
        assert!(
            tenant_namespace(bad_tenant, "ws").is_err(),
            "{bad_tenant:?}"
        );
    }
    for bad_ws in ["", "a:b", "a*b", "a..b", "trail.", ".lead"] {
        assert!(tenant_namespace("acme", bad_ws).is_err(), "{bad_ws:?}");
    }
    // Reject short or whitespace-padded tokens.
    assert!(tenant_token_binding("short", "p1", "acme", vec![Permission::Read]).is_err());
    assert!(
        tenant_token_binding(" 0123456789abcdef", "p1", "acme", vec![Permission::Read]).is_err()
    );
}

#[tokio::test]
async fn dynamic_auth_store_enforces_tenant_isolation_and_live_rotation_without_restart() {
    let dir = tempfile::tempdir().expect("tempdir");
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

    let tok_alpha = "alpha-secret-token-0123456789abcdef";
    let alpha_binding = tenant_token_binding(
        tok_alpha,
        "tenant:alpha",
        "alpha",
        vec![Permission::Read, Permission::Write],
    )
    .expect("alpha binding");

    let auth_store = Arc::new(AuthStore::new(AuthConfig::enforced(vec![alpha_binding])));
    let server = MembusServer::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        broker,
        ServerConfig::default(),
    )
    .with_auth_store(Arc::clone(&auth_store));

    let bound = server
        .bind_tcp("127.0.0.1:0".parse().expect("addr"))
        .await
        .expect("bind tcp");

    // 1. Tenant `alpha` can write to `t:alpha:ws1` but CANNOT touch `t:alpha2:ws1` (no prefix bleed!).
    let c_alpha = Client::connect(bound.endpoint()).await.expect("connect");
    assert_eq!(
        c_alpha.authenticate(tok_alpha).await.unwrap(),
        "tenant:alpha"
    );

    let ns_alpha = tenant_namespace("alpha", "ws1").unwrap();
    let ns_alpha2 = tenant_namespace("alpha2", "ws1").unwrap();
    c_alpha
        .put(&ns_alpha, b"k1", b"v1", Ack::Flush)
        .await
        .expect("alpha writes own namespace");
    let err_bleed = c_alpha
        .put(&ns_alpha2, b"k1", b"stolen", Ack::Flush)
        .await
        .expect_err("alpha must not access alpha2");
    assert!(matches!(err_bleed, MembusError::Unauthorized(_)));

    // 2. Live-provision tenant `beta` WITHOUT restarting the server.
    let tok_beta = "beta-secret-token-fedcba9876543210";
    let beta_binding = tenant_token_binding(
        tok_beta,
        "tenant:beta",
        "beta",
        vec![Permission::Read, Permission::Write],
    )
    .expect("beta binding");
    auth_store.upsert_token(beta_binding).expect("upsert beta");

    let c_beta = Client::connect(bound.endpoint())
        .await
        .expect("connect beta");
    assert_eq!(c_beta.authenticate(tok_beta).await.unwrap(), "tenant:beta");
    let ns_beta = tenant_namespace("beta", "ws1").unwrap();
    c_beta
        .put(&ns_beta, b"k1", b"vbeta", Ack::Flush)
        .await
        .expect("beta writes own namespace");
    assert!(matches!(
        c_beta.get(&ns_alpha, b"k1").await,
        Err(MembusError::Unauthorized(_))
    ));

    // 3. Instant revocation prevents any new auth with revoked token.
    assert!(auth_store.revoke_token(tok_beta));
    assert!(!auth_store.revoke_token(tok_beta));
    let c_beta2 = Client::connect(bound.endpoint())
        .await
        .expect("connect beta2");
    assert!(matches!(
        c_beta2.authenticate(tok_beta).await,
        Err(MembusError::Unauthorized(_))
    ));

    bound.shutdown().await;
}

#[test]
fn golden_auth_config_json_contract_and_tenant_attribution_parity() {
    use membus::{AclGrant, AuthMode, Principal};

    let binding = tenant_token_binding(
        "fixture-golden-aaaaaaaaaaaaaaa",
        "tenant:acme",
        "acme",
        vec![Permission::Read, Permission::Write],
    )
    .expect("tenant binding");
    let cfg = AuthConfig::try_enforced(vec![binding]).expect("valid config");
    let serialized = serde_json::to_value(&cfg).expect("serialize");
    assert_eq!(
        serialized,
        serde_json::json!({
            "mode": "Enforced",
            "tokens": [{
                "token": "fixture-golden-aaaaaaaaaaaaaaa",
                "principal": {
                    "id": "tenant:acme",
                    "grants": [{
                        "namespace_pattern": "t:acme:*",
                        "key_prefix": [],
                        "permissions": ["Read", "Write"]
                    }]
                }
            }]
        })
    );
    let roundtrip: AuthConfig = serde_json::from_value(serialized).expect("roundtrip");
    assert_eq!(roundtrip.mode, AuthMode::Enforced);
    assert_eq!(roundtrip, cfg);

    // Unknown permission variants (e.g. bridge-side "Lease") MUST fail deserialization.
    let bad_perm = serde_json::json!({
        "mode": "Enforced",
        "tokens": [{
            "token": "fixture-golden-bbbbbbbbbbbbbbb",
            "principal": {
                "id": "tenant:acme",
                "grants": [{
                    "namespace_pattern": "t:acme:*",
                    "key_prefix": [],
                    "permissions": ["Lease"]
                }]
            }
        }]
    });
    assert!(serde_json::from_value::<AuthConfig>(bad_perm).is_err());

    // Unified tenant attribution rule: a canonical `t:acme:*` grant authorizes `t:acme:work`
    // (where extract_tenant_id == Some("acme")) and refuses malformed `t:acme:bad:ws`
    // (where extract_tenant_id == None).
    let store = AuthStore::try_new(cfg).expect("store");
    let p = Principal {
        id: "tenant:acme".to_owned(),
        grants: vec![AclGrant {
            namespace_pattern: "t:acme:*".to_owned(),
            key_prefix: Vec::new(),
            permissions: vec![Permission::Read],
        }],
    };
    assert!(store
        .authorize(Some(&p), "t:acme:work", b"k", Permission::Read)
        .is_ok());
    assert!(store
        .authorize(Some(&p), "t:acme:bad:ws", b"k", Permission::Read)
        .is_err());
}

#[tokio::test]
async fn revoke_reaches_open_binary_connection() {
    let dir = tempfile::tempdir().expect("tempdir");
    let signal_cfg = SignalConfig::default();
    let ring = Arc::new(SignalRing::new(signal_cfg));
    let storage = Arc::new(
        RocksDbStorage::open(
            dir.path(),
            StorageConfig::default(),
            Arc::clone(&ring) as Arc<dyn SignalPublisher>,
        )
        .unwrap(),
    );
    let broker = Arc::new(SignalBroker::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        ring,
        signal_cfg,
    ));
    let tok = "test-revbin-aaaa";
    let binding = tenant_token_binding(
        tok,
        "tenant:revbin",
        "revbin",
        vec![Permission::Read, Permission::Write],
    )
    .unwrap();
    let auth_store = Arc::new(AuthStore::new(AuthConfig::enforced(vec![binding])));
    let server = MembusServer::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        broker,
        ServerConfig::default(),
    )
    .with_auth_store(Arc::clone(&auth_store));
    let handle = server
        .bind_tcp("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let client = Client::connect(handle.endpoint()).await.unwrap();
    client.authenticate(tok).await.unwrap();

    let ns = tenant_namespace("revbin", "ws1").unwrap();
    client.put(&ns, b"k1", b"before", Ack::Flush).await.unwrap();

    // Revoke token in live AuthStore -> next PUT on ALREADY-OPEN binary connection MUST fail Unauthorized!
    assert!(auth_store.revoke_token(tok));
    let err = client
        .put(&ns, b"k2", b"after", Ack::Flush)
        .await
        .expect_err("revoked token must fail on already-open binary connection");
    assert!(matches!(err, MembusError::Unauthorized(_)), "{err:?}");

    handle.shutdown().await;
}

#[tokio::test]
async fn revoke_ends_open_subscription() {
    use tokio::time::{timeout, Duration};

    let dir = tempfile::tempdir().expect("tempdir");
    let signal_cfg = SignalConfig::default();
    let ring = Arc::new(SignalRing::new(signal_cfg));
    let storage = Arc::new(
        RocksDbStorage::open(
            dir.path(),
            StorageConfig::default(),
            Arc::clone(&ring) as Arc<dyn SignalPublisher>,
        )
        .unwrap(),
    );
    let broker = Arc::new(SignalBroker::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        ring,
        signal_cfg,
    ));
    let tok = "test-revsub-aaaa";
    let binding = tenant_token_binding(
        tok,
        "tenant:revsub",
        "revsub",
        vec![Permission::Read, Permission::Write],
    )
    .unwrap();
    let auth_store = Arc::new(AuthStore::new(AuthConfig::enforced(vec![binding])));
    let server = MembusServer::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        broker,
        ServerConfig::default(),
    )
    .with_auth_store(Arc::clone(&auth_store));
    let handle = server
        .bind_tcp("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let client = Client::connect(handle.endpoint()).await.unwrap();
    client.authenticate(tok).await.unwrap();

    let ns = tenant_namespace("revsub", "ws1").unwrap();
    let mut sub = client.subscribe_each_change(&ns, b"", 0, 0).await.unwrap();

    // Revoke token -> open binary subscription MUST terminate promptly with Unauthorized!
    assert!(auth_store.revoke_token(tok));
    let ended = timeout(Duration::from_secs(3), sub.next_event())
        .await
        .expect("subscription did not terminate promptly after revoke");
    assert!(
        matches!(ended, Err(MembusError::Unauthorized(_))),
        "expected Unauthorized stream_end, got {ended:?}"
    );

    handle.shutdown().await;
}

#[tokio::test]
async fn revoke_reaches_open_ws_connection() {
    use futures_util::{SinkExt, StreamExt};
    use tokio::time::{timeout, Duration};
    use tokio_tungstenite::tungstenite::Message as WsMessage;

    let dir = tempfile::tempdir().expect("tempdir");
    let signal_cfg = SignalConfig::default();
    let ring = Arc::new(SignalRing::new(signal_cfg));
    let storage = Arc::new(
        RocksDbStorage::open(
            dir.path(),
            StorageConfig::default(),
            Arc::clone(&ring) as Arc<dyn SignalPublisher>,
        )
        .unwrap(),
    );
    let broker = Arc::new(SignalBroker::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        ring,
        signal_cfg,
    ));
    let tok = "test-revws-aaaaa";
    let binding = tenant_token_binding(
        tok,
        "tenant:revws",
        "revws",
        vec![Permission::Read, Permission::Write],
    )
    .unwrap();
    let auth_store = Arc::new(AuthStore::new(AuthConfig::enforced(vec![binding])));
    let server = MembusServer::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        broker,
        ServerConfig::default(),
    )
    .with_auth_store(Arc::clone(&auth_store));
    let handle = server
        .bind_http("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let membus::Endpoint::Http(addr) = *handle.endpoint() else {
        panic!("expected http endpoint");
    };

    let req = tokio_tungstenite::tungstenite::http::Request::builder()
        .uri(format!("ws://{addr}/v2/ws"))
        .header("host", addr.to_string())
        .header("authorization", format!("Bearer {tok}"))
        .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
        .header("sec-websocket-version", "13")
        .header("connection", "Upgrade")
        .header("upgrade", "websocket")
        .body(())
        .unwrap();
    let (ws, _) = tokio_tungstenite::connect_async(req).await.unwrap();
    let (mut ws_tx, mut ws_rx) = ws.split();

    let ns = tenant_namespace("revws", "ws1").unwrap();
    ws_tx
        .send(WsMessage::Text(
            format!(r#"{{"id":50,"op":"subscribe_each","namespace":"{ns}","prefix_utf8":""}}"#)
                .into(),
        ))
        .await
        .unwrap();
    let sub_ack: serde_json::Value = serde_json::from_str(
        &timeout(Duration::from_secs(3), ws_rx.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .into_text()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(sub_ack["kind"], "subscribed");

    // Revoke token -> open WS subscription terminates with stream_end error AND subsequent PUT is Unauthorized!
    assert!(auth_store.revoke_token(tok));
    let end_msg: serde_json::Value = serde_json::from_str(
        &timeout(Duration::from_secs(3), ws_rx.next())
            .await
            .expect("ws stream did not end on revoke")
            .unwrap()
            .unwrap()
            .into_text()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(end_msg["kind"], "stream_end", "{end_msg}");
    assert_eq!(end_msg["id"], 50);
    assert!(end_msg["error"].as_str().is_some(), "{end_msg}");

    ws_tx
        .send(WsMessage::Text(
            format!(
                r#"{{"id":51,"op":"put","namespace":"{ns}","key_utf8":"k1","value_utf8":"denied"}}"#
            )
            .into(),
        ))
        .await
        .unwrap();
    let put_reply: serde_json::Value = serde_json::from_str(
        &timeout(Duration::from_secs(3), ws_rx.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .into_text()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(put_reply["id"], 51);
    assert_eq!(put_reply["ok"], false, "{put_reply}");

    let _ = ws_tx.close().await;
    handle.shutdown().await;
}

#[tokio::test]
async fn write_only_guarded_put_requires_read_binary() {
    let dir = tempfile::tempdir().expect("tempdir");
    let signal_cfg = SignalConfig::default();
    let ring = Arc::new(SignalRing::new(signal_cfg));
    let storage = Arc::new(
        RocksDbStorage::open(
            dir.path(),
            StorageConfig::default(),
            Arc::clone(&ring) as Arc<dyn SignalPublisher>,
        )
        .unwrap(),
    );
    let broker = Arc::new(SignalBroker::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        ring,
        signal_cfg,
    ));
    let tok_wo = "test-wobin-aaaaa";
    let binding =
        tenant_token_binding(tok_wo, "tenant:wobin", "wobin", vec![Permission::Write]).unwrap();
    let server = MembusServer::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        broker,
        ServerConfig::default(),
    )
    .with_auth(AuthConfig::enforced(vec![binding]));
    let handle = server
        .bind_tcp("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let client = Client::connect(handle.endpoint()).await.unwrap();
    client.authenticate(tok_wo).await.unwrap();

    let ns = tenant_namespace("wobin", "ws1").unwrap();
    // Unconditional PUT (ExpectedVersion::Any) still succeeds for Write-only principal.
    client.put(&ns, b"k1", b"ok", Ack::Flush).await.unwrap();

    // Guarded PUT (Absent or Version) MUST return Unauthorized (never Conflict with actual version!).
    let err = client
        .cas(
            &ns,
            b"k1",
            b"probe",
            Ack::Flush,
            membus::ExpectedVersion::Absent,
        )
        .await
        .expect_err("write-only guarded PUT must be Unauthorized");
    assert!(matches!(err, MembusError::Unauthorized(_)), "{err:?}");

    let err_rm = client
        .remove(&ns, b"k1", Ack::Flush, membus::ExpectedVersion::Version(1))
        .await
        .expect_err("write-only guarded REMOVE must be Unauthorized");
    assert!(matches!(err_rm, MembusError::Unauthorized(_)), "{err_rm:?}");

    handle.shutdown().await;
}

#[tokio::test]
async fn write_only_guarded_put_requires_read_http() {
    use bytes::Bytes;
    use http_body_util::{BodyExt, Full};
    use hyper::{Method, Request, StatusCode};
    use hyper_util::rt::TokioIo;
    use tokio::net::TcpStream;

    let dir = tempfile::tempdir().expect("tempdir");
    let signal_cfg = SignalConfig::default();
    let ring = Arc::new(SignalRing::new(signal_cfg));
    let storage = Arc::new(
        RocksDbStorage::open(
            dir.path(),
            StorageConfig::default(),
            Arc::clone(&ring) as Arc<dyn SignalPublisher>,
        )
        .unwrap(),
    );
    let broker = Arc::new(SignalBroker::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        ring,
        signal_cfg,
    ));
    let tok_wo = "test-wohttp-aaaa";
    let binding =
        tenant_token_binding(tok_wo, "tenant:wohttp", "wohttp", vec![Permission::Write]).unwrap();
    let server = MembusServer::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        broker,
        ServerConfig::default(),
    )
    .with_auth(AuthConfig::enforced(vec![binding]));
    let handle = server
        .bind_http("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let membus::Endpoint::Http(addr) = *handle.endpoint() else {
        panic!("expected http endpoint");
    };

    let call = |method: Method, path: String, body: String| async move {
        let stream = TcpStream::connect(addr).await.unwrap();
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let req = Request::builder()
            .method(method)
            .uri(path)
            .header("host", addr.to_string())
            .header("authorization", format!("Bearer {tok_wo}"))
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(body)))
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        let status = resp.status();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        (status, String::from_utf8_lossy(&bytes).into_owned())
    };

    let ns = tenant_namespace("wohttp", "ws1").unwrap();
    let (st_any, body_any) = call(
        Method::PUT,
        format!("/v2/kv/{ns}/k1"),
        r#"{"value_utf8":"v1","ack":"Flush"}"#.to_owned(),
    )
    .await;
    assert_eq!(st_any, StatusCode::OK, "{body_any}");

    let (st_abs, body_abs) = call(
        Method::PUT,
        format!("/v2/kv/{ns}/k1"),
        r#"{"value_utf8":"v2","ack":"Flush","expected":"Absent"}"#.to_owned(),
    )
    .await;
    assert_eq!(st_abs, StatusCode::UNAUTHORIZED, "{body_abs}");

    let (st_del, body_del) = call(
        Method::DELETE,
        format!("/v2/kv/{ns}/k1"),
        r#"{"ack":"Flush","expected":{"Version":1}}"#.to_owned(),
    )
    .await;
    assert_eq!(st_del, StatusCode::UNAUTHORIZED, "{body_del}");

    handle.shutdown().await;
}

#[tokio::test]
async fn revoke_ends_open_sse_stream_and_blocks_post_revocation_signals() {
    use bytes::Bytes;
    use http_body_util::{BodyExt, Empty};
    use hyper::{Method, Request, StatusCode};
    use hyper_util::rt::TokioIo;
    use tokio::net::TcpStream;
    use tokio::time::{timeout, Duration};

    let dir = tempfile::tempdir().expect("tempdir");
    let signal_cfg = SignalConfig::default();
    let ring = Arc::new(SignalRing::new(signal_cfg));
    let storage = Arc::new(
        RocksDbStorage::open(
            dir.path(),
            StorageConfig::default(),
            Arc::clone(&ring) as Arc<dyn SignalPublisher>,
        )
        .unwrap(),
    );
    let broker = Arc::new(SignalBroker::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        ring,
        signal_cfg,
    ));
    let tok = "test-revsse-aaaa";
    let binding = tenant_token_binding(
        tok,
        "tenant:revsse",
        "revsse",
        vec![Permission::Read, Permission::Write],
    )
    .unwrap();
    let auth_store = Arc::new(AuthStore::new(AuthConfig::enforced(vec![binding])));
    let server = MembusServer::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        broker,
        ServerConfig::default(),
    )
    .with_auth_store(Arc::clone(&auth_store));
    let handle = server
        .bind_http("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let membus::Endpoint::Http(addr) = *handle.endpoint() else {
        panic!("expected http endpoint");
    };

    let ns = tenant_namespace("revsse", "ws1").unwrap();
    let stream = TcpStream::connect(addr).await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .method(Method::GET)
        .uri(format!("/v2/signals/{ns}/stream?mode=each&since_seq=0"))
        .header("host", addr.to_string())
        .header("authorization", format!("Bearer {tok}"))
        .body(Empty::<Bytes>::new())
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let mut body = resp.into_body();

    // 1. Expect `event: subscribed`.
    let mut buf = String::new();
    while !buf.contains("event: subscribed") {
        let frame = timeout(Duration::from_secs(3), body.frame())
            .await
            .expect("timed out waiting for subscribed")
            .expect("sse stream open")
            .expect("valid frame");
        if let Some(data) = frame.data_ref() {
            buf.push_str(&String::from_utf8_lossy(data));
        }
    }

    // 2. Pre-revocation write arrives as `event: signal`.
    storage
        .put(
            &ns,
            b"k_before",
            b"visible",
            Ack::Flush,
            membus::ExpectedVersion::Any,
        )
        .unwrap();
    while !buf.contains("event: signal") {
        let frame = timeout(Duration::from_secs(3), body.frame())
            .await
            .expect("timed out waiting for pre-revoke signal")
            .expect("sse stream open")
            .expect("valid frame");
        if let Some(data) = frame.data_ref() {
            buf.push_str(&String::from_utf8_lossy(data));
        }
    }

    // 3. Revoke token -> SSE stream MUST emit `event: error` and close, never delivering post-revoke writes!
    assert!(auth_store.revoke_token(tok));
    storage
        .put(
            &ns,
            b"k_after",
            b"secret",
            Ack::Flush,
            membus::ExpectedVersion::Any,
        )
        .unwrap();

    let mut post_buf = String::new();
    while let Some(frame) = timeout(Duration::from_secs(3), body.frame())
        .await
        .expect("sse stream did not terminate promptly after revoke")
    {
        let frame = frame.expect("valid frame");
        if let Some(data) = frame.data_ref() {
            post_buf.push_str(&String::from_utf8_lossy(data));
        }
    }
    assert!(
        post_buf.contains("event: error") && post_buf.to_ascii_lowercase().contains("revoked"),
        "expected revocation error event before close, got: {post_buf:?}"
    );
    assert!(
        !post_buf.contains("k_after"),
        "revoked SSE stream must not deliver post-revocation signals: {post_buf:?}"
    );

    handle.shutdown().await;
}

#[tokio::test]
async fn concurrent_revoke_during_subscribe_never_retains_live_stream_all_transports() {
    use bytes::Bytes;
    use futures_util::{SinkExt, StreamExt};
    use http_body_util::{BodyExt, Empty};
    use hyper::{Method, Request, StatusCode};
    use hyper_util::rt::TokioIo;
    use tokio::net::TcpStream;
    use tokio::time::{timeout, Duration};
    use tokio_tungstenite::tungstenite::Message as WsMessage;

    let dir = tempfile::tempdir().expect("tempdir");
    let signal_cfg = SignalConfig::default();
    let ring = Arc::new(SignalRing::new(signal_cfg));
    let storage = Arc::new(
        RocksDbStorage::open(
            dir.path(),
            StorageConfig::default(),
            Arc::clone(&ring) as Arc<dyn SignalPublisher>,
        )
        .unwrap(),
    );
    let broker = Arc::new(SignalBroker::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        ring,
        signal_cfg,
    ));
    let auth_store = Arc::new(AuthStore::new(AuthConfig::enforced(Vec::new())));
    let server = MembusServer::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        broker,
        ServerConfig::default(),
    )
    .with_auth_store(Arc::clone(&auth_store));
    let tcp_handle = server
        .bind_tcp("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let http_handle = server
        .bind_http("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let membus::Endpoint::Http(http_addr) = *http_handle.endpoint() else {
        panic!("expected http endpoint");
    };

    let ns = tenant_namespace("raceall", "ws1").unwrap();

    // 1. Binary TCP transport race: subscribe vs revoke across 12 iterations.
    for i in 0..12u64 {
        let tok = format!("race-bin-token-{i:016x}");
        let binding =
            tenant_token_binding(&tok, "tenant:raceall", "raceall", vec![Permission::Read])
                .unwrap();
        auth_store.upsert_token(binding).unwrap();

        let client = Client::connect(tcp_handle.endpoint()).await.unwrap();
        client.authenticate(&tok).await.unwrap();

        let auth_clone = Arc::clone(&auth_store);
        let tok_clone = tok.clone();
        let revoker = tokio::spawn(async move {
            tokio::task::yield_now().await;
            auth_clone.revoke_token(&tok_clone)
        });
        let sub_res = client.subscribe_each_change(&ns, b"", 0, 0).await;
        assert!(revoker.await.unwrap());

        match sub_res {
            Err(MembusError::Unauthorized(_)) => {}
            Ok(mut sub) => {
                // If subscribe succeeded before revoke, it MUST terminate promptly with Unauthorized.
                storage
                    .put(
                        &ns,
                        format!("bin_after_{i}").as_bytes(),
                        b"x",
                        Ack::Flush,
                        membus::ExpectedVersion::Any,
                    )
                    .unwrap();
                let mut terminated = false;
                for _ in 0..8 {
                    match timeout(Duration::from_secs(3), sub.next_event())
                        .await
                        .expect("binary stream hung after concurrent revoke")
                    {
                        Err(MembusError::Unauthorized(_)) => {
                            terminated = true;
                            break;
                        }
                        Ok(Some(_)) => continue,
                        other => panic!("unexpected binary stream result: {other:?}"),
                    }
                }
                assert!(
                    terminated,
                    "binary stream did not end Unauthorized on iter {i}"
                );
            }
            Err(other) => panic!("unexpected binary subscribe error: {other:?}"),
        }
    }

    // 2. WebSocket transport race: subscribe_each vs revoke across 12 iterations.
    for i in 0..12u64 {
        let tok = format!("race-ws-token--{i:016x}");
        let binding =
            tenant_token_binding(&tok, "tenant:raceall", "raceall", vec![Permission::Read])
                .unwrap();
        auth_store.upsert_token(binding).unwrap();

        let req = tokio_tungstenite::tungstenite::http::Request::builder()
            .uri(format!("ws://{http_addr}/v2/ws"))
            .header("host", http_addr.to_string())
            .header("authorization", format!("Bearer {tok}"))
            .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
            .header("sec-websocket-version", "13")
            .header("connection", "Upgrade")
            .header("upgrade", "websocket")
            .body(())
            .unwrap();
        let (ws, _) = tokio_tungstenite::connect_async(req).await.unwrap();
        let (mut ws_tx, mut ws_rx) = ws.split();

        let auth_clone = Arc::clone(&auth_store);
        let tok_clone = tok.clone();
        let revoker = tokio::spawn(async move {
            tokio::task::yield_now().await;
            auth_clone.revoke_token(&tok_clone)
        });
        ws_tx
            .send(WsMessage::Text(
                format!(
                    r#"{{"id":100,"op":"subscribe_each","namespace":"{ns}","prefix_utf8":""}}"#
                )
                .into(),
            ))
            .await
            .unwrap();
        assert!(revoker.await.unwrap());

        storage
            .put(
                &ns,
                format!("ws_after_{i}").as_bytes(),
                b"x",
                Ack::Flush,
                membus::ExpectedVersion::Any,
            )
            .unwrap();

        let mut finished = false;
        for _ in 0..8 {
            let txt = timeout(Duration::from_secs(3), ws_rx.next())
                .await
                .expect("ws stream hung after concurrent revoke")
                .expect("ws open")
                .expect("ws ok")
                .into_text()
                .expect("ws text");
            let v: serde_json::Value = serde_json::from_str(&txt).unwrap();
            if v["id"] == 100 && v["ok"] == false {
                finished = true;
                break;
            }
            if v["id"] == 100 && v["kind"] == "stream_end" && v["error"].as_str().is_some() {
                finished = true;
                break;
            }
        }
        assert!(finished, "ws stream remained open after revoke on iter {i}");
        let _ = ws_tx.close().await;
    }

    // 3. HTTP SSE transport race: GET /v2/signals/{ns}/stream vs revoke across 12 iterations.
    for i in 0..12u64 {
        let tok = format!("race-sse-token-{i:016x}");
        let binding =
            tenant_token_binding(&tok, "tenant:raceall", "raceall", vec![Permission::Read])
                .unwrap();
        auth_store.upsert_token(binding).unwrap();

        let stream = TcpStream::connect(http_addr).await.unwrap();
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let auth_clone = Arc::clone(&auth_store);
        let tok_clone = tok.clone();
        let revoker = tokio::spawn(async move {
            tokio::task::yield_now().await;
            auth_clone.revoke_token(&tok_clone)
        });
        let req = Request::builder()
            .method(Method::GET)
            .uri(format!("/v2/signals/{ns}/stream?mode=each&since_seq=0"))
            .header("host", http_addr.to_string())
            .header("authorization", format!("Bearer {tok}"))
            .body(Empty::<Bytes>::new())
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        assert!(revoker.await.unwrap());

        if resp.status() == StatusCode::UNAUTHORIZED {
            continue;
        }
        assert_eq!(resp.status(), StatusCode::OK);
        storage
            .put(
                &ns,
                format!("sse_after_{i}").as_bytes(),
                b"x",
                Ack::Flush,
                membus::ExpectedVersion::Any,
            )
            .unwrap();

        let mut body = resp.into_body();
        let mut all = String::new();
        while let Some(frame) = timeout(Duration::from_secs(3), body.frame())
            .await
            .expect("sse stream hung after concurrent revoke")
        {
            let frame = frame.expect("valid frame");
            if let Some(data) = frame.data_ref() {
                all.push_str(&String::from_utf8_lossy(data));
            }
        }
        assert!(
            all.contains("event: error"),
            "sse stream must emit error before close on iter {i}, got: {all:?}"
        );
    }

    for _ in 0..40 {
        if server.context().active_streams() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(server.context().active_streams(), 0);

    tcp_handle.shutdown().await;
    http_handle.shutdown().await;
}
