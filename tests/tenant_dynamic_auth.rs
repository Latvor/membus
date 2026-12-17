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
        assert!(tenant_namespace(bad_tenant, "ws").is_err(), "{bad_tenant:?}");
    }
    for bad_ws in ["", "a:b", "a*b", "a..b", "trail.", ".lead"] {
        assert!(tenant_namespace("acme", bad_ws).is_err(), "{bad_ws:?}");
    }
    // Reject short or whitespace-padded tokens.
    assert!(tenant_token_binding("short", "p1", "acme", vec![Permission::Read]).is_err());
    assert!(tenant_token_binding(" 0123456789abcdef", "p1", "acme", vec![Permission::Read]).is_err());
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
    assert_eq!(c_alpha.authenticate(tok_alpha).await.unwrap(), "tenant:alpha");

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

    let c_beta = Client::connect(bound.endpoint()).await.expect("connect beta");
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
    let c_beta2 = Client::connect(bound.endpoint()).await.expect("connect beta2");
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
    assert!(store.authorize(Some(&p), "t:acme:work", b"k", Permission::Read).is_ok());
    assert!(store.authorize(Some(&p), "t:acme:bad:ws", b"k", Permission::Read).is_err());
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
    let handle = server.bind_tcp("127.0.0.1:0".parse().unwrap()).await.unwrap();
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
    let handle = server.bind_tcp("127.0.0.1:0".parse().unwrap()).await.unwrap();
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
    let handle = server.bind_http("127.0.0.1:0".parse().unwrap()).await.unwrap();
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
    let binding = tenant_token_binding(tok_wo, "tenant:wobin", "wobin", vec![Permission::Write])
        .unwrap();
    let server = MembusServer::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        broker,
        ServerConfig::default(),
    )
    .with_auth(AuthConfig::enforced(vec![binding]));
    let handle = server.bind_tcp("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let client = Client::connect(handle.endpoint()).await.unwrap();
    client.authenticate(tok_wo).await.unwrap();

    let ns = tenant_namespace("wobin", "ws1").unwrap();
    // Unconditional PUT (ExpectedVersion::Any) still succeeds for Write-only principal.
    client.put(&ns, b"k1", b"ok", Ack::Flush).await.unwrap();

    // Guarded PUT (Absent or Version) MUST return Unauthorized (never Conflict with actual version!).
    let err = client
        .cas(&ns, b"k1", b"probe", Ack::Flush, membus::ExpectedVersion::Absent)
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
    let binding = tenant_token_binding(tok_wo, "tenant:wohttp", "wohttp", vec![Permission::Write])
        .unwrap();
    let server = MembusServer::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        broker,
        ServerConfig::default(),
    )
    .with_auth(AuthConfig::enforced(vec![binding]));
    let handle = server.bind_http("127.0.0.1:0".parse().unwrap()).await.unwrap();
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
