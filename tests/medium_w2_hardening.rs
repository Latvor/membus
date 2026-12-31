use std::sync::Arc;
use std::time::Duration;

use membus::{
    tenant_token_binding, Ack, AclGrant, AuthConfig, AuthStore, Client, CollectionDescriptor,
    CompatibilityMode, Endpoint, MembusError, MembusServer, MigrationState, Permission, Principal,
    RetentionPolicy, RocksDbStorage, ServerConfig, SignalBroker, SignalConfig, SignalPublisher,
    SignalRing, StorageConfig, StorageEngine, StoreProfile, TokenBinding,
};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn open_env(dir: &std::path::Path) -> (Arc<RocksDbStorage>, Arc<SignalBroker>) {
    let signal_cfg = SignalConfig::default();
    let ring = Arc::new(SignalRing::new(signal_cfg));
    let storage = Arc::new(
        RocksDbStorage::open(
            dir,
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
    (storage, broker)
}

async fn http_raw(
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
    body: Option<&[u8]>,
) -> (u16, std::collections::BTreeMap<String, String>, Vec<u8>) {
    let body = body.unwrap_or(&[]);
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    if !body.is_empty() {
        req.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            body.len()
        ));
    }
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    let mut stream = tokio::net::TcpStream::connect(addr)
        .await
        .expect("connect http");
    stream.write_all(req.as_bytes()).await.expect("write head");
    if !body.is_empty() {
        stream.write_all(body).await.expect("write body");
    }
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.expect("read resp");
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("header split");
    let head = String::from_utf8_lossy(&raw[..split]);
    let mut lines = head.lines();
    let status: u16 = lines
        .next()
        .expect("status line")
        .split_whitespace()
        .nth(1)
        .expect("status code")
        .parse()
        .expect("u16");
    let mut headers = std::collections::BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }
    (status, headers, raw[split + 4..].to_vec())
}

#[tokio::test]
async fn binary_snapshot_ids_are_resident_unique_and_do_not_alias_across_connections() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (storage, broker) = open_env(dir.path());
    let server = MembusServer::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        broker,
        ServerConfig::default(),
    );
    let bound = server
        .bind_tcp("127.0.0.1:0".parse().expect("addr"))
        .await
        .expect("bind");

    let c1 = Client::connect(bound.endpoint()).await.expect("c1");
    let c2 = Client::connect(bound.endpoint()).await.expect("c2");
    c1.put("ns", b"k1", b"v1", Ack::Flush).await.expect("put");

    let snap1 = c1.open_snapshot().await.expect("snap1");
    let snap2 = c2.open_snapshot().await.expect("snap2");
    assert_ne!(
        snap1.snapshot_id(),
        snap2.snapshot_id(),
        "snapshot IDs must be minted resident-wide, not per-connection"
    );

    // Using connection 1's snapshot_id on connection 2 MUST fail with NotFound instead of aliasing.
    let err = c2
        .scan_prefix(
            "ns",
            b"",
            membus::ScanOptions::default(),
            Some(snap1.snapshot_id()),
        )
        .await
        .expect_err("foreign snapshot id must fail");
    assert!(matches!(err, MembusError::NotFound(_)), "{err:?}");

    snap1.close().await.expect("close snap1");
    snap2.close().await.expect("close snap2");
    bound.shutdown().await;
}

#[tokio::test]
async fn binary_stream_ends_with_unauthorized_on_auth_change_and_handles_pipelined_cancel() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (storage, broker) = open_env(dir.path());

    let tok_a = "fixture-stream-aaaaaaaaaaaaaaaa";
    let tok_b = "fixture-stream-bbbbbbbbbbbbbbbb";
    let auth = AuthConfig::try_enforced(vec![
        TokenBinding {
            token: tok_a.to_owned(),
            principal: Principal {
                id: "reader-a".to_owned(),
                grants: vec![AclGrant {
                    namespace_pattern: "*".to_owned(),
                    key_prefix: Vec::new(),
                    permissions: vec![Permission::Read, Permission::Write],
                }],
            },
        },
        TokenBinding {
            token: tok_b.to_owned(),
            principal: Principal {
                id: "reader-b".to_owned(),
                grants: vec![AclGrant {
                    namespace_pattern: "*".to_owned(),
                    key_prefix: Vec::new(),
                    permissions: vec![Permission::Read],
                }],
            },
        },
    ])
    .expect("auth");

    let server = MembusServer::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        broker,
        ServerConfig::default(),
    )
    .with_auth(auth);
    let bound = server
        .bind_tcp("127.0.0.1:0".parse().expect("addr"))
        .await
        .expect("bind");

    let client = Client::connect(bound.endpoint()).await.expect("connect");
    client.authenticate(tok_a).await.expect("auth a");

    let mut sub = client
        .subscribe_live("ns", b"k/", Some(16))
        .await
        .expect("subscribe");

    // Re-authenticating as principal B must terminate the active stream with Unauthorized.
    client.authenticate(tok_b).await.expect("auth b");
    let term = tokio::time::timeout(Duration::from_secs(3), sub.next_event())
        .await
        .expect("stream terminal arrives promptly");
    assert!(
        matches!(term, Err(MembusError::Unauthorized(_))),
        "expected Unauthorized on principal switch, got {term:?}"
    );

    // Wait briefly for server owner-release and verify active_streams drops back to 0.
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(server.context().active_streams(), 0);

    // Subscribe + immediate cancel releases the stream cleanly without leaking.
    let sub2 = client
        .subscribe_live("ns", b"k/", Some(16))
        .await
        .expect("subscribe 2");
    sub2.cancel().await.expect("cancel");
    for _ in 0..40 {
        if server.context().active_streams() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(server.context().active_streams(), 0);

    bound.shutdown().await;
}

#[tokio::test]
async fn http_renewal_not_starved_by_stalled_bodies_and_binary_renewal_bypasses_credit_window() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (storage, broker) = open_env(dir.path());
    let server = MembusServer::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        broker,
        ServerConfig::default(),
    );
    let http_bound = server
        .bind_http("127.0.0.1:0".parse().expect("addr"))
        .await
        .expect("bind http");
    let tcp_bound = server
        .bind_tcp("127.0.0.1:0".parse().expect("addr"))
        .await
        .expect("bind tcp");
    let Endpoint::Http(addr) = *http_bound.endpoint() else {
        panic!("expected http");
    };

    // Open 70 HTTP connections that stall mid-body on POST /v2/leases/renew (> MAX_RENEWALS_IN_FLIGHT=64).
    let mut stalled = Vec::new();
    for _ in 0..70 {
        let mut s = tokio::net::TcpStream::connect(addr)
            .await
            .expect("connect stalled");
        s.write_all(
            format!(
                "POST /v2/leases/renew HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: 200\r\n\r\n{{\"namespace\":\"x\""
            )
            .as_bytes(),
        )
        .await
        .expect("partial write");
        stalled.push(s);
    }
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Acquire and renew a real lease over HTTP: must succeed despite 70 stalled bodies!
    let client = Client::connect(tcp_bound.endpoint()).await.expect("tcp");
    let grant = client
        .acquire_lease("leases", "res1", "holder1", 10_000)
        .await
        .expect("acquire");
    let renew_body = serde_json::to_vec(&serde_json::json!({
        "namespace": grant.namespace,
        "resource": grant.resource,
        "holder": grant.holder,
        "generation": grant.generation,
        "token": grant.token,
        "ttl_ms": 15_000,
    }))
    .unwrap();
    let (status, _hdrs, body) =
        http_raw(addr, "POST", "/v2/leases/renew", &[], Some(&renew_body)).await;
    assert_eq!(status, 200, "body={}", String::from_utf8_lossy(&body));

    // Binary RenewLease also succeeds via isolated renewal workers.
    let bin_renewed = client
        .renew_lease(
            &grant.namespace,
            &grant.resource,
            &grant.holder,
            grant.generation,
            &grant.token,
            20_000,
        )
        .await
        .expect("binary renew");
    assert!(bin_renewed.expires_at_ms >= grant.expires_at_ms);

    drop(stalled);
    http_bound.shutdown().await;
    tcp_bound.shutdown().await;
}

#[tokio::test]
async fn scan_range_refuses_unknown_projection_and_sse_enforces_query_fields_and_stall_bound() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (storage, broker) = open_env(dir.path());
    storage
        .put(
            "ns",
            b"k/1",
            b"v1",
            Ack::Flush,
            membus::ExpectedVersion::Any,
        )
        .expect("put");

    let cfg = ServerConfig {
        sse_send_stall: Duration::from_millis(120),
        ..ServerConfig::default()
    };
    let server = MembusServer::new(Arc::clone(&storage) as Arc<dyn StorageEngine>, broker, cfg);
    let bound = server
        .bind_http("127.0.0.1:0".parse().expect("addr"))
        .await
        .expect("bind http");
    let Endpoint::Http(addr) = *bound.endpoint() else {
        panic!("expected http");
    };

    // 1. /v2/scan/range refuses unknown projection with 400 invalid_argument.
    let bad_range = serde_json::to_vec(&serde_json::json!({
        "namespace": "ns",
        "start_key_utf8": "k/",
        "end_key_utf8": "l/",
        "projection": "bogus/9"
    }))
    .unwrap();
    let (st, _, raw) = http_raw(addr, "POST", "/v2/scan/range", &[], Some(&bad_range)).await;
    assert_eq!(st, 400);
    let err: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    assert_eq!(err["error"], "invalid_argument");
    assert!(err["message"]
        .as_str()
        .unwrap()
        .contains("records-base64/1"));

    // 2. SSE strict unknown query parameter returns 400 invalid_argument & increments health counter.
    let (st_strict, _, raw_strict) = http_raw(
        addr,
        "GET",
        "/v2/signals/ns/stream?prefix_utf8=k/&bogus_param=1",
        &[("X-Membus-Strict-Fields", "true")],
        None,
    )
    .await;
    assert_eq!(
        st_strict,
        400,
        "body={}",
        String::from_utf8_lossy(&raw_strict)
    );
    let strict_err: serde_json::Value = serde_json::from_slice(&raw_strict).unwrap();
    assert_eq!(strict_err["error"], "invalid_argument");
    assert_eq!(
        strict_err["detail"]["unknown_fields"],
        serde_json::json!(["bogus_param"])
    );
    assert!(
        server
            .context()
            .health_status()
            .unknown_request_fields_total
            >= 1
    );

    // 3. Valid `prefix_utf8` alias on SSE is NOT counted as unknown; stalled reader releases permit.
    let mut stalled_sse = tokio::net::TcpStream::connect(addr)
        .await
        .expect("connect sse");
    stalled_sse
        .write_all(
            format!(
                "GET /v2/signals/ns/stream?mode=each&prefix_utf8=k/&since_seq=0 HTTP/1.1\r\nHost: {addr}\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .expect("send sse req");
    // Flood > 300 events without reading from `stalled_sse` so the 256-slot channel fills and stalls.
    for i in 0..320u32 {
        storage
            .put(
                "ns",
                format!("k/{i:04}").as_bytes(),
                &vec![b'x'; 2048],
                Ack::Fast,
                membus::ExpectedVersion::Any,
            )
            .expect("put flood");
    }
    let mut released = false;
    for _ in 0..60 {
        if server.context().active_streams() == 0 {
            released = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        released,
        "stalled SSE reader must release global stream guard within sse_send_stall"
    );
    drop(stalled_sse);
    bound.shutdown().await;
}

#[tokio::test]
async fn admin_auth_route_applies_generation_fenced_mutations_and_catalog_begin_requires_strict() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (storage, broker) = open_env(dir.path());

    let admin_tok = "fixture-admin-aaaaaaaaaaaaaaaa";
    let auth_store = Arc::new(
        AuthStore::try_new(
            AuthConfig::try_enforced(vec![TokenBinding {
                token: admin_tok.to_owned(),
                principal: Principal {
                    id: "root-admin".to_owned(),
                    grants: vec![AclGrant {
                        namespace_pattern: "*".to_owned(),
                        key_prefix: Vec::new(),
                        permissions: vec![Permission::Admin],
                    }],
                },
            }])
            .expect("valid auth"),
        )
        .expect("auth store"),
    );

    let server = MembusServer::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        broker,
        ServerConfig::default(),
    )
    .with_auth_store(Arc::clone(&auth_store));
    let bound = server
        .bind_http("127.0.0.1:0".parse().expect("addr"))
        .await
        .expect("bind http");
    let Endpoint::Http(addr) = *bound.endpoint() else {
        panic!("expected http");
    };

    // 1. POST /v2/admin/auth with wrong expected_generation returns 409 conflict.
    let tenant_binding = tenant_token_binding(
        "fixture-tenant-ccccccccccccccc",
        "tenant:gamma",
        "gamma",
        vec![Permission::Read],
    )
    .expect("binding");
    let wrong_gen_body = serde_json::to_vec(&serde_json::json!({
        "expected_generation": 99,
        "op": { "action": "upsert", "binding": tenant_binding }
    }))
    .unwrap();
    let auth_hdr = format!("Bearer {admin_tok}");
    let (st_conflict, _, _) = http_raw(
        addr,
        "POST",
        "/v2/admin/auth",
        &[("Authorization", &auth_hdr)],
        Some(&wrong_gen_body),
    )
    .await;
    assert_eq!(st_conflict, 409);

    // 2. Correct expected_generation=1 upserts and advances generation to 2.
    let ok_body = serde_json::to_vec(&serde_json::json!({
        "expected_generation": 1,
        "op": { "action": "upsert", "binding": tenant_binding }
    }))
    .unwrap();
    let (st_ok, _, raw_ok) = http_raw(
        addr,
        "POST",
        "/v2/admin/auth",
        &[("Authorization", &auth_hdr)],
        Some(&ok_body),
    )
    .await;
    assert_eq!(st_ok, 200, "body={}", String::from_utf8_lossy(&raw_ok));
    let resp_ok: serde_json::Value = serde_json::from_slice(&raw_ok).unwrap();
    assert_eq!(resp_ok["generation"], 2);
    assert_eq!(auth_store.generation(), 2);

    // 3. Catalog begin_migration refuses non-Strict compatibility_mode without mutating descriptor,
    //    and begin+abort on Strict is a strict identity.
    let catalog = server.context().catalog();
    let s1 = b"{\"v\":1}".to_vec();
    let s2 = b"{\"v\":2}".to_vec();
    let s3 = b"{\"v\":3}".to_vec();
    catalog
        .register_collection(
            None,
            CollectionDescriptor {
                namespace: "items".to_owned(),
                store_profile: StoreProfile::Kv,
                schema_version: 1,
                schema_sha256: sha256(&s1),
                schema_bytes: s1.clone(),
                declared_indexes: Vec::new(),
                retention_policy: RetentionPolicy::default(),
                migration_state: MigrationState::Active,
                compatible_versions: vec![1],
                compatibility_mode: CompatibilityMode::Strict,
            },
        )
        .expect("register v1 Strict");
    let v2_expand = catalog
        .register_collection(
            Some(1),
            CollectionDescriptor {
                namespace: "items".to_owned(),
                store_profile: StoreProfile::Kv,
                schema_version: 2,
                schema_sha256: sha256(&s2),
                schema_bytes: s2.clone(),
                declared_indexes: Vec::new(),
                retention_policy: RetentionPolicy::default(),
                migration_state: MigrationState::Active,
                compatible_versions: vec![1, 2],
                compatibility_mode: CompatibilityMode::ExpandDual,
            },
        )
        .expect("register v2 ExpandDual");
    assert_eq!(v2_expand.compatibility_mode, CompatibilityMode::ExpandDual);
    let err = catalog
        .begin_migration("items", 2, 3, sha256(&s3), s3.clone())
        .expect_err("ExpandDual begin_migration must be refused");
    assert!(matches!(err, MembusError::InvalidArgument(_)), "{err:?}");
    assert_eq!(
        catalog.get_collection("items").expect("get").as_ref(),
        Some(&v2_expand)
    );

    // Re-registering as Strict allows begin_migration, and abort_migration restores exact snapshot.
    let v3_strict = catalog
        .register_collection(
            Some(2),
            CollectionDescriptor {
                namespace: "items".to_owned(),
                store_profile: StoreProfile::Kv,
                schema_version: 3,
                schema_sha256: sha256(&s3),
                schema_bytes: s3.clone(),
                declared_indexes: Vec::new(),
                retention_policy: RetentionPolicy::default(),
                migration_state: MigrationState::Active,
                compatible_versions: vec![3],
                compatibility_mode: CompatibilityMode::Strict,
            },
        )
        .expect("register v3 Strict");
    let s4 = b"{\"v\":4}".to_vec();
    catalog
        .begin_migration("items", 3, 4, sha256(&s4), s4)
        .expect("begin from Strict");
    let after_abort = catalog.abort_migration("items", 4).expect("abort");
    assert_eq!(after_abort, v3_strict);

    bound.shutdown().await;
}
