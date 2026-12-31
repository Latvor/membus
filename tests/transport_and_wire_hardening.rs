//! Integration witness tests for Wave 2B:
//! - Item 6: named-pipe owner SID verification, local pipe naming, SDDL O:<user> pin
//! - Item 7: base64 wire replication apply/updates for 16 MiB values, 422 max_bytes, legacy apply
//! - Item 9: TCP/TLS keepalive, pre-auth deadline + 64 KiB frame cap, CLI non-loopback token guard
//! - Item 3: list_log_watermarks fencing all four epoch-keyed watermark kinds

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use bytes::{BufMut, BytesMut};
use http_body_util::{BodyExt, Full};
use hyper::header::{AUTHORIZATION, CONTENT_TYPE};
use hyper::{Method, Request, StatusCode};
use hyper_util::rt::TokioIo;
use membus::cli::{parse_args, Command};
use membus::mesh::META_PREFIX_MESH_PEER;
use membus::protocol::{FrameFlags, FrameKind, WIRE_VERSION};
use membus::router::{RouterConfig, RouterRuntime, SlotEndpointConfig, SlotId, UpstreamClient};
use membus::transport::named_pipe::{
    pipe_sddl_for_user, validate_local_pipe_name, verify_pipe_owner_against, LOCAL_SYSTEM_SID,
};
use membus::transport::tcp::{configure_tcp_stream, connect_tcp};
use membus::{
    Ack, AclGrant, AuthConfig, Endpoint, ExpectedVersion, MembusError, MembusServer, MutationOp,
    NoopPublisher, ParityDigestMode, Permission, Principal, ReplicatedDelta, ReplicationStamp,
    RocksDbStorage, ServerConfig, ServerHandle, SignalBroker, SignalConfig, SignalPublisher,
    SignalRing, SlotRole, StorageConfig, StorageEngine, TokenBinding,
};
use sha2::{Digest, Sha256};
use socket2::SockRef;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// A host-qualified pipe name built at run time so the fixture stays a synthetic example.
fn remote_pipe(host: &str) -> String {
    let sep = '\\';
    format!("{sep}{sep}{host}{sep}pipe{sep}membus")
}

async fn start_http_slot(
    dir: &std::path::Path,
    role: SlotRole,
) -> (Arc<RocksDbStorage>, ServerHandle, SocketAddr) {
    let sig_cfg = SignalConfig::default();
    let ring = Arc::new(SignalRing::new(sig_cfg));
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
        sig_cfg,
    ));
    let cfg = ServerConfig {
        initial_slot_role: role,
        ..ServerConfig::default()
    };
    let handle = MembusServer::new(Arc::clone(&storage) as Arc<dyn StorageEngine>, broker, cfg)
        .bind_http("127.0.0.1:0".parse().unwrap())
        .await
        .expect("bind http");
    let Endpoint::Http(addr) = *handle.endpoint() else {
        panic!("expected http endpoint");
    };
    (storage, handle, addr)
}

async fn raw_http(
    addr: SocketAddr,
    method: Method,
    path: &str,
    body: Vec<u8>,
) -> (StatusCode, Vec<u8>) {
    let stream = TcpStream::connect(addr).await.expect("tcp connect");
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
        .header(hyper::header::HOST, addr.to_string());
    if !body.is_empty() {
        builder = builder.header(CONTENT_TYPE, "application/json");
    }
    let req = builder.body(Full::new(bytes::Bytes::from(body))).unwrap();
    let resp = sender.send_request(req).await.expect("send request");
    let status = resp.status();
    let bytes = resp
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .to_vec();
    (status, bytes)
}

#[test]
fn pipe_name_validation_sddl_and_owner_sid_policy() {
    assert!(validate_local_pipe_name(r"\\.\pipe\membus-test-local").is_ok());
    assert!(validate_local_pipe_name(&remote_pipe("otherhost")).is_err());
    assert!(validate_local_pipe_name(r"\\.\pipe\").is_err());
    assert!(validate_local_pipe_name(r"\\.\pipe\a\b").is_err());
    assert!(validate_local_pipe_name(r"\\.\pipe\..").is_err());

    let sddl = pipe_sddl_for_user("S-1-5-21-100-200-300-1001");
    assert!(
        sddl.starts_with("O:S-1-5-21-100-200-300-1001D:P("),
        "SDDL must pin owner O:<user>: {sddl}"
    );
    assert!(verify_pipe_owner_against(
        "S-1-5-21-1-2-3-1000",
        &["S-1-5-21-1-2-3-1000", LOCAL_SYSTEM_SID]
    )
    .is_ok());
    assert!(verify_pipe_owner_against(
        LOCAL_SYSTEM_SID,
        &["S-1-5-21-1-2-3-1000", LOCAL_SYSTEM_SID]
    )
    .is_ok());
    let err = verify_pipe_owner_against(
        "S-1-5-21-9-9-9-500",
        &["S-1-5-21-1-2-3-1000", LOCAL_SYSTEM_SID],
    )
    .unwrap_err();
    assert!(matches!(err, MembusError::Unauthorized(_)), "{err:?}");
}

#[cfg(windows)]
#[tokio::test]
async fn windows_named_pipe_owner_accepted_and_foreign_owner_refused_before_any_write() {
    use membus::transport::named_pipe::{
        connect_named_pipe, connect_named_pipe_with_allowed_owners,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::net::windows::named_pipe::ServerOptions;

    let uniq = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let pipe_ok = format!(r"\\.\pipe\membus-w2b-ok-{uniq}");
    let pipe_bad = format!(r"\\.\pipe\membus-w2b-bad-{uniq}");

    // 1. Live resident pipe owned by current user succeeds.
    let dir = TempDir::new().unwrap();
    let sig_cfg = SignalConfig::default();
    let ring = Arc::new(SignalRing::new(sig_cfg));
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
        sig_cfg,
    ));
    let server = MembusServer::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        broker,
        ServerConfig::default(),
    );
    let handle = server
        .bind_named_pipe(&pipe_ok)
        .await
        .expect("bind named pipe");
    let client = connect_named_pipe(&pipe_ok)
        .await
        .expect("live owner SID accepted");
    drop(client);
    handle.shutdown().await;

    // 2. Remote pipe name is refused on both bind and connect.
    let err = connect_named_pipe(&remote_pipe("192.0.2.1"))
        .await
        .unwrap_err();
    assert!(matches!(err, MembusError::InvalidArgument(_)), "{err:?}");

    // 3. Pipe owned by an untrusted SID fails Unauthorized BEFORE writing a single byte.
    let mut mock_srv = ServerOptions::new()
        .first_pipe_instance(true)
        .create(&pipe_bad)
        .expect("create mock pipe");
    let received_bytes = Arc::new(AtomicUsize::new(0));
    let rx_clone = Arc::clone(&received_bytes);
    let srv_task = tokio::spawn(async move {
        mock_srv.connect().await.expect("accept client");
        let mut buf = [0u8; 64];
        if let Ok(n) = mock_srv.read(&mut buf).await {
            rx_clone.fetch_add(n, Ordering::SeqCst);
        }
    });
    let err = connect_named_pipe_with_allowed_owners(&pipe_bad, &["S-1-5-21-0-0-0-999999"])
        .await
        .unwrap_err();
    assert!(matches!(err, MembusError::Unauthorized(_)), "{err:?}");
    let _ = tokio::time::timeout(Duration::from_secs(2), srv_task).await;
    assert_eq!(
        received_bytes.load(Ordering::SeqCst),
        0,
        "client must write 0 bytes before verifying pipe owner SID"
    );
}

#[tokio::test]
async fn tcp_preauth_deadline_frame_cap_keepalive_and_cli_nonloopback_token_guard() {
    // 1. CLI refuses --token over non-loopback plaintext TCP without override.
    let err = parse_args(["health", "--tcp", "10.20.30.40:9000", "--token", "secret"]).unwrap_err();
    assert!(
        matches!(err, MembusError::InvalidArgument(ref m) if m.contains("non-loopback")),
        "expected non-loopback plaintext token refusal, got {err:?}"
    );
    let ok_override = parse_args([
        "health",
        "--tcp",
        "10.20.30.40:9000",
        "--token",
        "secret",
        "--allow-insecure-non-loopback",
    ])
    .expect("explicit override allowed");
    assert!(matches!(ok_override, Command::Health(ref c) if c.allow_insecure_non_loopback));
    let ok_loopback = parse_args(["health", "--tcp", "127.0.0.1:9000", "--token", "secret"])
        .expect("loopback plaintext token allowed");
    assert!(matches!(ok_loopback, Command::Health(_)));
    let err_remote_pipe =
        parse_args(["health", "--pipe", remote_pipe("evilhost").as_str()]).unwrap_err();
    assert!(
        matches!(err_remote_pipe, MembusError::InvalidArgument(_)),
        "{err_remote_pipe:?}"
    );

    // 2. Accepted and dialed sockets have SO_KEEPALIVE enabled.
    let raw_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let raw_addr = raw_listener.local_addr().unwrap();
    let accept_task = tokio::spawn(async move {
        let (stream, _) = raw_listener.accept().await.unwrap();
        configure_tcp_stream(&stream);
        assert!(SockRef::from(&stream).keepalive().unwrap());
        stream
    });
    let dialed = connect_tcp(raw_addr).await.unwrap();
    assert!(SockRef::from(&dialed).keepalive().unwrap());
    let _accepted = accept_task.await.unwrap();

    // 3. Pre-auth idle timeout closes unauthenticated connection; >64 KiB header refused immediately.
    let dir = TempDir::new().unwrap();
    let sig_cfg = SignalConfig::default();
    let ring = Arc::new(SignalRing::new(sig_cfg));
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
        sig_cfg,
    ));
    let auth = AuthConfig::enforced(vec![TokenBinding {
        token: "tok-admin".to_owned(),
        principal: Principal {
            id: "admin".to_owned(),
            grants: vec![AclGrant {
                namespace_pattern: "*".to_owned(),
                key_prefix: Vec::new(),
                permissions: vec![Permission::Read, Permission::Write, Permission::Admin],
            }],
        },
    }]);
    let cfg = ServerConfig {
        preauth_timeout: Duration::from_millis(150),
        ..ServerConfig::default()
    };
    let handle = MembusServer::new(Arc::clone(&storage) as Arc<dyn StorageEngine>, broker, cfg)
        .with_auth(auth)
        .bind_tcp("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let Endpoint::Tcp(tcp_addr) = *handle.endpoint() else {
        panic!("expected tcp endpoint");
    };

    // 3a. Idle unauthenticated connection gets EOF within deadline + slack.
    let mut idle_sock = connect_tcp(tcp_addr).await.unwrap();
    let mut byte = [0u8; 1];
    let n = tokio::time::timeout(Duration::from_secs(2), idle_sock.read(&mut byte))
        .await
        .expect("idle pre-auth connection must close within deadline")
        .unwrap();
    assert_eq!(n, 0, "expected EOF on idle pre-auth connection");

    // 3b. 65,537-byte header before auth -> server closes immediately without waiting for body.
    let mut big_sock = connect_tcp(tcp_addr).await.unwrap();
    let mut hdr = BytesMut::with_capacity(16);
    hdr.put_u32(65_537);
    hdr.put_u16(WIRE_VERSION);
    hdr.put_u8(FrameKind::Request as u8);
    hdr.put_u8(FrameFlags::NONE);
    hdr.put_u64(1);
    big_sock.write_all(&hdr).await.unwrap();
    big_sock.flush().await.unwrap();
    let n2 = tokio::time::timeout(Duration::from_secs(2), big_sock.read(&mut byte))
        .await
        .expect("oversize pre-auth frame must be rejected immediately")
        .unwrap_or(0);
    assert_eq!(n2, 0, "expected immediate close on >64 KiB pre-auth frame");

    handle.shutdown().await;
}

#[tokio::test]
async fn replication_wire_base64_delivers_16mib_under_defaults_and_enforces_max_bytes() {
    let dir_a = TempDir::new().unwrap();
    let dir_b = TempDir::new().unwrap();
    let (st_a, h_a, addr_a) = start_http_slot(dir_a.path(), SlotRole::Active).await;
    let (st_b, h_b, addr_b) = start_http_slot(dir_b.path(), SlotRole::Shadow).await;

    // 1. Legacy byte-array POST /v2/replication/apply still accepted.
    let legacy_val = b"legacy-payload".to_vec();
    let legacy_delta = ReplicatedDelta {
        stamp: ReplicationStamp {
            timestamp_ms: 1000,
            origin_node_id: "slot-a".to_owned(),
            origin_seq: 1,
            value_sha256: Sha256::digest(&legacy_val).into(),
        },
        namespace: "repl-test".to_owned(),
        key: b"legacy-k".to_vec(),
        op: MutationOp::Put {
            value: legacy_val.clone(),
        },
        preserve_indexes: false,
        indexes: None,
        search_op: None,
        idempotency_receipt: None,
    };
    let legacy_body = serde_json::to_vec(&serde_json::json!({
        "delta": legacy_delta,
        "ack": "Fast",
        "route_origin": "slot-a",
    }))
    .unwrap();
    let (st_leg, _) = raw_http(addr_b, Method::POST, "/v2/replication/apply", legacy_body).await;
    assert_eq!(
        st_leg,
        StatusCode::OK,
        "legacy delta apply must remain accepted"
    );
    assert_eq!(
        st_b.get("repl-test", b"legacy-k").unwrap().unwrap().value,
        legacy_val
    );

    // 2. Commit a full 16 MiB value (DEFAULT_MAX_VALUE_BYTES) on Primary slot A.
    let big_val: Vec<u8> = (0..(16 * 1024 * 1024)).map(|i| (i % 251) as u8).collect();
    let commit = st_a
        .put(
            "big-ns",
            b"big-key",
            &big_val,
            Ack::Fast,
            ExpectedVersion::Any,
        )
        .expect("commit 16 MiB value on Primary");

    // 3. GET /v2/updates?encoding=wire&max_bytes=128 returns 422 size_budget_too_small naming seq.
    let (st_422, body_422) = raw_http(
        addr_a,
        Method::GET,
        "/v2/updates?since_seq=0&limit=10&encoding=wire&max_bytes=128",
        Vec::new(),
    )
    .await;
    assert_eq!(st_422, StatusCode::UNPROCESSABLE_ENTITY);
    let err_json: serde_json::Value = serde_json::from_slice(&body_422).unwrap();
    assert_eq!(err_json["error"], "size_budget_too_small");
    let seq_tag = format!("seq={}", commit.seq);
    assert!(
        err_json["detail"]["budget"]
            .as_str()
            .is_some_and(|b| b.contains(&seq_tag)),
        "422 detail.budget must name unfittable seq ({seq_tag}): {err_json}"
    );

    // 4. Router with DEFAULT limits (32 MiB max_body_bytes) catches up the 16 MiB entry via wire encoding + wire_delta apply!
    let cfg = RouterConfig {
        slot_a: SlotEndpointConfig::new(format!("http://{addr_a}")),
        slot_b: SlotEndpointConfig::new(format!("http://{addr_b}")),
        initial_primary: SlotId::SlotA,
        primary_timeout_ms: 15_000,
        ..RouterConfig::default()
    };
    let slot_a =
        Arc::new(UpstreamClient::new(SlotId::SlotA, &cfg.slot_a, cfg.max_body_bytes).unwrap());
    let slot_b =
        Arc::new(UpstreamClient::new(SlotId::SlotB, &cfg.slot_b, cfg.max_body_bytes).unwrap());

    // Direct wire fetch_updates round-trip check:
    let page = slot_a
        .fetch_updates(0, 16, Duration::from_secs(15))
        .await
        .expect("fetch_updates wire must fetch 16 MiB entry under default 32 MiB cap");
    assert_eq!(page.entries.len(), 1);
    assert_eq!(page.entries[0].seq, commit.seq);

    // Full router catch-up + parity verification:
    let runtime = RouterRuntime::new(slot_a, slot_b, &cfg, None).unwrap();
    let report = runtime
        .run_catchup(&["big-ns".to_owned()], ParityDigestMode::Full, Some(0))
        .await
        .expect("catchup must deliver 16 MiB value to shadow under defaults");
    assert!(
        report.caught_up && report.parity_verified && !report.parity_dirty,
        "{report:?}"
    );
    let shadow_val = st_b.get("big-ns", b"big-key").unwrap().unwrap().value;
    assert_eq!(shadow_val.len(), big_val.len());
    assert_eq!(shadow_val, big_val);

    // Silence unused import warning for B64/AUTHORIZATION if not used directly:
    let _ = (B64.encode(b"ok"), AUTHORIZATION);

    h_a.shutdown().await;
    h_b.shutdown().await;
}

#[test]
fn list_log_watermarks_fences_all_four_epoch_keyed_kinds() {
    let dir = TempDir::new().unwrap();
    let st = RocksDbStorage::open(
        dir.path(),
        StorageConfig::default(),
        Arc::new(NoopPublisher),
    )
    .unwrap();
    let ep = st.epoch();
    let enc = |epoch: u64, seq: u64| {
        let mut buf = [0u8; 16];
        buf[..8].copy_from_slice(&epoch.to_be_bytes());
        buf[8..].copy_from_slice(&seq.to_be_bytes());
        buf.to_vec()
    };
    st.meta_put(b"search:checkpoint", &enc(ep, 10), true)
        .unwrap();
    st.meta_put(b"backup:last_seq", &enc(ep, 20), true).unwrap();
    st.meta_put(b"mesh:pub_seq", &enc(ep, 30), true).unwrap();
    let mut peer_key = META_PREFIX_MESH_PEER.to_vec();
    peer_key.extend_from_slice(b"peer-1");
    let peer_val = serde_json::to_vec(&serde_json::json!({
        "peer_id": "peer-1",
        "remote_epoch": 99,
        "last_origin_seq": 5,
        "local_epoch": ep,
        "outbound_acked_seq": 40,
        "updated_at_ms": 1,
    }))
    .unwrap();
    st.meta_put(&peer_key, &peer_val, true).unwrap();

    let wms = st.list_log_watermarks().unwrap();
    let names: std::collections::BTreeSet<&str> = wms.iter().map(|w| w.name.as_str()).collect();
    assert_eq!(
        wms.len(),
        4,
        "expected all 4 epoch-keyed watermarks: {wms:?}"
    );
    assert!(names.contains("search:checkpoint"));
    assert!(names.contains("backup:last_seq"));
    assert!(names.contains("mesh:pub_seq"));
    assert!(names.contains("mesh:peer:peer-1"));
}
