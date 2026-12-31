use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use membus::cli::{parse_args, Command};
use membus::protocol::{
    decode_request, decode_response, encode_frame_into, encode_request, read_frame,
    try_decode_frame, Frame, FrameKind, Request, Response, DEFAULT_MAX_FRAME_BODY,
    FRAME_HEADER_LEN, WIRE_VERSION,
};
use membus::{
    Ack, Client, Endpoint, ExpectedVersion, MembusError, MembusServer, MutationOp, RocksDbStorage,
    ScanOptions, ServerConfig, SignalBroker, SignalConfig, SignalPublisher, SignalRing,
    StorageConfig, StorageEngine, VersionGuard, WriteMutation,
};
use tempfile::TempDir;
use tokio::time::timeout;

fn build_server(
    dir: &TempDir,
    storage_cfg: StorageConfig,
    server_cfg: ServerConfig,
) -> (Arc<RocksDbStorage>, MembusServer) {
    let signal_cfg = SignalConfig::default();
    let ring = Arc::new(SignalRing::new(signal_cfg));
    let storage = Arc::new(
        RocksDbStorage::open(
            dir.path(),
            storage_cfg,
            Arc::clone(&ring) as Arc<dyn SignalPublisher>,
        )
        .expect("open storage"),
    );
    let broker = Arc::new(SignalBroker::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        ring,
        signal_cfg,
    ));
    let server = MembusServer::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        broker,
        server_cfg,
    );
    (storage, server)
}

#[test]
fn wire_frame_header_layout_and_validation() {
    let frame = Frame::new(
        FrameKind::Request,
        0x0102_0304_0506_0708,
        Bytes::from_static(b"hello"),
    );
    let mut buf = BytesMut::new();
    encode_frame_into(&frame, &mut buf, DEFAULT_MAX_FRAME_BODY).expect("encode");

    assert_eq!(buf.len(), FRAME_HEADER_LEN + 5);
    assert_eq!(&buf[0..4], &5u32.to_be_bytes());
    assert_eq!(&buf[4..6], &WIRE_VERSION.to_be_bytes());
    assert_eq!(buf[6], FrameKind::Request as u8);
    assert_eq!(buf[7], 0);
    assert_eq!(&buf[8..16], &0x0102_0304_0506_0708u64.to_be_bytes());

    let decoded = try_decode_frame(&mut buf, DEFAULT_MAX_FRAME_BODY)
        .expect("decode")
        .expect("complete");
    assert_eq!(decoded, frame);

    // Wrong version rejected cleanly.
    let mut bad = BytesMut::new();
    encode_frame_into(&frame, &mut bad, DEFAULT_MAX_FRAME_BODY).expect("encode");
    bad[4] = 0;
    bad[5] = 99;
    assert!(matches!(
        try_decode_frame(&mut bad, DEFAULT_MAX_FRAME_BODY),
        Err(MembusError::Protocol(_))
    ));
}

#[test]
fn cli_argument_parser_handles_serve_health_and_checkpoint() {
    let serve = parse_args([
        "serve",
        "--data-dir",
        "state_dir",
        "--tcp",
        "127.0.0.1:7420",
        "--max-in-flight-ops",
        "1024",
    ])
    .expect("parse serve");
    assert!(matches!(serve, Command::Serve(args) if args.max_in_flight_ops == Some(1024)));

    let health = parse_args(["health", "--tcp", "127.0.0.1:7420"]).expect("parse health");
    assert!(matches!(health, Command::Health(c) if matches!(c.endpoint, Endpoint::Tcp(_))));

    let ckpt = parse_args([
        "checkpoint",
        "--tcp",
        "127.0.0.1:7420",
        "--dest",
        "backup_dir",
    ])
    .expect("parse checkpoint");
    assert!(matches!(ckpt, Command::Checkpoint { .. }));

    assert!(parse_args(["serve", "--data-dir", "only_dir"]).is_err());
    assert!(parse_args(["unknown"]).is_err());
}

async fn run_multiplexed_pipeline_scenario(client: Client) {
    let mut sub_each = client
        .subscribe_each_change("pipe", b"k/", 0, 0)
        .await
        .expect("subscribe_each_change");
    let mut sub_live = client
        .subscribe_live("pipe", b"hot/", Some(32))
        .await
        .expect("subscribe_live");

    let exchanged = client
        .atomic_kv(
            "pipe",
            b"counter",
            membus::AtomicKvOp::FetchAdd {
                amount: 2,
                max_cap: Some(2),
            },
            Ack::Flush,
        )
        .await
        .expect("fetch add");
    assert!(exchanged.swapped);
    assert_eq!(exchanged.actual, None);
    assert_eq!(exchanged.value.as_deref(), Some(&b"2"[..]));
    let rejected = client
        .atomic_kv(
            "pipe",
            b"counter",
            membus::AtomicKvOp::FetchSub {
                amount: 3,
                min_floor: Some(0),
            },
            Ack::Fast,
        )
        .await
        .expect("fetch sub");
    assert!(!rejected.swapped);
    assert_eq!(rejected.version, exchanged.version);

    // Blast 128 concurrent pipelined RPCs over the single shared connection.
    let mut tasks = Vec::new();
    for i in 0..128u32 {
        let c = client.clone();
        tasks.push(tokio::spawn(async move {
            let key = format!("k/{i:04}");
            let val = format!("v-{i:04}");
            let commit = c
                .cas(
                    "pipe",
                    key.as_bytes(),
                    val.as_bytes(),
                    Ack::Fast,
                    ExpectedVersion::Absent,
                )
                .await
                .expect("cas put");
            let got = c
                .get("pipe", key.as_bytes())
                .await
                .expect("get")
                .expect("some");
            assert_eq!(got.value, val.as_bytes());
            assert_eq!(got.meta.version, commit.seq);
        }));
    }
    for task in tasks {
        task.await.expect("task join");
    }

    // Verify all 128 events arrive cleanly on the multiplexed EachChange stream.
    let mut seen = 0usize;
    let mut prev_seq = 0u64;
    while seen < 128 {
        let ev = timeout(Duration::from_secs(5), sub_each.next_event())
            .await
            .expect("stream timeout")
            .expect("stream ok")
            .expect("event");
        assert!(ev.seq > prev_seq);
        prev_seq = ev.seq;
        seen += 1;
    }

    // Verify multiplexed LiveCoalesced stream on the same connection.
    for i in 0..20u32 {
        client
            .put("pipe", b"hot/x", format!("h-{i}").as_bytes(), Ack::Fast)
            .await
            .expect("put hot");
    }
    let live_ev = timeout(Duration::from_secs(2), sub_live.next_event())
        .await
        .expect("live timeout")
        .expect("live ok")
        .expect("live event");
    assert_eq!(live_ev.key, b"hot/x");

    // Snapshot & paginated scan + commit_tx over the same connection.
    let snap = client.open_snapshot().await.expect("open_snapshot");
    let page = snap
        .scan_prefix(
            "pipe",
            b"k/",
            ScanOptions {
                after_key: None,
                limit: 50,
                max_bytes: 1024 * 1024,
            },
        )
        .await
        .expect("scan_prefix");
    assert_eq!(page.records.len(), 50);
    assert!(page.truncated);
    snap.close().await.expect("close snapshot");

    let tx_commit = client
        .commit_tx(
            vec![VersionGuard {
                namespace: "pipe".into(),
                key: b"tx/1".to_vec(),
                expected: ExpectedVersion::Absent,
            }],
            vec![WriteMutation {
                namespace: "pipe".into(),
                key: b"tx/1".to_vec(),
                op: MutationOp::Put {
                    value: b"ok".to_vec(),
                },
            }],
            Ack::Flush,
        )
        .await
        .expect("commit_tx");
    assert!(tx_commit.seq > prev_seq);

    sub_each.cancel().await.expect("cancel each");
    sub_live.cancel().await.expect("cancel live");
}

#[tokio::test]
async fn tcp_single_connection_pipelined_rpcs_and_live_streams() {
    let dir = TempDir::new().expect("tempdir");
    let (_storage, server) = build_server(&dir, StorageConfig::default(), ServerConfig::default());
    let handle = server
        .bind_tcp("127.0.0.1:0".parse::<SocketAddr>().unwrap())
        .await
        .expect("bind tcp");

    let client = Client::connect(handle.endpoint()).await.expect("connect");
    run_multiplexed_pipeline_scenario(client).await;
    handle.shutdown().await;
}

#[cfg(windows)]
#[tokio::test]
async fn named_pipe_single_connection_pipelined_rpcs_and_live_streams() {
    let dir = TempDir::new().expect("tempdir");
    let (_storage, server) = build_server(&dir, StorageConfig::default(), ServerConfig::default());
    let pipe_name = format!(r"\\.\pipe\membus-pipe-test-{}", std::process::id());
    let handle = server
        .bind_named_pipe(&pipe_name)
        .await
        .expect("bind named pipe");

    let client = Client::connect_named_pipe(&pipe_name)
        .await
        .expect("connect named pipe");
    run_multiplexed_pipeline_scenario(client).await;
    handle.shutdown().await;
}

#[tokio::test]
async fn supports_over_256_simultaneous_tcp_connections() {
    let dir = TempDir::new().expect("tempdir");
    let (_storage, server) = build_server(&dir, StorageConfig::default(), ServerConfig::default());
    let handle = server
        .bind_tcp("127.0.0.1:0".parse::<SocketAddr>().unwrap())
        .await
        .expect("bind tcp");
    let endpoint = handle.endpoint().clone();

    let mut clients = Vec::with_capacity(260);
    for _ in 0..260 {
        clients.push(Client::connect(&endpoint).await.expect("connect tcp"));
    }

    let health = clients[0].health().await.expect("health");
    assert!(
        health.active_connections >= 260,
        "expected >= 260 active TCP connections, got {}",
        health.active_connections
    );

    let mut futs = Vec::with_capacity(260);
    for (idx, client) in clients.iter().enumerate() {
        let c = client.clone();
        futs.push(tokio::spawn(async move {
            let k = format!("c/{idx:04}");
            c.put("scale", k.as_bytes(), b"ok", Ack::Fast)
                .await
                .expect("put");
            let rec = c
                .get("scale", k.as_bytes())
                .await
                .expect("get")
                .expect("some");
            assert_eq!(rec.value, b"ok");
        }));
    }
    for f in futs {
        f.await.expect("join");
    }

    drop(clients);
    handle.shutdown().await;
}

#[cfg(windows)]
#[tokio::test]
async fn supports_over_256_simultaneous_named_pipe_connections() {
    let dir = TempDir::new().expect("tempdir");
    let (_storage, server) = build_server(&dir, StorageConfig::default(), ServerConfig::default());
    let pipe_name = format!(r"\\.\pipe\membus-scale260-{}", std::process::id());
    let handle = server
        .bind_named_pipe(&pipe_name)
        .await
        .expect("bind named pipe");

    let mut clients = Vec::with_capacity(260);
    for _ in 0..260 {
        clients.push(
            Client::connect_named_pipe(&pipe_name)
                .await
                .expect("connect pipe"),
        );
    }

    let health = clients[0].health().await.expect("health");
    assert!(
        health.active_connections >= 260,
        "expected >= 260 active Named Pipe connections, got {}",
        health.active_connections
    );

    let mut futs = Vec::with_capacity(260);
    for (idx, client) in clients.iter().enumerate() {
        let c = client.clone();
        futs.push(tokio::spawn(async move {
            let k = format!("p/{idx:04}");
            c.put("pipe260", k.as_bytes(), b"ok", Ack::Fast)
                .await
                .expect("put");
            let rec = c
                .get("pipe260", k.as_bytes())
                .await
                .expect("get")
                .expect("some");
            assert_eq!(rec.value, b"ok");
        }));
    }
    for f in futs {
        f.await.expect("join");
    }

    drop(clients);
    handle.shutdown().await;
}

#[tokio::test]
async fn credit_window_backpressure_returns_busy_without_dropping_connection() {
    let dir = TempDir::new().expect("tempdir");
    let server_cfg = ServerConfig {
        max_in_flight_per_conn: 2,
        ..ServerConfig::default()
    };
    let (_storage, server) = build_server(&dir, StorageConfig::default(), server_cfg);
    let handle = server
        .bind_tcp("127.0.0.1:0".parse::<SocketAddr>().unwrap())
        .await
        .expect("bind tcp");

    let client = Client::connect(handle.endpoint()).await.expect("connect");

    let mut tasks = Vec::new();
    for i in 0..64u32 {
        let c = client.clone();
        tasks.push(tokio::spawn(async move {
            c.put("bp", format!("k/{i}").as_bytes(), b"payload", Ack::Flush)
                .await
        }));
    }

    let mut ok_count = 0usize;
    let mut busy_count = 0usize;
    for t in tasks {
        match t.await.expect("join") {
            Ok(_) => ok_count += 1,
            Err(MembusError::Busy { .. }) => busy_count += 1,
            Err(other) => panic!("unexpected error under backpressure: {other}"),
        }
    }
    assert!(ok_count > 0, "some requests should succeed");
    assert!(
        busy_count > 0,
        "expected Busy backpressure responses when credit window is 2"
    );
    assert!(
        !client.is_closed(),
        "connection must stay open after Busy responses"
    );

    // Same connection continues working cleanly after burst settles.
    client.ping().await.expect("ping after busy");
    client
        .put("bp", b"after", b"recovered", Ack::Fast)
        .await
        .expect("put after busy");
    assert_eq!(
        client.get("bp", b"after").await.unwrap().unwrap().value,
        b"recovered"
    );

    handle.shutdown().await;
}

#[test]
fn truncated_wire_batch_counts_fail_without_oversized_allocation() {
    // GetMany opcode=2, ns="a" (len=1), count=65536, truncated immediately.
    let raw = [2u8, 0, 0, 0, 1, b'a', 0, 1, 0, 0];
    assert!(matches!(
        decode_request(&raw),
        Err(MembusError::Protocol(_))
    ));
}

#[tokio::test]
async fn duplicate_active_stream_id_is_rejected_without_clobbering_existing_stream() {
    use tokio::io::AsyncWriteExt;

    let dir = TempDir::new().expect("tempdir");
    let (_storage, server) = build_server(&dir, StorageConfig::default(), ServerConfig::default());
    let handle = server
        .bind_tcp("127.0.0.1:0".parse::<SocketAddr>().unwrap())
        .await
        .expect("bind tcp");

    let addr = match handle.endpoint() {
        Endpoint::Tcp(a) => *a,
        _ => unreachable!(),
    };
    let mut stream = tokio::net::TcpStream::connect(addr).await.expect("connect");

    let sub_req = encode_request(&Request::SubscribeLive {
        namespace: "dup".into(),
        key_prefix: Vec::new(),
        max_pending: Some(16),
    })
    .expect("encode subscribe");

    // Send first SubscribeLive on stream_id=7 -> expect Subscribed.
    let mut out = BytesMut::new();
    encode_frame_into(
        &Frame::new(FrameKind::Request, 7, sub_req.clone()),
        &mut out,
        DEFAULT_MAX_FRAME_BODY,
    )
    .unwrap();
    stream.write_all(&out).await.unwrap();

    let mut read_buf = BytesMut::new();
    let f1 = read_frame(&mut stream, &mut read_buf, DEFAULT_MAX_FRAME_BODY)
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        decode_response(&f1.payload).unwrap(),
        Response::Subscribed { .. }
    ));

    // Reusing active stream_id=7 must fail cleanly with Protocol error.
    out.clear();
    encode_frame_into(
        &Frame::new(FrameKind::Request, 7, sub_req),
        &mut out,
        DEFAULT_MAX_FRAME_BODY,
    )
    .unwrap();
    stream.write_all(&out).await.unwrap();

    let f2 = read_frame(&mut stream, &mut read_buf, DEFAULT_MAX_FRAME_BODY)
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        decode_response(&f2.payload).unwrap(),
        Response::Error(MembusError::Protocol(_))
    ));

    drop(stream);
    handle.shutdown().await;
}

#[tokio::test]
async fn slow_client_subscription_never_deadlocks_shared_connection_rpcs() {
    let dir = TempDir::new().expect("tempdir");
    let (_storage, server) = build_server(&dir, StorageConfig::default(), ServerConfig::default());
    let handle = server
        .bind_tcp("127.0.0.1:0".parse::<SocketAddr>().unwrap())
        .await
        .expect("bind tcp");

    let addr = match handle.endpoint() {
        Endpoint::Tcp(a) => *a,
        _ => unreachable!(),
    };
    let stream = tokio::net::TcpStream::connect(addr).await.expect("connect");
    let client = Client::from_stream_with_capacity(stream, DEFAULT_MAX_FRAME_BODY, 4);

    // Open a subscription with a 4-slot client buffer and NEVER drain it during writes.
    let mut stalled_sub = client
        .subscribe_each_change("flood", b"", 0, 0)
        .await
        .expect("subscribe");

    for i in 0..40u32 {
        timeout(
            Duration::from_secs(2),
            client.put("flood", format!("k/{i}").as_bytes(), b"payload", Ack::Fast),
        )
        .await
        .expect("put must not deadlock on slow local subscription")
        .expect("put ok");
    }

    // Unrelated RPCs on the exact same Client keep working cleanly.
    timeout(Duration::from_secs(2), client.ping())
        .await
        .expect("ping must not deadlock")
        .expect("ping ok");
    assert!(!client.is_closed());

    // Draining the lagging subscription eventually surfaces explicit overflow Busy error.
    let mut saw_overflow = false;
    for _ in 0..50 {
        match timeout(Duration::from_secs(2), stalled_sub.next_event())
            .await
            .expect("recv timeout")
        {
            Ok(Some(_)) => continue,
            Err(MembusError::Busy { .. }) => {
                saw_overflow = true;
                break;
            }
            other => panic!("unexpected lagging stream result: {other:?}"),
        }
    }
    assert!(
        saw_overflow,
        "expected explicit overflow error on lagged subscription"
    );

    handle.shutdown().await;
}

#[tokio::test]
async fn client_timeout_drop_cleans_up_pending_rpc_map() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind dummy");
    let addr = listener.local_addr().unwrap();
    let _server = tokio::spawn(async move {
        let (_sock, _) = listener.accept().await.unwrap();
        // Hold socket open without replying.
        tokio::time::sleep(Duration::from_secs(5)).await;
    });

    let client = Client::connect_tcp(addr).await.expect("connect");
    let timed_out = timeout(Duration::from_millis(40), client.get("ns", b"k")).await;
    assert!(timed_out.is_err(), "expected timeout");
    assert_eq!(
        client.pending_rpc_count(),
        0,
        "dropped future must remove pending RPC map entry cleanly"
    );
}

#[tokio::test]
async fn outgoing_frame_size_limit_and_scan_limit_preserve_connection() {
    let dir = TempDir::new().expect("tempdir");
    let server_cfg = ServerConfig {
        max_frame_body: 512,
        ..ServerConfig::default()
    };
    let (storage, server) = build_server(&dir, StorageConfig::default(), server_cfg);
    // Insert a 1024-byte value directly into storage so server response exceeds 512B.
    storage
        .put(
            "big",
            b"k1",
            &vec![0xAB; 1024],
            Ack::Fast,
            ExpectedVersion::Any,
        )
        .expect("seed big");

    let handle = server
        .bind_tcp("127.0.0.1:0".parse::<SocketAddr>().unwrap())
        .await
        .expect("bind");
    let addr = match handle.endpoint() {
        Endpoint::Tcp(a) => *a,
        _ => unreachable!(),
    };
    let stream = tokio::net::TcpStream::connect(addr).await.expect("connect");
    let client = Client::from_stream(stream, 512);

    // Server-side oversized response returns FrameTooLarge without dropping connection.
    let err = client.get("big", b"k1").await.unwrap_err();
    assert!(matches!(err, MembusError::FrameTooLarge { .. }));
    assert!(!client.is_closed());

    // Client-side oversized request returns FrameTooLarge without dropping connection.
    let client_err = client
        .put("big", b"k2", &vec![0xCD; 1024], Ack::Fast)
        .await
        .unwrap_err();
    assert!(matches!(client_err, MembusError::FrameTooLarge { .. }));
    assert!(!client.is_closed());

    // Checked ScanOptions::limit rejects > u32::MAX cleanly.
    #[cfg(target_pointer_width = "64")]
    {
        let limit_err = client
            .scan_prefix(
                "big",
                b"",
                ScanOptions {
                    after_key: None,
                    limit: (u32::MAX as usize) + 1,
                    max_bytes: 1024,
                },
                None,
            )
            .await
            .unwrap_err();
        assert!(matches!(limit_err, MembusError::InvalidArgument(_)));
    }

    // Connection remains fully healthy.
    client.ping().await.expect("ping after FrameTooLarge");
    handle.shutdown().await;
}

#[tokio::test]
async fn snapshot_ttl_reaps_idle_snapshots_and_enforces_cap() {
    let dir = TempDir::new().expect("tempdir");
    let server_cfg = ServerConfig {
        max_snapshots_per_conn: 2,
        snapshot_ttl: Duration::from_millis(80),
        ..ServerConfig::default()
    };
    let (_storage, server) = build_server(&dir, StorageConfig::default(), server_cfg);
    let handle = server
        .bind_tcp("127.0.0.1:0".parse::<SocketAddr>().unwrap())
        .await
        .expect("bind");
    let client = Client::connect(handle.endpoint()).await.expect("connect");

    let s1 = client.open_snapshot().await.expect("s1");
    let _s2 = client.open_snapshot().await.expect("s2");
    assert!(matches!(
        client.open_snapshot().await,
        Err(MembusError::Busy { .. })
    ));

    // Wait past snapshot_ttl: idle snapshots are reaped automatically.
    tokio::time::sleep(Duration::from_millis(130)).await;
    assert!(matches!(
        s1.get("ns", b"k").await,
        Err(MembusError::NotFound(_))
    ));
    let s3 = client.open_snapshot().await.expect("s3 after reap");
    s3.close().await.expect("close s3");

    handle.shutdown().await;
}

#[tokio::test]
async fn server_shutdown_does_not_hang_on_stalled_client() {
    use tokio::io::AsyncWriteExt;

    let dir = TempDir::new().expect("tempdir");
    let server_cfg = ServerConfig {
        outbound_queue_capacity: 2,
        ..ServerConfig::default()
    };
    let (_storage, server) = build_server(&dir, StorageConfig::default(), server_cfg);
    let handle = server
        .bind_tcp("127.0.0.1:0".parse::<SocketAddr>().unwrap())
        .await
        .expect("bind");
    let addr = match handle.endpoint() {
        Endpoint::Tcp(a) => *a,
        _ => unreachable!(),
    };

    // Connect a client that blasts pings and never reads any replies.
    let mut stalled = tokio::net::TcpStream::connect(addr).await.expect("connect");
    let mut out = BytesMut::new();
    for id in 1..=64u64 {
        encode_frame_into(
            &Frame::new(FrameKind::Ping, id, Bytes::from(vec![0u8; 4096])),
            &mut out,
            DEFAULT_MAX_FRAME_BODY,
        )
        .unwrap();
    }
    let _ = stalled.write_all(&out).await;

    timeout(Duration::from_secs(2), handle.shutdown())
        .await
        .expect("server shutdown must not hang on stalled client");
    drop(stalled);
}

#[tokio::test]
async fn dropping_client_closes_server_connection_promptly() {
    let dir = TempDir::new().expect("tempdir");
    let (_storage, server) = build_server(&dir, StorageConfig::default(), ServerConfig::default());
    let handle = server
        .bind_tcp("127.0.0.1:0".parse::<SocketAddr>().unwrap())
        .await
        .expect("bind");

    let client = Client::connect(handle.endpoint()).await.expect("connect");
    client.ping().await.expect("ping");
    assert_eq!(handle.active_connections(), 1);

    drop(client);

    let closed = timeout(Duration::from_secs(2), async {
        while handle.active_connections() > 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert!(
        closed.is_ok(),
        "dropping all Client handles must tear down server connection promptly (active={})",
        handle.active_connections()
    );

    handle.shutdown().await;
}

#[tokio::test]
async fn binary_fetch_add_retry_with_key_replays_receipt() {
    let dir = TempDir::new().unwrap();
    let (storage, server) = build_server(&dir, StorageConfig::default(), ServerConfig::default());
    let handle = server
        .bind_tcp("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();

    let opts = membus::WriteOptions {
        idempotency_key: Some("bin-inc-key-1".to_owned()),
        role_epoch: None,
    };

    let c1 = Client::connect(handle.endpoint()).await.unwrap();
    let first = c1
        .atomic_kv_with_options(
            "bin_idem",
            b"counter",
            membus::AtomicKvOp::FetchAdd {
                amount: 1,
                max_cap: None,
            },
            Ack::Flush,
            opts.clone(),
        )
        .await
        .unwrap();
    assert!(first.swapped);
    assert_eq!(first.actual, None);
    assert_eq!(first.value.as_deref(), Some(&b"1"[..]));
    drop(c1);

    // Retry on a fresh connection with the same idempotency key: MUST replay receipt (counter stays 1!).
    let c2 = Client::connect(handle.endpoint()).await.unwrap();
    let replay = c2
        .atomic_kv_with_options(
            "bin_idem",
            b"counter",
            membus::AtomicKvOp::FetchAdd {
                amount: 1,
                max_cap: None,
            },
            Ack::Flush,
            opts,
        )
        .await
        .unwrap();
    assert_eq!(replay.version, first.version);
    assert_eq!(replay.actual, first.actual);
    assert_eq!(replay.value, first.value);
    assert_eq!(
        storage.get("bin_idem", b"counter").unwrap().unwrap().value,
        b"1"
    );

    handle.shutdown().await;
}

#[tokio::test]
async fn binary_call_reports_not_sent_vs_in_doubt() {
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    // 1. Server that accepts one TCP connection, reads the request frame, then drops without replying -> InDoubt!
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let drop_task = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 256];
        let _ = sock.read(&mut buf).await;
        drop(sock);
    });

    let client = Client::connect(&Endpoint::Tcp(addr)).await.unwrap();
    let outcome = client
        .call_outcome(Request::Put {
            namespace: "ns".to_owned(),
            key: b"k".to_vec(),
            value: b"v".to_vec(),
            ack: Ack::Flush,
            expected: ExpectedVersion::Any,
        })
        .await
        .unwrap();
    assert!(
        matches!(outcome, membus::CallOutcome::InDoubt),
        "expected InDoubt after post-send drop, got {outcome:?}"
    );
    drop_task.await.unwrap();

    // 2. Subsequent call on the now-closed client MUST report NotSent!
    let outcome2 = client
        .call_outcome(Request::Put {
            namespace: "ns".to_owned(),
            key: b"k".to_vec(),
            value: b"v".to_vec(),
            ack: Ack::Flush,
            expected: ExpectedVersion::Any,
        })
        .await
        .unwrap();
    assert!(
        matches!(outcome2, membus::CallOutcome::NotSent),
        "expected NotSent on closed client, got {outcome2:?}"
    );
}

#[tokio::test]
async fn binary_write_with_stale_role_epoch_is_fenced() {
    let dir = TempDir::new().unwrap();
    let (_storage, server) = build_server(&dir, StorageConfig::default(), ServerConfig::default());
    let handle = server
        .bind_tcp("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let client = Client::connect(handle.endpoint()).await.unwrap();

    // Default initial role_epoch is 1; supply stale role_epoch=0 (< 1) -> MUST be RoleFenced!
    let err = client
        .put_with_options(
            "fence_ns",
            b"k1",
            b"v1",
            Ack::Flush,
            ExpectedVersion::Any,
            membus::WriteOptions {
                idempotency_key: None,
                role_epoch: Some(0),
            },
        )
        .await
        .expect_err("stale role_epoch must be fenced");
    assert!(matches!(err, MembusError::RoleFenced { .. }), "{err:?}");

    // Matching role_epoch=1 succeeds!
    client
        .put_with_options(
            "fence_ns",
            b"k1",
            b"v1",
            Ack::Flush,
            ExpectedVersion::Any,
            membus::WriteOptions {
                idempotency_key: Some("ok-epoch-1".to_owned()),
                role_epoch: Some(1),
            },
        )
        .await
        .unwrap();

    handle.shutdown().await;
}

#[tokio::test]
async fn close_snapshot_bypasses_auth_after_principal_drop() {
    use membus::{AclGrant, AuthConfig, CallOutcome, Permission, Principal, TokenBinding};

    let dir = TempDir::new().unwrap();
    let auth = AuthConfig::enforced(vec![TokenBinding {
        token: "tok-snap-alpha".to_owned(),
        principal: Principal {
            id: "snap-user".to_owned(),
            grants: vec![AclGrant {
                namespace_pattern: "snap_ns".to_owned(),
                key_prefix: Vec::new(),
                permissions: vec![Permission::Read, Permission::Write],
            }],
        },
    }]);

    let (_storage, server) = build_server(&dir, StorageConfig::default(), ServerConfig::default());
    let handle = server
        .with_auth(auth)
        .bind_tcp("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();

    // Unauthenticated client sending CloseSnapshot receives NotFound (not Unauthorized).
    let unauthed = Client::connect(handle.endpoint()).await.unwrap();
    let outcome = unauthed
        .call_outcome(Request::CloseSnapshot { snapshot_id: 999 })
        .await
        .unwrap();
    assert!(
        matches!(
            outcome,
            CallOutcome::Reply(Response::Error(MembusError::NotFound(_)))
        ),
        "expected NotFound on unauthed CloseSnapshot, got {outcome:?}"
    );
    drop(unauthed);

    // Authenticated client opens a snapshot, loses auth on the connection, and STILL closes it cleanly!
    let client = Client::connect(handle.endpoint()).await.unwrap();
    client.authenticate("tok-snap-alpha").await.unwrap();
    let snap = client.open_snapshot().await.unwrap();
    let bad = client.authenticate("tok-invalid-drop").await;
    assert!(bad.is_err());
    snap.close()
        .await
        .expect("CloseSnapshot must succeed even after auth drop");

    handle.shutdown().await;
}

#[tokio::test]
async fn client_subscription_drains_buffered_events_before_latched_terminal_error_and_releases_counters(
) {
    use membus::{AclGrant, AuthConfig, Permission, Principal, TokenBinding};

    let dir = TempDir::new().unwrap();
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
    let auth = AuthConfig::enforced(vec![
        TokenBinding {
            token: "tok-sub-alpha".to_owned(),
            principal: Principal {
                id: "sub-user".to_owned(),
                grants: vec![AclGrant {
                    namespace_pattern: "sub_ns".to_owned(),
                    key_prefix: Vec::new(),
                    permissions: vec![Permission::Read, Permission::Write],
                }],
            },
        },
        TokenBinding {
            token: "tok-sub-beta".to_owned(),
            principal: Principal {
                id: "other-user".to_owned(),
                grants: vec![AclGrant {
                    namespace_pattern: "other_ns".to_owned(),
                    key_prefix: Vec::new(),
                    permissions: vec![Permission::Read],
                }],
            },
        },
    ]);

    let server = MembusServer::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        Arc::clone(&broker),
        ServerConfig::default(),
    )
    .with_auth(auth);
    let handle = server
        .bind_tcp("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();

    let client = Client::connect(handle.endpoint()).await.unwrap();
    client.authenticate("tok-sub-alpha").await.unwrap();
    let h0 = client.health_v2().await.unwrap();
    assert_eq!(h0.active_streams, 0);
    assert_eq!(broker.active_subscriptions(), 0);

    let mut sub = client
        .subscribe_each_change("sub_ns", b"", storage.epoch(), 0)
        .await
        .unwrap();
    let h1 = client.health_v2().await.unwrap();
    assert_eq!(h1.active_streams, 1);
    assert_eq!(broker.active_subscriptions(), 1);

    // Emit 2 events and let them buffer inside ClientSubscription's rx channel before reauth termination.
    client
        .put("sub_ns", b"k1", b"v1", Ack::Flush)
        .await
        .unwrap();
    client
        .put("sub_ns", b"k2", b"v2", Ack::Flush)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;

    // Re-authenticate as a different principal -> server sends typed Unauthorized StreamEnd.
    client.authenticate("tok-sub-beta").await.unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;

    // Client MUST drain both buffered events BEFORE surfacing the terminal Unauthorized error!
    let ev1 = sub
        .next_event()
        .await
        .expect("buffered event 1 must not be preempted by terminal error")
        .expect("event 1 present");
    let ev2 = sub
        .next_event()
        .await
        .expect("buffered event 2 must not be preempted by terminal error")
        .expect("event 2 present");
    assert_eq!(ev1.key, b"k1");
    assert_eq!(ev2.key, b"k2");

    let term1 = sub
        .next_event()
        .await
        .expect_err("reauth must produce typed Unauthorized terminal error");
    assert!(matches!(term1, MembusError::Unauthorized(_)), "{term1:?}");

    // Subsequent calls MUST repeat the latched terminal error (never return Ok(None)).
    let term2 = sub
        .next_event()
        .await
        .expect_err("latched terminal error must repeat instead of returning Ok(None)");
    assert!(matches!(term2, MembusError::Unauthorized(_)), "{term2:?}");

    // Both health_v2 active_streams and broker active_subscriptions must return to 0.
    let drained = timeout(Duration::from_secs(2), async {
        loop {
            let h = client.health_v2().await.unwrap();
            if h.active_streams == 0 && broker.active_subscriptions() == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await;
    assert!(drained.is_ok(), "stream counters must return to baseline 0");

    handle.shutdown().await;
}
