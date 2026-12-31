use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use membus::backup::{
    create_cold_backup, create_full_backup, export_incremental_delta, verify_delta_bundle,
    BACKUP_META_KEY_LAST_SEQ,
};
use membus::router::config::{parse_router_args, RouterCliCommand};
use membus::search::overlay::Tier0Overlay;
use membus::{
    Ack, AclGrant, AuthConfig, ExpectedVersion, MembusError, MembusServer, MutationOp,
    NoopPublisher, Permission, Principal, ReplicatedDelta, ReplicationStamp, RocksDbStorage,
    SearchDocument, SearchLogOp, SearchVisibility, ServerConfig, SignalBroker, SignalConfig,
    SignalRing, StorageConfig, StorageEngine, StorageTierConfig, TokenBinding,
};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

fn open_test_storage(dir: &TempDir) -> Arc<RocksDbStorage> {
    let cfg = StorageConfig {
        bg_sync_interval: None,
        ..Default::default()
    };
    Arc::new(RocksDbStorage::open(dir.path(), cfg, Arc::new(NoopPublisher)).expect("open storage"))
}

fn read_watermark(storage: &RocksDbStorage) -> Option<(u64, u64)> {
    let raw = storage.meta_get(BACKUP_META_KEY_LAST_SEQ).unwrap()?;
    assert_eq!(raw.len(), 16);
    let ep = u64::from_be_bytes(raw[0..8].try_into().unwrap());
    let seq = u64::from_be_bytes(raw[8..16].try_into().unwrap());
    Some((ep, seq))
}

async fn http_post_auth(
    addr: SocketAddr,
    path: &str,
    token: &str,
    body: &serde_json::Value,
) -> (u16, String) {
    let payload = serde_json::to_vec(body).unwrap();
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        payload.len()
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    stream.write_all(&payload).await.unwrap();
    stream.flush().await.unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let text = String::from_utf8(raw).unwrap();
    let (head, body_part) = text.split_once("\r\n\r\n").unwrap();
    let status: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    (status, body_part.to_owned())
}

#[tokio::test]
async fn replication_apply_requires_global_admin_not_key_write() {
    let dir = TempDir::new().unwrap();
    let storage = open_test_storage(&dir);
    let sig_cfg = SignalConfig::default();
    let ring = Arc::new(SignalRing::new(sig_cfg));
    let broker = Arc::new(SignalBroker::new(storage.clone(), ring, sig_cfg));
    let writer_secret = "writer-only-secret-token";
    let admin_secret = "global-admin-secret-token";
    let auth = AuthConfig::enforced(vec![
        TokenBinding {
            token: writer_secret.to_owned(),
            principal: Principal {
                id: "tenant-writer".to_owned(),
                grants: vec![AclGrant {
                    namespace_pattern: "tenant-a".to_owned(),
                    key_prefix: Vec::new(),
                    permissions: vec![Permission::Read, Permission::Write],
                }],
            },
        },
        TokenBinding {
            token: admin_secret.to_owned(),
            principal: Principal {
                id: "cluster-admin".to_owned(),
                grants: vec![AclGrant {
                    namespace_pattern: "*".to_owned(),
                    key_prefix: Vec::new(),
                    permissions: vec![Permission::Read, Permission::Write, Permission::Admin],
                }],
            },
        },
    ]);
    let handle = MembusServer::new(storage.clone(), broker, ServerConfig::default())
        .with_auth(auth)
        .bind_http("127.0.0.1:0".parse().unwrap())
        .await
        .expect("bind http");
    let addr = match handle.endpoint() {
        membus::Endpoint::Http(a) => *a,
        other => panic!("unexpected endpoint: {other:?}"),
    };

    let value = b"forged-or-replicated".to_vec();
    let hash: [u8; 32] = Sha256::digest(&value).into();
    let body = serde_json::json!({
        "delta": {
            "stamp": {
                "timestamp_ms": storage.hlc_now_ms().saturating_add(500),
                "origin_node_id": "remote-peer",
                "origin_seq": 1,
                "value_sha256": hash.to_vec(),
            },
            "namespace": "tenant-a",
            "key": b"k1".to_vec(),
            "op": { "Put": { "value": value } },
            "preserve_indexes": false,
            "indexes": null,
            "search_op": null,
        },
        "ack": "Fast",
    });

    let (status_writer, _resp_w) =
        http_post_auth(addr, "/v2/replication/apply", writer_secret, &body).await;
    assert_eq!(
        status_writer, 401,
        "tenant key-Write principal must be refused on /v2/replication/apply"
    );

    let (status_admin, _resp_a) =
        http_post_auth(addr, "/v2/replication/apply", admin_secret, &body).await;
    assert_eq!(
        status_admin, 200,
        "global Admin must succeed on /v2/replication/apply"
    );

    handle.shutdown().await;
}

#[test]
fn rejected_or_ceiling_replicated_delta_never_advances_hlc() {
    let dir = TempDir::new().unwrap();
    let storage = open_test_storage(&dir);

    let val1 = b"v1".to_vec();
    let h1: [u8; 32] = Sha256::digest(&val1).into();
    let before = storage.hlc_now_ms();

    // Near-u64::MAX timestamp must be refused before touching the HLC.
    let err = storage
        .apply_replicated_delta(
            "local-node",
            &ReplicatedDelta {
                stamp: ReplicationStamp {
                    timestamp_ms: u64::MAX - 10,
                    origin_node_id: "peer-a".to_owned(),
                    origin_seq: 1,
                    value_sha256: h1,
                },
                namespace: "ns".to_owned(),
                key: b"k".to_vec(),
                op: MutationOp::Put {
                    value: val1.clone(),
                },
                preserve_indexes: false,
                indexes: None,
                search_op: None,
                idempotency_receipt: None,
            },
            Ack::Fast,
        )
        .expect_err("near-u64::MAX timestamp must be rejected");
    assert!(matches!(err, MembusError::InvalidArgument(_)));
    assert!(storage.hlc_now_ms() < before.saturating_add(10_000));

    // A winning high timestamp commits and advances HLC cleanly.
    let winning_ts = storage.hlc_now_ms().saturating_add(5_000);
    let win = storage
        .apply_replicated_delta(
            "local-node",
            &ReplicatedDelta {
                stamp: ReplicationStamp {
                    timestamp_ms: winning_ts,
                    origin_node_id: "peer-z".to_owned(),
                    origin_seq: 1,
                    value_sha256: h1,
                },
                namespace: "ns".to_owned(),
                key: b"k".to_vec(),
                op: MutationOp::Put { value: val1 },
                preserve_indexes: false,
                indexes: None,
                search_op: None,
                idempotency_receipt: None,
            },
            Ack::Fast,
        )
        .unwrap();
    assert!(win.applied);
    assert!(storage.hlc_now_ms() >= winning_ts);
}

#[test]
fn non_contiguous_export_does_not_advance_backup_watermark() {
    let dir = TempDir::new().unwrap();
    let backup_dir = TempDir::new().unwrap();
    let storage = open_test_storage(&dir);

    let c1 = storage
        .put("ns", b"k1", b"v1", Ack::Flush, ExpectedVersion::Any)
        .unwrap();
    let ckpt = create_full_backup(storage.as_ref(), &backup_dir.path().join("full")).unwrap();
    assert_eq!(
        read_watermark(&storage),
        Some((storage.epoch(), ckpt.checkpoint_seq))
    );

    let c2 = storage
        .put("ns", b"k2", b"v2", Ack::Flush, ExpectedVersion::Any)
        .unwrap();
    let c3 = storage
        .put("ns", b"k3", b"v3", Ack::Flush, ExpectedVersion::Any)
        .unwrap();
    assert!(c3.seq > c2.seq && c2.seq > c1.seq);

    // Non-contiguous export starting at c2.seq (skipping (ckpt.checkpoint_seq, c2.seq]) must NOT advance watermark.
    let gap_path = backup_dir.path().join("gap.json");
    let gap_bundle = export_incremental_delta(storage.as_ref(), c2.seq, &gap_path).unwrap();
    assert_eq!(gap_bundle.from_seq, c2.seq);
    assert_eq!(gap_bundle.through_seq, c3.seq);
    verify_delta_bundle(&gap_path).unwrap();
    assert_eq!(
        read_watermark(&storage),
        Some((storage.epoch(), ckpt.checkpoint_seq)),
        "non-contiguous export must leave backup watermark unchanged"
    );

    // Contiguous export starting at ckpt.checkpoint_seq DOES advance watermark to c3.seq.
    let ok_path = backup_dir.path().join("contiguous.json");
    let ok_bundle =
        export_incremental_delta(storage.as_ref(), ckpt.checkpoint_seq, &ok_path).unwrap();
    assert_eq!(ok_bundle.through_seq, c3.seq);
    assert_eq!(read_watermark(&storage), Some((storage.epoch(), c3.seq)));
}

#[test]
fn tier0_overlay_committed_floor_blocks_late_resurrection() {
    let overlay = Tier0Overlay::new(1, 128);
    let doc = SearchDocument {
        namespace: "ns".to_owned(),
        doc_id: "records/d1".to_owned(),
        kind: "note".to_owned(),
        title: "hello".to_owned(),
        tags: vec![],
        body: "world".to_owned(),
        visibility: SearchVisibility::Public,
    };

    overlay.apply(5, 0, 1, &SearchLogOp::Index(doc.clone()));
    overlay.apply(
        10,
        0,
        1,
        &SearchLogOp::Delete {
            namespace: "ns".to_owned(),
            doc_id: "records/d1".to_owned(),
        },
    );
    overlay.prune_committed(10);
    assert!(overlay.is_empty());

    // A late out-of-order ingest of seq=5 (<= committed_floor 10) must be ignored.
    overlay.apply(5, 0, 1, &SearchLogOp::Index(doc.clone()));
    assert!(
        overlay.is_empty(),
        "late op at seq <= committed_floor must never resurrect deleted doc in overlay"
    );

    // Newer ops above committed_floor (seq=11) are still admitted normally.
    overlay.apply(11, 0, 1, &SearchLogOp::Index(doc));
    assert_eq!(overlay.len(), 1);
}

#[test]
fn cold_backup_reuses_verified_dir_when_watermark_was_not_yet_advanced() {
    let temp = TempDir::new().unwrap();
    let hot = temp.path().join("hot");
    let cold = temp.path().join("cold");
    let mut tiers = StorageTierConfig::new(&hot);
    tiers.cold_blob_root = Some(cold);
    let cfg = StorageConfig {
        bg_sync_interval: None,
        ..Default::default()
    };
    let storage =
        Arc::new(RocksDbStorage::open_tiered(tiers, cfg, Arc::new(NoopPublisher)).unwrap());
    storage
        .put("ns", b"k1", b"v1", Ack::Flush, ExpectedVersion::Any)
        .unwrap();

    // First cold backup succeeds and advances watermark.
    let m1 = create_cold_backup(storage.as_ref(), None, "snap-retry").unwrap();
    assert_eq!(
        read_watermark(&storage),
        Some((storage.epoch(), m1.checkpoint_seq))
    );

    // Calling again once watermark already covers checkpoint_seq still refuses duplicate name.
    assert!(create_cold_backup(storage.as_ref(), None, "snap-retry").is_err());

    // Simulate post-publish watermark hook failure by rolling watermark back below checkpoint_seq.
    let mut stale = [0u8; 16];
    stale[0..8].copy_from_slice(&storage.epoch().to_be_bytes());
    stale[8..16].copy_from_slice(&0u64.to_be_bytes());
    storage
        .meta_put(BACKUP_META_KEY_LAST_SEQ, &stale, true)
        .unwrap();

    // Retrying same name reuses verified published directory and advances watermark idempotently.
    let m2 = create_cold_backup(storage.as_ref(), None, "snap-retry").unwrap();
    assert_eq!(m2.checkpoint_seq, m1.checkpoint_seq);
    assert_eq!(
        read_watermark(&storage),
        Some((storage.epoch(), m1.checkpoint_seq))
    );
}

#[test]
fn router_cli_parses_previously_unreachable_validated_config_fields() {
    let cmd = parse_router_args([
        "--slot-a-url",
        "https://127.0.0.1:18421",
        "--slot-b-url",
        "https://127.0.0.1:18422",
        "--slot-a-tls-ca",
        "ca-a.pem",
        "--slot-b-tls-ca",
        "ca-b.pem",
        "--primary-timeout-ms",
        "9000",
        "--shadow-max-backoff-ms",
        "12000",
        "--max-body-bytes",
        "67108864",
        "--shutdown-drain-timeout-ms",
        "45000",
        "--slot-a-tls-server-name",
        "slot-a.internal",
        "--slot-b-tls-server-name",
        "slot-b.internal",
    ])
    .expect("parse router args");
    let RouterCliCommand::Run(cfg) = cmd else {
        panic!("expected Run command");
    };
    assert_eq!(cfg.primary_timeout_ms, 9000);
    assert_eq!(cfg.shadow.max_backoff_ms, 12_000);
    assert_eq!(cfg.max_body_bytes, 67_108_864);
    assert_eq!(cfg.shutdown_drain_timeout, Duration::from_millis(45_000));
    assert_eq!(
        cfg.slot_a.tls_server_name.as_deref(),
        Some("slot-a.internal")
    );
    assert_eq!(
        cfg.slot_b.tls_server_name.as_deref(),
        Some("slot-b.internal")
    );
}

#[test]
fn router_refuses_tls_options_on_http_slot_and_https_slot_without_ca() {
    let cases: &[&[&str]] = &[
        &[
            "--slot-a-url",
            "http://127.0.0.1:18421",
            "--slot-b-url",
            "http://127.0.0.1:18422",
            "--slot-a-tls-ca",
            "ca.pem",
        ],
        &[
            "--slot-a-url",
            "http://127.0.0.1:18421",
            "--slot-b-url",
            "http://127.0.0.1:18422",
            "--slot-a-tls-server-name",
            "slot-a.internal",
        ],
        &[
            "--slot-a-url",
            "http://127.0.0.1:18421",
            "--slot-b-url",
            "http://127.0.0.1:18422",
            "--slot-a-tls-cert",
            "c.pem",
            "--slot-a-tls-key",
            "k.pem",
        ],
        &[
            "--slot-a-url",
            "http://127.0.0.1:18421",
            "--slot-b-url",
            "http://127.0.0.1:18422",
            "--slot-b-tls-ca",
            "ca.pem",
        ],
    ];
    for args in cases {
        let err = parse_router_args(args.iter().copied()).unwrap_err();
        assert!(
            matches!(err, MembusError::InvalidArgument(ref m) if m.contains("http://")),
            "expected http:// TLS refusal for {args:?}, got {err:?}"
        );
    }

    let err = parse_router_args([
        "--slot-a-url",
        "https://127.0.0.1:18421",
        "--slot-b-url",
        "http://127.0.0.1:18422",
    ])
    .unwrap_err();
    assert!(
        matches!(err, MembusError::InvalidArgument(ref m) if m.contains("requires --slot-a-tls-ca")),
        "expected missing CA refusal for https:// slot, got {err:?}"
    );
}
