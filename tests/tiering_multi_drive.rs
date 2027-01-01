use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use membus::storage::CasReadSource;
use membus::{
    create_cold_backup, restore_clean_room, verify_backup_dir, Ack, ExpectedVersion, NoopPublisher,
    RocksDbStorage, StorageConfig, StorageEngine, StorageTierConfig,
};
use tempfile::TempDir;

fn cfg() -> StorageConfig {
    StorageConfig {
        bg_sync_interval: None,
        ..StorageConfig::default()
    }
}

fn object_path(root: &Path, digest: &[u8; 32]) -> PathBuf {
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    root.join("objects")
        .join(&hex[0..2])
        .join(&hex[2..4])
        .join(format!("{hex}.blob"))
}

#[test]
fn legacy_store_can_enable_and_disable_tiers_without_conversion() {
    let temp = TempDir::new().unwrap();
    let root = temp.path().join("hot");
    let legacy = RocksDbStorage::open(&root, cfg(), Arc::new(NoopPublisher)).unwrap();
    let commit = legacy
        .put(
            "ns",
            b"mutable",
            b"original",
            Ack::Flush,
            ExpectedVersion::Any,
        )
        .unwrap();
    let data = vec![42; 32 * 1024];
    let hash = legacy.put_cas_blob("ns", &data, Ack::Flush).unwrap();
    let epoch = legacy.epoch();
    drop(legacy);

    let tiers = StorageTierConfig::new(&root);
    assert!(tiers.cold_blob_root.is_none());
    assert!(tiers.os_cache_root.is_none());
    let db = RocksDbStorage::open_tiered(tiers, cfg(), Arc::new(NoopPublisher)).unwrap();
    assert!(db.storage_tiers().is_none());
    assert_eq!(db.epoch(), epoch);
    let record = db.get("ns", b"mutable").unwrap().unwrap();
    assert_eq!(record.value, b"original");
    assert_eq!(record.meta.version, commit.versions[0]);
    assert_eq!(db.get_cas_blob("ns", &hash).unwrap().unwrap(), data);
    assert!(db.place_cas_blob("ns", &hash).is_err());
    assert_eq!(
        db.get_cas_blob_with_source("ns", &hash).unwrap().unwrap().1,
        CasReadSource::Hot,
    );
    assert_eq!(db.os_cache_stats().admitted, 0);
    drop(db);

    let db = RocksDbStorage::open(&root, cfg(), Arc::new(NoopPublisher)).unwrap();
    assert_eq!(db.epoch(), epoch);
    assert_eq!(db.get_cas_blob("ns", &hash).unwrap().unwrap(), data);
}

#[test]
fn explicit_placement_retains_hot_wal_and_verified_namespace_fallback() {
    let temp = TempDir::new().unwrap();
    let hot = temp.path().join("hot");
    let cold = temp.path().join("cold");
    let mut tiers = StorageTierConfig::new(&hot);
    tiers.cold_blob_root = Some(cold.clone());
    let db = RocksDbStorage::open_tiered(tiers.clone(), cfg(), Arc::new(NoopPublisher)).unwrap();
    let payload = vec![0x19; 64 * 1024];
    db.put("ns", b"mutable", &payload, Ack::Flush, ExpectedVersion::Any)
        .unwrap();
    let hash = db.put_cas_blob("ns", &payload, Ack::Flush).unwrap();
    assert!(
        !cold.exists(),
        "ordinary BlobDB/WAL writes must not target the cold tier"
    );
    let wal = fs::read_dir(&hot)
        .unwrap()
        .any(|e| e.unwrap().path().extension().is_some_and(|s| s == "log"));
    assert!(wal);
    assert!(!db.place_cas_blob("other", &hash).unwrap());
    assert!(db.place_cas_blob("ns", &hash).unwrap());
    let path = object_path(&cold, &hash);
    assert_eq!(fs::read(&path).unwrap(), payload);
    let (restored, source) = db.get_cas_blob_with_source("ns", &hash).unwrap().unwrap();
    assert_eq!(restored, payload);
    assert_eq!(source, CasReadSource::Cold);
    assert_eq!(db.tier_read_stats().cold_hits, 1);
    assert!(db.get_cas_blob("other", &hash).unwrap().is_none());
    assert_eq!(fs::read_dir(&cold).unwrap().count(), 1);
    drop(db);

    // Corrupt the secondary before reopen. The persisted membership remains
    // scoped to the namespace and verified primary is an authoritative fallback.
    fs::write(&path, vec![0x20; payload.len()]).unwrap();
    let db = RocksDbStorage::open_tiered(tiers.clone(), cfg(), Arc::new(NoopPublisher)).unwrap();
    let (restored, source) = db.get_cas_blob_with_source("ns", &hash).unwrap().unwrap();
    assert_eq!(restored, payload);
    assert_eq!(source, CasReadSource::HotFallback);
    assert_eq!(db.tier_read_stats().cold_failures, 1);
    assert_eq!(db.tier_read_stats().hot_fallbacks, 1);
    assert!(db.place_cas_blob("ns", &hash).is_err());
    fs::remove_file(&path).unwrap();
    assert_eq!(db.get_cas_blob("ns", &hash).unwrap().unwrap(), payload);
    assert!(db.place_cas_blob("ns", &hash).unwrap());
    drop(db);
    let old = RocksDbStorage::open(&hot, cfg(), Arc::new(NoopPublisher)).unwrap();
    assert_eq!(old.get_cas_blob("ns", &hash).unwrap().unwrap(), payload);
    assert_eq!(old.get("ns", b"mutable").unwrap().unwrap().value, payload);
}

#[test]
fn failed_placement_before_manifest_keeps_primary_available() {
    let temp = TempDir::new().unwrap();
    let hot = temp.path().join("hot");
    let cold = temp.path().join("cold");
    let mut tiers = StorageTierConfig::new(&hot);
    tiers.cold_blob_root = Some(cold.clone());
    let db = RocksDbStorage::open_tiered(tiers.clone(), cfg(), Arc::new(NoopPublisher)).unwrap();
    let payload = b"immutable";
    let hash = db.put_cas_blob("ns", payload, Ack::Flush).unwrap();
    let path = object_path(&cold, &hash);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, b"wrong").unwrap();
    assert!(db.place_cas_blob("ns", &hash).is_err());
    drop(db);
    let db = RocksDbStorage::open_tiered(tiers, cfg(), Arc::new(NoopPublisher)).unwrap();
    assert_eq!(db.get_cas_blob("ns", &hash).unwrap().unwrap(), payload);
    fs::remove_file(&path).unwrap();
    assert!(db.place_cas_blob("ns", &hash).unwrap());
}

#[test]
fn cache_root_is_never_created_by_engine_and_unknown_pressure_denies_access() {
    let temp = TempDir::new().unwrap();
    let hot = temp.path().join("hot");
    let os = temp.path().join("cache");
    let mut tiers = StorageTierConfig::new(&hot);
    tiers.os_cache_root = Some(os.clone());
    let db = RocksDbStorage::open_tiered(tiers.clone(), cfg(), Arc::new(NoopPublisher)).unwrap();
    let digest = db.put_cas_blob("ns", b"read-mostly", Ack::Flush).unwrap();
    db.put("ns", b"wal", b"hot", Ack::Flush, ExpectedVersion::Any)
        .unwrap();
    assert!(db.place_cas_blob("ns", &digest).unwrap());
    assert!(!os.exists());
    assert_eq!(
        db.get_cas_blob("ns", &digest).unwrap().unwrap(),
        b"read-mostly"
    );
    assert_eq!(db.os_cache_stats().admitted, 0);
    assert_eq!(db.os_cache_stats().busy_or_stale, 1);
    db.observe_os_cache_pressure(10.0, 0.0);
    assert_eq!(
        db.get_cas_blob("ns", &digest).unwrap().unwrap(),
        b"read-mostly"
    );
    assert_eq!(db.os_cache_stats().busy_or_stale, 2);
    assert!(!os.exists());
    drop(db);
    tiers.max_iops = 21;
    assert!(RocksDbStorage::open_tiered(tiers, cfg(), Arc::new(NoopPublisher)).is_err());
    let mut overlap = StorageTierConfig::new(&hot);
    overlap.os_cache_root = Some(hot);
    assert!(RocksDbStorage::open_tiered(overlap, cfg(), Arc::new(NoopPublisher)).is_err());
}

#[test]
fn cold_historical_checkpoint_is_verified_and_restorable_without_tiers() {
    let temp = TempDir::new().unwrap();
    let hot = temp.path().join("hot");
    let cold = temp.path().join("cold");
    let mut tiers = StorageTierConfig::new(&hot);
    tiers.cold_blob_root = Some(cold.clone());
    let db = RocksDbStorage::open_tiered(tiers, cfg(), Arc::new(NoopPublisher)).unwrap();
    let data = vec![0x71; 64 * 1024];
    let hash = db.put_cas_blob("ns", &data, Ack::Flush).unwrap();
    db.put("ns", b"large", &data, Ack::Flush, ExpectedVersion::Any)
        .unwrap();
    assert!(db.place_cas_blob("ns", &hash).unwrap());
    db.compact_all().unwrap();
    let manifest = create_cold_backup(&db, None, "historic").unwrap();
    let backup = cold.join("checkpoints").join("historic");
    assert_eq!(verify_backup_dir(&backup).unwrap(), manifest);
    assert!(manifest.files.iter().any(|f| f.rel_path.ends_with(".blob")));
    assert!(create_cold_backup(&db, None, "historic").is_err());
    assert!(create_cold_backup(&db, None, "../escape").is_err());

    // Restore to a different hot store without relying on the cold replica.
    let target = temp.path().join("restored");
    restore_clean_room(&backup, &[], &target).unwrap();
    let restored = RocksDbStorage::open(&target, cfg(), Arc::new(NoopPublisher)).unwrap();
    assert_eq!(restored.get_cas_blob("ns", &hash).unwrap().unwrap(), data);
    assert_eq!(restored.get("ns", b"large").unwrap().unwrap().value, data);

    // Tamper a checkpoint file and require the backup verifier to reject it.
    let segment = manifest
        .files
        .iter()
        .find(|f| f.rel_path.ends_with(".blob"))
        .unwrap();
    let file = backup.join("checkpoint").join(&segment.rel_path);
    // Never mutate a possibly hard-linked live segment in this test; unlink
    // only the checkpoint name, then write a separate corrupt replacement.
    fs::remove_file(&file).unwrap();
    fs::write(&file, b"not the segment").unwrap();
    assert!(verify_backup_dir(&backup).is_err());
    assert_eq!(db.get_cas_blob("ns", &hash).unwrap().unwrap(), data);
}

#[cfg(not(windows))]
#[test]
fn os_cache_root_is_refused_where_os_cache_sampling_is_unavailable() {
    use membus::cli::parse_args;
    let root = TempDir::new().unwrap();
    let hot = root.path().join("hot");
    let os = root.path().join("os");
    let err = parse_args([
        "serve",
        "--data-dir",
        hot.to_str().unwrap(),
        "--http-listen",
        "127.0.0.1:0",
        "--os-cache-root",
        os.to_str().unwrap(),
    ])
    .expect_err("os cache root needs Windows sampling");
    assert!(err.to_string().contains("requires Windows"), "{err}");
}

#[cfg(windows)]
#[test]
fn serve_configuration_is_explicit_and_guard_limits_are_validated() {
    use membus::cli::{parse_args, Command};
    let root = TempDir::new().unwrap();
    let hot = root.path().join("hot");
    let cold = root.path().join("cold");
    let os = root.path().join("os");
    let hot_s = hot.to_str().unwrap();
    let cold_s = cold.to_str().unwrap();
    let os_s = os.to_str().unwrap();
    let args = ["serve", "--data-dir", hot_s, "--http-listen", "127.0.0.1:0"];
    let Command::Serve(plain) = parse_args(args).unwrap() else {
        panic!("serve")
    };
    assert!(plain.storage_tiers.is_none());
    let configured = [
        args.as_slice(),
        &["--cold-blob-root", cold_s, "--os-cache-root", os_s],
    ]
    .concat();
    let Command::Serve(serve) = parse_args(configured).unwrap() else {
        panic!("serve")
    };
    let tiers = serve.storage_tiers.unwrap();
    assert_eq!(tiers.hot_wal_root, hot);
    assert_eq!(tiers.cold_blob_root, Some(cold));
    assert_eq!(tiers.os_cache_root, Some(os.clone()));
    assert_eq!(
        (
            tiers.max_iops,
            tiers.max_inflight,
            tiers.disk_busy_cutoff_pct
        ),
        (20, 1, 10)
    );
    assert!(parse_args(
        [
            args.as_slice(),
            &["--os-cache-root", os_s, "--os-max-iops", "21"]
        ]
        .concat()
    )
    .is_err());
}

#[tokio::test]
async fn isolated_http_placement_and_checkpoint_require_admin() {
    use bytes::Bytes;
    use http_body_util::{BodyExt, Full};
    use hyper::{Method, Request, StatusCode};
    use hyper_util::rt::TokioIo;
    use membus::{
        AclGrant, AuthConfig, Endpoint, MembusServer, Permission, Principal, ServerConfig,
        SignalBroker, SignalConfig, SignalPublisher, SignalRing, TokenBinding,
    };
    use std::net::SocketAddr;

    async fn request(
        addr: SocketAddr,
        method: Method,
        path: &str,
        bearer: &str,
        body: &str,
    ) -> (StatusCode, Bytes) {
        let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let response = sender
            .send_request(
                Request::builder()
                    .method(method)
                    .uri(path)
                    .header("host", addr.to_string())
                    .header("authorization", format!("Bearer {bearer}"))
                    .header("content-type", "application/json")
                    .body(Full::new(Bytes::copy_from_slice(body.as_bytes())))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        (
            status,
            response.into_body().collect().await.unwrap().to_bytes(),
        )
    }

    let temp = TempDir::new().unwrap();
    let cold = temp.path().join("cold");
    let mut tiers = StorageTierConfig::new(temp.path().join("hot"));
    tiers.cold_blob_root = Some(cold.clone());
    let signals = SignalConfig::default();
    let ring = Arc::new(SignalRing::new(signals));
    let db = Arc::new(
        RocksDbStorage::open_tiered(tiers, cfg(), Arc::clone(&ring) as Arc<dyn SignalPublisher>)
            .unwrap(),
    );
    let broker = Arc::new(SignalBroker::new(
        Arc::clone(&db) as Arc<dyn StorageEngine>,
        ring,
        signals,
    ));
    let auth = AuthConfig::enforced(vec![
        TokenBinding {
            token: "fixture-reader".to_owned(),
            principal: Principal {
                id: "reader".to_owned(),
                grants: vec![AclGrant {
                    namespace_pattern: "ns".into(),
                    key_prefix: Vec::new(),
                    permissions: vec![Permission::Read, Permission::Write],
                }],
            },
        },
        TokenBinding {
            token: "fixture-administrator".to_owned(),
            principal: Principal {
                id: "admin".to_owned(),
                grants: vec![AclGrant {
                    namespace_pattern: "*".into(),
                    key_prefix: Vec::new(),
                    permissions: vec![Permission::Read, Permission::Write, Permission::Admin],
                }],
            },
        },
    ]);
    let server = MembusServer::new(
        Arc::clone(&db) as Arc<dyn StorageEngine>,
        broker,
        ServerConfig::default(),
    )
    .with_auth(auth);
    let handle = server
        .bind_http("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let Endpoint::Http(addr) = *handle.endpoint() else {
        panic!("HTTP endpoint")
    };
    let data = b"verified cold blob";
    let digest = db.put_cas_blob("ns", data, Ack::Flush).unwrap();
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    let place = format!("/v2/blobs/ns/{hex}/place-cold");
    let (status, _) = request(addr, Method::POST, &place, "fixture-reader", "").await;
    assert!(status.is_client_error());
    assert!(!cold.exists());
    let (status, _) = request(addr, Method::POST, &place, "fixture-administrator", "").await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, body) = request(
        addr,
        Method::GET,
        &format!("/v2/blobs/ns/{hex}"),
        "fixture-reader",
        "",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body.as_ref(), data);
    let (status, _) = request(
        addr,
        Method::POST,
        "/v2/checkpoint/cold",
        "fixture-reader",
        r#"{"name":"history"}"#,
    )
    .await;
    assert!(status.is_client_error());
    let (status, body) = request(
        addr,
        Method::POST,
        "/v2/checkpoint/cold",
        "fixture-administrator",
        r#"{"name":"history"}"#,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    assert!(verify_backup_dir(&cold.join("checkpoints").join("history")).is_ok());
    handle.shutdown().await;
}

const CRASH_PAYLOAD: &[u8] = b"durable placement recovery fixture";

#[test]
fn placement_crash_worker() {
    let Ok(root) = std::env::var("MEMBUS_TIER_CRASH_FIXTURE") else {
        return;
    };
    let phase = std::env::var("MEMBUS_TIER_CRASH_PHASE").unwrap();
    let root = PathBuf::from(root);
    let cold = root.join("cold");
    let mut tiers = StorageTierConfig::new(root.join("hot"));
    tiers.cold_blob_root = Some(cold.clone());
    let db = RocksDbStorage::open_tiered(tiers, cfg(), Arc::new(NoopPublisher)).unwrap();
    let digest = db.put_cas_blob("ns", CRASH_PAYLOAD, Ack::Flush).unwrap();
    let path = object_path(&cold, &digest);
    match phase.as_str() {
        "before-file-sync" => {
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            // Simulate the incomplete destination-local candidate left before
            // sync/rename. There is deliberately no placement marker.
            fs::write(path.with_extension("staging.interrupted"), b"partial").unwrap();
        }
        "after-file-sync" => {
            use std::io::Write;
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            let stage = path.with_extension("staging.interrupted");
            let mut file = fs::File::create(&stage).unwrap();
            file.write_all(CRASH_PAYLOAD).unwrap();
            file.sync_all().unwrap();
            drop(file);
            fs::rename(stage, &path).unwrap();
            // A complete orphan exists, but the hot manifest has not been CASed.
        }
        "after-manifest-cas" => assert!(db.place_cas_blob("ns", &digest).unwrap()),
        "after-replica-eviction" => {
            assert!(db.place_cas_blob("ns", &digest).unwrap());
            fs::remove_file(path).unwrap();
        }
        _ => panic!("unknown phase"),
    }
    // Abrupt exit: do not run RocksDbStorage::drop or its keydir seal.
    std::process::exit(73);
}

#[test]
fn interrupted_placement_reopens_at_every_publication_boundary() {
    use sha2::{Digest, Sha256};
    use std::process::Command;
    for phase in [
        "before-file-sync",
        "after-file-sync",
        "after-manifest-cas",
        "after-replica-eviction",
    ] {
        let root = TempDir::new().unwrap();
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args([
                "--exact",
                "tiering_multi_drive::placement_crash_worker",
                "--nocapture",
            ])
            .env("MEMBUS_TIER_CRASH_FIXTURE", root.path())
            .env("MEMBUS_TIER_CRASH_PHASE", phase);
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            command.creation_flags(0x0800_0000);
        }
        assert_eq!(command.status().unwrap().code(), Some(73), "{phase}");
        let cold = root.path().join("cold");
        let mut tiers = StorageTierConfig::new(root.path().join("hot"));
        tiers.cold_blob_root = Some(cold);
        let db = RocksDbStorage::open_tiered(tiers, cfg(), Arc::new(NoopPublisher)).unwrap();
        let digest: [u8; 32] = Sha256::digest(CRASH_PAYLOAD).into();
        assert_eq!(
            db.get_cas_blob("ns", &digest).unwrap().unwrap(),
            CRASH_PAYLOAD,
            "{phase}"
        );
        let stats = db.tier_read_stats();
        match phase {
            "after-manifest-cas" => assert_eq!(stats.cold_hits, 1),
            "after-replica-eviction" => assert_eq!(stats.hot_fallbacks, 1),
            _ => assert_eq!(stats.cold_hits + stats.hot_fallbacks, 0),
        }
        assert!(
            db.place_cas_blob("ns", &digest).unwrap(),
            "retry after {phase}"
        );
    }
}

#[test]
fn reclaimed_blob_is_absent_despite_cold_file_and_legacy_orphan_marker() {
    use membus::reclamation::{ReclamationRestore, ReclamationRoots};
    use sha2::{Digest, Sha256};

    let root = TempDir::new().unwrap();
    let hot = root.path().join("hot");
    let cold = root.path().join("cold");
    let restore_dir = root.path().join("restore");
    let backup_dir = root.path().join("backup");

    let payload = b"tier-placement-cas-liveness-payload-bytes";
    let digest: [u8; 32] = Sha256::digest(payload).into();

    // 1. Store identical blob in ns_a and ns_b and place both onto cold tier.
    {
        let mut tiers = StorageTierConfig::new(hot.clone());
        tiers.cold_blob_root = Some(cold.clone());
        let db = RocksDbStorage::open_tiered(tiers, cfg(), Arc::new(NoopPublisher)).unwrap();
        db.put_cas_blob("ns_a", payload, Ack::Flush).unwrap();
        db.put_cas_blob("ns_b", payload, Ack::Flush).unwrap();
        assert!(db.place_cas_blob("ns_a", &digest).unwrap());
        assert!(db.place_cas_blob("ns_b", &digest).unwrap());
        membus::create_full_backup(&db, &backup_dir).unwrap();
    }

    // 2. Clean-room restore and reclaim ns_a (with tiers disabled on ReclamationRestore!).
    let mut rec = ReclamationRestore::restore(
        &backup_dir,
        &restore_dir,
        "ns_a",
        std::time::Duration::from_millis(5),
        std::collections::BTreeSet::new(),
    )
    .unwrap();
    let roots = ReclamationRoots::default();
    assert_eq!(
        rec.mark(&[digest], &roots, |_, _, _| Ok(vec![])).unwrap(),
        1
    );
    std::thread::sleep(std::time::Duration::from_millis(15));
    assert_eq!(rec.remark(&roots, |_, _, _| Ok(vec![])).unwrap(), 1);
    assert_eq!(rec.sweep(&roots).unwrap(), 1);
    drop(rec);

    // 3. Reopen restored DB with cold tier enabled:
    //    - ns_a MUST return None (even though the cold file still exists for ns_b!)
    //    - ns_b MUST still read cleanly from cold tier!
    //    - place_cas_blob on reclaimed ns_a MUST return Ok(false)!
    let mut tiers = StorageTierConfig::new(restore_dir.clone());
    tiers.cold_blob_root = Some(cold);
    let db = RocksDbStorage::open_tiered(tiers, cfg(), Arc::new(NoopPublisher)).unwrap();
    assert!(db.get_cas_blob("ns_a", &digest).unwrap().is_none());
    assert!(!db.has_cas_blob("ns_a", &digest).unwrap());
    assert!(!db.place_cas_blob("ns_a", &digest).unwrap());

    // Even if a legacy orphan CF_META placement marker exists for ns_a, reads MUST return None!
    let mut legacy_key = b"tier:cas:v1:".to_vec();
    legacy_key.extend_from_slice(&(4u32).to_be_bytes());
    legacy_key.extend_from_slice(b"ns_a");
    legacy_key.extend_from_slice(&digest);
    db.meta_put(&legacy_key, &(payload.len() as u64).to_be_bytes(), true)
        .unwrap();
    assert!(db.get_cas_blob("ns_a", &digest).unwrap().is_none());
    assert!(!db.place_cas_blob("ns_a", &digest).unwrap());

    // ns_b still owns the digest and reads cleanly from the cold tier.
    assert_eq!(db.get_cas_blob("ns_b", &digest).unwrap().unwrap(), payload);
    assert!(db.tier_read_stats().cold_hits >= 1);
}
