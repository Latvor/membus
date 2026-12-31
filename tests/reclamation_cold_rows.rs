//! CAS reclamation must hydrate and SHA-256-verify cold-tiered rows or fail closed.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use membus::reclamation::{CasDigest, ReclamationRestore, ReclamationRoots};
use membus::{
    create_full_backup, Ack, ColdRef, ColdStore, ExpectedVersion, FileColdStore, MembusError,
    NoopPublisher, RocksDbStorage, StorageConfig, StorageEngine,
};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

fn extract_digests(_ns: &str, _key: &[u8], value: &[u8]) -> Result<Vec<CasDigest>, MembusError> {
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(value) else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    if let Some(hex) = val.get("cas_ref").and_then(|v| v.as_str()) {
        if hex.len() == 64 {
            let mut dig = [0u8; 32];
            for i in 0..32 {
                dig[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap();
            }
            out.push(dig);
        }
    }
    Ok(out)
}

fn hex_of(d: &[u8; 32]) -> String {
    d.iter().map(|b| format!("{b:02x}")).collect()
}

fn setup_cold_backup(
    dir: &TempDir,
) -> (
    std::path::PathBuf,
    Arc<FileColdStore>,
    CasDigest,
    CasDigest,
    [u8; 32],
) {
    let src_dir = dir.path().join("src");
    let cold_dir = dir.path().join("cold");
    let backup_dir = dir.path().join("backup");

    let storage = RocksDbStorage::open(
        &src_dir,
        StorageConfig {
            bg_sync_interval: None,
            ..Default::default()
        },
        Arc::new(NoopPublisher),
    )
    .unwrap();
    let cold = Arc::new(FileColdStore::open(&cold_dir).unwrap());

    let kept_digest = storage
        .put_cas_blob("ns", b"referenced-only-from-cold-row", Ack::Flush)
        .unwrap();
    let dead_digest = storage
        .put_cas_blob("ns", b"truly-unreferenced-blob", Ack::Flush)
        .unwrap();

    // Write a logical JSON record referencing kept_digest, then tier-swap it to cold.
    let logical_body = serde_json::to_vec(&serde_json::json!({
        "cas_ref": hex_of(&kept_digest)
    }))
    .unwrap();
    let cold_sha: [u8; 32] = Sha256::digest(&logical_body).into();
    let tier_uri = cold.put_object(&cold_sha, &logical_body).unwrap();
    let put_res = storage
        .put(
            "ns",
            b"rec/cold",
            &logical_body,
            Ack::Flush,
            ExpectedVersion::Any,
        )
        .unwrap();
    let cref = ColdRef {
        cold_sha256: cold_sha,
        tier_uri,
        original_bytes: logical_body.len() as u64,
        archived_at_ms: 1_700_000_000_000,
        lineage_seq: put_res.seq,
    };
    let cref_bytes = serde_json::to_vec(&cref).unwrap();
    storage
        .tier_swap_record(
            "ns",
            b"rec/cold",
            &cref_bytes,
            true,
            cold_sha,
            Ack::Flush,
            ExpectedVersion::Version(put_res.seq),
        )
        .unwrap();

    create_full_backup(&storage, &backup_dir).unwrap();
    (backup_dir, cold, kept_digest, dead_digest, cold_sha)
}

#[test]
fn cold_only_reference_is_not_swept_with_cold_store() {
    let dir = TempDir::new().unwrap();
    let (backup_dir, cold, kept_digest, dead_digest, _) = setup_cold_backup(&dir);

    let mut restore = ReclamationRestore::restore(
        &backup_dir,
        &dir.path().join("restore-ok"),
        "ns",
        Duration::from_millis(5),
        BTreeSet::new(),
    )
    .unwrap()
    .with_cold_store(cold);

    let roots = ReclamationRoots::default();
    let marked = restore
        .mark(&[kept_digest, dead_digest], &roots, extract_digests)
        .unwrap();
    assert_eq!(marked, 1, "only dead_digest should be unreachable");

    thread::sleep(Duration::from_millis(10));
    let remarked = restore.remark(&roots, extract_digests).unwrap();
    assert_eq!(remarked, 1);

    let swept = restore.sweep(&roots).unwrap();
    assert_eq!(swept, 1);
    assert!(
        restore.storage().has_cas_blob("ns", &kept_digest).unwrap(),
        "CAS blob referenced only from cold-archived row must survive sweep"
    );
    assert!(
        !restore.storage().has_cas_blob("ns", &dead_digest).unwrap(),
        "unreferenced CAS blob must be swept"
    );
}

#[test]
fn cold_row_without_cold_store_fails_closed() {
    let dir = TempDir::new().unwrap();
    let (backup_dir, _cold, kept_digest, dead_digest, _) = setup_cold_backup(&dir);

    let mut restore = ReclamationRestore::restore(
        &backup_dir,
        &dir.path().join("restore-no-cold"),
        "ns",
        Duration::from_millis(5),
        BTreeSet::new(),
    )
    .unwrap();

    let err = restore
        .mark(
            &[kept_digest, dead_digest],
            &ReclamationRoots::default(),
            extract_digests,
        )
        .unwrap_err();
    assert!(
        matches!(err, MembusError::InvalidArgument(ref msg) if msg.contains("cold store")),
        "{err:?}"
    );
}

#[test]
fn missing_or_corrupt_cold_object_fails_closed() {
    let dir = TempDir::new().unwrap();
    let (backup_dir, cold, kept_digest, dead_digest, cold_sha) = setup_cold_backup(&dir);

    // 1. Corrupt cold object bytes -> Corruption.
    let obj_path = cold.object_path(&cold_sha);
    std::fs::write(&obj_path, b"corrupted-bytes").unwrap();
    let mut restore_corrupt = ReclamationRestore::restore(
        &backup_dir,
        &dir.path().join("restore-corrupt"),
        "ns",
        Duration::from_millis(5),
        BTreeSet::new(),
    )
    .unwrap()
    .with_cold_store(Arc::clone(&cold) as Arc<dyn ColdStore>);
    let err = restore_corrupt
        .mark(
            &[kept_digest, dead_digest],
            &ReclamationRoots::default(),
            extract_digests,
        )
        .unwrap_err();
    assert!(matches!(err, MembusError::Corruption(_)), "{err:?}");

    // 2. Missing cold object -> Corruption.
    std::fs::remove_file(&obj_path).unwrap();
    let mut restore_missing = ReclamationRestore::restore(
        &backup_dir,
        &dir.path().join("restore-missing"),
        "ns",
        Duration::from_millis(5),
        BTreeSet::new(),
    )
    .unwrap()
    .with_cold_store(cold as Arc<dyn ColdStore>);
    let err = restore_missing
        .mark(
            &[kept_digest, dead_digest],
            &ReclamationRoots::default(),
            extract_digests,
        )
        .unwrap_err();
    assert!(matches!(err, MembusError::Corruption(_)), "{err:?}");
}
