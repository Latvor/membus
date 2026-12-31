use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::ops::Bound;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use rocksdb::{IteratorMode, Options, DB, DEFAULT_COLUMN_FAMILY_NAME};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use tantivy::directory::MmapDirectory;
use tantivy::query::RangeQuery;
use tantivy::Index;

use crate::search::tantivy_engine::{
    commit_stamped, parse_search_commit_stamp, persist_search_index_id, read_search_index_id,
    SEARCH_INDEX_ID_META_KEY,
};
use crate::search::{SearchConfig, SearchEngine};
use crate::storage::codec::RECORD_FLAG_COLD_REF;
use crate::storage::rocksdb_kv::{generate_unique_epoch, rotate_restored_incarnation};
use crate::storage::{
    MetaCasGuard, NoopPublisher, RocksDbStorage, StorageConfig, StorageEngine, ALL_COLUMN_FAMILIES,
    CF_BLOB, CF_KV, CF_LEASE, CF_LOG, CF_META,
};
use crate::types::{
    now_unix_ms, Ack, ColdRef, ExpectedVersion, IndexedMutation, LogDeltaEntry, MembusError,
    MutationOp, ReplicatedDelta, WriteMutation,
};

/// `CF_META` watermark key storing `(db_epoch_be8 || last_backed_up_seq_be8)`.
pub const BACKUP_META_KEY_LAST_SEQ: &[u8] = b"backup:last_seq";

/// Canonical manifest & delta bundle format version.
pub const BACKUP_FORMAT_VERSION: u32 = 1;

const DELTA_SCAN_PAGE_LIMIT: usize = 512;
const META_KEY_SEARCH_CHECKPOINT: &[u8] = b"search:checkpoint";

static BACKUP_TMP_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Checksum record for one file inside a RocksDB checkpoint or Tantivy search backup directory.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileChecksum {
    pub rel_path: String,
    pub size_bytes: u64,
    pub sha256_hex: String,
}

/// Logical entry counts recorded from the checkpoint at backup time.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupCounts {
    pub kv_entries: u64,
    pub log_entries: u64,
    pub blob_entries: u64,
    pub meta_entries: u64,
    pub lease_entries: u64,
}

/// Canonical manifest written beside every zero-downtime RocksDB checkpoint (+ optional Tantivy `search/`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupManifest {
    pub format_version: u32,
    pub db_epoch: u64,
    pub checkpoint_seq: u64,
    pub created_at_ms: u64,
    pub files: Vec<FileChecksum>,
    #[serde(default)]
    pub search_files: Vec<FileChecksum>,
    pub logical_counts: BackupCounts,
}

/// Tamper-evident incremental delta archive exported from `CF_LOG`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeltaBundle {
    pub format_version: u32,
    pub db_epoch: u64,
    pub from_seq: u64,
    pub through_seq: u64,
    pub created_at_ms: u64,
    pub entries: Vec<LogDeltaEntry>,
    pub bundle_sha256_hex: String,
}

/// Verification and replay summary produced by [`restore_clean_room`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreReport {
    /// Fresh `db_epoch` incarnation minted for the restored database.
    pub db_epoch: u64,
    /// Original `db_epoch` recorded in the source backup manifest.
    #[serde(default)]
    pub origin_epoch: u64,
    pub checkpoint_seq: u64,
    pub restored_seq: u64,
    pub files_verified: usize,
    pub deltas_replayed: usize,
    pub search_committed_seq: u64,
    /// True when the restored search directory had a missing or mismatched commit stamp
    /// and documents above the restored `search:checkpoint` were reconciled.
    #[serde(default)]
    pub search_index_reconciled: bool,
}

/// Create a zero-downtime online full backup inside `dest_dir`:
/// - `dest_dir/checkpoint/` holds the RocksDB `Checkpoint`
/// - `dest_dir/search/` holds the persisted Tantivy search index (if present beside the DB)
/// - `dest_dir/manifest.json` holds `db_epoch`, `checkpoint_seq`, per-file SHA-256 digests,
///   and exact logical CF counts.
///
/// Updates `backup:last_seq` in `CF_META` so safe log-trimming preserves unbacked log entries.
pub fn create_full_backup(
    storage: &dyn StorageEngine,
    dest_dir: &Path,
) -> Result<BackupManifest, MembusError> {
    create_full_backup_with_search(storage, None, dest_dir)
}

/// Create a zero-downtime online full backup, flushing an active [`SearchEngine`] first if provided
/// so `dest_dir/search/` and `CF_META["search:checkpoint"]` are mutually consistent.
pub fn create_full_backup_with_search(
    storage: &dyn StorageEngine,
    search: Option<&SearchEngine>,
    dest_dir: &Path,
) -> Result<BackupManifest, MembusError> {
    let manifest = capture_full_backup(storage, search, dest_dir)?;
    update_backup_watermark(storage, manifest.db_epoch, manifest.checkpoint_seq)?;
    Ok(manifest)
}

/// Publish a self-contained, verified historical backup to the configured
/// secondary tier. Staging stays on that volume, the existing hot database
/// and independently retained historical backups are never removed.
pub fn create_cold_backup(
    storage: &dyn StorageEngine,
    search: Option<&SearchEngine>,
    name: &str,
) -> Result<BackupManifest, MembusError> {
    create_cold_backup_with_watermark_hook(storage, search, name, |storage, epoch, seq| {
        update_backup_watermark(storage, epoch, seq)
    })
}

/// Publish a self-contained cold backup and invoke `advance_watermark` only after
/// the staged directory is durably published and verified, allowing callers to
/// fence only the short metadata watermark update rather than the entire copy.
pub(crate) fn create_cold_backup_with_watermark_hook<F>(
    storage: &dyn StorageEngine,
    search: Option<&SearchEngine>,
    name: &str,
    advance_watermark: F,
) -> Result<BackupManifest, MembusError>
where
    F: FnOnce(&dyn StorageEngine, u64, u64) -> Result<(), MembusError>,
{
    if name.is_empty()
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(MembusError::InvalidArgument(
            "invalid cold backup name".into(),
        ));
    }
    let cold = storage
        .cold_backup_root()
        .ok_or_else(|| MembusError::InvalidArgument("cold tier is not configured".into()))?;
    let root = cold.join("checkpoints");
    crate::storage::ensure_cold_dirs(cold, &root)?;
    let dest = root.join(name);
    if dest.try_exists()? {
        if let Ok(existing) = verify_backup_dir(&dest) {
            if existing.db_epoch == storage.epoch() {
                let already_covered = read_backup_watermark(storage)?.is_some_and(|(ep, seq)| {
                    ep == existing.db_epoch && seq >= existing.checkpoint_seq
                });
                if !already_covered {
                    sync_dir_best_effort(&root)?;
                    advance_watermark(storage, existing.db_epoch, existing.checkpoint_seq)?;
                    return Ok(existing);
                }
            }
        }
        return Err(MembusError::InvalidArgument(
            "cold backup already exists".into(),
        ));
    }
    let seq = BACKUP_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let stage = root.join(format!(".staging-{}-{seq}", std::process::id()));
    fs::create_dir(&stage)?;
    let manifest = capture_full_backup(storage, search, &stage)?;
    if verify_backup_dir(&stage)? != manifest {
        return Err(MembusError::Corruption(
            "cold backup verification differs".into(),
        ));
    }
    // Keep failed staging and all source material. Only publish completed
    // manifests; an interrupted operation never advances the watermark.
    fs::rename(&stage, &dest)?;
    sync_dir_best_effort(&root)?;
    if verify_backup_dir(&dest)? != manifest {
        return Err(MembusError::Corruption(
            "published cold backup verification differs".into(),
        ));
    }
    advance_watermark(storage, manifest.db_epoch, manifest.checkpoint_seq)?;
    Ok(manifest)
}

fn capture_full_backup(
    storage: &dyn StorageEngine,
    search: Option<&SearchEngine>,
    dest_dir: &Path,
) -> Result<BackupManifest, MembusError> {
    reject_symlink(dest_dir, "backup destination")?;
    if dest_dir.exists() {
        let mut entries = fs::read_dir(dest_dir)?;
        if entries.next().is_some() {
            return Err(MembusError::InvalidArgument(format!(
                "backup destination '{}' must be empty or non-existent",
                dest_dir.display()
            )));
        }
    } else {
        fs::create_dir_all(dest_dir)?;
    }

    let checkpoint_dir = dest_dir.join("checkpoint");
    let dst_search = dest_dir.join("search");
    let src_search_opt = storage
        .data_dir()
        .map(|d| d.join("search"))
        .filter(|p| p.exists());
    if let Some(src_search) = &src_search_opt {
        reject_symlink(src_search, "source search directory")?;
    }

    let (checkpoint_seq, copied_search) = if let Some(engine) = search {
        engine.with_commits_paused(|| {
            let ckpt_seq = storage.create_checkpoint(&checkpoint_dir)?;
            let mut copied = false;
            if let Some(src_search) = &src_search_opt {
                if src_search.is_dir() {
                    copy_search_dir_stable(src_search, &dst_search)?;
                    copied = true;
                }
            }
            Ok((ckpt_seq, copied))
        })?
    } else {
        let ckpt_seq = storage.create_checkpoint(&checkpoint_dir)?;
        let mut copied = false;
        if let Some(src_search) = &src_search_opt {
            if src_search.is_dir() {
                copy_search_dir_stable(src_search, &dst_search)?;
                copied = true;
            }
        }
        (ckpt_seq, copied)
    };
    let db_epoch = storage.epoch();

    // Count logical entries BEFORE hashing checkpoint files so manifest hashes cover final files.
    let logical_counts = count_checkpoint_entries(&checkpoint_dir)?;
    sync_tree_files(&checkpoint_dir)?;
    let files = collect_dir_checksums(&checkpoint_dir)?;

    let mut search_files = Vec::new();
    if copied_search {
        verify_copied_search_stamp(&dst_search, &checkpoint_dir, db_epoch)?;
        sync_tree_files(&dst_search)?;
        search_files = collect_dir_checksums(&dst_search)?;
    }

    let manifest = BackupManifest {
        format_version: BACKUP_FORMAT_VERSION,
        db_epoch,
        checkpoint_seq,
        created_at_ms: now_unix_ms(),
        files,
        search_files,
        logical_counts,
    };

    let manifest_bytes = serde_json::to_vec_pretty(&manifest)
        .map_err(|err| MembusError::Storage(format!("serialize backup manifest failed: {err}")))?;
    write_file_atomic(&dest_dir.join("manifest.json"), &manifest_bytes)?;
    sync_dir_best_effort(dest_dir)?;
    Ok(manifest)
}

/// Export an ordered, SHA-256-sealed incremental delta bundle from `CF_LOG` strictly after `since_seq`.
///
/// Fails closed with [`MembusError::Gap`] if `CF_LOG` has been trimmed past `since_seq`, or with
/// [`MembusError::InvalidArgument`] if `since_seq` exceeds the current published sequence.
pub fn export_incremental_delta(
    storage: &dyn StorageEngine,
    since_seq: u64,
    dest_file: &Path,
) -> Result<DeltaBundle, MembusError> {
    reject_symlink(dest_file, "delta destination")?;
    let published_seq = storage.latest_seq();
    if since_seq > published_seq {
        return Err(MembusError::InvalidArgument(format!(
            "since_seq {since_seq} exceeds current published_seq {published_seq}"
        )));
    }
    let mut entries = Vec::new();
    let mut cursor = since_seq;
    loop {
        let page = storage.scan_deltas_after(cursor, DELTA_SCAN_PAGE_LIMIT)?;
        entries.extend(page.entries);
        if page.scanned_through_seq <= cursor {
            break;
        }
        cursor = page.scanned_through_seq;
    }

    let db_epoch = storage.epoch();
    let created_at_ms = now_unix_ms();
    let bundle_sha256_hex =
        compute_delta_bundle_sha256(BACKUP_FORMAT_VERSION, db_epoch, since_seq, cursor, &entries)?;
    let bundle = DeltaBundle {
        format_version: BACKUP_FORMAT_VERSION,
        db_epoch,
        from_seq: since_seq,
        through_seq: cursor,
        created_at_ms,
        entries,
        bundle_sha256_hex,
    };

    if let Some(parent) = dest_file.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let encoded = serde_json::to_vec_pretty(&bundle)
        .map_err(|err| MembusError::Storage(format!("serialize delta bundle failed: {err}")))?;
    write_file_atomic(dest_file, &encoded)?;
    let contiguous = since_seq == 0
        || read_backup_watermark(storage)?
            .is_some_and(|(prev_ep, prev_seq)| prev_ep == db_epoch && since_seq <= prev_seq);
    if contiguous {
        update_backup_watermark(storage, db_epoch, cursor)?;
    }

    Ok(bundle)
}

/// Verify `backup_dir/manifest.json` and EVERY file inside `backup_dir/checkpoint/` (and
/// `backup_dir/search/` when listed) against its SHA-256.
///
/// Fails closed with [`MembusError::Corruption`] on any missing file, extra unexpected file,
/// path traversal attempt, symlink, size mismatch, or SHA-256 mismatch.
pub fn verify_backup_dir(backup_dir: &Path) -> Result<BackupManifest, MembusError> {
    reject_symlink(backup_dir, "backup directory")?;
    let manifest_path = backup_dir.join("manifest.json");
    reject_symlink(&manifest_path, "backup manifest")?;
    let raw = fs::read(&manifest_path).map_err(|err| {
        MembusError::Corruption(format!(
            "cannot read backup manifest '{}': {err}",
            manifest_path.display()
        ))
    })?;
    let manifest: BackupManifest = serde_json::from_slice(&raw)
        .map_err(|err| MembusError::Corruption(format!("corrupt backup manifest JSON: {err}")))?;
    if manifest.format_version != BACKUP_FORMAT_VERSION {
        return Err(MembusError::Corruption(format!(
            "unsupported backup manifest format_version {}",
            manifest.format_version
        )));
    }

    let checkpoint_dir = backup_dir.join("checkpoint");
    reject_symlink(&checkpoint_dir, "backup checkpoint directory")?;
    if !checkpoint_dir.is_dir() {
        return Err(MembusError::Corruption(
            "backup checkpoint directory is missing".to_owned(),
        ));
    }
    verify_dir_matches_manifest(&checkpoint_dir, &manifest.files, "checkpoint")?;

    let search_dir = backup_dir.join("search");
    if !manifest.search_files.is_empty() {
        reject_symlink(&search_dir, "backup search directory")?;
        if !search_dir.is_dir() {
            return Err(MembusError::Corruption(
                "backup search directory is missing".to_owned(),
            ));
        }
        verify_dir_matches_manifest(&search_dir, &manifest.search_files, "search")?;
    } else if search_dir.exists() {
        reject_symlink(&search_dir, "backup search directory")?;
        let unexpected = collect_dir_checksums(&search_dir)?;
        if !unexpected.is_empty() {
            return Err(MembusError::Corruption(
                "unexpected search files in backup not listed in manifest".to_owned(),
            ));
        }
    }

    Ok(manifest)
}

fn verify_dir_matches_manifest(
    dir: &Path,
    expected_files: &[FileChecksum],
    label: &str,
) -> Result<(), MembusError> {
    let mut expected_map: BTreeMap<String, &FileChecksum> = BTreeMap::new();
    for entry in expected_files {
        validate_safe_rel_path(&entry.rel_path)?;
        if expected_map.insert(entry.rel_path.clone(), entry).is_some() {
            return Err(MembusError::Corruption(format!(
                "duplicate {label} file entry '{}' in backup manifest",
                entry.rel_path
            )));
        }
    }

    let actual_files = collect_dir_checksums(dir)?;
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for actual in &actual_files {
        let Some(expected) = expected_map.get(&actual.rel_path) else {
            return Err(MembusError::Corruption(format!(
                "unexpected file '{}' in backup {label} not listed in manifest",
                actual.rel_path
            )));
        };
        if actual.size_bytes != expected.size_bytes {
            return Err(MembusError::Corruption(format!(
                "backup {label} file '{}' size mismatch: expected {} bytes, got {}",
                actual.rel_path, expected.size_bytes, actual.size_bytes
            )));
        }
        if !actual.sha256_hex.eq_ignore_ascii_case(&expected.sha256_hex) {
            return Err(MembusError::Corruption(format!(
                "backup {label} file '{}' SHA-256 mismatch: expected {}, got {}",
                actual.rel_path, expected.sha256_hex, actual.sha256_hex
            )));
        }
        seen.insert(actual.rel_path.clone());
    }

    if seen.len() != expected_map.len() {
        if let Some(missing) = expected_map.keys().find(|k| !seen.contains(*k)) {
            return Err(MembusError::Corruption(format!(
                "backup {label} missing manifest file '{missing}'"
            )));
        }
    }
    Ok(())
}

/// Load and SHA-256 verify an exported incremental [`DeltaBundle`].
pub fn verify_delta_bundle(path: &Path) -> Result<DeltaBundle, MembusError> {
    reject_symlink(path, "delta bundle")?;
    let raw = fs::read(path).map_err(|err| {
        MembusError::Corruption(format!(
            "cannot read delta bundle '{}': {err}",
            path.display()
        ))
    })?;
    let bundle: DeltaBundle = serde_json::from_slice(&raw)
        .map_err(|err| MembusError::Corruption(format!("corrupt delta bundle JSON: {err}")))?;
    if bundle.format_version != BACKUP_FORMAT_VERSION {
        return Err(MembusError::Corruption(format!(
            "unsupported delta bundle format_version {}",
            bundle.format_version
        )));
    }
    let expected_hash = compute_delta_bundle_sha256(
        bundle.format_version,
        bundle.db_epoch,
        bundle.from_seq,
        bundle.through_seq,
        &bundle.entries,
    )?;
    if !bundle
        .bundle_sha256_hex
        .eq_ignore_ascii_case(&expected_hash)
    {
        return Err(MembusError::Corruption(format!(
            "delta bundle '{}' SHA-256 mismatch: expected {}, got {}",
            path.display(),
            expected_hash,
            bundle.bundle_sha256_hex
        )));
    }
    if bundle.from_seq > bundle.through_seq {
        return Err(MembusError::Corruption(format!(
            "delta bundle '{}' has inverted interval: from_seq {} > through_seq {}",
            path.display(),
            bundle.from_seq,
            bundle.through_seq
        )));
    }
    let mut prev_seq = 0u64;
    for entry in &bundle.entries {
        if entry.seq <= bundle.from_seq || entry.seq > bundle.through_seq {
            return Err(MembusError::Corruption(format!(
                "delta bundle '{}' entry seq {} lies outside declared interval ({}, {}]",
                path.display(),
                entry.seq,
                bundle.from_seq,
                bundle.through_seq
            )));
        }
        if entry.seq <= prev_seq {
            return Err(MembusError::Corruption(format!(
                "delta bundle '{}' entries are not strictly increasing: seq {} <= {}",
                path.display(),
                entry.seq,
                prev_seq
            )));
        }
        prev_seq = entry.seq;
    }
    Ok(bundle)
}

/// Restore a verified backup and ordered incremental deltas into an absent or empty target.
/// The restore verifies inputs, replays the deltas and catches up search in a sibling staging
/// directory. On error, the staging guard attempts to remove that directory.
///
/// The complete staging directory is promoted by rename. An existing empty target is removed
/// immediately before that rename.
pub fn restore_clean_room(
    backup_dir: &Path,
    delta_bundle_paths: &[PathBuf],
    target_dir: &Path,
) -> Result<RestoreReport, MembusError> {
    reject_symlink(target_dir, "restore target")?;
    let target_preexisted_empty = if target_dir.exists() {
        if !target_dir.is_dir() {
            return Err(MembusError::InvalidArgument(format!(
                "restore target '{}' is not a directory",
                target_dir.display()
            )));
        }
        let mut entries = fs::read_dir(target_dir)?;
        if entries.next().is_some() {
            return Err(MembusError::InvalidArgument(format!(
                "restore target '{}' must be empty or non-existent",
                target_dir.display()
            )));
        }
        true
    } else {
        false
    };

    let manifest = verify_backup_dir(backup_dir)?;
    let bundles = read_restore_bundles(delta_bundle_paths, manifest.db_epoch)?;

    let staging_parent = target_dir
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(staging_parent)?;
    let target_name = target_dir
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("restore");
    let seq_id = BACKUP_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let staging_dir = staging_parent.join(format!(
        ".{target_name}.restore-staging.{}.{seq_id}",
        std::process::id()
    ));
    let mut staging_guard = StagingDirGuard::create(staging_dir)?;

    copy_verified_files(
        &backup_dir.join("checkpoint"),
        staging_guard.path(),
        &manifest.files,
    )?;
    copy_verified_files(
        &backup_dir.join("search"),
        &staging_guard.path().join("search"),
        &manifest.search_files,
    )?;
    let report = restore_staged_database(staging_guard.path(), &manifest, &bundles)?;

    if target_preexisted_empty {
        fs::remove_dir(target_dir)?;
    }
    fs::rename(staging_guard.path(), target_dir)?;
    staging_guard.disarm();

    Ok(report)
}

fn read_restore_bundles(
    delta_bundle_paths: &[PathBuf],
    db_epoch: u64,
) -> Result<Vec<DeltaBundle>, MembusError> {
    let mut bundles = Vec::with_capacity(delta_bundle_paths.len());
    for bundle_path in delta_bundle_paths {
        let bundle = verify_delta_bundle(bundle_path)?;
        if bundle.db_epoch != db_epoch {
            return Err(MembusError::Corruption(format!(
                "delta bundle epoch {} does not match backup epoch {}",
                bundle.db_epoch, db_epoch
            )));
        }
        let mut prev_entry_seq = 0u64;
        for entry in &bundle.entries {
            if entry.epoch != db_epoch {
                return Err(MembusError::Corruption(format!(
                    "delta entry seq {} epoch {} mismatches backup epoch {}",
                    entry.seq, entry.epoch, db_epoch
                )));
            }
            if entry.seq <= prev_entry_seq {
                return Err(MembusError::Corruption(format!(
                    "delta bundle entries are not strictly increasing: seq {} <= {}",
                    entry.seq, prev_entry_seq
                )));
            }
            prev_entry_seq = entry.seq;
        }
        bundles.push(bundle);
    }
    Ok(bundles)
}

fn restore_staged_database(
    staging_dir: &Path,
    manifest: &BackupManifest,
    bundles: &[DeltaBundle],
) -> Result<RestoreReport, MembusError> {
    let storage_cfg = StorageConfig {
        bg_sync_interval: None,
        ..Default::default()
    };
    let storage = Arc::new(RocksDbStorage::open(
        staging_dir,
        storage_cfg,
        Arc::new(NoopPublisher),
    )?);
    if storage.epoch() != manifest.db_epoch {
        return Err(MembusError::Corruption(format!(
            "restored db_epoch {} does not match manifest epoch {}",
            storage.epoch(),
            manifest.db_epoch
        )));
    }

    let mut covered_seq = manifest.checkpoint_seq;
    let mut last_replayed_origin_seq = manifest.checkpoint_seq;
    let mut deltas_replayed = 0usize;
    for bundle in bundles {
        if bundle.from_seq > covered_seq {
            return Err(MembusError::Gap {
                earliest_available_seq: bundle.from_seq.saturating_add(1),
                current_epoch: manifest.db_epoch,
            });
        }
        for entry in &bundle.entries {
            if entry.seq <= manifest.checkpoint_seq {
                continue;
            }
            if entry.seq <= last_replayed_origin_seq {
                return Err(MembusError::Corruption(format!(
                    "out-of-order or duplicate delta seq {} <= {}",
                    entry.seq, last_replayed_origin_seq
                )));
            }
            replay_delta_entry(storage.as_ref(), entry)?;
            last_replayed_origin_seq = entry.seq;
            deltas_replayed = deltas_replayed.saturating_add(1);
        }
        if bundle.through_seq > covered_seq {
            covered_seq = bundle.through_seq;
        }
    }

    storage.flush_wal(true)?;
    let restored_seq = storage.latest_seq();

    // Preserve the backed-up search checkpoint across log trimming and reconcile any
    // copied search index whose commit stamp does not match `search:checkpoint`.
    let mut search_index_reconciled = false;
    if manifest.search_files.is_empty() {
        if storage.log_horizon_seq() == 0 {
            let mut zero_cp = [0u8; 16];
            zero_cp[..8].copy_from_slice(&manifest.db_epoch.to_be_bytes());
            zero_cp[8..16].copy_from_slice(&0u64.to_be_bytes());
            storage.meta_put(META_KEY_SEARCH_CHECKPOINT, &zero_cp, true)?;
            if let Some(existing_id) = storage.meta_get(SEARCH_INDEX_ID_META_KEY)? {
                storage.meta_cas_batch(
                    &[MetaCasGuard {
                        key: SEARCH_INDEX_ID_META_KEY.to_vec(),
                        expected: Some(existing_id),
                    }],
                    &[],
                    &[SEARCH_INDEX_ID_META_KEY.to_vec()],
                    true,
                )?;
            }
        } else {
            return Err(MembusError::Gap {
                earliest_available_seq: storage.log_horizon_seq().saturating_add(1),
                current_epoch: manifest.db_epoch,
            });
        }
    } else {
        search_index_reconciled = reconcile_restored_search_dir(
            &staging_dir.join("search"),
            storage.as_ref(),
            manifest.db_epoch,
        )?;
    }

    let search = SearchEngine::open(
        staging_dir,
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        SearchConfig::default(),
    )?;
    let search_committed_seq = search.flush_sync()?;
    drop(search);
    storage.flush_wal(true)?;
    drop(storage);

    let (new_epoch, _lineage) = rotate_restored_incarnation(
        staging_dir,
        manifest.db_epoch,
        manifest.checkpoint_seq,
        covered_seq,
        restored_seq,
    )?;

    Ok(RestoreReport {
        db_epoch: new_epoch,
        origin_epoch: manifest.db_epoch,
        checkpoint_seq: manifest.checkpoint_seq,
        restored_seq,
        files_verified: manifest.files.len() + manifest.search_files.len(),
        deltas_replayed,
        search_committed_seq,
        search_index_reconciled,
    })
}

const RESTORE_REPLAY_NODE_ID: &str = "__membus_restore_replay__";
const RESTORE_REPLAY_NODE_ID_ALT: &str = "__membus_restore_replay_alt__";

fn replay_delta_entry(
    storage: &dyn StorageEngine,
    entry: &LogDeltaEntry,
) -> Result<(), MembusError> {
    if entry.mutations.is_empty() {
        if let Some(stamp) = &entry.standalone_origin {
            if !entry.search_ops.is_empty() {
                storage.append_replicated_search_ops(stamp, &entry.search_ops, Ack::Flush)?;
            }
            return Ok(());
        }
        for op in &entry.search_ops {
            storage.append_search_log_op(op.clone(), Ack::Flush)?;
        }
        return Ok(());
    }

    // Preserve replication provenance (origin_stamp, replicated=true, LWW metadata, and any
    // carried idempotency receipt) for replicated entries.
    if entry.replicated && entry.mutations.iter().all(|m| m.origin_stamp.is_some()) {
        for (idx, m) in entry.mutations.iter().enumerate() {
            let stamp = m
                .origin_stamp
                .clone()
                .expect("checked all mutations carry origin_stamp");
            let local_node_id = if stamp.origin_node_id == RESTORE_REPLAY_NODE_ID {
                RESTORE_REPLAY_NODE_ID_ALT
            } else {
                RESTORE_REPLAY_NODE_ID
            };
            let delta = ReplicatedDelta {
                stamp,
                namespace: m.namespace.clone(),
                key: m.key.clone(),
                op: m.op.clone(),
                preserve_indexes: m.preserve_indexes,
                indexes: m.indexes.clone(),
                search_op: m.search_op.clone(),
                idempotency_receipt: if idx == 0 {
                    entry.idempotency_receipt.clone().map(Box::new)
                } else {
                    None
                },
            };
            storage.apply_replicated_delta(local_node_id, &delta, Ack::Flush)?;
        }
        if !entry.search_ops.is_empty() {
            if let Some(stamp) = &entry.standalone_origin {
                storage.append_replicated_search_ops(stamp, &entry.search_ops, Ack::Flush)?;
            } else {
                for op in &entry.search_ops {
                    storage.append_search_log_op(op.clone(), Ack::Flush)?;
                }
            }
        }
        return Ok(());
    }

    // Preserve ts_ms, LWW identity, secondary indexes, and mesh exclusion on tier swaps.
    if entry.mutations.len() == 1 && entry.mutations[0].is_tier_swap {
        let m = &entry.mutations[0];
        if let MutationOp::Put { value } = &m.op {
            let set_cold_flag = (m.flags & RECORD_FLAG_COLD_REF) != 0;
            let logical_sha256: [u8; 32] = if set_cold_flag {
                serde_json::from_slice::<ColdRef>(value)
                    .map_err(|err| {
                        MembusError::Corruption(format!(
                            "corrupt ColdRef payload in tier-swap delta: {err}"
                        ))
                    })?
                    .cold_sha256
            } else {
                Sha256::digest(value).into()
            };
            storage.tier_swap_record(
                &m.namespace,
                &m.key,
                value,
                set_cold_flag,
                logical_sha256,
                Ack::Flush,
                ExpectedVersion::Any,
            )?;
            if let Some(op) = &m.search_op {
                storage.append_search_log_op(op.clone(), Ack::Flush)?;
            }
            for op in &entry.search_ops {
                storage.append_search_log_op(op.clone(), Ack::Flush)?;
            }
            return Ok(());
        }
    }

    // Preserve secondary indexes and header flags for non-tier-swap flagged records.
    if entry.mutations.len() == 1
        && (entry.mutations[0].preserve_indexes || entry.mutations[0].flags != 0)
    {
        let m = &entry.mutations[0];
        if let MutationOp::Put { value } = &m.op {
            storage.put_with_flags(
                &m.namespace,
                &m.key,
                value,
                m.flags,
                m.preserve_indexes,
                Ack::Flush,
                ExpectedVersion::Any,
            )?;
            if let Some(op) = &m.search_op {
                storage.append_search_log_op(op.clone(), Ack::Flush)?;
            }
            for op in &entry.search_ops {
                storage.append_search_log_op(op.clone(), Ack::Flush)?;
            }
            return Ok(());
        }
    }

    let indexed: Vec<IndexedMutation> = entry
        .mutations
        .iter()
        .map(|m| IndexedMutation {
            mutation: WriteMutation {
                namespace: m.namespace.clone(),
                key: m.key.clone(),
                op: m.op.clone(),
            },
            indexes: m.indexes.clone(),
            search_op: m.search_op.clone(),
        })
        .collect();
    storage.commit_indexed_tx(&[], &indexed, Ack::Flush)?;

    for standalone_op in &entry.search_ops {
        storage.append_search_log_op(standalone_op.clone(), Ack::Flush)?;
    }
    Ok(())
}

struct StagingDirGuard {
    path: PathBuf,
    armed: bool,
}

impl StagingDirGuard {
    fn create(path: PathBuf) -> Result<Self, MembusError> {
        fs::create_dir_all(&path)?;
        Ok(Self { path, armed: true })
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for StagingDirGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

const COPY_SEARCH_MAX_ATTEMPTS: usize = 5;

enum CopySearchError {
    Transient(io::Error),
    Fatal(MembusError),
}

fn is_transient_copy_io_error(err: &io::Error) -> bool {
    if err.kind() == io::ErrorKind::NotFound {
        return true;
    }
    #[cfg(windows)]
    {
        // ERROR_SHARING_VIOLATION (32) / ERROR_LOCK_VIOLATION (33) while Tantivy
        // atomically replaces meta.json or unlinks a superseded segment file.
        if matches!(err.raw_os_error(), Some(32 | 33)) {
            return true;
        }
    }
    false
}

fn classify_copy_io_error(err: io::Error) -> CopySearchError {
    if is_transient_copy_io_error(&err) {
        CopySearchError::Transient(err)
    } else {
        CopySearchError::Fatal(err.into())
    }
}

/// A partial copy belongs to exactly one attempt. Only a validated copy survives.
struct SearchCopy<'a> {
    destination: &'a Path,
    complete: bool,
}

impl<'a> SearchCopy<'a> {
    fn begin(destination: &'a Path) -> Result<Self, MembusError> {
        if destination.exists() {
            fs::remove_dir_all(destination)?;
        }
        Ok(Self {
            destination,
            complete: false,
        })
    }

    fn populate(
        &self,
        source: &Path,
        attempt: usize,
        before_copy_file: &mut impl FnMut(&Path, usize),
    ) -> Result<(), CopySearchError> {
        fs::create_dir_all(self.destination).map_err(|err| CopySearchError::Fatal(err.into()))?;
        copy_search_recursive_with_hook(source, self.destination, attempt, before_copy_file)
    }
}

impl Drop for SearchCopy<'_> {
    fn drop(&mut self) {
        if !self.complete {
            let _ = fs::remove_dir_all(self.destination);
        }
    }
}

/// Copy `search/` and retry if `meta.json` changed or a source segment/temp file vanished
/// concurrently during the copy (e.g., when copying without `SearchEngine` pause or if a
/// background GC/merge raced the walk).
fn copy_search_dir_stable(src_root: &Path, dst_root: &Path) -> Result<(), MembusError> {
    copy_search_dir_stable_with_hook(src_root, dst_root, |_, _| {})
}

fn copy_search_dir_stable_with_hook(
    src_root: &Path,
    dst_root: &Path,
    mut before_copy_file: impl FnMut(&Path, usize),
) -> Result<(), MembusError> {
    let meta_path = src_root.join("meta.json");
    for attempt in 0..COPY_SEARCH_MAX_ATTEMPTS {
        let before = fs::read(&meta_path).ok();
        let mut copy = SearchCopy::begin(dst_root)?;
        let last = attempt + 1 == COPY_SEARCH_MAX_ATTEMPTS;
        match copy.populate(src_root, attempt, &mut before_copy_file) {
            Ok(()) => {
                let after = fs::read(&meta_path).ok();
                if before == after && (before.is_some() || !dst_root.join("meta.json").exists()) {
                    copy.complete = true;
                    return Ok(());
                }
                if last {
                    return Err(MembusError::Corruption(
                        "source search meta.json changed concurrently during backup copy"
                            .to_owned(),
                    ));
                }
            }
            Err(CopySearchError::Transient(err)) => {
                if !src_root.exists() {
                    return Err(err.into());
                }
                if last {
                    return Err(MembusError::Corruption(format!(
                        "source search directory changed concurrently during backup copy: {err}"
                    )));
                }
            }
            Err(CopySearchError::Fatal(err)) => {
                // A pending Windows unlink may look like a permission failure.
                // Retry IO errors only with evidence of a concurrent metadata change.
                if last
                    || !matches!(err, MembusError::Io(_))
                    || before == fs::read(&meta_path).ok()
                    || !src_root.exists()
                {
                    return Err(err);
                }
            }
        }
        drop(copy);
        std::thread::sleep(std::time::Duration::from_millis(5 * (attempt as u64 + 1)));
    }
    Ok(())
}

struct CheckpointSearchMetadata {
    checkpoint: Option<Vec<u8>>,
    index_id: Option<Vec<u8>>,
}

/// Release the read-only database and its column family before opening the copied index.
fn read_checkpoint_search_metadata(
    checkpoint_dir: &Path,
) -> Result<CheckpointSearchMetadata, MembusError> {
    let mut db_opts = Options::default();
    db_opts.create_if_missing(false);
    let mut cf_names = vec![DEFAULT_COLUMN_FAMILY_NAME];
    cf_names.extend_from_slice(&ALL_COLUMN_FAMILIES);
    let db =
        DB::open_cf_for_read_only(&db_opts, checkpoint_dir, &cf_names, false).map_err(|err| {
            MembusError::Corruption(format!("open checkpoint for search verify failed: {err}"))
        })?;
    let meta_cf = db
        .cf_handle(CF_META)
        .ok_or_else(|| MembusError::Corruption("checkpoint missing CF_META".to_owned()))?;
    let cp_raw = db
        .get_cf(&meta_cf, META_KEY_SEARCH_CHECKPOINT)
        .map_err(|err| {
            MembusError::Corruption(format!("read checkpoint search:checkpoint failed: {err}"))
        })?;
    let id_raw = db
        .get_cf(&meta_cf, SEARCH_INDEX_ID_META_KEY)
        .map_err(|err| {
            MembusError::Corruption(format!("read checkpoint search:index_id failed: {err}"))
        })?;
    Ok(CheckpointSearchMetadata {
        checkpoint: cp_raw,
        index_id: id_raw,
    })
}

/// Read `(search:checkpoint, search:index_id)` from the offline checkpoint directory and verify
/// that the copied Tantivy `search/` directory opens cleanly and matches them.
fn verify_copied_search_stamp(
    dst_search: &Path,
    checkpoint_dir: &Path,
    expected_epoch: u64,
) -> Result<(), MembusError> {
    let CheckpointSearchMetadata {
        checkpoint: cp_raw,
        index_id: id_raw,
    } = read_checkpoint_search_metadata(checkpoint_dir)?;
    let mmap_dir = MmapDirectory::open(dst_search)
        .map_err(|err| MembusError::Corruption(format!("open copied search dir failed: {err}")))?;
    let index = Index::open(mmap_dir).map_err(|err| {
        MembusError::Corruption(format!("open copied tantivy index failed: {err}"))
    })?;
    let metas = index.load_metas().map_err(|err| {
        MembusError::Corruption(format!("load copied tantivy metas failed: {err}"))
    })?;

    let Some(cp_bytes) = cp_raw else {
        return Ok(());
    };
    if cp_bytes.len() != 16 {
        return Err(MembusError::Corruption(format!(
            "corrupt checkpoint search:checkpoint length: {}",
            cp_bytes.len()
        )));
    }
    let cp_epoch = u64::from_be_bytes(cp_bytes[0..8].try_into().unwrap());
    let cp_seq = u64::from_be_bytes(cp_bytes[8..16].try_into().unwrap());
    if cp_epoch != expected_epoch {
        return Err(MembusError::Corruption(format!(
            "checkpoint search:checkpoint epoch {cp_epoch} mismatches db_epoch {expected_epoch}"
        )));
    }
    let expected_id = match id_raw {
        Some(bytes) if bytes.len() == 8 => {
            Some(u64::from_be_bytes(bytes[0..8].try_into().unwrap()))
        }
        Some(bytes) => {
            return Err(MembusError::Corruption(format!(
                "corrupt checkpoint search:index_id length: {}",
                bytes.len()
            )));
        }
        None => None,
    };

    let stamp = parse_search_commit_stamp(metas.payload.as_deref()).ok_or_else(|| {
        MembusError::Corruption(
            "copied search index is missing a valid commit payload stamp".to_owned(),
        )
    })?;
    if let Some(exp_id) = expected_id {
        if stamp.index_id != exp_id {
            return Err(MembusError::Corruption(format!(
                "copied search index id {:016x} mismatches checkpoint search:index_id {:016x}",
                stamp.index_id, exp_id
            )));
        }
    }
    if stamp.seq != Some(cp_seq) {
        return Err(MembusError::Corruption(format!(
            "copied search commit stamp seq {:?} mismatches checkpoint search:checkpoint seq {cp_seq}",
            stamp.seq
        )));
    }
    Ok(())
}

/// Inspect a restored `search/` directory against `search:checkpoint` and `search:index_id`.
/// If the commit stamp seq differs from `search:checkpoint` (or the index predates commit stamps),
/// delete all documents with `doc_seq > checkpoint_seq` via `RangeQuery` and re-stamp the index.
fn reconcile_restored_search_dir(
    search_dir: &Path,
    storage: &dyn StorageEngine,
    origin_epoch: u64,
) -> Result<bool, MembusError> {
    let cp_seq = match storage.meta_get(META_KEY_SEARCH_CHECKPOINT)? {
        Some(bytes) if bytes.len() == 16 => {
            let ep = u64::from_be_bytes(bytes[0..8].try_into().unwrap());
            let seq = u64::from_be_bytes(bytes[8..16].try_into().unwrap());
            if ep == origin_epoch {
                Some(seq)
            } else {
                None
            }
        }
        Some(bytes) => {
            return Err(MembusError::Corruption(format!(
                "corrupt restored search:checkpoint length: {}",
                bytes.len()
            )));
        }
        None => None,
    };
    let stored_id = read_search_index_id(storage)?;

    let mmap_dir = MmapDirectory::open(search_dir).map_err(|err| {
        MembusError::Corruption(format!("open restored search dir failed: {err}"))
    })?;
    let index = Index::open(mmap_dir).map_err(|err| {
        MembusError::Corruption(format!("open restored tantivy index failed: {err}"))
    })?;
    let metas = index.load_metas().map_err(|err| {
        MembusError::Corruption(format!("load restored tantivy metas failed: {err}"))
    })?;
    let stamp = parse_search_commit_stamp(metas.payload.as_deref());

    if stamp.is_none() && storage.log_horizon_seq() > 0 {
        return Err(MembusError::Gap {
            earliest_available_seq: storage.log_horizon_seq().saturating_add(1),
            current_epoch: origin_epoch,
        });
    }

    let Some(target_seq) = cp_seq else {
        return Ok(false);
    };

    let exact_match = matches!(
        (stored_id, stamp),
        (Some(id), Some(st)) if st.index_id == id && st.seq == Some(target_seq)
    );
    if exact_match {
        return Ok(false);
    }

    let mut writer: tantivy::IndexWriter = index.writer(15 * 1024 * 1024).map_err(|err| {
        MembusError::Storage(format!(
            "open restored tantivy writer for reconcile failed: {err}"
        ))
    })?;
    let upper_query = RangeQuery::new_u64_bounds(
        "doc_seq".to_owned(),
        Bound::Excluded(target_seq),
        Bound::Unbounded,
    );
    writer.delete_query(Box::new(upper_query)).map_err(|err| {
        MembusError::Storage(format!(
            "reconcile delete_query above checkpoint failed: {err}"
        ))
    })?;
    let reconciled_id = stored_id.unwrap_or_else(generate_unique_epoch);
    commit_stamped(&mut writer, reconciled_id, target_seq)?;
    drop(writer);
    drop(index);
    persist_search_index_id(storage, reconciled_id)?;
    Ok(true)
}

fn copy_search_recursive_with_hook(
    src: &Path,
    dst: &Path,
    attempt: usize,
    before_copy_file: &mut impl FnMut(&Path, usize),
) -> Result<(), CopySearchError> {
    let entries = fs::read_dir(src).map_err(classify_copy_io_error)?;
    for entry in entries {
        let entry = entry.map_err(classify_copy_io_error)?;
        let ft = entry.file_type().map_err(classify_copy_io_error)?;
        if ft.is_symlink() {
            return Err(CopySearchError::Fatal(MembusError::Corruption(format!(
                "refusing symlink '{}' inside search directory",
                entry.path().display()
            ))));
        }
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        // Skip live Tantivy writer/meta lockfiles; Tantivy recreates them cleanly on open.
        if name_str == ".tantivy-writer.lock" || name_str == ".tantivy-meta.lock" {
            continue;
        }
        let src_path = entry.path();
        let dst_path = dst.join(&name);
        if ft.is_dir() {
            fs::create_dir_all(&dst_path).map_err(|err| CopySearchError::Fatal(err.into()))?;
            copy_search_recursive_with_hook(&src_path, &dst_path, attempt, before_copy_file)?;
        } else if ft.is_file() {
            before_copy_file(&src_path, attempt);
            fs::copy(&src_path, &dst_path).map_err(classify_copy_io_error)?;
        }
    }
    Ok(())
}

fn copy_verified_files(
    src_root: &Path,
    dst_root: &Path,
    files: &[FileChecksum],
) -> Result<(), MembusError> {
    for file in files {
        let src = src_root.join(&file.rel_path);
        let dst = dst_root.join(&file.rel_path);
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::copy(src, &dst)?;
        let copied_hash = sha256_file_hex(&dst)?.0;
        if !copied_hash.eq_ignore_ascii_case(&file.sha256_hex) {
            return Err(MembusError::Corruption(format!(
                "copied file '{}' failed post-copy SHA-256 check",
                file.rel_path
            )));
        }
    }
    Ok(())
}

fn reject_symlink(path: &Path, label: &str) -> Result<(), MembusError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(MembusError::Corruption(format!(
            "refusing symlink at {label} '{}'",
            path.display()
        ))),
        Ok(_) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(MembusError::Io(err.to_string())),
    }
}

pub(crate) fn read_backup_watermark(
    storage: &dyn StorageEngine,
) -> Result<Option<(u64, u64)>, MembusError> {
    let Some(prev) = storage.meta_get(BACKUP_META_KEY_LAST_SEQ)? else {
        return Ok(None);
    };
    if prev.len() != 16 {
        return Ok(None);
    }
    let prev_ep = u64::from_be_bytes(prev[0..8].try_into().unwrap());
    let prev_seq = u64::from_be_bytes(prev[8..16].try_into().unwrap());
    Ok(Some((prev_ep, prev_seq)))
}

pub(crate) fn update_backup_watermark(
    storage: &dyn StorageEngine,
    epoch: u64,
    seq: u64,
) -> Result<(), MembusError> {
    if let Some((prev_ep, prev_seq)) = read_backup_watermark(storage)? {
        if prev_ep == epoch && prev_seq >= seq {
            return Ok(());
        }
    }
    let mut raw = [0u8; 16];
    raw[0..8].copy_from_slice(&epoch.to_be_bytes());
    raw[8..16].copy_from_slice(&seq.to_be_bytes());
    storage.meta_put(BACKUP_META_KEY_LAST_SEQ, &raw, true)
}

fn collect_dir_checksums(root: &Path) -> Result<Vec<FileChecksum>, MembusError> {
    let mut out = Vec::new();
    walk_checksums(root, root, &mut out)?;
    out.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    Ok(out)
}

fn walk_checksums(root: &Path, dir: &Path, out: &mut Vec<FileChecksum>) -> Result<(), MembusError> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        if file_type.is_symlink() {
            return Err(MembusError::Corruption(format!(
                "refusing symlink '{}' inside backup directory",
                entry.path().display()
            )));
        }
        let path = entry.path();
        if file_type.is_dir() {
            walk_checksums(root, &path, out)?;
        } else if file_type.is_file() {
            let rel = path.strip_prefix(root).map_err(|err| {
                MembusError::Storage(format!("strip backup prefix failed: {err}"))
            })?;
            let rel_path = normalize_rel_path(rel)?;
            let (sha256_hex, size_bytes) = sha256_file_hex(&path)?;
            out.push(FileChecksum {
                rel_path,
                size_bytes,
                sha256_hex,
            });
        }
    }
    Ok(())
}

fn normalize_rel_path(rel: &Path) -> Result<String, MembusError> {
    let mut parts = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg.to_str().ok_or_else(|| {
                    MembusError::Corruption("non-utf8 filename in backup directory".to_owned())
                })?;
                parts.push(s);
            }
            _ => {
                return Err(MembusError::Corruption(
                    "invalid path component in backup directory".to_owned(),
                ));
            }
        }
    }
    if parts.is_empty() {
        return Err(MembusError::Corruption(
            "empty relative path in backup directory".to_owned(),
        ));
    }
    Ok(parts.join("/"))
}

fn validate_safe_rel_path(rel_path: &str) -> Result<(), MembusError> {
    if rel_path.is_empty() || rel_path.starts_with('/') || rel_path.contains('\\') {
        return Err(MembusError::Corruption(format!(
            "unsafe relative path '{rel_path}' in backup manifest"
        )));
    }
    for comp in Path::new(rel_path).components() {
        if !matches!(comp, Component::Normal(_)) {
            return Err(MembusError::Corruption(format!(
                "path traversal component in backup manifest path '{rel_path}'"
            )));
        }
    }
    Ok(())
}

fn count_checkpoint_entries(checkpoint_dir: &Path) -> Result<BackupCounts, MembusError> {
    let opts = Options::default();
    let mut cf_names: Vec<&str> = Vec::with_capacity(ALL_COLUMN_FAMILIES.len() + 1);
    cf_names.push(DEFAULT_COLUMN_FAMILY_NAME);
    cf_names.extend_from_slice(&ALL_COLUMN_FAMILIES);
    let db = DB::open_cf_for_read_only(&opts, checkpoint_dir, cf_names, false)
        .map_err(|err| MembusError::Storage(format!("open checkpoint read-only failed: {err}")))?;

    Ok(BackupCounts {
        kv_entries: count_cf(&db, CF_KV)?,
        log_entries: count_cf(&db, CF_LOG)?,
        blob_entries: count_cf(&db, CF_BLOB)?,
        meta_entries: count_cf(&db, CF_META)?,
        lease_entries: count_cf(&db, CF_LEASE)?,
    })
}

fn count_cf(db: &DB, cf_name: &str) -> Result<u64, MembusError> {
    let cf = db
        .cf_handle(cf_name)
        .ok_or_else(|| MembusError::Storage(format!("checkpoint missing CF '{cf_name}'")))?;
    let mut count = 0u64;
    for item in db.iterator_cf(&cf, IteratorMode::Start) {
        let _ = item.map_err(|err| MembusError::Storage(err.into_string()))?;
        count = count.saturating_add(1);
    }
    Ok(count)
}

fn compute_delta_bundle_sha256(
    format_version: u32,
    db_epoch: u64,
    from_seq: u64,
    through_seq: u64,
    entries: &[LogDeltaEntry],
) -> Result<String, MembusError> {
    let mut hasher = Sha256::new();
    hasher.update(format_version.to_be_bytes());
    hasher.update(db_epoch.to_be_bytes());
    hasher.update(from_seq.to_be_bytes());
    hasher.update(through_seq.to_be_bytes());
    let entries_json = serde_json::to_vec(entries)
        .map_err(|err| MembusError::Storage(format!("hash delta entries failed: {err}")))?;
    hasher.update(&entries_json);
    let digest: [u8; 32] = hasher.finalize().into();
    Ok(encode_hex(&digest))
}

fn sha256_file_hex(path: &Path) -> Result<(String, u64), MembusError> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total = total.saturating_add(n as u64);
    }
    let digest: [u8; 32] = hasher.finalize().into();
    Ok((encode_hex(&digest), total))
}

fn write_file_atomic(path: &Path, bytes: &[u8]) -> Result<(), MembusError> {
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("membus");
    let mut attempt = 0u32;
    let (tmp_path, mut f) = loop {
        let seq = BACKUP_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let candidate =
            path.with_file_name(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(file) => break (candidate, file),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists && attempt < 64 => {
                attempt += 1;
            }
            Err(err) => return Err(MembusError::Io(err.to_string())),
        }
    };
    let write_res = (|| -> io::Result<()> {
        f.write_all(bytes)?;
        f.sync_all()
    })();
    drop(f);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(MembusError::Io(err.to_string()));
    }
    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(MembusError::Io(err.to_string()));
    }
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        sync_dir_best_effort(parent)?;
    }
    Ok(())
}

fn sync_tree_files(dir: &Path) -> Result<(), MembusError> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let ft = entry.file_type()?;
        if ft.is_symlink() {
            return Err(MembusError::Corruption(format!(
                "refusing symlink '{}' inside backup directory",
                entry.path().display()
            )));
        }
        let path = entry.path();
        if ft.is_dir() {
            sync_tree_files(&path)?;
        } else if ft.is_file() {
            // Open with write access when possible on Windows so FlushFileBuffers succeeds;
            // fall back to read-only open if the file is read-only.
            if let Ok(file) = OpenOptions::new().read(true).write(true).open(&path) {
                file.sync_all()?;
            } else {
                let file = File::open(&path)?;
                let _ = file.sync_all();
            }
        }
    }
    sync_dir_best_effort(dir)?;
    Ok(())
}

fn sync_dir_best_effort(dir: &Path) -> Result<(), MembusError> {
    #[cfg(unix)]
    {
        File::open(dir)?.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
    Ok(())
}

pub(crate) fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod search_copy_tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn copy_search_dir_stable_retries_on_deleted_segment_and_meta_rotation() {
        let root = tempfile::tempdir().unwrap();
        let src = root.path().join("src_search");
        let dst = root.path().join("dst_search");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("meta.json"), br#"{"gen":1}"#).unwrap();
        fs::write(src.join("old_seg.store"), b"old-segment").unwrap();
        fs::write(src.join("keep_seg.store"), b"keep-segment").unwrap();

        let attempts_seen = AtomicUsize::new(0);
        let res = copy_search_dir_stable_with_hook(&src, &dst, |path, attempt| {
            attempts_seen.store(attempt + 1, Ordering::Relaxed);
            if attempt == 0 && path.file_name().and_then(|n| n.to_str()) == Some("old_seg.store") {
                // Simulate a background merge finishing mid-copy: unlink old segment,
                // write merged segment, and advance meta.json.
                fs::remove_file(path).unwrap();
                fs::write(src.join("merged_seg.store"), b"merged-segment").unwrap();
                fs::write(src.join("meta.json"), br#"{"gen":2}"#).unwrap();
            }
        });
        assert!(
            res.is_ok(),
            "transient segment deletion must retry and succeed: {res:?}"
        );
        assert_eq!(attempts_seen.load(Ordering::Relaxed), 2);
        assert_eq!(fs::read(dst.join("meta.json")).unwrap(), br#"{"gen":2}"#);
        assert_eq!(
            fs::read(dst.join("keep_seg.store")).unwrap(),
            b"keep-segment"
        );
        assert_eq!(
            fs::read(dst.join("merged_seg.store")).unwrap(),
            b"merged-segment"
        );
        assert!(!dst.join("old_seg.store").exists());
    }

    #[test]
    fn copy_search_dir_stable_retries_on_post_meta_gc_deletion() {
        let root = tempfile::tempdir().unwrap();
        let src = root.path().join("src_search");
        let dst = root.path().join("dst_search");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("meta.json"), br#"{"gen":2}"#).unwrap();
        fs::write(src.join("stale_gc.store"), b"gc-target").unwrap();
        fs::write(src.join("live.store"), b"live-segment").unwrap();

        let mut deleted_once = false;
        let res = copy_search_dir_stable_with_hook(&src, &dst, |path, attempt| {
            if attempt == 0
                && !deleted_once
                && path.file_name().and_then(|n| n.to_str()) == Some("stale_gc.store")
            {
                // Meta.json is already updated; GC deletes the superseded segment mid-walk.
                deleted_once = true;
                fs::remove_file(path).unwrap();
            }
        });
        assert!(
            res.is_ok(),
            "GC deletion after meta.json update must retry cleanly: {res:?}"
        );
        assert!(deleted_once);
        assert_eq!(fs::read(dst.join("meta.json")).unwrap(), br#"{"gen":2}"#);
        assert_eq!(fs::read(dst.join("live.store")).unwrap(), b"live-segment");
        assert!(!dst.join("stale_gc.store").exists());
    }

    #[test]
    fn copy_search_dir_stable_fails_closed_after_retry_exhaustion() {
        let root = tempfile::tempdir().unwrap();
        let src = root.path().join("src_search");
        let dst = root.path().join("dst_search");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("meta.json"), br#"{"gen":1}"#).unwrap();
        fs::write(src.join("ephemeral_0.store"), b"v0").unwrap();

        let res = copy_search_dir_stable_with_hook(&src, &dst, |path, attempt| {
            let expected = format!("ephemeral_{attempt}.store");
            if path.file_name().and_then(|n| n.to_str()) == Some(expected.as_str()) {
                fs::remove_file(path).unwrap();
                fs::write(
                    src.join(format!("ephemeral_{}.store", attempt + 1)),
                    format!("v{}", attempt + 1),
                )
                .unwrap();
            }
        });
        assert!(
            matches!(res, Err(MembusError::Corruption(_))),
            "persistent transient churn must fail closed with Corruption, got: {res:?}"
        );
        assert!(
            !dst.exists(),
            "partial destination dir must be cleaned up on failure"
        );
    }

    #[test]
    fn copy_search_dir_stable_fails_immediately_if_src_root_missing() {
        let root = tempfile::tempdir().unwrap();
        let src = root.path().join("does_not_exist");
        let dst = root.path().join("dst_search");
        let res = copy_search_dir_stable(&src, &dst);
        assert!(
            matches!(res, Err(MembusError::Io(_))),
            "missing src_root must fail with Io, got: {res:?}"
        );
    }
}
