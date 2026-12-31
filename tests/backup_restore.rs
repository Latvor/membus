use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use membus::{
    create_full_backup, create_full_backup_with_search, export_incremental_delta,
    restore_clean_room, verify_backup_dir, Ack, ExpectedVersion, GraphDirection, GraphEdgeEntry,
    IndexMutations, MembusError, NeighborQueryOptions, NoopPublisher, OrderedIndexEntry,
    OrderedQueryOptions, RocksDbStorage, SearchConfig, SearchDocument, SearchEngine, SearchLogOp,
    SearchMode, SearchQuery, SearchVisibility, StorageConfig, StorageEngine,
};
use tempfile::TempDir;

#[test]
fn full_backup_incremental_delta_and_clean_room_restore_with_tantivy() {
    let src_dir = TempDir::new().unwrap();
    let backup_dir = TempDir::new().unwrap();
    let delta_dir = TempDir::new().unwrap();
    let restore_dir = TempDir::new().unwrap();

    let cfg = StorageConfig {
        bg_sync_interval: None,
        ..Default::default()
    };
    let storage = Arc::new(
        RocksDbStorage::open(src_dir.path(), cfg, Arc::new(NoopPublisher)).expect("open src db"),
    );

    // Pre-checkpoint state: KV + secondary ordered/graph indexes + CAS blob + search doc.
    let pre_idx = IndexMutations {
        ordered: vec![OrderedIndexEntry {
            index_id: "queue".to_owned(),
            sort_key: b"0001".to_vec(),
            summary: b"first".to_vec(),
        }],
        edges: vec![GraphEdgeEntry {
            index_id: "graph".to_owned(),
            src_id: b"A".to_vec(),
            rel_label: b"links".to_vec(),
            dst_id: b"B".to_vec(),
            meta: b"m1".to_vec(),
        }],
    };
    let pre_doc = SearchDocument {
        namespace: "app".to_owned(),
        doc_id: "doc1".to_owned(),
        kind: "spec".to_owned(),
        title: "PreCheckpoint Document".to_owned(),
        tags: vec!["backup".to_owned()],
        body: "AlphaToken_1111 before checkpoint".to_owned(),
        visibility: SearchVisibility::Public,
    };
    storage
        .put_indexed(
            "app",
            b"k1",
            b"pre-value",
            Ack::Flush,
            ExpectedVersion::Any,
            Some(&pre_idx),
            Some(&SearchLogOp::Index(pre_doc)),
        )
        .unwrap();
    let blob_sha = storage
        .put_cas_blob("app", b"immutable-artifact-bytes", Ack::Flush)
        .unwrap();

    let full_dest = backup_dir.path().join("snap_full");
    let manifest = create_full_backup(storage.as_ref(), &full_dest).unwrap();
    assert_eq!(manifest.db_epoch, storage.epoch());
    assert!(manifest.checkpoint_seq >= 1);
    assert!(!manifest.files.is_empty());
    assert!(manifest.logical_counts.kv_entries >= 1);
    assert!(manifest.logical_counts.blob_entries >= 1);

    // Post-checkpoint mutations exported as an incremental delta archive.
    let post_idx = IndexMutations {
        ordered: vec![OrderedIndexEntry {
            index_id: "queue".to_owned(),
            sort_key: b"0002".to_vec(),
            summary: b"second".to_vec(),
        }],
        edges: Vec::new(),
    };
    let post_doc = SearchDocument {
        namespace: "app".to_owned(),
        doc_id: "doc2".to_owned(),
        kind: "spec".to_owned(),
        title: "PostCheckpoint Incremental Delta".to_owned(),
        tags: vec!["delta".to_owned()],
        body: "OmegaToken_2222 after checkpoint".to_owned(),
        visibility: SearchVisibility::Public,
    };
    storage
        .put_indexed(
            "app",
            b"k2",
            b"post-value",
            Ack::Flush,
            ExpectedVersion::Any,
            Some(&post_idx),
            Some(&SearchLogOp::Index(post_doc)),
        )
        .unwrap();
    storage
        .put(
            "app",
            b"k1",
            b"updated-value",
            Ack::Flush,
            ExpectedVersion::Any,
        )
        .unwrap();

    let delta_file = delta_dir.path().join("delta_001.json");
    let bundle =
        export_incremental_delta(storage.as_ref(), manifest.checkpoint_seq, &delta_file).unwrap();
    assert_eq!(bundle.db_epoch, manifest.db_epoch);
    assert_eq!(bundle.entries.len(), 2);

    // Clean-room restore into fresh target directory.
    let target = restore_dir.path().join("restored_db");
    let report = restore_clean_room(&full_dest, &[delta_file], &target).unwrap();
    assert_eq!(report.origin_epoch, manifest.db_epoch);
    assert_ne!(report.db_epoch, manifest.db_epoch);
    assert_eq!(report.files_verified, manifest.files.len());
    assert_eq!(report.deltas_replayed, 2);

    // Open restored DB + SearchEngine and confirm every single record, index, blob, and doc.
    let rcfg = StorageConfig {
        bg_sync_interval: None,
        ..Default::default()
    };
    let restored_storage = Arc::new(
        RocksDbStorage::open(&target, rcfg, Arc::new(NoopPublisher)).expect("open restored db"),
    );
    assert_eq!(restored_storage.epoch(), report.db_epoch);
    assert_eq!(
        restored_storage.get("app", b"k1").unwrap().unwrap().value,
        b"updated-value"
    );
    assert_eq!(
        restored_storage.get("app", b"k2").unwrap().unwrap().value,
        b"post-value"
    );
    assert_eq!(
        restored_storage.get_cas_blob("app", &blob_sha).unwrap(),
        Some(b"immutable-artifact-bytes".to_vec())
    );

    let snap = restored_storage.open_snapshot().unwrap();
    let ord = restored_storage
        .query_ordered_index(&snap, "app", "queue", &OrderedQueryOptions::default())
        .unwrap();
    // `k1` was overwritten without indexes in delta #2, so `k2` remains in `queue`.
    assert_eq!(ord.entries.len(), 1);
    assert_eq!(ord.entries[0].primary_key, b"k2");
    let neighbors = restored_storage
        .query_neighbors(
            &snap,
            "app",
            "graph",
            b"A",
            &NeighborQueryOptions {
                direction: GraphDirection::Out,
                ..Default::default()
            },
        )
        .unwrap();
    assert!(neighbors.edges.is_empty());

    let restored_search = SearchEngine::open(
        &target,
        Arc::clone(&restored_storage) as Arc<dyn StorageEngine>,
        SearchConfig::default(),
    )
    .unwrap();
    let pre_hit = restored_search
        .search(&SearchQuery {
            query: "AlphaToken_1111".to_owned(),
            mode: SearchMode::LiteralSubstring,
            namespace: Some("app".to_owned()),
            kind: None,
            limit: 10,
        })
        .unwrap();
    assert_eq!(pre_hit.hits.len(), 1);
    assert_eq!(pre_hit.hits[0].doc_id, "doc1");

    let post_hit = restored_search
        .search(&SearchQuery {
            query: "OmegaToken_2222".to_owned(),
            mode: SearchMode::LiteralSubstring,
            namespace: Some("app".to_owned()),
            kind: None,
            limit: 10,
        })
        .unwrap();
    assert_eq!(post_hit.hits.len(), 1);
    assert_eq!(post_hit.hits[0].doc_id, "doc2");
}

#[test]
fn restore_fails_closed_on_tampered_checkpoint_and_delta_bundle() {
    let src_dir = TempDir::new().unwrap();
    let backup_dir = TempDir::new().unwrap();
    let delta_dir = TempDir::new().unwrap();
    let restore_dir = TempDir::new().unwrap();

    let cfg = StorageConfig {
        bg_sync_interval: None,
        ..Default::default()
    };
    let storage = RocksDbStorage::open(src_dir.path(), cfg, Arc::new(NoopPublisher)).unwrap();
    storage
        .put("t", b"k1", b"original", Ack::Flush, ExpectedVersion::Any)
        .unwrap();

    let full_dest = backup_dir.path().join("snap_tamper");
    let manifest = create_full_backup(&storage, &full_dest).unwrap();

    storage
        .put("t", b"k2", b"delta-val", Ack::Flush, ExpectedVersion::Any)
        .unwrap();
    let delta_file = delta_dir.path().join("delta.json");
    export_incremental_delta(&storage, manifest.checkpoint_seq, &delta_file).unwrap();

    // Tamper 1 byte in a checkpoint file and confirm verify/restore fail closed with Corruption.
    let target_file = full_dest
        .join("checkpoint")
        .join(&manifest.files[0].rel_path);
    let original_bytes = fs::read(&target_file).unwrap();
    let mut tampered = original_bytes.clone();
    if tampered.is_empty() {
        tampered.push(0xAA);
    } else {
        tampered[0] ^= 0xFF;
    }
    fs::write(&target_file, &tampered).unwrap();

    let err = verify_backup_dir(&full_dest).expect_err("tampered checkpoint file must fail");
    assert!(matches!(err, MembusError::Corruption(_)), "got {err:?}");

    let err = restore_clean_room(
        &full_dest,
        std::slice::from_ref(&delta_file),
        &restore_dir.path().join("t1"),
    )
    .expect_err("restore must fail closed on tampered checkpoint");
    assert!(matches!(err, MembusError::Corruption(_)), "got {err:?}");
    assert!(
        !restore_dir.path().join("t1").exists(),
        "failed verification must not create partial target dir"
    );

    // Restore valid checkpoint file, then tamper one byte of the delta bundle payload.
    fs::write(&target_file, &original_bytes).unwrap();
    let mut bundle_json: serde_json::Value =
        serde_json::from_slice(&fs::read(&delta_file).unwrap()).unwrap();
    let first_byte = bundle_json["entries"][0]["mutations"][0]["op"]["Put"]["value"][0]
        .as_u64()
        .expect("put value byte");
    bundle_json["entries"][0]["mutations"][0]["op"]["Put"]["value"][0] =
        serde_json::json!(first_byte ^ 0xFF);
    fs::write(
        &delta_file,
        serde_json::to_vec_pretty(&bundle_json).unwrap(),
    )
    .unwrap();

    let err = restore_clean_room(&full_dest, &[delta_file], &restore_dir.path().join("t2"))
        .expect_err("restore must fail closed on tampered delta bundle");
    assert!(matches!(err, MembusError::Corruption(_)), "got {err:?}");
    // B5: Failed restore must leave neither target dir nor leftover staging dir!
    assert!(!restore_dir.path().join("t2").exists());
    let leftover: Vec<_> = fs::read_dir(restore_dir.path())
        .unwrap()
        .filter_map(Result::ok)
        .collect();
    assert!(
        leftover.is_empty(),
        "failed restore must clean up staging dirs, found {leftover:?}"
    );
}

#[test]
fn backup_and_restore_after_safe_trim_log_before_preserves_search_and_cold_indexes() {
    use membus::types::now_unix_ms;
    use membus::{ColdStore, FileColdStore, TieringManager, TieringPolicy};

    let src_dir = TempDir::new().unwrap();
    let cold_dir = TempDir::new().unwrap();
    let backup_dir = TempDir::new().unwrap();
    let delta_dir = TempDir::new().unwrap();
    let restore_dir = TempDir::new().unwrap();

    let cfg = StorageConfig {
        bg_sync_interval: None,
        ..Default::default()
    };
    let storage = Arc::new(
        RocksDbStorage::open(src_dir.path(), cfg, Arc::new(NoopPublisher)).expect("open src"),
    );
    let search = SearchEngine::open(
        src_dir.path(),
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        SearchConfig::default(),
    )
    .unwrap();
    let cold_store = Arc::new(FileColdStore::open(cold_dir.path()).unwrap());
    let tiering = TieringManager::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        Arc::clone(&cold_store) as Arc<dyn ColdStore>,
    );

    // Pre-trim writes + indexed record + search doc.
    let idx = IndexMutations {
        ordered: vec![OrderedIndexEntry {
            index_id: "q".to_owned(),
            sort_key: b"001".to_vec(),
            summary: b"keep-me".to_vec(),
        }],
        edges: Vec::new(),
    };
    storage
        .put_indexed(
            "b1",
            b"tiered_key",
            &vec![0x77u8; 2048],
            Ack::Flush,
            ExpectedVersion::Any,
            Some(&idx),
            None,
        )
        .unwrap();
    let orig_tiered_ts = storage
        .get("b1", b"tiered_key")
        .unwrap()
        .unwrap()
        .meta
        .ts_ms;
    search
        .index_document(
            SearchDocument {
                namespace: "b1".to_owned(),
                doc_id: "pre-trim-doc".to_owned(),
                kind: "k".to_owned(),
                title: "PreTrimSearch".to_owned(),
                tags: Vec::new(),
                body: "BeforeLogTrim_8811".to_owned(),
                visibility: SearchVisibility::Public,
            },
            Ack::Flush,
        )
        .unwrap();
    search.flush_sync().unwrap();

    // Trim CF_LOG BEFORE taking backup so restored checkpoint has `log_horizon_seq > 0` (B1)!
    let pre_trim_seq = storage.latest_seq();
    storage
        .safe_trim_log_before(pre_trim_seq + 1, false)
        .unwrap();
    assert!(storage.log_horizon_seq() >= pre_trim_seq);

    // Full backup WITH Tantivy `search/` included in manifest!
    let full_dest = backup_dir.path().join("snap_trimmed");
    let manifest =
        create_full_backup_with_search(storage.as_ref(), Some(&search), &full_dest).unwrap();
    assert!(!manifest.search_files.is_empty());

    // Post-checkpoint: archive & rehydrate `tiered_key` (B3) + add new search doc!
    tiering
        .archive_cold_entries(
            &TieringPolicy {
                namespace: "b1".to_owned(),
                key_prefix: Vec::new(),
                min_age_ms: 0,
                min_value_bytes: 512,
                max_entries_per_run: 10,
            },
            now_unix_ms().saturating_add(5_000),
            Ack::Flush,
        )
        .unwrap();
    tiering
        .rehydrate_cold("b1", b"tiered_key", Ack::Flush)
        .unwrap();
    search
        .index_document(
            SearchDocument {
                namespace: "b1".to_owned(),
                doc_id: "post-ckpt-doc".to_owned(),
                kind: "k".to_owned(),
                title: "PostCkptSearch".to_owned(),
                tags: Vec::new(),
                body: "AfterCheckpoint_9922".to_owned(),
                visibility: SearchVisibility::Public,
            },
            Ack::Flush,
        )
        .unwrap();

    let delta_file = delta_dir.path().join("delta_post.json");
    export_incremental_delta(storage.as_ref(), manifest.checkpoint_seq, &delta_file).unwrap();

    // Clean-room restore MUST succeed even though `log_horizon_seq > 0`!
    let target = restore_dir.path().join("restored_trimmed");
    let report = restore_clean_room(&full_dest, &[delta_file], &target).unwrap();
    assert!(report.deltas_replayed >= 3);

    let rcfg = StorageConfig {
        bg_sync_interval: None,
        ..Default::default()
    };
    let restored_st =
        Arc::new(RocksDbStorage::open(&target, rcfg, Arc::new(NoopPublisher)).unwrap());
    // B3 + tier-swap replay fix: secondary index, original ts_ms, LWW identity, and `is_tier_swap`
    // mesh exclusion MUST all survive replayed ColdRef + rehydrate_cold deltas!
    let restored_rec = restored_st.get("b1", b"tiered_key").unwrap().unwrap();
    assert_eq!(
        restored_rec.meta.ts_ms, orig_tiered_ts,
        "restored tier-swapped record must preserve original logical ts_ms"
    );
    let delta_page = restored_st
        .scan_deltas_after(restored_st.log_horizon_seq(), 64)
        .unwrap();
    let replayed_tier_swaps = delta_page
        .entries
        .iter()
        .flat_map(|e| e.mutations.iter())
        .filter(|m| m.key == b"tiered_key" && m.is_tier_swap)
        .count();
    assert_eq!(
        replayed_tier_swaps, 2,
        "both archive and rehydrate deltas must stay tagged is_tier_swap=true after restore"
    );
    let snap = restored_st.open_snapshot().unwrap();
    let ord = restored_st
        .query_ordered_index(&snap, "b1", "q", &OrderedQueryOptions::default())
        .unwrap();
    assert_eq!(ord.entries.len(), 1);
    assert_eq!(ord.entries[0].primary_key, b"tiered_key");

    // B1: BOTH pre-trim and post-checkpoint Tantivy docs MUST be searchable!
    let restored_search = SearchEngine::open(
        &target,
        Arc::clone(&restored_st) as Arc<dyn StorageEngine>,
        SearchConfig::default(),
    )
    .unwrap();
    let h1 = restored_search
        .search(&SearchQuery {
            query: "BeforeLogTrim_8811".to_owned(),
            mode: SearchMode::LiteralSubstring,
            namespace: Some("b1".to_owned()),
            kind: None,
            limit: 5,
        })
        .unwrap();
    assert_eq!(h1.hits.len(), 1);
    let h2 = restored_search
        .search(&SearchQuery {
            query: "AfterCheckpoint_9922".to_owned(),
            mode: SearchMode::LiteralSubstring,
            namespace: Some("b1".to_owned()),
            kind: None,
            limit: 5,
        })
        .unwrap();
    assert_eq!(h2.hits.len(), 1);
}

#[test]
fn restore_rejects_unsupported_and_incomplete_generations() {
    let fixture = TempDir::new().unwrap();
    let source = fixture.path().join("source");
    let backup = fixture.path().join("backup");
    let target = fixture.path().join("restored");
    let storage = Arc::new(
        RocksDbStorage::open(&source, StorageConfig::default(), Arc::new(NoopPublisher)).unwrap(),
    );
    let search = SearchEngine::open(
        &source,
        storage.clone() as Arc<dyn StorageEngine>,
        SearchConfig::default(),
    )
    .unwrap();
    let manifest =
        create_full_backup_with_search(storage.as_ref(), Some(&search), &backup).unwrap();
    let manifest_path = backup.join("manifest.json");
    let original_manifest = fs::read(&manifest_path).unwrap();
    let mut wrong_version = manifest.clone();
    wrong_version.format_version += 1;
    fs::write(&manifest_path, serde_json::to_vec(&wrong_version).unwrap()).unwrap();

    assert_restore_corruption(&backup, &[], &target, "unsupported backup manifest");

    // A populated target takes precedence over a bad manifest.
    fs::create_dir(&target).unwrap();
    fs::write(target.join("marker"), b"keep").unwrap();
    let err = restore_clean_room(&backup, &[], &target).unwrap_err();
    assert!(matches!(err, MembusError::InvalidArgument(_)), "{err:?}");
    assert_eq!(fs::read(target.join("marker")).unwrap(), b"keep");
    fs::remove_file(target.join("marker")).unwrap();
    fs::write(&manifest_path, original_manifest).unwrap();

    let checkpoint = backup.join("checkpoint");
    let held_checkpoint = fixture.path().join("held-checkpoint");
    fs::rename(&checkpoint, &held_checkpoint).unwrap();
    assert_restore_corruption(&backup, &[], &target, "checkpoint directory is missing");
    fs::rename(&held_checkpoint, &checkpoint).unwrap();

    let search_dir = backup.join("search");
    let held_search = fixture.path().join("held-search");
    fs::rename(&search_dir, &held_search).unwrap();
    assert_restore_corruption(&backup, &[], &target, "search directory is missing");
    fs::rename(&held_search, &search_dir).unwrap();

    let search_entry = manifest
        .search_files
        .iter()
        .find(|file| file.size_bytes > 0)
        .unwrap();
    let search_file = search_dir.join(&search_entry.rel_path);
    let original_search = fs::read(&search_file).unwrap();
    let mut altered_search = original_search.clone();
    altered_search[0] ^= 1;
    fs::write(&search_file, altered_search).unwrap();
    assert_restore_corruption(&backup, &[], &target, "SHA-256 mismatch");
    fs::write(&search_file, original_search).unwrap();

    let delta_path = fixture.path().join("delta.json");
    let mut delta =
        export_incremental_delta(storage.as_ref(), manifest.checkpoint_seq, &delta_path).unwrap();
    delta.format_version += 1;
    fs::write(&delta_path, serde_json::to_vec(&delta).unwrap()).unwrap();
    assert_restore_corruption(
        &backup,
        std::slice::from_ref(&delta_path),
        &target,
        "unsupported delta bundle",
    );
    fs::write(&delta_path, b"{").unwrap();
    assert_restore_corruption(&backup, &[delta_path], &target, "corrupt delta bundle JSON");

    assert!(fs::read_dir(&target).unwrap().next().is_none());
    let report = restore_clean_room(&backup, &[], &target).unwrap();
    assert_eq!(
        report.files_verified,
        manifest.files.len() + manifest.search_files.len()
    );
}

#[test]
fn restore_checks_delta_coverage_and_preserves_empty_target_on_replay_failure() {
    let fixture = TempDir::new().unwrap();
    let source = fixture.path().join("source");
    let backup = fixture.path().join("backup");
    let targets = fixture.path().join("targets");
    let target = targets.join("restored");
    fs::create_dir_all(&target).unwrap();
    let storage =
        RocksDbStorage::open(&source, StorageConfig::default(), Arc::new(NoopPublisher)).unwrap();
    storage
        .put(
            "app",
            b"checkpoint",
            b"base",
            Ack::Flush,
            ExpectedVersion::Any,
        )
        .unwrap();
    let manifest = create_full_backup(&storage, &backup).unwrap();

    storage
        .put("app", b"first", b"one", Ack::Flush, ExpectedVersion::Any)
        .unwrap();
    let first_seq = storage.latest_seq();
    let overlap = fixture.path().join("overlap.json");
    let overlap_bundle = export_incremental_delta(&storage, 0, &overlap).unwrap();
    assert!(overlap_bundle
        .entries
        .iter()
        .any(|entry| entry.seq <= manifest.checkpoint_seq));
    storage
        .put("app", b"second", b"two", Ack::Flush, ExpectedVersion::Any)
        .unwrap();
    let next = fixture.path().join("next.json");
    export_incremental_delta(&storage, first_seq, &next).unwrap();

    let err = restore_clean_room(&backup, std::slice::from_ref(&next), &target).unwrap_err();
    assert!(
        matches!(err, MembusError::Gap { earliest_available_seq, current_epoch }
        if earliest_available_seq == first_seq + 1 && current_epoch == manifest.db_epoch),
        "{err:?}"
    );
    assert_eq!(fs::read_dir(&targets).unwrap().count(), 1);
    assert!(fs::read_dir(&target).unwrap().next().is_none());

    assert_restore_corruption(
        &backup,
        &[overlap.clone(), overlap.clone()],
        &target,
        "duplicate delta seq",
    );
    assert_eq!(fs::read_dir(&targets).unwrap().count(), 1);
    assert!(fs::read_dir(&target).unwrap().next().is_none());

    let foreign = RocksDbStorage::open(
        &fixture.path().join("foreign"),
        StorageConfig::default(),
        Arc::new(NoopPublisher),
    )
    .unwrap();
    let foreign_path = fixture.path().join("foreign.json");
    let foreign_bundle = export_incremental_delta(&foreign, 0, &foreign_path).unwrap();
    assert_ne!(foreign_bundle.db_epoch, manifest.db_epoch);
    assert_restore_corruption(
        &backup,
        &[foreign_path],
        &target,
        "does not match backup epoch",
    );

    let report = restore_clean_room(&backup, &[overlap, next], &target).unwrap();
    assert_eq!(report.deltas_replayed, 2);
    assert_eq!(report.restored_seq, storage.latest_seq());
    assert_eq!(fs::read_dir(&targets).unwrap().count(), 1);
    let restored =
        RocksDbStorage::open(&target, StorageConfig::default(), Arc::new(NoopPublisher)).unwrap();
    for (key, expected) in [
        (b"checkpoint".as_slice(), b"base".as_slice()),
        (b"first", b"one"),
        (b"second", b"two"),
    ] {
        assert_eq!(restored.get("app", key).unwrap().unwrap().value, expected);
    }
}

fn assert_restore_corruption(backup: &Path, deltas: &[PathBuf], target: &Path, message: &str) {
    let err = restore_clean_room(backup, deltas, target).unwrap_err();
    assert!(
        matches!(&err, MembusError::Corruption(details) if details.contains(message)),
        "{err:?}"
    );
}

fn seal_delta_bundle(bundle: &mut membus::DeltaBundle) {
    use sha2::{Digest, Sha256};

    let mut hasher = Sha256::new();
    hasher.update(bundle.format_version.to_be_bytes());
    hasher.update(bundle.db_epoch.to_be_bytes());
    hasher.update(bundle.from_seq.to_be_bytes());
    hasher.update(bundle.through_seq.to_be_bytes());
    let entries_json = serde_json::to_vec(&bundle.entries).unwrap();
    hasher.update(&entries_json);
    let digest: [u8; 32] = hasher.finalize().into();
    bundle.bundle_sha256_hex = digest.iter().map(|b| format!("{b:02x}")).collect();
}

#[test]
fn delta_bundle_interval_contract_rejects_inconsistent_extents_and_accepts_valid_controls() {
    let fixture = TempDir::new().unwrap();
    let storage = RocksDbStorage::open(
        &fixture.path().join("src"),
        StorageConfig {
            bg_sync_interval: None,
            ..Default::default()
        },
        Arc::new(NoopPublisher),
    )
    .unwrap();

    storage
        .put("app", b"k0", b"base", Ack::Flush, ExpectedVersion::Any)
        .unwrap();
    let backup = fixture.path().join("backup");
    let manifest = create_full_backup(&storage, &backup).unwrap();

    // Positive control 1: empty interval (from_seq == through_seq, zero entries).
    let empty_path = fixture.path().join("empty.json");
    let empty = export_incremental_delta(&storage, manifest.checkpoint_seq, &empty_path).unwrap();
    assert_eq!(empty.from_seq, empty.through_seq);
    assert!(empty.entries.is_empty());
    let empty_target = fixture.path().join("restore-empty");
    let report = restore_clean_room(&backup, &[empty_path], &empty_target).unwrap();
    assert_eq!(report.deltas_replayed, 0);

    // Add two post-checkpoint writes and export overlapping bundle.
    let s1 = storage
        .put("app", b"k1", b"one", Ack::Flush, ExpectedVersion::Any)
        .unwrap()
        .seq;
    let s2 = storage
        .put("app", b"k2", b"two", Ack::Flush, ExpectedVersion::Any)
        .unwrap()
        .seq;
    let valid_path = fixture.path().join("valid.json");
    let valid = export_incremental_delta(&storage, 0, &valid_path).unwrap();
    assert!(valid.entries.len() >= 3);

    // Positive control 2: checkpoint overlap + sparse coverage within (from_seq, through_seq].
    let mut sparse = valid.clone();
    sparse.through_seq = s2 + 5;
    sparse
        .entries
        .retain(|e| e.seq == manifest.checkpoint_seq || e.seq == s2);
    seal_delta_bundle(&mut sparse);
    let sparse_path = fixture.path().join("sparse.json");
    fs::write(&sparse_path, serde_json::to_vec_pretty(&sparse).unwrap()).unwrap();
    let sparse_target = fixture.path().join("restore-sparse");
    let sparse_report = restore_clean_room(&backup, &[sparse_path], &sparse_target).unwrap();
    assert_eq!(sparse_report.deltas_replayed, 1);

    // Negative control 1: digest-valid inverted interval (from_seq > through_seq).
    let mut inverted = empty.clone();
    inverted.from_seq = manifest.checkpoint_seq;
    inverted.through_seq = manifest.checkpoint_seq - 1;
    seal_delta_bundle(&mut inverted);
    let inverted_path = fixture.path().join("inverted.json");
    fs::write(
        &inverted_path,
        serde_json::to_vec_pretty(&inverted).unwrap(),
    )
    .unwrap();
    assert_restore_corruption(
        &backup,
        &[inverted_path],
        &fixture.path().join("restore-inverted"),
        "inverted interval",
    );

    // Negative control 2: digest-valid bundle with entry.seq <= from_seq.
    let mut below_from = valid.clone();
    below_from.from_seq = s1;
    below_from.through_seq = s2;
    seal_delta_bundle(&mut below_from);
    let below_path = fixture.path().join("below.json");
    fs::write(&below_path, serde_json::to_vec_pretty(&below_from).unwrap()).unwrap();
    assert_restore_corruption(
        &backup,
        &[below_path],
        &fixture.path().join("restore-below"),
        "outside declared interval",
    );

    // Negative control 3: digest-valid bundle with entry.seq > through_seq.
    let mut above_through = valid;
    above_through.from_seq = manifest.checkpoint_seq;
    above_through.through_seq = s1;
    above_through.entries.retain(|e| e.seq >= s1);
    seal_delta_bundle(&mut above_through);
    let above_path = fixture.path().join("above.json");
    fs::write(
        &above_path,
        serde_json::to_vec_pretty(&above_through).unwrap(),
    )
    .unwrap();
    assert_restore_corruption(
        &backup,
        &[above_path],
        &fixture.path().join("restore-above"),
        "outside declared interval",
    );
}

#[test]
fn commit_tx_shared_commit_version_persists_through_backup_restore() {
    use membus::{MutationOp, WriteMutation};

    let fixture = TempDir::new().unwrap();
    let storage = RocksDbStorage::open(
        &fixture.path().join("src"),
        StorageConfig {
            bg_sync_interval: None,
            ..Default::default()
        },
        Arc::new(NoopPublisher),
    )
    .unwrap();

    storage
        .put("app", b"base", b"0", Ack::Flush, ExpectedVersion::Any)
        .unwrap();
    let backup = fixture.path().join("backup");
    let manifest = create_full_backup(&storage, &backup).unwrap();

    // I1: Multi-mutation transaction returns versions == [seq, seq] and both keys read back at seq.
    let tx = storage
        .commit_tx(
            &[],
            &[
                WriteMutation {
                    namespace: "app".to_owned(),
                    key: b"k-a".to_vec(),
                    op: MutationOp::Put {
                        value: b"va".to_vec(),
                    },
                },
                WriteMutation {
                    namespace: "app".to_owned(),
                    key: b"k-b".to_vec(),
                    op: MutationOp::Put {
                        value: b"vb".to_vec(),
                    },
                },
            ],
            Ack::Flush,
        )
        .unwrap();
    assert_eq!(tx.versions, vec![tx.seq, tx.seq]);
    assert_eq!(
        storage.get("app", b"k-a").unwrap().unwrap().meta.version,
        tx.seq
    );
    assert_eq!(
        storage.get("app", b"k-b").unwrap().unwrap().meta.version,
        tx.seq
    );

    // I2: Backup restore preserves shared version grouping across replayed transactions.
    let delta_path = fixture.path().join("tx-delta.json");
    export_incremental_delta(&storage, manifest.checkpoint_seq, &delta_path).unwrap();
    let target = fixture.path().join("restored");
    restore_clean_room(&backup, &[delta_path], &target).unwrap();

    let restored = RocksDbStorage::open(
        &target,
        StorageConfig {
            bg_sync_interval: None,
            ..Default::default()
        },
        Arc::new(NoopPublisher),
    )
    .unwrap();
    let va = restored.get("app", b"k-a").unwrap().unwrap().meta.version;
    let vb = restored.get("app", b"k-b").unwrap().unwrap().meta.version;
    assert_eq!(
        va, vb,
        "restored transaction mutations must keep one shared KV version"
    );
}
