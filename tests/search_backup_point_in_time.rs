use std::fs;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;

use membus::storage::{NoopPublisher, RocksDbStorage, StorageConfig, StorageEngine};
use membus::types::{
    Ack, ExpectedVersion, SearchDocument, SearchLogOp, SearchMode, SearchQuery, SearchVisibility,
};
use membus::{
    create_cold_backup, create_full_backup_with_search, restore_clean_room, BackupManifest,
    SearchConfig, SearchEngine, StorageTierConfig,
};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

fn open_storage(dir: &std::path::Path) -> Arc<RocksDbStorage> {
    Arc::new(
        RocksDbStorage::open(
            dir,
            StorageConfig {
                bg_sync_interval: None,
                ..Default::default()
            },
            Arc::new(NoopPublisher),
        )
        .expect("open rocksdb storage"),
    )
}

#[test]
fn backup_search_copy_matches_checkpoint_stamp_under_concurrent_writes() {
    let root = TempDir::new().unwrap();
    let hot = root.path().join("hot");
    let cold = root.path().join("cold");
    fs::create_dir_all(&hot).unwrap();
    fs::create_dir_all(&cold).unwrap();

    let mut tiers = StorageTierConfig::new(hot.clone());
    tiers.cold_blob_root = Some(cold.clone());
    let storage = Arc::new(
        RocksDbStorage::open_tiered(
            tiers,
            StorageConfig {
                bg_sync_interval: None,
                ..Default::default()
            },
            Arc::new(NoopPublisher),
        )
        .unwrap(),
    );
    let search = Arc::new(
        SearchEngine::open(
            &hot,
            Arc::clone(&storage) as Arc<dyn StorageEngine>,
            SearchConfig {
                commit_interval_ms: 15,
                max_buffered_docs: 4,
                ..Default::default()
            },
        )
        .unwrap(),
    );

    // Seed initial docs before concurrent stress.
    for i in 0..10u64 {
        let doc = SearchDocument {
            namespace: "pit".to_owned(),
            doc_id: format!("seed/{i}"),
            kind: "note".to_owned(),
            title: format!("Seed {i}"),
            tags: vec![],
            body: format!("PitConcurrentSeed_{i}"),
            visibility: SearchVisibility::Public,
        };
        let commit = storage
            .put_indexed(
                "pit",
                format!("seed/{i}").as_bytes(),
                b"v",
                Ack::Flush,
                ExpectedVersion::Any,
                None,
                Some(&SearchLogOp::Index(doc.clone())),
            )
            .unwrap();
        search
            .ingest_committed_op(commit.seq, 0, commit.epoch, SearchLogOp::Index(doc))
            .unwrap();
    }
    search.flush_sync().unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let stop_w = Arc::clone(&stop);
    let st_w = Arc::clone(&storage);
    let se_w = Arc::clone(&search);
    let writer = thread::spawn(move || {
        let mut n = 0u64;
        while !stop_w.load(Ordering::Acquire) {
            let doc = SearchDocument {
                namespace: "pit".to_owned(),
                doc_id: format!("live/{n}"),
                kind: "note".to_owned(),
                title: format!("Live {n}"),
                tags: vec![],
                body: format!("PitConcurrentLive_{n}"),
                visibility: SearchVisibility::Public,
            };
            let commit = st_w
                .put_indexed(
                    "pit",
                    format!("live/{n}").as_bytes(),
                    b"v",
                    Ack::Flush,
                    ExpectedVersion::Any,
                    None,
                    Some(&SearchLogOp::Index(doc.clone())),
                )
                .unwrap();
            let _ = se_w.ingest_committed_op(commit.seq, 0, commit.epoch, SearchLogOp::Index(doc));
            n += 1;
            if n > 120 {
                break;
            }
        }
    });

    // Capture multiple online cold backups while the writer is actively committing.
    for round in 0..3 {
        let name = format!("pit-{round}");
        let manifest = create_cold_backup(storage.as_ref(), Some(search.as_ref()), &name).unwrap();
        assert!(!manifest.search_files.is_empty());

        let restore_dir = root.path().join(format!("restore-{round}"));
        let backup_path = cold.join("checkpoints").join(&name);
        let report = restore_clean_room(&backup_path, &[], &restore_dir).unwrap();
        // A clean point-in-time backup needs zero ghost reconciliation on restore.
        assert!(!report.search_index_reconciled);
        assert_eq!(report.search_committed_seq, report.restored_seq);
    }

    stop.store(true, Ordering::Release);
    writer.join().unwrap();
}

fn rehash_manifest_search_files(backup_dir: &std::path::Path) {
    let manifest_path = backup_dir.join("manifest.json");
    let mut manifest: BackupManifest =
        serde_json::from_slice(&fs::read(&manifest_path).unwrap()).unwrap();
    let search_root = backup_dir.join("search");
    let mut entries = Vec::new();
    for entry in fs::read_dir(&search_root).unwrap() {
        let entry = entry.unwrap();
        if entry.file_type().unwrap().is_file() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name == ".tantivy-writer.lock" || name == ".tantivy-meta.lock" {
                continue;
            }
            let bytes = fs::read(entry.path()).unwrap();
            let digest: [u8; 32] = Sha256::digest(&bytes).into();
            let sha = membus::types::encode_sha256_hex(&digest);
            entries.push(membus::FileChecksum {
                rel_path: name,
                size_bytes: bytes.len() as u64,
                sha256_hex: sha,
            });
        }
    }
    entries.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    manifest.search_files = entries;
    fs::write(
        &manifest_path,
        serde_json::to_vec_pretty(&manifest).unwrap(),
    )
    .unwrap();
}

#[test]
fn restored_index_has_no_docs_above_restored_checkpoint_and_revoke_prefix_removes_all() {
    let origin_dir = TempDir::new().unwrap();
    let backup1_dir = TempDir::new().unwrap();
    let backup2_dir = TempDir::new().unwrap();
    let restore_dir = TempDir::new().unwrap();

    let storage = open_storage(origin_dir.path());
    let search = SearchEngine::open(
        origin_dir.path(),
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        SearchConfig::default(),
    )
    .unwrap();

    // Commit doc 1 and take Backup 1 (checkpoint at seq S1).
    let doc1 = SearchDocument {
        namespace: "sec".to_owned(),
        doc_id: "secret/keep-1".to_owned(),
        kind: "doc".to_owned(),
        title: "Before Cut".to_owned(),
        tags: vec![],
        body: "GhostWindowToken before".to_owned(),
        visibility: SearchVisibility::Public,
    };
    storage
        .put_indexed(
            "sec",
            b"secret/keep-1",
            b"v1",
            Ack::Flush,
            ExpectedVersion::Any,
            None,
            Some(&SearchLogOp::Index(doc1)),
        )
        .unwrap();
    search.flush_sync().unwrap();
    let b1 = backup1_dir.path().join("b1");
    create_full_backup_with_search(storage.as_ref(), Some(&search), &b1).unwrap();

    // Commit ghost docs 2 & 3 AFTER Backup 1's checkpoint and capture Backup 2's newer search/.
    for idx in 2..=3u64 {
        let ghost = SearchDocument {
            namespace: "sec".to_owned(),
            doc_id: format!("secret/ghost-{idx}"),
            kind: "doc".to_owned(),
            title: format!("Ghost {idx}"),
            tags: vec![],
            body: format!("GhostWindowToken ghost_{idx}"),
            visibility: SearchVisibility::Public,
        };
        storage
            .put_indexed(
                "sec",
                format!("secret/ghost-{idx}").as_bytes(),
                b"v",
                Ack::Flush,
                ExpectedVersion::Any,
                None,
                Some(&SearchLogOp::Index(ghost)),
            )
            .unwrap();
    }
    search.flush_sync().unwrap();
    let b2 = backup2_dir.path().join("b2");
    create_full_backup_with_search(storage.as_ref(), Some(&search), &b2).unwrap();
    drop(search);

    // Synthesize a pre-fix skewed backup: Backup 1's RocksDB checkpoint paired with Backup 2's
    // ahead-of-checkpoint search/ directory (with valid manifest hashes).
    fs::remove_dir_all(b1.join("search")).unwrap();
    fs::create_dir_all(b1.join("search")).unwrap();
    for entry in fs::read_dir(b2.join("search")).unwrap() {
        let entry = entry.unwrap();
        if entry.file_type().unwrap().is_file() {
            fs::copy(entry.path(), b1.join("search").join(entry.file_name())).unwrap();
        }
    }
    rehash_manifest_search_files(&b1);

    // Restore MUST detect the stamp mismatch, strip docs with doc_seq > checkpoint_seq, and report it.
    let target = restore_dir.path().join("restored");
    let report = restore_clean_room(&b1, &[], &target).unwrap();
    assert!(report.search_index_reconciled);

    let restored = open_storage(&target);
    let restored_search = SearchEngine::open(
        &target,
        Arc::clone(&restored) as Arc<dyn StorageEngine>,
        SearchConfig::default(),
    )
    .unwrap();

    // Only doc 1 may exist; ghost docs 2 & 3 MUST be absent.
    let before_revoke = restored_search
        .search(&SearchQuery {
            namespace: Some("sec".to_owned()),
            query: "GhostWindowToken".to_owned(),
            mode: SearchMode::LiteralSubstring,
            kind: None,
            limit: 20,
        })
        .unwrap();
    assert_eq!(before_revoke.hits.len(), 1);
    assert_eq!(before_revoke.hits[0].doc_id, "secret/keep-1");

    // RevokePrefix on "secret/" MUST leave zero hits (no ghost doc above restored seq can survive).
    let revoke_op = SearchLogOp::RevokePrefix {
        namespace: "sec".to_owned(),
        prefix: "secret/".to_owned(),
    };
    let revoke_commit = restored
        .append_search_log_op(revoke_op.clone(), Ack::Flush)
        .unwrap();
    restored_search
        .ingest_committed_op(revoke_commit.seq, 0, revoke_commit.epoch, revoke_op)
        .unwrap();
    restored_search.flush_sync().unwrap();

    let after_revoke = restored_search
        .search(&SearchQuery {
            namespace: Some("sec".to_owned()),
            query: "GhostWindowToken".to_owned(),
            mode: SearchMode::LiteralSubstring,
            kind: None,
            limit: 20,
        })
        .unwrap();
    assert_eq!(after_revoke.hits.len(), 0);
}

#[test]
fn backup_drains_default_log_merge_policy_merges_and_resumes_cleanly() {
    let root = TempDir::new().unwrap();
    let origin = root.path().join("origin");
    fs::create_dir_all(&origin).unwrap();

    let storage = open_storage(&origin);
    let search = SearchEngine::open(
        &origin,
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        SearchConfig {
            commit_interval_ms: 10,
            max_buffered_docs: 1,
            ..Default::default()
        },
    )
    .unwrap();

    // Commit 10 distinct single-segment batches so Tantivy's default LogMergePolicy
    // (min_num_segments = 8) schedules real background merge threads right before backup.
    for batch in 0..10u64 {
        for j in 0..5u64 {
            let doc = SearchDocument {
                namespace: "merge".to_owned(),
                doc_id: format!("b{batch}/d{j}"),
                kind: "doc".to_owned(),
                title: format!("MergeBatch {batch} Doc {j}"),
                tags: vec![],
                body: format!("MergeDrainToken batch_{batch} item_{j}"),
                visibility: SearchVisibility::Public,
            };
            let commit = storage
                .put_indexed(
                    "merge",
                    format!("b{batch}/d{j}").as_bytes(),
                    b"v",
                    Ack::Flush,
                    ExpectedVersion::Any,
                    None,
                    Some(&SearchLogOp::Index(doc.clone())),
                )
                .unwrap();
            search
                .ingest_committed_op(commit.seq, 0, commit.epoch, SearchLogOp::Index(doc))
                .unwrap();
        }
        search.flush_sync().unwrap();
    }

    // Immediately trigger online backup right as the 8+ segment merge is in flight.
    let backup_dir = root.path().join("backup-after-merges");
    let manifest =
        create_full_backup_with_search(storage.as_ref(), Some(&search), &backup_dir).unwrap();
    assert!(!manifest.search_files.is_empty());

    // Restore and verify clean point-in-time consistency (zero ghost reconciliation needed).
    let restore_dir = root.path().join("restored");
    let report = restore_clean_room(&backup_dir, &[], &restore_dir).unwrap();
    assert!(!report.search_index_reconciled);
    assert_eq!(report.search_committed_seq, report.restored_seq);

    let restored_storage = open_storage(&restore_dir);
    let restored_search = SearchEngine::open(
        &restore_dir,
        Arc::clone(&restored_storage) as Arc<dyn StorageEngine>,
        SearchConfig::default(),
    )
    .unwrap();
    let restored_hits = restored_search
        .search(&SearchQuery {
            namespace: Some("merge".to_owned()),
            query: "MergeDrainToken".to_owned(),
            mode: SearchMode::LiteralSubstring,
            kind: None,
            limit: 100,
        })
        .unwrap();
    assert_eq!(restored_hits.hits.len(), 50);

    // Verify the live SearchEngine rebuilt its writer cleanly after unpausing.
    let post_doc = SearchDocument {
        namespace: "merge".to_owned(),
        doc_id: "post-backup/1".to_owned(),
        kind: "doc".to_owned(),
        title: "PostBackup".to_owned(),
        tags: vec![],
        body: "PostBackupResumeToken".to_owned(),
        visibility: SearchVisibility::Public,
    };
    let post_commit = storage
        .put_indexed(
            "merge",
            b"post-backup/1",
            b"v",
            Ack::Flush,
            ExpectedVersion::Any,
            None,
            Some(&SearchLogOp::Index(post_doc.clone())),
        )
        .unwrap();
    search
        .ingest_committed_op(
            post_commit.seq,
            0,
            post_commit.epoch,
            SearchLogOp::Index(post_doc),
        )
        .unwrap();
    search.flush_sync().unwrap();
    let live_hits = search
        .search(&SearchQuery {
            namespace: Some("merge".to_owned()),
            query: "PostBackupResumeToken".to_owned(),
            mode: SearchMode::LiteralSubstring,
            kind: None,
            limit: 10,
        })
        .unwrap();
    assert_eq!(live_hits.hits.len(), 1);
}
