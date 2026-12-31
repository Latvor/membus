use std::collections::BTreeMap;
use std::fs;
use std::sync::Arc;

use membus::mesh::{MeshPeerWatermark, META_KEY_MESH_PUB_SEQ, META_PREFIX_MESH_PEER};
use membus::storage::{
    decode_restore_lineage, NoopPublisher, RocksDbStorage, StorageConfig, StorageEngine,
    META_KEY_RESTORE_LINEAGE,
};
use membus::types::{
    Ack, ExpectedVersion, MembusError, MutationOp, ReplicatedDelta, ReplicationStamp,
    SearchDocument, SearchLogOp, SearchMode, SearchQuery, SearchVisibility,
};
use membus::{
    create_full_backup, create_full_backup_with_search, export_incremental_delta,
    restore_clean_room, SearchConfig, SearchEngine,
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
fn restore_rotates_epoch_and_records_lineage() {
    let origin_dir = TempDir::new().unwrap();
    let backup_dir = TempDir::new().unwrap();
    let delta_dir = TempDir::new().unwrap();
    let restore_dir = TempDir::new().unwrap();

    let storage = open_storage(origin_dir.path());
    storage
        .put("app", b"k1", b"v1", Ack::Flush, ExpectedVersion::Any)
        .unwrap();
    let full_dest = backup_dir.path().join("full");
    let manifest = create_full_backup(storage.as_ref(), &full_dest).unwrap();

    storage
        .put("app", b"k2", b"v2", Ack::Flush, ExpectedVersion::Any)
        .unwrap();
    let delta_path = delta_dir.path().join("delta1.json");
    let bundle =
        export_incremental_delta(storage.as_ref(), manifest.checkpoint_seq, &delta_path).unwrap();

    let target = restore_dir.path().join("restored");
    let report = restore_clean_room(&full_dest, &[delta_path], &target).unwrap();
    assert_eq!(report.origin_epoch, manifest.db_epoch);
    assert_ne!(report.db_epoch, manifest.db_epoch);
    assert_eq!(report.deltas_replayed, 1);

    let restored = open_storage(&target);
    assert_eq!(restored.epoch(), report.db_epoch);
    assert_ne!(restored.epoch(), manifest.db_epoch);
    assert_eq!(restored.get("app", b"k2").unwrap().unwrap().value, b"v2");

    let lineage_raw = restored
        .meta_get(META_KEY_RESTORE_LINEAGE)
        .unwrap()
        .expect("restore:lineage must be persisted");
    let lineage = decode_restore_lineage(&lineage_raw).unwrap();
    assert_eq!(lineage.len(), 1);
    assert_eq!(lineage[0].origin_epoch, manifest.db_epoch);
    assert_eq!(lineage[0].new_epoch, report.db_epoch);
    assert_eq!(lineage[0].checkpoint_seq, manifest.checkpoint_seq);
    assert_eq!(lineage[0].covered_origin_seq, bundle.through_seq);
    assert_eq!(lineage[0].restored_seq, report.restored_seq);
}

#[test]
fn rotation_preserves_all_trim_fences() {
    let origin_dir = TempDir::new().unwrap();
    let backup_dir = TempDir::new().unwrap();
    let restore_dir = TempDir::new().unwrap();

    let storage = open_storage(origin_dir.path());
    let search = SearchEngine::open(
        origin_dir.path(),
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        SearchConfig::default(),
    )
    .unwrap();
    for i in 0..4u64 {
        let doc = SearchDocument {
            namespace: "ns".to_owned(),
            doc_id: format!("doc-{i}"),
            kind: "note".to_owned(),
            title: format!("Title {i}"),
            tags: vec![],
            body: format!("WatermarkFenceToken_{i}"),
            visibility: SearchVisibility::Public,
        };
        storage
            .put_indexed(
                "ns",
                format!("k{i}").as_bytes(),
                b"val",
                Ack::Flush,
                ExpectedVersion::Any,
                None,
                Some(&SearchLogOp::Index(doc)),
            )
            .unwrap();
    }
    let committed = search.flush_sync().unwrap();
    let ep = storage.epoch();

    // Seed mesh:pub_seq and a mesh:peer:<peer> watermark at the origin epoch before backup.
    let mut pub_raw = [0u8; 16];
    pub_raw[..8].copy_from_slice(&ep.to_be_bytes());
    pub_raw[8..16].copy_from_slice(&2u64.to_be_bytes());
    storage
        .meta_put(META_KEY_MESH_PUB_SEQ, &pub_raw, true)
        .unwrap();

    let peer_wm = MeshPeerWatermark {
        peer_id: "peer-alpha".to_owned(),
        remote_epoch: 999,
        last_origin_seq: 1,
        local_epoch: Some(ep),
        outbound_acked_seq: Some(3),
        updated_at_ms: 1_700_000_000_000,
    };
    let mut peer_key = META_PREFIX_MESH_PEER.to_vec();
    peer_key.extend_from_slice(b"peer-alpha");
    storage
        .meta_put(&peer_key, &serde_json::to_vec(&peer_wm).unwrap(), true)
        .unwrap();

    // Seed backup:last_seq at the origin epoch before capturing the backup.
    let mut bkp_raw = [0u8; 16];
    bkp_raw[..8].copy_from_slice(&ep.to_be_bytes());
    bkp_raw[8..16].copy_from_slice(&1u64.to_be_bytes());
    storage
        .meta_put(membus::backup::BACKUP_META_KEY_LAST_SEQ, &bkp_raw, true)
        .unwrap();

    let before_map: BTreeMap<String, u64> = storage
        .list_log_watermarks()
        .unwrap()
        .into_iter()
        .map(|w| (w.name, w.seq))
        .collect();
    assert_eq!(before_map.get("search:checkpoint"), Some(&committed));
    assert_eq!(before_map.get("backup:last_seq"), Some(&1));
    assert_eq!(before_map.get("mesh:pub_seq"), Some(&2));
    assert_eq!(before_map.get("mesh:peer:peer-alpha"), Some(&3));

    let full_dest = backup_dir.path().join("full");
    create_full_backup_with_search(storage.as_ref(), Some(&search), &full_dest).unwrap();
    drop(search);

    let target = restore_dir.path().join("restored");
    let report = restore_clean_room(&full_dest, &[], &target).unwrap();
    assert_ne!(report.db_epoch, ep);

    let restored = open_storage(&target);
    let after_map: BTreeMap<String, u64> = restored
        .list_log_watermarks()
        .unwrap()
        .into_iter()
        .map(|w| (w.name, w.seq))
        .collect();
    // Invariant I5: multiset of (kind, seq) returned by list_log_watermarks is identical across rotation.
    assert_eq!(before_map, after_map);

    // Confirm safe trim refuses to discard log entries still protected by the rotated watermarks.
    assert!(restored.safe_trim_log_before(3, false).is_err());
}

#[test]
fn restored_store_refuses_origin_delta_chain_continuation() {
    let origin_dir = TempDir::new().unwrap();
    let backup_dir = TempDir::new().unwrap();
    let delta_dir = TempDir::new().unwrap();
    let restore1_dir = TempDir::new().unwrap();
    let restore2_dir = TempDir::new().unwrap();

    let origin = open_storage(origin_dir.path());
    origin
        .put("app", b"k1", b"v1", Ack::Flush, ExpectedVersion::Any)
        .unwrap();
    let full_origin = backup_dir.path().join("full_origin");
    let manifest_origin = create_full_backup(origin.as_ref(), &full_origin).unwrap();

    let target1 = restore1_dir.path().join("restored1");
    let report1 = restore_clean_room(&full_origin, &[], &target1).unwrap();
    let restored = open_storage(&target1);
    assert_eq!(restored.epoch(), report1.db_epoch);
    assert_ne!(restored.epoch(), manifest_origin.db_epoch);

    // Export a delta from the rotated restored store; its epoch is the NEW incarnation epoch.
    restored
        .put(
            "app",
            b"k2",
            b"after-restore",
            Ack::Flush,
            ExpectedVersion::Any,
        )
        .unwrap();
    let rotated_delta_path = delta_dir.path().join("delta_rotated.json");
    let rotated_bundle = export_incremental_delta(
        restored.as_ref(),
        manifest_origin.checkpoint_seq,
        &rotated_delta_path,
    )
    .unwrap();
    assert_eq!(rotated_bundle.db_epoch, report1.db_epoch);
    assert_ne!(rotated_bundle.db_epoch, manifest_origin.db_epoch);

    // Feeding the rotated delta back onto the origin backup MUST fail closed (epoch mismatch).
    let err = restore_clean_room(
        &full_origin,
        &[rotated_delta_path],
        &restore2_dir.path().join("should_fail"),
    )
    .unwrap_err();
    assert!(matches!(err, MembusError::Corruption(_)));
}

#[test]
fn replicated_entries_keep_origin_stamp_after_restore() {
    let origin_dir = TempDir::new().unwrap();
    let backup_dir = TempDir::new().unwrap();
    let delta_dir = TempDir::new().unwrap();
    let restore_dir = TempDir::new().unwrap();

    let origin = open_storage(origin_dir.path());
    origin
        .put("app", b"base", b"0", Ack::Flush, ExpectedVersion::Any)
        .unwrap();
    let full_dest = backup_dir.path().join("full");
    let manifest = create_full_backup(origin.as_ref(), &full_dest).unwrap();

    let val = b"replicated-payload".to_vec();
    let stamp = ReplicationStamp {
        timestamp_ms: 1_900_000_000_123,
        origin_node_id: "peer-remote-7".to_owned(),
        origin_seq: 42,
        value_sha256: Sha256::digest(&val).into(),
    };
    let rep_delta = ReplicatedDelta {
        stamp: stamp.clone(),
        namespace: "app".to_owned(),
        key: b"rep-key".to_vec(),
        op: MutationOp::Put { value: val.clone() },
        preserve_indexes: false,
        indexes: None,
        search_op: None,
        idempotency_receipt: None,
    };
    let apply_res = origin
        .apply_replicated_delta("node-local", &rep_delta, Ack::Flush)
        .unwrap();
    assert!(apply_res.applied);

    let delta_path = delta_dir.path().join("rep_delta.json");
    export_incremental_delta(origin.as_ref(), manifest.checkpoint_seq, &delta_path).unwrap();

    let target = restore_dir.path().join("restored");
    let report = restore_clean_room(&full_dest, &[delta_path], &target).unwrap();
    assert_eq!(report.deltas_replayed, 1);

    let restored = open_storage(&target);
    assert_eq!(restored.get("app", b"rep-key").unwrap().unwrap().value, val);

    // Inspect restored CF_LOG to verify replicated=true and original origin_stamp survived intact.
    let page = restored
        .scan_deltas_after(manifest.checkpoint_seq, 32)
        .unwrap();
    assert_eq!(page.entries.len(), 1);
    assert!(page.entries[0].replicated);
    assert_eq!(page.entries[0].mutations.len(), 1);
    assert_eq!(
        page.entries[0].mutations[0].origin_stamp.as_ref(),
        Some(&stamp)
    );
}

#[test]
fn rotated_store_rebuilds_search_from_pre_rotation_log() {
    let origin_dir = TempDir::new().unwrap();
    let backup_dir = TempDir::new().unwrap();
    let restore_dir = TempDir::new().unwrap();

    let origin = open_storage(origin_dir.path());
    let search = SearchEngine::open(
        origin_dir.path(),
        Arc::clone(&origin) as Arc<dyn StorageEngine>,
        SearchConfig::default(),
    )
    .unwrap();
    for i in 0..5u64 {
        let doc = SearchDocument {
            namespace: "app".to_owned(),
            doc_id: format!("pre-{i}"),
            kind: "doc".to_owned(),
            title: format!("PreRotation {i}"),
            tags: vec!["lineage".to_owned()],
            body: format!("PreRotationRebuildMarker_{i}"),
            visibility: SearchVisibility::Public,
        };
        origin
            .put_indexed(
                "app",
                format!("k-{i}").as_bytes(),
                b"v",
                Ack::Flush,
                ExpectedVersion::Any,
                None,
                Some(&SearchLogOp::Index(doc)),
            )
            .unwrap();
    }
    search.flush_sync().unwrap();

    let full_dest = backup_dir.path().join("full");
    create_full_backup_with_search(origin.as_ref(), Some(&search), &full_dest).unwrap();
    drop(search);

    let target = restore_dir.path().join("restored");
    let report = restore_clean_room(&full_dest, &[], &target).unwrap();
    assert_ne!(report.db_epoch, origin.epoch());

    // Delete search/ under the restored directory and reopen: SearchEngine must detect
    // the missing/mismatched index identity and rebuild ALL 5 pre-rotation docs from CF_LOG.
    fs::remove_dir_all(target.join("search")).unwrap();
    let restored = open_storage(&target);
    let reopened_search = SearchEngine::open(
        &target,
        Arc::clone(&restored) as Arc<dyn StorageEngine>,
        SearchConfig::default(),
    )
    .unwrap();
    let hits = reopened_search
        .search(&SearchQuery {
            namespace: Some("app".to_owned()),
            query: "PreRotationRebuildMarker".to_owned(),
            mode: SearchMode::LiteralSubstring,
            kind: None,
            limit: 20,
        })
        .unwrap();
    assert_eq!(hits.hits.len(), 5);
}

#[test]
fn restore_of_rotated_backup_without_search_files_keeps_history() {
    let origin_dir = TempDir::new().unwrap();
    let backup1_dir = TempDir::new().unwrap();
    let restore1_dir = TempDir::new().unwrap();
    let backup2_dir = TempDir::new().unwrap();
    let restore2_dir = TempDir::new().unwrap();

    let origin = open_storage(origin_dir.path());
    for i in 0..4u64 {
        let doc = SearchDocument {
            namespace: "app".to_owned(),
            doc_id: format!("hist-{i}"),
            kind: "doc".to_owned(),
            title: format!("History {i}"),
            tags: vec![],
            body: format!("DoubleRestoreLineageToken_{i}"),
            visibility: SearchVisibility::Public,
        };
        origin
            .put_indexed(
                "app",
                format!("h-{i}").as_bytes(),
                b"v",
                Ack::Flush,
                ExpectedVersion::Any,
                None,
                Some(&SearchLogOp::Index(doc)),
            )
            .unwrap();
    }

    // Backup 1 without search dir -> Restore 1 (rotates E1 -> E2).
    let b1 = backup1_dir.path().join("b1");
    create_full_backup(origin.as_ref(), &b1).unwrap();
    let r1 = restore1_dir.path().join("r1");
    let rep1 = restore_clean_room(&b1, &[], &r1).unwrap();

    // Remove search/ on the rotated store before taking Backup 2 (manifest.search_files empty).
    fs::remove_dir_all(r1.join("search")).unwrap();
    let rotated1 = open_storage(&r1);
    let b2 = backup2_dir.path().join("b2");
    let m2 = create_full_backup(rotated1.as_ref(), &b2).unwrap();
    assert!(m2.search_files.is_empty());
    drop(rotated1);

    // Restore 2 (rotates E2 -> E3) must still replay all E1 docs via the restore:lineage chain.
    let r2 = restore2_dir.path().join("r2");
    let rep2 = restore_clean_room(&b2, &[], &r2).unwrap();
    assert_ne!(rep2.db_epoch, rep1.db_epoch);
    assert_ne!(rep2.db_epoch, origin.epoch());

    let rotated2 = open_storage(&r2);
    let lineage_raw = rotated2
        .meta_get(META_KEY_RESTORE_LINEAGE)
        .unwrap()
        .unwrap();
    let lineage = decode_restore_lineage(&lineage_raw).unwrap();
    assert_eq!(lineage.len(), 2);

    let search2 = SearchEngine::open(
        &r2,
        Arc::clone(&rotated2) as Arc<dyn StorageEngine>,
        SearchConfig::default(),
    )
    .unwrap();
    let hits = search2
        .search(&SearchQuery {
            namespace: Some("app".to_owned()),
            query: "DoubleRestoreLineageToken".to_owned(),
            mode: SearchMode::LiteralSubstring,
            kind: None,
            limit: 20,
        })
        .unwrap();
    assert_eq!(hits.hits.len(), 4);
}
