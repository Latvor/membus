use std::path::Path;
use std::sync::Arc;

use crate::storage::mesh_replication::META_PREFIX_MESH_PEER;
use crate::storage::rocksdb_kv::helpers::{
    META_KEY_BACKUP_LAST_SEQ, META_KEY_LOG_HORIZON, META_KEY_MESH_PUB_SEQ,
    META_KEY_SEARCH_CHECKPOINT,
};
use crate::storage::{NoopPublisher, StorageConfig, StorageEngine};
use crate::types::{Ack, ExpectedVersion};

use super::*;

mod benchmark;

fn open(path: &Path) -> RocksDbStorage {
    RocksDbStorage::open(path, StorageConfig::default(), Arc::new(NoopPublisher)).unwrap()
}

fn put(storage: &RocksDbStorage, key: &[u8], value: &[u8]) {
    storage
        .put("test", key, value, Ack::Fast, ExpectedVersion::Any)
        .unwrap();
}

fn set_watermark(storage: &RocksDbStorage, key: &[u8], seq: u64) {
    let value = [storage.epoch.to_be_bytes(), seq.to_be_bytes()].concat();
    storage.meta_put(key, &value, true).unwrap();
}

fn assert_gap(storage: &RocksDbStorage, horizon: u64) {
    assert!(matches!(
        storage.scan_log_after(horizon - 1, 1),
        Err(MembusError::Gap { earliest_available_seq, current_epoch })
            if earliest_available_seq == horizon + 1 && current_epoch == storage.epoch
    ));
}

#[test]
fn guarded_trim_reclamation_and_retry_preserve_snapshot_and_gap_across_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let storage = open(dir.path());
    put(&storage, b"key", b"old");
    let snapshot = storage.open_snapshot().unwrap();
    put(&storage, b"key", b"new");
    put(&storage, b"tail", b"tail");
    storage.compact_all().unwrap();

    assert!(matches!(
        storage.reclaim_trimmed_log_before(3),
        Err(MembusError::InvalidArgument(_))
    ));
    for key in [
        META_KEY_SEARCH_CHECKPOINT,
        META_KEY_BACKUP_LAST_SEQ,
        META_KEY_MESH_PUB_SEQ,
    ] {
        set_watermark(&storage, key, 1);
        assert!(matches!(
            storage.trim_log_before_with_receipt(3, false),
            Err(MembusError::Conflict { key: blocker, actual: Some(1), .. }) if blocker == key
        ));
        assert_eq!(storage.log_horizon_seq(), 0);
        assert_eq!(storage.scan_log_after(0, 4).unwrap().events.len(), 3);
        set_watermark(&storage, key, 2);
    }
    let peer = [META_PREFIX_MESH_PEER, b"peer"].concat();
    for seq in [1, 2] {
        let value = serde_json::json!({"local_epoch":storage.epoch,"outbound_acked_seq":seq});
        storage
            .meta_put(&peer, &serde_json::to_vec(&value).unwrap(), true)
            .unwrap();
        if seq == 1 {
            assert!(matches!(
                storage.trim_log_before_with_receipt(3, false),
                Err(MembusError::Conflict { key, actual: Some(1), .. }) if key == peer
            ));
            assert_eq!(storage.log_horizon_seq(), 0);
        }
    }

    let trim = storage.trim_log_before_with_receipt(3, false).unwrap();
    assert_eq!((trim.previous_horizon_seq, trim.horizon_seq), (0, 2));
    assert!(trim.batch_bytes > 0);
    set_watermark(&storage, META_KEY_MESH_PUB_SEQ, 1);
    assert!(matches!(
        storage.reclaim_trimmed_log_before(3),
        Err(MembusError::Conflict { key, .. }) if key == META_KEY_MESH_PUB_SEQ
    ));
    assert_eq!(storage.log_horizon_seq(), 2);
    set_watermark(&storage, META_KEY_MESH_PUB_SEQ, 2);

    let reclaimed = storage.reclaim_trimmed_log_before(3).unwrap();
    assert_eq!((reclaimed.keep_from_seq, reclaimed.horizon_seq), (3, 2));
    assert!(!reclaimed.repaired_legacy_trim);
    assert_gap(&storage, 2);
    let tail = storage.scan_log_after(2, 4).unwrap();
    assert_eq!(tail.events.len(), 1);
    assert_eq!(tail.scanned_through_seq, 3);
    assert_eq!(
        storage
            .get_in_snapshot(&snapshot, "test", b"key")
            .unwrap()
            .unwrap()
            .value,
        b"old"
    );
    assert_eq!(storage.get("test", b"key").unwrap().unwrap().value, b"new");
    drop(snapshot);

    let retry = storage.trim_log_before_with_receipt(3, false).unwrap();
    assert_eq!(
        (
            retry.previous_horizon_seq,
            retry.horizon_seq,
            retry.batch_bytes
        ),
        (2, 2, 0)
    );
    assert_eq!(
        storage.reclaim_trimmed_log_before(3).unwrap().horizon_seq,
        2
    );
    drop(storage);

    let reopened = open(dir.path());
    assert_eq!(reopened.log_horizon_seq(), 2);
    assert_gap(&reopened, 2);
    assert_eq!(reopened.scan_log_after(2, 4).unwrap().events.len(), 1);
}

#[test]
fn recover_legacy_horizon_without_a_tombstone() {
    let dir = tempfile::tempdir().unwrap();
    let storage = open(dir.path());
    put(&storage, b"first", b"first");
    put(&storage, b"tail", b"tail");
    storage
        .meta_put(META_KEY_LOG_HORIZON, &1u64.to_be_bytes(), true)
        .unwrap();
    drop(storage);

    let storage = open(dir.path());
    assert_gap(&storage, 1);
    assert!(
        storage
            .reclaim_trimmed_log_before(2)
            .unwrap()
            .repaired_legacy_trim
    );
    assert!(
        !storage
            .reclaim_trimmed_log_before(2)
            .unwrap()
            .repaired_legacy_trim
    );
    assert_gap(&storage, 1);
    assert_eq!(storage.scan_log_after(1, 4).unwrap().events.len(), 1);
}

#[test]
fn same_cut_trim_retry_finishes_interrupted_range_deletion_and_accounts_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let storage = open(dir.path());
    put(&storage, b"first", b"first");
    put(&storage, b"second", b"second");
    put(&storage, b"tail", b"tail");
    // Simulate a crash immediately after persisting META_KEY_LOG_HORIZON = 2 without
    // installing the CF_LOG range tombstone for [0, 3).
    storage
        .meta_put(META_KEY_LOG_HORIZON, &2u64.to_be_bytes(), true)
        .unwrap();
    drop(storage);

    let storage = open(dir.path());
    assert_eq!(storage.log_horizon_seq(), 2);
    assert_gap(&storage, 2);

    // Same-cut trim retry completes the missing CF_LOG range deletion and accounts its
    // tombstone bytes without altering the logical horizon or retained tail.
    let repair = storage.trim_log_before_with_receipt(3, false).unwrap();
    assert_eq!((repair.previous_horizon_seq, repair.horizon_seq), (2, 2));
    assert_eq!(repair.batch_bytes, 16);
    assert_gap(&storage, 2);
    let tail = storage.scan_log_after(2, 4).unwrap();
    assert_eq!(tail.events.len(), 1);
    assert_eq!(tail.events[0].seq, 3);
    assert_eq!(tail.scanned_through_seq, 3);

    // A subsequent same-cut retry observes no live pre-cut rows and is a zero-byte no-op.
    let noop = storage.trim_log_before_with_receipt(3, false).unwrap();
    assert_eq!(
        (
            noop.previous_horizon_seq,
            noop.horizon_seq,
            noop.batch_bytes
        ),
        (2, 2, 0)
    );

    // Reclamation confirms the tombstone is already installed (no legacy repair needed).
    let reclaimed = storage.reclaim_trimmed_log_before(3).unwrap();
    assert!(!reclaimed.repaired_legacy_trim);
    assert_gap(&storage, 2);
    assert_eq!(storage.scan_log_after(2, 4).unwrap().events[0].seq, 3);
}
