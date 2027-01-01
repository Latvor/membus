//! A replicated stamp is observed by the HLC before its commit becomes visible, so a local
//! write that reads the replicated value always gets a later LWW timestamp.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;

use membus::{
    create_full_backup, restore_clean_room, Ack, ExpectedVersion, MutationOp, NoopPublisher,
    ReplicatedDelta, ReplicationStamp, RocksDbStorage, SearchLogOp, StorageConfig, StorageEngine,
};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

const ROUNDS: usize = 400;

#[test]
fn local_write_after_visible_replicated_value_ticks_above_its_stamp() {
    let dir = TempDir::new().unwrap();
    let cfg = StorageConfig {
        bg_sync_interval: None,
        ..Default::default()
    };
    let storage = Arc::new(
        RocksDbStorage::open(dir.path(), cfg, Arc::new(NoopPublisher)).expect("open storage"),
    );

    for round in 0..ROUNDS {
        let key = format!("k{round}").into_bytes();
        let value = format!("replicated-{round}").into_bytes();
        let stamp_ms = storage.hlc_now_ms().saturating_add(1_000);
        let ready = Arc::new(AtomicBool::new(false));

        // Spin until the replicated value is visible, then write the key locally at once.
        let watcher = {
            let storage = Arc::clone(&storage);
            let key = key.clone();
            let ready = Arc::clone(&ready);
            thread::spawn(move || {
                ready.store(true, Ordering::Release);
                loop {
                    if storage.get("ns", &key).unwrap().is_some() {
                        let hlc_at_visibility = storage.hlc_now_ms();
                        storage
                            .put("ns", &key, b"local", Ack::Fast, ExpectedVersion::Any)
                            .unwrap();
                        let local = storage.get("ns", &key).unwrap().expect("local write");
                        return (hlc_at_visibility, local.meta.ts_ms);
                    }
                    std::hint::spin_loop();
                }
            })
        };
        while !ready.load(Ordering::Acquire) {
            std::hint::spin_loop();
        }

        let applied = storage
            .apply_replicated_delta(
                "local-node",
                &ReplicatedDelta {
                    stamp: ReplicationStamp {
                        timestamp_ms: stamp_ms,
                        origin_node_id: "peer-a".to_owned(),
                        origin_seq: round as u64 + 1,
                        value_sha256: Sha256::digest(&value).into(),
                    },
                    namespace: "ns".to_owned(),
                    key: key.clone(),
                    op: MutationOp::Put { value },
                    preserve_indexes: false,
                    indexes: None,
                    search_op: None,
                    idempotency_receipt: None,
                },
                Ack::Fast,
            )
            .unwrap();
        assert!(
            applied.applied,
            "round {round}: replicated delta must win on a fresh key"
        );

        let (hlc_at_visibility, local_ts_ms) = watcher.join().unwrap();
        assert!(
            hlc_at_visibility >= stamp_ms,
            "round {round}: HLC {hlc_at_visibility} was below the visible replicated stamp {stamp_ms}"
        );
        assert!(
            local_ts_ms > stamp_ms,
            "round {round}: local write after the replicated value got ts {local_ts_ms} <= {stamp_ms}"
        );
    }
}

fn open_store(path: &std::path::Path) -> RocksDbStorage {
    RocksDbStorage::open(
        path,
        StorageConfig {
            bg_sync_interval: None,
            ..Default::default()
        },
        Arc::new(NoopPublisher),
    )
    .unwrap()
}

fn remote(seq: u64, timestamp_ms: u64) -> ReplicatedDelta {
    let value = seq.to_be_bytes().to_vec();
    ReplicatedDelta {
        stamp: ReplicationStamp {
            timestamp_ms,
            origin_node_id: "peer-a".to_owned(),
            origin_seq: seq,
            value_sha256: Sha256::digest(&value).into(),
        },
        namespace: "ns".to_owned(),
        key: value.clone(),
        op: MutationOp::Put { value },
        preserve_indexes: false,
        indexes: None,
        search_op: None,
        idempotency_receipt: None,
    }
}

fn future_then_lower_tail(store: &RocksDbStorage) -> u64 {
    let future = store.hlc_now_ms() + 600_000;
    for delta in [remote(1, future), remote(2, future - 300_000)] {
        assert!(
            store
                .apply_replicated_delta("local-node", &delta, Ack::Flush)
                .unwrap()
                .applied
        );
    }
    future
}

fn assert_next_tick(path: &std::path::Path, floor: u64) {
    assert_local_tick(&open_store(path), floor);
}

fn assert_local_tick(store: &RocksDbStorage, floor: u64) {
    assert!(store.hlc_now_ms() >= floor);
    store
        .put("ns", b"next", b"value", Ack::Flush, ExpectedVersion::Any)
        .unwrap();
    assert!(store.get("ns", b"next").unwrap().unwrap().meta.ts_ms > floor);
}

#[test]
fn lower_replicated_tail_cannot_reset_clock_on_reopen() {
    let dir = TempDir::new().unwrap();
    let floor = future_then_lower_tail(&open_store(dir.path()));
    assert_next_tick(dir.path(), floor);
}

#[test]
fn legacy_upgrade_recovers_and_persists_highest_retained_timestamp() {
    let dir = TempDir::new().unwrap();
    let store = open_store(dir.path());
    let future = future_then_lower_tail(&store);
    let last_seq = store.latest_seq();

    // Recreate the pre-upgrade layout without changing the two committed log rows.
    let key = b"hlc_floor_ms";
    store
        .meta_cas_batch(&[], &[], &[key.to_vec()], true)
        .unwrap();
    assert_eq!(store.meta_get(key).unwrap(), None);
    drop(store);

    let upgraded = open_store(dir.path());
    assert!(upgraded.hlc_now_ms() >= future);
    assert_eq!(upgraded.latest_seq(), last_seq);
    assert_eq!(
        upgraded.meta_get(key).unwrap(),
        Some(future.to_be_bytes().to_vec())
    );
    assert_local_tick(&upgraded, future);
    let next = upgraded.hlc_now_ms();
    drop(upgraded);
    assert_next_tick(dir.path(), next);
}

fn check_trimmed_upgrade(path: &std::path::Path, store: RocksDbStorage, horizon: u64, floor: u64) {
    let last = store.latest_seq();
    store.trim_log_before(horizon + 1).unwrap();
    // Simulate the state left by a trim on a build predating the floor key.
    let key = b"hlc_floor_ms";
    store
        .meta_cas_batch(&[], &[], &[key.to_vec()], true)
        .unwrap();
    assert_eq!(store.meta_get(key).unwrap(), None);
    drop(store);

    let upgraded = open_store(path);
    assert_eq!(upgraded.latest_seq(), last);
    assert_eq!(upgraded.log_horizon_seq(), horizon);
    assert!(upgraded.hlc_now_ms() >= floor);
    assert_eq!(
        upgraded.meta_get(key).unwrap(),
        Some(floor.to_be_bytes().to_vec())
    );
    assert_local_tick(&upgraded, floor);
}

#[test]
fn legacy_full_trim_persists_zero_floor_for_local_search_only() {
    let dir = TempDir::new().unwrap();
    let store = open_store(dir.path());
    let op = SearchLogOp::Delete {
        namespace: "ns".into(),
        doc_id: "records/d1".into(),
    };
    let last = store.append_search_log_op(op, Ack::Flush).unwrap().seq;
    // The standalone operation's only timestamp disappears with the log.
    check_trimmed_upgrade(dir.path(), store, last, 0);
}

#[test]
fn legacy_full_trim_recovers_live_kv_timestamp() {
    let dir = TempDir::new().unwrap();
    let store = open_store(dir.path());
    let future = future_then_lower_tail(&store);
    store
        .put("ns", b"local", b"v", Ack::Flush, ExpectedVersion::Any)
        .unwrap();
    let floor = store.get("ns", b"local").unwrap().unwrap().meta.ts_ms;
    assert!(floor > future);
    let last = store.latest_seq();
    check_trimmed_upgrade(dir.path(), store, last, floor);
}

#[test]
fn legacy_partial_trim_recovers_replicated_delete_above_lower_tail() {
    let dir = TempDir::new().unwrap();
    let store = open_store(dir.path());
    let future = store.hlc_now_ms() + 600_000;
    let mut deleted = remote(1, future);
    deleted.op = MutationOp::Remove;
    deleted.stamp.value_sha256 = [0; 32];
    assert!(
        store
            .apply_replicated_delta("local-node", &deleted, Ack::Flush)
            .unwrap()
            .applied
    );
    let horizon = store.latest_seq();
    assert!(
        store
            .apply_replicated_delta("local-node", &remote(2, future - 300_000), Ack::Flush)
            .unwrap()
            .applied
    );
    assert!(store.get("ns", &deleted.key).unwrap().is_none());
    check_trimmed_upgrade(dir.path(), store, horizon, future);
}

#[test]
fn legacy_full_trim_recovers_local_tombstone() {
    let dir = TempDir::new().unwrap();
    let store = open_store(dir.path());
    let future = future_then_lower_tail(&store);
    store
        .remove("ns", &1u64.to_be_bytes(), Ack::Flush, ExpectedVersion::Any)
        .unwrap();
    let floor = store.hlc_now_ms();
    assert!(floor > future);
    let last = store.latest_seq();
    check_trimmed_upgrade(dir.path(), store, last, floor);
}

#[test]
fn legacy_full_trim_recovers_replicated_search_stamp() {
    let dir = TempDir::new().unwrap();
    let store = open_store(dir.path());
    let future = store.hlc_now_ms() + 600_000;
    let op = SearchLogOp::Delete {
        namespace: "ns".into(),
        doc_id: "records/d1".into(),
    };
    assert!(
        store
            .append_replicated_search_ops(&remote(1, future).stamp, &[op], Ack::Flush)
            .unwrap()
            .applied
    );
    let last = store.latest_seq();
    check_trimmed_upgrade(dir.path(), store, last, future);
}

#[test]
fn full_trim_preserves_local_tick_after_future_observation() {
    let dir = TempDir::new().unwrap();
    let store = open_store(dir.path());
    let future = future_then_lower_tail(&store);
    store
        .put("ns", b"local", b"value", Ack::Fast, ExpectedVersion::Any)
        .unwrap();
    let floor = store.get("ns", b"local").unwrap().unwrap().meta.ts_ms;
    assert!(floor > future);
    store.trim_log_before(store.latest_seq() + 1).unwrap();
    drop(store);
    assert_next_tick(dir.path(), floor);
}

#[test]
fn backup_restores_floor_above_lower_tail() {
    let dir = TempDir::new().unwrap();
    let store = open_store(&dir.path().join("source"));
    let floor = future_then_lower_tail(&store);
    let backup = dir.path().join("backup");
    create_full_backup(&store, &backup).unwrap();
    drop(store);
    let restored = dir.path().join("restored");
    restore_clean_room(&backup, &[], &restored).unwrap();
    assert_next_tick(&restored, floor);
}

#[test]
fn rejected_stamps_leave_replicated_search_floor_unchanged() {
    let dir = TempDir::new().unwrap();
    let store = open_store(dir.path());
    let future = store.hlc_now_ms() + 600_000;
    let op = SearchLogOp::Delete {
        namespace: "ns".into(),
        doc_id: "records/d1".into(),
    };
    assert!(
        store
            .append_replicated_search_ops(&remote(1, future).stamp, &[op], Ack::Flush)
            .unwrap()
            .applied
    );
    let mut invalid = remote(2, future + 600_000);
    invalid.stamp.value_sha256 = [0; 32];
    for delta in [invalid, remote(3, u64::MAX)] {
        assert!(store
            .apply_replicated_delta("local-node", &delta, Ack::Flush)
            .is_err());
        assert_eq!(store.hlc_now_ms(), future);
    }
    assert!(
        store
            .apply_replicated_delta("local-node", &remote(4, future - 1), Ack::Flush)
            .unwrap()
            .applied
    );
    drop(store);
    assert_eq!(open_store(dir.path()).hlc_now_ms(), future);
}

#[test]
fn independent_local_writes_do_not_conflict_on_the_clock() {
    let dir = TempDir::new().unwrap();
    let store = open_store(dir.path());
    future_then_lower_tail(&store);
    let start = std::sync::Barrier::new(8);
    thread::scope(|scope| {
        for writer in 0..8u8 {
            let store = &store;
            let start = &start;
            scope.spawn(move || {
                start.wait();
                for round in 0..32u8 {
                    store
                        .put(
                            "parallel",
                            &[writer, round],
                            b"x",
                            Ack::Fast,
                            ExpectedVersion::Any,
                        )
                        .unwrap();
                }
            });
        }
    });
    let floor = store.hlc_now_ms();
    drop(store);
    assert_next_tick(dir.path(), floor);
}

#[test]
fn replication_and_local_writes_share_a_monotone_floor() {
    let dir = TempDir::new().unwrap();
    let store = open_store(dir.path());
    let future = store.hlc_now_ms() + 600_000;
    let start = std::sync::Barrier::new(2);
    thread::scope(|scope| {
        scope.spawn(|| {
            start.wait();
            for seq in 1..=64 {
                let delta = remote(seq, future + seq);
                assert!(
                    store
                        .apply_replicated_delta("local-node", &delta, Ack::Fast)
                        .unwrap()
                        .applied
                );
            }
        });
        start.wait();
        for i in 0..128u8 {
            store
                .put("parallel", &[i], b"x", Ack::Fast, ExpectedVersion::Any)
                .unwrap();
        }
    });
    let floor = store.hlc_now_ms();
    assert!(floor >= future + 64);
    drop(store);
    assert_next_tick(dir.path(), floor);
}

#[test]
fn local_burst_shares_a_reservation_and_replays_exact_timestamps() {
    let dir = TempDir::new().unwrap();
    let store = open_store(dir.path());
    // Hold the HLC ahead of wall time to make the reservation boundaries deterministic.
    let first = future_then_lower_tail(&store);
    let saved = || {
        let raw = store.meta_get(b"hlc_floor_ms").unwrap().unwrap();
        u64::from_be_bytes(raw.try_into().unwrap())
    };
    let mut commits = Vec::new();
    for i in 1..=300u64 {
        let c = store
            .put(
                "local",
                &i.to_be_bytes(),
                b"value",
                Ack::Flush,
                ExpectedVersion::Any,
            )
            .unwrap();
        assert_eq!(store.commit_timestamp(c.seq), Some(first + i));
        assert!(saved() >= first + i);
        if i == 1 {
            assert!(saved() > first + i);
        }
        commits.push((c.seq, first + i));
    }
    // More entries than the bounded hot set force log fallback.
    for &(seq, stamp) in &commits {
        assert_eq!(store.commit_timestamp(seq), Some(stamp));
    }
    let (tail, stamp) = *commits.last().unwrap();
    drop(store);
    let store = open_store(dir.path());
    assert_eq!(store.commit_timestamp(tail), Some(stamp));
    assert_local_tick(&store, stamp);
    let last = store.latest_seq();
    store.trim_log_before(last + 1).unwrap();
    assert_eq!(store.commit_timestamp(last), None);
}

#[test]
fn replacing_a_partly_used_reservation_does_not_expose_unreserved_ticks() {
    let dir = TempDir::new().unwrap();
    let store = open_store(dir.path());
    let first = future_then_lower_tail(&store);
    assert_local_tick(&store, first);
    assert!(
        store
            .apply_replicated_delta("local-node", &remote(3, first - 1), Ack::Flush)
            .unwrap()
            .applied
    );
    let check = || {
        let tick = store.hlc_now_ms();
        assert_local_tick(&store, tick);
        let floor = store.meta_get(b"hlc_floor_ms").unwrap().unwrap();
        assert!(u64::from_be_bytes(floor.try_into().unwrap()) >= store.hlc_now_ms());
    };
    check();
    store.trim_log_before(store.latest_seq() + 1).unwrap();
    check();
    let last = store.hlc_now_ms();
    drop(store);
    assert_next_tick(dir.path(), last);
}
