//! A replicated stamp is observed by the HLC before its commit becomes visible, so a local
//! write that reads the replicated value always gets a later LWW timestamp.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;

use membus::{
    Ack, ExpectedVersion, MutationOp, NoopPublisher, ReplicatedDelta, ReplicationStamp,
    RocksDbStorage, StorageConfig, StorageEngine,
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
        assert!(applied.applied, "round {round}: replicated delta must win on a fresh key");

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
