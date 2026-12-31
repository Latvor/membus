//! Receiver-owned private-epoch qualification for the cross-harness mailbox workload.
//!
//! Runs exclusively against ephemeral `TempDir` Membus instances (never touches any live resident)
//! and verifies:
//! 1. Concurrent private writers + disconnected `EachChange` subscriber yield the exact ordered
//!    deduplicated destination sequence matching the authoritative durable destination index.
//! 2. Lost wake / one-event rearm intervals recover every retained message without skipping.
//! 3. Replaying an older cursor produces duplicates handled by deduplication + fenced cursor advance.
//! 4. Stale epoch or trimmed log history (`since_seq < log_horizon_seq`) produces explicit
//!    `MembusError::Gap`, and snapshot/prefix recovery restores the exact durable destination index.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use membus::{
    Ack, Client, Endpoint, MembusError, MembusServer, RocksDbStorage, ScanOptions, ServerConfig,
    SignalBroker, SignalConfig, SignalPublisher, SignalRing, StorageConfig, StorageEngine,
};
use tempfile::TempDir;

async fn start_ephemeral_tcp_server(
    dir: &std::path::Path,
) -> (Arc<RocksDbStorage>, membus::ServerHandle, Endpoint) {
    let signal_cfg = SignalConfig::default();
    let ring = Arc::new(SignalRing::new(signal_cfg));
    let storage = Arc::new(
        RocksDbStorage::open(
            dir,
            StorageConfig::default(),
            Arc::clone(&ring) as Arc<dyn SignalPublisher>,
        )
        .expect("open ephemeral storage"),
    );
    let broker = Arc::new(SignalBroker::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        ring,
        signal_cfg,
    ));
    let handle = MembusServer::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        broker,
        ServerConfig::default(),
    )
    .bind_tcp("127.0.0.1:0".parse().unwrap())
    .await
    .expect("bind ephemeral tcp");
    let ep = handle.endpoint().clone();
    (storage, handle, ep)
}

#[tokio::test]
async fn mailbox_each_change_disconnect_dedupe_rearm_and_gap_snapshot_recovery() {
    let dir = TempDir::new().unwrap();
    let (storage, handle, endpoint) = start_ephemeral_tcp_server(dir.path()).await;
    let ns = "mailbox-qual";
    let prefix = b"inbox/session-target/";
    let epoch = storage.epoch();

    // 1. Concurrent private writers append distinct mailbox entries while subscriber disconnects
    //    and reconnects across a one-event rearm boundary.
    let writer_tasks: Vec<_> = (0..4usize)
        .map(|worker| {
            let ep = endpoint.clone();
            tokio::spawn(async move {
                let client = Client::connect(&ep).await.expect("writer connect");
                let mut committed = Vec::new();
                for idx in 0..10usize {
                    let key = format!("inbox/session-target/w{worker}-m{idx:02}");
                    let val = format!("payload-{worker}-{idx}");
                    let res = client
                        .put(ns, key.as_bytes(), val.as_bytes(), Ack::Flush)
                        .await
                        .expect("mailbox append");
                    committed.push((res.seq, key));
                }
                committed
            })
        })
        .collect();

    // First subscriber drains an initial window and disconnects mid-burst (simulating lost wake).
    let sub_client_1 = Client::connect(&endpoint).await.expect("sub1 connect");
    let mut sub1 = sub_client_1
        .subscribe_each_change(ns, prefix, epoch, 0)
        .await
        .expect("sub1 subscribe");

    let mut delivered_ordered: Vec<(u64, String)> = Vec::new();
    let mut seen_seqs: BTreeSet<u64> = BTreeSet::new();
    let mut persisted_cursor = 0u64;

    // Drain up to 5 initial events (or wait briefly) then intentionally disconnect.
    for _ in 0..5 {
        match tokio::time::timeout(Duration::from_secs(2), sub1.next_event()).await {
            Ok(Ok(Some(ev))) => {
                if seen_seqs.insert(ev.seq) {
                    delivered_ordered.push((ev.seq, String::from_utf8(ev.key).unwrap()));
                    assert!(ev.seq > persisted_cursor);
                    persisted_cursor = ev.seq;
                }
            }
            _ => break,
        }
    }
    drop(sub1);
    drop(sub_client_1);

    // Wait for all 40 concurrent writes to finish durably while subscriber is disconnected.
    let mut expected_by_seq: Vec<(u64, String)> = Vec::new();
    for task in writer_tasks {
        expected_by_seq.extend(task.await.unwrap());
    }
    expected_by_seq.sort_by_key(|(seq, _)| *seq);
    assert_eq!(expected_by_seq.len(), 40);

    // 2. Reconnect from an OLDER cursor (persisted_cursor.saturating_sub(2)) to verify duplicate
    //    replay does not corrupt ordering or skip any retained message.
    let replay_from = persisted_cursor.saturating_sub(2);
    let sub_client_2 = Client::connect(&endpoint).await.expect("sub2 connect");
    let mut sub2 = sub_client_2
        .subscribe_each_change(ns, prefix, epoch, replay_from)
        .await
        .expect("sub2 reconnect");

    let mut saw_duplicate = false;
    while delivered_ordered.len() < expected_by_seq.len() {
        let ev = tokio::time::timeout(Duration::from_secs(5), sub2.next_event())
            .await
            .expect("drain timeout")
            .expect("stream err")
            .expect("unexpected eof");
        if seen_seqs.insert(ev.seq) {
            assert!(
                ev.seq > persisted_cursor,
                "fenced cursor must advance monotonically without skipping earlier seqs"
            );
            delivered_ordered.push((ev.seq, String::from_utf8(ev.key).unwrap()));
            persisted_cursor = ev.seq;
        } else {
            saw_duplicate = true;
        }
    }
    if replay_from < persisted_cursor && persisted_cursor > 2 {
        assert!(
            saw_duplicate,
            "replaying from an older cursor must surface duplicates for dedupe"
        );
    }

    // 3. One-event rearm boundary: append one more message after drain and verify live delivery.
    let tail_writer = Client::connect(&endpoint).await.expect("tail connect");
    let tail_key = "inbox/session-target/tail-rearm";
    let tail_res = tail_writer
        .put(ns, tail_key.as_bytes(), b"rearm-ok", Ack::Flush)
        .await
        .expect("tail append");
    expected_by_seq.push((tail_res.seq, tail_key.to_owned()));
    let tail_ev = tokio::time::timeout(Duration::from_secs(2), sub2.next_event())
        .await
        .expect("rearm wake timeout")
        .expect("rearm err")
        .expect("rearm eof");
    assert_eq!(tail_ev.seq, tail_res.seq);
    assert!(seen_seqs.insert(tail_ev.seq));
    delivered_ordered.push((tail_ev.seq, String::from_utf8(tail_ev.key).unwrap()));
    persisted_cursor = tail_ev.seq;

    // Authoritative durable destination index check: scan_prefix keys + versions match delivered set 1:1.
    let snap = storage.open_snapshot().expect("open snapshot");
    let page = storage
        .scan_prefix(
            &snap,
            ns,
            prefix,
            &ScanOptions {
                limit: 100,
                ..ScanOptions::default()
            },
        )
        .expect("scan durable destination index");
    let mut durable_ordered: Vec<(u64, String)> = page
        .records
        .into_iter()
        .map(|r| (r.meta.version, String::from_utf8(r.key).unwrap()))
        .collect();
    durable_ordered.sort_by_key(|(seq, _)| *seq);
    assert_eq!(delivered_ordered, expected_by_seq);
    assert_eq!(delivered_ordered, durable_ordered);
    drop(snap);
    drop(sub2);

    // 4a. Stale epoch yields explicit Gap (never silently skips).
    let wrong_epoch = epoch.wrapping_add(1);
    let err_epoch = sub_client_2
        .subscribe_each_change(ns, prefix, wrong_epoch, 0)
        .await
        .err()
        .expect("stale epoch must yield explicit Gap");
    assert!(
        matches!(err_epoch, MembusError::Gap { current_epoch, .. } if current_epoch == epoch),
        "expected Gap with current_epoch={epoch}, got {err_epoch:?}"
    );

    // 4b. Trimmed history yields explicit Gap, and snapshot recovery restores the complete index.
    let keep_from = persisted_cursor;
    storage.trim_log_before(keep_from).expect("trim log");
    let err_trim = sub_client_2
        .subscribe_each_change(ns, prefix, epoch, 0)
        .await
        .err()
        .expect("trimmed history must yield explicit Gap");
    assert!(
        matches!(err_trim, MembusError::Gap { earliest_available_seq, current_epoch }
            if earliest_available_seq == keep_from && current_epoch == epoch),
        "expected Gap at earliest_available_seq={keep_from}, got {err_trim:?}"
    );

    // Explicit snapshot recovery after Gap restores all 41 durable mailbox records.
    let snap2 = storage.open_snapshot().expect("recovery snapshot");
    let recovered = storage
        .scan_prefix(
            &snap2,
            ns,
            prefix,
            &ScanOptions {
                limit: 100,
                ..ScanOptions::default()
            },
        )
        .expect("recovery scan")
        .records;
    assert_eq!(recovered.len(), 41);
    let mut recovered_ordered: Vec<(u64, String)> = recovered
        .into_iter()
        .map(|r| (r.meta.version, String::from_utf8(r.key).unwrap()))
        .collect();
    recovered_ordered.sort_by_key(|(seq, _)| *seq);
    assert_eq!(recovered_ordered, durable_ordered);
    drop(snap2);

    handle.shutdown().await;
}
