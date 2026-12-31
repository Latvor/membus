use std::sync::Arc;
use std::time::Duration;

use membus::{
    Ack, ExpectedVersion, MembusError, MutationOp, RocksDbStorage, SignalBroker, SignalConfig,
    SignalKind, SignalPublisher, SignalRing, StorageConfig, StorageEngine, WriteMutation,
};
use tempfile::TempDir;
use tokio::time::timeout;

fn setup_broker(
    dir: &TempDir,
    signal_cfg: SignalConfig,
) -> (Arc<RocksDbStorage>, Arc<SignalBroker>) {
    let ring = Arc::new(SignalRing::new(signal_cfg));
    let storage = Arc::new(
        RocksDbStorage::open(
            dir.path(),
            StorageConfig::default(),
            Arc::clone(&ring) as Arc<dyn SignalPublisher>,
        )
        .expect("open storage"),
    );
    let broker = Arc::new(SignalBroker::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        ring,
        signal_cfg,
    ));
    (storage, broker)
}

#[tokio::test]
async fn each_change_instant_ram_ring_delivery_and_prefix_filter() {
    let dir = TempDir::new().expect("tempdir");
    let (storage, broker) = setup_broker(&dir, SignalConfig::default());

    let mut sub = broker
        .subscribe_each_change("events", b"order/".to_vec(), 0, 0)
        .expect("subscribe");

    let s = Arc::clone(&storage);
    tokio::spawn(async move {
        s.put("events", b"ignore/1", b"x", Ack::Fast, ExpectedVersion::Any)
            .unwrap();
        s.put("events", b"order/1", b"a", Ack::Fast, ExpectedVersion::Any)
            .unwrap();
        s.put("other", b"order/2", b"b", Ack::Fast, ExpectedVersion::Any)
            .unwrap();
        s.remove("events", b"order/1", Ack::Fast, ExpectedVersion::Any)
            .unwrap();
    });

    let ev1 = timeout(Duration::from_secs(2), sub.next_event())
        .await
        .expect("timeout")
        .expect("ok")
        .expect("some");
    assert_eq!(ev1.namespace, "events");
    assert_eq!(ev1.key, b"order/1");
    assert_eq!(ev1.kind, SignalKind::Put);
    assert_eq!(ev1.value_hint.as_deref(), Some(b"a".as_slice()));

    let ev2 = timeout(Duration::from_secs(2), sub.next_event())
        .await
        .expect("timeout")
        .expect("ok")
        .expect("some");
    assert_eq!(ev2.key, b"order/1");
    assert_eq!(ev2.kind, SignalKind::Delete);
    assert!(ev2.seq > ev1.seq);
}

#[tokio::test]
async fn lagging_subscriber_catches_up_from_log_cf_and_transitions_to_ram_ring() {
    let dir = TempDir::new().expect("tempdir");
    let signal_cfg = SignalConfig {
        ring_capacity_per_namespace: 16,
        default_live_max_pending: 64,
        log_catchup_batch_size: 11,
        ..SignalConfig::default()
    };
    let (storage, broker) = setup_broker(&dir, signal_cfg);

    // Write 120 events so the 16-slot RAM ring evicts the first ~104 events.
    for i in 1..=120u64 {
        storage
            .put(
                "stream",
                format!("k/{i:04}").as_bytes(),
                format!("v-{i}").as_bytes(),
                Ack::Fast,
                ExpectedVersion::Any,
            )
            .expect("put");
    }

    let mut sub = broker
        .subscribe_each_change("stream", Vec::new(), broker.epoch(), 0)
        .expect("subscribe");

    let mut last_seq = 0u64;
    for i in 1..=120u64 {
        let ev = timeout(Duration::from_secs(2), sub.next_event())
            .await
            .expect("timeout")
            .expect("ok")
            .expect("event");
        assert!(
            ev.seq > last_seq,
            "non-monotonic seq {} <= {}",
            ev.seq,
            last_seq
        );
        assert_eq!(ev.key, format!("k/{i:04}").as_bytes());
        assert_eq!(ev.value_hint.as_deref(), Some(format!("v-{i}").as_bytes()));
        last_seq = ev.seq;
    }

    // Publish 25 more live events and verify seamless transition onto RAM ring.
    let s = Arc::clone(&storage);
    tokio::spawn(async move {
        for i in 121..=145u64 {
            s.put(
                "stream",
                format!("k/{i:04}").as_bytes(),
                format!("v-{i}").as_bytes(),
                Ack::Fast,
                ExpectedVersion::Any,
            )
            .expect("put live");
        }
    });

    for i in 121..=145u64 {
        let ev = timeout(Duration::from_secs(2), sub.next_event())
            .await
            .expect("timeout")
            .expect("ok")
            .expect("live event");
        assert!(ev.seq > last_seq);
        assert_eq!(ev.key, format!("k/{i:04}").as_bytes());
        last_seq = ev.seq;
    }
}

#[tokio::test]
async fn multi_key_commit_tx_events_never_split_across_batch_boundary() {
    let dir = TempDir::new().expect("tempdir");
    let signal_cfg = SignalConfig {
        ring_capacity_per_namespace: 16,
        default_live_max_pending: 64,
        log_catchup_batch_size: 1,
        ..SignalConfig::default()
    };
    let (storage, broker) = setup_broker(&dir, signal_cfg);

    let mut sub = broker
        .subscribe_each_change("txns", Vec::new(), 0, 0)
        .expect("subscribe");

    let mutations: Vec<WriteMutation> = (0..5)
        .map(|i| WriteMutation {
            namespace: "txns".into(),
            key: format!("k{i}").into_bytes(),
            op: MutationOp::Put {
                value: vec![i as u8],
            },
        })
        .collect();
    let res = storage
        .commit_tx(&[], &mutations, Ack::Fast)
        .expect("commit_tx");

    let mut keys = Vec::new();
    for _ in 0..5 {
        let ev = timeout(Duration::from_secs(2), sub.next_event())
            .await
            .expect("timeout")
            .expect("ok")
            .expect("event");
        assert_eq!(ev.seq, res.seq);
        keys.push(ev.key);
    }
    assert_eq!(
        keys,
        vec![
            b"k0".to_vec(),
            b"k1".to_vec(),
            b"k2".to_vec(),
            b"k3".to_vec(),
            b"k4".to_vec(),
        ]
    );
}

#[tokio::test]
async fn trimmed_horizon_and_wrong_epoch_return_explicit_gap() {
    let dir = TempDir::new().expect("tempdir");
    let (storage, broker) = setup_broker(&dir, SignalConfig::default());

    for i in 1..=30u64 {
        storage
            .put(
                "trim",
                format!("k{i}").as_bytes(),
                b"v",
                Ack::Fast,
                ExpectedVersion::Any,
            )
            .expect("put");
    }

    // Wrong epoch fails immediately with explicit Gap.
    let epoch_err = broker
        .subscribe_each_change("trim", Vec::new(), broker.epoch() + 99, 0)
        .err()
        .expect("epoch mismatch");
    assert!(matches!(epoch_err, MembusError::Gap { .. }));

    // Open a live subscriber at seq 5 before trimming.
    let mut stalled = broker
        .subscribe_each_change("trim", Vec::new(), broker.epoch(), 5)
        .expect("sub before trim");

    storage.trim_log_before(20).expect("trim_log_before");

    // New subscription behind horizon gets explicit Gap immediately.
    let gap_err = broker
        .subscribe_each_change("trim", Vec::new(), broker.epoch(), 10)
        .err()
        .expect("gap expected");
    assert!(matches!(
        gap_err,
        MembusError::Gap {
            earliest_available_seq: 20,
            ..
        }
    ));

    // Existing stalled subscriber also observes explicit Gap on next_event().
    let stalled_err = stalled.next_event().await.unwrap_err();
    assert!(matches!(
        stalled_err,
        MembusError::Gap {
            earliest_available_seq: 20,
            ..
        }
    ));

    // Subscribing at seq 19 (at horizon) succeeds and yields seq 20..=30 cleanly.
    let mut valid = broker
        .subscribe_each_change("trim", Vec::new(), broker.epoch(), 19)
        .expect("valid at horizon");
    let ev = timeout(Duration::from_secs(2), valid.next_event())
        .await
        .expect("timeout")
        .expect("ok")
        .expect("event");
    assert_eq!(ev.seq, 20);
}

#[tokio::test]
async fn each_change_replays_persisted_log_after_restart() {
    let dir = TempDir::new().expect("tempdir");
    {
        let (storage, _broker) = setup_broker(&dir, SignalConfig::default());
        for i in 1..=15u64 {
            storage
                .put(
                    "durable",
                    format!("k{i}").as_bytes(),
                    b"v",
                    Ack::Flush,
                    ExpectedVersion::Any,
                )
                .expect("put flush");
        }
    }

    let (storage, broker) = setup_broker(&dir, SignalConfig::default());
    let mut sub = broker
        .subscribe_each_change("durable", Vec::new(), broker.epoch(), 0)
        .expect("subscribe after restart");

    for i in 1..=15u64 {
        let ev = timeout(Duration::from_secs(2), sub.next_event())
            .await
            .expect("timeout")
            .expect("ok")
            .expect("replayed");
        assert_eq!(ev.seq, i);
        assert_eq!(ev.key, format!("k{i}").as_bytes());
    }

    storage
        .put("durable", b"k16", b"live", Ack::Fast, ExpectedVersion::Any)
        .expect("live write");
    let live = timeout(Duration::from_secs(2), sub.next_event())
        .await
        .expect("timeout")
        .expect("ok")
        .expect("live");
    assert_eq!(live.seq, 16);
    assert_eq!(live.key, b"k16");
}

#[tokio::test]
async fn live_coalesced_preserves_oldest_fifo_ticket_anti_starvation() {
    let dir = TempDir::new().expect("tempdir");
    let (storage, broker) = setup_broker(&dir, SignalConfig::default());

    let mut sub = broker
        .subscribe_live("field", Vec::new(), Some(64))
        .expect("subscribe_live");

    // Arrival order: key_a (ticket 1), key_b (ticket 2), key_c (ticket 3).
    storage
        .put("field", b"key_a", b"a-0", Ack::Fast, ExpectedVersion::Any)
        .unwrap();
    storage
        .put("field", b"key_b", b"b-0", Ack::Fast, ExpectedVersion::Any)
        .unwrap();
    storage
        .put("field", b"key_c", b"c-0", Ack::Fast, ExpectedVersion::Any)
        .unwrap();

    // Spam bursts on key_a and key_b: must coalesce in place without changing FIFO order.
    for i in 1..=50u32 {
        storage
            .put(
                "field",
                b"key_a",
                format!("a-{i}").as_bytes(),
                Ack::Fast,
                ExpectedVersion::Any,
            )
            .unwrap();
    }
    for i in 1..=10u32 {
        storage
            .put(
                "field",
                b"key_b",
                format!("b-{i}").as_bytes(),
                Ack::Fast,
                ExpectedVersion::Any,
            )
            .unwrap();
    }

    assert_eq!(sub.pending_count(), 3);

    let e1 = sub.next_event().await.unwrap().unwrap();
    let e2 = sub.next_event().await.unwrap().unwrap();
    let e3 = sub.next_event().await.unwrap().unwrap();

    assert_eq!(e1.key, b"key_a");
    assert_eq!(e1.value_hint.as_deref(), Some(b"a-50".as_slice()));
    assert_eq!(e2.key, b"key_b");
    assert_eq!(e2.value_hint.as_deref(), Some(b"b-10".as_slice()));
    assert_eq!(e3.key, b"key_c");
    assert_eq!(e3.value_hint.as_deref(), Some(b"c-0".as_slice()));

    // Now key_d arrives before a fresh update to key_a -> key_d must dequeue first.
    storage
        .put("field", b"key_d", b"d-1", Ack::Fast, ExpectedVersion::Any)
        .unwrap();
    storage
        .put("field", b"key_a", b"a-51", Ack::Fast, ExpectedVersion::Any)
        .unwrap();
    let e4 = sub.next_event().await.unwrap().unwrap();
    let e5 = sub.next_event().await.unwrap().unwrap();
    assert_eq!(e4.key, b"key_d");
    assert_eq!(e5.key, b"key_a");
}

#[tokio::test]
async fn slow_subscribers_never_block_writers_or_fast_subscribers() {
    let dir = TempDir::new().expect("tempdir");
    let (storage, broker) = setup_broker(&dir, SignalConfig::default());

    let _stalled_each = broker
        .subscribe_each_change("iso", Vec::new(), 0, 0)
        .expect("stalled each");
    let mut stalled_live = broker
        .subscribe_live("iso", Vec::new(), Some(8))
        .expect("stalled live");
    let mut fast_each = broker
        .subscribe_each_change("iso", Vec::new(), 0, 0)
        .expect("fast each");

    assert_eq!(broker.active_subscriptions(), 3);

    for i in 0..300u32 {
        storage
            .put(
                "iso",
                format!("k/{i:04}").as_bytes(),
                b"v",
                Ack::Fast,
                ExpectedVersion::Any,
            )
            .expect("write must never block");
    }

    for i in 0..300u32 {
        let ev = timeout(Duration::from_secs(2), fast_each.next_event())
            .await
            .expect("fast subscriber timeout")
            .expect("ok")
            .expect("event");
        assert_eq!(ev.key, format!("k/{i:04}").as_bytes());
    }

    // Stalled LiveCoalesced surfaces explicit Gap immediately on overflow so sustained
    // distinct-key overload cannot hide dropped keys behind a refilled FIFO queue.
    let overflow = stalled_live.next_event().await.unwrap_err();
    assert!(matches!(overflow, MembusError::Gap { .. }));
}

#[tokio::test]
async fn atomic_multi_key_commit_tx_wakes_atomically_and_handles_oversized_batch() {
    let dir = TempDir::new().expect("tempdir");
    let signal_cfg = SignalConfig {
        ring_capacity_per_namespace: 16,
        log_catchup_batch_size: 8,
        ..SignalConfig::default()
    };
    let (storage, broker) = setup_broker(&dir, signal_cfg);

    let mut sub = broker
        .subscribe_each_change("batch_ns", Vec::new(), 0, 0)
        .expect("subscribe");

    // 30 concurrent 4-key atomic transactions while subscriber is actively reading.
    let s = Arc::clone(&storage);
    let writer = tokio::spawn(async move {
        for tx_idx in 0..30u32 {
            let muts: Vec<WriteMutation> = (0..4)
                .map(|k| WriteMutation {
                    namespace: "batch_ns".into(),
                    key: format!("t{tx_idx:02}/k{k}").into_bytes(),
                    op: MutationOp::Put {
                        value: vec![tx_idx as u8, k as u8],
                    },
                })
                .collect();
            s.commit_tx(&[], &muts, Ack::Fast).expect("commit_tx");
        }
    });

    for tx_idx in 0..30u32 {
        let mut expected_seq = None;
        for k in 0..4u32 {
            let ev = timeout(Duration::from_secs(2), sub.next_event())
                .await
                .expect("timeout")
                .expect("ok")
                .expect("event");
            if let Some(seq) = expected_seq {
                assert_eq!(ev.seq, seq, "all keys of commit_tx must share one seq");
            } else {
                expected_seq = Some(ev.seq);
            }
            assert_eq!(ev.key, format!("t{tx_idx:02}/k{k}").as_bytes());
        }
    }
    writer.await.expect("writer join");

    // Now commit a single 24-key atomic tx larger than ring capacity (16):
    // must evict whole-seq cleanly and catch up all 24 keys from CF_LOG without loss.
    let huge_muts: Vec<WriteMutation> = (0..24u32)
        .map(|k| WriteMutation {
            namespace: "batch_ns".into(),
            key: format!("huge/{k:02}").into_bytes(),
            op: MutationOp::Put {
                value: vec![k as u8],
            },
        })
        .collect();
    let huge_res = storage
        .commit_tx(&[], &huge_muts, Ack::Fast)
        .expect("huge commit_tx");
    storage
        .put(
            "batch_ns",
            b"after_huge",
            b"ok",
            Ack::Fast,
            ExpectedVersion::Any,
        )
        .expect("post huge put");

    for k in 0..24u32 {
        let ev = timeout(Duration::from_secs(2), sub.next_event())
            .await
            .expect("huge timeout")
            .expect("ok")
            .expect("event");
        assert_eq!(ev.seq, huge_res.seq);
        assert_eq!(ev.key, format!("huge/{k:02}").as_bytes());
    }
    let tail = timeout(Duration::from_secs(2), sub.next_event())
        .await
        .expect("tail timeout")
        .expect("ok")
        .expect("event");
    assert_eq!(tail.key, b"after_huge");
}

#[tokio::test]
async fn each_change_cursor_seq_tracks_delivered_events_and_rejects_future_since_seq() {
    let dir = TempDir::new().expect("tempdir");
    let (storage, broker) = setup_broker(&dir, SignalConfig::default());

    for i in 1..=20u64 {
        storage
            .put(
                "cur",
                format!("k{i}").as_bytes(),
                b"v",
                Ack::Fast,
                ExpectedVersion::Any,
            )
            .expect("put");
    }

    // Future since_seq > latest_seq must surface explicit Gap (rollback/wipe guard).
    let future_err = broker
        .subscribe_each_change("cur", Vec::new(), broker.epoch(), 999)
        .err()
        .expect("future since_seq must fail with Gap");
    assert!(matches!(future_err, MembusError::Gap { .. }));

    // cursor_seq() advances one delivered event at a time, never jumping ahead to batch end.
    let mut sub = broker
        .subscribe_each_change("cur", Vec::new(), broker.epoch(), 0)
        .expect("subscribe");
    assert_eq!(sub.cursor_seq(), 0);
    for expected in 1..=20u64 {
        let ev = sub.next_event().await.expect("ok").expect("event");
        assert_eq!(ev.seq, expected);
        assert_eq!(sub.cursor_seq(), expected);
    }
}

#[tokio::test]
async fn signal_ring_bounds_ephemeral_namespaces_and_clamps_live_max_pending() {
    let dir = TempDir::new().expect("tempdir");
    let signal_cfg = SignalConfig {
        max_namespaces: 64,
        max_live_pending: 8,
        ..SignalConfig::default()
    };
    let ring = Arc::new(SignalRing::new(signal_cfg));
    let storage = Arc::new(
        RocksDbStorage::open(
            dir.path(),
            StorageConfig::default(),
            Arc::clone(&ring) as Arc<dyn SignalPublisher>,
        )
        .expect("open"),
    );
    let broker = Arc::new(SignalBroker::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        Arc::clone(&ring),
        signal_cfg,
    ));

    for i in 0..200u32 {
        storage
            .put(
                &format!("ephemeral_{i}"),
                b"k",
                b"v",
                Ack::Fast,
                ExpectedVersion::Any,
            )
            .expect("put");
    }
    assert!(
        ring.namespace_count() <= 64,
        "expected bounded namespace channels <= 64, got {}",
        ring.namespace_count()
    );

    // Client requesting 100_000 pending slots is clamped to server's max_live_pending (8).
    let mut sub = broker
        .subscribe_live("clamped", Vec::new(), Some(100_000))
        .expect("sub live");
    for i in 0..12u32 {
        storage
            .put(
                "clamped",
                format!("k{i}").as_bytes(),
                b"v",
                Ack::Fast,
                ExpectedVersion::Any,
            )
            .expect("put");
    }
    let err = sub.next_event().await.unwrap_err();
    assert!(matches!(err, MembusError::Gap { .. }));
}

#[tokio::test]
async fn need_log_catchup_non_matching_page_delivers_ram_event_without_hanging() {
    let dir = TempDir::new().expect("tempdir");
    let signal_cfg = SignalConfig {
        ring_capacity_per_namespace: 16,
        log_catchup_batch_size: 20,
        ..SignalConfig::default()
    };
    let (storage, broker) = setup_broker(&dir, signal_cfg);

    // Push 20 non-matching events so the 16-slot ring evicts seqs 1..=4, then push
    // a matching event at seq 21 sitting in RAM right beyond the 20-entry catch-up page.
    for i in 1..=20u32 {
        storage
            .put(
                "mix",
                format!("ignore/{i:03}").as_bytes(),
                b"skip",
                Ack::Fast,
                ExpectedVersion::Any,
            )
            .expect("put non-matching");
    }
    let hit_res = storage
        .put(
            "mix",
            b"want/hit",
            b"target",
            Ack::Fast,
            ExpectedVersion::Any,
        )
        .expect("put matching");

    let mut sub = broker
        .subscribe_each_change("mix", b"want/".to_vec(), broker.epoch(), 0)
        .expect("subscribe");

    let ev = timeout(Duration::from_secs(2), sub.next_event())
        .await
        .expect("must not hang after non-matching catch-up page")
        .expect("ok")
        .expect("event");
    assert_eq!(ev.seq, hit_res.seq);
    assert_eq!(ev.key, b"want/hit");
    assert_eq!(sub.cursor_seq(), hit_res.seq);
}

#[tokio::test]
async fn evicted_idle_namespace_channel_preserves_watermark_and_catches_up_via_log() {
    let dir = TempDir::new().expect("tempdir");
    let signal_cfg = SignalConfig {
        max_namespaces: 64, // 1 channel slot per shard across 64 shards
        ..SignalConfig::default()
    };
    let (storage, broker) = setup_broker(&dir, signal_cfg);

    let first = storage
        .put(
            "evict_target",
            b"k1",
            b"v1",
            Ack::Fast,
            ExpectedVersion::Any,
        )
        .expect("put target");

    // Churn 256 ephemeral namespaces so `evict_target`'s idle channel is evicted from its shard.
    for i in 0..256u32 {
        storage
            .put(
                &format!("ephem_{i}"),
                b"k",
                b"v",
                Ack::Fast,
                ExpectedVersion::Any,
            )
            .expect("put ephemeral");
    }

    // Subscribing at since_seq=0 recreates the channel with the shard's preserved
    // `evicted_through_seq`, forcing CF_LOG catch-up so pre-eviction `k1` is never lost.
    let mut sub = broker
        .subscribe_each_change("evict_target", Vec::new(), broker.epoch(), 0)
        .expect("subscribe recreated namespace");

    let ev1 = timeout(Duration::from_secs(2), sub.next_event())
        .await
        .expect("timeout receiving pre-eviction event")
        .expect("ok")
        .expect("event");
    assert_eq!(ev1.seq, first.seq);
    assert_eq!(ev1.key, b"k1");

    let second = storage
        .put(
            "evict_target",
            b"k2",
            b"v2",
            Ack::Fast,
            ExpectedVersion::Any,
        )
        .expect("put live");
    let ev2 = timeout(Duration::from_secs(2), sub.next_event())
        .await
        .expect("timeout receiving post-recreation live event")
        .expect("ok")
        .expect("event");
    assert_eq!(ev2.seq, second.seq);
    assert_eq!(ev2.key, b"k2");
}

mod durable_delivery {
    //! Run the paired qualification with `--nocapture` to print both monotonic traces.

    use std::net::SocketAddr;
    use std::sync::{mpsc, Arc, Mutex};
    use std::time::{Duration, Instant};

    use http_body_util::{BodyExt, Full};
    use hyper::body::Bytes;
    use hyper::client::conn::http1::{self, SendRequest};
    use hyper::{Method, Request, StatusCode};
    use hyper_util::rt::TokioIo;
    use membus::storage::sequencer::PublicationTotals;
    use membus::{
        Ack, AtomicKvResult, Client, Endpoint, MembusServer, RocksDbStorage, ServerConfig,
        SignalBroker, SignalConfig, SignalEvent, SignalKind, SignalPublisher, SignalRing,
        StorageConfig, StorageEngine, StoredRecord,
    };
    use serde::de::DeserializeOwned;
    use serde_json::{json, Value};
    use tempfile::TempDir;
    use tokio::net::TcpStream;
    use tokio::sync::oneshot;
    use tokio::time::timeout;

    const NAMESPACE: &str = "delivery";
    const FIRST: &str = "a";
    const SECOND: &str = "b";
    const WATCHDOG: Duration = Duration::from_secs(15);

    struct Callback {
        event: SignalEvent,
        entered: Instant,
        release: Option<(Instant, Instant)>,
        returned: Instant,
    }

    struct Publisher {
        ring: Arc<SignalRing>,
        first_entered: Mutex<Option<oneshot::Sender<()>>>,
        release_first: Option<Mutex<mpsc::Receiver<Instant>>>,
        callbacks: Mutex<Vec<Callback>>,
    }

    impl SignalPublisher for Publisher {
        fn publish_ordered(&self, events: &[SignalEvent]) {
            let entered = Instant::now();
            let [event] = events else {
                panic!("expected one event per SWAP")
            };
            let release = if event.key == FIRST.as_bytes() {
                self.first_entered
                    .lock()
                    .unwrap()
                    .take()
                    .unwrap()
                    .send(())
                    .unwrap();
                Some(match &self.release_first {
                    Some(gate) => {
                        let released = gate
                            .lock()
                            .unwrap()
                            .recv_timeout(WATCHDOG)
                            .expect("release callback A");
                        (released, Instant::now())
                    }
                    None => (entered, entered),
                })
            } else {
                None
            };
            self.ring.publish_ordered(events);
            let returned = Instant::now();
            self.callbacks.lock().unwrap().push(Callback {
                event: event.clone(),
                entered,
                release,
                returned,
            });
        }
    }

    type Http = SendRequest<Full<Bytes>>;

    async fn connect_http(addr: SocketAddr) -> Http {
        let stream = TcpStream::connect(addr).await.expect("connect HTTP writer");
        let (sender, connection) = http1::handshake(TokioIo::new(stream))
            .await
            .expect("HTTP handshake");
        tokio::spawn(async move { connection.await.expect("HTTP connection") });
        sender
    }

    struct HttpReceipt<T> {
        requested: Instant,
        headers: Instant,
        completed: Instant,
        body: T,
    }

    async fn request<T: DeserializeOwned>(
        http: &mut Http,
        key: &str,
        method: Method,
        body: Bytes,
    ) -> HttpReceipt<T> {
        let req = Request::builder()
            .method(method)
            .uri(format!("/v2/kv/{NAMESPACE}/{key}"))
            .header("host", "localhost")
            .header("content-type", "application/json")
            .body(Full::new(body))
            .unwrap();
        http.ready().await.expect("HTTP connection ready");
        let requested = Instant::now();
        let response = http.send_request(req).await.expect("HTTP response");
        let headers = Instant::now();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("complete HTTP response")
            .to_bytes();
        let completed = Instant::now();
        let body = serde_json::from_slice(&bytes).expect("decode HTTP response");
        HttpReceipt {
            requested,
            headers,
            completed,
            body,
        }
    }

    async fn swap(http: &mut Http, key: &str, value: &str) -> HttpReceipt<AtomicKvResult> {
        let body = json!({ "op": "SWAP", "ack": Ack::Flush, "value_utf8": value });
        let receipt: HttpReceipt<AtomicKvResult> =
            request(http, key, Method::POST, body.to_string().into()).await;
        assert!(receipt.body.swapped);
        assert_eq!(receipt.body.actual, None);
        assert_eq!(receipt.body.actual_version, None);
        assert_eq!(receipt.body.value.as_deref(), Some(value.as_bytes()));
        assert!(receipt.body.commit_ts_ms.is_some());
        receipt
    }

    fn offset_ns(origin: Instant, point: Instant) -> i128 {
        (point.saturating_duration_since(origin).as_nanos() as i128)
            - (origin.saturating_duration_since(point).as_nanos() as i128)
    }

    fn trace_event(
        origin: Instant,
        http: &HttpReceipt<AtomicKvResult>,
        callback: &Callback,
        receipt: &(Instant, SignalEvent),
        earliest_grant: Instant,
        ready_wait: Duration,
        reservation_wait: Duration,
    ) -> Value {
        assert_eq!(http.body.version, Some(callback.event.seq));
        assert_eq!(callback.event, receipt.1);
        assert_eq!(callback.event.version, callback.event.seq);
        assert_eq!(callback.event.namespace, NAMESPACE);
        assert_eq!(callback.event.kind, SignalKind::Put);
        assert_eq!(callback.event.value_hint, http.body.value);
        assert!(receipt.0 >= callback.entered);

        // The sequencer samples its ready timestamp just before insertion. The
        // grant follows the insertion and prior callback. RocksDB commits before
        // the ready timestamp, after reservation.
        let ns = |at| offset_ns(origin, at);
        let ready_min = ns(http.requested).max(ns(earliest_grant) - ready_wait.as_nanos() as i128);
        let insert_max = ns(http.headers).min(ns(callback.entered));
        let ready_max = insert_max.min(ns(callback.entered) - ready_wait.as_nanos() as i128);
        let reservation_to_ready = reservation_wait.checked_sub(ready_wait).unwrap();
        let commit_min =
            ns(http.requested).max(ready_min - reservation_to_ready.as_nanos() as i128);
        assert!(ready_min <= ready_max);
        json!({
            "key": std::str::from_utf8(&callback.event.key).unwrap(),
            "seq": callback.event.seq,
            "request_ns": ns(http.requested),
            "commit_bounds_ns": [commit_min, ready_max],
            "ready_mark_bounds_ns": [ready_min, ready_max],
            "ready_insertion_bounds_ns": [ready_min, insert_max],
            "ready_wait_ns": ready_wait.as_nanos(),
            "http_headers_ns": ns(http.headers),
            "http_complete_ns": ns(http.completed),
            "callback_enter_ns": ns(callback.entered),
            "callback_return_ns": ns(callback.returned),
            "callback_duration_ns": offset_ns(callback.entered, callback.returned),
            "subscriber_receipt_ns": ns(receipt.0),
            "ack_to_receipt_ns": offset_ns(http.completed, receipt.0),
            "callback_return_to_receipt_ns": offset_ns(callback.returned, receipt.0),
        })
    }

    async fn run_pair(hold: bool) -> Value {
        let dir = TempDir::new().expect("isolated storage");
        let config = SignalConfig::default();
        let ring = Arc::new(SignalRing::new(config));
        let (entered_tx, entered_rx) = oneshot::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let publisher = Arc::new(Publisher {
            ring: Arc::clone(&ring),
            first_entered: Mutex::new(Some(entered_tx)),
            release_first: hold.then(|| Mutex::new(release_rx)),
            callbacks: Mutex::new(Vec::new()),
        });
        let storage = Arc::new(
            RocksDbStorage::open_observed(dir.path(), StorageConfig::default(), publisher.clone())
                .unwrap(),
        );
        let broker = Arc::new(SignalBroker::new(storage.clone(), ring, config));
        let server = MembusServer::new(storage.clone(), broker.clone(), ServerConfig::default());
        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let http = server
            .bind_http(addr)
            .await
            .expect("bind isolated HTTP listener");
        let tcp = server
            .bind_tcp(addr)
            .await
            .expect("bind isolated subscriber listener");
        let Endpoint::Http(http_addr) = *http.endpoint() else {
            panic!("expected HTTP endpoint")
        };
        let (mut http_a, mut http_b) =
            tokio::join!(connect_http(http_addr), connect_http(http_addr));
        let client = Client::connect(tcp.endpoint())
            .await
            .expect("subscriber connection");

        let origin = Instant::now();
        let mut subscriber = client
            .subscribe_live(NAMESPACE, b"", Some(2))
            .await
            .expect("live subscription");
        let admitted = Instant::now();
        let epoch = subscriber.epoch();
        let start_seq = subscriber.start_seq();
        assert_eq!(start_seq, storage.latest_seq());
        assert_eq!(broker.active_subscriptions(), 1);
        assert_eq!(server.context().active_streams(), 1);
        assert_eq!(
            storage.publication_observation().unwrap().totals,
            PublicationTotals::default()
        );

        let (polling_tx, polling_rx) = oneshot::channel();
        let receiver = tokio::spawn(async move {
            let first = {
                let pending = subscriber.next_event();
                tokio::pin!(pending);
                assert!(futures_util::poll!(&mut pending).is_pending());
                polling_tx.send(Instant::now()).unwrap();
                let event = pending.await.expect("signal A result").expect("signal A");
                (Instant::now(), event)
            };
            let event = subscriber
                .next_event()
                .await
                .expect("signal B result")
                .expect("signal B");
            let second = (Instant::now(), event);
            subscriber.cancel().await.expect("close subscription");
            [first, second]
        });
        let polling = polling_rx.await.unwrap();

        let writer_a = tokio::spawn(async move { swap(&mut http_a, FIRST, "value-a").await });
        entered_rx.await.expect("callback A entered");
        let first = storage.publication_observation().unwrap();
        assert_eq!(first.reserved, 1);
        assert_eq!(first.published_seq, start_seq + 1);
        assert_eq!(first.totals.callbacks_started, 1);
        let b = swap(&mut http_b, SECOND, "value-b").await;
        let held_cut = hold.then(|| {
            let cut = storage.publication_observation().unwrap();
            assert!(cut.callback_active);
            assert_eq!(cut.published_seq, start_seq + 1);
            assert_eq!(cut.ready_commits_pending(), 1);
            assert_eq!(cut.settled_pending, 1);
            assert_eq!(cut.totals.callbacks_returned, 0);
            assert!(!writer_a.is_finished());
            assert!(!receiver.is_finished());
            cut.observed_at
        });
        let readback =
            request::<StoredRecord>(&mut http_b, SECOND, Method::GET, Bytes::new()).await;
        if hold {
            release_tx
                .send(Instant::now())
                .expect("send release to callback A");
        }
        drop(http_b);
        let a = writer_a.await.expect("join writer A");
        let [received_a, received_b] = receiver.await.expect("join subscriber");
        assert_eq!(readback.body.key, SECOND.as_bytes());
        assert_eq!(
            Some(readback.body.value.as_slice()),
            b.body.value.as_deref()
        );
        assert_eq!(Some(readback.body.meta.version), b.body.version);
        assert_eq!(Some(readback.body.meta.ts_ms), b.body.commit_ts_ms);

        let last = storage.publication_observation().unwrap();
        assert_eq!((last.reserved, last.settled_pending), (2, 0));
        assert_eq!(last.published_seq, start_seq + 2);
        assert_eq!(last.totals.committed_ready, 2);
        assert_eq!(last.totals.callbacks_started, 2);
        assert_eq!(last.totals.callbacks_returned, 2);
        assert_eq!(last.totals.aborted, 0);
        assert_eq!(last.totals.callbacks_panicked, 0);
        assert!(!last.callback_active);

        let trace = {
            let callbacks = publisher.callbacks.lock().unwrap();
            let [callback_a, callback_b] = callbacks.as_slice() else {
                panic!("expected exactly two callbacks")
            };
            assert_eq!(callback_a.event.key, FIRST.as_bytes());
            assert_eq!(callback_b.event.key, SECOND.as_bytes());
            assert_eq!(
                (callback_a.event.seq, callback_b.event.seq),
                (start_seq + 1, start_seq + 2)
            );
            assert_eq!(
                (callback_a.event.epoch, callback_b.event.epoch),
                (epoch, epoch)
            );
            assert!(polling <= a.requested && callback_a.entered <= b.requested);
            assert!(callback_a.returned <= callback_b.entered && received_a.0 <= received_b.0);
            let (released, resumed) = callback_a.release.expect("callback A release timestamps");
            assert!(
                callback_a.entered <= released
                    && released <= resumed
                    && resumed <= callback_a.returned
            );
            if let Some(ready_observed) = held_cut {
                assert!(b.completed <= ready_observed && ready_observed <= readback.requested);
                assert!(readback.completed <= released && released <= received_a.0);
            }
            json!({
                "arm": if hold { "held" } else { "immediate" },
                "subscriber_admission_ns": offset_ns(origin, admitted),
                "receiver_polling_ns": offset_ns(origin, polling),
                "a_released_ns": offset_ns(origin, released),
                "a_resumed_ns": offset_ns(origin, resumed),
                "release_to_resume_ns": offset_ns(released, resumed),
                "a_entry_to_b_request_ns": offset_ns(callback_a.entered, b.requested),
                "a_return_to_b_entry_ns": offset_ns(callback_a.returned, callback_b.entered),
                "peak_callbacks": 1,
                "b_observed_queued_ns": held_cut.map(|at| offset_ns(origin, at)),
                "b_readback": {
                    "request_ns": offset_ns(origin, readback.requested),
                    "completed_ns": offset_ns(origin, readback.completed),
                    "key": SECOND,
                    "version": readback.body.meta.version,
                    "value": std::str::from_utf8(&readback.body.value).unwrap(),
                },
                "events": [
                    trace_event(origin, &a, callback_a, &received_a, a.requested, first.totals.ready_wait, first.totals.reservation_wait),
                    trace_event(origin, &b, callback_b, &received_b, b.requested.max(callback_a.returned),
                        last.totals.ready_wait - first.totals.ready_wait,
                        last.totals.reservation_wait - first.totals.reservation_wait),
                ],
            })
        };
        drop(client);
        tcp.shutdown_with_timeout(WATCHDOG)
            .await
            .expect("stop subscriber listener");
        http.shutdown_with_timeout(WATCHDOG)
            .await
            .expect("stop HTTP listener");
        trace
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn flush_swap_acknowledgement_and_live_receipt_have_distinct_traces() {
        for hold in [true, false] {
            let trace = timeout(WATCHDOG, run_pair(hold)).await.unwrap_or_else(|_| {
                panic!("inconclusive delivery trace: held={hold} exceeded the watchdog")
            });
            println!("{trace}");
        }
    }
}

#[tokio::test]
async fn literal_star_namespace_not_double_published_to_wildcard_ring() {
    let dir = TempDir::new().expect("tempdir");
    let (storage, broker) = setup_broker(&dir, SignalConfig::default());

    let mut sub = broker
        .subscribe_each_change("*", Vec::new(), broker.epoch(), 0)
        .expect("subscribe wildcard");

    let c1 = storage
        .put("*", b"k1", b"v1", Ack::Fast, ExpectedVersion::Any)
        .expect("put *");
    let c2 = storage
        .put("other", b"k2", b"v2", Ack::Fast, ExpectedVersion::Any)
        .expect("put other");

    let e1 = timeout(Duration::from_secs(2), sub.next_event())
        .await
        .expect("timeout e1")
        .expect("ok e1")
        .expect("event e1");
    let e2 = timeout(Duration::from_secs(2), sub.next_event())
        .await
        .expect("timeout e2")
        .expect("ok e2")
        .expect("event e2");

    assert_eq!(
        (e1.namespace.as_str(), e1.seq, e1.key.as_slice()),
        ("*", c1.seq, b"k1".as_slice())
    );
    assert_eq!(
        (e2.namespace.as_str(), e2.seq, e2.key.as_slice()),
        ("other", c2.seq, b"k2".as_slice())
    );
}

#[tokio::test]
async fn sse_each_mode_honors_last_event_id_header() {
    use http_body_util::{BodyExt, Empty};
    use hyper::body::Bytes;
    use hyper::{Method, Request, StatusCode};
    use hyper_util::rt::TokioIo;
    use membus::{Endpoint, MembusServer, ServerConfig};
    use tokio::net::TcpStream;

    let dir = TempDir::new().expect("tempdir");
    let (storage, broker) = setup_broker(&dir, SignalConfig::default());
    let c1 = storage
        .put("sse_resume", b"k1", b"v1", Ack::Flush, ExpectedVersion::Any)
        .expect("put 1");
    let c2 = storage
        .put("sse_resume", b"k2", b"v2", Ack::Flush, ExpectedVersion::Any)
        .expect("put 2");

    let handle = MembusServer::new(storage, broker, ServerConfig::default())
        .bind_http("127.0.0.1:0".parse().expect("addr"))
        .await
        .expect("bind http");
    let Endpoint::Http(addr) = *handle.endpoint() else {
        panic!("expected http endpoint");
    };

    // Malformed Last-Event-ID is rejected with 400.
    let stream_bad = TcpStream::connect(addr).await.expect("connect bad");
    let (mut sender_bad, conn_bad) =
        hyper::client::conn::http1::handshake(TokioIo::new(stream_bad))
            .await
            .expect("hs bad");
    tokio::spawn(async move {
        let _ = conn_bad.await;
    });
    let req_bad = Request::builder()
        .method(Method::GET)
        .uri("/v2/signals/sse_resume/stream?mode=each")
        .header("host", addr.to_string())
        .header("last-event-id", "not-a-seq")
        .body(Empty::<Bytes>::new())
        .expect("req bad");
    let resp_bad = sender_bad.send_request(req_bad).await.expect("send bad");
    assert_eq!(resp_bad.status(), StatusCode::BAD_REQUEST);

    // Valid Last-Event-ID resumes strictly after c1.seq and delivers c2.
    let stream = TcpStream::connect(addr).await.expect("connect");
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .expect("hs");
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .method(Method::GET)
        .uri(format!(
            "/v2/signals/sse_resume/stream?mode=each&epoch={}",
            c1.epoch
        ))
        .header("host", addr.to_string())
        .header("last-event-id", c1.seq.to_string())
        .body(Empty::<Bytes>::new())
        .expect("req");
    let resp = sender.send_request(req).await.expect("send");
    assert_eq!(resp.status(), StatusCode::OK);
    let mut body = resp.into_body();
    let mut text = String::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while !text.contains(&format!("id: {}", c2.seq)) {
        let frame = tokio::time::timeout_at(deadline, body.frame())
            .await
            .expect("sse frame timeout")
            .expect("sse frame present")
            .expect("sse frame ok");
        if let Some(chunk) = frame.data_ref() {
            text.push_str(&String::from_utf8_lossy(chunk));
        }
    }
    assert!(
        text.contains(&format!("\"start_seq\":{}", c1.seq)),
        "{text}"
    );
    assert!(text.contains(&format!("id: {}", c2.seq)), "{text}");
    assert!(!text.contains(&format!("id: {}", c1.seq)), "{text}");

    drop(body);
    handle.shutdown().await;
}
