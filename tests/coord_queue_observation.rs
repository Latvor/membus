use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::Duration;

use membus::storage::sequencer::{SubscriberCoverage, SubscriberObservation};
use membus::storage::{AdmissionConfig, AdmissionGate};
use membus::{
    Ack, AtomicKvOp, CasExpected, ExpectedVersion, IdempotencyContext, MembusError, NoopPublisher,
    RocksDbStorage, SignalBroker, SignalConfig, SignalEvent, SignalPublisher, SignalRing,
    StorageConfig, StorageEngine,
};
use tempfile::TempDir;

#[test]
fn permits_report_busy_and_release_at_the_write_gate() {
    let gate = AdmissionGate::new_observed(AdmissionConfig {
        max_in_flight_ops: 1,
        max_in_flight_bytes: 8,
        retry_after_ms: 7,
    });
    let permit = gate.try_acquire(5).unwrap();
    let acquired = gate.observation().unwrap();
    assert_eq!((acquired.in_flight_ops, acquired.in_flight_bytes), (1, 5));
    assert_eq!((acquired.granted, acquired.released), (1, 0));

    assert!(matches!(
        gate.try_acquire(1),
        Err(MembusError::Busy {
            retry_after_ms: 7,
            ..
        })
    ));
    let refused = gate.observation().unwrap();
    assert_eq!((refused.in_flight_ops, refused.in_flight_bytes), (1, 5));
    assert_eq!((refused.busy_ops, refused.busy_bytes), (1, 0));

    drop(permit);
    let released = gate.observation().unwrap();
    assert_eq!((released.in_flight_ops, released.in_flight_bytes), (0, 0));
    assert_eq!((released.granted, released.released), (1, 1));
    assert!(
        u128::from(released.permit_ns) >= (refused.observed_at - acquired.observed_at).as_nanos()
    );

    assert!(matches!(gate.try_acquire(9), Err(MembusError::Busy { .. })));
    let rolled_back = gate.observation().unwrap();
    assert_eq!(
        (rolled_back.in_flight_ops, rolled_back.in_flight_bytes),
        (0, 0)
    );
    assert_eq!((rolled_back.busy_ops, rolled_back.busy_bytes), (1, 1));
    assert_eq!((rolled_back.granted, rolled_back.released), (1, 1));
    assert!(gate.try_acquire(8).is_ok());
}

#[test]
fn byte_overflow_rolls_back_only_the_provisional_operation() {
    let gate = AdmissionGate::new_observed(AdmissionConfig {
        max_in_flight_ops: 2,
        max_in_flight_bytes: usize::MAX,
        ..AdmissionConfig::default()
    });
    let permit = gate.try_acquire(1).unwrap();
    assert!(matches!(
        gate.try_acquire(usize::MAX),
        Err(MembusError::Busy { .. })
    ));
    let cut = gate.observation().unwrap();
    assert_eq!(
        (cut.in_flight_ops, cut.in_flight_bytes, cut.busy_bytes),
        (1, 1, 1)
    );
    drop(permit);
    assert!(gate.try_acquire(usize::MAX).is_ok());
    assert_eq!(gate.in_flight_bytes(), 0);
}

#[test]
fn ordinary_storage_does_not_collect_observations() {
    let dir = TempDir::new().unwrap();
    let store = RocksDbStorage::open(
        dir.path(),
        StorageConfig::default(),
        Arc::new(NoopPublisher),
    )
    .unwrap();
    store
        .put("events", b"key", b"v", Ack::Fast, ExpectedVersion::Any)
        .unwrap();
    assert!(store.admission_observation().is_none());
    assert!(store.publication_observation().is_none());
}

struct PausedPublisher {
    entered: mpsc::Sender<u64>,
    resume: Mutex<mpsc::Receiver<()>>,
    calls: Mutex<Vec<u64>>,
}

impl SignalPublisher for PausedPublisher {
    fn publish_ordered(&self, events: &[SignalEvent]) {
        if events[0].key == b"first" {
            self.entered.send(events[0].seq).unwrap();
            self.resume
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(10))
                .unwrap();
        }
        self.calls.lock().unwrap().push(events[0].seq);
    }
}

#[test]
fn rocksdb_commits_while_an_earlier_ordered_callback_is_running() {
    let dir = TempDir::new().unwrap();
    let (entered_tx, entered_rx) = mpsc::channel();
    let (resume_tx, resume_rx) = mpsc::channel();
    let publisher = Arc::new(PausedPublisher {
        entered: entered_tx,
        resume: Mutex::new(resume_rx),
        calls: Mutex::new(Vec::new()),
    });
    let store = Arc::new(
        RocksDbStorage::open_observed(dir.path(), StorageConfig::default(), publisher.clone())
            .unwrap(),
    );
    let writer = Arc::clone(&store);
    let first = thread::spawn(move || {
        writer
            .put("events", b"first", b"v", Ack::Fast, ExpectedVersion::Any)
            .unwrap()
    });
    let first_seq = entered_rx.recv_timeout(Duration::from_secs(10)).unwrap();
    let second = store
        .put("events", b"second", b"v", Ack::Fast, ExpectedVersion::Any)
        .unwrap();
    let active = store.publication_observation().unwrap();
    let gate = store.admission_observation().unwrap();
    let calls_during_first = publisher.calls.lock().unwrap().clone();
    resume_tx.send(()).unwrap();
    assert_eq!(first.join().unwrap().seq, first_seq);

    assert_eq!(second.seq, first_seq + 1);
    assert_eq!(active.published_seq, first_seq);
    assert_eq!(active.reservations_in_flight(), 2);
    assert_eq!(active.ready_commits_pending(), 1);
    assert_eq!(active.settled_pending, 1);
    assert!(active.callback_active);
    assert_eq!(active.totals.callbacks_started, 1);
    assert_eq!(active.totals.callbacks_returned, 0);
    assert!(calls_during_first.is_empty());
    assert_eq!((gate.granted, gate.released, gate.in_flight_ops), (2, 1, 1));

    let drained = store.publication_observation().unwrap();
    assert_eq!(drained.published_seq, second.seq);
    assert_eq!(drained.reservations_in_flight(), 0);
    assert_eq!(drained.totals.callbacks_returned, 2);
    assert_eq!(
        *publisher.calls.lock().unwrap(),
        vec![first_seq, second.seq]
    );
    let gate = store.admission_observation().unwrap();
    assert_eq!((gate.granted, gate.released, gate.in_flight_ops), (2, 2, 0));
}

#[test]
fn idempotent_replay_holds_a_permit_without_reserving_another_sequence() {
    let dir = TempDir::new().unwrap();
    let store = RocksDbStorage::open_observed(
        dir.path(),
        StorageConfig::default(),
        Arc::new(NoopPublisher),
    )
    .unwrap();
    let receipt = IdempotencyContext {
        scope_namespace: "events".into(),
        principal_id: None,
        is_tx: false,
        key: "write-once".into(),
        request_fingerprint_sha256: [1; 32],
    };
    let operation = AtomicKvOp::Cas {
        expected: CasExpected::Absent,
        value: b"v".to_vec(),
    };
    let apply = || store.atomic_kv("events", b"key", &operation, Ack::Fast, Some(&receipt));
    let (first, replayed) = apply().unwrap();
    assert!(first.swapped && !replayed);
    let (second, replayed) = apply().unwrap();
    assert!(replayed);
    assert_eq!(first.version, second.version);

    let gate = store.admission_observation().unwrap();
    assert_eq!(
        (gate.granted, gate.released, gate.idempotent_replays),
        (2, 2, 1)
    );
    let publication = store.publication_observation().unwrap();
    assert_eq!(publication.reserved, 1);
    assert_eq!(publication.totals.callbacks_returned, 1);
}

#[tokio::test]
async fn missing_cut_and_explicit_gap_leave_subscriber_coverage_unknown() {
    use SubscriberCoverage::{Complete, Unknown};

    let dir = TempDir::new().unwrap();
    let config = SignalConfig::default();
    let ring = Arc::new(SignalRing::new(config));
    let store = Arc::new(
        RocksDbStorage::open_observed(dir.path(), StorageConfig::default(), ring.clone()).unwrap(),
    );
    let broker = SignalBroker::new(store.clone(), ring, config);
    let mut subscriber = broker
        .subscribe_each_change("events", Vec::new(), 0, 0)
        .unwrap();
    let mut coverage = SubscriberObservation::default();
    assert_eq!(coverage.coverage(false), Unknown);
    assert_eq!(coverage.gap_errors(), 0);

    let mut published = 0;
    for key in [b"one", b"two", b"end"] {
        published = store
            .put("events", key, b"v", Ack::Fast, ExpectedVersion::Any)
            .unwrap()
            .seq;
    }
    store.trim_log_before(published).unwrap();
    let result = tokio::time::timeout(Duration::from_secs(2), subscriber.next_event())
        .await
        .unwrap();
    assert!(matches!(result, Err(MembusError::Gap { .. })));
    coverage.record(&result);
    assert_eq!(coverage.gap_errors(), 1);
    assert_eq!(coverage.coverage(true), Unknown);
    assert_eq!(subscriber.cursor_seq(), 0);
    assert_eq!(
        store.publication_observation().unwrap().published_seq,
        published
    );

    let snapshot = store.open_snapshot().unwrap();
    let resumed = broker.subscribe_each_change(
        "events",
        Vec::new(),
        broker.epoch(),
        snapshot.snapshot_seq(),
    );
    let mut new_window = SubscriberObservation::default();
    new_window.record(&resumed);
    assert_eq!(resumed.unwrap().cursor_seq(), published);
    assert_eq!(new_window.coverage(true), Complete);
}

#[test]
fn modeled_serial_delivery_knee_is_200_workers() {
    // A single ordered callback takes 40ms in the model. Each producer offers
    // eight writes every 50 seconds. RocksDB work is outside this service boundary.
    let tiers = [32, 50, 80, 100, 120, 150, 200];
    let knee = tiers.into_iter().find(|workers| workers * 8 * 40 >= 50_000);
    assert_eq!(knee, Some(200));
}

// Inputs are the independent census and spans from the two study ledger vectors.
// Span coordinates are relative to the observation window, in milliseconds.
fn replay_window(
    census: &[(i64, i64, i64, i64)],
    spans: &[(i64, Option<i64>)],
) -> (f64, f64, Option<f64>, i64, i64, i64) {
    const WINDOW: i64 = 10_000;
    let area: i64 = census
        .iter()
        .map(|&(from, to, waiting, serving)| (to - from) * (waiting + serving))
        .sum();
    let exits: Vec<_> = spans
        .iter()
        .filter_map(|&(enter, exit)| {
            exit.filter(|&end| (0..WINDOW).contains(&end))
                .map(|end| (enter, end))
        })
        .collect();
    let lifetime: i64 = exits.iter().map(|(enter, exit)| exit - enter).sum();
    let left_age: i64 = exits.iter().map(|(enter, _)| (-enter).max(0)).sum();
    let right_area: i64 = spans
        .iter()
        .filter(|(_, exit)| exit.is_none_or(|end| end >= WINDOW))
        .map(|(enter, _)| WINDOW - enter.max(&0))
        .sum();
    let residence_s = if exits.is_empty() {
        None
    } else {
        Some(lifetime as f64 / exits.len() as f64 / 1000.0)
    };
    (
        area as f64 / WINDOW as f64,
        exits.len() as f64 / (WINDOW as f64 / 1000.0),
        residence_s,
        left_age,
        right_area,
        area - (lifetime - left_age + right_area),
    )
}

#[test]
fn crossing_cuts_need_boundary_corrections() {
    let (occupancy, rate, residence, left_age, right_area, error) = replay_window(
        &[(0, 2_000, 0, 1), (2_000, 10_000, 1, 0)],
        &[(-4_000, Some(2_000)), (2_000, None)],
    );
    assert_eq!((occupancy, rate, residence), (1.0, 0.1, Some(6.0)));
    assert!((occupancy - rate * residence.unwrap() - 0.4).abs() < 1e-12);
    assert_eq!((left_age, right_area, error), (4_000, 8_000, 0));
}

#[test]
fn no_traffic_has_no_mean_residence() {
    assert_eq!(
        replay_window(&[(0, 10_000, 0, 0)], &[]),
        (0.0, 0.0, None, 0, 0, 0)
    );
}
