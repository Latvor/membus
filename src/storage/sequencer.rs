use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex as FastMutex;
use tokio::sync::watch;

use crate::storage::publisher::SignalPublisher;
use crate::types::{MembusError, SignalEvent};

struct SequencerState {
    draining: bool,
    next_publish_seq: u64,
    ready: BTreeMap<u64, Option<Vec<SignalEvent>>>,
    observation: Option<Box<PublicationMetrics>>,
}

#[derive(Default)]
struct PublicationMetrics {
    totals: PublicationTotals,
    ready_timing: BTreeMap<u64, ReadyTiming>,
}

struct ReadyTiming {
    reserved_at: Instant,
    ready_at: Instant,
}

/// Cumulative transitions and durations for one physical sequencer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PublicationTotals {
    pub committed_ready: u64,
    pub aborted: u64,
    pub aborted_drained: u64,
    pub callbacks_started: u64,
    pub callbacks_returned: u64,
    pub callbacks_panicked: u64,
    /// Reservation to contiguous drain grant, for drained commits and aborts.
    pub reservation_wait: Duration,
    /// Commit ready to contiguous drain grant, for callbacks started.
    pub ready_wait: Duration,
    /// Drain grant to callback completion, including panics.
    pub callback_time: Duration,
    /// Reservation to abort drain or callback completion, for exited reservations.
    pub reservation_lifetime: Duration,
}

/// A cut through one sequencer taken under its existing state lock. The published
/// watermark can advance before a callback returns. Read subscriber coverage from
/// subscription results.
#[derive(Clone, Copy, Debug)]
pub struct PublicationObservation {
    pub observed_at: Instant,
    pub published_seq: u64,
    pub reserved: u64,
    /// Settled slots still in the ready map, including aborts.
    pub settled_pending: usize,
    /// Whether a callback owns the drain and its completion is still pending.
    pub callback_active: bool,
    pub totals: PublicationTotals,
}

impl PublicationObservation {
    pub fn ready_commits_pending(&self) -> u64 {
        self.totals.committed_ready - self.totals.callbacks_started
    }

    pub fn reservations_in_flight(&self) -> u64 {
        self.reserved
            - self.totals.aborted_drained
            - self.totals.callbacks_returned
            - self.totals.callbacks_panicked
    }
}

/// Completeness of the observed subscriber horizon.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SubscriberCoverage {
    Complete,
    Unknown,
}

/// Opt-in observation of typed subscription results for one observation window.
/// After a gap or failed read, start a new window once coverage is re-established
/// by a snapshot and resubscription.
#[derive(Default)]
pub struct SubscriberObservation {
    gap_errors: u64,
    failed: bool,
}

impl SubscriberObservation {
    /// Record the result of opening the subscription or reading a subscriber event.
    /// Counts explicit gap responses, including repeated reports of the same gap.
    pub fn record<T>(&mut self, result: &Result<T, MembusError>) {
        if let Err(error) = result {
            self.failed = true;
            if matches!(error, MembusError::Gap { .. }) {
                self.gap_errors = self.gap_errors.saturating_add(1);
            }
        }
    }

    pub fn gap_errors(&self) -> u64 {
        self.gap_errors
    }

    /// The caller must establish coverage of the requested horizon. A gap or
    /// missing cut supplies no evidence about whether any obligation was orphaned.
    pub fn coverage(&self, complete_cut: bool) -> SubscriberCoverage {
        if complete_cut && !self.failed {
            SubscriberCoverage::Complete
        } else {
            SubscriberCoverage::Unknown
        }
    }
}

/// Guarantees strict contiguous sequence-order publication to [`SignalPublisher`] and
/// monotonic advancement of `published_seq` across concurrent RocksDB transactions.
pub(crate) struct PublishSequencer {
    next_seq: AtomicU64,
    published_seq: AtomicU64,
    state: FastMutex<SequencerState>,
    publisher: Arc<dyn SignalPublisher>,
    published_tx: watch::Sender<u64>,
    observed_first_seq: Option<u64>,
}

impl PublishSequencer {
    pub(crate) fn new(initial_seq: u64, publisher: Arc<dyn SignalPublisher>) -> Self {
        let (published_tx, _) = watch::channel(initial_seq);
        Self {
            next_seq: AtomicU64::new(initial_seq.saturating_add(1)),
            published_seq: AtomicU64::new(initial_seq),
            state: FastMutex::new(SequencerState {
                draining: false,
                next_publish_seq: initial_seq.saturating_add(1),
                ready: BTreeMap::new(),
                observation: None,
            }),
            publisher,
            published_tx,
            observed_first_seq: None,
        }
    }

    /// Subscribe to monotonic updates of `published_seq` whenever a contiguous commit
    /// becomes visible. Synchronized with `state` so concurrent settlements cannot
    /// observe `receiver_count() == 0` after the subscriber establishes its baseline.
    pub(crate) fn subscribe_published_seq(&self) -> watch::Receiver<u64> {
        let _guard = self.state.lock();
        let mut rx = self.published_tx.subscribe();
        let current = self.published_seq.load(Ordering::Acquire);
        self.notify_published_seq(current);
        let _ = rx.borrow_and_update();
        rx
    }

    fn notify_published_seq(&self, seq: u64) {
        self.published_tx.send_if_modified(|current| {
            if seq > *current {
                *current = seq;
                true
            } else {
                false
            }
        });
    }

    pub(super) fn enable_observation(&mut self) {
        self.observed_first_seq = Some(*self.next_seq.get_mut());
        self.state.get_mut().observation = Some(Box::default());
    }

    pub(super) fn observation(&self) -> Option<PublicationObservation> {
        let first_seq = self.observed_first_seq?;
        let guard = self.state.lock();
        let reserved = self
            .next_seq
            .load(Ordering::Acquire)
            .wrapping_sub(first_seq);
        Some(PublicationObservation {
            observed_at: Instant::now(),
            published_seq: self.published_seq(),
            reserved,
            settled_pending: guard.ready.len(),
            // Only the publisher call releases the state lock while draining.
            callback_active: guard.draining,
            totals: guard.observation.as_ref()?.totals,
        })
    }

    pub(crate) fn reserve(self: &Arc<Self>) -> SeqTicket {
        let reserved_at = self.observed_first_seq.map(|_| Instant::now());
        let seq = self.next_seq.fetch_add(1, Ordering::AcqRel);
        SeqTicket {
            seq,
            reserved_at,
            sequencer: Arc::clone(self),
            settled: false,
        }
    }

    pub(crate) fn published_seq(&self) -> u64 {
        self.published_seq.load(Ordering::Acquire)
    }

    fn settle(&self, seq: u64, reserved_at: Option<Instant>, events: Option<Vec<SignalEvent>>) {
        let mut guard = self.state.lock();
        if let (Some(metrics), Some(reserved_at)) = (&mut guard.observation, reserved_at) {
            if events.is_some() {
                metrics.totals.committed_ready += 1;
            } else {
                metrics.totals.aborted += 1;
            }
            metrics.ready_timing.insert(
                seq,
                ReadyTiming {
                    reserved_at,
                    ready_at: Instant::now(),
                },
            );
        }
        guard.ready.insert(seq, events);
        // One caller delivers contiguous events. Other committers can settle while the
        // publisher is running, including when publication calls back into storage.
        if guard.draining {
            return;
        }
        guard.draining = true;
        let mut pending_notify_seq: Option<u64> = None;
        loop {
            let current = guard.next_publish_seq;
            let Some(events) = guard.ready.remove(&current) else {
                guard.draining = false;
                let notify = pending_notify_seq
                    .take()
                    .filter(|_| self.published_tx.receiver_count() > 0);
                drop(guard);
                if let Some(notify_seq) = notify {
                    self.notify_published_seq(notify_seq);
                }
                break;
            };
            guard.next_publish_seq = current.saturating_add(1);
            if events.is_some() {
                self.published_seq.store(current, Ordering::Release);
                pending_notify_seq = Some(current);
            }
            let granted_at = guard.observation.as_mut().map(|metrics| {
                let timing = metrics
                    .ready_timing
                    .remove(&current)
                    .expect("observed ready slot");
                let now = Instant::now();
                let totals = &mut metrics.totals;
                let wait = now.duration_since(timing.reserved_at);
                totals.reservation_wait = totals.reservation_wait.saturating_add(wait);
                if events.is_some() {
                    totals.callbacks_started += 1;
                    totals.ready_wait = totals
                        .ready_wait
                        .saturating_add(now.duration_since(timing.ready_at));
                } else {
                    totals.aborted_drained += 1;
                    totals.reservation_lifetime = totals.reservation_lifetime.saturating_add(wait);
                }
                (now, timing.reserved_at)
            });
            if let Some(committed_events) = events {
                // Coalesce contiguous ready commits into a single wake when another
                // settled slot is already waiting right behind `current`.
                let notify_now = if !guard.ready.contains_key(&guard.next_publish_seq)
                    && self.published_tx.receiver_count() > 0
                {
                    pending_notify_seq.take()
                } else {
                    None
                };
                drop(guard);
                if let Some(notify_seq) = notify_now {
                    self.notify_published_seq(notify_seq);
                }
                let delivered = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    self.publisher.publish_ordered(&committed_events);
                }));
                let completed_at =
                    granted_at.map(|(granted, reserved)| (Instant::now(), granted, reserved));
                guard = self.state.lock();
                if let (Some(metrics), Some((completed, granted, reserved))) =
                    (&mut guard.observation, completed_at)
                {
                    let totals = &mut metrics.totals;
                    totals.callback_time = totals
                        .callback_time
                        .saturating_add(completed.duration_since(granted));
                    totals.reservation_lifetime = totals
                        .reservation_lifetime
                        .saturating_add(completed.duration_since(reserved));
                    if delivered.is_ok() {
                        totals.callbacks_returned += 1;
                    } else {
                        totals.callbacks_panicked += 1;
                    }
                }
                if let Err(panic) = delivered {
                    guard.draining = false;
                    let notify = pending_notify_seq
                        .take()
                        .filter(|_| self.published_tx.receiver_count() > 0);
                    drop(guard);
                    if let Some(notify_seq) = notify {
                        self.notify_published_seq(notify_seq);
                    }
                    std::panic::resume_unwind(panic);
                }
            }
        }
    }
}

/// RAII reservation for one commit sequence number. Dropping without calling
/// [`SeqTicket::commit`] settles the slot as aborted so later sequence numbers are never blocked.
pub(crate) struct SeqTicket {
    seq: u64,
    reserved_at: Option<Instant>,
    sequencer: Arc<PublishSequencer>,
    settled: bool,
}

impl SeqTicket {
    pub(crate) fn seq(&self) -> u64 {
        self.seq
    }

    pub(crate) fn commit(mut self, events: Vec<SignalEvent>) {
        self.settled = true;
        self.sequencer
            .settle(self.seq, self.reserved_at, Some(events));
    }
}

impl Drop for SeqTicket {
    fn drop(&mut self) {
        if !self.settled {
            self.sequencer.settle(self.seq, self.reserved_at, None);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::PublishSequencer;
    use crate::storage::publisher::SignalPublisher;
    use crate::types::{SignalEvent, SignalKind};

    struct VecPublisher(Mutex<Vec<u64>>);

    impl SignalPublisher for VecPublisher {
        fn publish_ordered(&self, events: &[SignalEvent]) {
            let mut guard = self.0.lock().unwrap();
            for ev in events {
                guard.push(ev.seq);
            }
        }
    }

    fn dummy_event(seq: u64) -> SignalEvent {
        SignalEvent {
            seq,
            epoch: 1,
            namespace: "ns".to_owned(),
            key: b"k".to_vec(),
            version: seq,
            kind: SignalKind::Put,
            value_hint: None,
        }
    }

    #[test]
    fn a_publisher_can_settle_another_ticket_without_deadlocking() {
        struct ReentrantPublisher(Mutex<Option<super::SeqTicket>>, Mutex<Vec<u64>>);
        impl SignalPublisher for ReentrantPublisher {
            fn publish_ordered(&self, events: &[SignalEvent]) {
                self.1.lock().unwrap().push(events[0].seq);
                if let Some(ticket) = self.0.lock().unwrap().take() {
                    ticket.commit(vec![dummy_event(2)]);
                }
            }
        }
        let publisher = Arc::new(ReentrantPublisher(Mutex::new(None), Mutex::new(Vec::new())));
        let sequencer = Arc::new(PublishSequencer::new(0, publisher.clone()));
        let first = sequencer.reserve();
        *publisher.0.lock().unwrap() = Some(sequencer.reserve());
        first.commit(vec![dummy_event(1)]);
        assert_eq!(sequencer.published_seq(), 2);
        assert_eq!(*publisher.1.lock().unwrap(), vec![1, 2]);
    }

    #[test]
    fn ready_hole_drains_after_the_held_reservation_aborts() {
        let publisher = Arc::new(VecPublisher(Mutex::new(Vec::new())));
        let mut sequencer = PublishSequencer::new(40, publisher.clone());
        sequencer.enable_observation();
        let sequencer = Arc::new(sequencer);

        let held = sequencer.reserve();
        let k = held.seq();
        let later: Vec<_> = (0..3).map(|_| sequencer.reserve()).collect();
        for ticket in later.into_iter().rev() {
            let event = dummy_event(ticket.seq());
            ticket.commit(vec![event]);
        }
        let blocked = sequencer.observation().unwrap();
        assert_eq!(blocked.reserved, 4);
        assert_eq!(blocked.reservations_in_flight(), 4);
        assert_eq!(blocked.ready_commits_pending(), 3);
        assert_eq!(blocked.settled_pending, 3);
        assert!(!blocked.callback_active);
        assert_eq!(blocked.published_seq, k - 1);
        assert_eq!(blocked.totals.callbacks_started, 0);
        assert_eq!(blocked.totals.aborted, 0);
        assert!(publisher.0.lock().unwrap().is_empty());

        let before_drop = std::time::Instant::now();
        drop(held);
        let drained = sequencer.observation().unwrap();
        assert_eq!(*publisher.0.lock().unwrap(), vec![k + 1, k + 2, k + 3]);
        assert_eq!(drained.published_seq, k + 3);
        assert_eq!(drained.reservations_in_flight(), 0);
        assert_eq!(drained.ready_commits_pending(), 0);
        assert_eq!(drained.totals.aborted, 1);
        assert_eq!(drained.totals.aborted_drained, 1);
        assert_eq!(drained.totals.committed_ready, 3);
        assert_eq!(drained.totals.callbacks_returned, 3);
        assert!(drained.totals.ready_wait >= (before_drop - blocked.observed_at) * 3);
        assert!(drained.totals.reservation_wait >= drained.totals.ready_wait);
        assert_eq!(
            drained.totals.reservation_lifetime,
            drained.totals.reservation_wait + drained.totals.callback_time
        );
    }

    #[test]
    fn out_of_order_and_aborted_tickets_publish_strictly_in_sequence() {
        let publisher = Arc::new(VecPublisher(Mutex::new(Vec::new())));
        let seq = Arc::new(PublishSequencer::new(0, publisher.clone()));

        let t1 = seq.reserve();
        let t2 = seq.reserve();
        let t3 = seq.reserve();
        assert_eq!((t1.seq(), t2.seq(), t3.seq()), (1, 2, 3));

        // Commit 3 first, abort 2, commit 1 last.
        t3.commit(vec![dummy_event(3)]);
        assert_eq!(seq.published_seq(), 0);
        drop(t2);
        assert_eq!(seq.published_seq(), 0);
        t1.commit(vec![dummy_event(1)]);

        assert_eq!(seq.published_seq(), 3);
        assert_eq!(*publisher.0.lock().unwrap(), vec![1, 3]);
    }

    #[test]
    fn published_seq_watch_coalesces_contiguous_commits_behind_a_hole() {
        let publisher = Arc::new(VecPublisher(Mutex::new(Vec::new())));
        let seq = Arc::new(PublishSequencer::new(0, publisher.clone()));
        let mut rx = seq.subscribe_published_seq();
        assert_eq!(*rx.borrow(), 0);
        assert!(!rx.has_changed().unwrap());

        let t1 = seq.reserve();
        let t2 = seq.reserve();
        let t3 = seq.reserve();
        let t4 = seq.reserve();

        // Commits behind an unresolved hole must not advance or notify.
        t4.commit(vec![dummy_event(4)]);
        t3.commit(vec![dummy_event(3)]);
        t2.commit(vec![dummy_event(2)]);
        assert_eq!(seq.published_seq(), 0);
        assert!(!rx.has_changed().unwrap());

        // Dropping the hole releases 2..=4 in one coalesced notification.
        drop(t1);
        assert_eq!(seq.published_seq(), 4);
        assert!(rx.has_changed().unwrap());
        assert_eq!(*rx.borrow_and_update(), 4);
        assert!(!rx.has_changed().unwrap());
    }

    #[test]
    fn abort_only_settlement_does_not_spuriously_notify_watch() {
        let publisher = Arc::new(VecPublisher(Mutex::new(Vec::new())));
        let seq = Arc::new(PublishSequencer::new(0, publisher));
        let mut rx = seq.subscribe_published_seq();

        let aborted = seq.reserve();
        drop(aborted);
        // Aborted tail reservations must not advance published_seq past the last durable
        // log entry, otherwise restart under the same epoch can reissue a scanned seq.
        assert_eq!(seq.published_seq(), 0);
        assert!(!rx.has_changed().unwrap());

        let committed = seq.reserve();
        committed.commit(vec![dummy_event(2)]);
        assert_eq!(seq.published_seq(), 2);
        assert!(rx.has_changed().unwrap());
        assert_eq!(*rx.borrow_and_update(), 2);
    }

    #[test]
    fn panic_in_signal_publisher_still_notifies_visible_commit_and_recovers_drain() {
        struct PanicOnFirst(Mutex<Vec<u64>>);
        impl SignalPublisher for PanicOnFirst {
            fn publish_ordered(&self, events: &[SignalEvent]) {
                let seq = events[0].seq;
                if seq == 1 {
                    panic!("simulated signal publisher panic");
                }
                self.0.lock().unwrap().push(seq);
            }
        }

        let publisher = Arc::new(PanicOnFirst(Mutex::new(Vec::new())));
        let seq = Arc::new(PublishSequencer::new(0, publisher.clone()));
        let mut rx = seq.subscribe_published_seq();

        let t1 = seq.reserve();
        let t2 = seq.reserve();
        t2.commit(vec![dummy_event(2)]);

        let panic_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            t1.commit(vec![dummy_event(1)]);
        }));
        assert!(panic_res.is_err());
        assert_eq!(seq.published_seq(), 1);
        assert!(rx.has_changed().unwrap());
        assert_eq!(*rx.borrow_and_update(), 1);

        // Next settlement must recover the drain lock and publish both 2 and 3.
        let t3 = seq.reserve();
        t3.commit(vec![dummy_event(3)]);
        assert_eq!(seq.published_seq(), 3);
        assert!(rx.has_changed().unwrap());
        assert_eq!(*rx.borrow_and_update(), 3);
        assert_eq!(*publisher.0.lock().unwrap(), vec![2, 3]);
    }

    #[test]
    fn late_subscriber_syncs_baseline_and_receives_next_commit() {
        let publisher = Arc::new(VecPublisher(Mutex::new(Vec::new())));
        let seq = Arc::new(PublishSequencer::new(0, publisher));

        let t1 = seq.reserve();
        t1.commit(vec![dummy_event(1)]);
        let t2 = seq.reserve();
        t2.commit(vec![dummy_event(2)]);

        let mut rx = seq.subscribe_published_seq();
        assert_eq!(*rx.borrow(), 2);
        assert!(!rx.has_changed().unwrap());

        let t3 = seq.reserve();
        t3.commit(vec![dummy_event(3)]);
        assert!(rx.has_changed().unwrap());
        assert_eq!(*rx.borrow_and_update(), 3);
    }
}
