use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use crate::types::MembusError;

const WRITER_HEAP_BYTES: usize = 32 * 1024 * 1024;
/// Longest delay between commit attempts after consecutive failures, unless the configured
/// commit interval is longer.
const MAX_COMMIT_RETRY_DELAY: Duration = Duration::from_secs(5);

/// Configuration for the embedded disk-persisted Tantivy engine + Tier-0 RAM overlay.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SearchConfig {
    pub commit_interval_ms: u64,
    pub max_buffered_docs: usize,
    pub max_overlay_docs: usize,
    pub writer_heap_bytes: usize,
}

impl Default for SearchConfig {
    fn default() -> Self {
        Self {
            commit_interval_ms: 150,
            max_buffered_docs: 256,
            max_overlay_docs: 16_384,
            writer_heap_bytes: WRITER_HEAP_BYTES,
        }
    }
}

impl SearchConfig {
    /// Effective background commit cadence (floored at 10 ms).
    pub(super) fn commit_interval(&self) -> Duration {
        Duration::from_millis(self.commit_interval_ms.max(10))
    }
}

pub(super) struct WorkerState {
    pub(super) pending_hint_seq: u64,
    pub(super) dirty_through_seq: u64,
    pub(super) pending_count: usize,
    pub(super) flush_requested_seq: u64,
    pub(super) committed_seq: u64,
    // Successful idempotent projections remain here until covered by the durable watermark.
    pub(super) projected_idempotent_seqs: BTreeSet<u64>,
    // Error of the latest failed commit attempt; cleared only by a successful commit.
    pub(super) last_error: Option<String>,
    // Monotone count of failed commit attempts; flush waiters compare it to observe every failure.
    pub(super) failed_attempts: u64,
    // Failed attempts since the last successful commit; drives the retry delay.
    pub(super) consecutive_failures: u32,
    // While set and in the future, no commit trigger (count, explicit flush or interval) fires.
    pub(super) retry_not_before: Option<Instant>,
    /// Sticky terminal worker failure (never consumed by `take()`); wakes every waiter.
    pub(super) fatal: Option<MembusError>,
    pub(super) pause_requested: bool,
    pub(super) worker_paused: bool,
    pub(super) pause_error: Option<MembusError>,
    pub(super) shutdown: bool,
}

impl WorkerState {
    pub(super) fn terminal_failure(&self) -> Option<MembusError> {
        self.fatal.clone()
    }

    /// Whether the latest commit attempt failed and no commit has succeeded since.
    pub(super) fn commit_failing(&self) -> bool {
        self.consecutive_failures > 0
    }

    /// The error of the latest failed commit attempt.
    pub(super) fn commit_failure(&self) -> MembusError {
        MembusError::Storage(
            self.last_error
                .clone()
                .unwrap_or_else(|| "search commit failed".to_owned()),
        )
    }

    /// Record a failed commit attempt and schedule the next one with capped exponential backoff.
    pub(super) fn note_commit_failure(&mut self, err: String, commit_interval: Duration) {
        self.last_error = Some(err);
        self.flush_requested_seq = self.committed_seq;
        self.failed_attempts = self.failed_attempts.wrapping_add(1);
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        let shift = self.consecutive_failures.saturating_sub(1).min(16);
        let delay = commit_interval
            .saturating_mul(1u32 << shift)
            .min(MAX_COMMIT_RETRY_DELAY.max(commit_interval));
        self.retry_not_before = Some(Instant::now() + delay);
    }

    /// Record a successful commit attempt.
    pub(super) fn note_commit_success(&mut self) {
        self.last_error = None;
        self.consecutive_failures = 0;
        self.retry_not_before = None;
    }
}

/// Clear `search_dirty` once every deferred and ingested op is committed and the latest commit
/// attempt succeeded. Writes that carry no search op do not hold the flag.
pub(super) fn maybe_clear_dirty(state: &WorkerState, search_dirty: &AtomicBool) {
    if state.fatal.is_none()
        && state.last_error.is_none()
        && state.committed_seq >= state.dirty_through_seq
        && state.committed_seq >= state.pending_hint_seq
    {
        search_dirty.store(false, Ordering::Release);
    }
}

pub(super) fn consume_fault(counter: &AtomicUsize) -> bool {
    let mut cur = counter.load(Ordering::Acquire);
    while cur > 0 {
        match counter.compare_exchange_weak(cur, cur - 1, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return true,
            Err(actual) => cur = actual,
        }
    }
    false
}
