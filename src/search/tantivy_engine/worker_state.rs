use std::collections::BTreeSet;

use crate::types::MembusError;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

const WRITER_HEAP_BYTES: usize = 32 * 1024 * 1024;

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

pub(super) struct WorkerState {
    pub(super) pending_hint_seq: u64,
    pub(super) dirty_through_seq: u64,
    pub(super) pending_count: usize,
    pub(super) flush_requested_seq: u64,
    pub(super) committed_seq: u64,
    // Successful idempotent projections remain here until covered by the durable watermark.
    pub(super) projected_idempotent_seqs: BTreeSet<u64>,
    pub(super) last_error: Option<String>,
    /// Sticky terminal worker failure (never consumed by `take()`); wakes every waiter.
    pub(super) fatal: Option<MembusError>,
    pub(super) pause_requested: bool,
    pub(super) worker_paused: bool,
    pub(super) shutdown: bool,
}

pub(super) fn maybe_clear_dirty(state: &WorkerState, search_dirty: &AtomicBool, latest_seq: u64) {
    if state.last_error.is_none()
        && state.fatal.is_none()
        && state.committed_seq >= state.dirty_through_seq
        && state.committed_seq >= state.pending_hint_seq
        && state.committed_seq >= latest_seq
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
