use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;

use tantivy::{Index, IndexReader};

use crate::search::overlay::Tier0Overlay;
use crate::storage::StorageEngine;
use crate::types::SearchSyncStatus;

use super::schema::SearchSchemaFields;
use super::worker_state::WorkerState;

/// Embedded disk-persisted Tantivy search engine with 0 ms Tier-0 RAM live delta overlay,
/// deterministic contiguous `CF_LOG` replay, visibility isolation, and prefix revocation.
pub struct SearchEngine {
    pub(super) storage: Arc<dyn StorageEngine>,
    pub(super) index: Index,
    pub(super) reader: IndexReader,
    pub(super) fields: SearchSchemaFields,
    pub(super) epoch: u64,
    pub(super) overlay: Arc<Tier0Overlay>,
    pub(super) committed_seq: Arc<AtomicU64>,
    pub(super) deferred_ingest_total: Arc<AtomicU64>,
    pub(super) search_dirty: Arc<AtomicBool>,
    pub(super) fail_ingest_remaining: Arc<AtomicUsize>,
    pub(super) fail_flush_remaining: Arc<AtomicUsize>,
    pub(super) worker_state: Arc<(Mutex<WorkerState>, Condvar)>,
    pub(super) worker_handle: Mutex<Option<JoinHandle<()>>>,
}

impl SearchEngine {
    /// Last contiguous commit sequence durably flushed to Tantivy and checkpointed in `meta` CF.
    pub fn committed_seq(&self) -> u64 {
        self.committed_seq.load(Ordering::Acquire)
    }

    pub(crate) fn projection_receipt(
        &self,
        seq: u64,
        epoch: u64,
        ingested: bool,
        remember: bool,
    ) -> (SearchSyncStatus, Option<u64>) {
        if epoch != self.epoch {
            return (SearchSyncStatus::Deferred, None);
        }
        let (lock, _) = &*self.worker_state;
        let mut state = lock.lock().unwrap_or_else(|e| e.into_inner());
        let committed_seq = self.committed_seq();
        if remember && ingested && seq > committed_seq {
            state.projected_idempotent_seqs.insert(seq);
        }
        let status =
            if seq <= committed_seq || ingested || state.projected_idempotent_seqs.contains(&seq) {
                SearchSyncStatus::Synced
            } else {
                SearchSyncStatus::Deferred
            };
        (status, Some(committed_seq))
    }

    /// Number of uncommitted live/tombstone docs currently held in the Tier-0 RAM overlay.
    pub fn overlay_len(&self) -> usize {
        self.overlay.len()
    }

    /// Total number of post-commit search ingestion operations that failed and were deferred
    /// for `CF_LOG` catch-up replay.
    pub fn deferred_ingest_total(&self) -> u64 {
        self.deferred_ingest_total.load(Ordering::Acquire)
    }

    /// Whether the search index currently has deferred post-commit operations pending `CF_LOG` replay.
    pub fn is_dirty(&self) -> bool {
        self.search_dirty.load(Ordering::Acquire)
    }

    /// Inject deterministic post-commit ingest failures for testing deferred search recovery.
    #[doc(hidden)]
    pub fn inject_ingest_failure(&self, count: usize) {
        self.fail_ingest_remaining.store(count, Ordering::Release);
    }

    /// Inject deterministic `flush_sync` failures for testing observable shutdown/flush error handling.
    #[doc(hidden)]
    pub fn inject_flush_failure(&self, count: usize) {
        self.fail_flush_remaining.store(count, Ordering::Release);
    }
}

impl Drop for SearchEngine {
    fn drop(&mut self) {
        {
            let (lock, cv) = &*self.worker_state;
            if let Ok(mut state) = lock.lock() {
                state.shutdown = true;
                cv.notify_all();
            }
        }
        if let Ok(mut guard) = self.worker_handle.lock() {
            if let Some(handle) = guard.take() {
                let _ = handle.join();
            }
        }
    }
}
