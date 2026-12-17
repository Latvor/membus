use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use crate::types::MembusError;

struct SnapshotGateInner {
    max_active: usize,
    active: AtomicUsize,
}

/// Lock-free global admission gate bounding live MVCC RocksDB snapshots so clients
/// cannot pin unbounded SST files and prevent RocksDB compaction.
#[derive(Clone)]
pub(crate) struct SnapshotAdmissionGate {
    inner: Arc<SnapshotGateInner>,
}

impl SnapshotAdmissionGate {
    pub(crate) fn new(max_active: usize) -> Self {
        Self {
            inner: Arc::new(SnapshotGateInner {
                max_active: max_active.max(1),
                active: AtomicUsize::new(0),
            }),
        }
    }

    pub(crate) fn try_acquire(&self) -> Result<SnapshotPermit, MembusError> {
        let mut cur = self.inner.active.load(Ordering::Relaxed);
        loop {
            if cur >= self.inner.max_active {
                return Err(MembusError::Busy {
                    retry_after_ms: 10,
                    reason: format!(
                        "global active snapshot limit reached ({cur}/{})",
                        self.inner.max_active
                    ),
                });
            }
            match self.inner.active.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    return Ok(SnapshotPermit {
                        inner: Arc::clone(&self.inner),
                    });
                }
                Err(actual) => cur = actual,
            }
        }
    }

    pub(crate) fn active(&self) -> usize {
        self.inner.active.load(Ordering::Acquire)
    }
}

/// RAII permit releasing one active snapshot slot when dropped.
pub(crate) struct SnapshotPermit {
    inner: Arc<SnapshotGateInner>,
}

impl Drop for SnapshotPermit {
    fn drop(&mut self) {
        self.inner.active.fetch_sub(1, Ordering::AcqRel);
    }
}
