use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Instant;

pub(crate) const STORAGE_OP_LIMIT: &str = "in-flight op limit";
pub(crate) const STORAGE_BYTE_LIMIT: &str = "in-flight byte budget";

use crate::types::MembusError;

pub use crate::storage::admission_config::AdmissionConfig;

struct AdmissionInner {
    config: AdmissionConfig,
    in_flight_ops: AtomicUsize,
    in_flight_bytes: AtomicUsize,
    observation: Option<Box<AdmissionCounters>>,
}

#[derive(Default)]
struct AdmissionCounters {
    granted: AtomicU64,
    released: AtomicU64,
    idempotent_replays: AtomicU64,
    busy_ops: AtomicU64,
    busy_bytes: AtomicU64,
    permit_ns: AtomicU64,
}

/// Cumulative per-gate counters and live budget gauges. Counter deltas at quiescent
/// cuts give offers (granted plus Busy), exits, and total time held by exiting permits.
/// Concurrent reads are approximate: gauges include provisional reservations, and
/// individual fields can reflect different points in a racing acquisition or release.
#[derive(Clone, Copy, Debug)]
pub struct AdmissionObservation {
    pub observed_at: Instant,
    pub in_flight_ops: usize,
    pub in_flight_bytes: usize,
    pub granted: u64,
    pub released: u64,
    /// Admitted KV write attempts returned from a previously saved receipt.
    pub idempotent_replays: u64,
    pub busy_ops: u64,
    pub busy_bytes: u64,
    /// Nanoseconds held by released permits. Compute deltas with wrapping subtraction.
    pub permit_ns: u64,
}

/// Lock-free atomic admission gate bounding in-flight operation count and byte volume.
///
/// Callers receive an RAII [`AdmissionPermit`] that releases both budgets on drop.
#[derive(Clone)]
pub struct AdmissionGate {
    inner: Arc<AdmissionInner>,
}

impl AdmissionGate {
    pub fn new(config: AdmissionConfig) -> Self {
        Self::with_observation(config, None)
    }

    /// Start collecting metrics on a new, empty gate.
    pub fn new_observed(config: AdmissionConfig) -> Self {
        Self::with_observation(config, Some(Box::default()))
    }

    fn with_observation(
        config: AdmissionConfig,
        observation: Option<Box<AdmissionCounters>>,
    ) -> Self {
        Self {
            inner: Arc::new(AdmissionInner {
                config,
                in_flight_ops: AtomicUsize::new(0),
                in_flight_bytes: AtomicUsize::new(0),
                observation,
            }),
        }
    }

    pub fn observation(&self) -> Option<AdmissionObservation> {
        let counters = self.inner.observation.as_ref()?;
        Some(AdmissionObservation {
            observed_at: Instant::now(),
            in_flight_ops: self.in_flight_ops(),
            in_flight_bytes: self.in_flight_bytes(),
            granted: counters.granted.load(Ordering::Relaxed),
            released: counters.released.load(Ordering::Relaxed),
            idempotent_replays: counters.idempotent_replays.load(Ordering::Relaxed),
            busy_ops: counters.busy_ops.load(Ordering::Relaxed),
            busy_bytes: counters.busy_bytes.load(Ordering::Relaxed),
            permit_ns: counters.permit_ns.load(Ordering::Relaxed),
        })
    }

    pub fn try_acquire(&self, bytes: usize) -> Result<AdmissionPermit, MembusError> {
        let mut ops = self.inner.in_flight_ops.load(Ordering::Relaxed);
        loop {
            if ops >= self.inner.config.max_in_flight_ops {
                if let Some(counters) = &self.inner.observation {
                    counters.busy_ops.fetch_add(1, Ordering::Relaxed);
                }
                return Err(MembusError::Busy {
                    retry_after_ms: self.inner.config.retry_after_ms,
                    reason: format!(
                        "{STORAGE_OP_LIMIT} reached ({}/{})",
                        ops, self.inner.config.max_in_flight_ops
                    ),
                });
            }
            match self.inner.in_flight_ops.compare_exchange_weak(
                ops,
                ops + 1,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => ops = actual,
            }
        }

        let mut cur_bytes = self.inner.in_flight_bytes.load(Ordering::Relaxed);
        loop {
            let Some(next_bytes) = cur_bytes
                .checked_add(bytes)
                .filter(|next| *next <= self.inner.config.max_in_flight_bytes)
            else {
                self.inner.in_flight_ops.fetch_sub(1, Ordering::AcqRel);
                if let Some(counters) = &self.inner.observation {
                    counters.busy_bytes.fetch_add(1, Ordering::Relaxed);
                }
                return Err(MembusError::Busy {
                    retry_after_ms: self.inner.config.retry_after_ms,
                    reason: format!(
                        "{STORAGE_BYTE_LIMIT} reached ({}+{bytes} > {})",
                        cur_bytes, self.inner.config.max_in_flight_bytes
                    ),
                });
            };
            match self.inner.in_flight_bytes.compare_exchange_weak(
                cur_bytes,
                next_bytes,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => cur_bytes = actual,
            }
        }

        let granted_at = self.inner.observation.as_ref().map(|counters| {
            let now = Instant::now();
            counters.granted.fetch_add(1, Ordering::Relaxed);
            now
        });
        Ok(AdmissionPermit {
            inner: Arc::clone(&self.inner),
            bytes,
            granted_at,
        })
    }

    pub fn in_flight_ops(&self) -> usize {
        self.inner.in_flight_ops.load(Ordering::Acquire)
    }

    pub fn in_flight_bytes(&self) -> usize {
        self.inner.in_flight_bytes.load(Ordering::Acquire)
    }
}

/// RAII permit releasing reserved op and byte capacity on drop.
pub struct AdmissionPermit {
    inner: Arc<AdmissionInner>,
    bytes: usize,
    granted_at: Option<Instant>,
}

impl AdmissionPermit {
    pub(super) fn record_replay(&self) {
        if let Some(counters) = &self.inner.observation {
            counters.idempotent_replays.fetch_add(1, Ordering::Relaxed);
        }
    }
}

impl Drop for AdmissionPermit {
    fn drop(&mut self) {
        self.inner
            .in_flight_bytes
            .fetch_sub(self.bytes, Ordering::AcqRel);
        self.inner.in_flight_ops.fetch_sub(1, Ordering::AcqRel);
        if let (Some(counters), Some(granted_at)) = (&self.inner.observation, self.granted_at) {
            let held_ns = granted_at.elapsed().as_nanos().min(u128::from(u64::MAX)) as u64;
            counters.permit_ns.fetch_add(held_ns, Ordering::Relaxed);
            counters.released.fetch_add(1, Ordering::Relaxed);
        }
    }
}
