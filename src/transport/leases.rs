//! Lease recovery identity and renewal capacity shared by all listeners.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc};
use std::thread::{self, JoinHandle};

use parking_lot::Mutex;
use sha2::{Digest, Sha256};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::types::{MembusError, Principal};

pub(crate) const LEASE_RENEWAL_LIMIT_REASON: &str = "lease renewal request limit reached";
const RENEWAL_WORKERS: usize = 4;
pub(crate) const MAX_RENEWALS_IN_FLIGHT: usize = 64;
pub(crate) type RenewalJob = Box<dyn FnOnce() + Send>;

struct RenewalPool {
    jobs: Option<mpsc::Sender<RenewalJob>>,
    workers: Vec<JoinHandle<()>>,
}

impl RenewalPool {
    fn start() -> Result<Self, MembusError> {
        let (jobs, receiver) = mpsc::channel::<RenewalJob>();
        let receiver = Arc::new(Mutex::new(receiver));
        let mut workers = Vec::with_capacity(RENEWAL_WORKERS);
        for id in 0..RENEWAL_WORKERS {
            let receiver = Arc::clone(&receiver);
            let handle = thread::Builder::new()
                .name(format!("membus-lease-renew-{id}"))
                .spawn(move || {
                    while let Ok(job) = {
                        let receiver = receiver.lock();
                        receiver.recv()
                    } {
                        job();
                    }
                })?;
            workers.push(handle);
        }
        Ok(Self {
            jobs: Some(jobs),
            workers,
        })
    }
}

impl Drop for RenewalPool {
    fn drop(&mut self) {
        self.jobs.take();
        for handle in self.workers.drain(..) {
            let _ = handle.join();
        }
    }
}

/// Shared resident-wide lease-renewal admission gate and isolated worker pool used by both
/// HTTP (`POST /v2/leases/renew`) and binary `membus/2` (`Request::RenewLease`) so renewals
/// remain schedulable even when bulk requests saturate per-connection credit windows or the
/// Tokio blocking pool.
pub(crate) struct LeaseRenewals {
    permits: Arc<Semaphore>,
    refusals: AtomicU64,
    pool: Mutex<Option<RenewalPool>>,
}

impl LeaseRenewals {
    pub(crate) fn new() -> Self {
        Self {
            permits: Arc::new(Semaphore::new(MAX_RENEWALS_IN_FLIGHT)),
            refusals: AtomicU64::new(0),
            pool: Mutex::new(None),
        }
    }

    pub(crate) fn try_admit(&self) -> Result<OwnedSemaphorePermit, MembusError> {
        Arc::clone(&self.permits).try_acquire_owned().map_err(|_| {
            self.refusals.fetch_add(1, Ordering::Relaxed);
            MembusError::Busy {
                retry_after_ms: 10,
                reason: LEASE_RENEWAL_LIMIT_REASON.to_owned(),
            }
        })
    }

    pub(crate) fn submit(&self, job: RenewalJob) -> Result<(), MembusError> {
        let sender = {
            let mut guard = self.pool.lock();
            if guard.is_none() {
                *guard = Some(RenewalPool::start()?);
            }
            guard
                .as_ref()
                .and_then(|pool| pool.jobs.as_ref())
                .cloned()
                .ok_or(MembusError::Closed)?
        };
        sender.send(job).map_err(|_| MembusError::Closed)
    }

    pub(crate) fn refusals(&self) -> u64 {
        self.refusals.load(Ordering::Relaxed)
    }
}

pub(crate) fn recovery_digest(
    secret: &str,
    principal: Option<&Principal>,
    ttl_ms: u64,
) -> Result<[u8; 32], MembusError> {
    if secret.len() != 64
        || !secret
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err(MembusError::InvalidArgument(
            "recovery_secret must contain 64 lowercase hex digits".into(),
        ));
    }
    let mut hash = Sha256::new();
    hash.update(b"membus:lease:acquire-recovery:v1\0");
    hash.update(secret.as_bytes());
    hash.update(ttl_ms.to_be_bytes());
    if let Some(principal) = principal {
        hash.update([1]);
        hash.update(principal.id.as_bytes());
    } else {
        hash.update([0]);
    }
    Ok(hash.finalize().into())
}
