//! Bounded, deadline-aware cutover hold gate for `membus-ab-router`.
//!
//! During a planned fenced slot swap (`/admin/cutover` or `/admin/rollback`), incoming data-plane
//! writes wait in this gate until the newly promoted Primary is `Active` and its `role_epoch` is
//! published in `RouteTopologyState`, then dispatch cleanly to the new Primary without forcing
//! client-side retries.
//!
//! Every held request receives a unique monotonic `entry_id: u64` (never keyed by logical KV key
//! or idempotency key), so concurrent duplicate IDs can never overwrite each other's retained byte
//! accounting. An RAII [`HoldTicket`] guarantees exact slot and byte release on wake-up, expiry,
//! client disconnect, or task cancellation.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use serde::Serialize;
use tokio::sync::Notify;

/// Default maximum concurrent requests held in the cutover gate.
pub const DEFAULT_CUTOVER_HOLD_MAX_OPS: usize = 256;
/// Default maximum retained request payload bytes held in the cutover gate (16 MiB).
pub const DEFAULT_CUTOVER_HOLD_MAX_BYTES: usize = 16 * 1024 * 1024;
/// Default maximum duration a request may wait in the cutover gate (5 s).
pub const DEFAULT_CUTOVER_HOLD_TIMEOUT_MS: u64 = 5_000;

/// Capacity and deadline bounds for the bounded cutover hold gate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CutoverHoldConfig {
    /// Enable bounded write holding across planned fenced slot swaps. Defaults to `false`
    /// (fail-fast `409 role_fenced` during swap) so existing cooperative-retry callers remain
    /// unchanged until bounded-hold cutover is explicitly configured.
    pub enabled: bool,
    pub max_ops: usize,
    pub max_bytes: usize,
    pub timeout_ms: u64,
}

impl Default for CutoverHoldConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            max_ops: DEFAULT_CUTOVER_HOLD_MAX_OPS,
            max_bytes: DEFAULT_CUTOVER_HOLD_MAX_BYTES,
            timeout_ms: DEFAULT_CUTOVER_HOLD_TIMEOUT_MS,
        }
    }
}

impl CutoverHoldConfig {
    /// Default bounded-hold configuration with holding enabled.
    pub fn enabled_defaults() -> Self {
        Self {
            enabled: true,
            ..Self::default()
        }
    }
}

/// Live telemetry snapshot for the bounded cutover hold gate.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct CutoverHoldMetrics {
    pub active: bool,
    pub waiting_ops: usize,
    pub waiting_bytes: usize,
    pub in_flight_dispatches: usize,
    pub admitted_total: u64,
    pub released_total: u64,
    pub rejected_total: u64,
    pub expired_total: u64,
    pub rerouted_total: u64,
}

/// Reason a held request was refused before dispatch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CutoverHoldError {
    /// Hold gate capacity (`max_ops` or `max_bytes`) would be exceeded.
    Saturated {
        waiting_ops: usize,
        waiting_bytes: usize,
        max_ops: usize,
        max_bytes: usize,
    },
    /// Request deadline elapsed before cutover finished; dispatch is refused.
    Expired,
}

struct HeldEntry {
    charged_bytes: usize,
}

struct HoldState {
    holding: bool,
    next_entry_id: u64,
    waiting: HashMap<u64, HeldEntry>,
    waiting_bytes: usize,
    admitted_total: u64,
    released_total: u64,
    rejected_total: u64,
    expired_total: u64,
}

/// Shared bounded hold gate coordinating planned cutover handoff across data-plane writes.
pub struct CutoverHoldGate {
    cfg: CutoverHoldConfig,
    holding_flag: AtomicBool,
    active_dispatches: AtomicUsize,
    rerouted_total: AtomicU64,
    state: Mutex<HoldState>,
    release_notify: Notify,
    dispatch_drain_notify: Notify,
}

/// RAII guard tracking one router-admitted data-plane write currently dispatched to a primary.
///
/// Acquired via a `SeqCst` Dekker barrier with `holding_flag` so `begin()` followed by
/// `wait_in_flight_dispatches_drain()` can never miss a write that bypassed `wait_if_holding`.
pub struct ActiveDispatchGuard<'a> {
    gate: &'a CutoverHoldGate,
}

impl Drop for ActiveDispatchGuard<'_> {
    fn drop(&mut self) {
        let prev = self.gate.active_dispatches.fetch_sub(1, Ordering::SeqCst);
        if prev == 1 {
            self.gate.dispatch_drain_notify.notify_waiters();
        }
    }
}

/// RAII guard holding the gate closed for the duration of a fenced slot swap.
pub struct CutoverHoldGuard {
    gate: Arc<CutoverHoldGate>,
}

impl Drop for CutoverHoldGuard {
    fn drop(&mut self) {
        self.gate.release();
    }
}

/// RAII accounting ticket guaranteeing a held request's slot and byte charge are always released.
struct HoldTicket<'a> {
    gate: &'a CutoverHoldGate,
    entry_id: u64,
}

impl Drop for HoldTicket<'_> {
    fn drop(&mut self) {
        let mut st = self.gate.state.lock();
        if let Some(entry) = st.waiting.remove(&self.entry_id) {
            st.waiting_bytes = st.waiting_bytes.saturating_sub(entry.charged_bytes);
        }
        debug_assert_eq!(
            st.waiting_bytes,
            st.waiting.values().map(|e| e.charged_bytes).sum::<usize>()
        );
    }
}

impl CutoverHoldGate {
    pub fn new(cfg: CutoverHoldConfig) -> Self {
        Self {
            cfg,
            holding_flag: AtomicBool::new(false),
            active_dispatches: AtomicUsize::new(0),
            rerouted_total: AtomicU64::new(0),
            state: Mutex::new(HoldState {
                holding: false,
                next_entry_id: 1,
                waiting: HashMap::new(),
                waiting_bytes: 0,
                admitted_total: 0,
                released_total: 0,
                rejected_total: 0,
                expired_total: 0,
            }),
            release_notify: Notify::new(),
            dispatch_drain_notify: Notify::new(),
        }
    }

    pub fn config(&self) -> CutoverHoldConfig {
        self.cfg
    }

    pub fn is_holding(&self) -> bool {
        self.holding_flag.load(Ordering::SeqCst)
    }

    pub fn in_flight_dispatches(&self) -> usize {
        self.active_dispatches.load(Ordering::SeqCst)
    }

    pub fn record_reroute(&self) {
        self.rerouted_total.fetch_add(1, Ordering::AcqRel);
    }

    pub fn record_expired(&self) {
        let mut st = self.state.lock();
        st.expired_total = st.expired_total.saturating_add(1);
    }

    /// Enter holding mode (when `cfg.enabled` is true) and return an RAII guard that releases
    /// all waiters on drop. When `cfg.enabled` is false, returns a no-op guard preserving
    /// fail-fast `409 role_fenced` semantics during swaps.
    pub fn begin(self: &Arc<Self>) -> CutoverHoldGuard {
        if self.cfg.enabled {
            let mut st = self.state.lock();
            st.holding = true;
            self.holding_flag.store(true, Ordering::SeqCst);
        }
        CutoverHoldGuard {
            gate: Arc::clone(self),
        }
    }

    fn release(&self) {
        {
            let mut st = self.state.lock();
            st.holding = false;
            self.holding_flag.store(false, Ordering::SeqCst);
        }
        self.release_notify.notify_waiters();
    }

    /// Wait up to `timeout` for router-admitted writes that entered dispatch before `begin()`
    /// to finish before fencing the outgoing primary.
    pub async fn wait_in_flight_dispatches_drain(&self, timeout: Duration) -> bool {
        if !self.cfg.enabled {
            return true;
        }
        let deadline = Instant::now() + timeout;
        loop {
            let notified = self.dispatch_drain_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.active_dispatches.load(Ordering::SeqCst) == 0 {
                return true;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return self.active_dispatches.load(Ordering::SeqCst) == 0;
            }
            let _ = tokio::time::timeout(remaining, notified).await;
        }
    }

    /// Acquire an [`ActiveDispatchGuard`] atomically with the non-holding check, waiting in the
    /// bounded hold gate whenever a planned cutover is active.
    pub async fn acquire_dispatch_or_wait(
        &self,
        charged_bytes: usize,
        caller_deadline_ms: Option<u64>,
    ) -> Result<ActiveDispatchGuard<'_>, CutoverHoldError> {
        let start = Instant::now();
        loop {
            self.active_dispatches.fetch_add(1, Ordering::SeqCst);
            let guard = ActiveDispatchGuard { gate: self };
            if !self.holding_flag.load(Ordering::SeqCst) {
                return Ok(guard);
            }
            drop(guard);

            let remaining_caller_ms = caller_deadline_ms.map(|limit| {
                let elapsed = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
                limit.saturating_sub(elapsed)
            });
            self.wait_if_holding(charged_bytes, remaining_caller_ms)
                .await?;
        }
    }

    pub fn metrics(&self) -> CutoverHoldMetrics {
        let st = self.state.lock();
        CutoverHoldMetrics {
            active: st.holding,
            waiting_ops: st.waiting.len(),
            waiting_bytes: st.waiting_bytes,
            in_flight_dispatches: self.active_dispatches.load(Ordering::SeqCst),
            admitted_total: st.admitted_total,
            released_total: st.released_total,
            rejected_total: st.rejected_total,
            expired_total: st.expired_total,
            rerouted_total: self.rerouted_total.load(Ordering::Acquire),
        }
    }

    /// Wait if a cutover hold is active, charging `charged_bytes` under a unique monotonic
    /// `entry_id` until released or `deadline` expires.
    ///
    /// Returns `Ok(true)` if the request waited and was released before `deadline`,
    /// `Ok(false)` if no hold was active, or `Err(CutoverHoldError)` if capacity or deadline
    /// prevented waiting/dispatching.
    pub async fn wait_if_holding(
        &self,
        charged_bytes: usize,
        caller_deadline_ms: Option<u64>,
    ) -> Result<bool, CutoverHoldError> {
        // Lock-free fast path when no cutover is active.
        if !self.holding_flag.load(Ordering::Acquire) {
            return Ok(false);
        }

        let max_wait_ms = match caller_deadline_ms {
            Some(ms) => ms.min(self.cfg.timeout_ms),
            None => self.cfg.timeout_ms,
        };
        let deadline = Instant::now() + Duration::from_millis(max_wait_ms);

        // Register wakeup listener before checking state under lock to avoid any lost-wakeup race.
        let notified = self.release_notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();

        let ticket = {
            let mut st = self.state.lock();
            if !st.holding {
                return Ok(false);
            }
            if max_wait_ms == 0 || Instant::now() >= deadline {
                st.expired_total = st.expired_total.saturating_add(1);
                return Err(CutoverHoldError::Expired);
            }
            let next_bytes = st.waiting_bytes.checked_add(charged_bytes);
            if self.cfg.max_ops == 0
                || st.waiting.len() >= self.cfg.max_ops
                || next_bytes.is_none_or(|b| b > self.cfg.max_bytes)
            {
                st.rejected_total = st.rejected_total.saturating_add(1);
                return Err(CutoverHoldError::Saturated {
                    waiting_ops: st.waiting.len(),
                    waiting_bytes: st.waiting_bytes,
                    max_ops: self.cfg.max_ops,
                    max_bytes: self.cfg.max_bytes,
                });
            }
            let entry_id = st.next_entry_id;
            st.next_entry_id = st.next_entry_id.wrapping_add(1).max(1);
            let prev = st.waiting.insert(entry_id, HeldEntry { charged_bytes });
            debug_assert!(prev.is_none(), "monotonic entry_id must never collide");
            st.waiting_bytes = next_bytes.unwrap_or(self.cfg.max_bytes);
            st.admitted_total = st.admitted_total.saturating_add(1);
            HoldTicket {
                gate: self,
                entry_id,
            }
        };

        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                drop(ticket);
                let mut st = self.state.lock();
                st.expired_total = st.expired_total.saturating_add(1);
                return Err(CutoverHoldError::Expired);
            }

            if tokio::time::timeout(remaining, notified.as_mut())
                .await
                .is_err()
            {
                drop(ticket);
                let mut st = self.state.lock();
                st.expired_total = st.expired_total.saturating_add(1);
                return Err(CutoverHoldError::Expired);
            }

            // Re-arm notification before re-checking `holding` in case another swap began.
            notified.set(self.release_notify.notified());
            notified.as_mut().enable();

            if !self.holding_flag.load(Ordering::Acquire) {
                drop(ticket);
                // Re-check expiry even after wake-up so expired requests are never dispatched.
                if Instant::now() >= deadline {
                    let mut st = self.state.lock();
                    st.expired_total = st.expired_total.saturating_add(1);
                    return Err(CutoverHoldError::Expired);
                }
                let mut st = self.state.lock();
                st.released_total = st.released_total.saturating_add(1);
                return Ok(true);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn duplicate_concurrent_waiters_account_bytes_independently_and_release_cleanly() {
        let gate = Arc::new(CutoverHoldGate::new(CutoverHoldConfig {
            enabled: true,
            max_ops: 4,
            max_bytes: 250,
            timeout_ms: 2_000,
        }));
        let guard = gate.begin();

        // Two concurrent requests (even representing identical logical/idempotency keys) get
        // distinct entry IDs and additive byte charges (100 + 100 = 200).
        let g1 = Arc::clone(&gate);
        let t1 = tokio::spawn(async move { g1.wait_if_holding(100, None).await });
        let g2 = Arc::clone(&gate);
        let t2 = tokio::spawn(async move { g2.wait_if_holding(100, None).await });

        tokio::time::timeout(Duration::from_secs(1), async {
            while gate.metrics().waiting_ops < 2 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("both waiters admitted");

        let snap = gate.metrics();
        assert!(snap.active);
        assert_eq!(snap.waiting_ops, 2);
        assert_eq!(snap.waiting_bytes, 200);
        assert_eq!(snap.admitted_total, 2);

        // Third concurrent request of 100 bytes exceeds max_bytes (250) and is rejected cleanly.
        let sat = gate
            .wait_if_holding(100, None)
            .await
            .expect_err("must reject over byte cap");
        assert!(matches!(
            sat,
            CutoverHoldError::Saturated {
                waiting_ops: 2,
                waiting_bytes: 200,
                max_ops: 4,
                max_bytes: 250
            }
        ));

        // Dropping the guard releases both waiters cleanly and returns occupancy to zero.
        drop(guard);
        assert_eq!(t1.await.unwrap(), Ok(true));
        assert_eq!(t2.await.unwrap(), Ok(true));
        let post = gate.metrics();
        assert!(!post.active);
        assert_eq!(post.waiting_ops, 0);
        assert_eq!(post.waiting_bytes, 0);
        assert_eq!(post.released_total, 2);
        assert_eq!(post.rejected_total, 1);
    }

    #[tokio::test]
    async fn expired_and_cancelled_waiters_never_leak_bytes_or_dispatch() {
        let gate = Arc::new(CutoverHoldGate::new(CutoverHoldConfig {
            enabled: true,
            max_ops: 4,
            max_bytes: 512,
            timeout_ms: 2_000,
        }));
        let _guard = gate.begin();

        // 1. Short caller deadline expires without dispatching and frees bytes.
        let exp = gate.wait_if_holding(128, Some(25)).await;
        assert_eq!(exp, Err(CutoverHoldError::Expired));
        assert_eq!(gate.metrics().waiting_ops, 0);
        assert_eq!(gate.metrics().waiting_bytes, 0);
        assert_eq!(gate.metrics().expired_total, 1);

        // 2. Aborted/disconnected future frees slot and bytes via RAII HoldTicket drop.
        let g = Arc::clone(&gate);
        let handle = tokio::spawn(async move { g.wait_if_holding(200, None).await });
        tokio::time::timeout(Duration::from_secs(1), async {
            while gate.metrics().waiting_ops < 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("waiter admitted");
        assert_eq!(gate.metrics().waiting_bytes, 200);
        handle.abort();
        let _ = handle.await;
        assert_eq!(gate.metrics().waiting_ops, 0);
        assert_eq!(gate.metrics().waiting_bytes, 0);
    }

    #[tokio::test]
    async fn pre_fence_dispatch_barrier_tracks_and_drains_in_flight_writes() {
        let gate = Arc::new(CutoverHoldGate::new(CutoverHoldConfig {
            enabled: true,
            max_ops: 4,
            max_bytes: 512,
            timeout_ms: 2_000,
        }));

        // Write enters dispatch BEFORE cutover hold begins.
        let dispatch_guard = gate
            .acquire_dispatch_or_wait(64, None)
            .await
            .expect("admitted before hold");
        assert_eq!(gate.in_flight_dispatches(), 1);

        let hold_guard = gate.begin();
        // While dispatch_guard is held, pre-fence drain does not complete early.
        assert!(
            !gate
                .wait_in_flight_dispatches_drain(Duration::from_millis(20))
                .await
        );

        // Dropping dispatch_guard wakes drain immediately.
        let g = Arc::clone(&gate);
        let drain_task = tokio::spawn(async move {
            g.wait_in_flight_dispatches_drain(Duration::from_secs(1))
                .await
        });
        tokio::time::sleep(Duration::from_millis(10)).await;
        drop(dispatch_guard);
        assert!(drain_task.await.unwrap());
        assert_eq!(gate.in_flight_dispatches(), 0);
        drop(hold_guard);
    }
}
