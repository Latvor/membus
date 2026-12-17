use std::time::{Duration, Instant};

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

pub const OS_CACHE_MAX_REQUEST_BYTES: usize = 128 * 1024;
const FRESH_FOR: Duration = Duration::from_secs(2);
const HEALTHY_FOR: Duration = Duration::from_secs(5);

/// Counts logical cache file dispatches and their rejection reasons. Filesystem
/// and device-level request amplification is outside the application's control.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsCacheStats {
    pub admitted: u64,
    pub busy_or_stale: u64,
    pub rate_limited: u64,
    pub inflight_limited: u64,
    pub oversized: u64,
}

#[derive(Default)]
struct State {
    stats: OsCacheStats,
    sample: Option<Instant>,
    healthy_since: Option<Instant>,
    last_dispatch: Option<Instant>,
    inflight: usize,
}

/// Shared per-engine gate, irrespective of namespace. The only OS tier
/// operation supported by the engine is a bounded read of pre-seeded data.
/// Unknown, invalid, stale, or high-pressure observations close the gate.
pub(crate) struct OsCacheGuard {
    spacing: Duration,
    max_inflight: usize,
    busy_cutoff: f64,
    state: Mutex<State>,
}

impl OsCacheGuard {
    pub(crate) fn new(max_iops: u32, max_inflight: usize, busy_cutoff: u32) -> Self {
        Self {
            spacing: Duration::from_nanos(1_000_000_000u64.div_ceil(u64::from(max_iops))),
            max_inflight,
            busy_cutoff: f64::from(busy_cutoff),
            state: Mutex::new(State::default()),
        }
    }

    pub(crate) fn observe(&self, now: Instant, busy_pct: f64, queue_depth: f64) {
        let mut s = self.state.lock();
        let healthy =
            (0.0..self.busy_cutoff).contains(&busy_pct) && (0.0..0.25).contains(&queue_depth);
        if !healthy {
            s.healthy_since = None;
        } else if s
            .sample
            .is_none_or(|old| now < old || now.duration_since(old) >= FRESH_FOR)
            || s.healthy_since.is_none()
        {
            s.healthy_since = Some(now);
        }
        s.sample = Some(now);
    }

    pub(crate) fn stats(&self) -> OsCacheStats {
        self.state.lock().stats
    }

    pub(crate) fn try_read(&self, now: Instant, bytes: usize) -> Option<OsReadPermit<'_>> {
        let mut s = self.state.lock();
        if bytes > OS_CACHE_MAX_REQUEST_BYTES {
            s.stats.oversized += 1;
            return None;
        }
        if s.sample
            .is_none_or(|sample| now < sample || now.duration_since(sample) >= FRESH_FOR)
            || s.healthy_since
                .is_none_or(|since| now.saturating_duration_since(since) < HEALTHY_FOR)
        {
            s.stats.busy_or_stale += 1;
            return None;
        }
        if s.inflight >= self.max_inflight {
            s.stats.inflight_limited += 1;
            return None;
        }
        if s.last_dispatch
            .is_some_and(|last| now.saturating_duration_since(last) < self.spacing)
        {
            s.stats.rate_limited += 1;
            return None;
        }
        s.last_dispatch = Some(now);
        s.inflight += 1;
        s.stats.admitted += 1;
        Some(OsReadPermit(self))
    }
}

pub(crate) struct OsReadPermit<'a>(&'a OsCacheGuard);

impl Drop for OsReadPermit<'_> {
    fn drop(&mut self) {
        self.0.state.lock().inflight -= 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gate_is_fail_closed_and_spaced_under_virtual_clock() {
        let g = OsCacheGuard::new(20, 1, 10);
        let t = Instant::now();
        assert!(g.try_read(t, 1).is_none());
        for n in 0..=5 {
            g.observe(t + Duration::from_secs(n), 1.0, 0.1);
        }
        let t = t + HEALTHY_FOR;
        let permit = g.try_read(t, OS_CACHE_MAX_REQUEST_BYTES).unwrap();
        assert!(g.try_read(t + Duration::from_millis(50), 1).is_none());
        drop(permit);
        assert!(g.try_read(t + Duration::from_millis(49), 1).is_none());
        assert!(g.try_read(t + Duration::from_millis(50), 1).is_some());
        assert!(g
            .try_read(
                t + Duration::from_millis(100),
                OS_CACHE_MAX_REQUEST_BYTES + 1
            )
            .is_none());
        g.observe(t + Duration::from_millis(100), 10.0, 0.0);
        assert!(g.try_read(t + Duration::from_millis(100), 1).is_none());
        g.observe(t + Duration::from_secs(1), 0.0, 0.0);
        assert!(g.try_read(t + Duration::from_secs(8), 1).is_none());
        assert_eq!(
            g.stats(),
            OsCacheStats {
                admitted: 2,
                busy_or_stale: 3,
                rate_limited: 1,
                inflight_limited: 1,
                oversized: 1
            }
        );
    }
}
