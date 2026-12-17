use std::time::{Duration, Instant};

use parking_lot::Mutex;

/// Cold reads must back off when their service time rises; allow only one
/// probe after a short cooldown. Score healthy copies by queued EWMA cost,
/// with a twofold preference for the secondary to preserve the hot path.
const PROBE_INTERVAL: Duration = Duration::from_secs(1);
const METRIC_TTL: Duration = Duration::from_secs(10);
const INITIAL_NS: f64 = 1_000_000.0;
const ALPHA: f64 = 0.125;

#[derive(Clone, Copy, Default)]
struct Cost {
    ema: Option<f64>,
    last: Option<Instant>,
    in_flight: usize,
}

impl Cost {
    fn update(&mut self, elapsed: Duration, now: Instant) {
        let ns = elapsed.as_nanos().max(1) as f64;
        self.ema = Some(self.ema.map_or(ns, |old| old * (1.0 - ALPHA) + ns * ALPHA));
        self.last = Some(now);
    }
}

#[derive(Default)]
struct Class {
    hot: Cost,
    cold: Cost,
    cold_baseline: Option<f64>,
    retry_after: Option<Instant>,
}

#[derive(Default)]
pub(crate) struct ReadRouter {
    classes: Mutex<[Class; 3]>,
}

fn size_class(bytes: usize) -> usize {
    if bytes <= 128 * 1024 {
        0
    } else if bytes <= 1024 * 1024 {
        1
    } else {
        2
    }
}

impl ReadRouter {
    pub(crate) fn begin_cold(&self, bytes: usize, now: Instant) -> bool {
        let mut classes = self.classes.lock();
        let c = &mut classes[size_class(bytes)];
        let stale = c
            .cold
            .last
            .is_none_or(|t| now.saturating_duration_since(t) >= METRIC_TTL);
        let eligible = if let Some(retry) = c.retry_after {
            now >= retry && c.cold.in_flight == 0
        } else if stale {
            c.cold.in_flight == 0
        } else {
            let cold = c.cold.ema.unwrap_or(INITIAL_NS) * (c.cold.in_flight + 1) as f64;
            let hot = c.hot.ema.unwrap_or(INITIAL_NS) * (c.hot.in_flight + 1) as f64;
            cold <= hot * 2.0
        };
        if eligible {
            c.cold.in_flight += 1;
        }
        eligible
    }

    pub(crate) fn finish_cold(&self, bytes: usize, elapsed: Duration, now: Instant, success: bool) {
        let mut classes = self.classes.lock();
        let c = &mut classes[size_class(bytes)];
        c.cold.in_flight = c.cold.in_flight.saturating_sub(1);
        c.cold.update(elapsed, now);
        let ns = elapsed.as_nanos().max(1) as f64;
        if !success {
            c.retry_after = Some(now + PROBE_INTERVAL);
            return;
        }
        let baseline = *c.cold_baseline.get_or_insert(ns);
        if c.retry_after.is_some() {
            // Recover only on clean probe; discard the degraded EWMA.
            if ns <= 1.5 * baseline {
                c.retry_after = None;
                c.cold.ema = Some(ns);
            } else {
                c.retry_after = Some(now + PROBE_INTERVAL);
            }
        } else if ns >= 4.0 * baseline || c.cold.ema.unwrap_or(ns) >= 2.0 * baseline {
            c.retry_after = Some(now + PROBE_INTERVAL);
        } else {
            c.cold_baseline = Some(baseline * (1.0 - ALPHA) + ns * ALPHA);
        }
    }

    pub(crate) fn begin_hot(&self, bytes: usize) {
        self.classes.lock()[size_class(bytes)].hot.in_flight += 1;
    }

    pub(crate) fn finish_hot(&self, bytes: usize, elapsed: Duration, now: Instant, success: bool) {
        let mut classes = self.classes.lock();
        let c = &mut classes[size_class(bytes)];
        c.hot.in_flight = c.hot.in_flight.saturating_sub(1);
        if success {
            c.hot.update(elapsed, now);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fourfold_slowdown_sheds_and_recovers_via_one_probe() {
        let router = ReadRouter::default();
        let t = Instant::now();
        let ms = Duration::from_millis;
        assert!(router.begin_cold(4000, t));
        assert!(!router.begin_cold(4000, t));
        router.finish_cold(4000, ms(1), t, true);
        assert!(router.begin_cold(4000, t));
        router.finish_cold(4000, ms(4), t, true);
        for _ in 0..45 {
            assert!(!router.begin_cold(4000, t + ms(500)));
            router.begin_hot(4000);
            router.finish_hot(4000, ms(1), t, true);
        }
        assert!(router.begin_cold(4000, t + PROBE_INTERVAL));
        assert!(!router.begin_cold(4000, t + PROBE_INTERVAL));
        router.finish_cold(4000, ms(1), t + PROBE_INTERVAL, true);
        assert!(router.begin_cold(4000, t + PROBE_INTERVAL));
    }

    #[test]
    fn missing_or_corrupt_copy_is_shed_and_classes_are_separate() {
        let router = ReadRouter::default();
        let t = Instant::now();
        assert!(router.begin_cold(4000, t));
        router.finish_cold(4000, Duration::from_millis(1), t, false);
        assert!(!router.begin_cold(4000, t));
        assert!(router.begin_cold(2 * 1024 * 1024, t));
    }
}
