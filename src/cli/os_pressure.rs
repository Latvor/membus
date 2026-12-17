//! Resident-side OS cache pressure sampling. No subprocesses, windows, or
//! filesystem probes are launched by this sampler. Unavailable counters
//! leave the admission guard closed and report an explicit typed status.

use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::storage::RocksDbStorage;
use crate::types::MembusError;

/// Maximum permitted end-to-end sample duration covering BOTH collection and formatting.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) const MAX_SAMPLE_DURATION: Duration = Duration::from_millis(500);

/// Maximum time `Sampler::drop` waits for the sampler thread before detaching so a hung
/// PDH call cannot stall resident shutdown drain.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) const STOP_JOIN_BUDGET: Duration = Duration::from_millis(500);

/// Typed reason why the resident OS cache pressure sampler could not start.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SamplerUnavailable {
    pub(crate) reason: &'static str,
}

impl SamplerUnavailable {
    pub(crate) const fn new(reason: &'static str) -> Self {
        Self { reason }
    }
}

impl fmt::Display for SamplerUnavailable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "OS cache pressure sampler unavailable: {}",
            self.reason
        )
    }
}

impl From<SamplerUnavailable> for MembusError {
    fn from(err: SamplerUnavailable) -> Self {
        MembusError::InvalidArgument(err.to_string())
    }
}

/// Evaluate an entire sample acquisition (collection + counter formatting) against
/// `MAX_SAMPLE_DURATION`, rejecting delayed pairs even if collection itself was fast
/// and formatting was slow.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn collect_bounded_sample(
    started: Instant,
    acquire: impl FnOnce() -> Option<(f64, f64)>,
) -> Option<(f64, f64)> {
    let pair = acquire()?;
    (started.elapsed() < MAX_SAMPLE_DURATION).then_some(pair)
}

#[cfg(windows)]
mod platform {
    use std::path::{Component, Path, Prefix};
    use std::ptr;
    use std::sync::{mpsc, Arc, Weak};
    use std::thread::{self, JoinHandle};
    use std::time::{Duration, Instant};

    use parking_lot::RwLock;

    use crate::storage::RocksDbStorage;
    use crate::types::OsCacheSamplerStatus;

    use super::{collect_bounded_sample, SamplerUnavailable, STOP_JOIN_BUDGET};

    // PDH handles and PDH_FMT_COUNTERVALUE for PDH_FMT_DOUBLE.
    #[repr(C)]
    struct CounterValue {
        status: u32,
        value: f64,
    }

    #[link(name = "pdh")]
    extern "system" {
        fn PdhOpenQueryW(source: *const u16, user: usize, query: *mut isize) -> u32;
        fn PdhAddEnglishCounterW(
            query: isize,
            path: *const u16,
            user: usize,
            counter: *mut isize,
        ) -> u32;
        fn PdhCollectQueryData(query: isize) -> u32;
        fn PdhGetFormattedCounterValue(
            counter: isize,
            format: u32,
            kind: *mut u32,
            value: *mut CounterValue,
        ) -> u32;
        fn PdhCloseQuery(query: isize) -> u32;
    }

    struct Query(isize);

    impl Query {
        fn open() -> Option<Self> {
            let mut handle = 0;
            // SAFETY: NULL selects realtime counters; handle is a valid output.
            (unsafe { PdhOpenQueryW(ptr::null(), 0, &mut handle) } == 0).then_some(Self(handle))
        }

        fn add(&self, path: &str) -> Option<isize> {
            let wide: Vec<u16> = path.encode_utf16().chain([0]).collect();
            let mut counter = 0;
            // SAFETY: query is owned for this call; path is NUL-terminated and counter writable.
            (unsafe { PdhAddEnglishCounterW(self.0, wide.as_ptr(), 0, &mut counter) } == 0)
                .then_some(counter)
        }

        fn collect(&self) -> bool {
            // SAFETY: handle is live and owned by this thread.
            unsafe { PdhCollectQueryData(self.0) == 0 }
        }

        fn read(counter: isize) -> Option<f64> {
            let mut v = CounterValue {
                status: 0,
                value: 0.0,
            };
            // SAFETY: counter belongs to the still-live query; PDH_FMT_DOUBLE
            // writes the C compatible formatted double value. Type is optional.
            let result =
                unsafe { PdhGetFormattedCounterValue(counter, 512, ptr::null_mut(), &mut v) };
            (result == 0 && v.status <= 1 && v.value.is_finite()).then_some(v.value)
        }
    }

    impl Drop for Query {
        fn drop(&mut self) {
            if self.0 != 0 {
                // SAFETY: uniquely owned query handle, which also owns the counters.
                unsafe {
                    PdhCloseQuery(self.0);
                }
            }
        }
    }

    pub(super) fn drive_letter(path: &Path) -> Option<char> {
        let absolute = std::path::absolute(path).ok()?;
        match absolute.components().next()? {
            Component::Prefix(p) => match p.kind() {
                Prefix::Disk(letter) | Prefix::VerbatimDisk(letter) => {
                    Some(char::from(letter.to_ascii_uppercase()))
                }
                _ => None,
            },
            _ => None,
        }
    }

    pub(crate) struct Sampler {
        stop: mpsc::Sender<()>,
        done: mpsc::Receiver<()>,
        thread: Option<JoinHandle<()>>,
        status: Arc<RwLock<OsCacheSamplerStatus>>,
        join_budget: Duration,
    }

    impl Sampler {
        pub(super) fn start(storage: &Arc<RocksDbStorage>) -> Result<Option<Self>, SamplerUnavailable> {
            let Some(root) = storage
                .storage_tiers()
                .and_then(|tiers| tiers.os_cache_root.as_ref())
            else {
                return Ok(None);
            };
            let Some(drive) = drive_letter(root) else {
                return Err(SamplerUnavailable::new("unsupported_os_cache_root_path"));
            };
            let drive_label = format!("{drive}:");
            let status = Arc::new(RwLock::new(OsCacheSamplerStatus::running(
                drive_label.clone(),
            )));
            let db = Arc::downgrade(storage);
            let (stop, receive) = mpsc::channel();
            let (ready_tx, ready_rx) = mpsc::channel();
            let (done_tx, done_rx) = mpsc::channel();
            let worker_status = Arc::clone(&status);
            let thread = thread::Builder::new()
                .name("membus-os-pressure".into())
                .spawn(move || {
                    sample(db, drive, receive, ready_tx, worker_status);
                    let _ = done_tx.send(());
                })
                .map_err(|_| SamplerUnavailable::new("sampler_thread_spawn_failed"))?;

            match ready_rx.recv_timeout(Duration::from_secs(5)) {
                Ok(Ok(())) => Ok(Some(Self {
                    stop,
                    done: done_rx,
                    thread: Some(thread),
                    status,
                    join_budget: STOP_JOIN_BUDGET,
                })),
                Ok(Err(unavail)) => {
                    let _ = stop.send(());
                    let _ = thread.join();
                    Err(unavail)
                }
                Err(_) => {
                    let _ = stop.send(());
                    Err(SamplerUnavailable::new("pdh_startup_timeout"))
                }
            }
        }

        #[cfg(test)]
        pub(super) fn spawn_with_worker(
            drive_label: String,
            join_budget: Duration,
            worker: impl FnOnce(mpsc::Receiver<()>) + Send + 'static,
        ) -> Self {
            let status = Arc::new(RwLock::new(OsCacheSamplerStatus::running(drive_label)));
            let (stop, receive) = mpsc::channel();
            let (done_tx, done_rx) = mpsc::channel();
            let thread = thread::Builder::new()
                .name("membus-os-pressure-test".into())
                .spawn(move || {
                    worker(receive);
                    let _ = done_tx.send(());
                })
                .expect("spawn test sampler");
            Self {
                stop,
                done: done_rx,
                thread: Some(thread),
                status,
                join_budget,
            }
        }

        pub(crate) fn status_handle(&self) -> Arc<RwLock<OsCacheSamplerStatus>> {
            Arc::clone(&self.status)
        }

        #[cfg(test)]
        pub(crate) fn status_snapshot(&self) -> OsCacheSamplerStatus {
            self.status.read().clone()
        }

        pub(crate) fn summary_line(&self) -> String {
            let s = self.status.read();
            match (&s.drive, &s.reason) {
                (Some(drive), None) => format!("state={} drive={drive}", s.state),
                (Some(drive), Some(reason)) => {
                    format!("state={} drive={drive} reason={reason}", s.state)
                }
                (None, Some(reason)) => format!("state={} reason={reason}", s.state),
                (None, None) => format!("state={}", s.state),
            }
        }
    }

    impl Drop for Sampler {
        fn drop(&mut self) {
            let _ = self.stop.send(());
            let exited = self.done.recv_timeout(self.join_budget).is_ok();
            let drive = self.status.read().drive.clone();
            if exited {
                if let Some(thread) = self.thread.take() {
                    let _ = thread.join();
                }
                *self.status.write() = OsCacheSamplerStatus::stopped(drive, "shutdown");
            } else {
                // Detach on timeout so a stalled PDH call cannot delay resident drain.
                self.thread.take();
                *self.status.write() =
                    OsCacheSamplerStatus::stopped(drive, "shutdown_join_timeout");
            }
        }
    }

    fn sample(
        db: Weak<RocksDbStorage>,
        drive: char,
        stop: mpsc::Receiver<()>,
        ready: mpsc::Sender<Result<(), SamplerUnavailable>>,
        status: Arc<RwLock<OsCacheSamplerStatus>>,
    ) {
        let drive_label = format!("{drive}:");
        let Some(query) = Query::open() else {
            let reason = "pdh_open_query_failed";
            *status.write() = OsCacheSamplerStatus::unavailable(reason);
            let _ = ready.send(Err(SamplerUnavailable::new(reason)));
            return;
        };
        let Some(busy) = query.add(&format!(r"\LogicalDisk({drive}:)\% Disk Time")) else {
            let reason = "pdh_add_disk_time_counter_failed";
            *status.write() = OsCacheSamplerStatus::unavailable(reason);
            let _ = ready.send(Err(SamplerUnavailable::new(reason)));
            return;
        };
        let Some(queue) = query.add(&format!(
            r"\LogicalDisk({drive}:)\Current Disk Queue Length"
        )) else {
            let reason = "pdh_add_queue_length_counter_failed";
            *status.write() = OsCacheSamplerStatus::unavailable(reason);
            let _ = ready.send(Err(SamplerUnavailable::new(reason)));
            return;
        };
        // Rate counters need two collections before producing a valid value.
        query.collect();
        let _ = ready.send(Ok(()));

        while matches!(
            stop.recv_timeout(Duration::from_secs(1)),
            Err(mpsc::RecvTimeoutError::Timeout)
        ) {
            let started = Instant::now();
            let pair = collect_bounded_sample(started, || {
                if !query.collect() {
                    return None;
                }
                Query::read(busy).zip(Query::read(queue))
            });
            let Some(storage) = db.upgrade() else {
                *status.write() =
                    OsCacheSamplerStatus::stopped(Some(drive_label), "storage_dropped");
                return;
            };
            let (busy_val, queue_val) = pair.unwrap_or((f64::NAN, f64::NAN));
            storage.observe_os_cache_pressure_at(started, busy_val, queue_val);
        }
        *status.write() = OsCacheSamplerStatus::stopped(Some(drive_label), "stopped");
    }
}

#[cfg(not(windows))]
mod platform {
    use std::sync::Arc;

    use parking_lot::RwLock;

    use crate::storage::RocksDbStorage;
    use crate::types::OsCacheSamplerStatus;

    use super::SamplerUnavailable;

    pub(crate) struct Sampler {
        status: Arc<RwLock<OsCacheSamplerStatus>>,
    }

    impl Sampler {
        pub(super) fn start(storage: &Arc<RocksDbStorage>) -> Result<Option<Self>, SamplerUnavailable> {
            if storage
                .storage_tiers()
                .and_then(|tiers| tiers.os_cache_root.as_ref())
                .is_some()
            {
                return Err(SamplerUnavailable::new("unsupported_platform"));
            }
            Ok(None)
        }

        pub(crate) fn status_handle(&self) -> Arc<RwLock<OsCacheSamplerStatus>> {
            Arc::clone(&self.status)
        }

        #[cfg(test)]
        #[allow(dead_code)]
        pub(crate) fn status_snapshot(&self) -> OsCacheSamplerStatus {
            self.status.read().clone()
        }

        pub(crate) fn summary_line(&self) -> String {
            format!("state={}", self.status.read().state)
        }
    }
}

pub(crate) use platform::Sampler;

pub(crate) fn start(storage: &Arc<RocksDbStorage>) -> Result<Option<Sampler>, SamplerUnavailable> {
    Sampler::start(storage)
}

#[cfg(test)]
mod tests {
    #[cfg(windows)]
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use super::*;
    #[cfg(windows)]
    use crate::storage::{NoopPublisher, StorageConfig, StorageTierConfig};

    #[test]
    fn collect_bounded_sample_rejects_delayed_formatting_and_accepts_fast_pair() {
        let fast_start = Instant::now();
        assert_eq!(
            collect_bounded_sample(fast_start, || Some((2.5, 0.1))),
            Some((2.5, 0.1))
        );

        let delayed_start = Instant::now()
            .checked_sub(MAX_SAMPLE_DURATION + Duration::from_millis(50))
            .expect("past instant");
        assert_eq!(
            collect_bounded_sample(delayed_start, || Some((1.0, 0.0))),
            None
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_sampler_starts_for_drive_root_rejects_unc_and_bounds_stop_join() {
        let dir = tempfile::tempdir().expect("tempdir");
        let hot = dir.path().join("hot");
        let cache = dir.path().join("os-cache");
        std::fs::create_dir_all(&hot).expect("hot dir");
        std::fs::create_dir_all(&cache).expect("cache dir");
        let mut tiers = StorageTierConfig::new(&hot);
        tiers.os_cache_root = Some(cache);
        let storage = Arc::new(
            RocksDbStorage::open_tiered(
                tiers,
                StorageConfig::default(),
                Arc::new(NoopPublisher),
            )
            .expect("open tiered"),
        );

        let sampler = start(&storage)
            .expect("sampler starts on local drive")
            .expect("os_cache_root active");
        let snap = sampler.status_snapshot();
        assert_eq!(snap.state, "running");
        assert!(snap.drive.is_some());
        drop(sampler);

        // UNC path has no Windows drive letter -> typed refusal instead of silent None.
        let sep = '\\';
        let remote_share = format!("{sep}{sep}server{sep}share{sep}cache");
        assert!(platform::drive_letter(std::path::Path::new(&remote_share)).is_none());

        // Normal-join control exits well below join budget.
        let fast = Sampler::spawn_with_worker(
            "C:".to_owned(),
            Duration::from_millis(150),
            |stop| {
                let _ = stop.recv_timeout(Duration::from_secs(5));
            },
        );
        let fast_handle = fast.status_handle();
        let t0 = Instant::now();
        drop(fast);
        assert!(t0.elapsed() < Duration::from_millis(120));
        assert_eq!(fast_handle.read().reason.as_deref(), Some("shutdown"));

        // Stalled PDH call is detached after bounded join budget instead of stalling drain.
        let stalled = Sampler::spawn_with_worker(
            "C:".to_owned(),
            Duration::from_millis(80),
            |_stop| {
                std::thread::sleep(Duration::from_millis(400));
            },
        );
        let stalled_handle = stalled.status_handle();
        let t1 = Instant::now();
        drop(stalled);
        let elapsed = t1.elapsed();
        assert!(elapsed >= Duration::from_millis(60));
        assert!(elapsed < Duration::from_millis(300));
        assert_eq!(
            stalled_handle.read().reason.as_deref(),
            Some("shutdown_join_timeout")
        );
    }
}
