//! Resident-side OS cache pressure sampling. No subprocesses, windows, or
//! filesystem probes are launched by this sampler. Unavailable counters
//! leave the admission guard closed.

#[cfg(windows)]
mod platform {
    use std::path::{Component, Path, Prefix};
    use std::ptr;
    use std::sync::{mpsc, Arc, Weak};
    use std::thread::{self, JoinHandle};
    use std::time::{Duration, Instant};

    use crate::storage::RocksDbStorage;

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

    fn drive_letter(path: &Path) -> Option<char> {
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

    pub(super) struct Sampler {
        stop: mpsc::Sender<()>,
        thread: Option<JoinHandle<()>>,
    }

    impl Sampler {
        pub(super) fn start(storage: &Arc<RocksDbStorage>) -> Option<Self> {
            let root = storage.storage_tiers()?.os_cache_root.as_ref()?;
            let drive = drive_letter(root)?;
            let db = Arc::downgrade(storage);
            let (stop, receive) = mpsc::channel();
            let thread = thread::Builder::new()
                .name("membus-os-pressure".into())
                .spawn(move || sample(db, drive, receive))
                .ok()?;
            Some(Self {
                stop,
                thread: Some(thread),
            })
        }
    }

    impl Drop for Sampler {
        fn drop(&mut self) {
            let _ = self.stop.send(());
            if let Some(thread) = self.thread.take() {
                let _ = thread.join();
            }
        }
    }

    fn sample(db: Weak<RocksDbStorage>, drive: char, stop: mpsc::Receiver<()>) {
        let Some(query) = Query::open() else {
            return;
        };
        let Some(busy) = query.add(&format!(r"\LogicalDisk({drive}:)\% Disk Time")) else {
            return;
        };
        let Some(queue) = query.add(&format!(
            r"\LogicalDisk({drive}:)\Current Disk Queue Length"
        )) else {
            return;
        };
        // Rate counters need two collections before producing a valid value.
        query.collect();
        while matches!(
            stop.recv_timeout(Duration::from_secs(1)),
            Err(mpsc::RecvTimeoutError::Timeout)
        ) {
            let started = Instant::now();
            let pair = if query.collect() && started.elapsed() < Duration::from_millis(500) {
                Query::read(busy).zip(Query::read(queue))
            } else {
                None
            };
            let Some(storage) = db.upgrade() else {
                return;
            };
            let (busy, queue) = pair.unwrap_or((f64::NAN, f64::NAN));
            storage.observe_os_cache_pressure(busy, queue);
        }
    }
}

#[cfg(windows)]
pub(super) fn start(storage: &std::sync::Arc<crate::storage::RocksDbStorage>) -> Option<impl Drop> {
    platform::Sampler::start(storage)
}

#[cfg(not(windows))]
pub(super) fn start(_storage: &std::sync::Arc<crate::storage::RocksDbStorage>) -> Option<()> {
    // Platforms without a native sampler require an embedding application to
    // supply trusted observations; the CLI gate remains closed.
    None
}
