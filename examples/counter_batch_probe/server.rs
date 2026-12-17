//! Private build instrumentation for native bounded-counter qualification.

use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use serde_json::json;

static TRACE_TMP_COUNTER: AtomicU64 = AtomicU64::new(1);

type Event = (&'static str, u64, u64, u64, u64);

pub(crate) const RECEIPT_LIMIT: usize = 32_768;

struct Trace {
    started: Instant,
    events: Mutex<Vec<Event>>,
}

fn trace() -> Option<&'static Trace> {
    static TRACE: OnceLock<Option<Trace>> = OnceLock::new();
    TRACE.get_or_init(|| {
        let destination = PathBuf::from(std::env::var_os("MEMBUS_COUNTER_TRACE")?);
        std::thread::spawn(move || {
            let request = destination.with_extension("request");
            while !request.exists() {
                std::thread::sleep(Duration::from_millis(50));
            }
            if let Some(trace) = self::trace() {
                let events = trace.events.lock().unwrap();
                let data = json!({
                    "format": "membus-counter-wal/2",
                    "revision": env!("MEMBUS_COUNTER_REVISION"),
                    "instrumentation_sha256": env!("MEMBUS_COUNTER_INSTRUMENTATION"),
                    "receipt_limit": RECEIPT_LIMIT,
                    "events": &*events,
                });
                let payload = data.to_string();
                let seq = TRACE_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
                let temporary =
                    destination.with_extension(format!("tmp.{}.{seq}", std::process::id()));
                let result = (|| -> std::io::Result<()> {
                    let mut file = OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open(&temporary)?;
                    file.write_all(payload.as_bytes())?;
                    file.sync_all()?;
                    drop(file);
                    std::fs::rename(&temporary, &destination)
                })();
                if let Err(error) = result {
                    let _ = std::fs::remove_file(&temporary);
                    eprintln!("could not write counter qualification trace: {error}");
                }
            }
        });
        Some(Trace {
            started: Instant::now(),
            events: Mutex::new(Vec::with_capacity(100_000)),
        })
    }).as_ref()
}

#[no_mangle]
extern "C" fn membus_counter_trace_now() -> u64 {
    trace().map_or(0, |trace| trace.started.elapsed().as_nanos() as u64)
}

#[no_mangle]
extern "C" fn membus_counter_trace_record(kind: u32, a: u64, b: u64, c: u64, d: u64) {
    let name = match kind {
        0 => "stripe",
        1 => "member",
        2 => "foreground",
        3 => "background",
        4 => "replay",
        5 => "other",
        _ => "unknown",
    };
    if let Some(trace) = trace() {
        trace.events.lock().unwrap().push((name, a, b, c, d));
    }
}

extern "C" {
    fn membus_counter_trace_origin(kind: u32, owner: u64);
}

pub(crate) fn native<T>(kind: u32, owner: u64, op: impl FnOnce() -> T) -> T {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            // SAFETY: The function sets two scalar thread-local values.
            unsafe { membus_counter_trace_origin(0, 0) };
        }
    }
    // SAFETY: The linkage takes two scalars and scopes their use to this thread.
    unsafe { membus_counter_trace_origin(kind, owner) };
    let _reset = Reset;
    op()
}

pub(crate) fn now() -> u64 {
    membus_counter_trace_now()
}

pub(crate) fn hold(version: u64, stripe: usize, start: u64, end: u64) {
    membus_counter_trace_record(0, version, stripe as u64, start, end);
}
