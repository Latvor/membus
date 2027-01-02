use std::sync::Arc;
use std::time::Instant;

use axum::body::{to_bytes, Body, HttpBody};
use axum::extract::Request;
use axum::http::{HeaderName, HeaderValue, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use parking_lot::Mutex;
use serde::Serialize;

const HEADER: HeaderName = HeaderName::from_static("x-membus-rpc-pressure");

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Mode {
    Full,
    Projected,
}

#[derive(Clone, Default)]
pub(super) struct Meter(Option<Arc<Mutex<Timing>>>);

#[derive(Default)]
struct Timing {
    enqueued_at: Option<Instant>,
    queue_ns: Option<u64>,
    mode: Option<Mode>,
    cost: Option<ReadCost>,
    phases: Phases,
}

/// Service time split for operations that report it: MVCC snapshot acquisition,
/// the storage walk, and JSON response encoding.
#[derive(Clone, Copy, Default)]
struct Phases {
    snapshot_ns: Option<u64>,
    storage_ns: Option<u64>,
    encode_ns: Option<u64>,
}

#[derive(Clone, Copy, Default, Serialize)]
pub(super) struct ReadCost {
    #[serde(rename = "internal_reads")]
    pub(super) reads: usize,
    pub(super) stored_bytes: usize,
    pub(super) decoded_bytes: usize,
    pub(super) proof_bytes: usize,
    pub(super) revalidations: usize,
}

impl Meter {
    pub(super) fn enabled(&self) -> bool {
        self.0.is_some()
    }
    pub(super) fn queued(&self) {
        if let Some(timing) = &self.0 {
            timing.lock().enqueued_at = Some(Instant::now());
        }
    }

    pub(super) fn started(&self) {
        if let Some(timing) = &self.0 {
            let mut timing = timing.lock();
            timing.queue_ns = timing.enqueued_at.take().map(elapsed_ns);
        }
    }

    pub(super) fn mode(&self, mode: Mode) {
        if let Some(timing) = &self.0 {
            timing.lock().mode = Some(mode);
        }
    }

    pub(super) fn cost(&self, cost: &ReadCost) {
        if let Some(timing) = &self.0 {
            timing.lock().cost = Some(*cost);
        }
    }

    /// Record the snapshot and storage clocks measured inside the blocking task.
    pub(super) fn storage(&self, snapshot_ns: u64, storage_ns: u64) {
        if let Some(timing) = &self.0 {
            let mut timing = timing.lock();
            timing.phases.snapshot_ns = Some(snapshot_ns);
            timing.phases.storage_ns = Some(storage_ns);
        }
    }

    /// Time `encode` and record its duration as the response encoding clock.
    pub(super) fn encode<R>(&self, encode: impl FnOnce() -> R) -> R {
        let Some(timing) = &self.0 else {
            return encode();
        };
        let start = Instant::now();
        let out = encode();
        timing.lock().phases.encode_ns = Some(elapsed_ns(start));
        out
    }
}

/// Nanoseconds elapsed since `start`, saturating.
pub(super) fn elapsed_ns(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_nanos()).unwrap_or(u64::MAX)
}

#[derive(Serialize)]
struct Pressure<'a> {
    version: u8,
    operation: &'static str,
    class: &'static str,
    status: u16,
    mode: Option<Mode>,
    request_body_bytes: usize,
    response_body_bytes: Option<u64>,
    queue_ns: Option<u64>,
    service_ns: Option<u64>,
    snapshot_ns: Option<u64>,
    storage_ns: Option<u64>,
    encode_ns: Option<u64>,
    cost: Option<&'a ReadCost>,
}

pub(super) async fn measure(
    max_body: usize,
    metrics: Arc<super::metrics::HttpMetrics>,
    req: Request,
    next: Next,
) -> Response {
    let Some((operation, class)) = operation(req.method(), req.uri().path()) else {
        return next.run(req).await;
    };
    let explicit_header = req.headers().get(&HEADER).is_some_and(|v| v == "1");
    if !explicit_header && !metrics.should_sample_pressure() {
        return next.run(req).await;
    }

    // Meter actual buffered body bytes, including requests sent with chunked framing.
    let (mut parts, body) = req.into_parts();
    let Ok(bytes) = to_bytes(body, max_body).await else {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };
    let request_body_bytes = bytes.len();
    let timing = Arc::new(Mutex::new(Timing::default()));
    parts.extensions.insert(Meter(Some(Arc::clone(&timing))));
    let start = Instant::now();
    let mut response = next
        .run(Request::from_parts(parts, Body::from(bytes)))
        .await;
    let timing = timing.lock();
    let response_body_bytes = response.body().size_hint().exact();
    let service_ns = timing
        .enqueued_at
        .is_none()
        .then(|| elapsed_ns(start).saturating_sub(timing.queue_ns.unwrap_or(0)));
    metrics.record_pressure_sample(
        timing.queue_ns,
        service_ns,
        timing.phases.snapshot_ns,
        timing.phases.storage_ns,
        timing.phases.encode_ns,
        request_body_bytes,
        response_body_bytes,
    );
    if explicit_header {
        let pressure = Pressure {
            version: 1,
            operation,
            class,
            status: response.status().as_u16(),
            mode: timing.mode,
            request_body_bytes,
            response_body_bytes,
            queue_ns: timing.queue_ns,
            service_ns,
            snapshot_ns: timing.phases.snapshot_ns,
            storage_ns: timing.phases.storage_ns,
            encode_ns: timing.phases.encode_ns,
            cost: timing.cost.as_ref(),
        };
        if let Ok(value) = serde_json::to_string(&pressure) {
            if let Ok(header) = HeaderValue::from_str(&value) {
                response.headers_mut().insert(HEADER, header);
            }
        }
    }
    response
}

fn operation(method: &Method, path: &str) -> Option<(&'static str, &'static str)> {
    match (*method == Method::POST, path) {
        (true, "/v2/graph/select") => Some(("select", "batch")),
        (true, "/v2/graph/chain") => Some(("read_cas_readback", "chain")),
        (true, "/v2/scan/prefix") => Some(("scan_prefix", "primitive")),
        (true, "/v2/leases/renew") => Some(("lease_renew", "primitive")),
        (true, "/v2/index/graph/postings") => Some(("graph_postings", "primitive")),
        (true, "/v2/index/graph/batch-neighbors") => Some(("graph_batch_neighbors", "batch")),
        (true, "/v2/tx") => Some(("transaction", "primitive")),
        (false, path) if *method == Method::GET && path.starts_with("/v2/kv/") => {
            Some(("point_read", "primitive"))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn batch_neighbors_is_an_exact_post_match() {
        let path = "/v2/index/graph/batch-neighbors";
        assert_eq!(
            operation(&Method::POST, path),
            Some(("graph_batch_neighbors", "batch"))
        );
        assert_eq!(operation(&Method::GET, path), None);
        assert_eq!(operation(&Method::POST, &format!("{path}/")), None);
        assert_eq!(operation(&Method::POST, "/v2/index/graph/neighbors"), None);
        assert_eq!(
            operation(&Method::POST, "/v2/index/graph/postings"),
            Some(("graph_postings", "primitive"))
        );
    }
}
