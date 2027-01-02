//! Single-flight in-flight read coalescing for `membus-ab-router`.
//!
//! Coalesces concurrent identical pure read requests within a short join window (default 15ms),
//! keyed by `(shard, sha256(auth_or_public), method, canonical_path_query, sha256(canonical_body))`.
//! Completed responses are never cached past leader completion (zero post-completion staleness).
//! Requests with `X-Membus-Linearizable: 1` or `snapshot_pin` / `pin: true` always bypass.

use std::collections::HashMap;
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::http::header::{self, HeaderMap, HeaderName};
use axum::http::{Method, StatusCode};
use bytes::Bytes;
use parking_lot::Mutex;
use serde::Serialize;
use sha2::{Digest, Sha256};
use tokio::sync::watch;

use crate::router::route_effect::RouteId;
use crate::router::upstream::UpstreamResponse;

/// Header requesting strict linearizable read execution, bypassing single-flight coalescing.
pub const HEADER_LINEARIZABLE: HeaderName = HeaderName::from_static("x-membus-linearizable");

/// Default single-flight join window in milliseconds (0–15ms).
pub const DEFAULT_COALESCE_WINDOW_MS: u64 = 15;
/// Hard upper bound on the single-flight join window in milliseconds.
pub const MAX_COALESCE_WINDOW_MS: u64 = 50;

/// Live single-flight coalescing counters exposed on `/admin/status`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct CoalesceMetrics {
    pub enabled: bool,
    pub window_ms: u64,
    pub hits_total: u64,
    pub misses_total: u64,
    pub bypasses_total: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct CoalesceKey {
    shard: String,
    auth_sha256: [u8; 32],
    method: String,
    canonical_path_query: String,
    body_sha256: [u8; 32],
}

/// Shared immutable outcome fanned out from the leader to all joined followers.
#[derive(Clone, Debug)]
pub(crate) enum CoalescedOutcome {
    Response {
        status: StatusCode,
        headers: HeaderMap,
        body: Bytes,
    },
    Error(String),
}

impl CoalescedOutcome {
    pub(crate) fn from_upstream(res: Result<UpstreamResponse, crate::types::MembusError>) -> Self {
        match res {
            Ok(resp) => Self::Response {
                status: resp.status,
                headers: resp.headers,
                body: resp.body,
            },
            Err(err) => Self::Error(err.to_string()),
        }
    }
}

struct InFlightSlot {
    created_at: Instant,
    tx: watch::Sender<Option<Arc<CoalescedOutcome>>>,
    rx: watch::Receiver<Option<Arc<CoalescedOutcome>>>,
}

impl InFlightSlot {
    fn new() -> Self {
        let (tx, rx) = watch::channel(None);
        Self {
            created_at: Instant::now(),
            tx,
            rx,
        }
    }
}

/// Guard ensuring a leader always removes its slot from the map even if cancelled or panicked.
struct LeaderSlotGuard<'a> {
    table: &'a Mutex<HashMap<CoalesceKey, Arc<InFlightSlot>>>,
    key: CoalesceKey,
    slot: Arc<InFlightSlot>,
    removed: bool,
}

impl<'a> LeaderSlotGuard<'a> {
    fn remove_now(&mut self) {
        if self.removed {
            return;
        }
        self.removed = true;
        let mut map = self.table.lock();
        if map
            .get(&self.key)
            .is_some_and(|cur| Arc::ptr_eq(cur, &self.slot))
        {
            map.remove(&self.key);
        }
    }
}

impl Drop for LeaderSlotGuard<'_> {
    fn drop(&mut self) {
        self.remove_now();
    }
}

/// Concurrent single-flight coalescer for pure read routes.
pub(crate) struct ReadCoalescer {
    enabled: bool,
    window: Duration,
    in_flight: Mutex<HashMap<CoalesceKey, Arc<InFlightSlot>>>,
    hits: AtomicU64,
    misses: AtomicU64,
    bypasses: AtomicU64,
}

impl ReadCoalescer {
    pub(crate) fn new(enabled: bool, window_ms: u64) -> Self {
        let clamped = window_ms.min(MAX_COALESCE_WINDOW_MS);
        Self {
            enabled,
            window: Duration::from_millis(clamped),
            in_flight: Mutex::new(HashMap::new()),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            bypasses: AtomicU64::new(0),
        }
    }

    pub(crate) fn metrics(&self) -> CoalesceMetrics {
        CoalesceMetrics {
            enabled: self.enabled,
            window_ms: u64::try_from(self.window.as_millis()).unwrap_or(MAX_COALESCE_WINDOW_MS),
            hits_total: self.hits.load(Ordering::Relaxed),
            misses_total: self.misses.load(Ordering::Relaxed),
            bypasses_total: self.bypasses.load(Ordering::Relaxed),
        }
    }

    /// Determine whether a request is eligible for single-flight coalescing.
    pub(super) fn build_key(
        &self,
        shard: &str,
        route: Option<RouteId>,
        method: &Method,
        path_and_query: &str,
        headers: &HeaderMap,
        body: &[u8],
    ) -> Option<CoalesceKey> {
        if !self.enabled {
            return None;
        }
        if !is_pure_read_route(route, method) {
            self.bypasses.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        if should_bypass(headers, path_and_query, body) {
            self.bypasses.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        let auth_sha256 = hash_auth(headers);
        let canonical_path_query = canonicalize_path_and_query(path_and_query);
        let body_sha256 = hash_canonical_body(body);
        Some(CoalesceKey {
            shard: shard.to_owned(),
            auth_sha256,
            method: method.as_str().to_owned(),
            canonical_path_query,
            body_sha256,
        })
    }

    /// Execute `fetch` once for all concurrent callers sharing `key` within `self.window`.
    /// Returns `(outcome, coalesced_hit)`.
    pub(crate) async fn execute<F, Fut>(
        &self,
        key: CoalesceKey,
        fetch: F,
    ) -> (Arc<CoalescedOutcome>, bool)
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = CoalescedOutcome>,
    {
        let follower_rx = {
            let map = self.in_flight.lock();
            if let Some(existing) = map.get(&key) {
                if existing.created_at.elapsed() <= self.window {
                    self.hits.fetch_add(1, Ordering::Relaxed);
                    Some(existing.rx.clone())
                } else {
                    None
                }
            } else {
                None
            }
        };

        if let Some(mut rx) = follower_rx {
            loop {
                if let Some(outcome) = rx.borrow().clone() {
                    return (outcome, true);
                }
                if rx.changed().await.is_err() {
                    // Leader was cancelled before publishing an outcome; fall back to executing.
                    break;
                }
            }
        }

        let slot = Arc::new(InFlightSlot::new());
        {
            let mut map = self.in_flight.lock();
            map.insert(key.clone(), Arc::clone(&slot));
        }
        self.misses.fetch_add(1, Ordering::Relaxed);

        let mut guard = LeaderSlotGuard {
            table: &self.in_flight,
            key,
            slot: Arc::clone(&slot),
            removed: false,
        };

        let outcome = Arc::new(fetch().await);
        // Remove BEFORE publishing so subsequent arrivals never join a completed slot.
        guard.remove_now();
        let _ = slot.tx.send(Some(Arc::clone(&outcome)));
        (outcome, false)
    }
}

fn is_pure_read_route(route: Option<RouteId>, method: &Method) -> bool {
    if matches!(*method, Method::GET | Method::HEAD) {
        return !matches!(route, Some(RouteId::SignalsStream | RouteId::Ws));
    }
    if *method == Method::POST {
        return matches!(
            route,
            Some(
                RouteId::ScanPrefix
                    | RouteId::ScanRange
                    | RouteId::OrderedQuery
                    | RouteId::GraphNeighbors
                    | RouteId::GraphPostings
                    | RouteId::GraphBatchNeighbors
                    | RouteId::GraphBfs
                    | RouteId::SearchQuery
                    | RouteId::NamespaceDigest
                    | RouteId::AnchorManifest
                    | RouteId::AnchorResolve
                    | RouteId::AnchorSelectors
                    | RouteId::AnchorSelect
                    | RouteId::GraphSelect
                    | RouteId::LeasesValidate
            )
        );
    }
    false
}

fn should_bypass(headers: &HeaderMap, path_and_query: &str, body: &[u8]) -> bool {
    for val in headers.get_all(&HEADER_LINEARIZABLE) {
        if let Ok(s) = val.to_str() {
            let trimmed = s.trim();
            if trimmed == "1" || trimmed.eq_ignore_ascii_case("true") {
                return true;
            }
        }
    }
    if let Some((_, query)) = path_and_query.split_once('?') {
        for pair in query.split('&') {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            if k.eq_ignore_ascii_case("snapshot_pin")
                || (k.eq_ignore_ascii_case("pin") && (v == "1" || v.eq_ignore_ascii_case("true")))
            {
                return true;
            }
        }
    }
    if !body.is_empty() {
        if let Ok(serde_json::Value::Object(map)) = serde_json::from_slice::<serde_json::Value>(body)
        {
            if map.get("snapshot_pin").is_some_and(|v| !v.is_null()) {
                return true;
            }
            if map.get("pin").and_then(serde_json::Value::as_bool) == Some(true) {
                return true;
            }
        }
    }
    false
}

fn hash_auth(headers: &HeaderMap) -> [u8; 32] {
    let mut hasher = Sha256::new();
    let mut any = false;
    for val in headers.get_all(header::AUTHORIZATION) {
        if !any {
            hasher.update(b"auth:");
            any = true;
        } else {
            hasher.update(b"\0");
        }
        hasher.update(val.as_bytes());
    }
    if !any {
        hasher.update(b"public");
    }
    hasher.finalize().into()
}

fn canonicalize_path_and_query(path_and_query: &str) -> String {
    match path_and_query.split_once('?') {
        None => path_and_query.to_owned(),
        Some((path, "")) => path.to_owned(),
        Some((path, query)) => {
            let mut parts: Vec<&str> = query.split('&').filter(|p| !p.is_empty()).collect();
            parts.sort_unstable();
            format!("{path}?{}", parts.join("&"))
        }
    }
}

fn hash_canonical_body(body: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    if body.is_empty() {
        return hasher.finalize().into();
    }
    if let Ok(val) = serde_json::from_slice::<serde_json::Value>(body) {
        let mut buf = Vec::with_capacity(body.len());
        write_canonical_json(&val, &mut buf);
        hasher.update(&buf);
    } else {
        hasher.update(body);
    }
    hasher.finalize().into()
}

fn write_canonical_json(val: &serde_json::Value, out: &mut Vec<u8>) {
    match val {
        serde_json::Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort_unstable();
            out.push(b'{');
            for (idx, key) in keys.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                if let Ok(encoded) = serde_json::to_vec(key) {
                    out.extend_from_slice(&encoded);
                }
                out.push(b':');
                write_canonical_json(&map[*key], out);
            }
            out.push(b'}');
        }
        serde_json::Value::Array(items) => {
            out.push(b'[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                write_canonical_json(item, out);
            }
            out.push(b']');
        }
        other => {
            if let Ok(encoded) = serde_json::to_vec(other) {
                out.extend_from_slice(&encoded);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    #[test]
    fn canonical_body_hash_ignores_json_key_order_and_whitespace() {
        let a = br#"{ "b": 2, "a": { "y": true, "x": 1 } }"#;
        let b = br#"{"a":{"x":1,"y":true},"b":2}"#;
        assert_eq!(hash_canonical_body(a), hash_canonical_body(b));
    }

    #[test]
    fn bypasses_linearizable_and_snapshot_pin() {
        let coalescer = ReadCoalescer::new(true, 15);
        let mut h = HeaderMap::new();
        assert!(coalescer
            .build_key("default", Some(RouteId::Kv), &Method::GET, "/v2/kv/ns/k", &h, b"")
            .is_some());

        h.insert(HEADER_LINEARIZABLE, HeaderValue::from_static("1"));
        assert!(coalescer
            .build_key("default", Some(RouteId::Kv), &Method::GET, "/v2/kv/ns/k", &h, b"")
            .is_none());

        let empty = HeaderMap::new();
        assert!(coalescer
            .build_key(
                "default",
                Some(RouteId::ScanPrefix),
                &Method::POST,
                "/v2/scan/prefix",
                &empty,
                br#"{"namespace":"ns","pin":true}"#,
            )
            .is_none());
        assert!(coalescer
            .build_key(
                "default",
                Some(RouteId::ScanPrefix),
                &Method::POST,
                "/v2/scan/prefix",
                &empty,
                br#"{"namespace":"ns","snapshot_pin":"pin-123"}"#,
            )
            .is_none());
    }

    #[test]
    fn auth_hashes_differ_across_tokens_and_public() {
        let mut h1 = HeaderMap::new();
        h1.insert(header::AUTHORIZATION, HeaderValue::from_static("Bearer tok-a"));
        let mut h2 = HeaderMap::new();
        h2.insert(header::AUTHORIZATION, HeaderValue::from_static("Bearer tok-b"));
        let h_pub = HeaderMap::new();
        assert_ne!(hash_auth(&h1), hash_auth(&h2));
        assert_ne!(hash_auth(&h1), hash_auth(&h_pub));
    }
}
