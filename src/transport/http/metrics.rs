//! Prometheus text exposition metrics (`/metrics`) for the Membus HTTP server.
//!
//! Exposes CAS `409` conflicts, `SelectedWrites` auth verify & ACL latency, WAL `fsync` /
//! RocksDB write stalls, and sampled `pressure.rs` execution phases.

use std::fmt::Write;
use std::sync::atomic::{AtomicU64, Ordering};

use axum::extract::State;
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};

use crate::transport::ServerContext;
use crate::types::AuthMode;

use super::state::HttpState;

/// Write commit latency threshold (25 ms) above which a WAL sync/commit is counted as a stall.
const WAL_FSYNC_STALL_THRESHOLD_NS: u64 = 25_000_000;
/// Write commit latency threshold (50 ms) above which a storage write is counted as a RocksDB stall.
const ROCKSDB_STALL_THRESHOLD_NS: u64 = 50_000_000;

/// Specific `409 Conflict` category attached as a response extension by [`super::state::HttpError`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ConflictKind {
    Cas,
    Tx,
    LeaseHeld,
    Idempotency,
    Pointer,
    RoleFenced,
    StaleRoute,
}

const AUTH_VERIFY_RING_CAP: usize = 1024;

#[derive(Default)]
struct AuthVerifyRing {
    samples: Vec<u64>,
    next_idx: usize,
}

impl AuthVerifyRing {
    fn record(&mut self, ns: u64) {
        if self.samples.len() < AUTH_VERIFY_RING_CAP {
            self.samples.push(ns);
        } else {
            self.samples[self.next_idx] = ns;
            self.next_idx = (self.next_idx + 1) % AUTH_VERIFY_RING_CAP;
        }
    }

    fn p99_ns(&self) -> Option<u64> {
        if self.samples.is_empty() {
            return None;
        }
        let mut sorted = self.samples.clone();
        sorted.sort_unstable();
        let idx = ((sorted.len() - 1) as f64 * 0.99).ceil() as usize;
        Some(sorted[idx.min(sorted.len() - 1)])
    }
}

/// Lock-free atomic metrics collected across the Membus HTTP server.
#[derive(Default)]
pub(crate) struct HttpMetrics {
    // 409 conflicts
    cas_conflicts_total: AtomicU64,
    tx_conflicts_total: AtomicU64,
    lease_conflicts_total: AtomicU64,
    idempotency_conflicts_total: AtomicU64,
    pointer_conflicts_total: AtomicU64,
    role_fenced_conflicts_total: AtomicU64,
    stale_route_conflicts_total: AtomicU64,

    // SelectedWrites & general auth verify / ACL latency
    auth_verify_total: AtomicU64,
    auth_verify_ns_sum: AtomicU64,
    auth_verify_ns_max: AtomicU64,
    auth_verify_ring: parking_lot::Mutex<AuthVerifyRing>,
    selected_writes_auth_verify_total: AtomicU64,
    selected_writes_auth_verify_ns_sum: AtomicU64,
    selected_writes_auth_verify_ns_max: AtomicU64,
    selected_writes_acl_total: AtomicU64,
    selected_writes_acl_ns_sum: AtomicU64,
    selected_writes_acl_ns_max: AtomicU64,

    // WAL fsync & RocksDB write stalls
    wal_fsync_writes_total: AtomicU64,
    wal_fsync_ns_sum: AtomicU64,
    wal_fsync_ns_max: AtomicU64,
    wal_fsync_stalls_total: AtomicU64,
    rocksdb_write_stalls_total: AtomicU64,

    // Sampled pressure.rs phases
    pressure_sample_seq: AtomicU64,
    pressure_samples_total: AtomicU64,
    pressure_queue_ns_sum: AtomicU64,
    pressure_service_ns_sum: AtomicU64,
    pressure_snapshot_ns_sum: AtomicU64,
    pressure_storage_ns_sum: AtomicU64,
    pressure_encode_ns_sum: AtomicU64,
    pressure_request_bytes_sum: AtomicU64,
    pressure_response_bytes_sum: AtomicU64,
}

fn update_max(target: &AtomicU64, candidate: u64) {
    let mut cur = target.load(Ordering::Relaxed);
    while candidate > cur {
        match target.compare_exchange_weak(cur, candidate, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => break,
            Err(observed) => cur = observed,
        }
    }
}

impl HttpMetrics {
    pub(super) fn record_conflict(&self, kind: ConflictKind) {
        let counter = match kind {
            ConflictKind::Cas => &self.cas_conflicts_total,
            ConflictKind::Tx => &self.tx_conflicts_total,
            ConflictKind::LeaseHeld => &self.lease_conflicts_total,
            ConflictKind::Idempotency => &self.idempotency_conflicts_total,
            ConflictKind::Pointer => &self.pointer_conflicts_total,
            ConflictKind::RoleFenced => &self.role_fenced_conflicts_total,
            ConflictKind::StaleRoute => &self.stale_route_conflicts_total,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn record_auth_verify(&self, mode: AuthMode, elapsed_ns: u64) {
        self.auth_verify_total.fetch_add(1, Ordering::Relaxed);
        self.auth_verify_ns_sum
            .fetch_add(elapsed_ns, Ordering::Relaxed);
        update_max(&self.auth_verify_ns_max, elapsed_ns);
        self.auth_verify_ring.lock().record(elapsed_ns);
        if mode == AuthMode::SelectedWrites {
            self.selected_writes_auth_verify_total
                .fetch_add(1, Ordering::Relaxed);
            self.selected_writes_auth_verify_ns_sum
                .fetch_add(elapsed_ns, Ordering::Relaxed);
            update_max(&self.selected_writes_auth_verify_ns_max, elapsed_ns);
        }
    }

    pub(super) fn record_selected_writes_acl(&self, elapsed_ns: u64) {
        self.selected_writes_acl_total
            .fetch_add(1, Ordering::Relaxed);
        self.selected_writes_acl_ns_sum
            .fetch_add(elapsed_ns, Ordering::Relaxed);
        update_max(&self.selected_writes_acl_ns_max, elapsed_ns);
    }

    pub(super) fn record_write_commit(&self, elapsed_ns: u64) {
        self.wal_fsync_writes_total.fetch_add(1, Ordering::Relaxed);
        self.wal_fsync_ns_sum
            .fetch_add(elapsed_ns, Ordering::Relaxed);
        update_max(&self.wal_fsync_ns_max, elapsed_ns);
        if elapsed_ns >= WAL_FSYNC_STALL_THRESHOLD_NS {
            self.wal_fsync_stalls_total.fetch_add(1, Ordering::Relaxed);
        }
        if elapsed_ns >= ROCKSDB_STALL_THRESHOLD_NS {
            self.rocksdb_write_stalls_total
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    pub(super) fn record_rocksdb_stall(&self) {
        self.rocksdb_write_stalls_total
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Periodic sampling gate (1-in-64 requests when header is not explicitly set).
    pub(super) fn should_sample_pressure(&self) -> bool {
        self.pressure_sample_seq
            .fetch_add(1, Ordering::Relaxed)
            .is_multiple_of(64)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn record_pressure_sample(
        &self,
        queue_ns: Option<u64>,
        service_ns: Option<u64>,
        snapshot_ns: Option<u64>,
        storage_ns: Option<u64>,
        encode_ns: Option<u64>,
        request_bytes: usize,
        response_bytes: Option<u64>,
    ) {
        self.pressure_samples_total.fetch_add(1, Ordering::Relaxed);
        if let Some(v) = queue_ns {
            self.pressure_queue_ns_sum.fetch_add(v, Ordering::Relaxed);
        }
        if let Some(v) = service_ns {
            self.pressure_service_ns_sum.fetch_add(v, Ordering::Relaxed);
        }
        if let Some(v) = snapshot_ns {
            self.pressure_snapshot_ns_sum
                .fetch_add(v, Ordering::Relaxed);
        }
        if let Some(v) = storage_ns {
            self.pressure_storage_ns_sum.fetch_add(v, Ordering::Relaxed);
        }
        if let Some(v) = encode_ns {
            self.pressure_encode_ns_sum.fetch_add(v, Ordering::Relaxed);
        }
        self.pressure_request_bytes_sum
            .fetch_add(request_bytes as u64, Ordering::Relaxed);
        if let Some(v) = response_bytes {
            self.pressure_response_bytes_sum
                .fetch_add(v, Ordering::Relaxed);
        }
    }

    pub(crate) fn render_prometheus(&self, ctx: &ServerContext) -> String {
        let cas = self.cas_conflicts_total.load(Ordering::Relaxed);
        let tx = self.tx_conflicts_total.load(Ordering::Relaxed);
        let lease = self.lease_conflicts_total.load(Ordering::Relaxed);
        let idem = self.idempotency_conflicts_total.load(Ordering::Relaxed);
        let ptr = self.pointer_conflicts_total.load(Ordering::Relaxed);
        let fenced = self.role_fenced_conflicts_total.load(Ordering::Relaxed);
        let stale = self.stale_route_conflicts_total.load(Ordering::Relaxed);
        let total_409 = cas + tx + lease + idem + ptr + fenced + stale;

        let auth_mode_code = match ctx.auth.mode() {
            AuthMode::Disabled => 0,
            AuthMode::Enforced => 1,
            AuthMode::SelectedWrites => 2,
        };
        let auth_total = self.auth_verify_total.load(Ordering::Relaxed);
        let auth_sum_s = self.auth_verify_ns_sum.load(Ordering::Relaxed) as f64 / 1e9;
        let auth_max_s = self.auth_verify_ns_max.load(Ordering::Relaxed) as f64 / 1e9;
        let auth_p99_us = self
            .auth_verify_ring
            .lock()
            .p99_ns()
            .map(|ns| ns as f64 / 1_000.0);
        let sw_auth_total = self
            .selected_writes_auth_verify_total
            .load(Ordering::Relaxed);
        let sw_auth_sum_s =
            self.selected_writes_auth_verify_ns_sum.load(Ordering::Relaxed) as f64 / 1e9;
        let sw_auth_max_s =
            self.selected_writes_auth_verify_ns_max.load(Ordering::Relaxed) as f64 / 1e9;
        let sw_acl_total = self.selected_writes_acl_total.load(Ordering::Relaxed);
        let sw_acl_sum_s = self.selected_writes_acl_ns_sum.load(Ordering::Relaxed) as f64 / 1e9;
        let sw_acl_max_s = self.selected_writes_acl_ns_max.load(Ordering::Relaxed) as f64 / 1e9;

        let wal_writes = self.wal_fsync_writes_total.load(Ordering::Relaxed);
        let wal_sum_s = self.wal_fsync_ns_sum.load(Ordering::Relaxed) as f64 / 1e9;
        let wal_max_s = self.wal_fsync_ns_max.load(Ordering::Relaxed) as f64 / 1e9;
        let wal_stalls = self.wal_fsync_stalls_total.load(Ordering::Relaxed);
        let rocksdb_stalls = self.rocksdb_write_stalls_total.load(Ordering::Relaxed);

        let p_samples = self.pressure_samples_total.load(Ordering::Relaxed);
        let p_queue_s = self.pressure_queue_ns_sum.load(Ordering::Relaxed) as f64 / 1e9;
        let p_service_s = self.pressure_service_ns_sum.load(Ordering::Relaxed) as f64 / 1e9;
        let p_snapshot_s = self.pressure_snapshot_ns_sum.load(Ordering::Relaxed) as f64 / 1e9;
        let p_storage_s = self.pressure_storage_ns_sum.load(Ordering::Relaxed) as f64 / 1e9;
        let p_encode_s = self.pressure_encode_ns_sum.load(Ordering::Relaxed) as f64 / 1e9;
        let p_req_bytes = self.pressure_request_bytes_sum.load(Ordering::Relaxed);
        let p_resp_bytes = self.pressure_response_bytes_sum.load(Ordering::Relaxed);

        let health = ctx.health_status();
        let mut out = String::with_capacity(3072);
        let _ = writeln!(
            out,
            "# HELP membus_latest_seq Latest committed storage sequence number.\n\
             # TYPE membus_latest_seq gauge\n\
             membus_latest_seq {}\n\
             # HELP membus_role_epoch Current fenced slot role epoch.\n\
             # TYPE membus_role_epoch gauge\n\
             membus_role_epoch {}\n\
             # HELP membus_http_409_conflicts_total Total HTTP 409 conflict responses by kind.\n\
             # TYPE membus_http_409_conflicts_total counter\n\
             membus_http_409_conflicts_total{{kind=\"cas\"}} {cas}\n\
             membus_http_409_conflicts_total{{kind=\"tx\"}} {tx}\n\
             membus_http_409_conflicts_total{{kind=\"lease_held\"}} {lease}\n\
             membus_http_409_conflicts_total{{kind=\"idempotency\"}} {idem}\n\
             membus_http_409_conflicts_total{{kind=\"pointer\"}} {ptr}\n\
             membus_http_409_conflicts_total{{kind=\"role_fenced\"}} {fenced}\n\
             membus_http_409_conflicts_total{{kind=\"stale_route\"}} {stale}\n\
             # HELP membus_cas_409_conflicts_total Aggregate HTTP 409 conflict responses.\n\
             # TYPE membus_cas_409_conflicts_total counter\n\
             membus_cas_409_conflicts_total {total_409}\n\
             # HELP membus_auth_mode Active auth mode (0=disabled, 1=enforced, 2=selected_writes).\n\
             # TYPE membus_auth_mode gauge\n\
             membus_auth_mode {auth_mode_code}\n\
             # HELP membus_auth_verify_total Total HTTP bearer token verification checks.\n\
             # TYPE membus_auth_verify_total counter\n\
             membus_auth_verify_total {auth_total}\n\
             # HELP membus_auth_verify_duration_seconds_sum Cumulative HTTP bearer verification duration in seconds.\n\
             # TYPE membus_auth_verify_duration_seconds_sum counter\n\
             membus_auth_verify_duration_seconds_sum {auth_sum_s:.9}\n\
             # HELP membus_auth_verify_duration_seconds_max Maximum HTTP bearer verification duration in seconds.\n\
             # TYPE membus_auth_verify_duration_seconds_max gauge\n\
             membus_auth_verify_duration_seconds_max {auth_max_s:.9}\n\
             # HELP membus_selected_writes_auth_verify_total SelectedWrites bearer verification checks.\n\
             # TYPE membus_selected_writes_auth_verify_total counter\n\
             membus_selected_writes_auth_verify_total {sw_auth_total}\n\
             # HELP membus_selected_writes_auth_verify_duration_seconds_sum Cumulative SelectedWrites auth verify latency in seconds.\n\
             # TYPE membus_selected_writes_auth_verify_duration_seconds_sum counter\n\
             membus_selected_writes_auth_verify_duration_seconds_sum {sw_auth_sum_s:.9}\n\
             # HELP membus_selected_writes_auth_verify_duration_seconds_max Maximum SelectedWrites auth verify latency in seconds.\n\
             # TYPE membus_selected_writes_auth_verify_duration_seconds_max gauge\n\
             membus_selected_writes_auth_verify_duration_seconds_max {sw_auth_max_s:.9}\n\
             # HELP membus_selected_writes_acl_check_total SelectedWrites ACL/policy gate checks.\n\
             # TYPE membus_selected_writes_acl_check_total counter\n\
             membus_selected_writes_acl_check_total {sw_acl_total}\n\
             # HELP membus_selected_writes_acl_check_duration_seconds_sum Cumulative SelectedWrites ACL check latency in seconds.\n\
             # TYPE membus_selected_writes_acl_check_duration_seconds_sum counter\n\
             membus_selected_writes_acl_check_duration_seconds_sum {sw_acl_sum_s:.9}\n\
             # HELP membus_selected_writes_acl_check_duration_seconds_max Maximum SelectedWrites ACL check latency in seconds.\n\
             # TYPE membus_selected_writes_acl_check_duration_seconds_max gauge\n\
             membus_selected_writes_acl_check_duration_seconds_max {sw_acl_max_s:.9}\n\
             # HELP membus_wal_fsync_writes_total Total committed write dispatches measured for WAL/storage latency.\n\
             # TYPE membus_wal_fsync_writes_total counter\n\
             membus_wal_fsync_writes_total {wal_writes}\n\
             # HELP membus_wal_fsync_duration_seconds_sum Cumulative WAL/storage write commit latency in seconds.\n\
             # TYPE membus_wal_fsync_duration_seconds_sum counter\n\
             membus_wal_fsync_duration_seconds_sum {wal_sum_s:.9}\n\
             # HELP membus_wal_fsync_duration_seconds_max Maximum WAL/storage write commit latency in seconds.\n\
             # TYPE membus_wal_fsync_duration_seconds_max gauge\n\
             membus_wal_fsync_duration_seconds_max {wal_max_s:.9}\n\
             # HELP membus_wal_fsync_stalls_total Total write commits exceeding WAL fsync stall threshold (25ms).\n\
             # TYPE membus_wal_fsync_stalls_total counter\n\
             membus_wal_fsync_stalls_total {wal_stalls}\n\
             # HELP membus_rocksdb_write_stalls_total Total RocksDB write stalls or storage backpressure events.\n\
             # TYPE membus_rocksdb_write_stalls_total counter\n\
             membus_rocksdb_write_stalls_total {rocksdb_stalls}\n\
             # HELP membus_pressure_samples_total Total sampled RPC pressure measurements.\n\
             # TYPE membus_pressure_samples_total counter\n\
             membus_pressure_samples_total {p_samples}\n\
             # HELP membus_pressure_queue_seconds_sum Cumulative sampled RPC queue phase time in seconds.\n\
             # TYPE membus_pressure_queue_seconds_sum counter\n\
             membus_pressure_queue_seconds_sum {p_queue_s:.9}\n\
             # HELP membus_pressure_service_seconds_sum Cumulative sampled RPC service phase time in seconds.\n\
             # TYPE membus_pressure_service_seconds_sum counter\n\
             membus_pressure_service_seconds_sum {p_service_s:.9}\n\
             # HELP membus_pressure_snapshot_seconds_sum Cumulative sampled MVCC snapshot acquisition time in seconds.\n\
             # TYPE membus_pressure_snapshot_seconds_sum counter\n\
             membus_pressure_snapshot_seconds_sum {p_snapshot_s:.9}\n\
             # HELP membus_pressure_storage_seconds_sum Cumulative sampled RocksDB storage walk time in seconds.\n\
             # TYPE membus_pressure_storage_seconds_sum counter\n\
             membus_pressure_storage_seconds_sum {p_storage_s:.9}\n\
             # HELP membus_pressure_encode_seconds_sum Cumulative sampled JSON response encode time in seconds.\n\
             # TYPE membus_pressure_encode_seconds_sum counter\n\
             membus_pressure_encode_seconds_sum {p_encode_s:.9}\n\
             # HELP membus_pressure_request_bytes_sum Cumulative sampled RPC request body bytes.\n\
             # TYPE membus_pressure_request_bytes_sum counter\n\
             membus_pressure_request_bytes_sum {p_req_bytes}\n\
             # HELP membus_pressure_response_bytes_sum Cumulative sampled RPC response body bytes.\n\
             # TYPE membus_pressure_response_bytes_sum counter\n\
             membus_pressure_response_bytes_sum {p_resp_bytes}",
            health.latest_seq, health.role_epoch,
        );
        if let Some(p99_us) = auth_p99_us {
            let _ = writeln!(
                out,
                "# HELP membus_auth_token_verify_p99_us Real p99 HTTP bearer token verification duration in microseconds.\n\
                 # TYPE membus_auth_token_verify_p99_us gauge\n\
                 membus_auth_token_verify_p99_us {p99_us:.3}"
            );
        }
        out
    }
}

pub(super) async fn handle_metrics(State(state): State<HttpState>) -> Response {
    let body = state.ctx.http_metrics.render_prometheus(&state.ctx);
    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        body,
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signals::{SignalBroker, SignalConfig, SignalRing};
    use crate::storage::{NoopPublisher, RocksDbStorage, StorageConfig};
    use crate::transport::ServerConfig;
    use std::sync::Arc;

    #[test]
    fn prometheus_metrics_render_conflicts_selected_writes_wal_and_pressure() {
        let dir = tempfile::tempdir().unwrap();
        let storage: Arc<dyn crate::storage::StorageEngine> = Arc::new(
            RocksDbStorage::open(
                dir.path(),
                StorageConfig::default(),
                Arc::new(NoopPublisher),
            )
            .unwrap(),
        );
        let ring = Arc::new(SignalRing::new(SignalConfig::default()));
        let broker = Arc::new(SignalBroker::new(
            Arc::clone(&storage),
            ring,
            SignalConfig::default(),
        ));
        let ctx = ServerContext::new(storage, broker, ServerConfig::default());

        ctx.http_metrics.record_conflict(ConflictKind::Cas);
        ctx.http_metrics.record_conflict(ConflictKind::Tx);
        ctx.http_metrics
            .record_auth_verify(AuthMode::SelectedWrites, 120_000);
        ctx.http_metrics.record_selected_writes_acl(80_000);
        ctx.http_metrics.record_write_commit(30_000_000);
        ctx.http_metrics.record_rocksdb_stall();
        ctx.http_metrics.record_pressure_sample(
            Some(10_000),
            Some(50_000),
            Some(5_000),
            Some(20_000),
            Some(2_000),
            128,
            Some(256),
        );

        let text = ctx.http_metrics.render_prometheus(&ctx);
        assert!(text.contains("membus_http_409_conflicts_total{kind=\"cas\"} 1"));
        assert!(text.contains("membus_http_409_conflicts_total{kind=\"tx\"} 1"));
        assert!(text.contains("membus_cas_409_conflicts_total 2"));
        assert!(text.contains("membus_selected_writes_auth_verify_total 1"));
        assert!(text.contains("membus_auth_token_verify_p99_us 120.000"));
        assert!(text.contains("membus_selected_writes_acl_check_total 1"));
        assert!(text.contains("membus_wal_fsync_writes_total 1"));
        assert!(text.contains("membus_wal_fsync_stalls_total 1"));
        assert!(text.contains("membus_rocksdb_write_stalls_total 1"));
        assert!(text.contains("membus_pressure_samples_total 1"));
        assert!(text.contains("membus_pressure_storage_seconds_sum "));
    }
}
