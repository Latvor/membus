//! Separate authenticated admin control-plane Axum router (`:8081`) implementing live status,
//! dual-slot parity verification, `CF_LOG` catch-up, fail-closed 5-stage cutover, and rollback.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::router::coalesce::{CoalesceMetrics, ReadCoalescer};
use crate::router::shadow_queue::{AdminSwapGuard, RouterRuntime, VerificationScope};
use crate::router::shard_map::{ShardRouteMetrics, ShardRouter};
use crate::router::slot::SlotId;
use crate::types::{MembusError, ParityDigestMode, SlotRole};

const MAX_ADMIN_BODY_BYTES: usize = 64 * 1024;
/// Conservative sequence rewind applied during post-fence `CF_LOG` tail catch-up so concurrent
/// primary writes that finished returning HTTP responses slightly out of `seq` order are always
/// replayed idempotently (LWW) before post-fence parity verification.
const POST_FENCE_REWIND_WINDOW: u64 = 256;
/// Maximum time to wait for already-admitted in-flight commits on the newly fenced primary to
/// finish before reading the final `CF_LOG` tail.
const POST_FENCE_IN_FLIGHT_DRAIN_MS: u64 = 100;
/// Lower bound for bounded pre-fence drain of router-admitted writes before fencing the outgoing primary.
const PRE_FENCE_DISPATCH_DRAIN_MIN_MS: u64 = 25;
/// Upper bound for bounded pre-fence drain of router-admitted writes so a stalled upstream or relay
/// cannot deadlock a planned cutover (any write overtaken by the fence re-holds and re-routes).
const PRE_FENCE_DISPATCH_DRAIN_MAX_MS: u64 = 250;

#[derive(Clone)]
struct AdminState {
    runtime: Arc<RouterRuntime>,
    pause: Arc<tokio::sync::Mutex<Option<RestartHold>>>,
    coalescer: Option<Arc<ReadCoalescer>>,
    shard_router: Option<Arc<ShardRouter>>,
}

struct RestartHold {
    _guard: super::cutover_hold::CutoverHoldGuard,
    before: crate::types::HealthStatus,
}

#[derive(Serialize)]
struct AdminErrorBody {
    error: &'static str,
    message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    current_primary: Option<SlotId>,
}

struct AdminError {
    status: StatusCode,
    code: &'static str,
    message: String,
    current_primary: Option<SlotId>,
}

impl AdminError {
    fn is_unresolved_fencing(&self) -> bool {
        matches!(
            self.code,
            "fence_uncertain_degraded" | "ambiguous_promotion_degraded" | "double_fenced_degraded"
        )
    }
}

impl IntoResponse for AdminError {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(AdminErrorBody {
                error: self.code,
                message: self.message,
                current_primary: self.current_primary,
            }),
        )
            .into_response()
    }
}

#[derive(Serialize)]
struct AdminHealthResp {
    ok: bool,
    primary_slot: SlotId,
    shadow_slot: SlotId,
    parity_dirty: bool,
}

#[derive(Default, Deserialize)]
struct ParityReq {
    #[serde(default)]
    namespaces: Vec<String>,
    namespace: Option<String>,
    #[serde(default)]
    mode: ParityDigestMode,
    prefix: Option<String>,
}

#[derive(Default, Deserialize)]
struct CatchupReq {
    #[serde(default)]
    namespaces: Vec<String>,
    namespace: Option<String>,
    #[serde(default)]
    mode: ParityDigestMode,
    from_seq: Option<u64>,
    #[serde(default)]
    full_verify: bool,
    #[serde(default)]
    scope: VerificationScope,
}

#[derive(Default, Deserialize)]
struct CutoverReq {
    #[serde(default)]
    namespaces: Vec<String>,
    namespace: Option<String>,
    #[serde(default)]
    mode: ParityDigestMode,
    #[serde(default)]
    from_primary: Option<SlotId>,
    #[serde(default)]
    scope: VerificationScope,
}

#[derive(Serialize)]
struct CutoverResp {
    cutover: bool,
    previous_primary: SlotId,
    new_primary: SlotId,
    new_shadow: SlotId,
    reverse_shadow_enabled: bool,
    primary_role_epoch: u64,
    shadow_role_epoch: u64,
    parity_verified: bool,
    parity_mode: ParityDigestMode,
    verified_namespaces: usize,
}

#[derive(Default, Deserialize)]
struct RollbackReq {
    #[serde(default)]
    namespaces: Vec<String>,
    namespace: Option<String>,
    #[serde(default)]
    mode: ParityDigestMode,
    #[serde(default)]
    from_primary: Option<SlotId>,
    #[serde(default)]
    scope: VerificationScope,
}

#[derive(Serialize)]
struct RollbackResp {
    rolled_back: bool,
    previous_primary: SlotId,
    new_primary: SlotId,
    new_shadow: SlotId,
    reverse_shadow_enabled: bool,
    primary_role_epoch: u64,
    shadow_role_epoch: u64,
    parity_verified: bool,
    parity_mode: ParityDigestMode,
    verified_namespaces: usize,
}

/// Build the admin control-plane Axum router bound to `--admin-listen`.
pub fn build_admin_router(runtime: Arc<RouterRuntime>) -> Router {
    build_admin_router_inner(runtime, None, None)
}

pub(crate) fn build_admin_router_with_telemetry(
    runtime: Arc<RouterRuntime>,
    coalescer: Arc<ReadCoalescer>,
    shard_router: Arc<ShardRouter>,
) -> Router {
    build_admin_router_inner(runtime, Some(coalescer), Some(shard_router))
}

fn build_admin_router_inner(
    runtime: Arc<RouterRuntime>,
    coalescer: Option<Arc<ReadCoalescer>>,
    shard_router: Option<Arc<ShardRouter>>,
) -> Router {
    let routes = Router::new()
        .route("/healthz", get(handle_healthz))
        .route("/readyz", get(handle_readyz))
        .route("/metrics", get(handle_metrics))
        .route("/admin/health", get(handle_admin_health))
        .route("/admin/status", get(handle_admin_status));
    let routes = if runtime.single_node {
        routes
            .route("/admin/pause", post(handle_pause))
            .route("/admin/resume", post(handle_resume))
    } else if runtime.edge_gateway {
        routes
    } else {
        routes
            .route("/admin/parity", post(handle_admin_parity))
            .route("/admin/catchup", post(handle_admin_catchup))
            .route("/admin/cutover", post(handle_admin_cutover))
            .route("/admin/rollback", post(handle_admin_rollback))
    };
    routes
        .layer(DefaultBodyLimit::max(MAX_ADMIN_BODY_BYTES))
        .with_state(AdminState {
            runtime,
            pause: Arc::default(),
            coalescer,
            shard_router,
        })
}

async fn handle_healthz(State(state): State<AdminState>) -> Json<AdminHealthResp> {
    handle_admin_health(State(state)).await
}

async fn handle_readyz(State(state): State<AdminState>) -> Response {
    let snap = state.runtime.metrics_snapshot();
    let ready = state.runtime.is_ready();
    let status = if ready {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (
        status,
        Json(AdminHealthResp {
            ok: ready,
            primary_slot: snap.primary_slot,
            shadow_slot: snap.shadow_slot,
            parity_dirty: snap.parity_dirty,
        }),
    )
        .into_response()
}

async fn handle_metrics(State(state): State<AdminState>) -> Response {
    use std::fmt::Write;

    let snap = state.runtime.metrics_snapshot();
    let fan_in = state.runtime.fan_in_metrics();
    let coalesce = state
        .coalescer
        .as_ref()
        .map_or_else(CoalesceMetrics::default, |c| c.metrics());
    let shard = state
        .shard_router
        .as_ref()
        .map_or_else(ShardRouteMetrics::default, |s| s.metrics());
    let h2_a = state.runtime.client_for(SlotId::SlotA).h2_metrics();
    let h2_b = (!state.runtime.single_node && !state.runtime.edge_gateway)
        .then(|| state.runtime.client_for(SlotId::SlotB).h2_metrics());

    let mut out = String::with_capacity(3072);
    let _ = writeln!(
        out,
        "# HELP membus_router_ready Whether the router is ready to serve traffic (1=ready, 0=draining).\n\
         # TYPE membus_router_ready gauge\n\
         membus_router_ready {}\n\
         # HELP membus_router_coalesce_enabled Whether single-flight read coalescing is enabled.\n\
         # TYPE membus_router_coalesce_enabled gauge\n\
         membus_router_coalesce_enabled {}\n\
         # HELP membus_router_coalesce_window_ms Single-flight read coalescing join window in milliseconds.\n\
         # TYPE membus_router_coalesce_window_ms gauge\n\
         membus_router_coalesce_window_ms {}\n\
         # HELP membus_router_coalesce_hits_total Single-flight read coalescing follower hits.\n\
         # TYPE membus_router_coalesce_hits_total counter\n\
         membus_router_coalesce_hits_total {}\n\
         # HELP membus_router_coalesce_misses_total Single-flight read coalescing leader misses.\n\
         # TYPE membus_router_coalesce_misses_total counter\n\
         membus_router_coalesce_misses_total {}\n\
         # HELP membus_router_coalesce_bypasses_total Requests bypassing single-flight read coalescing.\n\
         # TYPE membus_router_coalesce_bypasses_total counter\n\
         membus_router_coalesce_bypasses_total {}\n\
         # HELP membus_router_cutover_hold_active Whether the cutover hold gate is currently holding writes.\n\
         # TYPE membus_router_cutover_hold_active gauge\n\
         membus_router_cutover_hold_active {}\n\
         # HELP membus_router_cutover_hold_waiting_ops Current writes waiting in the cutover hold gate.\n\
         # TYPE membus_router_cutover_hold_waiting_ops gauge\n\
         membus_router_cutover_hold_waiting_ops {}\n\
         # HELP membus_router_cutover_hold_waiting_bytes Current payload bytes retained in the cutover hold gate.\n\
         # TYPE membus_router_cutover_hold_waiting_bytes gauge\n\
         membus_router_cutover_hold_waiting_bytes {}\n\
         # HELP membus_router_cutover_hold_in_flight_dispatches In-flight data-plane write dispatches tracked by cutover hold.\n\
         # TYPE membus_router_cutover_hold_in_flight_dispatches gauge\n\
         membus_router_cutover_hold_in_flight_dispatches {}\n\
         # HELP membus_router_cutover_hold_admitted_total Total writes admitted into the cutover hold gate.\n\
         # TYPE membus_router_cutover_hold_admitted_total counter\n\
         membus_router_cutover_hold_admitted_total {}\n\
         # HELP membus_router_cutover_hold_released_total Total writes released from the cutover hold gate.\n\
         # TYPE membus_router_cutover_hold_released_total counter\n\
         membus_router_cutover_hold_released_total {}\n\
         # HELP membus_router_cutover_hold_rejected_total Total writes rejected by a saturated cutover hold gate.\n\
         # TYPE membus_router_cutover_hold_rejected_total counter\n\
         membus_router_cutover_hold_rejected_total {}\n\
         # HELP membus_router_cutover_hold_expired_total Total writes expired while waiting in the cutover hold gate.\n\
         # TYPE membus_router_cutover_hold_expired_total counter\n\
         membus_router_cutover_hold_expired_total {}\n\
         # HELP membus_router_cutover_hold_rerouted_total Total writes rerouted across a slot swap.\n\
         # TYPE membus_router_cutover_hold_rerouted_total counter\n\
         membus_router_cutover_hold_rerouted_total {}\n\
         # HELP membus_router_shadow_queue_depth Current queued operations in the shadow write-tee queue.\n\
         # TYPE membus_router_shadow_queue_depth gauge\n\
         membus_router_shadow_queue_depth {}\n\
         # HELP membus_router_shadow_queue_bytes Current queued payload bytes in the shadow write-tee queue.\n\
         # TYPE membus_router_shadow_queue_bytes gauge\n\
         membus_router_shadow_queue_bytes {}\n\
         # HELP membus_router_shadow_lag_ops Shadow replication lag in operations.\n\
         # TYPE membus_router_shadow_lag_ops gauge\n\
         membus_router_shadow_lag_ops {}\n\
         # HELP membus_router_shadow_applied_total Total shadow batches applied.\n\
         # TYPE membus_router_shadow_applied_total counter\n\
         membus_router_shadow_applied_total {}\n\
         # HELP membus_router_shadow_dropped_total Total shadow batches dropped due to queue saturation.\n\
         # TYPE membus_router_shadow_dropped_total counter\n\
         membus_router_shadow_dropped_total {}\n\
         # HELP membus_router_shadow_errors_total Total shadow delivery errors.\n\
         # TYPE membus_router_shadow_errors_total counter\n\
         membus_router_shadow_errors_total {}\n\
         # HELP membus_router_shadow_unapplied_total Total shadow batches left unapplied.\n\
         # TYPE membus_router_shadow_unapplied_total counter\n\
         membus_router_shadow_unapplied_total {}\n\
         # HELP membus_router_parity_dirty Whether slot parity is currently dirty (1=dirty, 0=clean).\n\
         # TYPE membus_router_parity_dirty gauge\n\
         membus_router_parity_dirty {}\n\
         # HELP membus_router_shard_routes_configured Number of namespace-prefix shard routing rules configured.\n\
         # TYPE membus_router_shard_routes_configured gauge\n\
         membus_router_shard_routes_configured {}\n\
         # HELP membus_router_shard_route_default_total Requests routed to the default upstream slot.\n\
         # TYPE membus_router_shard_route_default_total counter\n\
         membus_router_shard_route_default_total {}\n\
         # HELP membus_router_shard_route_mapped_total Requests routed to a namespace-prefix shard upstream.\n\
         # TYPE membus_router_shard_route_mapped_total counter\n\
         membus_router_shard_route_mapped_total {}\n\
         # HELP membus_router_shard_route_cross_shard_rejected_total Cross-shard transactions rejected fail-closed.\n\
         # TYPE membus_router_shard_route_cross_shard_rejected_total counter\n\
         membus_router_shard_route_cross_shard_rejected_total {}\n\
         # HELP membus_router_fan_in_in_flight Current concurrent data-plane requests in flight.\n\
         # TYPE membus_router_fan_in_in_flight gauge\n\
         membus_router_fan_in_in_flight {}\n\
         # HELP membus_router_fan_in_max_in_flight Configured maximum concurrent data-plane requests.\n\
         # TYPE membus_router_fan_in_max_in_flight gauge\n\
         membus_router_fan_in_max_in_flight {}\n\
         # HELP membus_router_fan_in_requests_total Total data-plane requests admitted by the fan-in gate.\n\
         # TYPE membus_router_fan_in_requests_total counter\n\
         membus_router_fan_in_requests_total {}\n\
         # HELP membus_router_fan_in_rejected_busy_total Total data-plane requests rejected with 503 busy by the fan-in gate.\n\
         # TYPE membus_router_fan_in_rejected_busy_total counter\n\
         membus_router_fan_in_rejected_busy_total {}\n\
         # HELP membus_router_caller_auth_passthrough Whether caller Authorization headers are forwarded to upstreams (1=enabled, 0=stripped).\n\
         # TYPE membus_router_caller_auth_passthrough gauge\n\
         membus_router_caller_auth_passthrough {}\n\
         # HELP membus_router_reject_cross_shard_tx Whether cross-shard transactions are rejected fail-closed (1=enabled, 0=fallback).\n\
         # TYPE membus_router_reject_cross_shard_tx gauge\n\
         membus_router_reject_cross_shard_tx {}",
        u8::from(state.runtime.is_ready()),
        u8::from(coalesce.enabled),
        coalesce.window_ms,
        coalesce.hits_total,
        coalesce.misses_total,
        coalesce.bypasses_total,
        u8::from(snap.cutover_hold.active),
        snap.cutover_hold.waiting_ops,
        snap.cutover_hold.waiting_bytes,
        snap.cutover_hold.in_flight_dispatches,
        snap.cutover_hold.admitted_total,
        snap.cutover_hold.released_total,
        snap.cutover_hold.rejected_total,
        snap.cutover_hold.expired_total,
        snap.cutover_hold.rerouted_total,
        snap.shadow_queue_depth,
        snap.shadow_queue_bytes,
        snap.shadow_lag_ops,
        snap.shadow_applied_total,
        snap.shadow_dropped_total,
        snap.shadow_errors_total,
        snap.shadow_unapplied_total,
        u8::from(snap.parity_dirty),
        shard.routes_configured,
        shard.default_total,
        shard.mapped_total,
        shard.cross_shard_rejected_total,
        fan_in.in_flight,
        fan_in.max_in_flight,
        fan_in.requests_total,
        fan_in.rejected_busy_total,
        u8::from(state.runtime.caller_auth_passthrough),
        u8::from(state.runtime.reject_cross_shard_tx),
    );

    let _ = writeln!(
        out,
        "# HELP membus_router_h2_lanes_configured Configured persistent HTTP/2 lanes per upstream slot.\n\
         # TYPE membus_router_h2_lanes_configured gauge\n\
         membus_router_h2_lanes_configured{{slot=\"slot-a\"}} {}\n\
         # HELP membus_router_h2_lanes_active Ready persistent HTTP/2 lanes per upstream slot.\n\
         # TYPE membus_router_h2_lanes_active gauge\n\
         membus_router_h2_lanes_active{{slot=\"slot-a\"}} {}\n\
         # HELP membus_router_h2_mode Negotiated HTTP/2 mode per upstream slot (0=unknown,1=enabled,2=disabled,3=probing).\n\
         # TYPE membus_router_h2_mode gauge\n\
         membus_router_h2_mode{{slot=\"slot-a\"}} {}\n\
         # HELP membus_router_idle_http1_conns Idle HTTP/1.1 fallback connections per upstream slot.\n\
         # TYPE membus_router_idle_http1_conns gauge\n\
         membus_router_idle_http1_conns{{slot=\"slot-a\"}} {}\n\
         # HELP membus_router_h2_stream_wait_samples_total Real HTTP/2 stream-ready wait samples per upstream slot.\n\
         # TYPE membus_router_h2_stream_wait_samples_total counter\n\
         membus_router_h2_stream_wait_samples_total{{slot=\"slot-a\"}} {}",
        h2_a.configured_lanes,
        h2_a.active_lanes,
        h2_a.h2_mode,
        h2_a.idle_http1_conns,
        h2_a.stream_wait_samples_total
    );
    if h2_a.stream_wait_samples_total > 0 {
        let _ = writeln!(
            out,
            "# HELP membus_router_h2_stream_wait_p99_ms Real p99 HTTP/2 stream-ready wait in milliseconds.\n\
             # TYPE membus_router_h2_stream_wait_p99_ms gauge\n\
             membus_router_h2_stream_wait_p99_ms{{slot=\"slot-a\"}} {:.6}\n\
             # HELP membus_router_h2_stream_wait_max_ms Real max HTTP/2 stream-ready wait in milliseconds.\n\
             # TYPE membus_router_h2_stream_wait_max_ms gauge\n\
             membus_router_h2_stream_wait_max_ms{{slot=\"slot-a\"}} {:.6}",
            h2_a.stream_wait_p99_ns as f64 / 1_000_000.0,
            h2_a.stream_wait_max_ns as f64 / 1_000_000.0
        );
    }
    if let Some(h2_b) = h2_b {
        let _ = writeln!(
            out,
            "membus_router_h2_lanes_configured{{slot=\"slot-b\"}} {}\n\
             membus_router_h2_lanes_active{{slot=\"slot-b\"}} {}\n\
             membus_router_h2_mode{{slot=\"slot-b\"}} {}\n\
             membus_router_idle_http1_conns{{slot=\"slot-b\"}} {}\n\
             membus_router_h2_stream_wait_samples_total{{slot=\"slot-b\"}} {}",
            h2_b.configured_lanes,
            h2_b.active_lanes,
            h2_b.h2_mode,
            h2_b.idle_http1_conns,
            h2_b.stream_wait_samples_total
        );
        if h2_b.stream_wait_samples_total > 0 {
            let _ = writeln!(
                out,
                "membus_router_h2_stream_wait_p99_ms{{slot=\"slot-b\"}} {:.6}\n\
                 membus_router_h2_stream_wait_max_ms{{slot=\"slot-b\"}} {:.6}",
                h2_b.stream_wait_p99_ns as f64 / 1_000_000.0,
                h2_b.stream_wait_max_ns as f64 / 1_000_000.0
            );
        }
    }

    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        out,
    )
        .into_response()
}

async fn active_resident(rt: &RouterRuntime) -> Result<crate::types::HealthStatus, AdminError> {
    let health = rt
        .client_for(SlotId::SlotA)
        .health(rt.primary_timeout())
        .await
        .map_err(map_membus_error)?;
    if health.slot_role != SlotRole::Active {
        return Err(admin_error(
            StatusCode::CONFLICT,
            "inactive",
            "resident is not active".to_owned(),
        ));
    }
    Ok(health)
}

async fn handle_pause(
    State(state): State<AdminState>,
    headers: HeaderMap,
) -> Result<Response, AdminError> {
    let rt = &state.runtime;
    authorize_admin(rt, &headers)?;
    let mut paused = state.pause.lock().await;
    if paused.is_some() {
        return Err(admin_error(
            StatusCode::CONFLICT,
            "paused",
            "restart already in progress".to_owned(),
        ));
    }
    // An error or cancellation before we acknowledge the pause releases the guard.
    let guard = rt.begin_cutover_hold();
    if !rt
        .wait_in_flight_dispatches_drain(rt.primary_timeout())
        .await
    {
        return Err(admin_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "busy",
            "dispatch drain timed out".to_owned(),
        ));
    }
    let before = active_resident(rt).await?;
    *paused = Some(RestartHold {
        _guard: guard,
        before,
    });
    Ok(Json(rt.metrics_snapshot()).into_response())
}

async fn handle_resume(
    State(state): State<AdminState>,
    headers: HeaderMap,
) -> Result<Response, AdminError> {
    let rt = &state.runtime;
    authorize_admin(rt, &headers)?;
    let mut paused = state.pause.lock().await;
    let hold = paused.as_ref().ok_or_else(|| {
        admin_error(
            StatusCode::CONFLICT,
            "running",
            "no restart in progress".to_owned(),
        )
    })?;
    // Keep the gate closed on probe failure, volume replacement or sequence regression.
    let after = active_resident(rt).await?;
    if after.epoch != hold.before.epoch
        || after.node_id != hold.before.node_id
        || after.latest_seq < hold.before.latest_seq
    {
        return Err(admin_error(
            StatusCode::CONFLICT,
            "wrong_resident",
            "check the resident volume and node".to_owned(),
        ));
    }
    rt.update_role_epochs(after.role_epoch, 0);
    *paused = None;
    Ok(Json(rt.metrics_snapshot()).into_response())
}

async fn handle_admin_health(State(state): State<AdminState>) -> Json<AdminHealthResp> {
    let snap = state.runtime.metrics_snapshot();
    Json(AdminHealthResp {
        ok: true,
        primary_slot: snap.primary_slot,
        shadow_slot: snap.shadow_slot,
        parity_dirty: snap.parity_dirty,
    })
}

async fn handle_admin_status(
    State(state): State<AdminState>,
    headers: HeaderMap,
) -> Result<Response, AdminError> {
    authorize_admin(&state.runtime, &headers)?;
    Ok((StatusCode::OK, Json(state.runtime.metrics_snapshot())).into_response())
}

async fn handle_admin_parity(
    State(state): State<AdminState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, AdminError> {
    authorize_admin(&state.runtime, &headers)?;
    let req: ParityReq = parse_optional_json(&body)?;
    let namespaces = collect_namespaces(req.namespaces, req.namespace);
    if namespaces.is_empty() {
        return Err(admin_error(
            StatusCode::BAD_REQUEST,
            "invalid_argument",
            "provide 'namespaces' (or 'namespace') to verify parity".to_owned(),
        ));
    }
    let report = state
        .runtime
        .verify_parity(&namespaces, req.mode, req.prefix.as_deref())
        .await
        .map_err(map_membus_error)?;
    Ok((StatusCode::OK, Json(report)).into_response())
}

async fn handle_admin_catchup(
    State(state): State<AdminState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, AdminError> {
    authorize_admin(&state.runtime, &headers)?;
    let req: CatchupReq = parse_optional_json(&body)?;
    let namespaces = collect_namespaces(req.namespaces, req.namespace);
    if req.scope == VerificationScope::DeclaredComplete && namespaces.is_empty() {
        return Err(admin_error(
            StatusCode::BAD_REQUEST,
            "invalid_argument",
            "scope='declared_complete' requires a non-empty 'namespaces' list".to_owned(),
        ));
    }
    let report = state
        .runtime
        .run_catchup_with_scope(
            &namespaces,
            req.mode,
            req.from_seq,
            req.full_verify,
            req.scope,
        )
        .await
        .map_err(map_membus_error)?;
    Ok((StatusCode::OK, Json(report)).into_response())
}

async fn handle_admin_cutover(
    State(state): State<AdminState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, AdminError> {
    authorize_admin(&state.runtime, &headers)?;
    let req: CutoverReq = parse_optional_json(&body)?;
    let rt = Arc::clone(&state.runtime);
    let swap_guard = rt
        .try_admit_admin_swap()
        .map_err(|msg| admin_error(StatusCode::SERVICE_UNAVAILABLE, "router_shutting_down", msg))?;
    // Detach swap lifetime from the client HTTP connection so a peer disconnect mid-swap
    // cannot cancel the future and strand a half-fenced topology, while keeping the task
    // registered under the router-owned guard across lock waiting and shutdown drain.
    let swap = tokio::spawn(async move {
        let outcome = run_admin_cutover_task(&rt, req).await;
        record_swap_outcome(swap_guard, &outcome);
        outcome
    })
    .await
    .map_err(|err| {
        admin_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "swap_task_failed",
            err.to_string(),
        )
    })??;

    Ok((
        StatusCode::OK,
        Json(CutoverResp {
            cutover: true,
            previous_primary: swap.previous_primary,
            new_primary: swap.new_primary,
            new_shadow: swap.previous_primary,
            reverse_shadow_enabled: true,
            primary_role_epoch: swap.new_primary_epoch,
            shadow_role_epoch: swap.new_shadow_epoch,
            parity_verified: swap.parity_verified,
            parity_mode: swap.parity_mode,
            verified_namespaces: swap.verified_namespaces,
        }),
    )
        .into_response())
}

async fn run_admin_cutover_task(
    rt: &RouterRuntime,
    req: CutoverReq,
) -> Result<FencedSwapOutcome, AdminError> {
    let _guard = rt.cutover_lock().lock().await;
    if rt.is_swap_admission_closing() {
        return Err(admin_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "router_shutting_down",
            "cutover aborted before fencing: router is shutting down".to_owned(),
        ));
    }
    check_from_primary(rt, req.from_primary)?;
    if rt.is_parity_dirty() {
        return Err(admin_error(
            StatusCode::CONFLICT,
            "parity_dirty",
            "cutover blocked: parity_dirty is true; run POST /admin/catchup and verify parity first"
                .to_owned(),
        ));
    }

    let explicit = collect_namespaces(req.namespaces, req.namespace);
    check_verification_scope(rt, req.scope, &explicit)?;
    let namespaces = rt
        .discover_namespaces(&explicit, &BTreeSet::new())
        .await
        .map_err(|err| {
            admin_error(
                StatusCode::CONFLICT,
                "scope_unverifiable",
                format!("cutover blocked: failed to enumerate primary namespaces ({err})"),
            )
        })?;
    if namespaces.is_empty() {
        return Err(admin_error(
            StatusCode::BAD_REQUEST,
            "invalid_argument",
            "cutover requires at least one declared or discovered namespace for parity verification"
                .to_owned(),
        ));
    }

    // Do NOT run an unfenced `verify_parity` while the outgoing Primary is still `Active`: under
    // live concurrent writes two unsynchronised snapshots across A and B will legitimately differ,
    // which would spuriously mark `parity_dirty = true` and deadlock cutover. `execute_fenced_slot_swap`
    // fences the outgoing Primary first, drains tail deltas, verifies quiescent parity digests,
    // and compensates back to Active on any genuine mismatch.
    execute_fenced_slot_swap(rt, &namespaces, req.mode).await
}

async fn handle_admin_rollback(
    State(state): State<AdminState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, AdminError> {
    authorize_admin(&state.runtime, &headers)?;
    let req: RollbackReq = parse_optional_json(&body)?;
    let rt = Arc::clone(&state.runtime);
    let swap_guard = rt
        .try_admit_admin_swap()
        .map_err(|msg| admin_error(StatusCode::SERVICE_UNAVAILABLE, "router_shutting_down", msg))?;
    let swap = tokio::spawn(async move {
        let outcome = run_admin_rollback_task(&rt, req).await;
        record_swap_outcome(swap_guard, &outcome);
        outcome
    })
    .await
    .map_err(|err| {
        admin_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "swap_task_failed",
            err.to_string(),
        )
    })??;

    Ok((
        StatusCode::OK,
        Json(RollbackResp {
            rolled_back: true,
            previous_primary: swap.previous_primary,
            new_primary: swap.new_primary,
            new_shadow: swap.previous_primary,
            reverse_shadow_enabled: true,
            primary_role_epoch: swap.new_primary_epoch,
            shadow_role_epoch: swap.new_shadow_epoch,
            parity_verified: swap.parity_verified,
            parity_mode: swap.parity_mode,
            verified_namespaces: swap.verified_namespaces,
        }),
    )
        .into_response())
}

async fn run_admin_rollback_task(
    rt: &RouterRuntime,
    req: RollbackReq,
) -> Result<FencedSwapOutcome, AdminError> {
    let _guard = rt.cutover_lock().lock().await;
    if rt.is_swap_admission_closing() {
        return Err(admin_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "router_shutting_down",
            "rollback aborted before fencing: router is shutting down".to_owned(),
        ));
    }
    check_from_primary(rt, req.from_primary)?;
    if rt.is_parity_dirty() {
        return Err(admin_error(
            StatusCode::CONFLICT,
            "parity_dirty",
            "rollback blocked: reverse-shadow parity_dirty is true; run POST /admin/catchup first"
                .to_owned(),
        ));
    }

    let explicit = collect_namespaces(req.namespaces, req.namespace);
    check_verification_scope(rt, req.scope, &explicit)?;
    let namespaces = rt
        .discover_namespaces(&explicit, &BTreeSet::new())
        .await
        .map_err(|err| {
            admin_error(
                StatusCode::CONFLICT,
                "scope_unverifiable",
                format!("rollback blocked: failed to enumerate primary namespaces ({err})"),
            )
        })?;
    if namespaces.is_empty() {
        return Err(admin_error(
            StatusCode::BAD_REQUEST,
            "invalid_argument",
            "rollback requires at least one declared or discovered namespace for parity verification"
                .to_owned(),
        ));
    }

    execute_fenced_slot_swap(rt, &namespaces, req.mode).await
}

fn record_swap_outcome(guard: AdminSwapGuard, outcome: &Result<FencedSwapOutcome, AdminError>) {
    match outcome {
        Ok(_) => guard.finish_success(),
        Err(err) if err.is_unresolved_fencing() => {
            guard.finish_unresolved_fencing(format!("{}: {}", err.code, err.message));
        }
        Err(_) => guard.finish_clean(),
    }
}

fn check_from_primary(runtime: &RouterRuntime, expected: Option<SlotId>) -> Result<(), AdminError> {
    if let Some(from) = expected {
        let cur = runtime.primary_slot();
        if from != cur {
            return Err(AdminError {
                status: StatusCode::CONFLICT,
                code: "primary_mismatch",
                message: format!("swap from {from} requested but current primary is {cur}"),
                current_primary: Some(cur),
            });
        }
    }
    Ok(())
}

fn check_verification_scope(
    runtime: &RouterRuntime,
    scope: VerificationScope,
    explicit: &[String],
) -> Result<(), AdminError> {
    if scope == VerificationScope::DeclaredComplete && explicit.is_empty() {
        return Err(admin_error(
            StatusCode::BAD_REQUEST,
            "invalid_argument",
            "scope='declared_complete' requires a non-empty 'namespaces' list".to_owned(),
        ));
    }
    if runtime.topology_snapshot().touched_overflow && scope != VerificationScope::DeclaredComplete
    {
        return Err(admin_error(
            StatusCode::CONFLICT,
            "scope_unverifiable",
            "swap blocked: touched_namespaces overflowed its tracking cap; pass an explicit complete 'namespaces' list with scope='declared_complete'"
                .to_owned(),
        ));
    }
    Ok(())
}

struct FencedSwapOutcome {
    previous_primary: SlotId,
    new_primary: SlotId,
    new_primary_epoch: u64,
    new_shadow_epoch: u64,
    parity_verified: bool,
    parity_mode: ParityDigestMode,
    verified_namespaces: usize,
}

/// Shared fail-closed fenced role swap used by both cutover and rollback:
/// 1. Verify outgoing Primary is `Active` and Candidate is `Shadow`.
/// 2. CAS-fence outgoing Primary FIRST (`Active -> Shadow`).
/// 3. Drain tail deltas via `CF_LOG` catch-up, assert `cursor >= fenced_primary.latest_seq`,
///    and verify post-fence parity digests across all discovered/declared namespaces.
/// 4. CAS-promote Candidate (`Shadow -> Active`). On uncertain failure, probe Candidate
///    health FIRST to avoid dual-Active split-brain; compensate only if confirmed `Shadow`
///    and immediately update cached `role_epoch` so post-compensation writes never brick!
async fn execute_fenced_slot_swap(
    runtime: &RouterRuntime,
    namespaces: &[String],
    mode: ParityDigestMode,
) -> Result<FencedSwapOutcome, AdminError> {
    let timeout = runtime.primary_timeout();
    let old_primary = runtime.primary_slot();
    let candidate = old_primary.other();

    let (primary_health, candidate_health) =
        verify_swap_preconditions(runtime, old_primary, candidate, timeout).await?;

    // Hold incoming data-plane writes in the bounded CutoverHoldGate across pre-fence drain ->
    // fence -> tail drain -> promote -> topology swap so planned cutover completes with zero
    // client-side retries. The RAII guard guarantees release on success, compensation, or error.
    let _hold_guard = runtime.begin_cutover_hold();

    // Drain router-admitted writes that already passed the hold check before fencing the outgoing
    // primary. Bounded so a stalled relay cannot deadlock cutover; any write still overtaken by
    // the fence receives `role_fenced` and re-enters the hold gate to re-route onto the new primary.
    let hold_cfg = runtime.cutover_hold().config();
    if hold_cfg.enabled {
        let pre_fence_budget = Duration::from_millis((hold_cfg.timeout_ms / 10).clamp(
            PRE_FENCE_DISPATCH_DRAIN_MIN_MS,
            PRE_FENCE_DISPATCH_DRAIN_MAX_MS,
        ));
        let _ = runtime
            .wait_in_flight_dispatches_drain(pre_fence_budget)
            .await;
    }

    let fenced_old = fence_outgoing_primary(
        runtime,
        old_primary,
        primary_health.role_epoch,
        candidate_health.role_epoch,
        timeout,
    )
    .await?;

    let post_fence_ctx = PostFenceContext {
        runtime,
        old_primary,
        fenced_old_epoch: fenced_old.role_epoch,
        candidate_epoch: candidate_health.role_epoch,
        timeout,
    };

    let verified_namespaces =
        drain_and_verify_post_fence_parity(&post_fence_ctx, namespaces, mode).await?;

    // Capture the candidate's quiescent sequence right after verified parity and BEFORE promotion
    // so the subsequent reverse swap knows the exact floor already matched on both slots.
    let pre_promote_candidate_seq = runtime
        .slot_health(candidate, timeout)
        .await
        .map(|h| h.latest_seq)
        .unwrap_or(candidate_health.latest_seq);

    let promoted = promote_candidate_slot(&post_fence_ctx, candidate).await?;

    let new_primary_seq = runtime
        .slot_health(candidate, timeout)
        .await
        .map(|h| h.latest_seq)
        .unwrap_or(pre_promote_candidate_seq);

    runtime.commit_topology_swap(
        candidate,
        promoted.role_epoch,
        fenced_old.role_epoch,
        new_primary_seq,
        pre_promote_candidate_seq,
        true,
    );

    Ok(FencedSwapOutcome {
        previous_primary: old_primary,
        new_primary: candidate,
        new_primary_epoch: promoted.role_epoch,
        new_shadow_epoch: fenced_old.role_epoch,
        parity_verified: verified_namespaces > 0,
        parity_mode: mode,
        verified_namespaces,
    })
}

async fn verify_swap_preconditions(
    runtime: &RouterRuntime,
    old_primary: SlotId,
    candidate: SlotId,
    timeout: Duration,
) -> Result<(crate::types::HealthStatus, crate::types::HealthStatus), AdminError> {
    let primary_health = runtime
        .slot_health(old_primary, timeout)
        .await
        .map_err(map_membus_error)?;
    let candidate_health = runtime
        .slot_health(candidate, timeout)
        .await
        .map_err(map_membus_error)?;
    if primary_health.slot_role != SlotRole::Active {
        return Err(admin_error(
            StatusCode::CONFLICT,
            "unexpected_slot_role",
            format!(
                "outgoing primary {old_primary} is in role '{}' (expected 'active')",
                primary_health.slot_role.as_str()
            ),
        ));
    }
    if candidate_health.slot_role != SlotRole::Shadow {
        return Err(admin_error(
            StatusCode::CONFLICT,
            "unexpected_slot_role",
            format!(
                "candidate {candidate} is in role '{}' (expected 'shadow')",
                candidate_health.slot_role.as_str()
            ),
        ));
    }
    Ok((primary_health, candidate_health))
}

// Keep the original CAS tuple and share one timeout across attempts and sleeps.
async fn transition_with_retry(
    runtime: &RouterRuntime,
    slot: SlotId,
    from: SlotRole,
    epoch: u64,
    to: SlotRole,
    timeout: Duration,
) -> Result<crate::types::SlotRoleState, MembusError> {
    let started = tokio::time::Instant::now();
    let mut remaining = timeout;
    let mut retries = 2;
    loop {
        let result = runtime
            .transition_slot_role(slot, from, epoch, to, remaining)
            .await;
        let Err(MembusError::Busy { retry_after_ms, .. }) = &result else {
            return result;
        };
        let delay = Duration::from_millis(u64::from(*retry_after_ms).max(1));
        if retries == 0 || delay >= timeout.saturating_sub(started.elapsed()) {
            return result;
        }
        retries -= 1;
        tokio::time::sleep(delay).await;
        remaining = timeout.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            return result;
        }
    }
}

async fn fence_outgoing_primary(
    runtime: &RouterRuntime,
    old_primary: SlotId,
    primary_epoch: u64,
    candidate_epoch: u64,
    timeout: Duration,
) -> Result<crate::types::SlotRoleState, AdminError> {
    match transition_with_retry(
        runtime,
        old_primary,
        SlotRole::Active,
        primary_epoch,
        SlotRole::Shadow,
        timeout,
    )
    .await
    {
        Ok(st) => Ok(st),
        Err(fence_err) => match runtime.slot_health(old_primary, timeout).await {
            Ok(h) if h.slot_role == SlotRole::Shadow => {
                runtime.update_role_epochs(h.role_epoch, candidate_epoch);
                Ok(crate::types::SlotRoleState {
                    role: SlotRole::Shadow,
                    role_epoch: h.role_epoch,
                })
            }
            Ok(h) if h.slot_role == SlotRole::Active => {
                runtime.update_role_epochs(h.role_epoch, candidate_epoch);
                Err(map_membus_error(fence_err))
            }
            Ok(other) => {
                runtime.mark_parity_dirty();
                runtime.update_role_epochs(other.role_epoch, candidate_epoch);
                Err(admin_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "fence_uncertain_degraded",
                    format!(
                        "outgoing primary {old_primary} fence failed ({fence_err}) and reported unexpected role '{}'",
                        other.slot_role.as_str()
                    ),
                ))
            }
            Err(probe_err) => {
                runtime.mark_parity_dirty();
                Err(admin_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "fence_uncertain_degraded",
                    format!(
                        "outgoing primary {old_primary} fence failed ({fence_err}) and health probe failed ({probe_err})"
                    ),
                ))
            }
        },
    }
}

struct PostFenceContext<'a> {
    runtime: &'a RouterRuntime,
    old_primary: SlotId,
    fenced_old_epoch: u64,
    candidate_epoch: u64,
    timeout: Duration,
}

async fn drain_fenced_primary(ctx: &PostFenceContext<'_>) -> Result<(), AdminError> {
    // Allow any write that passed the outgoing primary's role check microseconds before fencing
    // to finish committing to `CF_LOG`, and let already-queued shadow deliveries finish draining.
    let in_flight_deadline =
        tokio::time::Instant::now() + Duration::from_millis(POST_FENCE_IN_FLIGHT_DRAIN_MS);
    while tokio::time::Instant::now() < in_flight_deadline {
        match ctx.runtime.slot_health(ctx.old_primary, ctx.timeout).await {
            Ok(h) if h.in_flight_ops == 0 => break,
            Ok(_) => tokio::time::sleep(Duration::from_millis(5)).await,
            Err(_) => break,
        }
    }
    // The role fence stops new primary commits. Waiting for an empty queue before
    // fencing can time out even when shadow delivery keeps making progress.
    let drain_budget = ctx.runtime.shadow_timeout();
    if !ctx.runtime.wait_shadow_queue_drain(drain_budget).await {
        let depth = ctx.runtime.shadow_queue_depth();
        let err = admin_error(
            StatusCode::CONFLICT,
            "shadow_queue_not_empty",
            format!("swap blocked: shadow queue did not drain after fencing (depth {depth})"),
        );
        return Err(compensate_restore_primary(ctx, err).await);
    }

    Ok(())
}

async fn replay_fenced_tail(ctx: &PostFenceContext<'_>) -> Result<BTreeSet<String>, AdminError> {
    let topo = ctx.runtime.topology_snapshot();
    let rewound = topo
        .catchup_start_seq()
        .saturating_sub(POST_FENCE_REWIND_WINDOW);
    let start_seq = if topo.min_failed_seq.is_none() {
        rewound.max(topo.swap_parity_floor_seq)
    } else {
        rewound
    };
    let replay = match ctx
        .runtime
        .replay_updates_until_caught_up(
            ctx.old_primary,
            ctx.candidate_epoch,
            start_seq,
            ctx.timeout,
        )
        .await
    {
        Ok(res) => res,
        Err(err) => {
            ctx.runtime.mark_parity_dirty();
            return Err(compensate_restore_primary(ctx, map_membus_error(err)).await);
        }
    };

    if replay.saw_standalone_search {
        ctx.runtime.mark_parity_dirty();
        let err = admin_error(
            StatusCode::CONFLICT,
            "unreplicated_search_ops",
            "swap aborted after fencing: standalone search_ops require manual sync".to_owned(),
        );
        return Err(compensate_restore_primary(ctx, err).await);
    }

    let fenced_health = match ctx.runtime.slot_health(ctx.old_primary, ctx.timeout).await {
        Ok(h) => h,
        Err(err) => {
            ctx.runtime.mark_parity_dirty();
            return Err(compensate_restore_primary(ctx, map_membus_error(err)).await);
        }
    };
    let cursor = replay.cursor;
    if cursor < fenced_health.latest_seq {
        ctx.runtime.mark_parity_dirty();
        let err = admin_error(
            StatusCode::CONFLICT,
            "catchup_incomplete",
            format!(
                "swap aborted after fencing: tail catchup reached seq {cursor} < fenced primary latest_seq {}",
                fenced_health.latest_seq
            ),
        );
        return Err(compensate_restore_primary(ctx, err).await);
    }

    Ok(replay.touched_namespaces)
}

async fn drain_and_verify_post_fence_parity(
    ctx: &PostFenceContext<'_>,
    namespaces: &[String],
    mode: ParityDigestMode,
) -> Result<usize, AdminError> {
    drain_fenced_primary(ctx).await?;
    let touched_tail = replay_fenced_tail(ctx).await?;
    let all_namespaces = match ctx
        .runtime
        .discover_namespaces(namespaces, &touched_tail)
        .await
    {
        Ok(list) => list,
        Err(err) => {
            return Err(compensate_restore_primary(ctx, map_membus_error(err)).await);
        }
    };

    // Replicate `CF_LEASE` state after fencing so active leases and monotonic generations
    // transfer cleanly to the candidate before promotion.
    if let Err(err) = ctx
        .runtime
        .sync_leases(ctx.old_primary, ctx.candidate_epoch, ctx.timeout)
        .await
    {
        ctx.runtime.mark_parity_dirty();
        return Err(compensate_restore_primary(ctx, map_membus_error(err)).await);
    }

    // Replicate `CF_META` catalog descriptors & migration state before parity verification.
    if let Err(err) = ctx
        .runtime
        .sync_catalog(
            ctx.old_primary,
            &all_namespaces,
            ctx.candidate_epoch,
            ctx.timeout,
        )
        .await
    {
        ctx.runtime.mark_parity_dirty();
        return Err(compensate_restore_primary(ctx, map_membus_error(err)).await);
    }

    // `CF_LOG` replay carries records only. Copy CAS blobs (artifact chunks) the candidate
    // lacks before verifying, so promotion never strands records that name missing chunks.
    if let Err(err) = ctx
        .runtime
        .sync_cas_blobs(&all_namespaces, ctx.timeout)
        .await
    {
        ctx.runtime.mark_cas_dirty();
        return Err(compensate_restore_primary(ctx, map_membus_error(err)).await);
    }

    match ctx.runtime.verify_parity(&all_namespaces, mode, None).await {
        Ok(report) if report.matched => Ok(report.namespaces.len()),
        Ok(report) => {
            ctx.runtime.mark_parity_dirty();
            let failed: Vec<String> = report
                .namespaces
                .iter()
                .filter(|n| !n.matched)
                .map(|n| match &n.cas {
                    Some(cas) if !cas.matched => format!(
                        "{} (cas {:?}, {} missing on candidate)",
                        n.namespace, cas.status, cas.missing_on_shadow
                    ),
                    _ => format!("{} (kv digest)", n.namespace),
                })
                .collect();
            let err = admin_error(
                StatusCode::CONFLICT,
                "parity_mismatch",
                format!(
                    "swap aborted after fencing: post-fence parity mismatch in {}; restored outgoing primary",
                    failed.join(", ")
                ),
            );
            Err(compensate_restore_primary(ctx, err).await)
        }
        Err(err) => {
            ctx.runtime.mark_parity_dirty();
            Err(compensate_restore_primary(ctx, map_membus_error(err)).await)
        }
    }
}

async fn promote_candidate_slot(
    ctx: &PostFenceContext<'_>,
    candidate: SlotId,
) -> Result<crate::types::SlotRoleState, AdminError> {
    match transition_with_retry(
        ctx.runtime,
        candidate,
        SlotRole::Shadow,
        ctx.candidate_epoch,
        SlotRole::Active,
        ctx.timeout,
    )
    .await
    {
        Ok(st) => Ok(st),
        Err(promo_err) => match ctx.runtime.slot_health(candidate, ctx.timeout).await {
            Ok(h) if h.slot_role == SlotRole::Active => Ok(crate::types::SlotRoleState {
                role: SlotRole::Active,
                role_epoch: h.role_epoch,
            }),
            Ok(h) if h.slot_role == SlotRole::Shadow => {
                let comp_ctx = PostFenceContext {
                    runtime: ctx.runtime,
                    old_primary: ctx.old_primary,
                    fenced_old_epoch: ctx.fenced_old_epoch,
                    candidate_epoch: h.role_epoch,
                    timeout: ctx.timeout,
                };
                Err(compensate_restore_primary(&comp_ctx, map_membus_error(promo_err)).await)
            }
            Ok(other) => {
                ctx.runtime.mark_parity_dirty();
                ctx.runtime
                    .update_role_epochs(ctx.fenced_old_epoch, other.role_epoch);
                Err(admin_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "ambiguous_promotion_degraded",
                    format!(
                        "candidate {candidate} promotion failed ({promo_err}) and reported unexpected role '{}'; refusing to re-promote {} to prevent split-brain",
                        other.slot_role.as_str(),
                        ctx.old_primary
                    ),
                ))
            }
            Err(probe_err) => {
                ctx.runtime.mark_parity_dirty();
                ctx.runtime
                    .update_role_epochs(ctx.fenced_old_epoch, ctx.candidate_epoch);
                Err(admin_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "ambiguous_promotion_degraded",
                    format!(
                        "candidate {candidate} promotion failed ({promo_err}) and health probe failed ({probe_err}); refusing to re-promote {} to prevent dual-Active split-brain",
                        ctx.old_primary
                    ),
                ))
            }
        },
    }
}

/// Compensate by restoring the fenced Primary (`Shadow -> Active`) and immediately updating
/// cached role epochs so subsequent client writes succeed without stale `X-Membus-Role-Epoch`.
/// If compensation itself fails, returns `503 double_fenced_degraded` explicitly.
async fn compensate_restore_primary(
    ctx: &PostFenceContext<'_>,
    original_err: AdminError,
) -> AdminError {
    match transition_with_retry(
        ctx.runtime,
        ctx.old_primary,
        SlotRole::Shadow,
        ctx.fenced_old_epoch,
        SlotRole::Active,
        ctx.timeout,
    )
    .await
    {
        Ok(restored) => {
            ctx.runtime
                .update_role_epochs(restored.role_epoch, ctx.candidate_epoch);
            original_err
        }
        Err(comp_err) => match ctx.runtime.slot_health(ctx.old_primary, ctx.timeout).await {
            Ok(h) if h.slot_role == SlotRole::Active => {
                ctx.runtime
                    .update_role_epochs(h.role_epoch, ctx.candidate_epoch);
                original_err
            }
            Ok(h) => {
                ctx.runtime.mark_parity_dirty();
                ctx.runtime
                    .update_role_epochs(h.role_epoch, ctx.candidate_epoch);
                admin_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "double_fenced_degraded",
                    format!(
                        "swap failed ({}) AND primary restoration failed ({comp_err}): primary is '{}', candidate is 'shadow'; manual operator recovery required",
                        original_err.message,
                        h.slot_role.as_str()
                    ),
                )
            }
            Err(probe_err) => {
                ctx.runtime.mark_parity_dirty();
                ctx.runtime
                    .update_role_epochs(ctx.fenced_old_epoch, ctx.candidate_epoch);
                admin_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "double_fenced_degraded",
                    format!(
                        "swap failed ({}) AND primary restoration failed ({comp_err}; health probe: {probe_err}): BOTH slots may be fenced in Shadow; manual operator recovery required",
                        original_err.message
                    ),
                )
            }
        },
    }
}

fn authorize_admin(runtime: &RouterRuntime, headers: &HeaderMap) -> Result<(), AdminError> {
    let Some(expected) = runtime.admin_token() else {
        return Ok(());
    };
    let supplied = extract_bearer_token(headers).ok_or_else(|| {
        admin_error(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "missing admin bearer token".to_owned(),
        )
    })?;
    let supplied_hash: [u8; 32] = Sha256::digest(supplied.as_bytes()).into();
    let expected_hash: [u8; 32] = Sha256::digest(expected.as_bytes()).into();
    if bool::from(supplied_hash.ct_eq(&expected_hash)) {
        Ok(())
    } else {
        Err(admin_error(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "invalid admin bearer token".to_owned(),
        ))
    }
}

fn extract_bearer_token(headers: &HeaderMap) -> Option<&str> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = raw.split_once(' ')?;
    if scheme.eq_ignore_ascii_case("bearer") {
        let trimmed = token.trim();
        if !trimmed.is_empty() {
            return Some(trimmed);
        }
    }
    None
}

fn parse_optional_json<T: Default + for<'de> Deserialize<'de>>(
    body: &[u8],
) -> Result<T, AdminError> {
    if body.is_empty() {
        return Ok(T::default());
    }
    serde_json::from_slice(body).map_err(|err| {
        admin_error(
            StatusCode::BAD_REQUEST,
            "invalid_argument",
            format!("invalid JSON request body: {err}"),
        )
    })
}

fn collect_namespaces(mut list: Vec<String>, single: Option<String>) -> Vec<String> {
    if let Some(ns) = single {
        if !ns.trim().is_empty() && !list.contains(&ns) {
            list.push(ns);
        }
    }
    list.retain(|s| !s.trim().is_empty());
    list
}

fn map_membus_error(err: MembusError) -> AdminError {
    match err {
        MembusError::InvalidArgument(msg) => {
            admin_error(StatusCode::BAD_REQUEST, "invalid_argument", msg)
        }
        MembusError::Unauthorized(msg) => {
            admin_error(StatusCode::UNAUTHORIZED, "unauthorized", msg)
        }
        MembusError::Gap {
            earliest_available_seq,
            current_epoch,
        } => admin_error(
            StatusCode::CONFLICT,
            "log_gap",
            format!(
                "primary CF_LOG trimmed past catch-up cursor (earliest_available_seq={earliest_available_seq}, epoch={current_epoch}); retry with from_seq >= {earliest_available_seq} and full_verify=true"
            ),
        ),
        MembusError::Conflict { .. } | MembusError::RoleFenced { .. } => {
            admin_error(StatusCode::CONFLICT, "conflict", err.to_string())
        }
        other => admin_error(StatusCode::BAD_GATEWAY, "upstream_error", other.to_string()),
    }
}

fn admin_error(status: StatusCode, code: &'static str, message: String) -> AdminError {
    AdminError {
        status,
        code,
        message,
        current_primary: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    #[tokio::test]
    async fn router_admin_exposes_healthz_readyz_and_prometheus_metrics() {
        let mut cfg = crate::router::config::RouterConfig::default();
        cfg.edge_gateway = true;
        cfg.shadow_enabled = false;
        let slot_a = Arc::new(
            crate::router::upstream::UpstreamClient::new(
                SlotId::SlotA,
                &cfg.slot_a,
                cfg.max_body_bytes,
            )
            .unwrap(),
        );
        let slot_b = Arc::new(
            crate::router::upstream::UpstreamClient::new(
                SlotId::SlotB,
                &cfg.slot_b,
                cfg.max_body_bytes,
            )
            .unwrap(),
        );
        let runtime = Arc::new(RouterRuntime::new(slot_a, slot_b, &cfg, None).unwrap());
        let coalescer = Arc::new(ReadCoalescer::new(true, 15));
        let shard_router = Arc::new(ShardRouter::new(&[], cfg.max_body_bytes).unwrap());
        let app = build_admin_router_with_telemetry(runtime, coalescer, shard_router);

        let health_resp = app
            .clone()
            .oneshot(Request::get("/healthz").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(health_resp.status(), StatusCode::OK);

        let ready_resp = app
            .clone()
            .oneshot(Request::get("/readyz").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(ready_resp.status(), StatusCode::OK);

        let metrics_resp = app
            .oneshot(Request::get("/metrics").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(metrics_resp.status(), StatusCode::OK);
        assert_eq!(
            metrics_resp
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("text/plain; version=0.0.4; charset=utf-8")
        );
        let bytes = metrics_resp.into_body().collect().await.unwrap().to_bytes();
        let text = std::str::from_utf8(&bytes).unwrap();
        for metric in [
            "membus_router_coalesce_hits_total",
            "membus_router_cutover_hold_waiting_ops",
            "membus_router_h2_lanes_configured{slot=\"slot-a\"} 8",
            "membus_router_shadow_queue_depth",
            "membus_router_shard_routes_configured",
            "membus_router_fan_in_max_in_flight",
            "membus_router_caller_auth_passthrough 1",
            "membus_router_reject_cross_shard_tx 1",
        ] {
            assert!(text.contains(metric), "missing metric {metric} in:\n{text}");
        }
    }

    #[tokio::test]
    async fn router_metrics_and_data_plane_enforce_latvor_env_config() {
        use crate::router::config::{parse_router_args_with_env, RouterCliCommand};
        use crate::router::proxy::build_data_router_full;
        use crate::router::shard_map::parse_shard_map_entries;

        let RouterCliCommand::Run(cfg) = parse_router_args_with_env(
            [
                "--edge-gateway",
                "--upstream-url",
                "http://127.0.0.1:18080",
                "--admin-listen",
                "127.0.0.1:18422",
            ],
            |k| match k {
                "LATVOR_H2_LANES" => Some("12".to_owned()),
                "LATVOR_COALESCE_WINDOW_MS" => Some("22".to_owned()),
                "LATVOR_CALLER_AUTH_PASSTHROUGH" => Some("false".to_owned()),
                "LATVOR_REJECT_CROSS_SHARD_TX" => Some("true".to_owned()),
                _ => None,
            },
        )
        .unwrap() else {
            panic!("expected Run");
        };

        let slot_a = Arc::new(
            crate::router::upstream::UpstreamClient::new_with_h2_lanes(
                SlotId::SlotA,
                &cfg.slot_a,
                cfg.max_body_bytes,
                cfg.h2_lanes,
            )
            .unwrap(),
        );
        let slot_b = Arc::new(
            crate::router::upstream::UpstreamClient::new_with_h2_lanes(
                SlotId::SlotB,
                &cfg.slot_b,
                cfg.max_body_bytes,
                cfg.h2_lanes,
            )
            .unwrap(),
        );
        let runtime = Arc::new(RouterRuntime::new(slot_a, slot_b, &cfg, None).unwrap());
        let coalescer = Arc::new(ReadCoalescer::new(cfg.coalesce_enabled, cfg.coalesce_window_ms));
        let shard_entries =
            parse_shard_map_entries("repo-=http://127.0.0.1:19101,task-=http://127.0.0.1:19102")
                .unwrap();
        let shard_router = Arc::new(
            ShardRouter::new_with_options(
                &shard_entries,
                cfg.max_body_bytes,
                cfg.h2_lanes,
                cfg.reject_cross_shard_tx,
            )
            .unwrap(),
        );

        let admin_app = build_admin_router_with_telemetry(
            Arc::clone(&runtime),
            Arc::clone(&coalescer),
            Arc::clone(&shard_router),
        );
        let metrics_resp = admin_app
            .oneshot(Request::get("/metrics").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(metrics_resp.status(), StatusCode::OK);
        let bytes = metrics_resp.into_body().collect().await.unwrap().to_bytes();
        let text = std::str::from_utf8(&bytes).unwrap();
        for metric in [
            "membus_router_h2_lanes_configured{slot=\"slot-a\"} 12",
            "membus_router_coalesce_window_ms 22",
            "membus_router_caller_auth_passthrough 0",
            "membus_router_reject_cross_shard_tx 1",
        ] {
            assert!(text.contains(metric), "missing metric {metric} in:\n{text}");
        }

        // Cross-shard /v2/tx is rejected fail-closed with 400 cross_shard_tx_unsupported.
        let data_app = build_data_router_full(
            runtime,
            cfg.max_body_bytes,
            None,
            coalescer,
            shard_router,
        );
        let cross_tx = r#"{"guards":[],"mutations":[{"mutation":{"namespace":"repo-a","key":[1],"op":{"Put":{"value":[1]}}}},{"mutation":{"namespace":"task-b","key":[2],"op":{"Put":{"value":[2]}}}}]}"#;
        let tx_resp = data_app
            .oneshot(
                Request::post("/v2/tx")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(cross_tx))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(tx_resp.status(), StatusCode::BAD_REQUEST);
        let tx_body = tx_resp.into_body().collect().await.unwrap().to_bytes();
        let tx_text = std::str::from_utf8(&tx_body).unwrap();
        assert!(
            tx_text.contains("cross_shard_tx_unsupported"),
            "unexpected body: {tx_text}"
        );
    }

    #[tokio::test]
    async fn caller_auth_passthrough_controls_authorization_header_forwarding() {
        use crate::router::proxy::build_data_router_full;
        use axum::routing::get;

        let echo_app = Router::new().route(
            "/v2/kv/ns/k",
            get(|headers: HeaderMap| async move {
                headers
                    .get(header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("none")
                    .to_owned()
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, echo_app).await;
        });

        for (passthrough, expected) in [(true, "Bearer caller-secret"), (false, "none")] {
            let mut cfg = crate::router::config::RouterConfig::default();
            cfg.edge_gateway = true;
            cfg.shadow_enabled = false;
            cfg.slot_a.url = format!("http://{addr}");
            cfg.caller_auth_passthrough = passthrough;
            let slot_a = Arc::new(
                crate::router::upstream::UpstreamClient::new_with_h2_lanes(
                    SlotId::SlotA,
                    &cfg.slot_a,
                    cfg.max_body_bytes,
                    cfg.h2_lanes,
                )
                .unwrap(),
            );
            let slot_b = Arc::new(
                crate::router::upstream::UpstreamClient::new_with_h2_lanes(
                    SlotId::SlotB,
                    &cfg.slot_b,
                    cfg.max_body_bytes,
                    cfg.h2_lanes,
                )
                .unwrap(),
            );
            let runtime = Arc::new(RouterRuntime::new(slot_a, slot_b, &cfg, None).unwrap());
            let coalescer = Arc::new(ReadCoalescer::new(false, 0));
            let shard_router = Arc::new(
                ShardRouter::new_with_options(&[], cfg.max_body_bytes, cfg.h2_lanes, true).unwrap(),
            );
            let data_app =
                build_data_router_full(runtime, cfg.max_body_bytes, None, coalescer, shard_router);

            let resp = data_app
                .oneshot(
                    Request::get("/v2/kv/ns/k")
                        .header(header::AUTHORIZATION, "Bearer caller-secret")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let body = resp.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(std::str::from_utf8(&body).unwrap(), expected);
        }

        server.abort();
    }
}
