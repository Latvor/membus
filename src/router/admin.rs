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

use crate::router::shadow_queue::{AdminSwapGuard, RouterRuntime, VerificationScope};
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
    let routes = Router::new()
        .route("/admin/health", get(handle_admin_health))
        .route("/admin/status", get(handle_admin_status));
    let routes = if runtime.single_node {
        routes
            .route("/admin/pause", post(handle_pause))
            .route("/admin/resume", post(handle_resume))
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
        })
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
