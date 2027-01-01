use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::Json;
use serde::{Deserialize, Serialize};

use crate::auth::{AuthConfig, TokenBinding};
use crate::storage::compute_namespace_parity_digest_with_timeout;
use crate::transport::helpers::{resolve_checkpoint_path, run_blocking_query};
use crate::transport::http::state::{
    authenticate_http, decode_bytes_field, parse_role_epoch_header,
    try_acquire_http_control_permit, HttpError, HttpState,
};
use crate::transport::role_policy::DEFAULT_ROLE_DRAIN_TIMEOUT;
use crate::types::{
    AuthMode, HealthStatus, LogWatermark, MembusError, NamespaceParityDigest, ParityDigestMode,
    Permission, SlotRole, SlotRoleState,
};

use super::request_fields::RequestFields;

pub(super) async fn handle_health(
    State(state): State<HttpState>,
    headers: HeaderMap,
) -> Result<Json<HealthStatus>, HttpError> {
    if !state.ctx.config.public_health_probe {
        let principal = authenticate_http(&state, &headers)?;
        state.ctx.auth.require_authenticated(principal.as_ref())?;
    }
    Ok(Json(state.ctx.health_status()))
}

#[derive(Deserialize)]
pub(super) struct CheckpointReq {
    dest_dir: String,
}

impl RequestFields for CheckpointReq {}

#[derive(Serialize)]
pub(super) struct CheckpointResp {
    seq: u64,
}

pub(super) async fn handle_checkpoint(
    State(state): State<HttpState>,
    headers: HeaderMap,
    Json(req): Json<CheckpointReq>,
) -> Result<Json<CheckpointResp>, HttpError> {
    let principal = authenticate_http(&state, &headers)?;
    state.ctx.auth.authorize_admin(principal.as_ref(), None)?;
    let safe_dest =
        resolve_checkpoint_path(state.ctx.config.checkpoint_root.as_deref(), &req.dest_dir)?;
    let storage = Arc::clone(&state.ctx.storage);
    let ctx = state.ctx;
    let seq = tokio::task::spawn_blocking(move || {
        let _policy = ctx.auth.write_policy(ctx.auth_generation)?;
        storage.create_checkpoint(&safe_dest)
    })
    .await
    .map_err(|e| MembusError::Storage(format!("checkpoint task failed: {e}")))??;
    Ok(Json(CheckpointResp { seq }))
}

#[derive(Deserialize)]
pub(super) struct ColdCheckpointReq {
    name: String,
}

impl RequestFields for ColdCheckpointReq {}

pub(super) async fn handle_cold_checkpoint(
    State(state): State<HttpState>,
    headers: HeaderMap,
    Json(req): Json<ColdCheckpointReq>,
) -> Result<Json<CheckpointResp>, HttpError> {
    let principal = authenticate_http(&state, &headers)?;
    state.ctx.auth.authorize_admin(principal.as_ref(), None)?;
    let role_epoch = parse_role_epoch_header(&headers)?;
    state.ctx.check_client_write_allowed(role_epoch)?;
    let ctx = state.ctx.clone();
    let storage = Arc::clone(&ctx.storage);
    let search = ctx.search.clone();
    let seq = tokio::task::spawn_blocking(move || {
        // Run checkpoint copy, verification, and atomic publish outside the write fence
        // so concurrent role transitions are never stalled for the full backup duration.
        // Fence only the short backup:last_seq metadata update.
        Ok::<_, MembusError>(
            crate::backup::create_cold_backup_with_watermark_hook(
                storage.as_ref(),
                search.as_deref(),
                &req.name,
                |st, epoch, ckpt_seq| {
                    let _fence = ctx.acquire_client_write_fence(role_epoch)?;
                    crate::backup::update_backup_watermark(st, epoch, ckpt_seq)
                },
            )?
            .checkpoint_seq,
        )
    })
    .await
    .map_err(|e| MembusError::Storage(format!("cold checkpoint failed: {e}")))??;
    Ok(Json(CheckpointResp { seq }))
}

#[derive(Default, Deserialize)]
pub(super) struct HttpNamespaceDigestReq {
    #[serde(default)]
    mode: ParityDigestMode,
    prefix_utf8: Option<String>,
    prefix_b64: Option<String>,
}

impl RequestFields for HttpNamespaceDigestReq {}

pub(super) async fn handle_namespace_digest(
    State(state): State<HttpState>,
    headers: HeaderMap,
    Path(ns): Path<String>,
    body: Bytes,
) -> Result<Json<NamespaceParityDigest>, HttpError> {
    let principal = authenticate_http(&state, &headers)?;
    let req: HttpNamespaceDigestReq = if body.is_empty() {
        HttpNamespaceDigestReq::default()
    } else {
        serde_json::from_slice(&body).map_err(|err| {
            MembusError::InvalidArgument(format!("invalid digest request JSON: {err}"))
        })?
    };
    let key_prefix = decode_bytes_field(req.prefix_utf8, req.prefix_b64, "prefix")?;
    state
        .ctx
        .auth
        .authorize(principal.as_ref(), &ns, &key_prefix, Permission::Read)?;
    let storage = Arc::clone(&state.ctx.storage);
    let catalog = Arc::clone(&state.ctx.catalog);
    let node_id = state.ctx.node_id().to_owned();
    let mode = req.mode;
    let timeout = state.ctx.config.query_timeout;
    let digest = run_blocking_query(timeout, "namespace_digest", move || {
        compute_namespace_parity_digest_with_timeout(
            storage.as_ref(),
            catalog.as_ref(),
            &node_id,
            &ns,
            &key_prefix,
            mode,
            timeout,
        )
    })
    .await?;
    Ok(Json(digest))
}

#[derive(Deserialize)]
pub(super) struct AdminRoleTransitionReq {
    expected_role: SlotRole,
    expected_role_epoch: u64,
    new_role: SlotRole,
    #[serde(default)]
    drain_timeout_ms: Option<u64>,
}

impl RequestFields for AdminRoleTransitionReq {}

pub(super) async fn handle_admin_role_transition(
    State(state): State<HttpState>,
    headers: HeaderMap,
    Json(req): Json<AdminRoleTransitionReq>,
) -> Result<Json<SlotRoleState>, HttpError> {
    let drain_timeout = req
        .drain_timeout_ms
        .map(Duration::from_millis)
        .unwrap_or(DEFAULT_ROLE_DRAIN_TIMEOUT);
    let deadline = Instant::now() + drain_timeout;
    let principal = authenticate_http(&state, &headers)?;
    state.ctx.auth.authorize_admin(principal.as_ref(), None)?;
    let permit = try_acquire_http_control_permit(&state)?;
    let ctx = state.ctx.clone();
    let next = tokio::task::spawn_blocking(move || {
        // Disconnecting drops the HTTP future but cannot cancel a running transition.
        let _permit = permit;
        let _policy = ctx.auth.write_policy(ctx.auth_generation)?;
        ctx.transition_slot_role_until(
            req.expected_role,
            req.expected_role_epoch,
            req.new_role,
            deadline,
        )
    })
    .await
    .map_err(|e| MembusError::Storage(format!("transition_slot_role failed: {e}")))??;
    Ok(Json(next))
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum AdminAuthOp {
    Upsert { binding: TokenBinding },
    RevokeToken { token: String },
    RevokePrincipal { principal_id: String },
    Reload { config: AuthConfig },
}

#[derive(Deserialize)]
pub(super) struct AdminAuthReq {
    #[serde(default)]
    expected_generation: Option<u64>,
    op: AdminAuthOp,
}

impl RequestFields for AdminAuthReq {}

#[derive(Serialize)]
pub(super) struct AdminAuthResp {
    generation: u64,
    changed: usize,
}

pub(super) async fn handle_admin_auth(
    State(state): State<HttpState>,
    headers: HeaderMap,
    Json(req): Json<AdminAuthReq>,
) -> Result<Json<AdminAuthResp>, HttpError> {
    let principal = authenticate_http(&state, &headers)?;
    state.ctx.auth.authorize_admin(principal.as_ref(), None)?;
    let auth = state.ctx.auth;
    let admitted = state.ctx.auth_generation;
    if req.expected_generation.is_none()
        && (auth.mode() == AuthMode::SelectedWrites
            || matches!(&req.op, AdminAuthOp::Reload { config } if config.mode == AuthMode::SelectedWrites))
    {
        return Err(HttpError(MembusError::InvalidArgument(
            "expected_generation is required for SelectedWrites".into(),
        )));
    }
    // Bind admin authority to the generation that authenticated it. A caller
    // cannot preselect a later generation to carry old grants across a reload.
    auth.check_expected_generation(req.expected_generation)?;
    tokio::task::spawn_blocking(move || {
        let expected = Some(admitted);
        let (changed, generation) = match req.op {
            AdminAuthOp::Upsert { binding } => {
                let generation = auth.upsert_token_if_generation(expected, binding)?;
                (1, generation)
            }
            AdminAuthOp::RevokeToken { token } => {
                let (removed, generation) = auth.revoke_token_if_generation(expected, &token)?;
                (usize::from(removed), generation)
            }
            AdminAuthOp::RevokePrincipal { principal_id } => {
                auth.revoke_principal_if_generation(expected, &principal_id)?
            }
            AdminAuthOp::Reload { config } => {
                let tokens = config.tokens.len();
                let generation = auth.reload_if_generation(expected, config)?;
                (tokens, generation)
            }
        };
        Ok(Json(AdminAuthResp {
            generation,
            changed,
        }))
    })
    .await
    .map_err(|e| MembusError::Storage(format!("auth update failed: {e}")))?
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum AdminMaintenanceOp {
    /// Flush every column family (including quiet CFs) so obsolete WAL files can be retired.
    Flush,
    /// Flush and compact every column family to reclaim tombstones and disk space.
    Compact,
    /// Coordinate durable CF_LOG trim against active watermarks (`force: false` by default).
    TrimLog {
        keep_from_seq: u64,
        #[serde(default)]
        force: bool,
    },
    /// Inspect active consumer watermarks and current log horizon.
    Watermarks,
}

#[derive(Deserialize)]
pub(super) struct AdminMaintenanceReq {
    op: AdminMaintenanceOp,
}

impl RequestFields for AdminMaintenanceReq {}

#[derive(Serialize)]
pub(super) struct AdminMaintenanceResp {
    action: &'static str,
    latest_seq: u64,
    log_horizon_seq: u64,
    watermarks: Vec<LogWatermark>,
}

pub(super) async fn handle_admin_maintenance(
    State(state): State<HttpState>,
    headers: HeaderMap,
    Json(req): Json<AdminMaintenanceReq>,
) -> Result<Json<AdminMaintenanceResp>, HttpError> {
    let principal = authenticate_http(&state, &headers)?;
    state.ctx.auth.authorize_admin(principal.as_ref(), None)?;
    let permit = try_acquire_http_control_permit(&state)?;
    let ctx = state.ctx.clone();
    let storage = Arc::clone(&ctx.storage);
    let resp = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let _policy = ctx.auth.write_policy(ctx.auth_generation)?;
        let action = match req.op {
            AdminMaintenanceOp::Flush => {
                storage.flush_all()?;
                "flush"
            }
            AdminMaintenanceOp::Compact => {
                storage.compact_all()?;
                "compact"
            }
            AdminMaintenanceOp::TrimLog {
                keep_from_seq,
                force,
            } => {
                storage.safe_trim_log_before(keep_from_seq, force)?;
                "trim_log"
            }
            AdminMaintenanceOp::Watermarks => "watermarks",
        };
        Ok::<_, MembusError>(AdminMaintenanceResp {
            action,
            latest_seq: storage.latest_seq(),
            log_horizon_seq: storage.log_horizon_seq(),
            watermarks: storage.list_log_watermarks()?,
        })
    })
    .await
    .map_err(|e| MembusError::Storage(format!("maintenance task failed: {e}")))??;
    Ok(Json(resp))
}
