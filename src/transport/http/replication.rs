use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response as AxumResponse};
use axum::Json;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::mesh::{WireDeltaLogPage, WireLogDeltaEntry, WireReplicatedDelta};
use crate::storage::StorageEngine;
use crate::transport::helpers::run_blocking_query;
use crate::transport::http::state::{
    authenticate_http, default_ack, extract_single_header, parse_role_epoch_header, HttpError,
    HttpState, HEADER_ECHO_LOOP, HEADER_ROUTE_ORIGIN, HEADER_SEARCH_SYNC,
};
use crate::transport::write_coord::{
    coordinated_apply_replicated_delta, CoordinatedReplicatedApply,
};
use crate::types::{
    Ack, DeltaLogPage, LogDeltaEntry, MembusError, MutationOp, ReplicatedApplyResult,
    ReplicatedDelta, ReplicationStamp, SearchSyncStatus,
};

use super::request_fields::RequestFields;

#[derive(Serialize)]
struct HttpReplicationApplyResp {
    #[serde(flatten)]
    result: ReplicatedApplyResult,
    echo_rejected: bool,
    search_sync: SearchSyncStatus,
}

fn coordinated_replicated_apply_response(res: CoordinatedReplicatedApply) -> AxumResponse {
    let header_val = HeaderValue::from_static(res.search_sync.as_str());
    let echo_rejected = res.echo_rejected;
    let body = HttpReplicationApplyResp {
        result: res.result,
        echo_rejected,
        search_sync: res.search_sync,
    };
    let mut resp = (StatusCode::OK, Json(body)).into_response();
    resp.headers_mut().insert(HEADER_SEARCH_SYNC, header_val);
    if echo_rejected {
        resp.headers_mut()
            .insert(HEADER_ECHO_LOOP, HeaderValue::from_static("rejected"));
    }
    resp
}

fn parse_route_origin_header(headers: &HeaderMap) -> Result<Option<String>, MembusError> {
    let Some(s) = extract_single_header(headers, &HEADER_ROUTE_ORIGIN, "X-Membus-Route-Origin")?
    else {
        return Ok(None);
    };
    validate_route_origin_value(s, "X-Membus-Route-Origin header")
}

fn validate_route_origin_value(raw: &str, label: &str) -> Result<Option<String>, MembusError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 128 || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(MembusError::InvalidArgument(format!("invalid {label}")));
    }
    Ok(Some(trimmed.to_owned()))
}

#[derive(Deserialize)]
pub(super) struct HttpReplicationApplyReq {
    #[serde(default)]
    delta: Option<ReplicatedDelta>,
    #[serde(default)]
    wire_delta: Option<WireReplicatedDelta>,
    #[serde(default = "default_ack")]
    ack: Ack,
    #[serde(default)]
    route_origin: Option<String>,
}

impl RequestFields for HttpReplicationApplyReq {}

pub(super) async fn handle_replication_apply(
    State(state): State<HttpState>,
    headers: HeaderMap,
    Json(req): Json<HttpReplicationApplyReq>,
) -> Result<AxumResponse, HttpError> {
    let principal = authenticate_http(&state, &headers)?;
    let delta = match (req.wire_delta, req.delta) {
        (Some(wire), None) => ReplicatedDelta::from(wire),
        (None, Some(legacy)) => legacy,
        (Some(_), Some(_)) => {
            return Err(HttpError(MembusError::InvalidArgument(
                "specify only one of 'wire_delta' or 'delta'".to_owned(),
            )));
        }
        (None, None) => {
            return Err(HttpError(MembusError::InvalidArgument(
                "missing required 'wire_delta' or 'delta' payload".to_owned(),
            )));
        }
    };
    state.ctx.auth.authorize_delta(principal.as_ref(), &delta)?;
    if let Some(idx) = &delta.indexes {
        state
            .ctx
            .auth
            .authorize_index_mutations(principal.as_ref(), &delta.namespace, idx)?;
    }
    if let Some(op) = &delta.search_op {
        state.ctx.auth.authorize_search_op(principal.as_ref(), op)?;
    }
    let role_epoch = parse_role_epoch_header(&headers)?;
    state.ctx.check_replicated_apply_allowed(role_epoch)?;
    let header_origin = parse_route_origin_header(&headers)?;
    let body_origin = match req.route_origin.as_deref() {
        Some(raw) => validate_route_origin_value(raw, "route_origin field")?,
        None => None,
    };
    let route_origin = match (header_origin, body_origin) {
        (Some(h), Some(b)) if h != b => {
            return Err(HttpError(MembusError::InvalidArgument(format!(
                "conflicting X-Membus-Route-Origin header '{h}' and body route_origin '{b}'"
            ))));
        }
        (Some(h), _) => Some(h),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };
    let ctx = state.ctx.clone();
    let storage = Arc::clone(&state.ctx.storage);
    let search = state.ctx.search.clone();
    let local_node_id = state.ctx.node_id().to_owned();
    let coord = tokio::task::spawn_blocking(move || {
        let _fence = ctx.acquire_replicated_apply_fence(role_epoch)?;
        coordinated_apply_replicated_delta(
            &storage,
            search.as_ref(),
            &local_node_id,
            route_origin.as_deref(),
            &delta,
            req.ack,
        )
    })
    .await
    .map_err(|e| MembusError::Storage(format!("replication_apply failed: {e}")))??;
    Ok(coordinated_replicated_apply_response(coord))
}

#[derive(Deserialize)]
pub(super) struct UpdatesQuery {
    since_seq: Option<u64>,
    limit: Option<usize>,
    encoding: Option<String>,
    max_bytes: Option<usize>,
}

const UPDATES_ENVELOPE_OVERHEAD: usize = 64;

fn annotate_historical_origin_stamps(
    storage: &dyn StorageEngine,
    local_node_id: &str,
    entry: &mut LogDeltaEntry,
) {
    let Some(hist_node_id) =
        storage.historical_origin_node_id_for_local_seq(entry.seq, local_node_id)
    else {
        return;
    };
    for m in &mut entry.mutations {
        if m.is_tier_swap || m.origin_stamp.is_some() {
            continue;
        }
        let value_sha256 = match &m.op {
            MutationOp::Put { value } => Sha256::digest(value).into(),
            MutationOp::Remove => [0u8; 32],
        };
        m.origin_stamp = Some(ReplicationStamp {
            timestamp_ms: entry.ts_ms,
            origin_node_id: hist_node_id.clone(),
            origin_seq: entry.seq,
            value_sha256,
        });
    }
}

pub(super) async fn handle_updates_scan(
    State(state): State<HttpState>,
    headers: HeaderMap,
    Query(q): Query<UpdatesQuery>,
) -> Result<AxumResponse, HttpError> {
    let principal = authenticate_http(&state, &headers)?;
    state.ctx.auth.authorize_admin(principal.as_ref(), None)?;
    if q.limit == Some(0) {
        return Err(HttpError(MembusError::InvalidArgument(
            "updates query limit must be greater than 0".to_owned(),
        )));
    }
    if q.max_bytes == Some(0) {
        return Err(HttpError(MembusError::InvalidArgument(
            "updates query max_bytes must be greater than 0".to_owned(),
        )));
    }
    let use_wire = match q.encoding.as_deref() {
        None | Some("legacy") => false,
        Some("wire") => true,
        Some(other) => {
            return Err(HttpError(MembusError::InvalidArgument(format!(
                "unsupported updates encoding '{other}' (expected 'legacy' or 'wire')"
            ))));
        }
    };
    let since_seq = q.since_seq.unwrap_or(0);
    let limit = q.limit.unwrap_or(256).min(1024);
    let max_body = state.ctx.config.max_frame_body;
    let explicit_budget = q.max_bytes.is_some();
    let byte_budget = match q.max_bytes {
        Some(req_max) => req_max.min(max_body),
        None if use_wire => max_body,
        None => (max_body / 4).max(4096),
    };
    let entry_budget = byte_budget.saturating_sub(UPDATES_ENVELOPE_OVERHEAD);
    let storage = Arc::clone(&state.ctx.storage);
    let local_node_id = state.ctx.node_id().to_owned();
    if use_wire {
        let page = run_blocking_query(state.ctx.config.query_timeout, "updates_scan", move || {
            let raw = storage.scan_deltas_after(since_seq, limit)?;
            if raw.entries.is_empty() {
                return Ok(WireDeltaLogPage {
                    entries: Vec::new(),
                    scanned_through_seq: raw.scanned_through_seq,
                });
            }
            let mut kept = Vec::with_capacity(raw.entries.len());
            let mut used_bytes = 0usize;
            let mut truncated = false;
            for mut entry in raw.entries {
                annotate_historical_origin_stamps(storage.as_ref(), &local_node_id, &mut entry);
                let seq = entry.seq;
                let wire_entry = WireLogDeltaEntry::from(entry);
                let entry_bytes =
                    serde_json::to_vec(&wire_entry)
                        .map(|v| v.len())
                        .map_err(|err| {
                            MembusError::Protocol(format!("wire updates encode failed: {err}"))
                        })?;
                let next_used = used_bytes
                    .saturating_add(entry_bytes)
                    .saturating_add(usize::from(!kept.is_empty()));
                if next_used > entry_budget {
                    if kept.is_empty() {
                        return Err(MembusError::SizeBudgetTooSmall {
                            budget: format!("updates_page(seq={seq})"),
                            required_bytes: u64::try_from(
                                entry_bytes.saturating_add(UPDATES_ENVELOPE_OVERHEAD),
                            )
                            .unwrap_or(u64::MAX),
                            max_bytes: u64::try_from(byte_budget).unwrap_or(u64::MAX),
                        });
                    }
                    truncated = true;
                    break;
                }
                used_bytes = next_used;
                kept.push(wire_entry);
            }
            let scanned_through_seq = if truncated {
                kept.last().map(|e| e.seq).unwrap_or(since_seq)
            } else {
                raw.scanned_through_seq
            };
            Ok(WireDeltaLogPage {
                entries: kept,
                scanned_through_seq,
            })
        })
        .await?;
        return Ok(Json(page).into_response());
    }

    let page = run_blocking_query(state.ctx.config.query_timeout, "updates_scan", move || {
        let raw = storage.scan_deltas_after(since_seq, limit)?;
        if raw.entries.is_empty() {
            return Ok(raw);
        }
        let mut kept = Vec::with_capacity(raw.entries.len());
        let mut used_bytes = 0usize;
        let mut truncated = false;
        for mut entry in raw.entries {
            annotate_historical_origin_stamps(storage.as_ref(), &local_node_id, &mut entry);
            let seq = entry.seq;
            let entry_bytes = serde_json::to_vec(&entry).map(|v| v.len()).unwrap_or(0);
            let next_used = used_bytes
                .saturating_add(entry_bytes)
                .saturating_add(usize::from(!kept.is_empty()));
            if next_used > entry_budget {
                if kept.is_empty() {
                    if explicit_budget {
                        return Err(MembusError::SizeBudgetTooSmall {
                            budget: format!("updates_page(seq={seq})"),
                            required_bytes: u64::try_from(
                                entry_bytes.saturating_add(UPDATES_ENVELOPE_OVERHEAD),
                            )
                            .unwrap_or(u64::MAX),
                            max_bytes: u64::try_from(byte_budget).unwrap_or(u64::MAX),
                        });
                    }
                } else {
                    truncated = true;
                    break;
                }
            }
            used_bytes = next_used;
            kept.push(entry);
        }
        let scanned_through_seq = if truncated {
            kept.last().map(|e| e.seq).unwrap_or(since_seq)
        } else {
            raw.scanned_through_seq
        };
        Ok(DeltaLogPage {
            entries: kept,
            scanned_through_seq,
        })
    })
    .await?;
    Ok(Json(page).into_response())
}

#[derive(Deserialize)]
pub(super) struct LeaseSnapshotQuery {
    after_b64: Option<String>,
    limit: Option<usize>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct ReplicatedLeaseItem {
    pub(crate) key_b64: String,
    pub(crate) record_b64: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct LeaseSnapshotPage {
    pub(crate) entries: Vec<ReplicatedLeaseItem>,
    pub(crate) next_after_b64: Option<String>,
}

#[derive(Deserialize)]
pub(super) struct HttpReplicatedLeasesReq {
    entries: Vec<ReplicatedLeaseItem>,
}

impl RequestFields for HttpReplicatedLeasesReq {}

#[derive(Serialize)]
struct HttpReplicatedLeasesResp {
    applied: usize,
    total: usize,
}

pub(super) async fn handle_replication_leases_snapshot(
    State(state): State<HttpState>,
    headers: HeaderMap,
    Query(q): Query<LeaseSnapshotQuery>,
) -> Result<AxumResponse, HttpError> {
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine as _;

    let principal = authenticate_http(&state, &headers)?;
    state.ctx.auth.authorize_admin(principal.as_ref(), None)?;
    let limit = q.limit.unwrap_or(256).clamp(1, 1024);
    let after_key = match q.after_b64.as_deref() {
        Some(raw) if !raw.is_empty() => Some(B64.decode(raw).map_err(|err| {
            MembusError::InvalidArgument(format!("invalid after_b64 cursor: {err}"))
        })?),
        _ => None,
    };
    let storage = Arc::clone(&state.ctx.storage);
    let page = run_blocking_query(
        state.ctx.config.query_timeout,
        "replication_leases_snapshot",
        move || {
            let rows = storage.lease_scan_after(after_key.as_deref(), limit + 1)?;
            let has_more = rows.len() > limit;
            let entries: Vec<ReplicatedLeaseItem> = rows
                .into_iter()
                .take(limit)
                .map(|(k, v)| ReplicatedLeaseItem {
                    key_b64: B64.encode(k),
                    record_b64: B64.encode(v),
                })
                .collect();
            let next_after_b64 = if has_more {
                entries.last().map(|e| e.key_b64.clone())
            } else {
                None
            };
            Ok(LeaseSnapshotPage {
                entries,
                next_after_b64,
            })
        },
    )
    .await?;
    Ok(Json(page).into_response())
}

pub(super) async fn handle_replication_leases_apply(
    State(state): State<HttpState>,
    headers: HeaderMap,
    Json(req): Json<HttpReplicatedLeasesReq>,
) -> Result<AxumResponse, HttpError> {
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine as _;

    let principal = authenticate_http(&state, &headers)?;
    if req.entries.len() > 1024 {
        return Err(HttpError(MembusError::InvalidArgument(
            "replicated lease batch exceeds 1024 entries".to_owned(),
        )));
    }
    let role_epoch = parse_role_epoch_header(&headers)?;
    let mut decoded = Vec::with_capacity(req.entries.len());
    for item in req.entries {
        let key = B64
            .decode(&item.key_b64)
            .map_err(|err| MembusError::InvalidArgument(format!("invalid lease key_b64: {err}")))?;
        let record = B64.decode(&item.record_b64).map_err(|err| {
            MembusError::InvalidArgument(format!("invalid lease record_b64: {err}"))
        })?;
        decoded.push((key, record));
    }
    let namespaces = decoded
        .iter()
        .map(|(key, _)| {
            crate::storage::codec::decode_kv_key(key)
                .map(|(ns, _)| ns)
                .map_err(|_| MembusError::InvalidArgument("invalid replicated lease key".into()))
        })
        .collect::<Result<Vec<_>, _>>()?;
    state
        .ctx
        .auth
        .authorize_replication(principal.as_ref(), namespaces.into_iter())?;
    state.ctx.check_replicated_apply_allowed(role_epoch)?;
    let total = decoded.len();
    let ctx = state.ctx.clone();
    let storage = Arc::clone(&state.ctx.storage);
    let applied = tokio::task::spawn_blocking(move || {
        let _fence = ctx.acquire_replicated_apply_fence(role_epoch)?;
        let mut count = 0usize;
        for (key, record) in &decoded {
            if storage.merge_replicated_lease(key, record)? {
                count += 1;
            }
        }
        Ok::<usize, MembusError>(count)
    })
    .await
    .map_err(|e| MembusError::Storage(format!("replication_leases_apply failed: {e}")))??;
    Ok((
        StatusCode::OK,
        Json(HttpReplicatedLeasesResp { applied, total }),
    )
        .into_response())
}

#[derive(Serialize)]
struct HttpReplicatedCatalogResp {
    installed: bool,
    namespace: String,
}

pub(super) async fn handle_replication_catalog_export(
    State(state): State<HttpState>,
    headers: HeaderMap,
    Path(ns): Path<String>,
) -> Result<AxumResponse, HttpError> {
    let principal = authenticate_http(&state, &headers)?;
    state
        .ctx
        .auth
        .authorize_replication(principal.as_ref(), std::iter::once(ns.as_str()))?;
    let catalog = Arc::clone(&state.ctx.catalog);
    let snap = run_blocking_query(
        state.ctx.config.query_timeout,
        "replication_catalog_export",
        move || catalog.export_namespace_snapshot(&ns),
    )
    .await?;
    Ok(Json(snap).into_response())
}

pub(super) async fn handle_replication_catalog_install(
    State(state): State<HttpState>,
    headers: HeaderMap,
    Path(ns): Path<String>,
    Json(snap): Json<crate::catalog::ReplicatedCatalogSnapshot>,
) -> Result<AxumResponse, HttpError> {
    let principal = authenticate_http(&state, &headers)?;
    state
        .ctx
        .auth
        .authorize_replication(principal.as_ref(), std::iter::once(ns.as_str()))?;
    if snap.namespace != ns {
        return Err(HttpError(MembusError::InvalidArgument(format!(
            "replicated catalog path namespace '{ns}' differs from body namespace '{}'",
            snap.namespace
        ))));
    }
    let role_epoch = parse_role_epoch_header(&headers)?;
    state.ctx.check_replicated_apply_allowed(role_epoch)?;
    let ctx = state.ctx.clone();
    let catalog = Arc::clone(&state.ctx.catalog);
    tokio::task::spawn_blocking(move || {
        let _fence = ctx.acquire_replicated_apply_fence(role_epoch)?;
        catalog.install_namespace_snapshot(&snap)
    })
    .await
    .map_err(|e| MembusError::Storage(format!("replication_catalog_install failed: {e}")))??;
    Ok((
        StatusCode::OK,
        Json(HttpReplicatedCatalogResp {
            installed: true,
            namespace: ns,
        }),
    )
        .into_response())
}

fn default_search_ops_ack() -> Ack {
    Ack::Fast
}

#[derive(Deserialize)]
pub(crate) struct HttpReplicatedSearchOpsReq {
    pub(crate) stamp: ReplicationStamp,
    pub(crate) ops: Vec<crate::types::SearchLogOp>,
    #[serde(default = "default_search_ops_ack")]
    pub(crate) ack: Ack,
}

#[derive(Serialize)]
struct HttpReplicatedSearchOpsResp {
    applied: bool,
    local_seq: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    outcome: Option<crate::types::ApplyOutcome>,
}

pub(super) async fn handle_replication_search_ops(
    State(state): State<HttpState>,
    headers: HeaderMap,
    Json(req): Json<HttpReplicatedSearchOpsReq>,
) -> Result<AxumResponse, HttpError> {
    let principal = authenticate_http(&state, &headers)?;
    state.ctx.auth.authorize_replication(
        principal.as_ref(),
        req.ops.iter().map(crate::types::SearchLogOp::namespace),
    )?;
    let role_epoch = parse_role_epoch_header(&headers)?;
    state.ctx.check_replicated_apply_allowed(role_epoch)?;
    let ctx = state.ctx.clone();
    let storage = Arc::clone(&state.ctx.storage);
    let search = state.ctx.search.clone();
    let res = tokio::task::spawn_blocking(move || {
        let _fence = ctx.acquire_replicated_apply_fence(role_epoch)?;
        let applied = storage.append_replicated_search_ops(&req.stamp, &req.ops, req.ack)?;
        if applied.applied {
            if let (Some(engine), Some(local_seq)) = (search.as_ref(), applied.local_seq) {
                let ep = storage.epoch();
                for (idx, op) in req.ops.iter().enumerate() {
                    let _ = engine.ingest_committed_op(local_seq, idx as u32, ep, op.clone());
                }
            }
        }
        Ok::<crate::types::ReplicatedApplyResult, MembusError>(applied)
    })
    .await
    .map_err(|e| MembusError::Storage(format!("replication_search_ops failed: {e}")))??;
    Ok((
        StatusCode::OK,
        Json(HttpReplicatedSearchOpsResp {
            applied: res.applied,
            local_seq: res.local_seq,
            outcome: res.outcome,
        }),
    )
        .into_response())
}
