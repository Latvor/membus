use std::sync::Arc;

use axum::extract::{Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response as AxumResponse};
use axum::Json;
use serde::{Deserialize, Serialize};

use crate::mesh::{WireDeltaLogPage, WireLogDeltaEntry, WireReplicatedDelta};
use crate::transport::helpers::run_blocking_query;
use crate::transport::http::state::{
    authenticate_http, default_ack, extract_single_header, parse_role_epoch_header, HttpError,
    HttpState, HEADER_ECHO_LOOP, HEADER_ROUTE_ORIGIN, HEADER_SEARCH_SYNC,
};
use crate::transport::write_coord::{
    coordinated_apply_replicated_delta, CoordinatedReplicatedApply,
};
use crate::types::{
    Ack, DeltaLogPage, MembusError, ReplicatedApplyResult, ReplicatedDelta, SearchSyncStatus,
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
    state.ctx.auth.authorize_admin(principal.as_ref(), None)?;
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
            for entry in raw.entries {
                let seq = entry.seq;
                let wire_entry = WireLogDeltaEntry::from(entry);
                let entry_bytes = serde_json::to_vec(&wire_entry)
                    .map(|v| v.len())
                    .map_err(|err| MembusError::Protocol(format!("wire updates encode failed: {err}")))?;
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
        for entry in raw.entries {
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
