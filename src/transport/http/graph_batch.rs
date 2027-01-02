//! `POST /v2/index/graph/batch-neighbors`: cut-bound one-hop expansion of a frontier.
//!
//! The request names a frontier of node IDs. IDs the caller may not read are reported in
//! `denied_frontier` and never expanded; postings whose owning record the caller may not read
//! are redacted. Every logical edge is listed once with its `Out` and `In` views. The first
//! page retains an MVCC view; continuation cursors are bound to the request scope and that
//! retained view and fail with `410 cut_expired` once it is released or its retention lapses.

use std::sync::Arc;

use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response as AxumResponse};
use axum::Json;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::index::{BatchNeighborOptions, MAX_BATCH_FRONTIER};
use crate::storage::cluster::pins::CutPins;
use crate::storage::StorageEngine;
use crate::transport::helpers::run_blocking_query;
use crate::transport::http::state::{
    authenticate_http, decode_bytes_field, decode_opt_bytes_field, is_readable_graph_locator,
    HttpError, HttpState,
};
use crate::types::{
    BatchNeighborPage, GraphDirection, GroupId, LogicalEdge, MembusError, Permission,
    ShardPosition, TraversalView,
};

/// Group identifier reported for the local single-writer group.
const LOCAL_GROUP: GroupId = GroupId(0);
const DEFAULT_RETAIN_MS: u64 = 30_000;
const MAX_BATCH_BYTES: usize = 32 * 1024 * 1024;
const DIGEST_BYTES: usize = 32;
const POSITION_BYTES: usize = 4 + 8 + 8 + 8;
pub(super) const EDGES_BASE64_V1: &str = "edges-base64/1";
pub(super) const EDGES_UTF8_V1: &str = "edges-utf8/1";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum GraphEdgeProjection {
    Raw,
    EdgesBase64V1,
    EdgesUtf8V1,
}

impl GraphEdgeProjection {
    pub(super) fn wire_name(self) -> Option<&'static str> {
        match self {
            Self::Raw => None,
            Self::EdgesBase64V1 => Some(EDGES_BASE64_V1),
            Self::EdgesUtf8V1 => Some(EDGES_UTF8_V1),
        }
    }
}

#[derive(Default, Deserialize)]
pub(super) struct GraphProjectionQuery {
    pub(super) projection: Option<String>,
}

fn parse_projection_name(name: &str) -> Result<GraphEdgeProjection, MembusError> {
    match name {
        EDGES_BASE64_V1 => Ok(GraphEdgeProjection::EdgesBase64V1),
        EDGES_UTF8_V1 => Ok(GraphEdgeProjection::EdgesUtf8V1),
        _ => Err(MembusError::InvalidArgument(format!(
            "projection must be one of {EDGES_BASE64_V1}, {EDGES_UTF8_V1}"
        ))),
    }
}

pub(super) fn parse_graph_projection(
    body: Option<&serde_json::Value>,
    query: Option<&str>,
) -> Result<GraphEdgeProjection, MembusError> {
    let body_proj = match body {
        None => None,
        Some(val) if val.is_null() => None,
        Some(val) => match val.as_str() {
            Some(s) => Some(parse_projection_name(s)?),
            None => {
                return Err(MembusError::InvalidArgument(format!(
                    "projection must be one of {EDGES_BASE64_V1}, {EDGES_UTF8_V1}"
                )));
            }
        },
    };
    let query_proj = match query {
        None => None,
        Some(s) => Some(parse_projection_name(s)?),
    };
    match (body_proj, query_proj) {
        (Some(a), Some(b)) if a != b => Err(MembusError::InvalidArgument(
            "conflicting projection values in request body and query parameter".to_owned(),
        )),
        (Some(p), _) | (_, Some(p)) => Ok(p),
        (None, None) => Ok(GraphEdgeProjection::Raw),
    }
}

pub(super) fn encode_graph_bytes(
    bytes: &[u8],
    projection: GraphEdgeProjection,
) -> Result<String, MembusError> {
    match projection {
        GraphEdgeProjection::EdgesBase64V1 => Ok(STANDARD.encode(bytes)),
        GraphEdgeProjection::EdgesUtf8V1 => std::str::from_utf8(bytes)
            .map(ToOwned::to_owned)
            .map_err(|_| {
                MembusError::InvalidArgument(format!(
                    "{EDGES_UTF8_V1} requires valid UTF-8 bytes; use {EDGES_BASE64_V1} for binary data"
                ))
            }),
        GraphEdgeProjection::Raw => unreachable!("encode_graph_bytes called for Raw projection"),
    }
}

pub(super) fn encode_graph_vec(
    items: Vec<Vec<u8>>,
    projection: GraphEdgeProjection,
) -> Result<Vec<String>, MembusError> {
    items
        .into_iter()
        .map(|raw| encode_graph_bytes(&raw, projection))
        .collect()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct HttpFrontierId {
    utf8: Option<String>,
    b64: Option<String>,
}

/// Session floor: the read must come from this lineage at or after this index.
#[derive(Clone, Copy, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct HttpMinPosition {
    generation: u64,
    index: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct HttpBatchNeighborsReq {
    namespace: String,
    index_id: String,
    frontier: Vec<HttpFrontierId>,
    #[serde(default = "default_batch_direction")]
    direction: GraphDirection,
    rel_filter_utf8: Option<String>,
    rel_filter_b64: Option<String>,
    after_cursor: Option<String>,
    limit: Option<usize>,
    max_bytes: Option<usize>,
    retain_ms: Option<u64>,
    min_position: Option<HttpMinPosition>,
    projection: Option<serde_json::Value>,
}

fn default_batch_direction() -> GraphDirection {
    GraphDirection::Both
}

#[derive(Serialize)]
pub(super) struct HttpBatchNeighborPage {
    read_cut: ShardPosition,
    frontier: Vec<Vec<u8>>,
    denied_frontier: Vec<Vec<u8>>,
    duplicate_frontier: usize,
    edges: Vec<LogicalEdge>,
    views: Vec<TraversalView>,
    redacted_views: usize,
    next_cursor: Option<String>,
    truncated: bool,
    posting_bytes: usize,
    limit: usize,
    max_bytes: usize,
}

#[derive(Serialize)]
struct HttpProjectedLogicalEdge {
    src_id: String,
    rel_label: String,
    dst_id: String,
    owner_key: String,
    meta: String,
    out_indexed: bool,
    in_indexed: bool,
}

#[derive(Serialize)]
struct HttpProjectedTraversalView {
    frontier_id: String,
    direction: GraphDirection,
    neighbor_id: String,
    edge: usize,
}

#[derive(Serialize)]
struct HttpProjectedBatchNeighborPage {
    projection: &'static str,
    read_cut: ShardPosition,
    frontier: Vec<String>,
    denied_frontier: Vec<String>,
    duplicate_frontier: usize,
    edges: Vec<HttpProjectedLogicalEdge>,
    views: Vec<HttpProjectedTraversalView>,
    redacted_views: usize,
    next_cursor: Option<String>,
    truncated: bool,
    posting_bytes: usize,
    limit: usize,
    max_bytes: usize,
}

/// Everything a continuation must agree on.
#[derive(Serialize)]
struct BatchScope<'a> {
    namespace: &'a str,
    index_id: &'a str,
    frontier: &'a [Vec<u8>],
    direction: GraphDirection,
    rel_filter: Option<&'a [u8]>,
}

fn encode_cursor(digest: &[u8], position: &ShardPosition, storage_cursor: &[u8]) -> String {
    let mut raw = Vec::with_capacity(DIGEST_BYTES + POSITION_BYTES + storage_cursor.len());
    raw.extend_from_slice(digest);
    raw.extend_from_slice(&position.group.0.to_be_bytes());
    raw.extend_from_slice(&position.generation.to_be_bytes());
    raw.extend_from_slice(&position.index.to_be_bytes());
    raw.extend_from_slice(&position.pin.to_be_bytes());
    raw.extend_from_slice(storage_cursor);
    URL_SAFE_NO_PAD.encode(raw)
}

fn decode_cursor(token: &str, digest: &[u8]) -> Result<(ShardPosition, Vec<u8>), MembusError> {
    let invalid = || MembusError::InvalidArgument("invalid batch neighbor cursor".to_owned());
    let raw = URL_SAFE_NO_PAD.decode(token).map_err(|_| invalid())?;
    if raw.len() <= DIGEST_BYTES + POSITION_BYTES {
        return Err(invalid());
    }
    let (head, rest) = raw.split_at(DIGEST_BYTES);
    if head != digest {
        return Err(MembusError::InvalidArgument(
            "batch neighbor cursor does not match the request scope".to_owned(),
        ));
    }
    let (pos, storage_cursor) = rest.split_at(POSITION_BYTES);
    let u64_at = |at: usize| {
        let mut b = [0u8; 8];
        b.copy_from_slice(&pos[at..at + 8]);
        u64::from_be_bytes(b)
    };
    let mut group = [0u8; 4];
    group.copy_from_slice(&pos[..4]);
    let position = ShardPosition {
        group: GroupId(u32::from_be_bytes(group)),
        generation: u64_at(4),
        term: 0,
        index: u64_at(12),
        pin: u64_at(20),
    };
    Ok((position, storage_cursor.to_vec()))
}

fn check_floor(
    position: &ShardPosition,
    floor: Option<HttpMinPosition>,
) -> Result<(), MembusError> {
    let Some(floor) = floor else {
        return Ok(());
    };
    if floor.generation != position.generation {
        return Err(MembusError::ReadRefused(format!(
            "lineage mismatch: requested generation {}, serving {}",
            floor.generation, position.generation
        )));
    }
    if position.index < floor.index {
        return Err(MembusError::ReadRefused(format!(
            "read cut index {} is below session minimum {}",
            position.index, floor.index
        )));
    }
    Ok(())
}

struct BatchJob {
    namespace: String,
    index_id: String,
    allowed: Vec<Vec<u8>>,
    options: BatchNeighborOptions,
    cursor: Option<String>,
    digest: Vec<u8>,
    retain_ms: u64,
    floor: Option<HttpMinPosition>,
}

/// RAII guard for a batch-neighbors cut:
/// - Single-page (non-truncated) fresh calls use an ephemeral handle and never enter `CutPins`.
/// - Truncated fresh calls retain their refcounted snapshot in `CutPins` and release it on Drop
///   if the handler fails, panics, times out, or is cancelled before delivery.
/// - Continuation calls resolve a named retained cut and release it only on final page settle.
struct BatchCutGuard {
    position: Option<ShardPosition>,
    retained: bool,
    fresh: bool,
    pins: Arc<CutPins>,
}

impl BatchCutGuard {
    fn ephemeral(position: ShardPosition, pins: Arc<CutPins>) -> Self {
        Self {
            position: Some(position),
            retained: false,
            fresh: false,
            pins,
        }
    }

    fn retained(position: ShardPosition, fresh: bool, pins: Arc<CutPins>) -> Self {
        Self {
            position: Some(position),
            retained: true,
            fresh,
            pins,
        }
    }

    fn settle(mut self, truncated: bool) -> ShardPosition {
        let pos = self.position.take().expect("batch cut settled twice");
        if self.retained && !truncated {
            self.pins.release(&pos);
        }
        pos
    }
}

impl Drop for BatchCutGuard {
    fn drop(&mut self) {
        if self.retained && self.fresh {
            if let Some(pos) = &self.position {
                self.pins.release(pos);
            }
        }
    }
}

fn run_batch(
    storage: &dyn StorageEngine,
    pins: &Arc<CutPins>,
    mut job: BatchJob,
    can_read: &dyn Fn(&[u8]) -> bool,
) -> Result<(BatchCutGuard, BatchNeighborPage), MembusError> {
    if let Some(token) = job.cursor.as_deref() {
        let (position, storage_cursor) = decode_cursor(token, &job.digest)?;
        job.options.after_cursor = Some(storage_cursor);
        let guard = BatchCutGuard::retained(position, false, Arc::clone(pins));
        check_floor(&position, job.floor)?;
        let snapshot = pins.resolve(&position)?;
        let page = storage.batch_neighbors(
            &snapshot,
            &job.namespace,
            &job.index_id,
            &job.allowed,
            &job.options,
            can_read,
        )?;
        return Ok((guard, page));
    }

    // Fresh first page: acquire a refcounted shared snapshot first and only consume a retained
    // `CutPins` slot when pagination actually continues (`page.next_cursor.is_some()`).
    let (generation, snapshot) = pins.acquire_snapshot(storage, LOCAL_GROUP)?;
    let ephemeral_pos = ShardPosition {
        group: LOCAL_GROUP,
        generation,
        term: 0,
        index: snapshot.snapshot_seq(),
        pin: pins.ephemeral_handle(),
    };
    check_floor(&ephemeral_pos, job.floor)?;
    let page = storage.batch_neighbors(
        &snapshot,
        &job.namespace,
        &job.index_id,
        &job.allowed,
        &job.options,
        can_read,
    )?;
    if page.next_cursor.is_some() {
        let (retained_pos, _) =
            pins.retain_snapshot(LOCAL_GROUP, generation, snapshot, job.retain_ms)?;
        let guard = BatchCutGuard::retained(retained_pos, true, Arc::clone(pins));
        Ok((guard, page))
    } else {
        let guard = BatchCutGuard::ephemeral(ephemeral_pos, Arc::clone(pins));
        Ok((guard, page))
    }
}

impl HttpBatchNeighborsReq {
    /// Bind the cursor to the exact authorized frontier used for traversal.
    fn into_job(self, allowed: Vec<Vec<u8>>) -> Result<BatchJob, HttpError> {
        let rel_filter =
            decode_opt_bytes_field(self.rel_filter_utf8, self.rel_filter_b64, "rel_filter")?;
        let defaults = BatchNeighborOptions::default();
        let limit = self.limit.unwrap_or(defaults.limit);
        let max_bytes = self.max_bytes.unwrap_or(defaults.max_bytes);
        if max_bytes > MAX_BATCH_BYTES {
            return Err(MembusError::InvalidArgument(format!(
                "batch neighbor max_bytes exceeds {MAX_BATCH_BYTES}"
            ))
            .into());
        }
        let scope = BatchScope {
            namespace: &self.namespace,
            index_id: &self.index_id,
            frontier: &allowed,
            direction: self.direction,
            rel_filter: rel_filter.as_deref(),
        };
        let scope_bytes = serde_json::to_vec(&scope)
            .map_err(|err| MembusError::Protocol(format!("encode batch scope: {err}")))?;
        Ok(BatchJob {
            digest: Sha256::digest(scope_bytes).to_vec(),
            namespace: self.namespace,
            index_id: self.index_id,
            allowed,
            options: BatchNeighborOptions {
                direction: self.direction,
                rel_filter,
                after_cursor: None,
                limit,
                max_bytes,
            },
            cursor: self.after_cursor,
            retain_ms: self.retain_ms.unwrap_or(DEFAULT_RETAIN_MS),
            floor: self.min_position,
        })
    }
}

pub(super) async fn handle_batch_neighbors(
    State(state): State<HttpState>,
    headers: HeaderMap,
    Query(query): Query<GraphProjectionQuery>,
    Json(mut req): Json<HttpBatchNeighborsReq>,
) -> Result<AxumResponse, HttpError> {
    let principal = authenticate_http(&state, &headers)?;
    state.ctx.auth.require_authenticated(principal.as_ref())?;
    let projection =
        parse_graph_projection(req.projection.as_ref(), query.projection.as_deref())?;
    if req.frontier.len() > MAX_BATCH_FRONTIER {
        return Err(MembusError::InvalidArgument(format!(
            "batch neighbor frontier exceeds {MAX_BATCH_FRONTIER}"
        ))
        .into());
    }
    for id in &req.frontier {
        if let Some(raw) = id.utf8.as_deref() {
            if is_readable_graph_locator(raw) {
                return Ok(HttpError::unsupported_graph_locator(
                    raw,
                    "frontier[].utf8",
                    "frontier[].b64",
                ));
            }
        }
    }
    let mut unique = std::mem::take(&mut req.frontier)
        .into_iter()
        .map(|id| decode_bytes_field(id.utf8, id.b64, "frontier"))
        .collect::<Result<Vec<_>, _>>()?;
    let requested = unique.len();
    unique.sort_unstable();
    unique.dedup();
    let duplicate_frontier = requested - unique.len();

    let auth = Arc::clone(&state.ctx.auth);
    let namespace = req.namespace.clone();
    let can_read = move |key: &[u8]| {
        auth.authorize(principal.as_ref(), &namespace, key, Permission::Read)
            .is_ok()
    };
    let (allowed, denied_frontier): (Vec<_>, Vec<_>) =
        unique.into_iter().partition(|id| can_read(id));

    let job = req.into_job(allowed)?;
    let (limit, max_bytes) = (job.options.limit, job.options.max_bytes);
    let storage = Arc::clone(&state.ctx.storage);
    let pins = Arc::clone(&state.ctx.cut_pins);
    let digest = job.digest.clone();
    let (guard, page) = run_blocking_query(
        state.ctx.config.query_timeout,
        "graph_batch_neighbors",
        move || run_batch(storage.as_ref(), &pins, job, &can_read),
    )
    .await?;
    let position = guard
        .position
        .expect("batch cut position missing before settle");
    let next_cursor = page
        .next_cursor
        .as_deref()
        .map(|c| encode_cursor(&digest, &position, c));
    let response = match projection.wire_name() {
        None => Json(HttpBatchNeighborPage {
            read_cut: position,
            next_cursor,
            frontier: page.frontier,
            denied_frontier,
            duplicate_frontier,
            edges: page.edges,
            views: page.views,
            redacted_views: page.redacted_views,
            truncated: page.truncated,
            posting_bytes: page.posting_bytes,
            limit,
            max_bytes,
        })
        .into_response(),
        Some(proj_name) => {
            let frontier = encode_graph_vec(page.frontier, projection)?;
            let denied_frontier = encode_graph_vec(denied_frontier, projection)?;
            let edges = page
                .edges
                .into_iter()
                .map(|e| {
                    Ok(HttpProjectedLogicalEdge {
                        src_id: encode_graph_bytes(&e.src_id, projection)?,
                        rel_label: encode_graph_bytes(&e.rel_label, projection)?,
                        dst_id: encode_graph_bytes(&e.dst_id, projection)?,
                        owner_key: encode_graph_bytes(&e.owner_key, projection)?,
                        meta: encode_graph_bytes(&e.meta, projection)?,
                        out_indexed: e.out_indexed,
                        in_indexed: e.in_indexed,
                    })
                })
                .collect::<Result<Vec<_>, MembusError>>()?;
            let views = page
                .views
                .into_iter()
                .map(|v| {
                    Ok(HttpProjectedTraversalView {
                        frontier_id: encode_graph_bytes(&v.frontier_id, projection)?,
                        direction: v.direction,
                        neighbor_id: encode_graph_bytes(&v.neighbor_id, projection)?,
                        edge: v.edge,
                    })
                })
                .collect::<Result<Vec<_>, MembusError>>()?;
            Json(HttpProjectedBatchNeighborPage {
                projection: proj_name,
                read_cut: position,
                frontier,
                denied_frontier,
                duplicate_frontier,
                edges,
                views,
                redacted_views: page.redacted_views,
                next_cursor,
                truncated: page.truncated,
                posting_bytes: page.posting_bytes,
                limit,
                max_bytes,
            })
            .into_response()
        }
    };
    guard.settle(page.truncated);
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_graph_projection_modes_and_errors() {
        assert_eq!(parse_graph_projection(None, None).unwrap(), GraphEdgeProjection::Raw);
        assert_eq!(
            parse_graph_projection(Some(&serde_json::Value::Null), None).unwrap(),
            GraphEdgeProjection::Raw
        );
        assert_eq!(
            parse_graph_projection(Some(&serde_json::json!(EDGES_BASE64_V1)), None).unwrap(),
            GraphEdgeProjection::EdgesBase64V1
        );
        assert_eq!(
            parse_graph_projection(None, Some(EDGES_UTF8_V1)).unwrap(),
            GraphEdgeProjection::EdgesUtf8V1
        );
        assert_eq!(
            parse_graph_projection(
                Some(&serde_json::json!(EDGES_BASE64_V1)),
                Some(EDGES_BASE64_V1)
            )
            .unwrap(),
            GraphEdgeProjection::EdgesBase64V1
        );
        assert!(parse_graph_projection(
            Some(&serde_json::json!(EDGES_BASE64_V1)),
            Some(EDGES_UTF8_V1)
        )
        .is_err());
        assert!(parse_graph_projection(Some(&serde_json::json!("unknown/1")), None).is_err());
        assert!(parse_graph_projection(Some(&serde_json::json!(42)), None).is_err());
        assert!(parse_graph_projection(None, Some("records-base64/1")).is_err());
    }

    #[test]
    fn encode_graph_bytes_handles_binary_vs_utf8() {
        let binary = &[0xff, 0x00, 0xfe];
        assert_eq!(
            encode_graph_bytes(binary, GraphEdgeProjection::EdgesBase64V1).unwrap(),
            STANDARD.encode(binary)
        );
        assert!(encode_graph_bytes(binary, GraphEdgeProjection::EdgesUtf8V1).is_err());
        assert_eq!(
            encode_graph_bytes(b"records/mod-a", GraphEdgeProjection::EdgesUtf8V1).unwrap(),
            "records/mod-a"
        );
    }
}
