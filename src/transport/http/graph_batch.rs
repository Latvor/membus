//! `POST /v2/index/graph/batch-neighbors`: cut-bound one-hop expansion of a frontier.
//!
//! The request names a frontier of node IDs. IDs the caller may not read are reported in
//! `denied_frontier` and never expanded; postings whose owning record the caller may not read
//! are redacted. Every logical edge is listed once with its `Out` and `In` views. The first
//! page retains an MVCC view; continuation cursors are bound to the request scope and that
//! retained view and fail with `410 cut_expired` once it is released or its retention lapses.

use std::sync::Arc;

use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response as AxumResponse};
use axum::Json;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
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

/// RAII guard for a retained batch-neighbors cut pin: settles on delivery in the async
/// handler task, and releases a freshly opened pin on Drop if the page fails, panics, times
/// out, or is cancelled before delivery (preserving named continuation cuts for retry).
struct BatchCutGuard {
    position: Option<ShardPosition>,
    fresh: bool,
    pins: Arc<CutPins>,
}

impl BatchCutGuard {
    fn settle(mut self, truncated: bool) -> ShardPosition {
        let pos = self.position.take().expect("batch cut settled twice");
        if !truncated {
            self.pins.release(&pos);
        }
        pos
    }
}

impl Drop for BatchCutGuard {
    fn drop(&mut self) {
        if self.fresh {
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
    let (position, fresh) = match job.cursor.as_deref() {
        Some(token) => {
            let (position, storage_cursor) = decode_cursor(token, &job.digest)?;
            job.options.after_cursor = Some(storage_cursor);
            (position, false)
        }
        None => (pins.pin(storage, LOCAL_GROUP, job.retain_ms)?.0, true),
    };
    let guard = BatchCutGuard {
        position: Some(position),
        fresh,
        pins: Arc::clone(pins),
    };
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
    Ok((guard, page))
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
    Json(mut req): Json<HttpBatchNeighborsReq>,
) -> Result<AxumResponse, HttpError> {
    let principal = authenticate_http(&state, &headers)?;
    state.ctx.auth.require_authenticated(principal.as_ref())?;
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
    let position = guard.settle(page.truncated);
    Ok(Json(HttpBatchNeighborPage {
        read_cut: position,
        next_cursor: page
            .next_cursor
            .as_deref()
            .map(|c| encode_cursor(&digest, &position, c)),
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
    .into_response())
}
