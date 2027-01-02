use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response as AxumResponse};
use axum::{Extension, Json};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::graph_batch::{
    encode_graph_bytes, encode_graph_vec, parse_graph_projection, GraphProjectionQuery,
};
use super::graph_proof::exact_snapshot;
use super::pressure::{Meter, Mode, ReadCost};

use crate::index::{
    BfsOptions, GraphPostingQueryOptions, NeighborQueryOptions, OrderedKeyFilter,
    OrderedQueryOptions, EDGE_DIR_REVERSE,
};
use crate::transport::helpers::run_blocking_query;
use crate::transport::http::state::{
    authenticate_http, coordinated_commit_response, decode_bytes_field, decode_opt_bytes_field,
    default_ack, is_readable_graph_locator, parse_ack_param, parse_role_epoch_header, HttpError,
    HttpState,
};
use crate::transport::write_coord::{
    coordinated_delete_search_document, coordinated_index_document,
    coordinated_revoke_search_prefix,
};
use crate::types::{
    Ack, GraphDirection, GraphEdgeRecord, GraphPosting, MembusError, NeighborPage,
    OrderedIndexPage, Permission, SearchDocument, SearchPage, SearchQuery,
};

use super::request_fields::RequestFields;

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum HttpOrderedFilter {
    All,
    Prefix {
        prefix_utf8: Option<String>,
        prefix_b64: Option<String>,
    },
    Range {
        start_utf8: Option<String>,
        start_b64: Option<String>,
        end_utf8: Option<String>,
        end_b64: Option<String>,
    },
}

impl HttpOrderedFilter {
    fn into_filter(self) -> Result<OrderedKeyFilter, MembusError> {
        match self {
            Self::All => Ok(OrderedKeyFilter::All),
            Self::Prefix {
                prefix_utf8,
                prefix_b64,
            } => Ok(OrderedKeyFilter::Prefix(decode_bytes_field(
                prefix_utf8,
                prefix_b64,
                "prefix",
            )?)),
            Self::Range {
                start_utf8,
                start_b64,
                end_utf8,
                end_b64,
            } => Ok(OrderedKeyFilter::Range {
                start: decode_bytes_field(start_utf8, start_b64, "start")?,
                end: decode_bytes_field(end_utf8, end_b64, "end")?,
            }),
        }
    }
}

#[derive(Deserialize)]
pub(super) struct HttpOrderedQueryReq {
    namespace: String,
    index_id: String,
    filter: Option<HttpOrderedFilter>,
    after_cursor_b64: Option<String>,
    limit: Option<usize>,
    max_bytes: Option<usize>,
}

impl RequestFields for HttpOrderedQueryReq {}

pub(super) async fn handle_ordered_query(
    State(state): State<HttpState>,
    headers: HeaderMap,
    Json(req): Json<HttpOrderedQueryReq>,
) -> Result<Json<OrderedIndexPage>, HttpError> {
    let principal = authenticate_http(&state, &headers)?;
    state
        .ctx
        .auth
        .authorize(principal.as_ref(), &req.namespace, b"", Permission::Read)?;
    let defaults = OrderedQueryOptions::default();
    let options = OrderedQueryOptions {
        filter: match req.filter {
            Some(f) => f.into_filter()?,
            None => OrderedKeyFilter::All,
        },
        after_cursor: decode_opt_bytes_field(None, req.after_cursor_b64, "after_cursor")?,
        limit: req.limit.unwrap_or(defaults.limit),
        max_bytes: req.max_bytes.unwrap_or(defaults.max_bytes),
    };
    let storage = Arc::clone(&state.ctx.storage);
    let pins = Arc::clone(&state.ctx.cut_pins);
    let page = run_blocking_query(
        state.ctx.config.query_timeout,
        "ordered_index_query",
        move || {
            let (_, snap) = pins.acquire_snapshot(storage.as_ref(), crate::types::GroupId(0))?;
            storage.query_ordered_index(&snap, &req.namespace, &req.index_id, &options)
        },
    )
    .await?;
    Ok(Json(page))
}

#[derive(Deserialize)]
pub(super) struct HttpNeighborsReq {
    namespace: String,
    index_id: String,
    node_id_utf8: Option<String>,
    node_id_b64: Option<String>,
    #[serde(default = "default_graph_dir")]
    direction: GraphDirection,
    rel_filter_utf8: Option<String>,
    rel_filter_b64: Option<String>,
    after_cursor_b64: Option<String>,
    limit: Option<usize>,
    max_bytes: Option<usize>,
}

impl RequestFields for HttpNeighborsReq {}

fn default_graph_dir() -> GraphDirection {
    GraphDirection::Out
}

fn direction_completeness(
    direction: GraphDirection,
    truncated: bool,
    next_cursor: Option<&[u8]>,
) -> (Vec<GraphDirection>, Vec<GraphDirection>) {
    if !truncated {
        return match direction {
            GraphDirection::Out => (vec![GraphDirection::Out], Vec::new()),
            GraphDirection::In => (vec![GraphDirection::In], Vec::new()),
            GraphDirection::Both => (vec![GraphDirection::Out, GraphDirection::In], Vec::new()),
        };
    }
    match direction {
        GraphDirection::Out => (Vec::new(), vec![GraphDirection::Out]),
        GraphDirection::In => (Vec::new(), vec![GraphDirection::In]),
        GraphDirection::Both => {
            if next_cursor.and_then(|c| c.first().copied()) == Some(EDGE_DIR_REVERSE) {
                (vec![GraphDirection::Out], vec![GraphDirection::In])
            } else {
                (Vec::new(), vec![GraphDirection::Out, GraphDirection::In])
            }
        }
    }
}

#[derive(Serialize)]
pub(super) struct HttpNeighborPage {
    edges: Vec<GraphEdgeRecord>,
    next_cursor: Option<Vec<u8>>,
    next_cursor_b64: Option<String>,
    truncated: bool,
    snapshot_seq: u64,
    direction: GraphDirection,
    completed_directions: Vec<GraphDirection>,
    incomplete_directions: Vec<GraphDirection>,
}

pub(super) async fn handle_graph_neighbors(
    State(state): State<HttpState>,
    headers: HeaderMap,
    Json(req): Json<HttpNeighborsReq>,
) -> Result<AxumResponse, HttpError> {
    let principal = authenticate_http(&state, &headers)?;
    state
        .ctx
        .auth
        .authorize(principal.as_ref(), &req.namespace, b"", Permission::Read)?;
    if let Some(raw) = req.node_id_utf8.as_deref() {
        if is_readable_graph_locator(raw) {
            return Ok(HttpError::unsupported_graph_locator(
                raw,
                "node_id_utf8",
                "node_id_b64",
            ));
        }
    }
    let direction = req.direction;
    let node_id = decode_bytes_field(req.node_id_utf8, req.node_id_b64, "node_id")?;
    let options = NeighborQueryOptions {
        direction,
        rel_filter: decode_opt_bytes_field(req.rel_filter_utf8, req.rel_filter_b64, "rel_filter")?,
        after_cursor: decode_opt_bytes_field(None, req.after_cursor_b64, "after_cursor")?,
        limit: req.limit.unwrap_or(NeighborQueryOptions::default().limit),
        max_bytes: req.max_bytes,
    };
    if let Some(max_bytes) = req.max_bytes {
        if max_bytes == 0 {
            return Err(MembusError::InvalidArgument(
                "neighbor query max_bytes must be > 0".to_owned(),
            )
            .into());
        }
        if max_bytes > MAX_GRAPH_POSTING_BYTES {
            return Err(MembusError::InvalidArgument(format!(
                "neighbor query max_bytes exceeds {MAX_GRAPH_POSTING_BYTES}"
            ))
            .into());
        }
    }
    let req_max_bytes = req.max_bytes;
    let storage = Arc::clone(&state.ctx.storage);
    let pins = Arc::clone(&state.ctx.cut_pins);
    let page = run_blocking_query(
        state.ctx.config.query_timeout,
        "graph_neighbors",
        move || {
            let (_, snap) = pins.acquire_snapshot(storage.as_ref(), crate::types::GroupId(0))?;
            if let Some(max_bytes) = req_max_bytes {
                let posting_opts = GraphPostingQueryOptions {
                    neighbors: options,
                    max_bytes,
                };
                let posting_page = storage.query_graph_postings(
                    &snap,
                    &req.namespace,
                    &req.index_id,
                    &node_id,
                    &posting_opts,
                )?;
                Ok(NeighborPage {
                    edges: posting_page
                        .postings
                        .into_iter()
                        .map(|posting| posting.edge)
                        .collect(),
                    next_cursor: posting_page.next_cursor,
                    truncated: posting_page.truncated,
                    snapshot_seq: posting_page.snapshot_seq,
                })
            } else {
                storage.query_neighbors(&snap, &req.namespace, &req.index_id, &node_id, &options)
            }
        },
    )
    .await?;
    let (completed_directions, incomplete_directions) =
        direction_completeness(direction, page.truncated, page.next_cursor.as_deref());
    let next_cursor_b64 = page
        .next_cursor
        .as_deref()
        .map(|cursor| STANDARD.encode(cursor));
    Ok(Json(HttpNeighborPage {
        edges: page.edges,
        next_cursor: page.next_cursor,
        next_cursor_b64,
        truncated: page.truncated,
        snapshot_seq: page.snapshot_seq,
        direction,
        completed_directions,
        incomplete_directions,
    })
    .into_response())
}

const MAX_GRAPH_POSTING_BYTES: usize = 32 * 1024 * 1024;

#[derive(Deserialize)]
pub(super) struct HttpGraphPostingsReq {
    #[serde(flatten)]
    neighbors: HttpNeighborsReq,
}

/// `#[serde(flatten)]` hides the field list from introspection, so name it from its parts.
impl RequestFields for HttpGraphPostingsReq {
    fn is_known(field: &str) -> bool {
        HttpNeighborsReq::is_known(field)
    }
}

#[derive(Serialize)]
struct GraphPostingScope {
    namespace: String,
    index_id: String,
    node_id: Vec<u8>,
    direction: GraphDirection,
    rel_filter: Option<Vec<u8>>,
}

#[derive(Serialize)]
pub(super) struct HttpGraphPostingPage {
    scope: GraphPostingScope,
    postings: Vec<GraphPosting>,
    next_cursor_b64: Option<String>,
    truncated: bool,
    completed_directions: Vec<GraphDirection>,
    incomplete_directions: Vec<GraphDirection>,
    snapshot_seq: u64,
    storage_epoch: u64,
    rocksdb_seq: u64,
    limit: usize,
    max_bytes: usize,
    posting_bytes: usize,
}

pub(super) async fn handle_graph_postings(
    State(state): State<HttpState>,
    headers: HeaderMap,
    meter: Option<Extension<Meter>>,
    Json(req): Json<HttpGraphPostingsReq>,
) -> Result<AxumResponse, HttpError> {
    let req_neighbors = req.neighbors;
    let principal = authenticate_http(&state, &headers)?;
    state.ctx.auth.authorize(
        principal.as_ref(),
        &req_neighbors.namespace,
        b"",
        Permission::Read,
    )?;
    if let Some(raw) = req_neighbors.node_id_utf8.as_deref() {
        if is_readable_graph_locator(raw) {
            return Ok(HttpError::unsupported_graph_locator(
                raw,
                "node_id_utf8",
                "node_id_b64",
            ));
        }
    }
    let scope = GraphPostingScope {
        namespace: req_neighbors.namespace,
        index_id: req_neighbors.index_id,
        node_id: decode_bytes_field(
            req_neighbors.node_id_utf8,
            req_neighbors.node_id_b64,
            "node_id",
        )?,
        direction: req_neighbors.direction,
        rel_filter: decode_opt_bytes_field(
            req_neighbors.rel_filter_utf8,
            req_neighbors.rel_filter_b64,
            "rel_filter",
        )?,
    };
    let cursor = decode_opt_bytes_field(None, req_neighbors.after_cursor_b64, "after_cursor")?;
    let defaults = GraphPostingQueryOptions::default();
    let limit = req_neighbors.limit.unwrap_or(defaults.neighbors.limit);
    let max_bytes = req_neighbors.max_bytes.unwrap_or(defaults.max_bytes);
    if max_bytes > MAX_GRAPH_POSTING_BYTES {
        return Err(MembusError::InvalidArgument(format!(
            "graph posting max_bytes exceeds {MAX_GRAPH_POSTING_BYTES}"
        ))
        .into());
    }

    let storage = Arc::clone(&state.ctx.storage);
    let meter = meter.map(|Extension(meter)| meter).unwrap_or_default();
    meter.mode(Mode::Full);
    meter.queued();
    let page = run_blocking_query(
        state.ctx.config.query_timeout,
        "graph_postings",
        move || {
            meter.started();
            let scope_bytes = serde_json::to_vec(&scope).map_err(|err| {
                MembusError::Protocol(format!("encode graph posting scope: {err}"))
            })?;
            let scope_digest = Sha256::digest(scope_bytes);
            let storage_epoch = storage.epoch();
            // The published log sequence is a lower bound. Bracket snapshot creation with
            // RocksDB's own sequence to establish an exact read cut for stateless continuation.
            let (snap, rocksdb_seq) = exact_snapshot(storage.as_ref())?;
            let mut cursor_prefix = Vec::with_capacity(scope_digest.len() + 16);
            cursor_prefix.extend_from_slice(&scope_digest);
            cursor_prefix.extend_from_slice(&storage_epoch.to_be_bytes());
            cursor_prefix.extend_from_slice(&rocksdb_seq.to_be_bytes());
            let after_cursor = match cursor {
                Some(cursor) => {
                    if cursor.len() <= cursor_prefix.len() || !cursor.starts_with(&scope_digest) {
                        return Err(MembusError::InvalidArgument(
                            "invalid graph posting cursor or query scope".to_owned(),
                        ));
                    }
                    let suffix =
                        cursor
                            .strip_prefix(cursor_prefix.as_slice())
                            .ok_or_else(|| {
                                MembusError::TxConflict(
                                    "graph posting cursor expired. Start a new query".to_owned(),
                                )
                            })?;
                    Some(suffix.to_vec())
                }
                None => None,
            };
            let options = GraphPostingQueryOptions {
                neighbors: NeighborQueryOptions {
                    direction: scope.direction,
                    rel_filter: scope.rel_filter.clone(),
                    after_cursor,
                    limit,
                    max_bytes: None,
                },
                max_bytes,
            };
            let page = storage.query_graph_postings(
                &snap,
                &scope.namespace,
                &scope.index_id,
                &scope.node_id,
                &options,
            )?;
            meter.cost(&ReadCost {
                stored_bytes: page.posting_bytes,
                ..ReadCost::default()
            });
            let (completed_directions, incomplete_directions) = direction_completeness(
                scope.direction,
                page.truncated,
                page.next_cursor.as_deref(),
            );
            let next_cursor_b64 = page.next_cursor.map(|suffix| {
                cursor_prefix.extend(suffix);
                STANDARD.encode(cursor_prefix)
            });
            Ok(HttpGraphPostingPage {
                scope,
                postings: page.postings,
                next_cursor_b64,
                truncated: page.truncated,
                completed_directions,
                incomplete_directions,
                snapshot_seq: page.snapshot_seq,
                storage_epoch,
                rocksdb_seq,
                limit,
                max_bytes,
                posting_bytes: page.posting_bytes,
            })
        },
    )
    .await?;
    Ok(Json(page).into_response())
}

#[derive(Deserialize)]
pub(super) struct HttpBfsReq {
    namespace: String,
    index_id: String,
    seed_node_utf8: Option<String>,
    seed_node_b64: Option<String>,
    #[serde(default = "default_graph_dir")]
    direction: GraphDirection,
    rel_filter_utf8: Option<String>,
    rel_filter_b64: Option<String>,
    max_hops: Option<u8>,
    max_nodes: Option<usize>,
    projection: Option<serde_json::Value>,
    #[serde(default)]
    include_owner_key: bool,
}

impl RequestFields for HttpBfsReq {}

#[derive(Serialize)]
struct HttpRawBfsEdgeWithOwner {
    src_id: Vec<u8>,
    rel_label: Vec<u8>,
    dst_id: Vec<u8>,
    direction: GraphDirection,
    meta: Vec<u8>,
    owner_key: Vec<u8>,
}

#[derive(Serialize)]
struct HttpRawBfsWithOwners {
    visited_nodes: Vec<Vec<u8>>,
    traversed_edges: Vec<HttpRawBfsEdgeWithOwner>,
    frontier_nodes: Vec<Vec<u8>>,
    truncated: bool,
    snapshot_seq: u64,
}

#[derive(Serialize)]
struct HttpProjectedBfsEdge {
    src_id: String,
    rel_label: String,
    dst_id: String,
    direction: GraphDirection,
    meta: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    owner_key: Option<String>,
}

#[derive(Serialize)]
struct HttpProjectedBfsResult {
    projection: &'static str,
    visited_nodes: Vec<String>,
    traversed_edges: Vec<HttpProjectedBfsEdge>,
    frontier_nodes: Vec<String>,
    truncated: bool,
    snapshot_seq: u64,
}

pub(super) async fn handle_graph_bfs(
    State(state): State<HttpState>,
    headers: HeaderMap,
    Query(query): Query<GraphProjectionQuery>,
    Json(req): Json<HttpBfsReq>,
) -> Result<AxumResponse, HttpError> {
    let principal = authenticate_http(&state, &headers)?;
    state
        .ctx
        .auth
        .authorize(principal.as_ref(), &req.namespace, b"", Permission::Read)?;
    let projection =
        parse_graph_projection(req.projection.as_ref(), query.projection.as_deref())?;
    if let Some(raw) = req.seed_node_utf8.as_deref() {
        if is_readable_graph_locator(raw) {
            return Ok(HttpError::unsupported_graph_locator(
                raw,
                "seed_node_utf8",
                "seed_node_b64",
            ));
        }
    }
    let seed_node = decode_bytes_field(req.seed_node_utf8, req.seed_node_b64, "seed_node")?;
    let include_owner_key = req.include_owner_key;
    let defaults = BfsOptions::default();
    let options = BfsOptions {
        direction: req.direction,
        rel_filter: decode_opt_bytes_field(req.rel_filter_utf8, req.rel_filter_b64, "rel_filter")?,
        max_hops: req.max_hops.unwrap_or(defaults.max_hops),
        max_nodes: req.max_nodes.unwrap_or(defaults.max_nodes),
        max_bytes: None,
    };
    let storage = Arc::clone(&state.ctx.storage);
    let pins = Arc::clone(&state.ctx.cut_pins);
    let (res, owners) =
        run_blocking_query(state.ctx.config.query_timeout, "graph_bfs", move || {
            let (_, snap) = pins.acquire_snapshot(storage.as_ref(), crate::types::GroupId(0))?;
            if include_owner_key {
                storage.bfs_traverse_with_owners(
                    &snap,
                    &req.namespace,
                    &req.index_id,
                    &seed_node,
                    &options,
                )
            } else {
                storage
                    .bfs_traverse(&snap, &req.namespace, &req.index_id, &seed_node, &options)
                    .map(|r| (r, Vec::new()))
            }
        })
        .await?;
    match projection.wire_name() {
        None if !include_owner_key => Ok(Json(res).into_response()),
        None => {
            let traversed_edges = res
                .traversed_edges
                .into_iter()
                .zip(owners)
                .map(|(edge, owner_key)| HttpRawBfsEdgeWithOwner {
                    src_id: edge.src_id,
                    rel_label: edge.rel_label,
                    dst_id: edge.dst_id,
                    direction: edge.direction,
                    meta: edge.meta,
                    owner_key,
                })
                .collect();
            Ok(Json(HttpRawBfsWithOwners {
                visited_nodes: res.visited_nodes,
                traversed_edges,
                frontier_nodes: res.frontier_nodes,
                truncated: res.truncated,
                snapshot_seq: res.snapshot_seq,
            })
            .into_response())
        }
        Some(proj_name) => {
            let visited_nodes = encode_graph_vec(res.visited_nodes, projection)?;
            let frontier_nodes = encode_graph_vec(res.frontier_nodes, projection)?;
            let traversed_edges = if include_owner_key {
                res.traversed_edges
                    .into_iter()
                    .zip(owners)
                    .map(|(edge, owner_key)| {
                        Ok(HttpProjectedBfsEdge {
                            src_id: encode_graph_bytes(&edge.src_id, projection)?,
                            rel_label: encode_graph_bytes(&edge.rel_label, projection)?,
                            dst_id: encode_graph_bytes(&edge.dst_id, projection)?,
                            direction: edge.direction,
                            meta: encode_graph_bytes(&edge.meta, projection)?,
                            owner_key: Some(encode_graph_bytes(&owner_key, projection)?),
                        })
                    })
                    .collect::<Result<Vec<_>, MembusError>>()?
            } else {
                res.traversed_edges
                    .into_iter()
                    .map(|edge| {
                        Ok(HttpProjectedBfsEdge {
                            src_id: encode_graph_bytes(&edge.src_id, projection)?,
                            rel_label: encode_graph_bytes(&edge.rel_label, projection)?,
                            dst_id: encode_graph_bytes(&edge.dst_id, projection)?,
                            direction: edge.direction,
                            meta: encode_graph_bytes(&edge.meta, projection)?,
                            owner_key: None,
                        })
                    })
                    .collect::<Result<Vec<_>, MembusError>>()?
            };
            Ok(Json(HttpProjectedBfsResult {
                projection: proj_name,
                visited_nodes,
                traversed_edges,
                frontier_nodes,
                truncated: res.truncated,
                snapshot_seq: res.snapshot_seq,
            })
            .into_response())
        }
    }
}

#[derive(Deserialize)]
pub(super) struct IndexDocReq {
    doc: SearchDocument,
    #[serde(default = "default_ack")]
    ack: Ack,
}

impl RequestFields for IndexDocReq {}

pub(super) async fn handle_search_index_doc(
    State(state): State<HttpState>,
    headers: HeaderMap,
    Json(req): Json<IndexDocReq>,
) -> Result<AxumResponse, HttpError> {
    let principal = authenticate_http(&state, &headers)?;
    state.ctx.auth.authorize(
        principal.as_ref(),
        &req.doc.namespace,
        req.doc.doc_id.as_bytes(),
        Permission::Write,
    )?;
    let role_epoch = parse_role_epoch_header(&headers)?;
    state.ctx.check_client_write_allowed(role_epoch)?;
    let ctx = state.ctx.clone();
    let search = state.ctx.search.clone().ok_or_else(|| {
        MembusError::InvalidArgument("search engine is not enabled on this server".to_owned())
    })?;
    let coord = tokio::task::spawn_blocking(move || {
        let _fence = ctx.acquire_client_write_fence(role_epoch)?;
        coordinated_index_document(&search, req.doc, req.ack)
    })
    .await
    .map_err(|e| MembusError::Storage(format!("index_document failed: {e}")))??;
    Ok(coordinated_commit_response(coord))
}

#[derive(Deserialize)]
pub(super) struct SearchDeleteQuery {
    ack: Option<String>,
}

pub(super) async fn handle_search_delete_doc(
    State(state): State<HttpState>,
    headers: HeaderMap,
    Path((ns, doc_id)): Path<(String, String)>,
    Query(q): Query<SearchDeleteQuery>,
) -> Result<AxumResponse, HttpError> {
    let principal = authenticate_http(&state, &headers)?;
    state.ctx.auth.authorize(
        principal.as_ref(),
        &ns,
        doc_id.as_bytes(),
        Permission::Write,
    )?;
    let role_epoch = parse_role_epoch_header(&headers)?;
    state.ctx.check_client_write_allowed(role_epoch)?;
    let ack = parse_ack_param(q.ack.as_deref())?;
    let ctx = state.ctx.clone();
    let search = state.ctx.search.clone().ok_or_else(|| {
        MembusError::InvalidArgument("search engine is not enabled on this server".to_owned())
    })?;
    let coord = tokio::task::spawn_blocking(move || {
        let _fence = ctx.acquire_client_write_fence(role_epoch)?;
        coordinated_delete_search_document(&search, &ns, &doc_id, ack)
    })
    .await
    .map_err(|e| MembusError::Storage(format!("delete_search_document failed: {e}")))??;
    Ok(coordinated_commit_response(coord))
}

#[derive(Deserialize)]
pub(super) struct RevokePrefixReq {
    namespace: String,
    prefix: String,
    #[serde(default = "default_ack")]
    ack: Ack,
}

impl RequestFields for RevokePrefixReq {}

impl RequestFields for SearchQuery {}

pub(super) async fn handle_search_revoke_prefix(
    State(state): State<HttpState>,
    headers: HeaderMap,
    Json(req): Json<RevokePrefixReq>,
) -> Result<AxumResponse, HttpError> {
    let principal = authenticate_http(&state, &headers)?;
    state
        .ctx
        .auth
        .authorize_admin(principal.as_ref(), Some(&req.namespace))?;
    let role_epoch = parse_role_epoch_header(&headers)?;
    state.ctx.check_client_write_allowed(role_epoch)?;
    let ctx = state.ctx.clone();
    let search = state.ctx.search.clone().ok_or_else(|| {
        MembusError::InvalidArgument("search engine is not enabled on this server".to_owned())
    })?;
    let coord = tokio::task::spawn_blocking(move || {
        let _fence = ctx.acquire_client_write_fence(role_epoch)?;
        coordinated_revoke_search_prefix(&search, &req.namespace, &req.prefix, req.ack)
    })
    .await
    .map_err(|e| MembusError::Storage(format!("revoke_search_prefix failed: {e}")))??;
    Ok(coordinated_commit_response(coord))
}

pub(super) async fn handle_search_query(
    State(state): State<HttpState>,
    headers: HeaderMap,
    Json(query): Json<SearchQuery>,
) -> Result<Json<SearchPage>, HttpError> {
    let principal = authenticate_http(&state, &headers)?;
    let ns = query.namespace.as_deref().unwrap_or("*");
    state
        .ctx
        .auth
        .authorize(principal.as_ref(), ns, b"", Permission::Read)?;
    let search = state.ctx.search.clone().ok_or_else(|| {
        MembusError::InvalidArgument("search engine is not enabled on this server".to_owned())
    })?;
    let page = run_blocking_query(state.ctx.config.query_timeout, "search", move || {
        search.search(&query)
    })
    .await?;
    Ok(Json(page))
}
