//! Cut-bound frontier expansion batched by destination group.
//!
//! A frontier is deduplicated, filtered by the caller's authorization predicate and grouped by
//! owning group under the cut's partition map. Each distinct group receives one batch neighbor
//! call at its retained position. Pages are merged in the global `(frontier_id, view, posting)`
//! order with one deterministic budget and continuation cursor, and each logical edge reached
//! through several views or groups is listed once.

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap};

use crate::index::{
    decode_batch_cursor, encode_batch_cursor, validate_index_id, BatchCursor, MAX_BATCH_FRONTIER,
};
use crate::storage::cluster::reader::{GroupGraphReader, GroupNeighborRequest};
use crate::types::{
    validate_key, BatchNeighborOptions, GroupId, LogicalEdge, MembusError, PartitionMap, ReadCut,
    RoutingScope, TraversalView,
};

/// One frontier expansion request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FrontierRequest {
    pub scope: RoutingScope,
    pub index_id: String,
    pub frontier: Vec<Vec<u8>>,
    pub options: BatchNeighborOptions,
}

/// Merged result of one frontier expansion page.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FrontierExpansion {
    /// Authorized, unique frontier IDs in byte order.
    pub frontier: Vec<Vec<u8>>,
    /// Frontier IDs the caller may not read. They are never expanded.
    pub denied: Vec<Vec<u8>>,
    pub duplicate_frontier: usize,
    pub edges: Vec<LogicalEdge>,
    pub views: Vec<TraversalView>,
    pub redacted_views: usize,
    /// Groups called, in call order (one per distinct destination group).
    pub group_calls: Vec<GroupId>,
    pub next_cursor: Option<Vec<u8>>,
    pub truncated: bool,
}

impl FrontierExpansion {
    /// Unique neighbor IDs in byte order, ready to be the next hop's frontier.
    pub fn neighbor_ids(&self) -> Vec<Vec<u8>> {
        let mut out: Vec<Vec<u8>> = self.views.iter().map(|v| v.neighbor_id.clone()).collect();
        out.sort_unstable();
        out.dedup();
        out
    }
}

/// A two-hop expansion from one seed node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TwoHopRequest {
    pub scope: RoutingScope,
    pub index_id: String,
    pub seed: Vec<u8>,
    /// Budget applied to each hop. Any `after_cursor` is ignored.
    pub options: BatchNeighborOptions,
}

/// Both hops of a two-hop expansion.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TwoHopExpansion {
    pub first: FrontierExpansion,
    pub second: FrontierExpansion,
}

impl TwoHopExpansion {
    pub fn group_calls(&self) -> usize {
        self.first.group_calls.len() + self.second.group_calls.len()
    }
}

type EdgeKey = (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>);

fn edge_key(edge: &LogicalEdge) -> EdgeKey {
    (
        edge.src_id.clone(),
        edge.rel_label.clone(),
        edge.dst_id.clone(),
        edge.owner_key.clone(),
    )
}

/// A view decoded for global ordering, with its edge resolved.
struct MergedView {
    order: BatchCursor,
    view: TraversalView,
    edge: LogicalEdge,
}

struct Partitioned {
    by_group: BTreeMap<GroupId, Vec<Vec<u8>>>,
    frontier: Vec<Vec<u8>>,
    denied: Vec<Vec<u8>>,
    duplicate_frontier: usize,
}

fn partition_frontier(
    map: &PartitionMap,
    request: &FrontierRequest,
    resume: Option<&BatchCursor>,
    can_read: &dyn Fn(&[u8]) -> bool,
) -> Result<Partitioned, MembusError> {
    let mut unique = request.frontier.clone();
    unique.sort_unstable();
    unique.dedup();
    let duplicate_frontier = request.frontier.len() - unique.len();
    let (frontier, denied): (Vec<_>, Vec<_>) = unique.into_iter().partition(|id| can_read(id));
    let layout = map.layout(&request.scope)?;
    let mut by_group: BTreeMap<GroupId, Vec<Vec<u8>>> = BTreeMap::new();
    for id in &frontier {
        if resume.is_some_and(|(node, _, _)| id < node) {
            continue;
        }
        by_group
            .entry(layout.route(id).0)
            .or_default()
            .push(id.clone());
    }
    Ok(Partitioned {
        by_group,
        frontier,
        denied,
        duplicate_frontier,
    })
}

/// Expand `request.frontier` one hop at `cut`, using at most one call per distinct group.
pub fn expand_frontier(
    map: &PartitionMap,
    cut: &ReadCut,
    reader: &dyn GroupGraphReader,
    request: &FrontierRequest,
    can_read: &dyn Fn(&[u8]) -> bool,
) -> Result<FrontierExpansion, MembusError> {
    map.check_epoch(cut.map_epoch)?;
    request.scope.validate()?;
    validate_index_id(&request.index_id)?;
    if let Some(rel) = &request.options.rel_filter {
        validate_key(rel)?;
    }
    if request.frontier.len() > MAX_BATCH_FRONTIER {
        return Err(MembusError::InvalidArgument(format!(
            "batch neighbor frontier {} exceeds {MAX_BATCH_FRONTIER}",
            request.frontier.len()
        )));
    }
    request
        .frontier
        .iter()
        .try_for_each(|id| validate_key(id))?;
    if request.options.limit == 0 || request.options.max_bytes == 0 {
        return Err(MembusError::InvalidArgument(
            "batch neighbor limit and max_bytes must be > 0".to_owned(),
        ));
    }
    let resume = request
        .options
        .after_cursor
        .as_deref()
        .map(decode_batch_cursor)
        .transpose()?;
    let parts = partition_frontier(map, request, resume.as_ref(), can_read)?;

    let mut merged = Vec::new();
    let mut bound: Option<BatchCursor> = None;
    let mut group_calls = Vec::with_capacity(parts.by_group.len());
    let mut redacted_views = 0;
    for (group, ids) in parts.by_group {
        let page = reader.batch_neighbors(
            &GroupNeighborRequest {
                position: *cut.require(group)?,
                namespace: request.scope.namespace.clone(),
                index_id: request.index_id.clone(),
                frontier: ids,
                options: request.options.clone(),
            },
            can_read,
        )?;
        group_calls.push(group);
        redacted_views += page.redacted_views;
        if let Some(next) = page.next_cursor.as_deref() {
            let next = decode_batch_cursor(next)?;
            bound = Some(match bound {
                Some(b) if b < next => b,
                _ => next,
            });
        }
        for view in page.views {
            let edge = page.edges.get(view.edge).cloned().ok_or_else(|| {
                MembusError::Protocol(format!("{group} returned a view without its edge"))
            })?;
            merged.push(MergedView {
                order: decode_batch_cursor(&view.position)?,
                view,
                edge,
            });
        }
    }
    let (views, edges, next_cursor) = budget_views(merged, bound, &request.options);
    Ok(FrontierExpansion {
        frontier: parts.frontier,
        denied: parts.denied,
        duplicate_frontier: parts.duplicate_frontier,
        edges,
        views,
        redacted_views,
        group_calls,
        truncated: next_cursor.is_some(),
        next_cursor,
    })
}

/// Order, bound and budget merged views; list each logical edge once.
fn budget_views(
    mut merged: Vec<MergedView>,
    bound: Option<BatchCursor>,
    options: &BatchNeighborOptions,
) -> (Vec<TraversalView>, Vec<LogicalEdge>, Option<Vec<u8>>) {
    merged.sort_by(|a, b| a.order.cmp(&b.order));
    if let Some(bound) = &bound {
        merged.retain(|m| m.order.cmp(bound) != Ordering::Greater);
    }
    let eligible = merged.len();
    let mut bytes = 0usize;
    let mut kept = 0usize;
    for m in &merged {
        let e = &m.edge;
        let view_bytes =
            e.src_id.len() + e.rel_label.len() + e.dst_id.len() + e.owner_key.len() + e.meta.len();
        if kept == options.limit || (kept > 0 && bytes + view_bytes > options.max_bytes) {
            break;
        }
        bytes += view_bytes;
        kept += 1;
    }
    merged.truncate(kept);
    let next_cursor = if kept < eligible {
        merged.last().map(|m| m.view.position.clone())
    } else {
        bound.map(|(node, dir, suffix)| encode_batch_cursor(&node, dir, &suffix))
    };

    let mut edges: Vec<LogicalEdge> = Vec::new();
    let mut index: HashMap<EdgeKey, usize> = HashMap::new();
    let mut views = Vec::with_capacity(merged.len());
    for MergedView { mut view, edge, .. } in merged {
        let key = edge_key(&edge);
        let idx = match index.get(&key) {
            Some(&idx) => {
                // A group may hold only one of the two views; the edge is complete if any
                // group indexed each view at the cut.
                edges[idx].out_indexed |= edge.out_indexed;
                edges[idx].in_indexed |= edge.in_indexed;
                idx
            }
            None => {
                edges.push(edge);
                index.insert(key, edges.len() - 1);
                edges.len() - 1
            }
        };
        view.edge = idx;
        views.push(view);
    }
    (views, edges, next_cursor)
}

/// Expand `seed` one hop, then expand every distinct neighbor at the same cut.
pub fn expand_two_hops(
    map: &PartitionMap,
    cut: &ReadCut,
    reader: &dyn GroupGraphReader,
    request: &TwoHopRequest,
    can_read: &dyn Fn(&[u8]) -> bool,
) -> Result<TwoHopExpansion, MembusError> {
    let hop = |frontier: Vec<Vec<u8>>| {
        expand_frontier(
            map,
            cut,
            reader,
            &FrontierRequest {
                scope: request.scope.clone(),
                index_id: request.index_id.clone(),
                frontier,
                options: BatchNeighborOptions {
                    after_cursor: None,
                    ..request.options.clone()
                },
            },
            can_read,
        )
    };
    let first = hop(vec![request.seed.clone()])?;
    let second = hop(first.neighbor_ids())?;
    Ok(TwoHopExpansion { first, second })
}
