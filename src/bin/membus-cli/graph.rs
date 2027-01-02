use crate::{
    bytes, decode,
    transport::{Client, Failure, ReadRequest, Result},
};
use membus::{
    index::{EDGE_DIR_REVERSE, MAX_BATCH_FRONTIER},
    types::{
        GraphDirection as Direction,
        GraphDirection::{Both, In, Out},
        GraphEdgeRecord, GroupId, LogicalEdge, TraversalView,
    },
    BatchNeighborOptions, NeighborQueryOptions,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeSet;

const MAX_BYTES: usize = 32 * 1024 * 1024;

fn filter(text: Option<&str>, encoded: Option<&str>) -> Result<Option<Vec<u8>>> {
    if text.is_none() && encoded.is_none() {
        Ok(None)
    } else {
        bytes(text, encoded).map(Some)
    }
}

fn budget(limit: usize, max_bytes: Option<usize>) -> Result<()> {
    if limit == 0 || max_bytes.is_some_and(|n| n == 0 || n > MAX_BYTES) {
        return Err(Failure::input("invalid_graph_budget"));
    }
    Ok(())
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Neighbors {
    namespace: String,
    index_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    node_id_utf8: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    node_id_b64: Option<String>,
    #[serde(default = "out")]
    direction: Direction,
    #[serde(skip_serializing_if = "Option::is_none")]
    rel_filter_utf8: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rel_filter_b64: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    after_cursor_b64: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    limit: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_bytes: Option<usize>,
}
fn out() -> Direction {
    Out
}
fn both() -> Direction {
    Both
}

#[derive(Deserialize, Serialize)]
struct NeighborPage {
    edges: Vec<GraphEdgeRecord>,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    next_cursor: Option<Vec<u8>>,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    next_cursor_b64: Option<String>,
    truncated: bool,
    snapshot_seq: u64,
    direction: Direction,
    completed_directions: Vec<Direction>,
    incomplete_directions: Vec<Direction>,
}

impl NeighborPage {
    fn check_cursor(&self) -> Result<()> {
        let cursor = self.next_cursor.as_deref();
        if self.truncated != cursor.is_some()
            || self
                .next_cursor_b64
                .as_deref()
                .map(decode)
                .transpose()
                .map_err(|_| Failure::protocol())?
                .as_deref()
                != cursor
            || cursor.is_some_and(|c| c.is_empty())
        {
            return Err(Failure::protocol());
        }
        let requested: &[Direction] = match self.direction {
            Out => &[Out],
            In => &[In],
            Both => &[Out, In],
        };
        let completed = if !self.truncated {
            requested.len()
        } else if self.direction == Both
            && cursor.and_then(|c| c.first()) == Some(&EDGE_DIR_REVERSE)
        {
            1
        } else {
            0
        };
        if self.completed_directions != requested[..completed]
            || self.incomplete_directions != requested[completed..]
        {
            return Err(Failure::protocol());
        }
        Ok(())
    }
}

pub async fn neighbors(client: &mut Client, query: Neighbors) -> Result<Value> {
    let node = bytes(query.node_id_utf8.as_deref(), query.node_id_b64.as_deref())?;
    let label = filter(
        query.rel_filter_utf8.as_deref(),
        query.rel_filter_b64.as_deref(),
    )?;
    let limit = query.limit.unwrap_or(NeighborQueryOptions::default().limit);
    budget(limit, query.max_bytes)?;
    if let Some(cursor) = &query.after_cursor_b64 {
        if decode(cursor)?.is_empty() {
            return Err(Failure::input("empty_cursor"));
        }
    }
    let req = ReadRequest::post("/v2/index/graph/neighbors", &query)?;
    let page: NeighborPage = client.send_idempotent(&req).await?.json()?;
    page.check_cursor()?;
    if page.direction != query.direction
        || page.edges.len() > limit
        || (page.truncated && query.after_cursor_b64 == page.next_cursor_b64)
    {
        return Err(Failure::protocol());
    }
    for edge in &page.edges {
        let anchor = match edge.direction {
            Out => &edge.src_id,
            In => &edge.dst_id,
            Both => return Err(Failure::protocol()),
        };
        if anchor != &node
            || (query.direction != Both && query.direction != edge.direction)
            || label.as_ref().is_some_and(|v| v != &edge.rel_label)
        {
            return Err(Failure::protocol());
        }
    }
    Ok(json!({"ok":true,"result":page}))
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct FrontierId {
    #[serde(skip_serializing_if = "Option::is_none")]
    utf8: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    b64: Option<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Floor {
    generation: u64,
    index: u64,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Batch {
    namespace: String,
    index_id: String,
    frontier: Vec<FrontierId>,
    #[serde(default = "both")]
    direction: Direction,
    #[serde(skip_serializing_if = "Option::is_none")]
    rel_filter_utf8: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rel_filter_b64: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    after_cursor: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    limit: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_bytes: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    min_position: Option<Floor>,
    #[serde(skip_serializing_if = "Option::is_none")]
    retain_ms: Option<u64>,
}

// Require the pin even on the last page, where the server releases the cut.
#[derive(Deserialize, Serialize)]
struct Position {
    group: GroupId,
    generation: u64,
    term: u64,
    index: u64,
    pin: u64,
}

#[derive(Deserialize, Serialize)]
struct BatchPage {
    read_cut: Position,
    frontier: Vec<Vec<u8>>,
    denied_frontier: Vec<Vec<u8>>,
    duplicate_frontier: usize,
    edges: Vec<LogicalEdge>,
    views: Vec<TraversalView>,
    redacted_views: usize,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    next_cursor: Option<String>,
    truncated: bool,
    posting_bytes: usize,
    limit: usize,
    max_bytes: usize,
}

impl BatchPage {
    fn check_views(&self, direction: Direction, label: Option<&[u8]>) -> Result<()> {
        let mut seen = vec![false; self.edges.len()];
        let mut identities = BTreeSet::new();
        for edge in &self.edges {
            if !identities.insert(edge.identity()) || label.is_some_and(|l| l != edge.rel_label) {
                return Err(Failure::protocol());
            }
        }
        for view in &self.views {
            let edge = self.edges.get(view.edge).ok_or_else(Failure::protocol)?;
            let (from, to) = match view.direction {
                Out if edge.out_indexed => (&edge.src_id, &edge.dst_id),
                In if edge.in_indexed => (&edge.dst_id, &edge.src_id),
                _ => return Err(Failure::protocol()),
            };
            if from != &view.frontier_id
                || to != &view.neighbor_id
                || self.frontier.binary_search(from).is_err()
                || (direction != Both && direction != view.direction)
            {
                return Err(Failure::protocol());
            }
            seen[view.edge] = true;
        }
        if seen.contains(&false) {
            return Err(Failure::protocol());
        }
        Ok(())
    }
}

pub async fn batch(client: &mut Client, query: Batch) -> Result<Value> {
    let defaults = BatchNeighborOptions::default();
    let limit = query.limit.unwrap_or(defaults.limit);
    let max_bytes = query.max_bytes.unwrap_or(defaults.max_bytes);
    budget(limit, Some(max_bytes))?;
    if query.frontier.len() > MAX_BATCH_FRONTIER || query.after_cursor.as_deref() == Some("") {
        return Err(Failure::input("invalid_frontier_or_cursor"));
    }
    let label = filter(
        query.rel_filter_utf8.as_deref(),
        query.rel_filter_b64.as_deref(),
    )?;
    let mut nodes = query
        .frontier
        .iter()
        .map(|id| bytes(id.utf8.as_deref(), id.b64.as_deref()))
        .collect::<Result<BTreeSet<_>>>()?;
    let req = ReadRequest::post("/v2/index/graph/batch-neighbors", &query)?;
    let page: BatchPage = client.send_idempotent(&req).await?.json()?;
    if page.read_cut.pin == 0
        || page.limit != limit
        || page.max_bytes != max_bytes
        || page.posting_bytes > max_bytes
        || page.views.len() > limit
        || page.redacted_views > limit - page.views.len()
        || page.duplicate_frontier != query.frontier.len() - nodes.len()
        || page.truncated != page.next_cursor.is_some()
        || page.next_cursor.as_deref() == Some("")
        || (page.truncated && page.next_cursor == query.after_cursor)
        || query.min_position.is_some_and(|f| {
            page.read_cut.generation != f.generation || page.read_cut.index < f.index
        })
    {
        return Err(Failure::protocol());
    }
    for group in [&page.frontier, &page.denied_frontier] {
        if !group.is_sorted() || group.iter().any(|id| !nodes.remove(id)) {
            return Err(Failure::protocol());
        }
    }
    if !nodes.is_empty() {
        return Err(Failure::protocol());
    }
    page.check_views(query.direction, label.as_deref())?;
    Ok(json!({"ok":true,"result":page}))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn graph_limits_and_distinct_cursor_shapes() {
        assert!(budget(1, Some(MAX_BYTES)).is_ok());
        assert!(budget(0, None).is_err());
        assert!(budget(1, Some(MAX_BYTES + 1)).is_err());
        assert!(filter(Some("x"), Some("eA==")).is_err());
        for bad in [
            json!({"after_cursor":"token"}),
            json!({"direction":"out"}),
            json!({"limit":"4"}),
        ] {
            let mut q = json!({"namespace":"n","index_id":"i","node_id_utf8":"x"});
            q.as_object_mut()
                .unwrap()
                .extend(bad.as_object().unwrap().clone());
            assert!(serde_json::from_value::<Neighbors>(q).is_err());
        }
        assert!(serde_json::from_value::<Batch>(
            json!({"namespace":"n","index_id":"i","frontier":[],"after_cursor_b64":"AA=="})
        )
        .is_err());
    }
}
