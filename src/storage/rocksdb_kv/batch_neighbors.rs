//! Cut-bound batch expansion of a graph frontier with both views of each logical edge.

use std::cmp::Ordering;
use std::collections::HashMap;

use rocksdb::{Direction, IteratorMode, ReadOptions};

use crate::index::{
    build_neighbor_seek_key, decode_batch_cursor, decode_edge_suffix, direction_tags,
    encode_batch_cursor, encode_edge_key, encode_edge_seek_prefix, encode_index_prefix,
    validate_index_id, BatchNeighborOptions, EDGE_DIR_FORWARD, EDGE_DIR_REVERSE,
    MAX_BATCH_FRONTIER,
};
use crate::storage::constants::CF_IDX_EDGE;
use crate::storage::rocksdb_kv::helpers::map_rocksdb_err;
use crate::storage::rocksdb_kv::state::RocksDbStorage;
use crate::storage::snapshot::OwnedSnapshot;
use crate::types::{
    validate_key, validate_namespace, BatchNeighborPage, GraphDirection, LogicalEdge, MembusError,
    TraversalView, MAX_KEY_BYTES,
};

use super::index_apply::GraphMetadata;

const MAX_BATCH_BYTES: usize = 64 * 1024 * 1024;
const MAX_BATCH_CURSOR_BYTES: usize = 4 * MAX_KEY_BYTES + 64;

type EdgeIdentity = (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>);

/// Fixed inputs shared by every per-node scan of one batch request.
struct BatchScope<'a> {
    snapshot: &'a OwnedSnapshot,
    namespace: &'a str,
    index_id: &'a str,
    rel_filter: Option<&'a [u8]>,
    owner_visible: &'a dyn Fn(&[u8]) -> bool,
}

/// Page under construction. `examined` counts every posting read, including redacted ones, so
/// the page budget bounds work as well as output.
struct PageBuilder<'a> {
    limit: usize,
    max_bytes: usize,
    metadata: GraphMetadata<'a>,
    examined: usize,
    posting_bytes: usize,
    redacted_views: usize,
    edges: Vec<LogicalEdge>,
    by_identity: HashMap<EdgeIdentity, usize>,
    views: Vec<TraversalView>,
    last_cursor: Option<Vec<u8>>,
    truncated: bool,
}

enum Step {
    Continue,
    Stop,
}

impl<'a> PageBuilder<'a> {
    fn new(options: &BatchNeighborOptions, metadata: GraphMetadata<'a>) -> Self {
        Self {
            limit: options.limit,
            max_bytes: options.max_bytes,
            metadata,
            examined: 0,
            posting_bytes: 0,
            redacted_views: 0,
            edges: Vec::new(),
            by_identity: HashMap::new(),
            views: Vec::new(),
            last_cursor: None,
            truncated: false,
        }
    }

    fn push(
        &mut self,
        node: &[u8],
        dir_tag: u8,
        suffix: &[u8],
        inline: &[u8],
        owner_visible: &dyn Fn(&[u8]) -> bool,
    ) -> Result<Step, MembusError> {
        if self.examined >= self.limit {
            self.truncated = true;
            return Ok(Step::Stop);
        }
        let (first, rel_label, second, owner_key) = decode_edge_suffix(suffix)?;
        let visible = owner_visible(&owner_key);
        if visible {
            let meta = self.metadata.resolve(&owner_key, inline)?;
            let bytes = first.len() + rel_label.len() + second.len() + owner_key.len() + meta.len();
            if bytes > self.max_bytes - self.posting_bytes {
                if self.views.is_empty() {
                    // Returning an empty page here would hand back a cursor that cannot
                    // advance past this posting, so refuse with the size that would.
                    return Err(MembusError::SizeBudgetTooSmall {
                        budget: "max_bytes".to_owned(),
                        required_bytes: bytes as u64,
                        max_bytes: self.max_bytes as u64,
                    });
                }
                self.truncated = true;
                return Ok(Step::Stop);
            }
            self.posting_bytes += bytes;
            let (src_id, dst_id, direction) = if dir_tag == EDGE_DIR_FORWARD {
                (first, second, GraphDirection::Out)
            } else {
                (second, first, GraphDirection::In)
            };
            let neighbor_id = if direction == GraphDirection::Out {
                dst_id.clone()
            } else {
                src_id.clone()
            };
            let identity = (src_id, rel_label, dst_id, owner_key);
            let edge = Self::edge_index(&mut self.by_identity, &mut self.edges, identity, meta);
            self.views.push(TraversalView {
                frontier_id: node.to_vec(),
                direction,
                neighbor_id,
                edge,
                position: encode_batch_cursor(node, dir_tag, suffix),
            });
        } else {
            self.redacted_views += 1;
        }
        self.examined += 1;
        self.last_cursor = Some(encode_batch_cursor(node, dir_tag, suffix));
        Ok(Step::Continue)
    }

    fn edge_index(
        by_identity: &mut HashMap<EdgeIdentity, usize>,
        edges: &mut Vec<LogicalEdge>,
        identity: EdgeIdentity,
        meta: &[u8],
    ) -> usize {
        if let Some(&idx) = by_identity.get(&identity) {
            return idx;
        }
        let idx = edges.len();
        let (src_id, rel_label, dst_id, owner_key) = identity.clone();
        edges.push(LogicalEdge {
            src_id,
            rel_label,
            dst_id,
            owner_key,
            meta: meta.to_vec(),
            out_indexed: false,
            in_indexed: false,
        });
        by_identity.insert(identity, idx);
        idx
    }
}

/// A truncated page must hand back a cursor strictly past the one it resumed from.
fn ensure_progress(after: Option<&[u8]>, next: Option<&[u8]>) -> Result<(), MembusError> {
    let advanced = match (after, next) {
        (_, None) => false,
        (None, Some(_)) => true,
        (Some(after), Some(next)) => decode_batch_cursor(next)? > decode_batch_cursor(after)?,
    };
    if advanced {
        Ok(())
    } else {
        Err(MembusError::Corruption(
            "batch neighbor page did not advance its cursor".to_owned(),
        ))
    }
}

/// Where a frontier node starts scanning, relative to a continuation cursor.
fn node_resume<'a>(
    node: &[u8],
    resume: Option<&'a (Vec<u8>, u8, Vec<u8>)>,
) -> Option<Option<(u8, &'a [u8])>> {
    match resume {
        None => Some(None),
        Some((resume_node, dir, suffix)) => match node.cmp(resume_node.as_slice()) {
            Ordering::Less => None,
            Ordering::Equal => Some(Some((*dir, suffix.as_slice()))),
            Ordering::Greater => Some(None),
        },
    }
}

impl RocksDbStorage {
    fn validate_batch_request(
        &self,
        namespace: &str,
        index_id: &str,
        frontier: &[Vec<u8>],
        options: &BatchNeighborOptions,
    ) -> Result<(), MembusError> {
        validate_namespace(namespace)?;
        validate_index_id(index_id)?;
        if let Some(rel) = &options.rel_filter {
            validate_key(rel)?;
        }
        if frontier.len() > MAX_BATCH_FRONTIER {
            return Err(MembusError::InvalidArgument(format!(
                "batch neighbor frontier {} exceeds {MAX_BATCH_FRONTIER}",
                frontier.len()
            )));
        }
        frontier.iter().try_for_each(|id| validate_key(id))?;
        if options.limit == 0 || options.limit > self.config.max_scan_limit {
            return Err(MembusError::InvalidArgument(format!(
                "batch neighbor limit must be in 1..={}",
                self.config.max_scan_limit
            )));
        }
        if options.max_bytes == 0 || options.max_bytes > MAX_BATCH_BYTES {
            return Err(MembusError::InvalidArgument(format!(
                "batch neighbor max_bytes must be in 1..={MAX_BATCH_BYTES}"
            )));
        }
        if let Some(cursor) = &options.after_cursor {
            if cursor.len() > MAX_BATCH_CURSOR_BYTES {
                return Err(MembusError::InvalidArgument(format!(
                    "batch neighbor cursor length {} exceeds {MAX_BATCH_CURSOR_BYTES}",
                    cursor.len()
                )));
            }
        }
        Ok(())
    }

    pub(crate) fn batch_neighbors_impl(
        &self,
        snapshot: &OwnedSnapshot,
        namespace: &str,
        index_id: &str,
        frontier: &[Vec<u8>],
        options: &BatchNeighborOptions,
        owner_visible: &dyn Fn(&[u8]) -> bool,
    ) -> Result<BatchNeighborPage, MembusError> {
        snapshot.verify_owner(&self.db)?;
        self.validate_batch_request(namespace, index_id, frontier, options)?;
        let dirs = direction_tags(options.direction);
        let resume = options
            .after_cursor
            .as_deref()
            .map(decode_batch_cursor)
            .transpose()?;
        if let Some((_, dir, _)) = &resume {
            if !dirs.contains(dir) {
                return Err(MembusError::InvalidArgument(format!(
                    "batch neighbor cursor direction tag 0x{dir:02x} is invalid for {:?}",
                    options.direction
                )));
            }
        }

        let mut nodes = frontier.to_vec();
        nodes.sort_unstable();
        nodes.dedup();
        let duplicate_frontier = frontier.len() - nodes.len();

        let scope = BatchScope {
            snapshot,
            namespace,
            index_id,
            rel_filter: options.rel_filter.as_deref(),
            owner_visible,
        };
        let mut page = PageBuilder::new(options, GraphMetadata::new(self, snapshot, namespace)?);
        'nodes: for node in &nodes {
            let Some(start) = node_resume(node, resume.as_ref()) else {
                continue;
            };
            for &dir_tag in dirs {
                let resume_suffix = match start {
                    Some((dir, _)) if dir_tag < dir => continue,
                    Some((dir, suffix)) if dir_tag == dir => Some(suffix),
                    _ => None,
                };
                let step = self.scan_node_view(&scope, node, dir_tag, resume_suffix, &mut page)?;
                if matches!(step, Step::Stop) {
                    break 'nodes;
                }
            }
        }
        if page.truncated {
            ensure_progress(options.after_cursor.as_deref(), page.last_cursor.as_deref())?;
        }
        self.mark_indexed_views(snapshot, namespace, index_id, &mut page.edges)?;

        Ok(BatchNeighborPage {
            frontier: nodes,
            duplicate_frontier,
            edges: page.edges,
            views: page.views,
            redacted_views: page.redacted_views,
            next_cursor: if page.truncated {
                page.last_cursor
            } else {
                None
            },
            truncated: page.truncated,
            snapshot_seq: snapshot.snapshot_seq(),
            posting_bytes: page.posting_bytes,
        })
    }

    fn scan_node_view(
        &self,
        scope: &BatchScope<'_>,
        node: &[u8],
        dir_tag: u8,
        resume_suffix: Option<&[u8]>,
        page: &mut PageBuilder<'_>,
    ) -> Result<Step, MembusError> {
        let deadline = self.query_deadline();
        let ns_idx_prefix = encode_index_prefix(scope.namespace, scope.index_id);
        let seek_prefix = encode_edge_seek_prefix(
            scope.namespace,
            scope.index_id,
            dir_tag,
            node,
            scope.rel_filter,
        );
        let seek_key = build_neighbor_seek_key(
            &ns_idx_prefix,
            dir_tag,
            &seek_prefix,
            resume_suffix.map(|_| dir_tag),
            resume_suffix,
        );
        let idx_edge_cf = self.cf(CF_IDX_EDGE)?;
        let mut read_opts = ReadOptions::default();
        read_opts.fill_cache(false);
        let iter = scope.snapshot.inner().iterator_cf_opt(
            &idx_edge_cf,
            read_opts,
            IteratorMode::From(&seek_key, Direction::Forward),
        );
        for (step, item) in iter.enumerate() {
            if step & 63 == 0 {
                Self::check_query_deadline(deadline)?;
            }
            let (raw_k, raw_v) = item.map_err(map_rocksdb_err)?;
            if !raw_k.starts_with(&seek_prefix) {
                break;
            }
            let suffix = &raw_k[ns_idx_prefix.len() + 1..];
            let step = page.push(node, dir_tag, suffix, &raw_v, scope.owner_visible)?;
            if matches!(step, Step::Stop) {
                return Ok(Step::Stop);
            }
        }
        Ok(Step::Continue)
    }

    /// Confirm both indexed views of every returned logical edge in the same snapshot.
    fn mark_indexed_views(
        &self,
        snapshot: &OwnedSnapshot,
        namespace: &str,
        index_id: &str,
        edges: &mut [LogicalEdge],
    ) -> Result<(), MembusError> {
        if edges.is_empty() {
            return Ok(());
        }
        let idx_edge_cf = self.cf(CF_IDX_EDGE)?;
        let keys: Vec<Vec<u8>> = edges
            .iter()
            .flat_map(|e| {
                [
                    encode_edge_key(
                        namespace,
                        index_id,
                        EDGE_DIR_FORWARD,
                        &e.src_id,
                        &e.rel_label,
                        &e.dst_id,
                        &e.owner_key,
                    ),
                    encode_edge_key(
                        namespace,
                        index_id,
                        EDGE_DIR_REVERSE,
                        &e.dst_id,
                        &e.rel_label,
                        &e.src_id,
                        &e.owner_key,
                    ),
                ]
            })
            .collect();
        let mut results = snapshot
            .inner()
            .multi_get_cf(keys.iter().map(|k| (&idx_edge_cf, k.as_slice())))
            .into_iter();
        let mut present = || -> Result<bool, MembusError> {
            match results.next() {
                Some(res) => Ok(res.map_err(map_rocksdb_err)?.is_some()),
                None => Err(MembusError::Storage(
                    "multi_get returned fewer results than keys".to_owned(),
                )),
            }
        };
        for edge in edges.iter_mut() {
            edge.out_indexed = present()?;
            edge.in_indexed = present()?;
        }
        Ok(())
    }
}
