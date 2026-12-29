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
            // The seek prefix fixes the direction and the strict suffix decoder consumed
            // the entire key. Only this admitted view proves presence on this page.
            if dir_tag == EDGE_DIR_FORWARD {
                self.edges[edge].out_indexed = true;
            } else {
                self.edges[edge].in_indexed = true;
            }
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

    /// Only look up directions not already seen in this snapshot's page.
    fn mark_indexed_views(
        &self,
        snapshot: &OwnedSnapshot,
        namespace: &str,
        index_id: &str,
        edges: &mut [LogicalEdge],
    ) -> Result<(), MembusError> {
        let mut pending = Vec::new();
        for edge in edges {
            // Each edge was admitted through at least one direction.
            let (tag, first, second, missing) = if !edge.out_indexed {
                (
                    EDGE_DIR_FORWARD,
                    &edge.src_id,
                    &edge.dst_id,
                    &mut edge.out_indexed,
                )
            } else if !edge.in_indexed {
                (
                    EDGE_DIR_REVERSE,
                    &edge.dst_id,
                    &edge.src_id,
                    &mut edge.in_indexed,
                )
            } else {
                continue;
            };
            let key = encode_edge_key(
                namespace,
                index_id,
                tag,
                first,
                &edge.rel_label,
                second,
                &edge.owner_key,
            );
            pending.push((key, missing));
        }
        if pending.is_empty() {
            return Ok(());
        }
        let idx_edge_cf = self.cf(CF_IDX_EDGE)?;
        let keys = pending
            .iter()
            .map(|(key, _)| (&idx_edge_cf, key.as_slice()));
        #[cfg(test)]
        let keys = tests::record_batch(keys);
        let results = snapshot.inner().multi_get_cf(keys);
        apply_presence(
            pending.into_iter().map(|(_, flag)| flag),
            results
                .into_iter()
                .map(|res| res.map(|v| v.is_some()).map_err(map_rocksdb_err)),
        )
    }
}

fn apply_presence<'a>(
    flags: impl Iterator<Item = &'a mut bool>,
    mut results: impl Iterator<Item = Result<bool, MembusError>>,
) -> Result<(), MembusError> {
    for flag in flags {
        *flag = results.next().ok_or_else(|| {
            MembusError::Storage("multi_get returned fewer results than keys".to_owned())
        })??;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::{NoopPublisher, StorageConfig, StorageEngine};
    use crate::types::{Ack, ExpectedVersion, GraphEdgeEntry, IndexMutations};
    use std::cell::RefCell;
    use std::sync::Arc;

    type Batch = Vec<Vec<u8>>;
    thread_local! {
        static CALLS: RefCell<Vec<Batch>> = const { RefCell::new(Vec::new()) };
    }

    // Count calls even for an empty iterator, and keys as RocksDB consumes them.
    pub(super) fn record_batch<'a, C>(
        keys: impl Iterator<Item = (C, &'a [u8])>,
    ) -> impl Iterator<Item = (C, &'a [u8])> {
        CALLS.with_borrow_mut(|calls| calls.push(Vec::new()));
        keys.inspect(|(_, k)| {
            CALLS.with_borrow_mut(|calls| calls.last_mut().unwrap().push(k.to_vec()));
        })
    }

    const NS: &str = "graph";
    const IDX: &str = "links";

    fn open(dir: &tempfile::TempDir) -> RocksDbStorage {
        RocksDbStorage::open(
            dir.path(),
            StorageConfig::default(),
            Arc::new(NoopPublisher),
        )
        .unwrap()
    }

    fn put(store: &RocksDbStorage, owner: &[u8], src: &[u8], rel: &[u8], dst: &[u8]) {
        let indexes = IndexMutations {
            ordered: vec![],
            edges: vec![GraphEdgeEntry {
                index_id: IDX.into(),
                src_id: src.to_vec(),
                rel_label: rel.to_vec(),
                dst_id: dst.to_vec(),
                meta: b"m".to_vec(),
            }],
        };
        store
            .put_indexed(
                NS,
                owner,
                b"owner",
                Ack::Fast,
                ExpectedVersion::Any,
                Some(&indexes),
                None,
            )
            .unwrap();
    }

    // Independent of the production seek and key builders.
    const PREFIX: &[u8] = b"\0\0\0\x05graph\0\0\0\x05links";
    fn key(tag: u8, src: &[u8], rel: &[u8], dst: &[u8], owner: &[u8]) -> Vec<u8> {
        let (a, b) = if tag == b'F' { (src, dst) } else { (dst, src) };
        let mut raw = PREFIX.to_vec();
        raw.push(tag);
        for field in [a, rel, b, owner] {
            for &byte in field {
                raw.push(byte);
                if byte == 0 {
                    raw.push(255);
                }
            }
            raw.extend_from_slice(&[0, 0]);
        }
        raw
    }

    fn page(
        store: &RocksDbStorage,
        snap: &OwnedSnapshot,
        nodes: &[&[u8]],
        options: &BatchNeighborOptions,
        visible: &dyn Fn(&[u8]) -> bool,
        expected: &[Vec<u8>],
    ) -> BatchNeighborPage {
        let frontier: Vec<_> = nodes.iter().map(|node| node.to_vec()).collect();
        let _ = CALLS.take();
        let page = store
            .batch_neighbors(snap, NS, IDX, &frontier, options, visible)
            .unwrap();
        let calls = CALLS.take();
        if expected.is_empty() {
            assert!(calls.is_empty(), "{calls:?}");
        } else {
            assert_eq!(calls, [expected.to_vec()]);
        }
        assert_eq!(page.snapshot_seq, snap.snapshot_seq());
        let cf = store.cf(CF_IDX_EDGE).unwrap();
        for edge in &page.edges {
            let (src, rel, dst, owner) = edge.identity();
            let exists = |tag| {
                snap.inner()
                    .get_cf(&cf, key(tag, src, rel, dst, owner))
                    .unwrap()
                    .is_some()
            };
            assert_eq!(
                (edge.out_indexed, edge.in_indexed),
                (exists(b'F'), exists(b'R'))
            );
        }
        for view in &page.views {
            let (node, tag, suffix) = decode_batch_cursor(&view.position).unwrap();
            let (src, rel, dst, owner) = page.edges[view.edge].identity();
            let (first, second, direction) = if tag == b'F' {
                (src, dst, GraphDirection::Out)
            } else {
                (dst, src, GraphDirection::In)
            };
            assert_eq!(node, first);
            assert_eq!(view.frontier_id, node);
            assert_eq!(view.neighbor_id, second);
            assert_eq!(view.direction, direction);
            assert_eq!(
                [PREFIX, &[tag], &suffix].concat(),
                key(tag, src, rel, dst, owner)
            );
        }
        page
    }

    #[test]
    fn admitted_directions_are_local_to_the_page_and_cut() {
        let dir = tempfile::tempdir().unwrap();
        let store = open(&dir);
        let (src, rel, dst, owner) = (b"z\0\xff", b"r\xff\0", b"a\0\xff", b"o\0\xff");
        put(&store, owner, src, rel, dst);
        put(&store, b"other", src, b"r\xff\0x", dst);
        let f = key(b'F', src, rel, dst, owner);
        let r = key(b'R', src, rel, dst, owner);
        let cf = store.cf(CF_IDX_EDGE).unwrap();
        store.db.put_cf(&cf, &r, b"R").unwrap();
        let paired = store.open_snapshot().unwrap();
        let nodes: &[&[u8]] = &[src, dst, src];
        let opts = BatchNeighborOptions {
            rel_filter: Some(rel.to_vec()),
            ..Default::default()
        };
        let full = page(&store, &paired, nodes, &opts, &|_| true, &[]);
        assert_eq!(full.duplicate_frontier, 1);
        assert_eq!(full.edges.len(), 1);
        assert_eq!(full.edges[0].meta, b"R");
        assert_eq!(full.views.len(), 2);
        assert_eq!(full.views[0].direction, GraphDirection::In);
        assert_eq!(full.views[1].direction, GraphDirection::Out);
        assert_eq!(full.posting_bytes, 26);
        for (direction, missing) in [(GraphDirection::Out, &r), (GraphDirection::In, &f)] {
            let one = BatchNeighborOptions {
                direction,
                ..opts.clone()
            };
            let single = page(
                &store,
                &paired,
                nodes,
                &one,
                &|_| true,
                std::slice::from_ref(missing),
            );
            assert_eq!(single.views.len(), 1);
            assert_eq!(single.views[0].direction, direction);
        }
        let hidden = page(&store, &paired, nodes, &opts, &|_| false, &[]);
        assert_eq!(hidden.redacted_views, 2);
        assert!(hidden.edges.is_empty() && hidden.views.is_empty());
        assert!(page(&store, &paired, &[], &opts, &|_| true, &[])
            .edges
            .is_empty());

        // Keep the owner and reverse view intact. A live point read would now disagree.
        store.db.delete_cf(&cf, &f).unwrap();
        for (limit, max_bytes) in [(1, 1024), (8, 13)] {
            let mut split = BatchNeighborOptions {
                limit,
                max_bytes,
                ..opts.clone()
            };
            let first = page(
                &store,
                &paired,
                nodes,
                &split,
                &|_| true,
                std::slice::from_ref(&f),
            );
            assert_eq!(first.edges, full.edges);
            assert_eq!(first.views, full.views[..1]);
            assert!(first.truncated);
            assert_eq!(first.next_cursor.as_ref(), Some(&first.views[0].position));
            split.after_cursor = first.next_cursor;
            let last = page(
                &store,
                &paired,
                nodes,
                &split,
                &|_| true,
                std::slice::from_ref(&r),
            );
            assert_eq!(last.views, full.views[1..]);
            assert_eq!(last.edges[0].meta, b"m");
            assert!(!last.truncated && last.next_cursor.is_none());
            assert_eq!(first.posting_bytes + last.posting_bytes, full.posting_bytes);
        }
        let fresh = store.open_snapshot().unwrap();
        let survivor = page(&store, &fresh, nodes, &opts, &|_| true, &[f]);
        assert_eq!(survivor.views, full.views[..1]);
        assert!(!survivor.edges[0].out_indexed && survivor.edges[0].in_indexed);
    }

    #[test]
    fn one_batch_skips_paired_edges_and_preserves_result_order() {
        let dir = tempfile::tempdir().unwrap();
        let store = open(&dir);
        let cf = store.cf(CF_IDX_EDGE).unwrap();
        put(&store, b"one", b"z", b"r", b"a");
        put(&store, b"two", b"b", b"r", b"b");
        put(&store, b"three", b"c", b"r", b"d");
        let f = key(b'F', b"z", b"r", b"a", b"one");
        let r = key(b'R', b"c", b"r", b"d", b"three");
        store.db.put_cf(&cf, &f, b"").unwrap();
        let old = store.open_snapshot().unwrap();
        store.db.delete_cf(&cf, &r).unwrap();
        let fresh = store.open_snapshot().unwrap();
        let opts = BatchNeighborOptions::default();
        let run = |snap, nodes: &[&[u8]], keys: &[Vec<u8>]| {
            page(&store, snap, nodes, &opts, &|_| true, keys)
        };
        let both = run(&old, &[b"b"], &[]);
        assert_eq!(both.views.len(), 2);
        assert_eq!(both.edges.len(), 1);
        let earlier = run(&old, &[b"c"], std::slice::from_ref(&r));
        assert!(earlier.edges[0].in_indexed);
        let mixed = run(&fresh, &[b"a", b"b", b"c", b"d"], &[f, r]);
        assert_eq!(mixed.views.len(), 4);
        let flags: Vec<_> = mixed
            .edges
            .iter()
            .map(|e| (e.out_indexed, e.in_indexed))
            .collect();
        assert_eq!(flags, [(true, true), (true, true), (true, false)]);
    }

    #[test]
    fn distinct_owners_labels_and_reciprocals_cannot_supply_a_missing_side() {
        let dir = tempfile::tempdir().unwrap();
        let store = open(&dir);
        let cf = store.cf(CF_IDX_EDGE).unwrap();
        put(&store, b"one", b"a", b"r", b"b");
        put(&store, b"two", b"a", b"r", b"b");
        // Same owner, but a different label or orientation.
        for &tag in b"FR" {
            for (src, rel, dst) in [(b"a", b"s", b"b"), (b"b", b"r", b"a")] {
                store
                    .db
                    .put_cf(&cf, key(tag, src, rel, dst, b"one"), b"m")
                    .unwrap();
            }
        }
        let r = key(b'R', b"a", b"r", b"b", b"one");
        let f = key(b'F', b"a", b"r", b"b", b"two");
        store.db.delete_cf(&cf, &r).unwrap();
        store.db.delete_cf(&cf, &f).unwrap();
        let snap = store.open_snapshot().unwrap();
        let opts = BatchNeighborOptions::default();
        let result = page(&store, &snap, &[b"a", b"b"], &opts, &|_| true, &[r, f]);
        assert_eq!(result.edges.len(), 4);
        assert_eq!(result.views.len(), 6);
        assert_eq!(result.edges[0].owner_key, b"one");
        assert!(!result.edges[0].in_indexed);
        assert_eq!(result.edges[3].owner_key, b"two");
        assert!(!result.edges[3].out_indexed);
    }

    #[test]
    fn malformed_postings_still_fail_before_companion_reads() {
        let dir = tempfile::tempdir().unwrap();
        let store = open(&dir);
        let cf = store.cf(CF_IDX_EDGE).unwrap();
        let valid = key(b'F', b"a", b"r", b"b", b"one");
        for tail in [&b"\0"[..], b"\0\x01", b"x", b"\0\0x", b"\0\0\0\0"] {
            let mut raw = valid[..valid.len() - 2].to_vec();
            raw.extend_from_slice(tail);
            store.db.put_cf(&cf, &raw, b"m").unwrap();
            let snap = store.open_snapshot().unwrap();
            let _ = CALLS.take();
            let result = store.batch_neighbors(
                &snap,
                NS,
                IDX,
                &[b"a".to_vec()],
                &BatchNeighborOptions::default(),
                &|_| true,
            );
            assert!(matches!(result, Err(MembusError::Corruption(_))));
            assert!(CALLS.take().is_empty());
            store.db.delete_cf(&cf, &raw).unwrap();
        }
    }

    #[test]
    fn missing_results_and_storage_errors_are_not_absence() {
        let mut flags = [false, false];
        let short = apply_presence(flags.iter_mut(), [Ok(true)].into_iter());
        assert!(
            matches!(short, Err(MembusError::Storage(msg)) if msg == "multi_get returned fewer results than keys")
        );
        assert_eq!(flags, [true, false]);
        let error = MembusError::Corruption("read failed".into());
        let failed = apply_presence(flags.iter_mut(), std::iter::once(Err(error)));
        assert!(matches!(failed, Err(MembusError::Corruption(msg)) if msg == "read failed"));
    }
}
