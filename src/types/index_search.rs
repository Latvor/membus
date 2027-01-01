use serde::{Deserialize, Serialize};

use super::core::{validate_namespace, CommitResult, MembusError, WriteMutation, MAX_KEY_BYTES};

/// Client-emitted ordered secondary index entry stored in `idx_ord`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrderedIndexEntry {
    pub index_id: String,
    pub sort_key: Vec<u8>,
    pub summary: Vec<u8>,
}

/// Client-emitted labeled directed graph edge stored bidirectionally in `idx_edge`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphEdgeEntry {
    pub index_id: String,
    pub src_id: Vec<u8>,
    pub rel_label: Vec<u8>,
    pub dst_id: Vec<u8>,
    pub meta: Vec<u8>,
}

/// Optional declarative index postings emitted atomically alongside a primary KV mutation.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexMutations {
    pub ordered: Vec<OrderedIndexEntry>,
    pub edges: Vec<GraphEdgeEntry>,
}

impl IndexMutations {
    pub fn is_empty(&self) -> bool {
        self.ordered.is_empty() && self.edges.is_empty()
    }
}

/// A transaction mutation optionally carrying secondary index postings and search ops.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexedMutation {
    pub mutation: WriteMutation,
    pub indexes: Option<IndexMutations>,
    pub search_op: Option<SearchLogOp>,
}

/// Traversal direction for graph neighbor queries and multi-hop BFS.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum GraphDirection {
    Out = 1,
    In = 2,
    Both = 3,
}

impl GraphDirection {
    pub fn from_u8(raw: u8) -> Result<Self, MembusError> {
        match raw {
            1 => Ok(Self::Out),
            2 => Ok(Self::In),
            3 => Ok(Self::Both),
            other => Err(MembusError::Protocol(format!(
                "unknown graph direction: {other}"
            ))),
        }
    }
}

/// A decoded entry from an ordered secondary index query.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrderedIndexHit {
    pub sort_key: Vec<u8>,
    pub primary_key: Vec<u8>,
    pub summary: Vec<u8>,
}

/// Stateless keyset-paginated ordered index scan result pinned to an MVCC snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrderedIndexPage {
    pub entries: Vec<OrderedIndexHit>,
    pub next_cursor: Option<Vec<u8>>,
    pub truncated: bool,
    pub snapshot_seq: u64,
    /// Server-maintained monotonic version of `(namespace, index_id)` at `snapshot_seq`
    /// (`0` if the index has never been mutated).
    #[serde(default)]
    pub index_version: u64,
}

/// A decoded bidirectional adjacency edge returned from graph queries.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphEdgeRecord {
    pub src_id: Vec<u8>,
    pub rel_label: Vec<u8>,
    pub dst_id: Vec<u8>,
    pub direction: GraphDirection,
    pub meta: Vec<u8>,
}

/// Keyset-paginated single-hop graph neighbor query result.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NeighborPage {
    pub edges: Vec<GraphEdgeRecord>,
    pub next_cursor: Option<Vec<u8>>,
    pub truncated: bool,
    pub snapshot_seq: u64,
}

/// An adjacency posting and the primary key that emitted it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphPosting {
    pub owner_key: Vec<u8>,
    pub edge: GraphEdgeRecord,
}

/// A bounded page from a graph index at the supplied storage snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphPostingPage {
    pub postings: Vec<GraphPosting>,
    pub next_cursor: Option<Vec<u8>>,
    pub truncated: bool,
    pub snapshot_seq: u64,
    pub posting_bytes: usize,
}

/// One logical directed edge `src_id -[rel_label]-> dst_id` emitted by `owner_key`.
///
/// The edge is indexed twice: an `Out` view keyed at `src_id` and an `In` view keyed at
/// `dst_id`. `out_indexed` / `in_indexed` report whether each view exists at the read cut.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogicalEdge {
    pub src_id: Vec<u8>,
    pub rel_label: Vec<u8>,
    pub dst_id: Vec<u8>,
    pub owner_key: Vec<u8>,
    pub meta: Vec<u8>,
    pub out_indexed: bool,
    pub in_indexed: bool,
}

impl LogicalEdge {
    /// Identity of the logical edge independent of the view it was reached through.
    pub fn identity(&self) -> (&[u8], &[u8], &[u8], &[u8]) {
        (&self.src_id, &self.rel_label, &self.dst_id, &self.owner_key)
    }
}

/// One traversal of a [`LogicalEdge`] from a frontier node.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraversalView {
    pub frontier_id: Vec<u8>,
    /// `Out` when the frontier node is the source, `In` when it is the destination.
    pub direction: GraphDirection,
    pub neighbor_id: Vec<u8>,
    /// Index into the page's `edges`.
    pub edge: usize,
    /// Storage continuation position of this view. Not part of the wire format.
    #[serde(skip)]
    pub position: Vec<u8>,
}

/// Budgeted options for expanding a whole frontier in one call at one read cut.
///
/// Frontier IDs are deduplicated and visited in byte order; per node `Out` views (forward
/// postings) precede `In` views (reverse postings). `limit` bounds the postings examined and
/// `max_bytes` the bytes returned, so a page has a deterministic end and continuation cursor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BatchNeighborOptions {
    pub direction: GraphDirection,
    pub rel_filter: Option<Vec<u8>>,
    pub after_cursor: Option<Vec<u8>>,
    pub limit: usize,
    pub max_bytes: usize,
}

impl Default for BatchNeighborOptions {
    fn default() -> Self {
        Self {
            direction: GraphDirection::Both,
            rel_filter: None,
            after_cursor: None,
            limit: 256,
            max_bytes: 1024 * 1024,
        }
    }
}

/// A budgeted page of one-hop expansions for a deduplicated frontier at one read cut.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchNeighborPage {
    /// Unique frontier IDs, sorted, that this page expanded.
    pub frontier: Vec<Vec<u8>>,
    pub duplicate_frontier: usize,
    /// Logical edges referenced by `views`, each listed once.
    pub edges: Vec<LogicalEdge>,
    pub views: Vec<TraversalView>,
    /// Postings skipped because the caller may not read their owning record.
    pub redacted_views: usize,
    pub next_cursor: Option<Vec<u8>>,
    pub truncated: bool,
    pub snapshot_seq: u64,
    pub posting_bytes: usize,
}

/// Bounded multi-hop BFS traversal result executed strictly inside `idx_edge`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BfsResult {
    pub visited_nodes: Vec<Vec<u8>>,
    pub traversed_edges: Vec<GraphEdgeRecord>,
    pub frontier_nodes: Vec<Vec<u8>>,
    pub truncated: bool,
    pub snapshot_seq: u64,
}

/// Visibility policy controlling what fields may enter the embedded search index.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum SearchVisibility {
    Public = 0,
    MetadataOnly = 1,
    Sealed = 2,
}

impl SearchVisibility {
    pub fn from_u8(raw: u8) -> Result<Self, MembusError> {
        match raw {
            0 => Ok(Self::Public),
            1 => Ok(Self::MetadataOnly),
            2 => Ok(Self::Sealed),
            other => Err(MembusError::Protocol(format!(
                "unknown search visibility: {other}"
            ))),
        }
    }
}

/// Searchable document payload submitted to the embedded Tantivy engine.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchDocument {
    pub namespace: String,
    pub doc_id: String,
    pub kind: String,
    pub title: String,
    pub tags: Vec<String>,
    pub body: String,
    pub visibility: SearchVisibility,
}

/// Search mutation logged durably in `CF_LOG` for deterministic restart replay.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SearchLogOp {
    Index(SearchDocument),
    Delete { namespace: String, doc_id: String },
    RevokePrefix { namespace: String, prefix: String },
}

#[cfg(feature = "server")]
impl SearchLogOp {
    pub(crate) fn namespace(&self) -> &str {
        match self {
            Self::Index(doc) => &doc.namespace,
            Self::Delete { namespace, .. } | Self::RevokePrefix { namespace, .. } => namespace,
        }
    }
}

#[cfg(feature = "server")]
impl super::core::MutationOp {
    /// The overlay and log replay must project the same ordered stream. A plain
    /// removal retires the document identified by the exact namespace and key.
    /// Never guess a document ID for a binary key or replace an explicit operation.
    pub(crate) fn search_projection(
        &self,
        namespace: &str,
        key: &[u8],
        explicit: Option<SearchLogOp>,
    ) -> Option<SearchLogOp> {
        if explicit.is_some() || !matches!(self, Self::Remove) {
            return explicit;
        }
        let doc_id = std::str::from_utf8(key).ok()?;
        if doc_id.is_empty() || key.len() > MAX_KEY_BYTES || key.contains(&0) {
            return None;
        }
        Some(SearchLogOp::Delete {
            namespace: namespace.to_owned(),
            doc_id: doc_id.to_owned(),
        })
    }
}

/// One replayed search mutation with its durable commit sequence, intra-tx index, and DB epoch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SearchLogRecord {
    pub seq: u64,
    pub op_idx: u32,
    pub epoch: u64,
    pub op: SearchLogOp,
}

/// Paginated search log scan page returned by `StorageEngine::scan_search_log_after`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SearchLogPage {
    pub records: Vec<SearchLogRecord>,
    pub scanned_through_seq: u64,
}

/// Search execution mode supported by `SearchEngine`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum SearchMode {
    Bm25 = 1,
    LiteralSubstring = 2,
}

impl SearchMode {
    pub fn from_u8(raw: u8) -> Result<Self, MembusError> {
        match raw {
            1 => Ok(Self::Bm25),
            2 => Ok(Self::LiteralSubstring),
            other => Err(MembusError::Protocol(format!(
                "unknown search mode: {other}"
            ))),
        }
    }
}

/// Structured query submitted to `SearchEngine`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchQuery {
    pub query: String,
    pub mode: SearchMode,
    pub namespace: Option<String>,
    pub kind: Option<String>,
    pub limit: usize,
}

/// One ranked search hit returned across Tier-0 RAM overlay and Tantivy segments.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SearchHit {
    pub namespace: String,
    pub doc_id: String,
    pub kind: String,
    pub title: String,
    pub tags: Vec<String>,
    pub score: f32,
}

/// Search response page with Tantivy committed watermark.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SearchPage {
    pub hits: Vec<SearchHit>,
    pub total_hits_estimate: usize,
    pub committed_seq: u64,
}

/// Secondary search-index synchronization status reported after an authoritative storage commit.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SearchSyncStatus {
    /// The search operation is visible through the overlay or covered by the durable checkpoint.
    /// Also used for commits with no search operation.
    #[default]
    Synced,
    /// Authoritative storage committed, but search projection is still pending or unconfirmed.
    Deferred,
}

impl SearchSyncStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Synced => "synced",
            Self::Deferred => "deferred",
        }
    }
}

/// Result of an authoritative storage write paired with its secondary search synchronization state.
///
/// Once RocksDB commits authoritatively, secondary search-index ingestion failures NEVER
/// convert the write into a client-visible rejection; instead they are logged, counted,
/// marked dirty for `CF_LOG` catch-up replay, and reported as [`SearchSyncStatus::Deferred`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoordinatedCommit {
    pub commit: CommitResult,
    pub search_sync: SearchSyncStatus,
    /// Durable search watermark for the commit's epoch, when available.
    pub search_committed_seq: Option<u64>,
    pub idempotent_replay: bool,
}

/// Validate a search document's namespace and doc_id without mutating input.
pub fn validate_search_document(doc: &SearchDocument) -> Result<(), MembusError> {
    validate_namespace(&doc.namespace)?;
    if doc.doc_id.is_empty() {
        return Err(MembusError::InvalidArgument(
            "search doc_id must not be empty".to_owned(),
        ));
    }
    if doc.doc_id.len() > MAX_KEY_BYTES {
        return Err(MembusError::InvalidArgument(format!(
            "search doc_id length {} exceeds maximum {MAX_KEY_BYTES}",
            doc.doc_id.len()
        )));
    }
    if doc.doc_id.as_bytes().contains(&0) {
        return Err(MembusError::InvalidArgument(
            "search doc_id must not contain NUL bytes".to_owned(),
        ));
    }
    Ok(())
}

/// Validate and visibility-sanitize a [`SearchLogOp`] BEFORE it enters `CF_LOG`, WAL, or search.
pub fn sanitize_search_log_op(op: &SearchLogOp) -> Result<SearchLogOp, MembusError> {
    match op {
        SearchLogOp::Index(doc) => {
            validate_search_document(doc)?;
            match doc.visibility {
                SearchVisibility::Sealed => Ok(SearchLogOp::Delete {
                    namespace: doc.namespace.clone(),
                    doc_id: doc.doc_id.clone(),
                }),
                SearchVisibility::MetadataOnly => {
                    let mut clean = doc.clone();
                    clean.body.clear();
                    Ok(SearchLogOp::Index(clean))
                }
                SearchVisibility::Public => Ok(SearchLogOp::Index(doc.clone())),
            }
        }
        SearchLogOp::Delete { namespace, doc_id } => {
            validate_namespace(namespace)?;
            if doc_id.is_empty() {
                return Err(MembusError::InvalidArgument(
                    "search doc_id must not be empty".to_owned(),
                ));
            }
            if doc_id.len() > MAX_KEY_BYTES || doc_id.as_bytes().contains(&0) {
                return Err(MembusError::InvalidArgument(
                    "invalid search doc_id".to_owned(),
                ));
            }
            Ok(SearchLogOp::Delete {
                namespace: namespace.clone(),
                doc_id: doc_id.clone(),
            })
        }
        SearchLogOp::RevokePrefix { namespace, prefix } => {
            validate_namespace(namespace)?;
            if prefix.len() > MAX_KEY_BYTES || prefix.as_bytes().contains(&0) {
                return Err(MembusError::InvalidArgument(
                    "invalid search revoke prefix".to_owned(),
                ));
            }
            Ok(SearchLogOp::RevokePrefix {
                namespace: namespace.clone(),
                prefix: prefix.clone(),
            })
        }
    }
}

/// Sanitize a floating-point search score so NaN/Inf can never poison JSON serialization.
pub fn sanitize_score(score: f32) -> f32 {
    if score.is_finite() {
        score
    } else {
        0.0
    }
}
