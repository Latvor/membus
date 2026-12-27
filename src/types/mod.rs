mod atomic_kv;
mod control_mesh;
pub(crate) mod core;
mod index_search;
pub mod read_cut;
pub mod routing;
pub mod scan_cursor;

pub use atomic_kv::{AtomicKvOp, AtomicKvResult, CasExpected};
pub(crate) use control_mesh::base64_bytes;
pub use control_mesh::{
    AclGrant, ApplyOutcome, AuthMode, CollectionDescriptor, CompatibilityMode, DeltaLogPage, HealthStatus,
    IndexKind, IndexSpec, LeaseGrant, LeaseInfo, LogDeltaEntry, LogMutationDelta, LogScanPage,
    LogWatermark, MigrationState, NamespaceParityDigest, OsCacheSamplerStatus, OsCacheStats,
    ParityDigestMode, Permission, Principal,
    ReplicatedApplyResult, ReplicatedDelta, ReplicatedIdempotencyReceipt, ReplicationStamp,
    RetentionPolicy, SignalEvent, SignalKind, StoreProfile, TierReadStats,
};
pub use core::{
    encode_sha256_hex, now_unix_ms, validate_key, validate_namespace, validate_value, Ack, ColdRef,
    CommitResult, ExpectedVersion, IdempotencyContext, LeaseGuard, MembusError, MutationOp,
    OrderedIndexVersionGuard,
    ReadMode, RecordBudgetReport, RecordMeta, ScanOptions, ScanPage, ShardRefusal, SlotRole, SlotRoleState,
    StoredRecord, VersionGuard, WalBatch, WriteMutation, DEFAULT_MAX_IDEMPOTENCY_ENTRIES,
    DEFAULT_MAX_VALUE_BYTES, MAX_IDEMPOTENCY_KEY_BYTES, MAX_KEY_BYTES, MAX_NAMESPACE_BYTES,
};
pub use index_search::{
    sanitize_score, sanitize_search_log_op, validate_search_document, BatchNeighborOptions,
    BatchNeighborPage, BfsResult,
    CoordinatedCommit, GraphDirection, GraphEdgeEntry, GraphEdgeRecord, GraphPosting, GraphPostingPage,
    IndexMutations, IndexedMutation, LogicalEdge, NeighborPage, OrderedIndexEntry, OrderedIndexHit,
    OrderedIndexPage, SearchDocument, SearchHit, SearchLogOp, SearchLogPage, SearchLogRecord,
    SearchMode, SearchPage, SearchQuery, SearchSyncStatus, SearchVisibility, TraversalView,
};
pub use read_cut::{
    read_cut_at_timestamp, BoundedRead, ClockReading, LeaderLease, LeaseContract,
    LeaseReadDecision, QuorumAck, ReadBarrier, ReadCut, ReadIndexRound, ReplicaRole, ReplicaState,
    SessionFloor, ShardLineage, ShardPosition, StalenessToken, READ_CUT_CONTRACT_VERSION,
};
pub use routing::{
    prefix_successor, AffinityRule, GroupId, GroupTarget, KeyRange, NamespaceLayout,
    PartitionMap, PartitionMapHistory, Placement, PrefixPlan, RangeSplit, RouteStamp,
    RoutingScope, ROUTING_CONTRACT_VERSION,
};
pub use scan_cursor::{PrefixCursor, PREFIX_CURSOR_VERSION};
