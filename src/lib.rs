//! Membus v2: RocksDB optimistic transactional storage, declarative secondary ordered
//! and graph indexes, content-addressed blobs, authentication/ACLs & fenced leases,
//! collection schema catalog, embedded Tantivy search with 0 ms Tier-0 RAM overlay,
//! embedded Zenoh multi-node mesh, zero-downtime backup/restore, hot/warm/cold tiering,
//! sharded in-memory signal ring, and unified HTTP2/WS/SSE + TCP/mTLS/Named-Pipe transports.

pub mod anchor;
pub mod auth;
pub mod backup;
pub mod catalog;
pub mod cli;
pub mod client;
pub mod index;
pub mod mesh;
pub mod protocol;
pub mod reclamation;
pub mod retention;
pub mod router;
pub mod search;
pub mod signals;
pub mod storage;
pub mod tiering;
pub mod transport;
pub mod types;

pub use auth::{
    extract_tenant_id, tenant_grant, tenant_namespace, tenant_namespace_pattern,
    tenant_token_binding, validate_tenant_id, validate_workspace_slug, AuthConfig, AuthStore,
    LeaseManager, TokenBinding,
};
pub use backup::{
    create_cold_backup, create_full_backup, create_full_backup_with_search, export_incremental_delta,
    restore_clean_room, verify_backup_dir, verify_delta_bundle, BackupCounts, BackupManifest,
    DeltaBundle, FileChecksum, RestoreReport,
};
pub use catalog::CollectionCatalog;
pub use client::{generate_recovery_secret, CallOutcome, Client, ClientSnapshot, ClientSubscription};
pub use protocol::WriteOptions;
pub use index::{
    BatchNeighborOptions, BfsOptions, GraphPostingQueryOptions, NeighborQueryOptions, OrderedKeyFilter,
    OrderedQueryOptions,
};
pub use mesh::{
    CatchupRequest, CatchupResponse, CatchupStats, DigestReply, DigestRequest, DigestResponse,
    MeshConfig, MeshDeltaEnvelope, MeshNode, MeshPeerWatermark, PublisherWakeStats,
    ReconcileReport,
};
pub use search::{SearchConfig, SearchEngine};
pub use signals::{
    EachChangeSubscription, LiveCoalescedSubscription, SignalBroker, SignalConfig, SignalRing,
    WILDCARD_NAMESPACE,
};
pub use storage::{
    compute_namespace_parity_digest, compute_namespace_parity_digest_with_timeout,
    compute_namespace_xor_digest, compute_namespace_xor_digest_with_mode, AdmissionConfig,
    AdmissionGate, MetaCasGuard, NoopPublisher, OsCacheStats, OwnedSnapshot, RestoreLineageEntry, RocksDbStorage, META_KEY_RESTORE_LINEAGE,
    SignalPublisher, StorageConfig, StorageEngine, StorageTierConfig, TierReadStats, OS_CACHE_MAX_REQUEST_BYTES,
};
pub use storage::cluster::local::LocalGroups;
pub use storage::cluster::pins::CutPins;
pub use storage::cluster::reader::{
    GroupGraphReader, GroupNeighborRequest, GroupReader, GroupScanPage, GroupScanRequest,
    GroupScanner, PinnedPosition, ScanEntry,
};
pub use storage::cluster::scan::{scan_prefix_page, PrefixScanPage, PrefixScanRequest};
pub use storage::cluster::traversal::{
    expand_frontier, expand_two_hops, FrontierExpansion, FrontierRequest, TwoHopExpansion,
    TwoHopRequest,
};
pub use tiering::{ArchiveReport, ColdStore, FileColdStore, TieringManager, TieringPolicy};
pub use transport::{
    validate_listener_bind_security, CoordinatedCommit, Endpoint, MembusServer, ServerConfig,
    ServerHandle, TlsClientConfig, TlsServerConfig, META_KEY_SLOT_ROLE,
};
pub use types::{
    read_cut_at_timestamp, AffinityRule, BatchNeighborPage, BoundedRead, ClockReading, GroupId,
    GroupTarget, KeyRange, LeaderLease, LeaseContract, LeaseReadDecision, LogicalEdge,
    NamespaceLayout, PartitionMap, PartitionMapHistory, Placement, PrefixCursor, PrefixPlan,
    QuorumAck, RangeSplit, ReadBarrier, ReadCut, ReadIndexRound, ReplicaRole, ReplicaState,
    RouteStamp, RoutingScope, SessionFloor, ShardLineage, ShardPosition, ShardRefusal, StalenessToken,
    TraversalView, READ_CUT_CONTRACT_VERSION, ROUTING_CONTRACT_VERSION,
};
pub use types::{
    sanitize_search_log_op, Ack, AclGrant, ApplyOutcome, AtomicKvOp, AtomicKvResult, AuthMode, BfsResult,
    CasExpected, ColdRef, CollectionDescriptor, CommitResult, CompatibilityMode, DeltaLogPage,
    ExpectedVersion, GraphDirection, GraphEdgeEntry, GraphEdgeRecord, GraphPosting,
    GraphPostingPage, HealthStatus, IdempotencyContext, IndexKind, IndexMutations, IndexSpec,
    IndexedMutation, LeaseGrant, LeaseGuard, LeaseInfo, LogDeltaEntry, LogMutationDelta,
    LogScanPage, LogWatermark, MembusError, MigrationState, MutationOp, NamespaceParityDigest,
    NeighborPage, OrderedIndexEntry, OrderedIndexHit, OrderedIndexPage, OrderedIndexVersionGuard,
    OsCacheSamplerStatus,
    ParityDigestMode,
    Permission, Principal, ReadMode, RecordBudgetReport, RecordMeta, ReplicatedApplyResult,
    ReplicatedDelta, ReplicatedIdempotencyReceipt, ReplicationStamp, RetentionPolicy, ScanOptions,
    ScanPage, SearchDocument,
    SearchHit, SearchLogOp, SearchLogPage, SearchLogRecord, SearchMode, SearchPage, SearchQuery,
    SearchSyncStatus, SearchVisibility, SignalEvent, SignalKind, SlotRole, SlotRoleState,
    StoreProfile, StoredRecord, VersionGuard, WalBatch, WriteMutation,
    DEFAULT_MAX_IDEMPOTENCY_ENTRIES, MAX_IDEMPOTENCY_KEY_BYTES,
};
