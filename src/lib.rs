//! Membus v2: RocksDB optimistic transactional storage, declarative secondary ordered
//! and graph indexes, content-addressed blobs, authentication/ACLs & fenced leases,
//! collection schema catalog, embedded Tantivy search with 0 ms Tier-0 RAM overlay,
//! embedded Zenoh multi-node mesh, zero-downtime backup/restore, hot/warm/cold tiering,
//! sharded in-memory signal ring, and unified HTTP2/WS/SSE + TCP/mTLS/Named-Pipe transports.
//!
//! The default `server` feature includes the binary SDK. Select `client` with
//! defaults disabled for outbound RPCs alone. Types, index options, and
//! protocol codecs are available without either feature.

#[cfg(feature = "server")]
pub mod anchor;
#[cfg(feature = "server")]
pub mod auth;
#[cfg(feature = "server")]
pub mod backup;
#[cfg(feature = "server")]
pub mod catalog;
#[cfg(feature = "server")]
pub mod cli;
#[cfg(feature = "client")]
pub mod client;
pub mod index;
#[cfg(feature = "server")]
pub mod mesh;
pub mod protocol;
#[cfg(feature = "server")]
pub mod reclamation;
#[cfg(feature = "server")]
pub mod retention;
#[cfg(feature = "server")]
pub mod router;
#[cfg(feature = "server")]
pub mod search;
#[cfg(feature = "server")]
pub mod signals;
#[cfg(feature = "server")]
pub mod storage;
#[cfg(feature = "server")]
pub mod tiering;
#[cfg(feature = "client")]
pub mod transport;
pub mod types;

#[cfg(feature = "server")]
pub use auth::{
    extract_tenant_id, tenant_grant, tenant_namespace, tenant_namespace_pattern,
    tenant_token_binding, validate_tenant_id, validate_workspace_slug, AuthConfig, AuthStore,
    LeaseManager, TokenBinding,
};
#[cfg(feature = "server")]
pub use backup::{
    create_cold_backup, create_full_backup, create_full_backup_with_search,
    export_incremental_delta, restore_clean_room, verify_backup_dir, verify_delta_bundle,
    BackupCounts, BackupManifest, DeltaBundle, FileChecksum, RestoreReport,
};
#[cfg(feature = "server")]
pub use catalog::CollectionCatalog;
#[cfg(feature = "client")]
pub use client::{
    generate_recovery_secret, CallOutcome, Client, ClientSnapshot, ClientSubscription,
};
pub use index::{
    BatchNeighborOptions, BfsOptions, GraphPostingQueryOptions, NeighborQueryOptions,
    OrderedKeyFilter, OrderedQueryOptions,
};
#[cfg(feature = "server")]
pub use mesh::{
    CatchupRequest, CatchupResponse, CatchupStats, DigestReply, DigestRequest, DigestResponse,
    MeshConfig, MeshDeltaEnvelope, MeshNode, MeshPeerWatermark, PublisherWakeStats,
    ReconcileReport,
};
pub use protocol::WriteOptions;
#[cfg(feature = "server")]
pub use search::{SearchConfig, SearchEngine};
#[cfg(feature = "server")]
pub use signals::{
    EachChangeSubscription, LiveCoalescedSubscription, SignalBroker, SignalConfig, SignalRing,
    WILDCARD_NAMESPACE,
};
#[cfg(feature = "server")]
pub use storage::cluster::local::LocalGroups;
#[cfg(feature = "server")]
pub use storage::cluster::pins::CutPins;
#[cfg(feature = "server")]
pub use storage::cluster::reader::{
    GroupGraphReader, GroupNeighborRequest, GroupReader, GroupScanPage, GroupScanRequest,
    GroupScanner, PinnedPosition, ScanEntry,
};
#[cfg(feature = "server")]
pub use storage::cluster::scan::{scan_prefix_page, PrefixScanPage, PrefixScanRequest};
#[cfg(feature = "server")]
pub use storage::cluster::traversal::{
    expand_frontier, expand_two_hops, FrontierExpansion, FrontierRequest, TwoHopExpansion,
    TwoHopRequest,
};
#[cfg(feature = "server")]
pub use storage::{
    compute_namespace_parity_digest, compute_namespace_parity_digest_with_timeout,
    compute_namespace_xor_digest, compute_namespace_xor_digest_with_mode, AdmissionConfig,
    AdmissionGate, MetaCasGuard, NoopPublisher, OwnedSnapshot, RestoreLineageEntry, RocksDbStorage,
    SignalPublisher, StorageConfig, StorageEngine, StorageTierConfig, META_KEY_RESTORE_LINEAGE,
    OS_CACHE_MAX_REQUEST_BYTES,
};
#[cfg(feature = "server")]
pub use tiering::{ArchiveReport, ColdStore, FileColdStore, TieringManager, TieringPolicy};
#[cfg(feature = "server")]
pub use transport::{
    validate_listener_bind_security, CoordinatedCommit, MembusServer, ServerConfig, ServerHandle,
    TlsServerConfig, META_KEY_SLOT_ROLE,
};
#[cfg(feature = "client")]
pub use transport::{Endpoint, TlsClientConfig};
pub use types::{
    read_cut_at_timestamp, AffinityRule, BatchNeighborPage, BoundedRead, ClockReading, GroupId,
    GroupTarget, KeyRange, LeaderLease, LeaseContract, LeaseReadDecision, LogicalEdge,
    NamespaceLayout, PartitionMap, PartitionMapHistory, Placement, PrefixCursor, PrefixPlan,
    QuorumAck, RangeSplit, ReadBarrier, ReadCut, ReadIndexRound, ReplicaRole, ReplicaState,
    RouteStamp, RoutingScope, SessionFloor, ShardLineage, ShardPosition, ShardRefusal,
    StalenessToken, TraversalView, READ_CUT_CONTRACT_VERSION, ROUTING_CONTRACT_VERSION,
};
pub use types::{
    sanitize_search_log_op, Ack, AclGrant, ApplyOutcome, AtomicKvOp, AtomicKvResult, AuthMode,
    BfsResult, CasExpected, ColdRef, CollectionDescriptor, CommitResult, CompatibilityMode,
    DeltaLogPage, ExpectedVersion, GraphDirection, GraphEdgeEntry, GraphEdgeRecord, GraphPosting,
    GraphPostingPage, HealthStatus, IdempotencyContext, IndexKind, IndexMutations, IndexSpec,
    IndexedMutation, LeaseGrant, LeaseGuard, LeaseInfo, LogDeltaEntry, LogMutationDelta,
    LogScanPage, LogWatermark, MembusError, MigrationState, MutationOp, NamespaceParityDigest,
    NeighborPage, OrderedIndexEntry, OrderedIndexHit, OrderedIndexPage, OrderedIndexVersionGuard,
    OsCacheSamplerStatus, OsCacheStats, ParityDigestMode, Permission, Principal, ReadMode,
    RecordBudgetReport, RecordMeta, ReplicatedApplyResult, ReplicatedDelta,
    ReplicatedIdempotencyReceipt, ReplicationStamp, RetentionPolicy, ScanOptions, ScanPage,
    SearchDocument, SearchHit, SearchLogOp, SearchLogPage, SearchLogRecord, SearchMode, SearchPage,
    SearchQuery, SearchSyncStatus, SearchVisibility, SignalEvent, SignalKind, SlotRole,
    SlotRoleState, StoreProfile, StoredRecord, TierReadStats, VersionGuard, WalBatch,
    WriteMutation, DEFAULT_MAX_IDEMPOTENCY_ENTRIES, MAX_IDEMPOTENCY_KEY_BYTES,
};
