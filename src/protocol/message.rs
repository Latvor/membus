mod reply;
mod request;
mod wire;

pub use reply::{
    decode_response, decode_signal_event, decode_stream_end, encode_response, encode_signal_event,
    encode_stream_end,
};
pub use request::{decode_request, encode_request};
#[cfg(feature = "server")]
pub(crate) use request::{
    OP_AUTHENTICATE, OP_CLOSE_SNAPSHOT, OP_RENEW_LEASE, OP_SUBSCRIBE_EACH, OP_SUBSCRIBE_LIVE,
};

use crate::index::{
    BatchNeighborOptions, BfsOptions, NeighborQueryOptions, OrderedKeyFilter, OrderedQueryOptions,
};
use crate::types::{
    Ack, BatchNeighborPage, BfsResult, CollectionDescriptor, CommitResult, ExpectedVersion,
    HealthStatus, IndexMutations, IndexedMutation, LeaseGrant, LeaseGuard, LeaseInfo, MembusError,
    NamespaceParityDigest, NeighborPage, OrderedIndexPage, OrderedIndexVersionGuard,
    ParityDigestMode, ReplicatedApplyResult, ReplicatedDelta, ScanOptions, ScanPage,
    SearchDocument, SearchLogOp, SearchPage, SearchQuery, SlotRole, SlotRoleState, StoredRecord,
    VersionGuard, WriteMutation,
};

/// Optional write-outcome envelope carried by `Request::WithWriteOptions`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WriteOptions {
    pub idempotency_key: Option<String>,
    pub role_epoch: Option<u64>,
}

/// Strongly-typed RPC request carried in `FrameKind::Request`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Request {
    AtomicKv {
        namespace: String,
        key: Vec<u8>,
        op: crate::types::AtomicKvOp,
        ack: Ack,
    },
    Get {
        namespace: String,
        key: Vec<u8>,
        snapshot_id: Option<u64>,
    },
    GetMany {
        namespace: String,
        keys: Vec<Vec<u8>>,
        snapshot_id: Option<u64>,
    },
    Put {
        namespace: String,
        key: Vec<u8>,
        value: Vec<u8>,
        ack: Ack,
        expected: ExpectedVersion,
    },
    Remove {
        namespace: String,
        key: Vec<u8>,
        ack: Ack,
        expected: ExpectedVersion,
    },
    CommitTx {
        ack: Ack,
        guards: Vec<VersionGuard>,
        mutations: Vec<WriteMutation>,
    },
    OpenSnapshot,
    CloseSnapshot {
        snapshot_id: u64,
    },
    ScanPrefix {
        namespace: String,
        prefix: Vec<u8>,
        options: ScanOptions,
        snapshot_id: Option<u64>,
    },
    ScanRange {
        namespace: String,
        start_key: Vec<u8>,
        end_key: Vec<u8>,
        options: ScanOptions,
        snapshot_id: Option<u64>,
    },
    SubscribeEachChange {
        namespace: String,
        key_prefix: Vec<u8>,
        epoch: u64,
        since_seq: u64,
    },
    SubscribeLive {
        namespace: String,
        key_prefix: Vec<u8>,
        max_pending: Option<u32>,
    },
    Checkpoint {
        dest_dir: String,
    },
    Health,
    PutBlob {
        digest: Vec<u8>,
        data: Vec<u8>,
        ack: Ack,
    },
    GetBlob {
        digest: Vec<u8>,
    },
    Authenticate {
        token: String,
    },
    PutIndexed {
        namespace: String,
        key: Vec<u8>,
        value: Vec<u8>,
        ack: Ack,
        expected: ExpectedVersion,
        indexes: Option<IndexMutations>,
        search_op: Option<SearchLogOp>,
    },
    RemoveIndexed {
        namespace: String,
        key: Vec<u8>,
        ack: Ack,
        expected: ExpectedVersion,
        search_op: Option<SearchLogOp>,
    },
    CommitIndexedTx {
        ack: Ack,
        guards: Vec<VersionGuard>,
        mutations: Vec<IndexedMutation>,
    },
    CommitIndexedTxWithLeases {
        ack: Ack,
        guards: Vec<VersionGuard>,
        lease_guards: Vec<LeaseGuard>,
        mutations: Vec<IndexedMutation>,
    },
    CommitIndexedTxWithGuards {
        ack: Ack,
        guards: Vec<VersionGuard>,
        lease_guards: Vec<LeaseGuard>,
        ordered_index_guards: Vec<OrderedIndexVersionGuard>,
        mutations: Vec<IndexedMutation>,
    },
    QueryOrderedIndex {
        namespace: String,
        index_id: String,
        options: OrderedQueryOptions,
        snapshot_id: Option<u64>,
    },
    QueryNeighbors {
        namespace: String,
        index_id: String,
        node_id: Vec<u8>,
        options: NeighborQueryOptions,
        snapshot_id: Option<u64>,
    },
    BfsTraverse {
        namespace: String,
        index_id: String,
        seed_node: Vec<u8>,
        options: BfsOptions,
        snapshot_id: Option<u64>,
    },
    BatchNeighbors {
        namespace: String,
        index_id: String,
        frontier: Vec<Vec<u8>>,
        options: Box<BatchNeighborOptions>,
        snapshot_id: Option<u64>,
    },
    PutCasBlob {
        namespace: String,
        data: Vec<u8>,
        ack: Ack,
    },
    GetCasBlob {
        namespace: String,
        sha256: [u8; 32],
    },
    HasCasBlob {
        namespace: String,
        sha256: [u8; 32],
    },
    AcquireLease {
        namespace: String,
        resource: String,
        holder: String,
        ttl_ms: u64,
    },
    AcquireLeaseRecoverable {
        namespace: String,
        resource: String,
        holder: String,
        ttl_ms: u64,
        recovery_secret: String,
    },
    WithWriteOptions {
        options: WriteOptions,
        inner: Box<Request>,
    },
    RenewLease {
        namespace: String,
        resource: String,
        holder: String,
        generation: u64,
        token: String,
        ttl_ms: u64,
    },
    ReleaseLease {
        namespace: String,
        resource: String,
        holder: String,
        generation: u64,
        token: String,
    },
    InspectLease {
        namespace: String,
        resource: String,
    },
    ValidateLease {
        namespace: String,
        resource: String,
        holder: String,
        generation: u64,
        token: String,
    },
    RegisterCollection {
        expected_version: Option<u32>,
        descriptor: CollectionDescriptor,
    },
    GetCollection {
        namespace: String,
    },
    ListCollections,
    GetCollectionVersion {
        namespace: String,
        version: u32,
    },
    BeginMigration {
        namespace: String,
        expected_version: u32,
        target_version: u32,
        target_sha256: [u8; 32],
        target_schema_bytes: Vec<u8>,
    },
    CommitMigration {
        namespace: String,
        target_version: u32,
        verified_through: u64,
    },
    AbortMigration {
        namespace: String,
        target_version: u32,
    },
    IndexDocument {
        doc: SearchDocument,
        ack: Ack,
    },
    DeleteSearchDocument {
        namespace: String,
        doc_id: String,
        ack: Ack,
    },
    RevokeSearchPrefix {
        namespace: String,
        prefix: String,
        ack: Ack,
    },
    Search(SearchQuery),
    HealthV2,
    AdvanceMigrationVerification {
        namespace: String,
        target_version: u32,
        verified_through: u64,
    },
    EnterReverseShadow {
        namespace: String,
        target_version: u32,
        verified_through: u64,
    },
    RollbackMigration {
        namespace: String,
        rollback_version: u32,
    },
    ContractMigration {
        namespace: String,
        expected_version: u32,
    },
    NamespaceDigest {
        namespace: String,
        key_prefix: Vec<u8>,
        mode: ParityDigestMode,
    },
    TransitionSlotRole {
        expected_role: SlotRole,
        expected_role_epoch: u64,
        new_role: SlotRole,
    },
    ApplyReplicatedDelta {
        delta: ReplicatedDelta,
        ack: Ack,
        route_origin: Option<String>,
    },
}

/// Strongly-typed RPC response carried in `FrameKind::Response`.
#[derive(Clone, Debug, PartialEq)]
pub enum Response {
    AtomicKv(crate::types::AtomicKvResult),
    Get(Option<StoredRecord>),
    GetMany(Vec<Option<StoredRecord>>),
    Commit(CommitResult),
    SnapshotOpened { snapshot_id: u64, snapshot_seq: u64 },
    Unit,
    Scan(ScanPage),
    Subscribed { epoch: u64, start_seq: u64 },
    Checkpoint { seq: u64 },
    Health(HealthStatus),
    HealthV2(HealthStatus),
    Blob(Option<Vec<u8>>),
    Authenticated { principal_id: String },
    OrderedIndex(OrderedIndexPage),
    Neighbors(NeighborPage),
    Bfs(BfsResult),
    BatchNeighbors(BatchNeighborPage),
    CasBlobDigest([u8; 32]),
    Bool(bool),
    Lease(LeaseGrant),
    OptLease(Option<LeaseInfo>),
    Collection(CollectionDescriptor),
    OptCollection(Option<CollectionDescriptor>),
    Collections(Vec<CollectionDescriptor>),
    Search(SearchPage),
    NamespaceDigest(NamespaceParityDigest),
    SlotRole(SlotRoleState),
    ReplicatedApply(ReplicatedApplyResult),
    Error(MembusError),
}
