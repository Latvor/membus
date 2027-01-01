use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::atomic_kv::AtomicKvResult;
use super::core::{LeaseGuard, MembusError, MutationOp, SlotRole};
use super::index_search::{IndexMutations, SearchLogOp};

/// Single mutation delta recorded durably in `CF_LOG` (`LOG_FORMAT_V4`) for
/// incremental backup replay and off-path multi-node mesh replication.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogMutationDelta {
    pub namespace: String,
    pub key: Vec<u8>,
    pub op: MutationOp,
    pub flags: u8,
    #[serde(default)]
    pub preserve_indexes: bool,
    #[serde(default)]
    pub is_tier_swap: bool,
    pub indexes: Option<IndexMutations>,
    #[serde(default)]
    pub search_op: Option<SearchLogOp>,
    #[serde(default)]
    pub origin_stamp: Option<ReplicationStamp>,
}

/// Durable operation-result receipt carried alongside committed mutations in `CF_LOG`,
/// `/v2/updates`, and `/v2/replication/apply` so warm tail replay and A/B shadow cutover
/// preserve exact idempotent replay custody (`200 idempotent_replay=true` /
/// `409 idempotency_conflict`) across independently created lineages and later checkpoints.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplicatedIdempotencyReceipt {
    /// Encoded `CF_META` idempotency lookup key (`idem:k:...`).
    pub lookup_key: Vec<u8>,
    /// Canonical SHA-256 request fingerprint bound to the idempotency key.
    pub request_fingerprint_sha256: [u8; 32],
    /// Original authoritative commit sequence.
    pub committed_seq: u64,
    /// Original authoritative storage epoch.
    pub committed_epoch: u64,
    /// Original primary version.
    pub committed_version: u64,
    /// Original per-mutation versions vector.
    pub committed_versions: Vec<u64>,
    /// Original `AtomicKvResult` when the committed operation was an atomic KV exchange.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub atomic_result: Option<AtomicKvResult>,
}

/// Full committed log record decoded from `CF_LOG` for backup & mesh replication.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogDeltaEntry {
    pub seq: u64,
    pub epoch: u64,
    pub ts_ms: u64,
    pub replicated: bool,
    pub mutations: Vec<LogMutationDelta>,
    /// Standalone search ops not paired with a specific KV mutation.
    pub search_ops: Vec<SearchLogOp>,
    /// Original replication stamp when this entry is a replicated standalone search commit.
    #[serde(default)]
    pub standalone_origin: Option<ReplicationStamp>,
    /// Retained idempotency receipt when this commit was issued with an idempotency key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotency_receipt: Option<ReplicatedIdempotencyReceipt>,
}

/// Paginated delta log scan result reporting the exact contiguous sequence scanned through.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeltaLogPage {
    pub entries: Vec<LogDeltaEntry>,
    pub scanned_through_seq: u64,
}

/// Deterministic LWW ordering stamp for replicated multi-node convergence.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplicationStamp {
    pub timestamp_ms: u64,
    pub origin_node_id: String,
    pub origin_seq: u64,
    pub value_sha256: [u8; 32],
}

impl ReplicationStamp {
    /// Total deterministic LWW comparison tuple:
    /// `(timestamp_ms, origin_node_id, origin_seq, value_sha256)`.
    pub fn cmp_lww(&self, other: &Self) -> std::cmp::Ordering {
        self.timestamp_ms
            .cmp(&other.timestamp_ms)
            .then_with(|| self.origin_node_id.cmp(&other.origin_node_id))
            .then_with(|| self.origin_seq.cmp(&other.origin_seq))
            .then_with(|| self.value_sha256.cmp(&other.value_sha256))
    }
}

/// One replicated key/search delta exchanged between mesh peers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplicatedDelta {
    pub stamp: ReplicationStamp,
    pub namespace: String,
    pub key: Vec<u8>,
    pub op: MutationOp,
    #[serde(default)]
    pub preserve_indexes: bool,
    pub indexes: Option<IndexMutations>,
    pub search_op: Option<SearchLogOp>,
    /// Optional durable idempotency receipt transferred atomically with this mutation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotency_receipt: Option<Box<ReplicatedIdempotencyReceipt>>,
}

/// Explicit reason why a replicated delta did or did not mutate the receiver.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApplyOutcome {
    /// Incoming LWW stamp won and mutated the receiver.
    Applied,
    /// Incoming LWW stamp matched the existing state (idempotent duplicate / rewind replay).
    Duplicate,
    /// Receiver already holds a strictly newer `origin_seq` from the exact same `origin_node_id`
    /// (concurrent live shadow reordering or rewind catch-up replaying an older commit).
    Superseded,
    /// Incoming LWW stamp lost to a divergent / alien newer stamp on the receiver.
    Stale,
    /// Incoming stamp originated from this receiver's own node identity (echo suppressed).
    Echo,
}

/// Outcome of applying a replicated delta under deterministic LWW rules.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplicatedApplyResult {
    pub applied: bool,
    pub local_seq: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<ApplyOutcome>,
}

/// Named active consumer watermark consulted by safe log-trimming.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogWatermark {
    pub name: String,
    pub seq: u64,
}

/// Kind of change emitted into the signal ring and commit log.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum SignalKind {
    Put = 1,
    Delete = 2,
}

impl SignalKind {
    pub fn from_u8(raw: u8) -> Result<Self, MembusError> {
        match raw {
            1 => Ok(Self::Put),
            2 => Ok(Self::Delete),
            other => Err(MembusError::Corruption(format!(
                "unknown signal kind: {other}"
            ))),
        }
    }
}

/// Immutable change event stored in the commit log and published to the RAM ring.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignalEvent {
    pub seq: u64,
    pub epoch: u64,
    pub namespace: String,
    pub key: Vec<u8>,
    pub version: u64,
    pub kind: SignalKind,
    pub value_hint: Option<Vec<u8>>,
}

/// Paginated commit-log scan result reporting the exact contiguous sequence scanned through.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogScanPage {
    pub events: Vec<SignalEvent>,
    pub scanned_through_seq: u64,
}

/// Fine-grained authorization permission.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Permission {
    Read,
    Write,
    Admin,
    /// Authorize graph edge mutations strictly within an exact `index_id`
    /// (carried in `AclGrant::key_prefix`) inside matching namespaces, without
    /// conferring KV/lease/blob write authority or requiring static endpoint pins.
    WriteGraphEdges,
}

/// One namespace/prefix grant assigned to a [`Principal`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AclGrant {
    pub namespace_pattern: String,
    pub key_prefix: Vec<u8>,
    pub permissions: Vec<Permission>,
}

/// Authenticated caller identity carrying ACL grants.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Principal {
    pub id: String,
    pub grants: Vec<AclGrant>,
}

/// Explicit authentication enforcement mode.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuthMode {
    #[default]
    Disabled,
    Enforced,
    /// Public reads and default access outside the exact namespaces in AuthConfig.
    SelectedWrites,
}

/// Granted fenced resource lease stored atomically in `lease` CF (includes secret `token`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseGrant {
    pub namespace: String,
    pub resource: String,
    pub holder: String,
    pub generation: u64,
    pub token: String,
    pub expires_at_ms: u64,
}

impl LeaseGuard {
    pub fn from_grant(grant: &LeaseGrant) -> Self {
        Self {
            namespace: grant.namespace.clone(),
            resource: grant.resource.clone(),
            holder: grant.holder.clone(),
            generation: grant.generation,
            token: grant.token.clone(),
        }
    }
}

/// Public inspection view of an active resource lease (deliberately omits secret `token`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseInfo {
    pub namespace: String,
    pub resource: String,
    pub holder: String,
    pub generation: u64,
    pub expires_at_ms: u64,
}

/// Declared store profile for a collection in `CollectionCatalog`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum StoreProfile {
    Kv,
    Log,
    Blob,
    Graph,
    Mixed,
}

/// Declared secondary index type in a collection descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum IndexKind {
    Ordered,
    Graph,
}

/// Declarative index specification recorded in the collection catalog.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexSpec {
    pub index_id: String,
    pub kind: IndexKind,
    pub description: String,
}

/// Optional retention policy recorded in a collection descriptor.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionPolicy {
    pub max_age_secs: Option<u64>,
    pub max_entries: Option<u64>,
}

/// Schema compatibility policy active for a collection during normal operation or A/B rollout.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum CompatibilityMode {
    #[default]
    Strict,
    ExpandDual,
    ReverseShadow,
}

/// Explicit schema migration lifecycle state for a collection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum MigrationState {
    Active,
    Migrating {
        target_version: u32,
        target_sha256: [u8; 32],
        verified_through: u64,
    },
    ReverseShadow {
        rollback_version: u32,
        rollback_sha256: [u8; 32],
        verified_through: u64,
    },
}

pub(crate) mod base64_bytes {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine as _;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&STANDARD.encode(bytes))
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let encoded = String::deserialize(deserializer)?;
        STANDARD.decode(encoded).map_err(serde::de::Error::custom)
    }
}

/// Versioned collection descriptor persisted atomically in `meta` CF.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollectionDescriptor {
    pub namespace: String,
    pub store_profile: StoreProfile,
    pub schema_version: u32,
    pub schema_sha256: [u8; 32],
    #[serde(with = "base64_bytes")]
    pub schema_bytes: Vec<u8>,
    pub declared_indexes: Vec<IndexSpec>,
    pub retention_policy: RetentionPolicy,
    pub migration_state: MigrationState,
    #[serde(default)]
    pub compatible_versions: Vec<u32>,
    #[serde(default)]
    pub compatibility_mode: CompatibilityMode,
}

/// Hashing mode for namespace parity digests.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParityDigestMode {
    #[default]
    Full,
    KeysOnly,
}

/// First-class namespace parity digest returned by `POST /v2/namespaces/{ns}/digest`
/// and binary `Request::NamespaceDigest`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NamespaceParityDigest {
    pub node_id: String,
    pub epoch: u64,
    pub latest_seq: u64,
    pub log_horizon_seq: u64,
    pub entry_count: u64,
    pub xor_digest_hex: String,
    pub catalog_schema_version: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub catalog_state_sha256: Option<String>,
    /// XOR over `SHA-256(key_len_be4 || key || idx_rev_manifest_bytes)` across all indexed keys
    /// in the same MVCC snapshot so posting divergence blocks an A/B swap.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub index_digest_hex: Option<String>,
}

/// Runtime status of the resident OS cache pressure sampler.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsCacheSamplerStatus {
    /// One of `"running"`, `"stopped"`, or `"unavailable"`.
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drive: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl OsCacheSamplerStatus {
    pub fn running(drive: impl Into<String>) -> Self {
        Self {
            state: "running".to_owned(),
            drive: Some(drive.into()),
            reason: None,
        }
    }

    pub fn stopped(drive: Option<String>, reason: impl Into<String>) -> Self {
        Self {
            state: "stopped".to_owned(),
            drive,
            reason: Some(reason.into()),
        }
    }

    pub fn unavailable(reason: impl Into<String>) -> Self {
        Self {
            state: "unavailable".to_owned(),
            drive: None,
            reason: Some(reason.into()),
        }
    }
}

/// Counts logical cache file dispatches and their rejection reasons. Filesystem
/// and device-level request amplification is outside the application's control.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsCacheStats {
    pub admitted: u64,
    pub busy_or_stale: u64,
    pub rate_limited: u64,
    pub inflight_limited: u64,
    pub oversized: u64,
}

/// Read routing counters for tiered content-addressed storage.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TierReadStats {
    pub cold_hits: u64,
    pub cold_shed: u64,
    pub cold_failures: u64,
    pub os_hits: u64,
    pub hot_fallbacks: u64,
}

/// Point-in-time server and storage health report.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthStatus {
    /// Resident replication node identifier (`--node-id` or default `node-<epoch>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<String>,
    pub epoch: u64,
    pub latest_seq: u64,
    pub log_horizon_seq: u64,
    pub in_flight_ops: usize,
    pub in_flight_bytes: usize,
    pub active_connections: usize,
    pub active_subscriptions: usize,
    #[serde(default)]
    pub active_snapshots: usize,
    #[serde(default)]
    pub active_streams: usize,
    #[serde(default)]
    pub search_ingest_deferred_total: u64,
    #[serde(default)]
    pub search_dirty: bool,
    /// Uncommitted live/tombstone entries currently buffered in the Tier-0 RAM search overlay.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub search_overlay_entries: Option<usize>,
    /// Status of the resident OS cache pressure sampler when `--os-cache-root` is active.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_cache_sampler: Option<OsCacheSamplerStatus>,
    /// Logical OS cache admission counters when tiered blob storage is active.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_cache_stats: Option<OsCacheStats>,
    /// Tiered CAS read routing counters when tiered blob storage is active.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tier_read_stats: Option<TierReadStats>,
    /// Cumulative lease-renewal admission refusals across HTTP and binary transports.
    #[serde(default)]
    pub lease_renewal_refusals: u64,
    #[serde(default)]
    pub slot_role: SlotRole,
    #[serde(default)]
    pub role_epoch: u64,
    /// Set to `Some(true)` when the resident started on an initialized data directory whose
    /// persisted `sys:slot_role` differed from the configured `--slot-role` / `initial_slot_role`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot_role_flag_ignored: Option<bool>,
    /// Unknown top-level HTTP request fields observed since start, including strict rejections.
    #[serde(default)]
    pub unknown_request_fields_total: u64,
    /// The same observations keyed by `METHOD route field` (bounded per route via SpaceSaving;
    /// counts on a route that reached 32 distinct names are SpaceSaving upper bounds).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub unknown_request_fields: BTreeMap<String, u64>,
    /// Write requests carrying unknown fields that opted out via `X-Membus-Strict-Fields: false`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub unknown_request_fields_admitted: BTreeMap<String, u64>,
    /// Puts whose body declares a non-empty top-level `relations` array while the request sent no
    /// graph edges, excluding explicit top-level boolean inactivity. Observation only.
    #[serde(default)]
    pub posting_gap_writes_total: u64,
    /// The same observations keyed by namespace (bounded; extra namespaces share `<overflow>`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub posting_gap_writes: BTreeMap<String, u64>,
}
