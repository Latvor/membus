use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::types::{
    base64_bytes, sanitize_search_log_op, AtomicKvResult, DeltaLogPage, GraphEdgeEntry,
    IndexMutations, LogDeltaEntry, LogMutationDelta, MembusError, MutationOp, OrderedIndexEntry,
    ReplicatedDelta, ReplicatedIdempotencyReceipt, ReplicationStamp, SearchLogOp,
};

/// `CF_META` key storing `(db_epoch_be8 || published_local_seq_be8)` for the outbound mesh publisher.
pub const META_KEY_MESH_PUB_SEQ: &[u8] = b"mesh:pub_seq";

/// `CF_META` prefix storing persisted per-peer replication watermarks (`mesh:peer:{peer_id}`).
pub const META_PREFIX_MESH_PEER: &[u8] = b"mesh:peer:";

/// Default hard cap on incoming/outgoing serialized Zenoh mesh payloads (4 MiB).
pub const DEFAULT_MAX_MESH_PAYLOAD_BYTES: usize = 4 * 1024 * 1024;

/// Default maximum deltas permitted inside a single [`MeshDeltaEnvelope`].
pub const DEFAULT_MAX_DELTAS_PER_ENVELOPE: usize = 1_024;

/// Default maximum catch-up pagination rounds per [`crate::mesh::MeshNode::catchup_from_peer`] call.
pub const DEFAULT_MAX_CATCHUP_ROUNDS: usize = 1_024;

pub(in crate::mesh) const MAX_CATCHUP_ENTRIES: usize = 512;

/// Validate a mesh node identifier (ASCII alphanumeric, `-`, `_`; 1..=64 bytes).
/// Rejects Zenoh key-expression wildcards and path separators.
pub fn validate_node_id(node_id: &str) -> Result<(), MembusError> {
    if node_id.is_empty() || node_id.len() > 64 {
        return Err(MembusError::InvalidArgument(
            "mesh node_id must be 1..=64 ASCII characters".to_owned(),
        ));
    }
    if !node_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(MembusError::InvalidArgument(format!(
            "mesh node_id '{node_id}' contains disallowed characters"
        )));
    }
    Ok(())
}

/// Validate a Zenoh cluster prefix (slash-separated ASCII segments, no wildcards or leading/trailing `/`).
pub fn validate_cluster_prefix(prefix: &str) -> Result<(), MembusError> {
    if prefix.is_empty() || prefix.len() > 128 || prefix.starts_with('/') || prefix.ends_with('/') {
        return Err(MembusError::InvalidArgument(
            "mesh cluster_prefix must be 1..=128 chars without leading/trailing '/'".to_owned(),
        ));
    }
    for seg in prefix.split('/') {
        if seg.is_empty()
            || !seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(MembusError::InvalidArgument(format!(
                "invalid segment '{seg}' in mesh cluster_prefix '{prefix}'"
            )));
        }
    }
    Ok(())
}

/// Build the `CF_META` key for a peer watermark: `mesh:peer:{peer_id}`.
pub fn peer_watermark_meta_key(peer_id: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(META_PREFIX_MESH_PEER.len() + peer_id.len());
    out.extend_from_slice(META_PREFIX_MESH_PEER);
    out.extend_from_slice(peer_id.as_bytes());
    out
}

/// Persisted peer cursor watermark stored in `CF_META`.
///
/// Strictly separates inbound receive progress (`remote_epoch`, `last_origin_seq` received FROM
/// `peer_id`) from outbound acknowledgment progress (`local_epoch`, `outbound_acked_seq` pulled BY
/// `peer_id` from our own local `CF_LOG`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeshPeerWatermark {
    pub peer_id: String,
    pub remote_epoch: u64,
    pub last_origin_seq: u64,
    #[serde(default)]
    pub local_epoch: Option<u64>,
    #[serde(default)]
    pub outbound_acked_seq: Option<u64>,
    pub updated_at_ms: u64,
}

/// Compact base64 wire representation of [`OrderedIndexEntry`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireOrderedIndexEntry {
    pub index_id: String,
    #[serde(with = "base64_bytes")]
    pub sort_key: Vec<u8>,
    #[serde(with = "base64_bytes")]
    pub summary: Vec<u8>,
}

/// Compact base64 wire representation of [`GraphEdgeEntry`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireGraphEdgeEntry {
    pub index_id: String,
    #[serde(with = "base64_bytes")]
    pub src_id: Vec<u8>,
    #[serde(with = "base64_bytes")]
    pub rel_label: Vec<u8>,
    #[serde(with = "base64_bytes")]
    pub dst_id: Vec<u8>,
    #[serde(with = "base64_bytes")]
    pub meta: Vec<u8>,
}

/// Optional compact base64 encoding for `Option<Vec<u8>>`.
mod opt_base64_bytes {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine as _;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(value: &Option<Vec<u8>>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match value {
            Some(bytes) => serializer.serialize_str(&STANDARD.encode(bytes)),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<Vec<u8>>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let opt = Option::<String>::deserialize(deserializer)?;
        opt.map(|s| STANDARD.decode(s).map_err(serde::de::Error::custom))
            .transpose()
    }
}

/// Compact base64 wire representation of [`IndexMutations`].
///
/// Supports optional `shared_edge_meta` factoring on decode so all edges sharing an identical
/// owner pin can avoid N-way metadata duplication once all peers run a factored-aware binary.
/// Default `From<&IndexMutations>` preserves legacy inline per-edge metadata for rolling
/// compatibility with pre-factoring peers.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireIndexMutations {
    #[serde(default)]
    pub ordered: Vec<WireOrderedIndexEntry>,
    #[serde(default)]
    pub edges: Vec<WireGraphEdgeEntry>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "opt_base64_bytes"
    )]
    pub shared_edge_meta: Option<Vec<u8>>,
}

impl WireIndexMutations {
    /// Encode `IndexMutations` factoring identical non-empty edge metadata into a single
    /// `shared_edge_meta` payload when `edges.len() > 1`.
    pub fn from_factored(src: &IndexMutations) -> Self {
        let shared = src
            .edges
            .first()
            .map(|e| e.meta.as_slice())
            .filter(|meta| {
                src.edges.len() > 1
                    && !meta.is_empty()
                    && src.edges.iter().all(|e| e.meta.as_slice() == *meta)
            });
        Self {
            ordered: src
                .ordered
                .iter()
                .map(|o| WireOrderedIndexEntry {
                    index_id: o.index_id.clone(),
                    sort_key: o.sort_key.clone(),
                    summary: o.summary.clone(),
                })
                .collect(),
            edges: src
                .edges
                .iter()
                .map(|e| WireGraphEdgeEntry {
                    index_id: e.index_id.clone(),
                    src_id: e.src_id.clone(),
                    rel_label: e.rel_label.clone(),
                    dst_id: e.dst_id.clone(),
                    meta: if shared.is_some() {
                        Vec::new()
                    } else {
                        e.meta.clone()
                    },
                })
                .collect(),
            shared_edge_meta: shared.map(ToOwned::to_owned),
        }
    }
}

impl From<&IndexMutations> for WireIndexMutations {
    fn from(src: &IndexMutations) -> Self {
        Self {
            ordered: src
                .ordered
                .iter()
                .map(|o| WireOrderedIndexEntry {
                    index_id: o.index_id.clone(),
                    sort_key: o.sort_key.clone(),
                    summary: o.summary.clone(),
                })
                .collect(),
            edges: src
                .edges
                .iter()
                .map(|e| WireGraphEdgeEntry {
                    index_id: e.index_id.clone(),
                    src_id: e.src_id.clone(),
                    rel_label: e.rel_label.clone(),
                    dst_id: e.dst_id.clone(),
                    meta: e.meta.clone(),
                })
                .collect(),
            shared_edge_meta: None,
        }
    }
}

impl From<WireIndexMutations> for IndexMutations {
    fn from(src: WireIndexMutations) -> Self {
        let shared = src.shared_edge_meta;
        Self {
            ordered: src
                .ordered
                .into_iter()
                .map(|o| OrderedIndexEntry {
                    index_id: o.index_id,
                    sort_key: o.sort_key,
                    summary: o.summary,
                })
                .collect(),
            edges: src
                .edges
                .into_iter()
                .map(|e| {
                    let meta = if e.meta.is_empty() {
                        shared.clone().unwrap_or_default()
                    } else {
                        e.meta
                    };
                    GraphEdgeEntry {
                        index_id: e.index_id,
                        src_id: e.src_id,
                        rel_label: e.rel_label,
                        dst_id: e.dst_id,
                        meta,
                    }
                })
                .collect(),
        }
    }
}

/// Compact base64 wire representation of [`MutationOp`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum WireMutationOp {
    Put {
        #[serde(with = "base64_bytes")]
        value: Vec<u8>,
    },
    Remove,
}

impl From<MutationOp> for WireMutationOp {
    fn from(src: MutationOp) -> Self {
        match src {
            MutationOp::Put { value } => Self::Put { value },
            MutationOp::Remove => Self::Remove,
        }
    }
}

impl From<WireMutationOp> for MutationOp {
    fn from(src: WireMutationOp) -> Self {
        match src {
            WireMutationOp::Put { value } => Self::Put { value },
            WireMutationOp::Remove => Self::Remove,
        }
    }
}

/// Compact base64 wire representation of [`ReplicatedIdempotencyReceipt`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireReplicatedIdempotencyReceipt {
    #[serde(with = "base64_bytes")]
    pub lookup_key: Vec<u8>,
    pub request_fingerprint_sha256: [u8; 32],
    pub committed_seq: u64,
    pub committed_epoch: u64,
    pub committed_version: u64,
    pub committed_versions: Vec<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub atomic_result: Option<AtomicKvResult>,
}

impl From<ReplicatedIdempotencyReceipt> for WireReplicatedIdempotencyReceipt {
    fn from(r: ReplicatedIdempotencyReceipt) -> Self {
        Self {
            lookup_key: r.lookup_key,
            request_fingerprint_sha256: r.request_fingerprint_sha256,
            committed_seq: r.committed_seq,
            committed_epoch: r.committed_epoch,
            committed_version: r.committed_version,
            committed_versions: r.committed_versions,
            atomic_result: r.atomic_result,
        }
    }
}

impl From<WireReplicatedIdempotencyReceipt> for ReplicatedIdempotencyReceipt {
    fn from(r: WireReplicatedIdempotencyReceipt) -> Self {
        Self {
            lookup_key: r.lookup_key,
            request_fingerprint_sha256: r.request_fingerprint_sha256,
            committed_seq: r.committed_seq,
            committed_epoch: r.committed_epoch,
            committed_version: r.committed_version,
            committed_versions: r.committed_versions,
            atomic_result: r.atomic_result,
        }
    }
}

/// Compact base64 wire representation of [`ReplicatedDelta`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireReplicatedDelta {
    pub stamp: ReplicationStamp,
    pub namespace: String,
    #[serde(with = "base64_bytes")]
    pub key: Vec<u8>,
    pub op: WireMutationOp,
    #[serde(default)]
    pub preserve_indexes: bool,
    #[serde(default)]
    pub indexes: Option<WireIndexMutations>,
    #[serde(default)]
    pub search_op: Option<SearchLogOp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotency_receipt: Option<WireReplicatedIdempotencyReceipt>,
}

impl From<ReplicatedDelta> for WireReplicatedDelta {
    fn from(d: ReplicatedDelta) -> Self {
        Self {
            stamp: d.stamp,
            namespace: d.namespace,
            key: d.key,
            op: d.op.into(),
            preserve_indexes: d.preserve_indexes,
            indexes: d.indexes.as_ref().map(WireIndexMutations::from),
            search_op: d.search_op,
            idempotency_receipt: d
                .idempotency_receipt
                .map(|r| WireReplicatedIdempotencyReceipt::from(*r)),
        }
    }
}

impl From<WireReplicatedDelta> for ReplicatedDelta {
    fn from(d: WireReplicatedDelta) -> Self {
        Self {
            stamp: d.stamp,
            namespace: d.namespace,
            key: d.key,
            op: d.op.into(),
            preserve_indexes: d.preserve_indexes,
            indexes: d.indexes.map(IndexMutations::from),
            search_op: d.search_op,
            idempotency_receipt: d
                .idempotency_receipt
                .map(|r| Box::new(ReplicatedIdempotencyReceipt::from(r))),
        }
    }
}

/// Compact base64 wire representation of [`LogMutationDelta`] shared across mesh and HTTP `/v2/updates?encoding=wire`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireLogMutationDelta {
    pub namespace: String,
    #[serde(with = "base64_bytes")]
    pub key: Vec<u8>,
    pub op: WireMutationOp,
    pub flags: u8,
    #[serde(default)]
    pub preserve_indexes: bool,
    #[serde(default)]
    pub is_tier_swap: bool,
    #[serde(default)]
    pub indexes: Option<WireIndexMutations>,
    #[serde(default)]
    pub search_op: Option<SearchLogOp>,
    #[serde(default)]
    pub origin_stamp: Option<ReplicationStamp>,
}

impl From<LogMutationDelta> for WireLogMutationDelta {
    fn from(m: LogMutationDelta) -> Self {
        Self {
            namespace: m.namespace,
            key: m.key,
            op: m.op.into(),
            flags: m.flags,
            preserve_indexes: m.preserve_indexes,
            is_tier_swap: m.is_tier_swap,
            indexes: m.indexes.as_ref().map(WireIndexMutations::from),
            search_op: m.search_op,
            origin_stamp: m.origin_stamp,
        }
    }
}

impl From<WireLogMutationDelta> for LogMutationDelta {
    fn from(m: WireLogMutationDelta) -> Self {
        Self {
            namespace: m.namespace,
            key: m.key,
            op: m.op.into(),
            flags: m.flags,
            preserve_indexes: m.preserve_indexes,
            is_tier_swap: m.is_tier_swap,
            indexes: m.indexes.map(IndexMutations::from),
            search_op: m.search_op,
            origin_stamp: m.origin_stamp,
        }
    }
}

/// Compact base64 wire representation of [`LogDeltaEntry`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireLogDeltaEntry {
    pub seq: u64,
    pub epoch: u64,
    pub ts_ms: u64,
    pub replicated: bool,
    pub mutations: Vec<WireLogMutationDelta>,
    #[serde(default)]
    pub search_ops: Vec<SearchLogOp>,
    #[serde(default)]
    pub standalone_origin: Option<ReplicationStamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotency_receipt: Option<WireReplicatedIdempotencyReceipt>,
}

impl From<LogDeltaEntry> for WireLogDeltaEntry {
    fn from(e: LogDeltaEntry) -> Self {
        Self {
            seq: e.seq,
            epoch: e.epoch,
            ts_ms: e.ts_ms,
            replicated: e.replicated,
            mutations: e
                .mutations
                .into_iter()
                .map(WireLogMutationDelta::from)
                .collect(),
            search_ops: e.search_ops,
            standalone_origin: e.standalone_origin,
            idempotency_receipt: e
                .idempotency_receipt
                .map(WireReplicatedIdempotencyReceipt::from),
        }
    }
}

impl From<WireLogDeltaEntry> for LogDeltaEntry {
    fn from(e: WireLogDeltaEntry) -> Self {
        Self {
            seq: e.seq,
            epoch: e.epoch,
            ts_ms: e.ts_ms,
            replicated: e.replicated,
            mutations: e
                .mutations
                .into_iter()
                .map(LogMutationDelta::from)
                .collect(),
            search_ops: e.search_ops,
            standalone_origin: e.standalone_origin,
            idempotency_receipt: e
                .idempotency_receipt
                .map(ReplicatedIdempotencyReceipt::from),
        }
    }
}

/// Compact base64 wire representation of [`DeltaLogPage`] emitted by `GET /v2/updates?encoding=wire`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireDeltaLogPage {
    pub entries: Vec<WireLogDeltaEntry>,
    pub scanned_through_seq: u64,
}

impl From<DeltaLogPage> for WireDeltaLogPage {
    fn from(p: DeltaLogPage) -> Self {
        Self {
            entries: p.entries.into_iter().map(WireLogDeltaEntry::from).collect(),
            scanned_through_seq: p.scanned_through_seq,
        }
    }
}

impl From<WireDeltaLogPage> for DeltaLogPage {
    fn from(p: WireDeltaLogPage) -> Self {
        Self {
            entries: p.entries.into_iter().map(LogDeltaEntry::from).collect(),
            scanned_through_seq: p.scanned_through_seq,
        }
    }
}

/// Live delta batch published by a node onto `{cluster}/delta/{origin_node_id}`
/// and served by gap catch-up queryables on `{cluster}/catchup/{origin_node_id}`.
///
/// For transitive propagation (`relayed == true`), `origin_node_id`/`origin_seq` identify
/// the immediate relaying node's `CF_LOG` position while each delta's `stamp.origin_node_id`
/// and `stamp.origin_seq` preserve the original author's identity.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeshDeltaEnvelope {
    pub origin_node_id: String,
    pub origin_epoch: u64,
    pub origin_seq: u64,
    #[serde(default)]
    pub relayed: bool,
    #[serde(default)]
    pub deltas: Vec<WireReplicatedDelta>,
    #[serde(default)]
    pub standalone_search_ops: Vec<SearchLogOp>,
    #[serde(default)]
    pub standalone_origin: Option<ReplicationStamp>,
}

/// Query payload sent to `{cluster}/catchup/{peer_id}`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatchupRequest {
    pub since_origin_seq: u64,
    pub max_entries: usize,
    #[serde(default)]
    pub max_bytes: Option<usize>,
    #[serde(default)]
    pub expected_epoch: Option<u64>,
    #[serde(default)]
    pub requester_node_id: Option<String>,
}

/// Reply payload returned by `{cluster}/catchup/{peer_id}`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CatchupResponse {
    Batch {
        origin_node_id: String,
        origin_epoch: u64,
        envelopes: Vec<MeshDeltaEnvelope>,
        scanned_through_seq: u64,
        has_more: bool,
    },
    Gap {
        earliest_available_seq: u64,
        current_epoch: u64,
    },
    EpochMismatch {
        origin_node_id: String,
        current_epoch: u64,
    },
    Error(String),
}

/// Query payload sent to `{cluster}/digest/{peer_id}` for XOR anti-entropy comparison.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DigestRequest {
    pub namespace: String,
    #[serde(with = "base64_bytes")]
    pub key_prefix: Vec<u8>,
}

/// Deterministic XOR support-digest reply for fast partition detection and reconciliation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DigestResponse {
    pub node_id: String,
    pub epoch: u64,
    pub latest_seq: u64,
    pub entry_count: u64,
    pub xor_digest: [u8; 32],
}

/// Wire reply envelope for `{cluster}/digest/{peer_id}` so errors reply promptly instead of timing out.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DigestReply {
    Ok(DigestResponse),
    Error(String),
}

/// Convert one settled `CF_LOG` entry into an outbound [`MeshDeltaEnvelope`].
///
/// - Skips local tier-migration swaps (`is_tier_swap == true`) so ColdRef archival and
///   rehydration never enter the mesh.
/// - Relays replicated entries (`entry.replicated == true`) while preserving their original
///   `origin_stamp` so 3+ node topologies (`A <-> B <-> C`) converge cleanly without loops.
/// - Double-sanitizes every `SearchLogOp` so `SearchVisibility::Sealed` plaintext can NEVER
///   leave the node.
pub(in crate::mesh) fn build_envelope_from_log_entry(
    sender_node_id: &str,
    entry: &LogDeltaEntry,
) -> Result<Option<MeshDeltaEnvelope>, MembusError> {
    let mut deltas = Vec::with_capacity(entry.mutations.len());

    for m in &entry.mutations {
        if m.is_tier_swap {
            continue;
        }
        let value_sha256: [u8; 32] = match &m.op {
            MutationOp::Put { value } => Sha256::digest(value).into(),
            MutationOp::Remove => [0u8; 32],
        };
        let stamp = if entry.replicated {
            let Some(orig) = &m.origin_stamp else {
                continue;
            };
            orig.clone()
        } else {
            ReplicationStamp {
                timestamp_ms: entry.ts_ms,
                origin_node_id: sender_node_id.to_owned(),
                origin_seq: entry.seq,
                value_sha256,
            }
        };
        let search_op = match &m.search_op {
            Some(op) => Some(sanitize_search_log_op(op)?),
            None => None,
        };
        deltas.push(WireReplicatedDelta::from(ReplicatedDelta {
            stamp,
            namespace: m.namespace.clone(),
            key: m.key.clone(),
            op: m.op.clone(),
            preserve_indexes: m.preserve_indexes,
            indexes: m.indexes.clone(),
            search_op,
            idempotency_receipt: None,
        }));
    }
    if let (Some(receipt), Some(last)) = (entry.idempotency_receipt.as_ref(), deltas.last_mut()) {
        last.idempotency_receipt = Some(WireReplicatedIdempotencyReceipt::from(receipt.clone()));
    }

    let mut standalone_search_ops = Vec::with_capacity(entry.search_ops.len());
    for op in &entry.search_ops {
        standalone_search_ops.push(sanitize_search_log_op(op)?);
    }

    let standalone_origin = if !standalone_search_ops.is_empty() {
        if entry.replicated {
            entry.standalone_origin.clone()
        } else {
            Some(ReplicationStamp {
                timestamp_ms: entry.ts_ms,
                origin_node_id: sender_node_id.to_owned(),
                origin_seq: entry.seq,
                value_sha256: [0u8; 32],
            })
        }
    } else {
        None
    };

    if deltas.is_empty() && standalone_search_ops.is_empty() {
        return Ok(None);
    }

    Ok(Some(MeshDeltaEnvelope {
        origin_node_id: sender_node_id.to_owned(),
        origin_epoch: entry.epoch,
        origin_seq: entry.seq,
        relayed: entry.replicated,
        deltas,
        standalone_search_ops,
        standalone_origin,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_index_mutations_factored_round_trips_and_shrinks_shared_meta() {
        let pin = vec![0x5Au8; 1024];
        let src = IndexMutations {
            ordered: vec![],
            edges: (0..50)
                .map(|i| GraphEdgeEntry {
                    index_id: "links".into(),
                    src_id: b"owner".to_vec(),
                    rel_label: b"rel".to_vec(),
                    dst_id: format!("dst-{i:03}").into_bytes(),
                    meta: pin.clone(),
                })
                .collect(),
        };
        let inline_json = serde_json::to_vec(&WireIndexMutations::from(&src)).unwrap();
        let factored = WireIndexMutations::from_factored(&src);
        let factored_json = serde_json::to_vec(&factored).unwrap();
        assert!(
            factored_json.len() * 5 < inline_json.len(),
            "expected >5x reduction: inline={} factored={}",
            inline_json.len(),
            factored_json.len()
        );
        let decoded: WireIndexMutations = serde_json::from_slice(&factored_json).unwrap();
        assert_eq!(IndexMutations::from(decoded), src);
    }
}
