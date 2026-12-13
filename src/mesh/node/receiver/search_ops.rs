use crate::mesh::protocol::{validate_node_id, MeshDeltaEnvelope};
use crate::search::SearchEngine;
use crate::storage::StorageEngine;
use crate::types::{now_unix_ms, sanitize_search_log_op, Ack, MembusError, ReplicationStamp};

pub(super) fn apply_standalone_search_ops(
    storage: &dyn StorageEngine,
    search: Option<&SearchEngine>,
    local_node_id: &str,
    envelope: &MeshDeltaEnvelope,
) -> Result<(usize, usize), MembusError> {
    let origin_stamp = envelope
        .standalone_origin
        .clone()
        .unwrap_or_else(|| ReplicationStamp {
            timestamp_ms: now_unix_ms(),
            origin_node_id: envelope.origin_node_id.clone(),
            origin_seq: envelope.origin_seq,
            value_sha256: [0u8; 32],
        });
    validate_node_id(&origin_stamp.origin_node_id)?;
    if !envelope.relayed && origin_stamp.origin_node_id != envelope.origin_node_id {
        return Err(MembusError::Protocol(format!(
            "non-relayed envelope from '{}' carries mismatched standalone search origin '{}'",
            envelope.origin_node_id, origin_stamp.origin_node_id
        )));
    }
    if storage.is_local_origin_stamp(local_node_id, &origin_stamp) {
        return Ok((0, envelope.standalone_search_ops.len()));
    }

    let mut sanitized_ops = Vec::with_capacity(envelope.standalone_search_ops.len());
    for op in &envelope.standalone_search_ops {
        sanitized_ops.push(sanitize_search_log_op(op)?);
    }
    let res = storage.append_replicated_search_ops(&origin_stamp, &sanitized_ops, Ack::Fast)?;
    if res.applied {
        let count = sanitized_ops.len();
        if let (Some(engine), Some(local_seq)) = (search, res.local_seq) {
            for (idx, op) in sanitized_ops.into_iter().enumerate() {
                if let Err(err) = engine.ingest_committed_op(
                    local_seq,
                    u32::try_from(idx).unwrap_or(u32::MAX),
                    storage.epoch(),
                    op,
                ) {
                    engine.record_deferred_ingest(local_seq, &err);
                }
            }
        }
        Ok((count, 0))
    } else {
        Ok((0, sanitized_ops.len()))
    }
}
