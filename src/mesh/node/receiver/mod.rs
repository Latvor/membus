mod search_ops;

use std::sync::Arc;

use parking_lot::Mutex as FastMutex;

use crate::auth::{AuthConfig, AuthStore};
use crate::mesh::protocol::{validate_node_id, MeshDeltaEnvelope};
use crate::search::SearchEngine;
use crate::storage::StorageEngine;
use crate::types::{
    sanitize_search_log_op, Ack, AuthMode, MembusError, Permission, ReplicatedDelta,
};

use self::search_ops::apply_standalone_search_ops;
use super::watermarks::update_peer_inbound_watermark;

// The mesh carries no caller credentials. Validate the entire envelope before
// the first write, including search targets independent of the primary key.
fn authorize_envelope(
    policy: &AuthConfig,
    envelope: &MeshDeltaEnvelope,
) -> Result<(), MembusError> {
    if policy.mode() == AuthMode::SelectedWrites {
        for delta in &envelope.deltas {
            if delta.idempotency_receipt.is_some() {
                policy.authorize_admin(None, None)?;
            }
            policy.authorize(None, &delta.namespace, &delta.key, Permission::Write)?;
            if let Some(op) = &delta.search_op {
                policy.authorize_search_op(None, op)?;
            }
        }
        for op in &envelope.standalone_search_ops {
            policy.authorize_search_op(None, op)?;
        }
    }
    Ok(())
}

pub(super) fn apply_envelope_blocking(
    auth: &AuthStore,
    storage: &dyn StorageEngine,
    search: Option<&SearchEngine>,
    local_node_id: &str,
    envelope: &MeshDeltaEnvelope,
    watermark_lock: &Arc<FastMutex<()>>,
    require_contiguous_watermark: bool,
) -> Result<(usize, usize), MembusError> {
    if envelope.origin_node_id == local_node_id {
        return Ok((0, envelope.deltas.len()));
    }
    validate_node_id(&envelope.origin_node_id)?;
    let policy = auth.write_policy(auth.generation())?;
    authorize_envelope(&policy, envelope)?;

    let mut applied = 0usize;
    let mut skipped = 0usize;

    for wire_delta in &envelope.deltas {
        let mut clean_delta: ReplicatedDelta = wire_delta.clone().into();
        validate_node_id(&clean_delta.stamp.origin_node_id)?;

        // For non-relayed origin envelopes, enforce strict sender == origin_node_id consistency.
        if !envelope.relayed && clean_delta.stamp.origin_node_id != envelope.origin_node_id {
            return Err(MembusError::Protocol(format!(
                "non-relayed envelope from '{}' carries mismatched delta origin '{}'",
                envelope.origin_node_id, clean_delta.stamp.origin_node_id
            )));
        }
        // Never re-apply our own authored mutation bounced back via a transitive relay.
        if storage.is_local_origin_stamp(local_node_id, &clean_delta.stamp) {
            skipped = skipped.saturating_add(1);
            continue;
        }
        if let Some(op) = &clean_delta.search_op {
            clean_delta.search_op = Some(sanitize_search_log_op(op)?);
        }
        let res = storage.apply_replicated_delta(local_node_id, &clean_delta, Ack::Fast)?;
        if res.applied {
            applied = applied.saturating_add(1);
            if let (Some(engine), Some(local_seq)) = (search, res.local_seq) {
                let Some(op) = clean_delta.op.search_projection(
                    &clean_delta.namespace,
                    &clean_delta.key,
                    clean_delta.search_op,
                ) else {
                    continue;
                };
                if let Err(err) = engine.ingest_committed_op(local_seq, 0, storage.epoch(), op) {
                    engine.record_deferred_ingest(local_seq, &err);
                }
            }
        } else {
            skipped = skipped.saturating_add(1);
        }
    }

    if !envelope.standalone_search_ops.is_empty() {
        let (sa, ss) = apply_standalone_search_ops(storage, search, local_node_id, envelope)?;
        applied = applied.saturating_add(sa);
        skipped = skipped.saturating_add(ss);
    }

    update_peer_inbound_watermark(
        storage,
        &envelope.origin_node_id,
        envelope.origin_epoch,
        envelope.origin_seq,
        require_contiguous_watermark,
        watermark_lock,
    )?;

    Ok((applied, skipped))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::SearchLogOp;

    #[test]
    fn selected_writes_checks_whole_mesh_envelope_including_search() {
        let policy = AuthConfig::selected_writes(["locked".into()], vec![]).unwrap();
        let mut envelope: MeshDeltaEnvelope = serde_json::from_value(serde_json::json!({
            "origin_node_id":"source","origin_epoch":1,"origin_seq":1,
            "deltas":[{"namespace":"open","key":"aw==","op":"Remove",
                "stamp":{"timestamp_ms":1,"origin_node_id":"source","origin_seq":1,"value_sha256":vec![0;32]}}]
        })).unwrap();
        authorize_envelope(&policy, &envelope).unwrap();
        let mut later = envelope.deltas[0].clone();
        later.namespace = "locked".into();
        envelope.deltas.push(later);
        assert!(authorize_envelope(&policy, &envelope).is_err());
        envelope.deltas.pop();
        let op = SearchLogOp::Delete {
            namespace: "locked".into(),
            doc_id: "k".into(),
        };
        envelope.deltas[0].search_op = Some(op.clone());
        assert!(authorize_envelope(&policy, &envelope).is_err());
        envelope.deltas[0].search_op = None;
        envelope.standalone_search_ops.push(op);
        assert!(authorize_envelope(&policy, &envelope).is_err());
    }
}
