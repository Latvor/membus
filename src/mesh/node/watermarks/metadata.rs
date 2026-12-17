use std::sync::Arc;

use parking_lot::Mutex as FastMutex;

use crate::mesh::protocol::{
    peer_watermark_meta_key, validate_node_id, MeshPeerWatermark, META_KEY_MESH_PUB_SEQ,
};
use crate::storage::{MetaCasGuard, StorageEngine};
use crate::types::MembusError;

pub(in crate::mesh::node) fn read_or_init_published_seq(
    storage: &dyn StorageEngine,
) -> Result<u64, MembusError> {
    let current_epoch = storage.epoch();
    if let Some(raw) = storage.meta_get(META_KEY_MESH_PUB_SEQ)? {
        if raw.len() != 16 {
            return Err(MembusError::Corruption(format!(
                "corrupt mesh:pub_seq watermark: expected 16 bytes, got {}",
                raw.len()
            )));
        }
        let saved_epoch = u64::from_be_bytes(raw[0..8].try_into().unwrap());
        let saved_seq = u64::from_be_bytes(raw[8..16].try_into().unwrap());
        if saved_epoch == current_epoch {
            return Ok(saved_seq);
        }
    }
    // Persist initial `mesh:pub_seq` on startup so safe log-trimming honors an active mesh node.
    persist_published_seq(storage, 0)?;
    Ok(0)
}

pub(in crate::mesh::node) fn persist_published_seq(
    storage: &dyn StorageEngine,
    seq: u64,
) -> Result<(), MembusError> {
    let mut raw = [0u8; 16];
    raw[0..8].copy_from_slice(&storage.epoch().to_be_bytes());
    raw[8..16].copy_from_slice(&seq.to_be_bytes());
    storage.meta_put(META_KEY_MESH_PUB_SEQ, &raw, false)
}

pub(in crate::mesh::node) fn read_peer_watermark(
    storage: &dyn StorageEngine,
    peer_id: &str,
) -> Result<Option<MeshPeerWatermark>, MembusError> {
    validate_node_id(peer_id)?;
    let key = peer_watermark_meta_key(peer_id);
    let Some(raw) = storage.meta_get(&key)? else {
        return Ok(None);
    };
    let wm: MeshPeerWatermark = serde_json::from_slice(&raw)
        .map_err(|err| MembusError::Corruption(format!("corrupt peer watermark: {err}")))?;
    Ok(Some(wm))
}

pub(super) fn cas_peer_watermark<F>(
    storage: &dyn StorageEngine,
    peer_id: &str,
    watermark_lock: &Arc<FastMutex<()>>,
    contention_label: &str,
    build_next: F,
) -> Result<(), MembusError>
where
    F: Fn(Option<&MeshPeerWatermark>) -> Option<MeshPeerWatermark>,
{
    let _guard = watermark_lock.lock();
    let key = peer_watermark_meta_key(peer_id);

    for _ in 0..8 {
        let prev_raw = storage.meta_get(&key)?;
        let prev: Option<MeshPeerWatermark> = match &prev_raw {
            Some(bytes) => Some(serde_json::from_slice(bytes).map_err(|err| {
                MembusError::Corruption(format!("corrupt peer watermark '{peer_id}': {err}"))
            })?),
            None => None,
        };

        let Some(wm) = build_next(prev.as_ref()) else {
            return Ok(());
        };
        let encoded = serde_json::to_vec(&wm)
            .map_err(|err| MembusError::Storage(format!("encode peer watermark failed: {err}")))?;
        match storage.meta_cas_batch(
            &[MetaCasGuard {
                key: key.clone(),
                expected: prev_raw,
            }],
            &[(key.clone(), encoded)],
            &[],
            false,
        ) {
            Ok(()) => return Ok(()),
            Err(MembusError::TxConflict(_)) => continue,
            Err(err) => return Err(err),
        }
    }
    Err(MembusError::TxConflict(format!(
        "{contention_label} contention for '{peer_id}'"
    )))
}
