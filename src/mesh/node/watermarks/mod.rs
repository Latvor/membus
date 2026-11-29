mod metadata;

use std::sync::Arc;

use parking_lot::Mutex as FastMutex;

use crate::mesh::protocol::{validate_node_id, MeshPeerWatermark};
use crate::storage::StorageEngine;
use crate::types::{now_unix_ms, MembusError};

use metadata::cas_peer_watermark;
pub(super) use metadata::{persist_published_seq, read_or_init_published_seq, read_peer_watermark};

pub(super) fn update_peer_inbound_watermark(
    storage: &dyn StorageEngine,
    peer_id: &str,
    remote_epoch: u64,
    origin_seq: u64,
    require_contiguous: bool,
    watermark_lock: &Arc<FastMutex<()>>,
) -> Result<(), MembusError> {
    cas_peer_watermark(
        storage,
        peer_id,
        watermark_lock,
        "peer watermark update",
        |prev| {
            let (next_epoch, next_seq) = match prev {
                Some(wm) if wm.remote_epoch == remote_epoch => {
                    if require_contiguous {
                        if origin_seq == wm.last_origin_seq.saturating_add(1) {
                            (remote_epoch, origin_seq)
                        } else {
                            // Out-of-order or duplicate live sample: preserve contiguous floor!
                            return None;
                        }
                    } else {
                        (remote_epoch, wm.last_origin_seq.max(origin_seq))
                    }
                }
                _ => {
                    if require_contiguous {
                        if origin_seq == 1 {
                            (remote_epoch, 1)
                        } else {
                            // First observed live sample skipped seq 1..origin_seq-1: hold floor at 0.
                            (remote_epoch, 0)
                        }
                    } else {
                        (remote_epoch, origin_seq)
                    }
                }
            };

            Some(MeshPeerWatermark {
                peer_id: peer_id.to_owned(),
                remote_epoch: next_epoch,
                last_origin_seq: next_seq,
                // Preserve existing outbound ack untouched (NEVER overwrite with local latest_seq!).
                local_epoch: prev.and_then(|p| p.local_epoch),
                outbound_acked_seq: prev.and_then(|p| p.outbound_acked_seq),
                updated_at_ms: now_unix_ms(),
            })
        },
    )
}

pub(super) fn reset_peer_inbound_epoch(
    storage: &dyn StorageEngine,
    peer_id: &str,
    new_remote_epoch: u64,
    watermark_lock: &Arc<FastMutex<()>>,
) -> Result<(), MembusError> {
    cas_peer_watermark(
        storage,
        peer_id,
        watermark_lock,
        "peer watermark epoch reset",
        |prev| {
            Some(MeshPeerWatermark {
                peer_id: peer_id.to_owned(),
                remote_epoch: new_remote_epoch,
                last_origin_seq: 0,
                local_epoch: prev.and_then(|p| p.local_epoch),
                outbound_acked_seq: prev.and_then(|p| p.outbound_acked_seq),
                updated_at_ms: now_unix_ms(),
            })
        },
    )
}

pub(super) fn record_peer_outbound_ack(
    storage: &dyn StorageEngine,
    peer_id: &str,
    local_epoch: u64,
    acked_seq: u64,
    watermark_lock: &Arc<FastMutex<()>>,
) -> Result<(), MembusError> {
    let clamped_ack = acked_seq.min(storage.latest_seq());
    cas_peer_watermark(
        storage,
        peer_id,
        watermark_lock,
        "peer outbound ack",
        |prev| {
            let next_outbound = match prev {
                Some(wm) if wm.local_epoch == Some(local_epoch) => {
                    wm.outbound_acked_seq.unwrap_or(0).max(clamped_ack)
                }
                _ => clamped_ack,
            };
            Some(MeshPeerWatermark {
                peer_id: peer_id.to_owned(),
                remote_epoch: prev.map_or(0, |p| p.remote_epoch),
                last_origin_seq: prev.map_or(0, |p| p.last_origin_seq),
                local_epoch: Some(local_epoch),
                outbound_acked_seq: Some(next_outbound),
                updated_at_ms: now_unix_ms(),
            })
        },
    )
}
