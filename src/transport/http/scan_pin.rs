//! Snapshot selection for paginated key scans (`/v2/scan/prefix`, `/v2/scan/range`).
//!
//! Without pinning fields each page opens a fresh MVCC snapshot, as before. With `"pin": true`
//! the first page retains its snapshot in the server's [`CutPins`] table and, when more pages
//! remain, reports `snapshot_pin` next to `snapshot_seq`. A request that sends both back
//! (`at_seq` is accepted for `snapshot_seq`) reads from that same retained snapshot, so writes
//! committed between pages cannot change, skip or repeat rows. The view is released after the
//! last page or when its retention lapses. A later continuation then fails with
//! `410 cut_expired`, and a `snapshot_seq` beyond the published sequence fails with
//! `400 invalid_argument`; neither falls back to a fresh snapshot.
//!
//! `snapshot_seq` alone does not identify a snapshot. It is the contiguous published sequence
//! captured before the physical snapshot, a lower bound on what the snapshot contains, so two
//! snapshots reporting the same number can differ. The handle names the physical view.

use std::sync::Arc;

use crate::storage::cluster::pins::CutPins;
use crate::storage::{OwnedSnapshot, StorageEngine};
use crate::types::{GroupId, MembusError, ShardPosition};

/// Group identifier of the local single-writer group.
const LOCAL_GROUP: GroupId = GroupId(0);

/// Retention of a pinned scan snapshot when the request does not name one.
pub(super) const DEFAULT_SCAN_RETAIN_MS: u64 = 30_000;

/// Pinning fields of a scan request.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct ScanPinRequest {
    pub(super) pin: bool,
    pub(super) snapshot_seq: Option<u64>,
    pub(super) snapshot_pin: Option<u64>,
    pub(super) retain_ms: Option<u64>,
}

enum Held {
    Fresh(OwnedSnapshot),
    Retained {
        snapshot: Arc<OwnedSnapshot>,
        position: ShardPosition,
        opened: bool,
    },
}

/// The snapshot serving one scan page.
pub(super) struct ScanSnapshot(Held);

impl ScanSnapshot {
    /// Open a fresh snapshot, retain a new one, or resolve the retained one the request names.
    pub(super) fn acquire(
        storage: &dyn StorageEngine,
        pins: &CutPins,
        request: &ScanPinRequest,
    ) -> Result<Self, MembusError> {
        match (request.snapshot_seq, request.snapshot_pin) {
            (None, None) if !request.pin => Ok(Self(Held::Fresh(storage.open_snapshot()?))),
            (None, None) => {
                let retain_ms = request.retain_ms.unwrap_or(DEFAULT_SCAN_RETAIN_MS);
                let (position, _) = pins.pin(storage, LOCAL_GROUP, retain_ms)?;
                match pins.resolve(&position) {
                    Ok(snapshot) => Ok(Self(Held::Retained {
                        snapshot,
                        position,
                        opened: true,
                    })),
                    Err(err) => {
                        pins.release(&position);
                        Err(err)
                    }
                }
            }
            (Some(snapshot_seq), Some(pin)) => {
                let position = ShardPosition {
                    group: LOCAL_GROUP,
                    generation: storage.epoch(),
                    term: 0,
                    index: snapshot_seq,
                    pin,
                };
                match pins.resolve(&position) {
                    Ok(snapshot) => Ok(Self(Held::Retained {
                        snapshot,
                        position,
                        opened: false,
                    })),
                    Err(err) => {
                        let published = storage.latest_seq();
                        if snapshot_seq > published {
                            return Err(MembusError::InvalidArgument(format!(
                                "snapshot_seq {snapshot_seq} is ahead of the published sequence \
                                 {published}; restart the scan without snapshot_seq"
                            )));
                        }
                        Err(MembusError::CutExpired(format!(
                            "scan snapshot {snapshot_seq} (pin {pin}) is no longer retained; \
                             restart the scan from its first page ({err})"
                        )))
                    }
                }
            }
            _ => Err(MembusError::InvalidArgument(
                "snapshot_seq and snapshot_pin continue a pinned scan and must be sent together; \
                 copy both from the previous page"
                    .to_owned(),
            )),
        }
    }

    pub(super) fn snapshot(&self) -> &OwnedSnapshot {
        match &self.0 {
            Held::Fresh(snapshot) => snapshot,
            Held::Retained { snapshot, .. } => snapshot,
        }
    }

    /// Keep the retained view while pages remain and release it otherwise. `truncated` is
    /// `None` when the page failed; a view opened by that page is then released, and a view
    /// named by the request stays retained so the caller can retry the page.
    ///
    /// Returns the handle to report with the page.
    pub(super) fn settle(self, pins: &CutPins, truncated: Option<bool>) -> Option<u64> {
        let Held::Retained {
            position, opened, ..
        } = self.0
        else {
            return None;
        };
        match truncated {
            Some(true) => Some(position.pin),
            Some(false) => {
                pins.release(&position);
                None
            }
            None => {
                if opened {
                    pins.release(&position);
                }
                None
            }
        }
    }
}
