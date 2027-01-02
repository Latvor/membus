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
    Fresh(Arc<OwnedSnapshot>),
    Retained {
        snapshot: Arc<OwnedSnapshot>,
        position: ShardPosition,
        opened: bool,
    },
}

/// The snapshot serving one scan page.
///
/// Dropping it unsettled (the page failed, panicked, timed out in `run_blocking_query`, or
/// its handler future was cancelled) releases a view this request opened and keeps a view
/// the request named so the caller can retry that page.
pub(super) struct ScanSnapshot {
    held: Option<Held>,
    pins: Arc<CutPins>,
}

impl ScanSnapshot {
    /// Open a fresh snapshot, retain a new one, or resolve the retained one the request names.
    pub(super) fn acquire(
        storage: &dyn StorageEngine,
        pins: &Arc<CutPins>,
        request: &ScanPinRequest,
    ) -> Result<Self, MembusError> {
        let held = match (request.snapshot_seq, request.snapshot_pin) {
            (None, None) if !request.pin => {
                Held::Fresh(pins.acquire_snapshot(storage, LOCAL_GROUP)?.1)
            }
            (None, None) => {
                let retain_ms = request.retain_ms.unwrap_or(DEFAULT_SCAN_RETAIN_MS);
                let (position, _) = pins.pin(storage, LOCAL_GROUP, retain_ms)?;
                match pins.resolve(&position) {
                    Ok(snapshot) => Held::Retained {
                        snapshot,
                        position,
                        opened: true,
                    },
                    Err(err) => {
                        pins.release(&position);
                        return Err(err);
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
                    Ok(snapshot) => Held::Retained {
                        snapshot,
                        position,
                        opened: false,
                    },
                    Err(err) => {
                        let published = storage.latest_seq();
                        if snapshot_seq > published {
                            return Err(MembusError::InvalidArgument(format!(
                                "snapshot_seq {snapshot_seq} is ahead of the published sequence \
                                 {published}; restart the scan without snapshot_seq"
                            )));
                        }
                        return Err(MembusError::CutExpired(format!(
                            "scan snapshot {snapshot_seq} (pin {pin}) is no longer retained; \
                             restart the scan from its first page ({err})"
                        )));
                    }
                }
            }
            _ => return Err(MembusError::InvalidArgument(
                "snapshot_seq and snapshot_pin continue a pinned scan and must be sent together; \
                     copy both from the previous page"
                    .to_owned(),
            )),
        };
        Ok(Self {
            held: Some(held),
            pins: Arc::clone(pins),
        })
    }

    pub(super) fn snapshot(&self) -> &OwnedSnapshot {
        match self.held.as_ref().expect("snapshot read after settle") {
            Held::Fresh(snapshot) => snapshot,
            Held::Retained { snapshot, .. } => snapshot,
        }
    }

    /// Settle a page that is being returned to its caller: keep the retained view while pages
    /// remain and release it after the last page. Call on the request task after the blocking
    /// job returned, never inside it, so an undelivered page is settled by `Drop` instead.
    pub(super) fn settle(mut self, truncated: bool) -> Option<u64> {
        let Some(Held::Retained { position, .. }) = self.held.take() else {
            return None;
        };
        if truncated {
            Some(position.pin)
        } else {
            self.pins.release(&position);
            None
        }
    }
}

impl Drop for ScanSnapshot {
    fn drop(&mut self) {
        if let Some(Held::Retained {
            position,
            opened: true,
            ..
        }) = &self.held
        {
            self.pins.release(position);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::{NoopPublisher, RocksDbStorage, StorageConfig};
    use crate::types::{Ack, ExpectedVersion};

    #[test]
    fn drop_unsettled_releases_opened_and_preserves_named_view() {
        let dir = tempfile::tempdir().unwrap();
        let storage = RocksDbStorage::open(
            dir.path(),
            StorageConfig::default(),
            Arc::new(NoopPublisher),
        )
        .unwrap();
        storage
            .put("ns", b"k1", b"v1", Ack::Flush, ExpectedVersion::Any)
            .unwrap();
        let pins = Arc::new(CutPins::default());

        // 1. Opening pin:true dropped unsettled MUST release its CutPins slot immediately.
        let opened = ScanSnapshot::acquire(
            &storage,
            &pins,
            &ScanPinRequest {
                pin: true,
                ..ScanPinRequest::default()
            },
        )
        .unwrap();
        assert_eq!(pins.active(), 1);
        drop(opened);
        assert_eq!(
            pins.active(),
            0,
            "unsettled opened pin must be released on Drop"
        );

        // 2. Settling truncated=true retains the pin; acquiring it by name and dropping unsettled
        //    MUST preserve the named view so the caller can retry!
        let opened = ScanSnapshot::acquire(
            &storage,
            &pins,
            &ScanPinRequest {
                pin: true,
                ..ScanPinRequest::default()
            },
        )
        .unwrap();
        let seq = opened.snapshot().snapshot_seq();
        let pin = opened.settle(true).expect("truncated page returns pin");
        assert_eq!(pins.active(), 1);

        let named = ScanSnapshot::acquire(
            &storage,
            &pins,
            &ScanPinRequest {
                pin: false,
                snapshot_seq: Some(seq),
                snapshot_pin: Some(pin),
                retain_ms: None,
            },
        )
        .unwrap();
        drop(named);
        assert_eq!(
            pins.active(),
            1,
            "unsettled named continuation drop must preserve pin for retry"
        );

        // 3. Retry succeeds and settle(false) releases the view.
        let retry = ScanSnapshot::acquire(
            &storage,
            &pins,
            &ScanPinRequest {
                pin: false,
                snapshot_seq: Some(seq),
                snapshot_pin: Some(pin),
                retain_ms: None,
            },
        )
        .unwrap();
        assert_eq!(retry.settle(false), None);
        assert_eq!(pins.active(), 0);
    }
}
