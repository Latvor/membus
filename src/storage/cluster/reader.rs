//! Per-group read interfaces used by the partition-aware executors.

use crate::index::BatchNeighborOptions;
use crate::types::read_cut::ShardPosition;
use crate::types::routing::{GroupId, KeyRange};
use crate::types::{BatchNeighborPage, MembusError};

/// Retains MVCC views so a multi-call read observes one cut.
pub trait GroupReader: Send + Sync {
    /// Retain a view of `group` for up to `ttl_ms` and return the position it serves.
    fn pin_cut(&self, group: GroupId, ttl_ms: u64) -> Result<PinnedPosition, MembusError>;
    /// Drop a retained view. Unknown or already expired positions are ignored.
    fn release_cut(&self, position: &ShardPosition);
    /// Monotonic milliseconds in the same timebase as [`PinnedPosition::expires_at_ms`].
    fn now_ms(&self) -> u64;
}

/// A retained position and the deadline until which it stays readable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PinnedPosition {
    pub position: ShardPosition,
    pub expires_at_ms: u64,
}

/// One key/value row returned by a group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScanEntry {
    pub key: Vec<u8>,
    pub value: Vec<u8>,
    pub version: u64,
}

/// One page request against one group at a retained position.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupScanRequest {
    pub position: ShardPosition,
    pub namespace: String,
    /// Disjoint ranges in ascending order.
    pub ranges: Vec<KeyRange>,
    pub limit: usize,
    pub max_bytes: usize,
}

/// Ascending rows from one group. `more` means rows beyond the last returned key remain.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GroupScanPage {
    pub entries: Vec<ScanEntry>,
    pub more: bool,
}

/// Ordered key reads against one group.
pub trait GroupScanner: GroupReader {
    fn scan_group(&self, request: &GroupScanRequest) -> Result<GroupScanPage, MembusError>;
}

/// One batch neighbor request against one group at a retained position.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupNeighborRequest {
    pub position: ShardPosition,
    pub namespace: String,
    pub index_id: String,
    pub frontier: Vec<Vec<u8>>,
    pub options: BatchNeighborOptions,
}

/// Graph adjacency reads against one group.
pub trait GroupGraphReader: GroupReader {
    fn batch_neighbors(
        &self,
        request: &GroupNeighborRequest,
        owner_visible: &dyn Fn(&[u8]) -> bool,
    ) -> Result<BatchNeighborPage, MembusError>;
}
