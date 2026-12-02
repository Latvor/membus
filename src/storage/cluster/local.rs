//! In-process groups backed by local [`StorageEngine`] instances.
//!
//! Each group is one storage engine; positions are retained snapshots in a shared [`CutPins`]
//! table. Every scan or adjacency call is recorded so callers can measure contacted groups.

use std::collections::BTreeMap;
use std::sync::Arc;

use parking_lot::Mutex;

use crate::storage::cluster::pins::CutPins;
use crate::storage::cluster::reader::{
    GroupGraphReader, GroupNeighborRequest, GroupReader, GroupScanPage, GroupScanRequest,
    GroupScanner, PinnedPosition, ScanEntry,
};
use crate::storage::contract::StorageEngine;
use crate::types::read_cut::ShardPosition;
use crate::types::routing::GroupId;
use crate::types::{BatchNeighborPage, MembusError, ScanOptions};

/// A set of local groups sharing one retained-view table.
pub struct LocalGroups {
    groups: BTreeMap<GroupId, Arc<dyn StorageEngine>>,
    pins: CutPins,
    calls: Mutex<Vec<GroupId>>,
}

impl std::fmt::Debug for LocalGroups {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalGroups")
            .field("groups", &self.groups.keys().collect::<Vec<_>>())
            .field("pins", &self.pins)
            .finish()
    }
}

impl LocalGroups {
    pub fn new(pins: CutPins) -> Self {
        Self {
            groups: BTreeMap::new(),
            pins,
            calls: Mutex::new(Vec::new()),
        }
    }

    pub fn insert(&mut self, group: GroupId, storage: Arc<dyn StorageEngine>) {
        self.groups.insert(group, storage);
    }

    pub fn storage(&self, group: GroupId) -> Result<&Arc<dyn StorageEngine>, MembusError> {
        self.groups
            .get(&group)
            .ok_or_else(|| MembusError::NotFound(format!("unknown group {group}")))
    }

    pub fn pins(&self) -> &CutPins {
        &self.pins
    }

    /// Groups called since the last [`Self::take_calls`], in call order.
    pub fn take_calls(&self) -> Vec<GroupId> {
        std::mem::take(&mut *self.calls.lock())
    }

    fn record_call(&self, group: GroupId) {
        self.calls.lock().push(group);
    }
}

impl GroupReader for LocalGroups {
    fn pin_cut(&self, group: GroupId, ttl_ms: u64) -> Result<PinnedPosition, MembusError> {
        let storage = self.storage(group)?;
        let (position, expires_at_ms) = self.pins.pin(storage.as_ref(), group, ttl_ms)?;
        Ok(PinnedPosition {
            position,
            expires_at_ms,
        })
    }

    fn release_cut(&self, position: &ShardPosition) {
        self.pins.release(position);
    }

    fn now_ms(&self) -> u64 {
        self.pins.now_ms()
    }
}

impl GroupScanner for LocalGroups {
    fn scan_group(&self, request: &GroupScanRequest) -> Result<GroupScanPage, MembusError> {
        let group = request.position.group;
        let storage = self.storage(group)?;
        let snapshot = self.pins.resolve(&request.position)?;
        self.record_call(group);
        let mut page = GroupScanPage::default();
        let mut bytes = 0usize;
        for range in &request.ranges {
            let remaining = request.limit - page.entries.len();
            if remaining == 0 || bytes >= request.max_bytes {
                page.more = true;
                break;
            }
            let rows = storage.scan_range(
                &snapshot,
                &request.namespace,
                &range.start,
                range.end.as_deref().unwrap_or_default(),
                &ScanOptions {
                    after_key: None,
                    limit: remaining,
                    max_bytes: request.max_bytes - bytes,
                },
            )?;
            for record in rows.records {
                bytes += record.key.len() + record.value.len();
                page.entries.push(ScanEntry {
                    key: record.key,
                    value: record.value,
                    version: record.meta.version,
                });
            }
            if rows.truncated {
                page.more = true;
                break;
            }
        }
        Ok(page)
    }
}

impl GroupGraphReader for LocalGroups {
    fn batch_neighbors(
        &self,
        request: &GroupNeighborRequest,
        owner_visible: &dyn Fn(&[u8]) -> bool,
    ) -> Result<BatchNeighborPage, MembusError> {
        let group = request.position.group;
        let storage = self.storage(group)?;
        let snapshot = self.pins.resolve(&request.position)?;
        self.record_call(group);
        storage.batch_neighbors(
            &snapshot,
            &request.namespace,
            &request.index_id,
            &request.frontier,
            &request.options,
            owner_visible,
        )
    }
}
