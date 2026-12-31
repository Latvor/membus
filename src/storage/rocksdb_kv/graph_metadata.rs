//! Resolve owner pins for single and batched graph reads.

use std::collections::HashMap;
use std::sync::Arc;

use rocksdb::BoundColumnFamily;

use crate::index::ReversePostings;
use crate::storage::{codec::encode_kv_key, constants::CF_IDX_REV, OwnedSnapshot};
use crate::types::MembusError;

use super::helpers::{bad_inventory, map_tx_err};
use super::state::RocksDbStorage;

/// Resolve factored metadata against the same snapshot and cache one header per visible owner.
pub(super) struct GraphMetadata<'a> {
    snapshot: &'a OwnedSnapshot,
    manifests: Arc<BoundColumnFamily<'a>>,
    namespace: &'a str,
    pins: HashMap<Vec<u8>, Option<Vec<u8>>>,
}

impl<'a> GraphMetadata<'a> {
    pub(super) fn new(
        storage: &'a RocksDbStorage,
        snapshot: &'a OwnedSnapshot,
        namespace: &'a str,
    ) -> Result<Self, MembusError> {
        Ok(Self {
            snapshot,
            manifests: storage.cf(CF_IDX_REV)?,
            namespace,
            pins: HashMap::new(),
        })
    }

    pub(super) fn resolve<'b>(
        &'b mut self,
        owner: &[u8],
        inline: &'b [u8],
    ) -> Result<&'b [u8], MembusError> {
        if !inline.is_empty() {
            return Ok(inline);
        }
        if !self.pins.contains_key(owner) {
            let key = encode_kv_key(self.namespace, owner);
            let manifest = self
                .snapshot
                .inner()
                .get_pinned_cf(&self.manifests, key)
                .map_err(map_tx_err)?
                .ok_or_else(bad_inventory)?;
            let (pin, _) = ReversePostings::split_owner_pin(&manifest)?;
            self.pins.insert(owner.to_vec(), pin.map(<[u8]>::to_vec));
        }
        Ok(self.pins[owner].as_deref().unwrap_or(inline))
    }
}
