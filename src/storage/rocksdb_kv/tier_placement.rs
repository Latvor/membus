use std::time::Instant;

use crate::storage::codec::encode_cas_blob_key;
use crate::storage::contract::{CasReadSource, MetaCasGuard};
use crate::storage::os_cache::OsCacheStats;
use crate::storage::rocksdb_kv::RocksDbStorage;
use crate::storage::tier_config::StorageTierConfig;
use crate::types::MembusError;

/// Versioned metadata prefix for placement membership. The CAS key contains
/// both namespace and digest; never infer authorization from a global file.
const PLACEMENT_PREFIX: &[u8] = b"tier:cas:v1:";

fn placement_key(namespace: &str, digest: &[u8; 32]) -> Result<Vec<u8>, MembusError> {
    let mut key = PLACEMENT_PREFIX.to_vec();
    key.extend(encode_cas_blob_key(namespace, digest)?);
    Ok(key)
}

impl RocksDbStorage {
    pub fn storage_tiers(&self) -> Option<&StorageTierConfig> {
        self.tiered_blobs.as_ref().map(|t| t.config())
    }

    /// Explicit maintenance operation: certify a read-mostly, immutable CAS
    /// object for secondary placement. Keep the original RocksDB payload for
    /// rollback, backup portability, and adaptive fallback. Publish membership
    /// durably only after the replica has been synced and verified.
    ///
    /// Returns false if the namespace does not own the blob. No ordinary put
    /// or mutable BlobDB compaction writes are redirected to another drive.
    pub fn place_cas_blob(&self, namespace: &str, digest: &[u8; 32]) -> Result<bool, MembusError> {
        let Some(tiers) = &self.tiered_blobs else {
            return Err(MembusError::InvalidArgument(
                "storage tiers are disabled".into(),
            ));
        };
        let Some(bytes) = self.get_hot_cas_blob(namespace, digest)? else {
            return Ok(false);
        };
        tiers.place(digest, &bytes)?;
        // sync=true also flushes the preceding hot CAS WAL, even if its
        // initial acknowledgment was Fast. The old location is never deleted.
        let key = placement_key(namespace, digest)?;
        let marker = (bytes.len() as u64).to_be_bytes().to_vec();
        let old = self.meta_get_impl(&key)?;
        if old.as_ref() == Some(&marker) {
            return Ok(true);
        }
        if old.is_some() {
            return Err(MembusError::Corruption(
                "existing tier placement differs".into(),
            ));
        }
        match self.meta_cas_batch_impl(
            &[MetaCasGuard {
                key: key.clone(),
                expected: None,
            }],
            &[(key.clone(), marker.clone())],
            &[],
            true,
        ) {
            Ok(()) => Ok(true),
            Err(MembusError::TxConflict(_))
                if self.meta_get_impl(&key)?.as_ref() == Some(&marker) =>
            {
                Ok(true)
            }
            Err(err) => Err(err),
        }
    }

    /// Supply a fresh trusted observation for this cache device. Absent,
    /// stale, invalid or busy metrics block every optional cache read.
    pub fn observe_os_cache_pressure(&self, disk_busy_pct: f64, queue_depth: f64) {
        self.observe_os_cache_pressure_at(Instant::now(), disk_busy_pct, queue_depth);
    }

    /// Supply a trusted observation anchored at `observed_at` (e.g. acquisition start)
    /// so delayed counter formatting cannot extend freshness past the acquisition window.
    pub fn observe_os_cache_pressure_at(
        &self,
        observed_at: Instant,
        disk_busy_pct: f64,
        queue_depth: f64,
    ) {
        if let Some(tiers) = &self.tiered_blobs {
            tiers.observe_os_at(observed_at, disk_busy_pct, queue_depth);
        }
    }

    pub fn tier_read_stats(&self) -> crate::storage::TierReadStats {
        self.tiered_blobs
            .as_ref()
            .map_or(crate::storage::TierReadStats::default(), |t| t.stats())
    }

    pub fn os_cache_stats(&self) -> OsCacheStats {
        self.tiered_blobs
            .as_ref()
            .map_or(OsCacheStats::default(), |t| t.os_stats())
    }

    pub(crate) fn get_placed_cas_blob(
        &self,
        namespace: &str,
        digest: &[u8; 32],
    ) -> Result<Option<(Vec<u8>, CasReadSource)>, MembusError> {
        if let Some(tiers) = &self.tiered_blobs {
            if let Some(raw) = self.meta_get_impl(&placement_key(namespace, digest)?)? {
                if let Ok(n) = <[u8; 8]>::try_from(raw) {
                    if let Ok(size) = usize::try_from(u64::from_be_bytes(n)) {
                        if size <= self.config.max_value_bytes {
                            return tiers
                                .read(digest, size, || self.get_hot_cas_blob(namespace, digest))
                                .map(Some);
                        }
                    }
                }
            }
        }
        self.get_hot_cas_blob(namespace, digest)
            .map(|value| value.map(|bytes| (bytes, CasReadSource::Hot)))
    }
}
