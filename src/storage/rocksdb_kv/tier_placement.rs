use std::time::Instant;

use rocksdb::{OptimisticTransactionOptions, ReadOptions, WriteOptions};

use crate::storage::codec::encode_cas_blob_key;
use crate::storage::constants::{CF_BLOB, CF_META};
use crate::storage::contract::CasReadSource;
use crate::storage::os_cache::OsCacheStats;
use crate::storage::rocksdb_kv::helpers::{map_rocksdb_err, map_tx_err};
use crate::storage::rocksdb_kv::RocksDbStorage;
use crate::storage::tier_config::StorageTierConfig;
use crate::types::MembusError;

/// Versioned metadata prefix for placement membership. The CAS key contains
/// both namespace and digest; never infer authorization from a global file.
const PLACEMENT_PREFIX: &[u8] = b"tier:cas:v1:";

pub(crate) fn placement_key(namespace: &str, digest: &[u8; 32]) -> Result<Vec<u8>, MembusError> {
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
        // Verified filesystem publication stays outside the RocksDB transaction.
        tiers.place(digest, &bytes)?;

        // Bind marker publication atomically to live CF_BLOB membership under one optimistic
        // cross-CF snapshot cut (including already-matching marker and conflict-recovery paths).
        let blob_key = encode_cas_blob_key(namespace, digest)?;
        let meta_key = placement_key(namespace, digest)?;
        let marker = (bytes.len() as u64).to_be_bytes();
        let _permit = self.admission.try_acquire(
            meta_key
                .len()
                .saturating_add(marker.len())
                .saturating_add(32),
        )?;
        let blob_cf = self.cf(CF_BLOB)?;
        let meta_cf = self.cf(CF_META)?;
        let mut wo = WriteOptions::default();
        // sync=true also flushes any preceding hot CAS WAL.
        wo.set_sync(true);
        let mut tx_opts = OptimisticTransactionOptions::default();
        tx_opts.set_snapshot(true);

        for _ in 0..16 {
            let tx = self.db.transaction_opt(&wo, &tx_opts);
            {
                let snap = tx.snapshot();
                let mut ro = ReadOptions::default();
                ro.set_snapshot(&snap);
                let live_hot = tx
                    .get_pinned_for_update_cf_opt(&blob_cf, &blob_key, true, &ro)
                    .map_err(map_tx_err)?;
                if live_hot.is_none() {
                    return Ok(false);
                }
                let existing = tx
                    .get_pinned_for_update_cf_opt(&meta_cf, &meta_key, true, &ro)
                    .map_err(map_tx_err)?;
                if let Some(old) = existing {
                    if old.as_ref() == marker.as_slice() {
                        return Ok(true);
                    }
                    return Err(MembusError::Corruption(
                        "existing tier placement differs".into(),
                    ));
                }
            }
            tx.put_cf(&meta_cf, &meta_key, marker).map_err(map_tx_err)?;
            match tx.commit().map_err(map_tx_err) {
                Ok(()) => return Ok(true),
                Err(MembusError::TxConflict(_)) => continue,
                Err(err) => return Err(err),
            }
        }
        Err(MembusError::TxConflict(
            "tier placement marker conflicted repeatedly".into(),
        ))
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
        // Obtain exact namespace CF_BLOB membership and CF_META placement marker from ONE
        // consistent RocksDB snapshot cut before scheduling any secondary copy I/O.
        let blob_key = encode_cas_blob_key(namespace, digest)?;
        let blob_cf = self.cf(CF_BLOB)?;
        let meta_cf = self.cf(CF_META)?;
        let snap = self.db.snapshot();
        let Some(hot_pin) = snap
            .get_pinned_cf(&blob_cf, &blob_key)
            .map_err(map_rocksdb_err)?
        else {
            // Missing namespace CF_BLOB row is always absent, even with legacy orphan markers.
            return Ok(None);
        };
        if let Some(tiers) = &self.tiered_blobs {
            let meta_key = placement_key(namespace, digest)?;
            if let Some(raw) = snap.get_cf(&meta_cf, &meta_key).map_err(map_rocksdb_err)? {
                if let Ok(n) = <[u8; 8]>::try_from(raw) {
                    if let Ok(size) = usize::try_from(u64::from_be_bytes(n)) {
                        if size <= self.config.max_value_bytes {
                            let hot_bytes = hot_pin.to_vec();
                            drop(hot_pin);
                            drop(snap);
                            return tiers
                                .read(digest, size, move || Ok(Some(hot_bytes)))
                                .map(Some);
                        }
                    }
                }
            }
        }
        Ok(Some((hot_pin.to_vec(), CasReadSource::Hot)))
    }
}
