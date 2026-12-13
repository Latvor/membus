//! Bounded CAS reclamation on a verified clean-room restore.

use std::collections::{BTreeSet, HashSet};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rocksdb::{IteratorMode, ReadOptions, WriteBatchWithTransaction, WriteOptions};
use sha2::{Digest, Sha256};

use crate::cli::diag::verify_data_dir;
use crate::storage::codec::{
    decode_kv_key, decode_record_parts, encode_cas_blob_key, RECORD_FLAG_COLD_REF,
};
use crate::storage::rocksdb_kv::placement_key;
use crate::storage::{CF_BLOB, CF_KV, CF_META};
use crate::tiering::ColdStore;
use crate::types::ColdRef;
use crate::{
    restore_clean_room, LogWatermark, MembusError, NoopPublisher, RestoreReport, RocksDbStorage,
    StorageConfig, StorageEngine,
};

/// Maximum number of tombstone deletes committed in one synchronous RocksDB write batch.
pub const MAX_RECLAMATION_CANDIDATES: usize = 256;

/// A SHA-256 digest in the namespace selected when opening the restore.
pub type CasDigest = [u8; 32];

/// Complete external root inventory for the selected namespace at a mark cut.
/// The owner must freeze these inventories through the sweep. A changed inventory
/// requires another re-mark. Include roots from every graph that can use this namespace.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReclamationRoots {
    pub retained_editions: BTreeSet<CasDigest>,
    pub snapshots: BTreeSet<CasDigest>,
    pub consumers: BTreeSet<CasDigest>,
    pub replication: BTreeSet<CasDigest>,
    pub backups: BTreeSet<CasDigest>,
}

impl ReclamationRoots {
    fn contains(&self, digest: &CasDigest) -> bool {
        self.retained_editions.contains(digest)
            || self.snapshots.contains(digest)
            || self.consumers.contains(digest)
            || self.replication.contains(digest)
            || self.backups.contains(digest)
    }
}

struct Mark {
    commit_seq: u64,
    unreachable: BTreeSet<CasDigest>,
    at: Instant,
    consumers: BTreeSet<String>,
}

struct ReMark {
    rocks_seq: u64,
    unreachable: BTreeSet<CasDigest>,
    roots: ReclamationRoots,
}

/// A verified restore with exclusive ownership of its writable RocksDB handle.
/// Grace and plans are intentionally process-local. Restart by restoring again
/// from a verified backup of the desired starting state.
pub struct ReclamationRestore {
    storage: RocksDbStorage,
    report: RestoreReport,
    namespace: String,
    grace: Duration,
    required_watermarks: BTreeSet<String>,
    cold_store: Option<Arc<dyn ColdStore>>,
    mark: Option<Mark>,
    remark: Option<ReMark>,
}

impl ReclamationRestore {
    /// Verify and restore the backup into an empty target, then verify restored
    /// storage before admitting any candidates. Required watermark names must
    /// include consumers with an obligation even if their metadata is missing.
    pub fn restore(
        backup_dir: &Path,
        target_dir: &Path,
        namespace: &str,
        grace: Duration,
        required_watermarks: BTreeSet<String>,
    ) -> Result<Self, MembusError> {
        encode_cas_blob_key(namespace, &[0; 32])?;
        if grace.is_zero() {
            return Err(invalid("reclamation grace must be positive"));
        }
        let report = restore_clean_room(backup_dir, &[], target_dir)?;
        if !verify_data_dir(target_dir)?.ok {
            return Err(MembusError::Corruption(
                "restored database failed verification".to_owned(),
            ));
        }
        let storage = RocksDbStorage::open(
            target_dir,
            StorageConfig {
                bg_sync_interval: None,
                ..StorageConfig::default()
            },
            Arc::new(NoopPublisher),
        )?;
        if storage.epoch() != report.db_epoch || storage.latest_seq() != report.restored_seq {
            return Err(invalid("restored cut changed before reclamation opened it"));
        }
        Ok(Self {
            storage,
            report,
            namespace: namespace.to_owned(),
            grace,
            required_watermarks,
            cold_store: None,
            mark: None,
            remark: None,
        })
    }

    /// Attach the cold object store used to hydrate and verify `RECORD_FLAG_COLD_REF` rows
    /// during mark and re-mark root enumeration.
    pub fn with_cold_store(mut self, cold_store: Arc<dyn ColdStore>) -> Self {
        self.cold_store = Some(cold_store);
        self
    }

    pub fn restore_report(&self) -> &RestoreReport {
        &self.report
    }

    /// Read or stage writes in the isolated restore between maintenance steps.
    /// Mutable access for a step excludes all borrowed writer handles.
    pub fn storage(&self) -> &RocksDbStorage {
        &self.storage
    }

    /// Mark a candidate set. The resolver must enumerate every
    /// reference to the selected CAS namespace encoded in each live KV value,
    /// including cross-namespace references. Unknown root encodings must fail
    /// closed. Use the external inventory for roots outside current KV.
    ///
    /// Candidate sets larger than [`MAX_RECLAMATION_CANDIDATES`] are accepted and
    /// swept in bounded synchronous RocksDB batches of at most
    /// [`MAX_RECLAMATION_CANDIDATES`] tombstones each.
    pub fn mark(
        &mut self,
        candidates: &[CasDigest],
        roots: &ReclamationRoots,
        resolve: impl FnMut(&str, &[u8], &[u8]) -> Result<Vec<CasDigest>, MembusError>,
    ) -> Result<usize, MembusError> {
        self.mark = None;
        self.remark = None;
        if candidates.is_empty() {
            return Err(invalid(
                "reclamation candidate count is outside the supported range",
            ));
        }
        let candidates = candidates.iter().copied().collect();
        let unreachable = self.unreachable(candidates, roots, resolve)?;
        let count = unreachable.len();
        self.mark = Some(Mark {
            commit_seq: self.storage.latest_seq(),
            unreachable,
            at: Instant::now(),
            consumers: self.watermarks()?.into_iter().map(|wm| wm.name).collect(),
        });
        Ok(count)
    }

    /// Re-scan current roots after the grace interval. Eligibility is the
    /// intersection of both marks and uses outbound acknowledged peer progress.
    pub fn remark(
        &mut self,
        roots: &ReclamationRoots,
        resolve: impl FnMut(&str, &[u8], &[u8]) -> Result<Vec<CasDigest>, MembusError>,
    ) -> Result<usize, MembusError> {
        self.remark = None;
        let mark = self
            .mark
            .as_ref()
            .ok_or_else(|| invalid("reclamation requires a mark"))?;
        if mark.at.elapsed() < self.grace {
            return Err(invalid("reclamation grace has not elapsed"));
        }
        self.check_watermarks(mark)?;
        let unreachable = self.unreachable(mark.unreachable.clone(), roots, resolve)?;
        let count = unreachable.len();
        self.remark = Some(ReMark {
            rocks_seq: self.storage.db.latest_sequence_number(),
            unreachable,
            roots: roots.clone(),
        });
        Ok(count)
    }

    /// Commit synchronous RocksDB tombstone batches of at most
    /// [`MAX_RECLAMATION_CANDIDATES`] entries each. No files are unlinked.
    /// Consumes the re-mark even on failure. An intervening write to any CF,
    /// changed external inventory, or active snapshot invalidates the fence.
    pub fn sweep(&mut self, roots: &ReclamationRoots) -> Result<usize, MembusError> {
        let remark = self
            .remark
            .take()
            .ok_or_else(|| invalid("reclamation requires a re-mark"))?;
        if self.storage.active_snapshots() != 0
            || self.storage.db.latest_sequence_number() != remark.rocks_seq
            || *roots != remark.roots
        {
            return Err(invalid("reclamation fence changed after re-mark"));
        }
        let count = remark.unreachable.len();
        if count != 0 {
            let cf = self.storage.cf(CF_BLOB)?;
            let meta_cf = self.storage.cf(CF_META)?;
            let mut write = WriteOptions::default();
            write.set_sync(true);
            let mut expected_seq = remark.rocks_seq;
            let digests: Vec<CasDigest> = remark.unreachable.into_iter().collect();
            for chunk in digests.chunks(MAX_RECLAMATION_CANDIDATES) {
                if self.storage.active_snapshots() != 0
                    || self.storage.db.latest_sequence_number() != expected_seq
                {
                    return Err(invalid("reclamation fence changed during sweep"));
                }
                let mut batch = WriteBatchWithTransaction::<true>::default();
                for digest in chunk {
                    batch.delete_cf(&cf, encode_cas_blob_key(&self.namespace, digest)?);
                    batch.delete_cf(&meta_cf, placement_key(&self.namespace, digest)?);
                }
                self.storage.db.write_opt(batch, &write).map_err(rocks)?;
                expected_seq = self.storage.db.latest_sequence_number();
            }
        }
        self.mark = None;
        Ok(count)
    }

    /// Run RocksDB's BlobDB compaction after a durable sweep, independently of deletion.
    pub fn compact_cas(&self) -> Result<(), MembusError> {
        let cf = self.storage.cf(CF_BLOB)?;
        self.storage.db.flush_cf(&cf).map_err(rocks)?;
        self.storage
            .db
            .compact_range_cf(&cf, None::<&[u8]>, None::<&[u8]>);
        Ok(())
    }

    fn unreachable(
        &self,
        candidates: BTreeSet<CasDigest>,
        roots: &ReclamationRoots,
        mut resolve: impl FnMut(&str, &[u8], &[u8]) -> Result<Vec<CasDigest>, MembusError>,
    ) -> Result<BTreeSet<CasDigest>, MembusError> {
        if self.storage.active_snapshots() != 0 {
            return Err(invalid("active snapshots block reclamation"));
        }
        let blob = self.storage.cf(CF_BLOB)?;
        let mut present = BTreeSet::new();
        for digest in candidates {
            if !roots.contains(&digest)
                && self
                    .storage
                    .db
                    .get_pinned_cf(&blob, encode_cas_blob_key(&self.namespace, &digest)?)
                    .map_err(rocks)?
                    .is_some()
            {
                present.insert(digest);
            }
        }
        let kv = self.storage.cf(CF_KV)?;
        let mut options = ReadOptions::default();
        options.fill_cache(false);
        for item in self
            .storage
            .db
            .iterator_cf_opt(&kv, options, IteratorMode::Start)
        {
            let (key, data) = item.map_err(rocks)?;
            let (namespace, key) = decode_kv_key(&key)?;
            let (meta, data) = decode_record_parts(&data)?;
            let refs = if (meta.flags & RECORD_FLAG_COLD_REF) != 0 {
                let cref: ColdRef = serde_json::from_slice(data).map_err(|err| {
                    MembusError::Corruption(format!("corrupt cold ref during reclamation: {err}"))
                })?;
                let store = self.cold_store.as_ref().ok_or_else(|| {
                    invalid("cold-tiered row requires a cold store for reclamation")
                })?;
                let bytes = store.get_object(&cref.cold_sha256)?.ok_or_else(|| {
                    MembusError::Corruption("cold object missing during reclamation".to_owned())
                })?;
                let actual: [u8; 32] = Sha256::digest(&bytes).into();
                if actual != cref.cold_sha256 {
                    return Err(MembusError::Corruption(
                        "cold object digest mismatch during reclamation".to_owned(),
                    ));
                }
                resolve(namespace, key, &bytes)?
            } else {
                resolve(namespace, key, data)?
            };
            for reference in refs {
                present.remove(&reference);
            }
        }
        Ok(present)
    }

    fn check_watermarks(&self, mark: &Mark) -> Result<(), MembusError> {
        let watermarks = self.watermarks()?;
        let required_seq = self.storage.latest_seq().max(mark.commit_seq);
        let mut present: HashSet<&str> = HashSet::with_capacity(watermarks.len());
        for wm in &watermarks {
            if wm.seq < required_seq {
                return Err(invalid(&format!(
                    "reclamation watermark '{}' is below the re-mark cut",
                    wm.name
                )));
            }
            present.insert(wm.name.as_str());
        }
        for name in mark.consumers.union(&self.required_watermarks) {
            if !present.contains(name.as_str()) {
                return Err(invalid(&format!(
                    "reclamation watermark '{name}' is missing"
                )));
            }
        }
        Ok(())
    }

    fn watermarks(&self) -> Result<Vec<LogWatermark>, MembusError> {
        let watermarks = self.storage.list_log_watermarks()?;
        let present: HashSet<&str> = watermarks.iter().map(|wm| wm.name.as_str()).collect();
        for name in ["search:checkpoint", "backup:last_seq", "mesh:pub_seq"] {
            if self.storage.meta_get(name.as_bytes())?.is_some() && !present.contains(name) {
                return Err(invalid(&format!(
                    "reclamation watermark '{name}' is unavailable"
                )));
            }
        }
        // A peer with only inbound progress or an old local epoch is still an
        // obligation. Keep its name in the inventory and fail the outbound gate.
        for (key, _) in self
            .storage
            .meta_scan_prefix(crate::mesh::META_PREFIX_MESH_PEER)?
        {
            let name = String::from_utf8(key)
                .map_err(|_| MembusError::Corruption("invalid peer watermark key".to_owned()))?;
            if !present.contains(name.as_str()) {
                return Err(invalid(&format!(
                    "reclamation outbound watermark '{name}' is unavailable"
                )));
            }
        }
        Ok(watermarks)
    }
}

fn invalid(message: &str) -> MembusError {
    MembusError::InvalidArgument(message.to_owned())
}

fn rocks(error: rocksdb::Error) -> MembusError {
    MembusError::Storage(error.into_string())
}

#[cfg(test)]
mod fixture;
