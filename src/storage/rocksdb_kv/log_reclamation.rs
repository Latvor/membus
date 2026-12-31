use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Instant;

use rocksdb::properties::{CUR_SIZE_ALL_MEM_TABLES, LIVE_SST_FILES_SIZE};
use rocksdb::{
    BottommostLevelCompaction, BoundColumnFamily, CompactOptions, FlushOptions, IteratorMode,
    WriteOptions,
};

use crate::storage::codec::encode_log_seq;
use crate::storage::constants::CF_LOG;
use crate::types::MembusError;

use super::helpers::map_rocksdb_err;
use super::state::RocksDbStorage;

pub use super::reclamation_types::{
    LogCompactionReceipt, LogFlushReceipt, LogReclamationReceipt, LogTrimReceipt,
};

#[cfg(test)]
mod tests;

impl RocksDbStorage {
    /// Flush CF_LOG and request physical compaction for the already-trimmed
    /// interval [0, keep_from_seq). A retained RocksDB snapshot may pin bytes.
    /// This operation does not advance the logical horizon or flush other families.
    pub fn reclaim_trimmed_log_before(
        &self,
        keep_from_seq: u64,
    ) -> Result<LogReclamationReceipt, MembusError> {
        let _compaction_guard = self.compaction_lock.lock();
        let trim_guard = self.trim_lock.read();
        let horizon_seq = self.log_horizon.load(Ordering::Acquire);
        if keep_from_seq <= 1 || keep_from_seq - 1 > horizon_seq {
            return Err(MembusError::InvalidArgument(format!(
                "keep_from_seq {keep_from_seq} must specify a nonempty range within trim horizon {horizon_seq}"
            )));
        }
        self.check_trim_watermarks(keep_from_seq - 1)?;

        let cf = self.cf(CF_LOG)?;
        let begin = encode_log_seq(0);
        let end = encode_log_seq(keep_from_seq);
        let first = self.db.iterator_cf(&cf, IteratorMode::Start).next();
        let repaired_legacy_trim = first
            .transpose()
            .map_err(map_rocksdb_err)?
            .is_some_and(|(key, _)| key.as_ref() < end.as_slice());
        if repaired_legacy_trim {
            let mut options = WriteOptions::default();
            options.set_sync(true);
            self.db
                .delete_range_cf_opt(&cf, begin, end, &options)
                .map_err(map_rocksdb_err)?;
        }
        drop(trim_guard);

        let flush = self.flush_trimmed_log(&cf)?;
        let compaction = self.compact_trimmed_log(&cf, begin, end)?;
        Ok(LogReclamationReceipt {
            keep_from_seq,
            horizon_seq,
            repaired_legacy_trim,
            flush,
            compaction,
        })
    }

    fn flush_trimmed_log(
        &self,
        cf: &Arc<BoundColumnFamily<'_>>,
    ) -> Result<LogFlushReceipt, MembusError> {
        let memtable_bytes_before = self
            .db
            .property_int_value_cf(cf, CUR_SIZE_ALL_MEM_TABLES)
            .map_err(map_rocksdb_err)?
            .ok_or_else(|| MembusError::Storage("missing CF_LOG memtable byte counter".into()))?;
        let mut flush_options = FlushOptions::default();
        flush_options.set_wait(true);
        let started = Instant::now();
        self.db
            .flush_cf_opt(cf, &flush_options)
            .map_err(map_rocksdb_err)?;
        Ok(LogFlushReceipt {
            memtable_bytes_before,
            elapsed: started.elapsed(),
        })
    }

    fn compact_trimmed_log(
        &self,
        cf: &Arc<BoundColumnFamily<'_>>,
        begin: [u8; 8],
        end: [u8; 8],
    ) -> Result<LogCompactionReceipt, MembusError> {
        let live_files = self.db.live_files().map_err(map_rocksdb_err)?;
        let mut live_sst_bytes_before = 0;
        let mut overlapping_sst_bytes = 0;
        for file in live_files
            .into_iter()
            .filter(|file| file.column_family_name == CF_LOG)
        {
            live_sst_bytes_before += file.size as u64;
            if file
                .start_key
                .as_deref()
                .is_none_or(|key| key < end.as_slice())
            {
                overlapping_sst_bytes += file.size as u64;
            }
        }
        let mut options = CompactOptions::default();
        options.set_bottommost_level_compaction(BottommostLevelCompaction::ForceOptimized);
        let started = Instant::now();
        if overlapping_sst_bytes != 0 {
            // The Rust binding returns no status. Report observed bytes, with
            // no guarantee that a snapshot or an engine error allowed reclamation.
            self.db
                .compact_range_cf_opt(cf, Some(begin), Some(end), &options);
        }
        let elapsed = started.elapsed();
        let live_sst_bytes_after = self
            .db
            .property_int_value_cf(cf, LIVE_SST_FILES_SIZE)
            .map_err(map_rocksdb_err)?
            .ok_or_else(|| MembusError::Storage("missing CF_LOG live SST byte counter".into()))?;
        Ok(LogCompactionReceipt {
            overlapping_sst_bytes,
            live_sst_bytes_before,
            live_sst_bytes_after,
            elapsed,
        })
    }
}
