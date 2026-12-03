use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogTrimReceipt {
    pub previous_horizon_seq: u64,
    pub horizon_seq: u64,
    /// Encoded horizon and range-delete payload length in bytes. A retry that does not advance the horizon writes zero bytes.
    pub batch_bytes: usize,
    pub elapsed: Duration,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogFlushReceipt {
    /// RocksDB's estimate of active and immutable CF_LOG memtable bytes before the flush.
    pub memtable_bytes_before: u64,
    pub elapsed: Duration,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogCompactionReceipt {
    /// Sum of the live CF_LOG SST sizes overlapping the requested interval at submission.
    /// The engine can also read neighboring SSTs and run independent background work.
    pub overlapping_sst_bytes: u64,
    pub live_sst_bytes_before: u64,
    pub live_sst_bytes_after: u64,
    pub elapsed: Duration,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogReclamationReceipt {
    pub keep_from_seq: u64,
    /// The durable horizon at admission. A later trim may advance it independently.
    pub horizon_seq: u64,
    /// A legacy trim published the horizon without finishing its range tombstone.
    pub repaired_legacy_trim: bool,
    pub flush: LogFlushReceipt,
    pub compaction: LogCompactionReceipt,
}
