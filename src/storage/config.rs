use std::time::Duration;

use crate::storage::admission_config::AdmissionConfig;
use crate::types::{DEFAULT_MAX_IDEMPOTENCY_ENTRIES, DEFAULT_MAX_VALUE_BYTES};

/// Configuration for [`crate::storage::RocksDbStorage`].
#[derive(Clone, Debug)]
pub struct StorageConfig {
    pub write_buffer_size: usize,
    pub max_write_buffer_number: i32,
    pub level0_slowdown_writes_trigger: i32,
    pub level0_stop_writes_trigger: i32,
    pub block_cache_bytes: usize,
    pub total_write_buffer_bytes: usize,
    pub blob_min_size: u64,
    pub max_value_bytes: usize,
    pub max_signal_hint_bytes: usize,
    pub wal_ttl_seconds: u64,
    pub wal_size_limit_mb: u64,
    /// Total live WAL size cap across all column families in bytes (`DBOptions::max_total_wal_size`).
    /// When exceeded, RocksDB flushes lagging quiet column families so obsolete WAL `.log` files
    /// are retired instead of pinned indefinitely. Defaults to 256 MiB (`0` uses RocksDB's default).
    pub max_total_wal_size_bytes: u64,
    pub bg_sync_interval: Option<Duration>,
    pub admission: AdmissionConfig,
    /// Global maximum number of concurrently pinned MVCC [`crate::storage::OwnedSnapshot`] handles.
    pub max_active_snapshots: usize,
    /// Upper bound on requested items/nodes per scan, index query, or graph traversal page.
    pub max_scan_limit: usize,
    /// Optional cooperative execution deadline for scan, index query, and graph traversal loops.
    pub query_timeout: Option<Duration>,
    /// Maximum retained transactional idempotency dedup records in `CF_META` before pruning oldest.
    pub max_idempotency_entries: usize,
    /// Opt-in owner-pin factoring of graph postings. When false (the default), every write
    /// route stores the legacy inline layout that pre-factoring readers decode. A store
    /// written with this on needs a reader that supports factored owner manifests.
    pub graph_owner_factoring: bool,
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            write_buffer_size: 64 * 1024 * 1024,
            max_write_buffer_number: 4,
            level0_slowdown_writes_trigger: 20,
            level0_stop_writes_trigger: 36,
            block_cache_bytes: 128 * 1024 * 1024,
            total_write_buffer_bytes: 256 * 1024 * 1024,
            blob_min_size: 16 * 1024,
            max_value_bytes: DEFAULT_MAX_VALUE_BYTES,
            max_signal_hint_bytes: 4096,
            wal_ttl_seconds: 3600,
            wal_size_limit_mb: 256,
            max_total_wal_size_bytes: 256 * 1024 * 1024,
            bg_sync_interval: Some(Duration::from_millis(250)),
            admission: AdmissionConfig::default(),
            max_active_snapshots: 1024,
            max_scan_limit: 10_000,
            query_timeout: Some(Duration::from_secs(30)),
            max_idempotency_entries: DEFAULT_MAX_IDEMPOTENCY_ENTRIES,
            graph_owner_factoring: false,
        }
    }
}
