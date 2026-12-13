pub mod admission;
mod admission_config;
pub mod cluster;
pub mod codec;
mod config;
pub mod constants;
pub mod contract;
pub mod hlc;
pub mod mesh_replication;
pub(crate) mod metadata;
mod os_cache;
pub mod parity;
pub mod publisher;
pub mod rocksdb_kv;
pub mod sequencer;
pub mod snapshot;
mod snapshot_admission;
mod tier_config;
mod tier_routing;
mod tiered_blob;
pub mod wal_sync;

pub use os_cache::{OsCacheStats, OS_CACHE_MAX_REQUEST_BYTES};
pub use tier_config::StorageTierConfig;
pub use tiered_blob::TierReadStats;
pub(crate) use tiered_blob::ensure_cold_dirs;

/// Compatibility re-export module preserving `membus::storage::rocksdb_engine::*` paths.
pub mod rocksdb_engine;

pub use admission::{AdmissionConfig, AdmissionGate, AdmissionPermit};
pub use constants::{
    ALL_COLUMN_FAMILIES, CF_BLOB, CF_IDX_EDGE, CF_IDX_ORD, CF_IDX_REV, CF_KV, CF_LEASE, CF_LOG,
    CF_META,
};
pub use contract::{
    CasReadSource, MetaCasGuard, NoopPublisher, RawKeyValue, SignalPublisher, StorageConfig,
    StorageEngine,
};
pub use parity::{
    compute_namespace_parity_digest, compute_namespace_parity_digest_with_timeout,
    compute_namespace_xor_digest, compute_namespace_xor_digest_with_mode, encode_sha256_hex,
};
pub use rocksdb_kv::{
    accepted_lineage_epochs, decode_restore_lineage, KeyDirectoryOpen, LogCompactionReceipt,
    LogFlushReceipt, LogReclamationReceipt, LogTrimReceipt, RestoreLineageEntry, RocksDbStorage,
    META_KEY_RESTORE_LINEAGE,
};
pub use snapshot::OwnedSnapshot;
