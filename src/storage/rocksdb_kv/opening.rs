//! RocksDB open options and recovery of the persisted store metadata.

use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use rocksdb::{
    BlockBasedOptions, BoundColumnFamily, Cache, ColumnFamilyDescriptor, DBCompressionType,
    Direction, IteratorMode, OptimisticTransactionDB, Options, ReadOptions, SliceTransform,
    WriteBufferManager, WriteOptions, DEFAULT_COLUMN_FAMILY_NAME,
};

use crate::storage::codec::{
    decode_log_entry_delta, decode_log_seq, kv_prefix_in_domain, kv_prefix_transform,
};
use crate::storage::constants::{
    ALL_COLUMN_FAMILIES, CF_BLOB, CF_IDX_EDGE, CF_IDX_ORD, CF_IDX_REV, CF_KV, CF_LEASE, CF_LOG,
    CF_META,
};
use crate::storage::contract::StorageConfig;
use crate::types::MembusError;

use super::helpers::{
    map_rocksdb_err, META_KEY_EPOCH, META_KEY_LOCAL_NODE_HISTORY, META_KEY_LOG_HORIZON,
    META_PREFIX_IDEM_ORD,
};
use super::state::LocalNodeIdentityHistory;

static EPOCH_ENTROPY_COUNTER: AtomicU64 = AtomicU64::new(1);

pub(super) struct BootstrapMetadata {
    pub(super) epoch: u64,
    pub(super) log_horizon_seq: u64,
    pub(super) initial_seq: u64,
    pub(super) last_log_ts: u64,
    pub(super) idem_count: usize,
    pub(super) local_node_history: LocalNodeIdentityHistory,
}

pub(super) fn open(
    path: &Path,
    config: &StorageConfig,
) -> Result<(Arc<OptimisticTransactionDB>, BootstrapMetadata), MembusError> {
    validate_config(config)?;

    let block_cache = Cache::new_lru_cache(config.block_cache_bytes);
    let write_buffer_manager =
        WriteBufferManager::new_write_buffer_manager(config.total_write_buffer_bytes, false);

    let mut db_opts = Options::default();
    db_opts.create_if_missing(true);
    db_opts.create_missing_column_families(true);
    db_opts.set_write_buffer_manager(&write_buffer_manager);
    db_opts.set_wal_ttl_seconds(config.wal_ttl_seconds);
    db_opts.set_wal_size_limit_mb(config.wal_size_limit_mb);
    db_opts.increase_parallelism(
        thread::available_parallelism()
            .map(|n| n.get().clamp(2, 16) as i32)
            .unwrap_or(4),
    );
    db_opts.set_max_background_jobs(6);

    let descriptors = build_cf_descriptors(config, &block_cache, &write_buffer_manager);
    let db = Arc::new(
        OptimisticTransactionDB::open_cf_descriptors(&db_opts, path, descriptors)
            .map_err(|err| MembusError::Storage(format!("rocksdb open failed: {err}")))?,
    );
    let metadata = bootstrap_metadata(&db)?;
    Ok((db, metadata))
}

fn validate_config(config: &StorageConfig) -> Result<(), MembusError> {
    if config.write_buffer_size == 0 || config.max_write_buffer_number <= 0 {
        return Err(MembusError::InvalidArgument(
            "write_buffer_size and max_write_buffer_number must be positive".to_owned(),
        ));
    }
    if config.level0_slowdown_writes_trigger <= 0
        || config.level0_stop_writes_trigger < config.level0_slowdown_writes_trigger
    {
        return Err(MembusError::InvalidArgument(
            "invalid level0 write trigger thresholds".to_owned(),
        ));
    }
    if config.admission.max_in_flight_ops == 0 || config.admission.max_in_flight_bytes == 0 {
        return Err(MembusError::InvalidArgument(
            "admission limits must be positive".to_owned(),
        ));
    }
    if config.max_active_snapshots == 0
        || config.max_scan_limit == 0
        || config.max_idempotency_entries == 0
    {
        return Err(MembusError::InvalidArgument(
            "max_active_snapshots, max_scan_limit, and max_idempotency_entries must be positive"
                .to_owned(),
        ));
    }
    Ok(())
}

fn build_cf_descriptors(
    config: &StorageConfig,
    block_cache: &Cache,
    write_buffer_manager: &WriteBufferManager,
) -> Vec<ColumnFamilyDescriptor> {
    let mut descriptors = Vec::with_capacity(ALL_COLUMN_FAMILIES.len() + 1);
    descriptors.push(ColumnFamilyDescriptor::new(
        DEFAULT_COLUMN_FAMILY_NAME,
        base_cf_options(config, block_cache, write_buffer_manager),
    ));
    descriptors.push(ColumnFamilyDescriptor::new(
        CF_KV,
        kv_cf_options(config, block_cache, write_buffer_manager),
    ));
    descriptors.push(ColumnFamilyDescriptor::new(
        CF_LOG,
        base_cf_options(config, block_cache, write_buffer_manager),
    ));
    descriptors.push(ColumnFamilyDescriptor::new(
        CF_BLOB,
        blob_cf_options(config, block_cache, write_buffer_manager),
    ));
    for reserved_cf in [CF_IDX_ORD, CF_IDX_EDGE, CF_IDX_REV, CF_LEASE, CF_META] {
        descriptors.push(ColumnFamilyDescriptor::new(
            reserved_cf,
            base_cf_options(config, block_cache, write_buffer_manager),
        ));
    }
    descriptors
}

fn base_cf_options(
    config: &StorageConfig,
    block_cache: &Cache,
    write_buffer_manager: &WriteBufferManager,
) -> Options {
    let mut opts = Options::default();
    opts.set_write_buffer_size(config.write_buffer_size);
    opts.set_max_write_buffer_number(config.max_write_buffer_number);
    opts.set_level_zero_slowdown_writes_trigger(config.level0_slowdown_writes_trigger);
    opts.set_level_zero_stop_writes_trigger(config.level0_stop_writes_trigger);
    opts.set_compression_type(DBCompressionType::Lz4);
    opts.set_write_buffer_manager(write_buffer_manager);

    let mut table = BlockBasedOptions::default();
    table.set_block_cache(block_cache);
    table.set_bloom_filter(10.0, false);
    table.set_cache_index_and_filter_blocks(true);
    table.set_pin_l0_filter_and_index_blocks_in_cache(true);
    opts.set_block_based_table_factory(&table);
    opts
}

fn kv_cf_options(
    config: &StorageConfig,
    block_cache: &Cache,
    write_buffer_manager: &WriteBufferManager,
) -> Options {
    let mut opts = base_cf_options(config, block_cache, write_buffer_manager);
    opts.set_prefix_extractor(SliceTransform::create(
        "membus_ns_prefix",
        kv_prefix_transform,
        Some(kv_prefix_in_domain),
    ));

    let mut table = BlockBasedOptions::default();
    table.set_block_cache(block_cache);
    table.set_bloom_filter(10.0, false);
    table.set_whole_key_filtering(true);
    table.set_cache_index_and_filter_blocks(true);
    table.set_pin_l0_filter_and_index_blocks_in_cache(true);
    opts.set_block_based_table_factory(&table);

    configure_blob_db(&mut opts, config.blob_min_size);
    opts
}

fn blob_cf_options(
    config: &StorageConfig,
    block_cache: &Cache,
    write_buffer_manager: &WriteBufferManager,
) -> Options {
    let mut opts = base_cf_options(config, block_cache, write_buffer_manager);
    configure_blob_db(&mut opts, config.blob_min_size);
    opts
}

fn configure_blob_db(opts: &mut Options, min_blob_size: u64) {
    opts.set_enable_blob_files(true);
    opts.set_min_blob_size(min_blob_size);
    opts.set_blob_file_size(256 * 1024 * 1024);
    opts.set_blob_compression_type(DBCompressionType::Zstd);
    opts.set_enable_blob_gc(true);
    opts.set_blob_gc_age_cutoff(0.25);
    opts.set_blob_gc_force_threshold(0.8);
}

fn bootstrap_metadata(db: &OptimisticTransactionDB) -> Result<BootstrapMetadata, MembusError> {
    let meta_cf = db
        .cf_handle(CF_META)
        .ok_or_else(|| MembusError::Storage("missing meta column family".to_owned()))?;
    let epoch = match db
        .get_cf(&meta_cf, META_KEY_EPOCH)
        .map_err(map_rocksdb_err)?
    {
        Some(bytes) => decode_u64_meta(&bytes, "db_epoch")?,
        None => {
            let initial_epoch = generate_unique_epoch();
            let mut wo = WriteOptions::default();
            wo.set_sync(true);
            db.put_cf_opt(&meta_cf, META_KEY_EPOCH, initial_epoch.to_be_bytes(), &wo)
                .map_err(map_rocksdb_err)?;
            initial_epoch
        }
    };

    let log_horizon_seq = match db
        .get_cf(&meta_cf, META_KEY_LOG_HORIZON)
        .map_err(map_rocksdb_err)?
    {
        Some(bytes) => decode_u64_meta(&bytes, "log_horizon_seq")?,
        None => 0u64,
    };

    let mut idem_count = 0usize;
    let mut idem_ro = ReadOptions::default();
    idem_ro.fill_cache(false);
    for item in db.iterator_cf_opt(
        &meta_cf,
        idem_ro,
        IteratorMode::From(META_PREFIX_IDEM_ORD, Direction::Forward),
    ) {
        let (k, _) = item.map_err(map_rocksdb_err)?;
        if !k.starts_with(META_PREFIX_IDEM_ORD) {
            break;
        }
        idem_count = idem_count.saturating_add(1);
    }

    let local_node_history = match db
        .get_cf(&meta_cf, META_KEY_LOCAL_NODE_HISTORY)
        .map_err(map_rocksdb_err)?
    {
        Some(bytes) => serde_json::from_slice(&bytes).map_err(|err| {
            MembusError::Corruption(format!("corrupt local_node_history metadata: {err}"))
        })?,
        None => LocalNodeIdentityHistory::default(),
    };

    let log_cf = db
        .cf_handle(CF_LOG)
        .ok_or_else(|| MembusError::Storage("missing log column family".to_owned()))?;
    let (last_log_seq, last_log_ts) = read_last_log_seq_and_ts(db, &log_cf)?;
    Ok(BootstrapMetadata {
        epoch,
        log_horizon_seq,
        initial_seq: last_log_seq.max(log_horizon_seq),
        last_log_ts,
        idem_count,
        local_node_history,
    })
}

fn read_last_log_seq_and_ts(
    db: &OptimisticTransactionDB,
    log_cf: &Arc<BoundColumnFamily<'_>>,
) -> Result<(u64, u64), MembusError> {
    let mut iter = db.iterator_cf(log_cf, IteratorMode::End);
    match iter.next() {
        Some(Ok((key, val))) => {
            let seq = decode_log_seq(&key)?;
            let ts = decode_log_entry_delta(&val).map(|e| e.ts_ms).unwrap_or(0);
            Ok((seq, ts))
        }
        Some(Err(err)) => Err(map_rocksdb_err(err)),
        None => Ok((0, 0)),
    }
}

fn generate_unique_epoch() -> u64 {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(1);
    let pid = u64::from(std::process::id());
    let salt = EPOCH_ENTROPY_COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut z = nanos
        .wrapping_add(pid.rotate_left(27))
        .wrapping_add(salt.wrapping_mul(0x9E37_79B9_7F4A_7C15));
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    let mixed = z ^ (z >> 31);
    if mixed == 0 {
        1
    } else {
        mixed
    }
}

fn decode_u64_meta(bytes: &[u8], name: &str) -> Result<u64, MembusError> {
    if bytes.len() != 8 {
        return Err(MembusError::Corruption(format!(
            "meta entry '{name}' expected 8 bytes, got {}",
            bytes.len()
        )));
    }
    Ok(u64::from_be_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]))
}
