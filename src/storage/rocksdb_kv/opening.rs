//! RocksDB open options and recovery of the persisted store metadata.

use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use rocksdb::{
    BlockBasedOptions, BoundColumnFamily, Cache, ColumnFamilyDescriptor, DBCompressionType,
    Direction, IteratorMode, OptimisticTransactionDB, OptimisticTransactionOptions, Options,
    ReadOptions, SliceTransform, WriteBufferManager, WriteOptions, DEFAULT_COLUMN_FAMILY_NAME,
};
use serde::{Deserialize, Serialize};

use crate::storage::codec::{
    decode_log_entry_delta, decode_log_seq, decode_record_parts, kv_prefix_in_domain,
    kv_prefix_transform,
};
use crate::storage::constants::{
    ALL_COLUMN_FAMILIES, CF_BLOB, CF_IDX_EDGE, CF_IDX_ORD, CF_IDX_REV, CF_KV, CF_LEASE, CF_LOG,
    CF_META,
};
use crate::storage::contract::StorageConfig;
use crate::storage::mesh_replication::{
    META_PREFIX_MESH_LOCAL_LWW, META_PREFIX_MESH_LWW, META_PREFIX_MESH_PEER,
    META_PREFIX_MESH_SEARCH_SEEN, META_PREFIX_MESH_TOMB,
};
use crate::types::{now_unix_ms, MembusError};

use super::helpers::{
    decode_epoch_seq_meta, decode_u64_meta, map_rocksdb_err, map_tx_err, META_KEY_EPOCH,
    META_KEY_HLC_FLOOR, META_KEY_LOCAL_NODE_HISTORY, META_KEY_LOG_HORIZON,
    META_KEY_RESTORE_LINEAGE, META_PREFIX_IDEM_ORD,
};
use super::log_meta::EPOCH_KEYED_WATERMARKS;
use super::state::LocalNodeIdentityHistory;

static EPOCH_ENTROPY_COUNTER: AtomicU64 = AtomicU64::new(1);

pub(super) struct BootstrapMetadata {
    pub(super) epoch: u64,
    pub(super) log_horizon_seq: u64,
    pub(super) initial_seq: u64,
    pub(super) initial_hlc_ms: u64,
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
    db_opts.set_max_total_wal_size(config.max_total_wal_size_bytes);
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
    let (last_log_seq, initial_hlc_ms) = recover_log_clock(db, &log_cf, &meta_cf)?;
    Ok(BootstrapMetadata {
        epoch,
        log_horizon_seq,
        initial_seq: last_log_seq.max(log_horizon_seq),
        initial_hlc_ms,
        idem_count,
        local_node_history,
    })
}

fn recover_log_clock(
    db: &OptimisticTransactionDB,
    log_cf: &Arc<BoundColumnFamily<'_>>,
    meta_cf: &Arc<BoundColumnFamily<'_>>,
) -> Result<(u64, u64), MembusError> {
    let persisted = db
        .get_cf(meta_cf, META_KEY_HLC_FLOOR)
        .map_err(map_rocksdb_err)?
        .map(|bytes| decode_u64_meta(&bytes, "hlc_floor_ms"))
        .transpose()?;
    let mut opts = ReadOptions::default();
    opts.fill_cache(false);
    let mut rows = db.iterator_cf_opt(log_cf, opts, IteratorMode::End);
    let (last_seq, mut floor) = match rows.next().transpose().map_err(map_rocksdb_err)? {
        Some((key, value)) => (decode_log_seq(&key)?, decode_log_entry_delta(&value)?.ts_ms),
        None => (0, 0),
    };
    if let Some(saved) = persisted {
        return Ok((last_seq, floor.max(saved)));
    }

    // Legacy stores have no floor. Replication orders commits by sequence,
    // not timestamp. Only seal the upgrade after every retained row decodes.
    for row in rows {
        let (_, value) = row.map_err(map_rocksdb_err)?;
        floor = floor.max(decode_log_entry_delta(&value)?.ts_ms);
    }
    // Trimming can remove the highest stamp or the entire log. A missing
    // floor requires a one-time scan of the state that survives trimming.
    floor = floor.max(legacy_state_floor(db, meta_cf)?);
    // Persist zero too: the key records completed recovery even after a full trim.
    let mut sync = WriteOptions::default();
    sync.set_sync(true);
    db.put_cf_opt(meta_cf, META_KEY_HLC_FLOOR, floor.to_be_bytes(), &sync)
        .map_err(map_rocksdb_err)?;
    Ok((last_seq, floor))
}

fn legacy_state_floor(
    db: &OptimisticTransactionDB,
    meta_cf: &Arc<BoundColumnFamily<'_>>,
) -> Result<u64, MembusError> {
    let kv_cf = db
        .cf_handle(CF_KV)
        .ok_or_else(|| MembusError::Storage("missing kv column family".to_owned()))?;
    let mut opts = ReadOptions::default();
    opts.fill_cache(false);
    opts.set_total_order_seek(true);
    let mut floor = 0;
    for row in db.iterator_cf_opt(&kv_cf, opts, IteratorMode::Start) {
        let (_, value) = row.map_err(map_rocksdb_err)?;
        let (meta, _) = decode_record_parts(&value)?;
        floor = floor.max(meta.ts_ms);
    }

    // A replicated remove leaves only an LWW stamp. Local deletes use a
    // separate tombstone, and standalone search ops retain a deduplication key.
    for prefix in [
        META_PREFIX_MESH_LWW,
        META_PREFIX_MESH_LOCAL_LWW,
        META_PREFIX_MESH_TOMB,
        META_PREFIX_MESH_SEARCH_SEEN,
    ] {
        let mut opts = ReadOptions::default();
        opts.fill_cache(false);
        let start = IteratorMode::From(prefix, Direction::Forward);
        for row in db.iterator_cf_opt(meta_cf, opts, start) {
            let (key, value) = row.map_err(map_rocksdb_err)?;
            let Some(suffix) = key.strip_prefix(prefix) else {
                break;
            };
            floor = floor.max(legacy_mesh_timestamp(prefix, suffix, &value)?);
        }
    }
    Ok(floor)
}

fn legacy_mesh_timestamp(prefix: &[u8], suffix: &[u8], value: &[u8]) -> Result<u64, MembusError> {
    // Read just the timestamp-bearing fields of the persisted lineage records.
    #[derive(Deserialize)]
    struct RemoteLineage {
        stamp: crate::types::ReplicationStamp,
    }
    #[derive(Deserialize)]
    struct LocalLineage {
        ts_ms: u64,
    }

    match prefix {
        META_PREFIX_MESH_LWW => serde_json::from_slice::<RemoteLineage>(value)
            .map(|row| row.stamp.timestamp_ms)
            .map_err(|err| MembusError::Corruption(format!("corrupt mesh lww record: {err}"))),
        META_PREFIX_MESH_LOCAL_LWW => serde_json::from_slice::<LocalLineage>(value)
            .map(|row| row.ts_ms)
            .map_err(|err| {
                MembusError::Corruption(format!("corrupt mesh local_lww record: {err}"))
            }),
        META_PREFIX_MESH_TOMB if value.len() == 16 => {
            decode_u64_meta(&value[8..], "mesh tombstone timestamp")
        }
        // The node ID may contain colons. The final field is the origin timestamp.
        META_PREFIX_MESH_SEARCH_SEEN => std::str::from_utf8(suffix)
            .ok()
            .and_then(|key| key.rsplit_once(':'))
            .and_then(|(_, ts)| ts.parse().ok())
            .ok_or_else(|| MembusError::Corruption("corrupt mesh search receipt key".to_owned())),
        _ => Err(MembusError::Corruption(
            "invalid mesh clock metadata".to_owned(),
        )),
    }
}

/// Recorded lineage hop written to `CF_META["restore:lineage"]` when clean-room restore
/// mints a fresh `db_epoch` incarnation for a restored database.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreLineageEntry {
    pub origin_epoch: u64,
    pub new_epoch: u64,
    pub checkpoint_seq: u64,
    pub covered_origin_seq: u64,
    pub restored_seq: u64,
    #[serde(default)]
    pub max_shard_generation_at_cut: u64,
    pub created_at_ms: u64,
}

/// Decode `CF_META["restore:lineage"]`, accepting either the canonical JSON array or a
/// single legacy entry object.
pub fn decode_restore_lineage(raw: &[u8]) -> Result<Vec<RestoreLineageEntry>, MembusError> {
    if let Ok(list) = serde_json::from_slice::<Vec<RestoreLineageEntry>>(raw) {
        return Ok(list);
    }
    let single: RestoreLineageEntry = serde_json::from_slice(raw).map_err(|err| {
        MembusError::Corruption(format!("corrupt restore:lineage metadata: {err}"))
    })?;
    Ok(vec![single])
}

/// Return all `CF_LOG` epochs belonging to this store's lineage (`current_epoch` plus every
/// origin and rotated epoch recorded in `restore:lineage`).
pub fn accepted_lineage_epochs(current_epoch: u64, lineage: &[RestoreLineageEntry]) -> Vec<u64> {
    let mut epochs = Vec::with_capacity(1 + lineage.len() * 2);
    epochs.push(current_epoch);
    for entry in lineage {
        if !epochs.contains(&entry.origin_epoch) {
            epochs.push(entry.origin_epoch);
        }
        if !epochs.contains(&entry.new_epoch) {
            epochs.push(entry.new_epoch);
        }
    }
    epochs
}

const SHARD_RAFT_META_PREFIX: &[u8] = b"sys:shard-raft:v1:";

/// Atomically mint a fresh `db_epoch` incarnation on a closed staged restore directory:
/// - verifies current `db_epoch == expected_origin_epoch` (idempotent re-run guard)
/// - re-keys every scalar watermark in `EPOCH_KEYED_WATERMARKS` from `expected_origin_epoch`
///   to `new_epoch` with unchanged sequence
/// - rewrites `local_epoch` in every `META_PREFIX_MESH_PEER` row matching `expected_origin_epoch`
/// - scans `sys:shard-raft:v1:` keys to record `max_shard_generation_at_cut`
/// - appends a [`RestoreLineageEntry`] to `CF_META["restore:lineage"]`
///
/// All updates commit in ONE synced `CF_META` transaction.
pub(crate) fn rotate_restored_incarnation(
    data_dir: &Path,
    expected_origin_epoch: u64,
    checkpoint_seq: u64,
    covered_origin_seq: u64,
    restored_seq: u64,
) -> Result<(u64, RestoreLineageEntry), MembusError> {
    let config = StorageConfig {
        bg_sync_interval: None,
        ..Default::default()
    };
    let (db, metadata) = open(data_dir, &config)?;
    if metadata.epoch != expected_origin_epoch {
        return Err(MembusError::Corruption(format!(
            "cannot rotate restored incarnation: stored db_epoch {} != expected origin_epoch {}",
            metadata.epoch, expected_origin_epoch
        )));
    }
    let meta_cf = db
        .cf_handle(CF_META)
        .ok_or_else(|| MembusError::Storage("missing meta column family".to_owned()))?;

    let mut lineage = match db
        .get_cf(&meta_cf, META_KEY_RESTORE_LINEAGE)
        .map_err(map_rocksdb_err)?
    {
        Some(raw) => decode_restore_lineage(&raw)?,
        None => Vec::new(),
    };
    let prior_epochs = accepted_lineage_epochs(expected_origin_epoch, &lineage);
    let new_epoch = loop {
        let candidate = generate_unique_epoch();
        if !prior_epochs.contains(&candidate) {
            break candidate;
        }
    };

    // Scan persisted shard-raft metadata keys to bound unfenced fresh-generation opens.
    let mut max_shard_generation_at_cut = lineage
        .iter()
        .map(|entry| entry.max_shard_generation_at_cut)
        .max()
        .unwrap_or(0);
    {
        let mut ro = ReadOptions::default();
        ro.fill_cache(false);
        for item in db.iterator_cf_opt(
            &meta_cf,
            ro,
            IteratorMode::From(SHARD_RAFT_META_PREFIX, Direction::Forward),
        ) {
            let (k, _) = item.map_err(map_rocksdb_err)?;
            if !k.starts_with(SHARD_RAFT_META_PREFIX) {
                break;
            }
            let gen_offset = SHARD_RAFT_META_PREFIX.len() + 8;
            if k.len() >= gen_offset + 8 {
                let gen_val = u64::from_be_bytes(
                    k[gen_offset..gen_offset + 8]
                        .try_into()
                        .expect("8-byte generation slice"),
                );
                max_shard_generation_at_cut = max_shard_generation_at_cut.max(gen_val);
            }
        }
    }

    // Collect every scalar watermark in EPOCH_KEYED_WATERMARKS matching expected_origin_epoch.
    let mut meta_updates: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    for &(name, key) in EPOCH_KEYED_WATERMARKS {
        if let Some(raw) = db.get_cf(&meta_cf, key).map_err(map_rocksdb_err)? {
            let (ep, seq) = decode_epoch_seq_meta(&raw).ok_or_else(|| {
                MembusError::Corruption(format!(
                    "corrupt log watermark '{name}' during epoch rotation: expected 16 bytes, got {}",
                    raw.len()
                ))
            })?;
            if ep == expected_origin_epoch {
                let mut rewritten = [0u8; 16];
                rewritten[..8].copy_from_slice(&new_epoch.to_be_bytes());
                rewritten[8..16].copy_from_slice(&seq.to_be_bytes());
                meta_updates.push((key.to_vec(), rewritten.to_vec()));
            }
        }
    }

    // Collect every META_PREFIX_MESH_PEER row whose local_epoch matches expected_origin_epoch.
    {
        let mut ro = ReadOptions::default();
        ro.fill_cache(false);
        for item in db.iterator_cf_opt(
            &meta_cf,
            ro,
            IteratorMode::From(META_PREFIX_MESH_PEER, Direction::Forward),
        ) {
            let (k, v) = item.map_err(map_rocksdb_err)?;
            if !k.starts_with(META_PREFIX_MESH_PEER) {
                break;
            }
            let peer_name = String::from_utf8_lossy(&k).into_owned();
            let mut json: serde_json::Value = serde_json::from_slice(&v).map_err(|err| {
                MembusError::Corruption(format!(
                    "corrupt mesh peer watermark '{peer_name}' during epoch rotation: {err}"
                ))
            })?;
            if json.get("local_epoch").and_then(|x| x.as_u64()) == Some(expected_origin_epoch) {
                if let Some(obj) = json.as_object_mut() {
                    obj.insert("local_epoch".to_owned(), serde_json::json!(new_epoch));
                }
                let encoded = serde_json::to_vec(&json).map_err(|err| {
                    MembusError::Storage(format!(
                        "encode rotated mesh peer watermark '{peer_name}' failed: {err}"
                    ))
                })?;
                meta_updates.push((k.to_vec(), encoded));
            }
        }
    }

    let entry = RestoreLineageEntry {
        origin_epoch: expected_origin_epoch,
        new_epoch,
        checkpoint_seq,
        covered_origin_seq,
        restored_seq,
        max_shard_generation_at_cut,
        created_at_ms: now_unix_ms(),
    };
    lineage.push(entry.clone());
    let lineage_bytes = serde_json::to_vec(&lineage)
        .map_err(|err| MembusError::Storage(format!("encode restore:lineage failed: {err}")))?;

    let mut wo = WriteOptions::default();
    wo.set_sync(true);
    let mut tx_opts = OptimisticTransactionOptions::default();
    tx_opts.set_snapshot(true);
    let tx = db.transaction_opt(&wo, &tx_opts);
    tx.put_cf(&meta_cf, META_KEY_EPOCH, new_epoch.to_be_bytes())
        .map_err(map_tx_err)?;
    for (k, v) in &meta_updates {
        tx.put_cf(&meta_cf, k, v).map_err(map_tx_err)?;
    }
    tx.put_cf(&meta_cf, META_KEY_RESTORE_LINEAGE, &lineage_bytes)
        .map_err(map_tx_err)?;
    tx.commit().map_err(map_tx_err)?;
    db.flush_wal(true).map_err(map_rocksdb_err)?;
    drop(meta_cf);
    drop(db);
    Ok((new_epoch, entry))
}

pub(crate) fn generate_unique_epoch() -> u64 {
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
