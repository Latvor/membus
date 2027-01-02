use std::cmp::Ordering;
use std::time::{Duration, Instant};

use rocksdb::ReadOptions;
use sha2::{Digest, Sha256};

use crate::catalog::CollectionCatalog;
use crate::mesh::DigestResponse;
use crate::storage::codec::{
    decode_kv_key, decode_record_parts, encode_kv_key, RECORD_FLAG_COLD_REF,
};
use crate::storage::rocksdb_kv::helpers::{
    directory_key, map_rocksdb_err, prefix_successor, KEY_DIRECTORY_PREFIX,
};
use crate::storage::{OwnedSnapshot, StorageEngine};
use crate::tiering::TieringManager;
use crate::types::{
    validate_namespace, ColdRef, MembusError, NamespaceParityDigest, ParityDigestMode, ScanOptions,
    MAX_KEY_BYTES,
};

pub use crate::types::encode_sha256_hex;

/// Compute a deterministic 32-byte XOR support-digest over all keys in `(namespace, key_prefix)`
/// under a single O(1) MVCC snapshot using the selected [`ParityDigestMode`] and optional overall
/// execution deadline.
///
/// - [`ParityDigestMode::Full`] hashes `SHA-256(key_len_be4 || key || value_sha256)` while
///   resolving `ColdRef` tombstones to their original `cold_sha256`.
/// - [`ParityDigestMode::KeysOnly`] hashes `SHA-256(key_len_be4 || key)` for additive `vN+1`
///   expand-phase key-set parity checks, streaming the keys-only `kdir:` directory without
///   materializing `CF_KV` / BlobDB values.
pub fn compute_namespace_xor_digest_with_mode(
    storage: &dyn StorageEngine,
    node_id: &str,
    namespace: &str,
    key_prefix: &[u8],
    mode: ParityDigestMode,
    deadline: Option<Instant>,
) -> Result<(DigestResponse, u64), MembusError> {
    let snap = open_namespace_snapshot(storage, namespace, key_prefix, deadline)?;
    let log_horizon_seq = storage.log_horizon_seq();
    let (digest, _index_xor) = digest_at_snapshot(
        storage, &snap, node_id, namespace, key_prefix, mode, deadline, false,
    )?;
    Ok((digest, log_horizon_seq))
}

fn open_namespace_snapshot(
    storage: &dyn StorageEngine,
    namespace: &str,
    key_prefix: &[u8],
    deadline: Option<Instant>,
) -> Result<OwnedSnapshot, MembusError> {
    validate_namespace(namespace)?;
    if key_prefix.len() > MAX_KEY_BYTES {
        return Err(MembusError::InvalidArgument(format!(
            "key_prefix length {} exceeds maximum {MAX_KEY_BYTES}",
            key_prefix.len()
        )));
    }
    check_digest_deadline(deadline)?;
    storage.open_snapshot()
}

fn fold_index_manifest(
    rev_iter: &mut rocksdb::DBRawIteratorWithThreadMode<'_, rocksdb::OptimisticTransactionDB>,
    enc_kv_key: &[u8],
    rec_key: &[u8],
    index_xor_digest: &mut [u8; 32],
) -> Result<(), MembusError> {
    while let Some(rev_k) = rev_iter.key() {
        match rev_k.cmp(enc_kv_key) {
            Ordering::Less => rev_iter.next(),
            Ordering::Equal => {
                let rev_manifest = rev_iter.value().unwrap_or(&[]);
                let mut idx_hasher = Sha256::new();
                idx_hasher.update((rec_key.len() as u32).to_be_bytes());
                idx_hasher.update(rec_key);
                idx_hasher.update(rev_manifest);
                let idx_item: [u8; 32] = idx_hasher.finalize().into();
                for i in 0..32 {
                    index_xor_digest[i] ^= idx_item[i];
                }
                rev_iter.next();
                break;
            }
            Ordering::Greater => break,
        }
    }
    Ok(())
}

/// Fast zero-copy streaming XOR support-digest directly over a RocksDB `OwnedSnapshot`.
pub(crate) fn stream_snapshot_xor_digest(
    snap: &OwnedSnapshot,
    namespace: &str,
    key_prefix: &[u8],
    mode: ParityDigestMode,
    deadline: Option<Instant>,
    include_index_digest: bool,
) -> Result<crate::storage::contract::StreamedNamespaceDigest, MembusError> {
    let enc_prefix = encode_kv_key(namespace, key_prefix);
    let mut xor_digest = [0u8; 32];
    let mut index_xor_digest = [0u8; 32];
    let mut entry_count = 0u64;

    // Single sequential raw iterator over `CF_IDX_REV` in lockstep with KV keys:
    // 1 seek total when unindexed, and zero random point gets when indexed.
    let mut rev_iter = if include_index_digest {
        let mut rev_opts = ReadOptions::default();
        rev_opts.fill_cache(false);
        if let Some(end) = prefix_successor(&enc_prefix) {
            rev_opts.set_iterate_upper_bound(end);
        }
        let mut it = snap.raw_iter_cf(OwnedSnapshot::cf_idx_rev_name(), rev_opts)?;
        it.seek(&enc_prefix);
        Some(it)
    } else {
        None
    };

    match mode {
        ParityDigestMode::KeysOnly => {
            // Stream keys-only `kdir:` directory in `CF_META` without touching `CF_KV` / BlobDB values.
            let dir_prefix = directory_key(&enc_prefix);
            let mut dir_opts = ReadOptions::default();
            if let Some(end) = prefix_successor(&dir_prefix) {
                dir_opts.set_iterate_upper_bound(end);
            }
            let mut iter = snap.raw_iter_cf(OwnedSnapshot::cf_meta_name(), dir_opts)?;
            iter.seek(&dir_prefix);
            while let Some(raw_key) = iter.key() {
                if entry_count & 63 == 0 {
                    check_digest_deadline(deadline)?;
                }
                let enc_key = raw_key.get(KEY_DIRECTORY_PREFIX.len()..).ok_or_else(|| {
                    MembusError::Corruption(
                        "key directory entry shorter than its prefix".to_owned(),
                    )
                })?;
                let (rec_ns, rec_key) = decode_kv_key(enc_key)?;
                if rec_ns != namespace || !rec_key.starts_with(key_prefix) {
                    break;
                }
                let mut hasher = Sha256::new();
                hasher.update((rec_key.len() as u32).to_be_bytes());
                hasher.update(rec_key);
                let item_hash: [u8; 32] = hasher.finalize().into();
                for i in 0..32 {
                    xor_digest[i] ^= item_hash[i];
                }
                if let Some(ref mut rit) = rev_iter {
                    fold_index_manifest(rit, enc_key, rec_key, &mut index_xor_digest)?;
                }
                entry_count = entry_count.saturating_add(1);
                iter.next();
            }
            iter.status().map_err(map_rocksdb_err)?;
        }
        ParityDigestMode::Full => {
            // Stream `CF_KV` directly from RocksDB without copying keys/values into `Vec<StoredRecord>`.
            let mut kv_opts = ReadOptions::default();
            kv_opts.set_prefix_same_as_start(true);
            kv_opts.fill_cache(false);
            if let Some(end) = prefix_successor(&enc_prefix) {
                kv_opts.set_iterate_upper_bound(end);
            }
            let mut iter = snap.raw_iter_cf(OwnedSnapshot::cf_kv_name(), kv_opts)?;
            iter.seek(&enc_prefix);
            while let Some(enc_key) = iter.key() {
                if entry_count & 63 == 0 {
                    check_digest_deadline(deadline)?;
                }
                let (rec_ns, rec_key) = decode_kv_key(enc_key)?;
                if rec_ns != namespace || !rec_key.starts_with(key_prefix) {
                    break;
                }
                let raw_val = iter.value().expect("valid RocksDB iterator has a value");
                let (meta, val_slice) = decode_record_parts(raw_val)?;
                let value_sha256: [u8; 32] = if (meta.flags & RECORD_FLAG_COLD_REF) != 0 {
                    let cold_ref: ColdRef = serde_json::from_slice(val_slice).map_err(|err| {
                        MembusError::Corruption(format!("corrupt ColdRef metadata: {err}"))
                    })?;
                    cold_ref.cold_sha256
                } else {
                    Sha256::digest(val_slice).into()
                };
                let mut hasher = Sha256::new();
                hasher.update((rec_key.len() as u32).to_be_bytes());
                hasher.update(rec_key);
                hasher.update(value_sha256);
                let item_hash: [u8; 32] = hasher.finalize().into();
                for i in 0..32 {
                    xor_digest[i] ^= item_hash[i];
                }
                if let Some(ref mut rit) = rev_iter {
                    fold_index_manifest(rit, enc_key, rec_key, &mut index_xor_digest)?;
                }
                entry_count = entry_count.saturating_add(1);
                iter.next();
            }
            iter.status().map_err(map_rocksdb_err)?;
        }
    }
    if let Some(rit) = rev_iter {
        rit.status().map_err(map_rocksdb_err)?;
    }
    Ok(crate::storage::contract::StreamedNamespaceDigest {
        entry_count,
        xor_digest,
        index_xor_digest,
    })
}

#[allow(clippy::too_many_arguments)]
fn digest_at_snapshot(
    storage: &dyn StorageEngine,
    snap: &OwnedSnapshot,
    node_id: &str,
    namespace: &str,
    key_prefix: &[u8],
    mode: ParityDigestMode,
    deadline: Option<Instant>,
    include_index_digest: bool,
) -> Result<(DigestResponse, [u8; 32]), MembusError> {
    if let Some(streamed) = storage.stream_namespace_xor_digest(
        snap,
        namespace,
        key_prefix,
        mode,
        deadline,
        include_index_digest,
    )? {
        return Ok((
            DigestResponse {
                node_id: node_id.to_owned(),
                epoch: storage.epoch(),
                latest_seq: snap.snapshot_seq(),
                entry_count: streamed.entry_count,
                xor_digest: streamed.xor_digest,
            },
            streamed.index_xor_digest,
        ));
    }

    // Fallback for custom `StorageEngine` wrappers that intercept `scan_prefix`.
    let mut after_key: Option<Vec<u8>> = None;
    let mut xor_digest = [0u8; 32];
    let mut index_xor_digest = [0u8; 32];
    let mut entry_count = 0u64;

    loop {
        check_digest_deadline(deadline)?;
        let page = storage.scan_prefix(
            snap,
            namespace,
            key_prefix,
            &ScanOptions {
                after_key: after_key.clone(),
                limit: 512,
                max_bytes: 4 * 1024 * 1024,
            },
        )?;
        if page.records.is_empty() {
            break;
        }
        for rec in &page.records {
            let mut hasher = Sha256::new();
            hasher.update((rec.key.len() as u32).to_be_bytes());
            hasher.update(&rec.key);
            if mode == ParityDigestMode::Full {
                let value_sha256: [u8; 32] = if TieringManager::is_cold_ref(rec) {
                    TieringManager::decode_cold_ref(rec)?.cold_sha256
                } else {
                    Sha256::digest(&rec.value).into()
                };
                hasher.update(value_sha256);
            }
            let item_hash: [u8; 32] = hasher.finalize().into();
            for i in 0..32 {
                xor_digest[i] ^= item_hash[i];
            }
            if include_index_digest {
                if let Some(rev_manifest) =
                    storage.index_rev_manifest_in_snapshot(snap, namespace, &rec.key)?
                {
                    let mut idx_hasher = Sha256::new();
                    idx_hasher.update((rec.key.len() as u32).to_be_bytes());
                    idx_hasher.update(&rec.key);
                    idx_hasher.update(&rev_manifest);
                    let idx_item: [u8; 32] = idx_hasher.finalize().into();
                    for i in 0..32 {
                        index_xor_digest[i] ^= idx_item[i];
                    }
                }
            }
            entry_count = entry_count.saturating_add(1);
        }
        if !page.truncated {
            break;
        }
        after_key = page.next_cursor;
        if after_key.is_none() {
            break;
        }
    }

    Ok((
        DigestResponse {
            node_id: node_id.to_owned(),
            epoch: storage.epoch(),
            latest_seq: snap.snapshot_seq(),
            entry_count,
            xor_digest,
        },
        index_xor_digest,
    ))
}

/// Compute the full `(key, value_sha256)` XOR anti-entropy digest shared by mesh reconciliation
/// and parity endpoints.
pub fn compute_namespace_xor_digest(
    storage: &dyn StorageEngine,
    node_id: &str,
    namespace: &str,
    key_prefix: &[u8],
) -> Result<DigestResponse, MembusError> {
    compute_namespace_xor_digest_with_mode(
        storage,
        node_id,
        namespace,
        key_prefix,
        ParityDigestMode::Full,
        None,
    )
    .map(|(resp, _horizon)| resp)
}

/// Compute a first-class [`NamespaceParityDigest`] including catalog schema version and
/// `log_horizon_seq` for A/B cutover parity gating.
pub fn compute_namespace_parity_digest(
    storage: &dyn StorageEngine,
    catalog: &CollectionCatalog,
    node_id: &str,
    namespace: &str,
    key_prefix: &[u8],
    mode: ParityDigestMode,
) -> Result<NamespaceParityDigest, MembusError> {
    compute_namespace_parity_digest_with_timeout(
        storage, catalog, node_id, namespace, key_prefix, mode, None,
    )
}

/// Compute a [`NamespaceParityDigest`] enforcing a single overall cooperative timeout across
/// all 512-key scan pages so timed-out requests release their MVCC snapshot and worker promptly.
/// The KV rows and catalog must use the same storage and are read from the same MVCC snapshot.
pub fn compute_namespace_parity_digest_with_timeout(
    storage: &dyn StorageEngine,
    catalog: &CollectionCatalog,
    node_id: &str,
    namespace: &str,
    key_prefix: &[u8],
    mode: ParityDigestMode,
    timeout: Option<Duration>,
) -> Result<NamespaceParityDigest, MembusError> {
    let deadline = timeout.and_then(|d| Instant::now().checked_add(d));
    let snapshot = open_namespace_snapshot(storage, namespace, key_prefix, deadline)?;
    let log_horizon_seq = storage.log_horizon_seq();
    let (digest, index_xor) = digest_at_snapshot(
        storage, &snapshot, node_id, namespace, key_prefix, mode, deadline, true,
    )?;
    check_digest_deadline(deadline)?;
    let catalog_schema_version = catalog
        .get_collection_in_snapshot(&snapshot, namespace)?
        .map(|desc| desc.schema_version);
    let catalog_state_sha256 =
        Some(catalog.catalog_state_sha256_in_snapshot(&snapshot, namespace)?);
    Ok(NamespaceParityDigest {
        node_id: digest.node_id,
        epoch: digest.epoch,
        latest_seq: digest.latest_seq,
        log_horizon_seq,
        entry_count: digest.entry_count,
        xor_digest_hex: encode_sha256_hex(&digest.xor_digest),
        catalog_schema_version,
        catalog_state_sha256,
        index_digest_hex: Some(encode_sha256_hex(&index_xor)),
    })
}

fn check_digest_deadline(deadline: Option<Instant>) -> Result<(), MembusError> {
    if let Some(dl) = deadline {
        if Instant::now() >= dl {
            return Err(MembusError::Busy {
                retry_after_ms: 50,
                reason: "namespace digest query timeout exceeded".to_owned(),
            });
        }
    }
    Ok(())
}
