//! Keys-only directory of `CF_KV`, kept in `CF_META` under a reserved prefix.
//!
//! A RocksDB iterator materializes the value of every entry it visits. Under BlobDB
//! this includes reading and decompressing each large value from its blob file,
//! because `ReadOptions::allow_unprepared_value` is not reachable through the C API.
//! A keys-only walk over `CF_KV` therefore pays for every value byte in range.
//! When the operating system's file cache is cold or the disk is contended, that
//! cost grows from milliseconds to tens of seconds.
//!
//! The directory holds one empty-valued entry per live `CF_KV` key. Each entry is
//! written in the same transaction as its record, so a snapshot sees the same key
//! set in both places. Keys-only enumeration walks the directory and reads key
//! bytes only.
//!
//! Binaries that predate the directory do not maintain it. A clean close records
//! the RocksDB sequence number of its own final write as a seal. Opening trusts the
//! directory only when the database sequence still equals that seal, meaning
//! nothing at all was written since. Otherwise the directory is reconciled against
//! `CF_KV` before the store serves. The seal is removed before serving, so a crash
//! or a later write by an older binary also forces reconciliation on the next open.
//! The directory lives in an existing column family, so older binaries still open
//! the database.

use std::cmp::Ordering;
use std::sync::Arc;

use rocksdb::{
    BoundColumnFamily, DBRawIteratorWithThreadMode, OptimisticTransactionDB, ReadOptions,
    WriteBatchWithTransaction, WriteOptions,
};

use crate::storage::constants::{CF_KV, CF_META};
use crate::storage::rocksdb_kv::helpers::{
    directory_key, map_rocksdb_err, prefix_successor, KEY_DIRECTORY_PREFIX,
};
use crate::types::MembusError;

/// `CF_META` key of the clean-close seal. It sorts before every directory entry.
const KEY_DIRECTORY_SEAL: &[u8] = b"kdir-seal";
const SEAL_FORMAT: u8 = 1;
const RECONCILE_BATCH_OPS: usize = 4096;

/// How the directory was made current when the store opened.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KeyDirectoryOpen {
    /// The seal matched the database sequence, so no reconciliation ran.
    pub trusted: bool,
    /// `CF_KV` keys visited by reconciliation.
    pub scanned: u64,
    /// Directory entries added by reconciliation.
    pub inserted: u64,
    /// Stale directory entries removed by reconciliation.
    pub removed: u64,
}

/// Make the directory current, then remove the seal before the store serves.
pub(crate) fn prepare(db: &OptimisticTransactionDB) -> Result<KeyDirectoryOpen, MembusError> {
    let meta_cf = handle(db, CF_META)?;
    let sealed_at = read_seal(db, &meta_cf)?;
    let report = if sealed_at == Some(db.latest_sequence_number()) {
        KeyDirectoryOpen {
            trusted: true,
            ..KeyDirectoryOpen::default()
        }
    } else {
        reconcile(db, &handle(db, CF_KV)?, &meta_cf)?
    };
    if sealed_at.is_some() {
        db.delete_cf_opt(&meta_cf, KEY_DIRECTORY_SEAL, &synced())
            .map_err(map_rocksdb_err)?;
    }
    Ok(report)
}

/// Record a clean close. The seal holds the sequence number of its own write.
pub(crate) fn seal(db: &OptimisticTransactionDB) -> Result<(), MembusError> {
    let meta_cf = handle(db, CF_META)?;
    let expected = db.latest_sequence_number().saturating_add(1);
    let mut value = Vec::with_capacity(9);
    value.push(SEAL_FORMAT);
    value.extend_from_slice(&expected.to_be_bytes());
    db.put_cf_opt(&meta_cf, KEY_DIRECTORY_SEAL, value, &synced())
        .map_err(map_rocksdb_err)?;
    if db.latest_sequence_number() != expected {
        // Another write landed between reading and sealing. Stay unsealed.
        db.delete_cf_opt(&meta_cf, KEY_DIRECTORY_SEAL, &synced())
            .map_err(map_rocksdb_err)?;
    }
    Ok(())
}

fn read_seal(
    db: &OptimisticTransactionDB,
    meta_cf: &Arc<BoundColumnFamily<'_>>,
) -> Result<Option<u64>, MembusError> {
    let raw = db
        .get_cf(meta_cf, KEY_DIRECTORY_SEAL)
        .map_err(map_rocksdb_err)?;
    Ok(raw.and_then(|bytes| match bytes.as_slice() {
        [SEAL_FORMAT, rest @ ..] => rest.try_into().ok().map(u64::from_be_bytes),
        _ => None,
    }))
}

/// Distinct namespaces that hold at least one key, found by seeking past each namespace's
/// directory entries rather than reading them. Cost is one seek per namespace.
pub(crate) fn list_namespaces(db: &OptimisticTransactionDB) -> Result<Vec<String>, MembusError> {
    let meta_cf = handle(db, CF_META)?;
    let mut opts = ReadOptions::default();
    // Each seek visits a directory block, even when a concurrent write
    // prevents reusing the full namespace list. Keep those blocks hot.
    if let Some(end) = prefix_successor(KEY_DIRECTORY_PREFIX) {
        opts.set_iterate_upper_bound(end);
    }
    let mut it = db.raw_iterator_cf_opt(&meta_cf, opts);
    it.seek(KEY_DIRECTORY_PREFIX);
    let mut out = Vec::new();
    loop {
        let (namespace, next) = match it.key() {
            None => break,
            Some(entry) => {
                let body = &entry[KEY_DIRECTORY_PREFIX.len()..];
                let malformed = || MembusError::Storage("malformed key directory entry".to_owned());
                let len_bytes: [u8; 4] = body
                    .get(..4)
                    .and_then(|b| b.try_into().ok())
                    .ok_or_else(malformed)?;
                let len = u32::from_be_bytes(len_bytes) as usize;
                let name = body.get(4..4 + len).ok_or_else(malformed)?;
                let namespace = String::from_utf8(name.to_vec()).map_err(|_| malformed())?;
                let next = prefix_successor(&entry[..KEY_DIRECTORY_PREFIX.len() + 4 + len]);
                (namespace, next)
            }
        };
        out.push(namespace);
        match next {
            Some(target) => it.seek(target),
            None => break,
        }
    }
    iterator_status(&it)?;
    out.sort();
    Ok(out)
}

/// Merge-walk `CF_KV` keys against the directory, adding missing and removing stale entries.
fn reconcile(
    db: &OptimisticTransactionDB,
    kv_cf: &Arc<BoundColumnFamily<'_>>,
    meta_cf: &Arc<BoundColumnFamily<'_>>,
) -> Result<KeyDirectoryOpen, MembusError> {
    let mut kv_opts = ReadOptions::default();
    kv_opts.fill_cache(false);
    kv_opts.set_total_order_seek(true);
    let mut kv = db.raw_iterator_cf_opt(kv_cf, kv_opts);
    kv.seek_to_first();

    let mut dir_opts = ReadOptions::default();
    dir_opts.fill_cache(false);
    if let Some(end) = prefix_successor(KEY_DIRECTORY_PREFIX) {
        dir_opts.set_iterate_upper_bound(end);
    }
    let mut dir = db.raw_iterator_cf_opt(meta_cf, dir_opts);
    dir.seek(KEY_DIRECTORY_PREFIX);

    let mut report = KeyDirectoryOpen::default();
    let mut batch = Batch::new(db, meta_cf);
    loop {
        let step = match (kv.key(), dir.key()) {
            (None, None) => break,
            (Some(kv_key), None) => Step::Insert(directory_key(kv_key)),
            (None, Some(entry)) => Step::Remove(entry.to_vec()),
            (Some(kv_key), Some(entry)) => match kv_key.cmp(&entry[KEY_DIRECTORY_PREFIX.len()..]) {
                Ordering::Equal => Step::Keep,
                Ordering::Less => Step::Insert(directory_key(kv_key)),
                Ordering::Greater => Step::Remove(entry.to_vec()),
            },
        };
        match step {
            Step::Keep => {
                report.scanned += 1;
                kv.next();
                dir.next();
            }
            Step::Insert(key) => {
                report.scanned += 1;
                report.inserted += 1;
                batch.put(key)?;
                kv.next();
            }
            Step::Remove(key) => {
                report.removed += 1;
                batch.delete(key)?;
                dir.next();
            }
        }
    }
    iterator_status(&kv)?;
    iterator_status(&dir)?;
    batch.flush()?;
    Ok(report)
}

enum Step {
    Keep,
    Insert(Vec<u8>),
    Remove(Vec<u8>),
}

struct Batch<'a> {
    db: &'a OptimisticTransactionDB,
    meta_cf: &'a Arc<BoundColumnFamily<'a>>,
    inner: WriteBatchWithTransaction<true>,
}

impl<'a> Batch<'a> {
    fn new(db: &'a OptimisticTransactionDB, meta_cf: &'a Arc<BoundColumnFamily<'a>>) -> Self {
        Self {
            db,
            meta_cf,
            inner: WriteBatchWithTransaction::default(),
        }
    }

    fn put(&mut self, key: Vec<u8>) -> Result<(), MembusError> {
        self.inner.put_cf(self.meta_cf, key, []);
        self.flush_if_full()
    }

    fn delete(&mut self, key: Vec<u8>) -> Result<(), MembusError> {
        self.inner.delete_cf(self.meta_cf, key);
        self.flush_if_full()
    }

    fn flush_if_full(&mut self) -> Result<(), MembusError> {
        if self.inner.len() >= RECONCILE_BATCH_OPS {
            self.flush()?;
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), MembusError> {
        if !self.inner.is_empty() {
            let batch = std::mem::take(&mut self.inner);
            self.db.write(batch).map_err(map_rocksdb_err)?;
        }
        Ok(())
    }
}

fn iterator_status(
    iter: &DBRawIteratorWithThreadMode<'_, OptimisticTransactionDB>,
) -> Result<(), MembusError> {
    iter.status().map_err(map_rocksdb_err)
}

fn handle<'a>(
    db: &'a OptimisticTransactionDB,
    name: &str,
) -> Result<Arc<BoundColumnFamily<'a>>, MembusError> {
    db.cf_handle(name)
        .ok_or_else(|| MembusError::Storage(format!("missing column family '{name}'")))
}

fn synced() -> WriteOptions {
    let mut wo = WriteOptions::default();
    wo.set_sync(true);
    wo
}
