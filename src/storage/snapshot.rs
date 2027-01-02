use std::mem::ManuallyDrop;
use std::sync::Arc;

use rocksdb::{DBRawIteratorWithThreadMode, OptimisticTransactionDB, ReadOptions, SnapshotWithThreadMode};

use crate::storage::constants::{CF_IDX_REV, CF_KV, CF_META};
use crate::storage::snapshot_admission::SnapshotPermit;
use crate::types::{validate_key, MembusError};

/// Owned, `'static` handle to an O(1) MVCC RocksDB snapshot.
///
/// # Drop Order Invariant
///
/// The RocksDB [`SnapshotWithThreadMode`] borrows the underlying [`OptimisticTransactionDB`]
/// C++ pointer (`rocksdb_t*`). Both explicit [`ManuallyDrop::drop`] in [`Drop::drop`] AND
/// Rust's RFC 1857 declaration-order drop semantics guarantee that `snapshot` is released
/// strictly BEFORE `_db` drops its `Arc<OptimisticTransactionDB>` reference.
pub struct OwnedSnapshot {
    snapshot: ManuallyDrop<SnapshotWithThreadMode<'static, OptimisticTransactionDB>>,
    _permit: Option<SnapshotPermit>,
    _db: Arc<OptimisticTransactionDB>,
    snapshot_seq: u64,
}

impl OwnedSnapshot {
    /// Pin a RocksDB MVCC snapshot backed by `db` while holding `permit`.
    pub(crate) fn new(
        db: Arc<OptimisticTransactionDB>,
        snapshot_seq: u64,
        permit: SnapshotPermit,
    ) -> Self {
        let db_ptr: *const OptimisticTransactionDB = Arc::as_ptr(&db);
        // SAFETY:
        // 1. `db` is an `Arc<OptimisticTransactionDB>` whose pointee lives at a fixed heap
        //    address for as long as at least one `Arc` clone remains alive. Moving `db` into
        //    `Self::_db` does NOT move the heap-allocated `OptimisticTransactionDB`.
        // 2. `SnapshotWithThreadMode` holds only a shared reference `&OptimisticTransactionDB`
        //    (and its underlying C `rocksdb_snapshot_t*` handle); `OptimisticTransactionDB`
        //    is `Sync`, so shared access through `&OptimisticTransactionDB` is sound.
        // 3. `Self::drop` unconditionally executes `ManuallyDrop::drop(&mut self.snapshot)`
        //    BEFORE `self._db` can ever be dropped, and `snapshot` is never exposed with a
        //    `'static` lifetime outside this struct (`inner(&self)` ties the returned borrow
        //    strictly to `&self`). Therefore the extended `'static` lifetime cannot outlive
        //    `self._db`.
        let db_ref: &'static OptimisticTransactionDB = unsafe { &*db_ptr };
        let snapshot = SnapshotWithThreadMode::new(db_ref);
        Self {
            snapshot: ManuallyDrop::new(snapshot),
            _permit: Some(permit),
            _db: db,
            snapshot_seq,
        }
    }

    pub fn snapshot_seq(&self) -> u64 {
        self.snapshot_seq
    }

    pub(crate) fn inner<'a>(&'a self) -> &'a SnapshotWithThreadMode<'a, OptimisticTransactionDB> {
        &self.snapshot
    }

    pub(crate) fn meta_get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, MembusError> {
        validate_key(key)?;
        let meta_cf = self
            ._db
            .cf_handle(CF_META)
            .ok_or_else(|| MembusError::Storage(format!("missing column family {CF_META}")))?;
        self.inner()
            .get_cf(&meta_cf, key)
            .map_err(|err| MembusError::Storage(err.to_string()))
    }

    pub(crate) fn index_rev_get(&self, enc_kv_key: &[u8]) -> Result<Option<Vec<u8>>, MembusError> {
        let rev_cf = self
            ._db
            .cf_handle(CF_IDX_REV)
            .ok_or_else(|| MembusError::Storage(format!("missing column family {CF_IDX_REV}")))?;
        self.inner()
            .get_cf(&rev_cf, enc_kv_key)
            .map_err(|err| MembusError::Storage(err.to_string()))
    }

    /// Open a raw streaming iterator over `CF_KV`, `CF_META` (`kdir:`), or `CF_IDX_REV` bound
    /// to this MVCC snapshot without copying values onto the heap.
    pub(crate) fn raw_iter_cf(
        &self,
        cf_name: &str,
        opts: ReadOptions,
    ) -> Result<DBRawIteratorWithThreadMode<'_, OptimisticTransactionDB>, MembusError> {
        let cf = self
            ._db
            .cf_handle(cf_name)
            .ok_or_else(|| MembusError::Storage(format!("missing column family {cf_name}")))?;
        Ok(self.inner().raw_iterator_cf_opt(&cf, opts))
    }

    pub(crate) fn cf_kv_name() -> &'static str {
        CF_KV
    }

    pub(crate) fn cf_meta_name() -> &'static str {
        CF_META
    }

    pub(crate) fn cf_idx_rev_name() -> &'static str {
        CF_IDX_REV
    }

    fn belongs_to(&self, db: &Arc<OptimisticTransactionDB>) -> bool {
        Arc::ptr_eq(&self._db, db)
    }

    pub(crate) fn verify_owner(
        &self,
        db: &Arc<OptimisticTransactionDB>,
    ) -> Result<(), MembusError> {
        if !self.belongs_to(db) {
            return Err(MembusError::InvalidArgument(
                "snapshot belongs to a different RocksDbStorage instance".to_owned(),
            ));
        }
        Ok(())
    }
}

impl Drop for OwnedSnapshot {
    fn drop(&mut self) {
        // SAFETY:
        // 1. `Drop::drop` runs at most once, so `self.snapshot` is dropped exactly once and
        //    is never accessed again afterwards.
        // 2. `self._db` is still alive during the body of `Drop::drop`, so the underlying
        //    `OptimisticTransactionDB` remains valid while RocksDB releases the snapshot
        //    handle (`rocksdb_release_snapshot`).
        // 3. Only after `Drop::drop` returns does Rust drop `_permit` and then `_db` (in
        //    RFC 1857 field order), guaranteeing `_db` outlives `snapshot`.
        unsafe {
            ManuallyDrop::drop(&mut self.snapshot);
        }
        // Release admission permit immediately after RocksDB snapshot handle is freed.
        self._permit.take();
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use rocksdb::{OptimisticTransactionDB, Options};
    use tempfile::TempDir;

    use super::OwnedSnapshot;
    use crate::storage::snapshot_admission::SnapshotAdmissionGate;
    use crate::types::MembusError;

    #[test]
    fn snapshot_gate_enforces_cap_and_releases_on_drop() {
        let gate = SnapshotAdmissionGate::new(2);
        assert_eq!(gate.active(), 0);
        let p1 = gate.try_acquire().expect("permit 1");
        let p2 = gate.try_acquire().expect("permit 2");
        assert_eq!(gate.active(), 2);

        let err = gate.try_acquire().err().expect("3rd permit must fail");
        assert!(matches!(err, MembusError::Busy { .. }));

        drop(p1);
        assert_eq!(gate.active(), 1);
        let p3 = gate.try_acquire().expect("permit 3 after release");
        assert_eq!(gate.active(), 2);
        drop(p2);
        drop(p3);
        assert_eq!(gate.active(), 0);
    }

    #[test]
    fn owned_snapshot_outlives_caller_db_arc_and_drops_safely() {
        let dir = TempDir::new().expect("tempdir");
        let mut opts = Options::default();
        opts.create_if_missing(true);
        let db = Arc::new(OptimisticTransactionDB::open(&opts, dir.path()).expect("open db"));
        db.put(b"k1", b"v1").expect("put v1");

        let gate = SnapshotAdmissionGate::new(4);
        let permit = gate.try_acquire().expect("permit");
        let snap = OwnedSnapshot::new(Arc::clone(&db), 1, permit);
        assert!(snap.belongs_to(&db));
        assert_eq!(gate.active(), 1);
        assert_eq!(Arc::strong_count(&db), 2);

        // Overwrite key after snapshot and then drop caller's original `Arc<DB>`.
        db.put(b"k1", b"v2").expect("put v2");
        drop(db);

        // Snapshot still holds the sole remaining `Arc<DB>` and reads the pinned MVCC view.
        let val = snap.inner().get(b"k1").expect("snap get").expect("present");
        assert_eq!(val.as_slice(), b"v1");

        // Dropping `snap` drops `snapshot` strictly before `_db` and frees the gate slot.
        drop(snap);
        assert_eq!(gate.active(), 0);
    }
}
