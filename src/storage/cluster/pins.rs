//! Retained MVCC views backing cut-bound cursors, plus lock-light refcounted snapshot sharing.

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::Instant;

use parking_lot::{Mutex, RwLock};
use ring::rand::{SecureRandom, SystemRandom};

use crate::storage::{OwnedSnapshot, StorageEngine};
use crate::types::{GroupId, MembusError, ShardPosition};

/// Default cap on simultaneously retained paginated read cuts.
///
/// Underlying MVCC snapshots are refcounted and deduplicated per `(group, generation, seq)`,
/// so thousands of concurrent paginated readers at the same cut share a single RocksDB snapshot.
pub const DEFAULT_MAX_CUT_PINS: usize = 4096;

/// Default cap on a single view's retention.
pub const DEFAULT_MAX_CUT_TTL_MS: u64 = 300_000;

/// Bit 52 partitions the 53-bit IEEE-754-exact handle space into two disjoint domains:
/// - Retained CSPRNG pin handles: `[2^52, 2^53 - 1]` (52 bits of entropy, stored in `CutPins`).
/// - Ephemeral single-page handles: `[1, 2^52 - 1]` (never stored in `CutPins`, cannot resolve).
const RETAINED_HANDLE_BIT: u64 = 1 << 52;
const HANDLE_PAYLOAD_MASK: u64 = RETAINED_HANDLE_BIT - 1;
const PIN_HANDLE_MASK: u64 = (1 << 53) - 1;

struct PinnedView {
    group: GroupId,
    generation: u64,
    index: u64,
    snapshot: Arc<OwnedSnapshot>,
    expires_at_ms: u64,
}

struct SharedSnapshotSlot {
    generation: u64,
    published_seq: u64,
    rocksdb_seq: u64,
    snapshot: Weak<OwnedSnapshot>,
}

struct PinTable {
    views: HashMap<u64, PinnedView>,
    /// Min-heap of `(expires_at_ms, pin)` enabling O(1) amortized expiry eviction without
    /// scanning every live pin on each request.
    expirations: BinaryHeap<Reverse<(u64, u64)>>,
}

impl PinTable {
    fn new() -> Self {
        Self {
            views: HashMap::new(),
            expirations: BinaryHeap::new(),
        }
    }

    /// Evict all pins whose deadline is at or before `now`.
    fn evict_expired(&mut self, now: u64) {
        while let Some(&Reverse((expires_at_ms, pin))) = self.expirations.peek() {
            if expires_at_ms > now {
                break;
            }
            self.expirations.pop();
            if let Some(view) = self.views.get(&pin) {
                if view.expires_at_ms <= now {
                    self.views.remove(&pin);
                }
            }
        }
        // Compact stale heap entries left by explicit `release()` calls if the heap grows well
        // beyond the active map.
        if self.expirations.len() > self.views.len().saturating_mul(4).saturating_add(256) {
            self.expirations = self
                .views
                .iter()
                .map(|(&pin, view)| Reverse((view.expires_at_ms, pin)))
                .collect();
        }
    }
}

/// Bounded table of retained snapshots keyed by pin handle, paired with a weak shared-snapshot
/// cache so concurrent readers at the exact same MVCC cut share one `Arc<OwnedSnapshot>`.
///
/// Each retained view is released explicitly or when its deadline passes; a resolve after that
/// returns [`MembusError::CutExpired`]. Because the shared cache stores only `Weak<OwnedSnapshot>`,
/// the underlying RocksDB snapshot and its admission permit drop immediately when the last active
/// reader or retained pin releases its `Arc`.
pub struct CutPins {
    origin: Instant,
    max_pins: usize,
    max_ttl_ms: u64,
    rng: SystemRandom,
    next_ephemeral: AtomicU64,
    shared: RwLock<HashMap<GroupId, SharedSnapshotSlot>>,
    table: Mutex<PinTable>,
}

impl std::fmt::Debug for CutPins {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CutPins")
            .field("max_pins", &self.max_pins)
            .field("max_ttl_ms", &self.max_ttl_ms)
            .field("active", &self.active())
            .finish()
    }
}

impl Default for CutPins {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_CUT_PINS, DEFAULT_MAX_CUT_TTL_MS)
    }
}

impl CutPins {
    pub fn new(max_pins: usize, max_ttl_ms: u64) -> Self {
        Self {
            origin: Instant::now(),
            max_pins: max_pins.max(1),
            max_ttl_ms: max_ttl_ms.max(1),
            rng: SystemRandom::new(),
            next_ephemeral: AtomicU64::new(1),
            shared: RwLock::new(HashMap::new()),
            table: Mutex::new(PinTable::new()),
        }
    }

    fn fresh_handle(&self, table: &PinTable) -> Result<u64, MembusError> {
        loop {
            let mut raw = [0u8; 8];
            self.rng
                .fill(&mut raw)
                .map_err(|_| MembusError::Io("failed to draw a cut pin handle".to_owned()))?;
            let pin = (u64::from_le_bytes(raw) & HANDLE_PAYLOAD_MASK) | RETAINED_HANDLE_BIT;
            debug_assert!(pin != 0 && pin <= PIN_HANDLE_MASK);
            if !table.views.contains_key(&pin) {
                return Ok(pin);
            }
        }
    }

    /// Allocate a non-zero 53-bit handle for a completed single-page read cut that needs no
    /// server-side retention. Disjoint from retained handles, so it can never resolve in
    /// [`Self::resolve`].
    pub fn ephemeral_handle(&self) -> u64 {
        loop {
            let raw = self.next_ephemeral.fetch_add(1, Ordering::Relaxed) & HANDLE_PAYLOAD_MASK;
            if raw != 0 {
                return raw;
            }
        }
    }

    /// Monotonic milliseconds since this table was created.
    pub fn now_ms(&self) -> u64 {
        u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    pub fn max_pins(&self) -> usize {
        self.max_pins
    }

    pub fn max_ttl_ms(&self) -> u64 {
        self.max_ttl_ms
    }

    pub fn active(&self) -> usize {
        let now = self.now_ms();
        let mut table = self.table.lock();
        table.evict_expired(now);
        table.views.len()
    }

    /// Acquire a refcounted MVCC snapshot of `storage` at `(group, epoch, latest_seq)`,
    /// reusing an active snapshot already open at the exact same `(epoch, published_seq,
    /// rocksdb_latest_sequence)` whenever one is live.
    ///
    /// Concurrent readers at the same cut take only a shared read lock on the cache and share
    /// one RocksDB snapshot handle; when the last reader/pin drops its `Arc`, the underlying
    /// snapshot is released immediately.
    pub fn acquire_snapshot(
        &self,
        storage: &dyn StorageEngine,
        group: GroupId,
    ) -> Result<(u64, Arc<OwnedSnapshot>), MembusError> {
        let generation = storage.epoch();
        let published_seq = storage.latest_seq();
        let rocksdb_seq = storage.rocksdb_latest_sequence();
        {
            let shared = self.shared.read();
            if let Some(slot) = shared.get(&group) {
                if slot.generation == generation
                    && slot.published_seq == published_seq
                    && slot.rocksdb_seq == rocksdb_seq
                {
                    if let Some(snap) = slot.snapshot.upgrade() {
                        return Ok((generation, snap));
                    }
                }
            }
        }

        // Double-checked write lock prevents a thundering herd of duplicate RocksDB snapshots
        // when latest_seq advances under thousands of concurrent readers.
        let mut shared = self.shared.write();
        let generation = storage.epoch();
        let published_seq = storage.latest_seq();
        let rocksdb_seq_before = storage.rocksdb_latest_sequence();
        if let Some(slot) = shared.get(&group) {
            if slot.generation == generation
                && slot.published_seq == published_seq
                && slot.rocksdb_seq == rocksdb_seq_before
            {
                if let Some(snap) = slot.snapshot.upgrade() {
                    return Ok((generation, snap));
                }
            }
        }
        let snap = Arc::new(storage.open_snapshot()?);
        let rocksdb_seq_after = storage.rocksdb_latest_sequence();
        // Cache only when no physical RocksDB write raced with `open_snapshot()`, guaranteeing
        // every future hit at `(generation, snap.snapshot_seq(), rocksdb_seq_after)` sees the
        // exact same RocksDB SequenceNumber bit-for-bit.
        if rocksdb_seq_before == rocksdb_seq_after {
            shared.insert(
                group,
                SharedSnapshotSlot {
                    generation,
                    published_seq: snap.snapshot_seq(),
                    rocksdb_seq: rocksdb_seq_after,
                    snapshot: Arc::downgrade(&snap),
                },
            );
        }
        Ok((generation, snap))
    }

    /// Retain an already-acquired refcounted snapshot in the pin table and mint a unique
    /// 53-bit continuation handle for it.
    pub fn retain_snapshot(
        &self,
        group: GroupId,
        generation: u64,
        snapshot: Arc<OwnedSnapshot>,
        ttl_ms: u64,
    ) -> Result<(ShardPosition, u64), MembusError> {
        let now = self.now_ms();
        let expires_at_ms = now.saturating_add(ttl_ms.clamp(1, self.max_ttl_ms));
        let mut table = self.table.lock();
        table.evict_expired(now);
        if table.views.len() >= self.max_pins {
            return Err(MembusError::Busy {
                retry_after_ms: 100,
                reason: format!("retained read cut limit reached ({})", self.max_pins),
            });
        }
        let pin = self.fresh_handle(&table)?;
        let position = ShardPosition {
            group,
            generation,
            term: 0,
            index: snapshot.snapshot_seq(),
            pin,
        };
        table.views.insert(
            pin,
            PinnedView {
                group,
                generation,
                index: position.index,
                snapshot,
                expires_at_ms,
            },
        );
        table.expirations.push(Reverse((expires_at_ms, pin)));
        Ok((position, expires_at_ms))
    }

    /// Open (or reuse) and retain a snapshot of `storage` as a position of `group`.
    pub fn pin(
        &self,
        storage: &dyn StorageEngine,
        group: GroupId,
        ttl_ms: u64,
    ) -> Result<(ShardPosition, u64), MembusError> {
        // Fast capacity check before acquiring a snapshot so saturated callers fail quickly.
        let now = self.now_ms();
        {
            let mut table = self.table.lock();
            table.evict_expired(now);
            if table.views.len() >= self.max_pins {
                return Err(MembusError::Busy {
                    retry_after_ms: 100,
                    reason: format!("retained read cut limit reached ({})", self.max_pins),
                });
            }
        }
        let (generation, snapshot) = self.acquire_snapshot(storage, group)?;
        self.retain_snapshot(group, generation, snapshot, ttl_ms)
    }

    /// The retained snapshot serving `position`.
    pub fn resolve(&self, position: &ShardPosition) -> Result<Arc<OwnedSnapshot>, MembusError> {
        if (position.pin & RETAINED_HANDLE_BIT) == 0 {
            return Err(MembusError::CutExpired(format!(
                "{} position {} (pin {}) is no longer retained",
                position.group, position.index, position.pin
            )));
        }
        let now = self.now_ms();
        let mut table = self.table.lock();
        if let Some(view) = table.views.get(&position.pin) {
            if view.expires_at_ms <= now {
                table.views.remove(&position.pin);
            } else if view.group == position.group
                && view.generation == position.generation
                && view.index == position.index
            {
                return Ok(Arc::clone(&view.snapshot));
            }
        }
        Err(MembusError::CutExpired(format!(
            "{} position {} (pin {}) is no longer retained",
            position.group, position.index, position.pin
        )))
    }

    pub fn release(&self, position: &ShardPosition) -> bool {
        if (position.pin & RETAINED_HANDLE_BIT) == 0 {
            return false;
        }
        let mut table = self.table.lock();
        let matches = table.views.get(&position.pin).is_some_and(|view| {
            view.group == position.group
                && view.generation == position.generation
                && view.index == position.index
        });
        matches && table.views.remove(&position.pin).is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::{RocksDbStorage, StorageConfig};
    use crate::types::{Ack, ExpectedVersion};
    use crate::NoopPublisher;

    #[test]
    fn pin_handles_are_53_bit_non_zero_and_release_checks_generation() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let storage = RocksDbStorage::open(
            dir.path(),
            StorageConfig::default(),
            Arc::new(NoopPublisher),
        )
        .expect("open");
        let pins = CutPins::default();
        let (pos, _) = pins.pin(&storage, GroupId(1), 10_000).expect("pin");
        assert_ne!(pos.pin, 0);
        assert!(pos.pin <= PIN_HANDLE_MASK);
        assert_ne!(pos.pin & RETAINED_HANDLE_BIT, 0);

        let wrong_gen = ShardPosition {
            generation: pos.generation.wrapping_add(1),
            ..pos
        };
        assert!(!pins.release(&wrong_gen));
        assert!(pins.resolve(&pos).is_ok());
        assert!(pins.release(&pos));
        assert_eq!(pins.active(), 0);
        assert_eq!(storage.active_snapshots(), 0);
    }

    #[test]
    fn shared_snapshot_deduplicates_concurrent_pins_at_same_seq_and_releases_on_drop() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let storage = RocksDbStorage::open(
            dir.path(),
            StorageConfig::default(),
            Arc::new(NoopPublisher),
        )
        .expect("open");
        storage
            .put("ns", b"k1", b"v1", Ack::Fast, ExpectedVersion::Any)
            .expect("put");
        let pins = CutPins::default();

        let mut positions = Vec::new();
        for _ in 0..512 {
            let (pos, _) = pins.pin(&storage, GroupId(0), 60_000).expect("pin");
            positions.push(pos);
        }
        assert_eq!(pins.active(), 512);
        // All 512 retained cuts at the exact same MVCC state share ONE RocksDB snapshot handle.
        assert_eq!(storage.active_snapshots(), 1);

        // Releasing one pin does not invalidate any sibling pin.
        assert!(pins.release(&positions[0]));
        assert!(pins.resolve(&positions[0]).is_err());
        assert!(pins.resolve(&positions[1]).is_ok());
        assert_eq!(storage.active_snapshots(), 1);

        // Releasing every remaining pin drops the shared Weak<OwnedSnapshot> immediately.
        for pos in &positions[1..] {
            assert!(pins.release(pos));
        }
        assert_eq!(pins.active(), 0);
        assert_eq!(storage.active_snapshots(), 0);
    }

    #[test]
    fn shared_snapshot_refreshes_immediately_after_commit() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let storage = RocksDbStorage::open(
            dir.path(),
            StorageConfig::default(),
            Arc::new(NoopPublisher),
        )
        .expect("open");
        storage
            .put("ns", b"k", b"v1", Ack::Fast, ExpectedVersion::Any)
            .expect("put v1");
        let pins = CutPins::default();

        let (pos1, _) = pins.pin(&storage, GroupId(0), 60_000).expect("pin 1");
        let snap1 = pins.resolve(&pos1).expect("resolve 1");
        assert_eq!(
            storage
                .get_in_snapshot(&snap1, "ns", b"k")
                .expect("get1")
                .map(|r| r.value),
            Some(b"v1".to_vec())
        );

        // A new write advances latest_seq and rocksdb_latest_sequence; the next pin MUST NOT
        // reuse snap1 and must observe v2.
        storage
            .put("ns", b"k", b"v2", Ack::Fast, ExpectedVersion::Any)
            .expect("put v2");
        let (pos2, _) = pins.pin(&storage, GroupId(0), 60_000).expect("pin 2");
        assert!(pos2.index > pos1.index);
        assert_eq!(storage.active_snapshots(), 2);
        let snap2 = pins.resolve(&pos2).expect("resolve 2");
        assert_eq!(
            storage
                .get_in_snapshot(&snap2, "ns", b"k")
                .expect("get2")
                .map(|r| r.value),
            Some(b"v2".to_vec())
        );
        // Pin 1 still reads v1 under MVCC isolation.
        assert_eq!(
            storage
                .get_in_snapshot(&snap1, "ns", b"k")
                .expect("get1 still v1")
                .map(|r| r.value),
            Some(b"v1".to_vec())
        );
        drop(snap1);
        drop(snap2);
        assert!(pins.release(&pos1));
        assert_eq!(storage.active_snapshots(), 1);
        assert!(pins.release(&pos2));
        assert_eq!(storage.active_snapshots(), 0);
    }

    #[test]
    fn ephemeral_handles_are_disjoint_from_retained_handles() {
        let pins = CutPins::default();
        let h = pins.ephemeral_handle();
        assert_ne!(h, 0);
        assert_eq!(h & RETAINED_HANDLE_BIT, 0);
        assert!(h <= PIN_HANDLE_MASK);
        let fake_pos = ShardPosition {
            group: GroupId(0),
            generation: 1,
            term: 0,
            index: 1,
            pin: h,
        };
        assert!(pins.resolve(&fake_pos).is_err());
        assert!(!pins.release(&fake_pos));
    }
}
