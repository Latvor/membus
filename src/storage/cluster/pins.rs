//! Retained MVCC views backing cut-bound cursors.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant;

use parking_lot::Mutex;
use ring::rand::{SecureRandom, SystemRandom};

use crate::storage::{OwnedSnapshot, StorageEngine};
use crate::types::{GroupId, MembusError, ShardPosition};

/// Default cap on simultaneously retained views.
pub const DEFAULT_MAX_CUT_PINS: usize = 64;

/// Default cap on a single view's retention.
pub const DEFAULT_MAX_CUT_TTL_MS: u64 = 300_000;

/// Random 53-bit handles: exact as JSON numbers in every client, never 0, not guessable.
const PIN_HANDLE_MASK: u64 = (1 << 53) - 1;

struct PinnedView {
    group: GroupId,
    generation: u64,
    index: u64,
    snapshot: Arc<OwnedSnapshot>,
    expires_at_ms: u64,
}

struct PinTable {
    views: HashMap<u64, PinnedView>,
}

/// Bounded table of retained snapshots keyed by pin handle. Each view is released explicitly or
/// when its deadline passes; a resolve after that returns [`MembusError::CutExpired`].
pub struct CutPins {
    origin: Instant,
    max_pins: usize,
    max_ttl_ms: u64,
    rng: SystemRandom,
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
            table: Mutex::new(PinTable {
                views: HashMap::new(),
            }),
        }
    }

    fn fresh_handle(&self, table: &PinTable) -> Result<u64, MembusError> {
        loop {
            let mut raw = [0u8; 8];
            self.rng
                .fill(&mut raw)
                .map_err(|_| MembusError::Io("failed to draw a cut pin handle".to_owned()))?;
            let pin = u64::from_le_bytes(raw) & PIN_HANDLE_MASK;
            if pin != 0 && !table.views.contains_key(&pin) {
                return Ok(pin);
            }
        }
    }

    /// Monotonic milliseconds since this table was created.
    pub fn now_ms(&self) -> u64 {
        u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    pub fn max_ttl_ms(&self) -> u64 {
        self.max_ttl_ms
    }

    pub fn active(&self) -> usize {
        self.table.lock().views.len()
    }

    /// Open and retain a snapshot of `storage` as a position of `group`.
    pub fn pin(
        &self,
        storage: &dyn StorageEngine,
        group: GroupId,
        ttl_ms: u64,
    ) -> Result<(ShardPosition, u64), MembusError> {
        let now = self.now_ms();
        let expires_at_ms = now.saturating_add(ttl_ms.clamp(1, self.max_ttl_ms));
        let mut table = self.table.lock();
        table.views.retain(|_, view| view.expires_at_ms > now);
        if table.views.len() >= self.max_pins {
            return Err(MembusError::Busy {
                retry_after_ms: 100,
                reason: format!("retained read cut limit reached ({})", self.max_pins),
            });
        }
        let snapshot = Arc::new(storage.open_snapshot()?);
        let pin = self.fresh_handle(&table)?;
        let position = ShardPosition {
            group,
            generation: storage.epoch(),
            term: 0,
            index: snapshot.snapshot_seq(),
            pin,
        };
        table.views.insert(
            pin,
            PinnedView {
                group,
                generation: position.generation,
                index: position.index,
                snapshot,
                expires_at_ms,
            },
        );
        Ok((position, expires_at_ms))
    }

    /// The retained snapshot serving `position`.
    pub fn resolve(&self, position: &ShardPosition) -> Result<Arc<OwnedSnapshot>, MembusError> {
        let now = self.now_ms();
        let mut table = self.table.lock();
        table.views.retain(|_, view| view.expires_at_ms > now);
        match table.views.get(&position.pin) {
            Some(view)
                if view.group == position.group
                    && view.generation == position.generation
                    && view.index == position.index =>
            {
                Ok(Arc::clone(&view.snapshot))
            }
            _ => Err(MembusError::CutExpired(format!(
                "{} position {} (pin {}) is no longer retained",
                position.group, position.index, position.pin
            ))),
        }
    }

    pub fn release(&self, position: &ShardPosition) -> bool {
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

        let wrong_gen = ShardPosition {
            generation: pos.generation.wrapping_add(1),
            ..pos
        };
        assert!(!pins.release(&wrong_gen));
        assert!(pins.resolve(&pos).is_ok());
        assert!(pins.release(&pos));
        assert_eq!(pins.active(), 0);
    }
}
