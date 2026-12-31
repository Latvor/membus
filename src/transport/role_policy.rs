use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use parking_lot::{Condvar, Mutex};

use crate::storage::{MetaCasGuard, StorageEngine};
use crate::types::{ExpectedVersion, MembusError, SlotRole, SlotRoleState};

use super::ServerContext;

/// `CF_META` key persisting the resident's [`SlotRoleState`] (`role` + monotonic `role_epoch`).
pub const META_KEY_SLOT_ROLE: &[u8] = b"sys:slot_role";

/// Default server-side deadline budget for draining in-flight writes during a role transition.
pub const DEFAULT_ROLE_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

const ROLE_EPOCH_MASK: u64 = (1u64 << 60) - 1;

fn pack_slot_role(state: SlotRoleState) -> u64 {
    ((u64::from(state.role.as_u8())) << 60) | (state.role_epoch & ROLE_EPOCH_MASK)
}

fn unpack_slot_role(packed: u64) -> SlotRoleState {
    let role_bits = (packed >> 60) as u8;
    let role = SlotRole::from_u8(role_bits).unwrap_or(SlotRole::ReadOnly);
    let role_epoch = packed & ROLE_EPOCH_MASK;
    SlotRoleState { role, role_epoch }
}

pub(super) struct RolePolicy {
    packed: AtomicU64,
    fence: RoleFence,
    flag_ignored: bool,
}

/// Allowed server-side slot-role transition edges.
/// Same-role transitions remain permitted for monotonic epoch bumps.
const fn transition_allowed(from: SlotRole, to: SlotRole) -> bool {
    use SlotRole::*;
    (from as u8 == to as u8)
        || matches!(
            (from, to),
            (Active, Shadow)
                | (Active, ReadOnly)
                | (Active, Draining)
                | (Shadow, Active)
                | (Shadow, ReadOnly)
                | (ReadOnly, Active)
                | (ReadOnly, Shadow)
                | (ReadOnly, Draining)
                | (Draining, Shadow)
                | (Draining, ReadOnly)
        )
}

#[derive(Default)]
struct RoleFence {
    counts: Mutex<FenceCounts>,
    changed: Condvar,
}

#[derive(Default)]
struct FenceCounts {
    active: usize,
    transitioning: bool,
}

pub(crate) struct WritePermit<'a>(&'a RoleFence);
struct TransitionPermit<'a>(&'a RoleFence);

impl RoleFence {
    fn enter(&self) -> WritePermit<'_> {
        let mut counts = self.counts.lock();
        self.changed.wait_while(&mut counts, |c| c.transitioning);
        counts.active += 1;
        WritePermit(self)
    }

    fn drain_until(&self, deadline: Instant) -> Result<TransitionPermit<'_>, MembusError> {
        let mut counts = self.counts.lock();
        while counts.transitioning {
            if self.changed.wait_until(&mut counts, deadline).timed_out() && counts.transitioning {
                return Err(MembusError::Busy {
                    retry_after_ms: 50,
                    reason: "timed out waiting for another slot role transition to finish"
                        .to_owned(),
                });
            }
        }
        counts.transitioning = true;
        while counts.active != 0 {
            if self.changed.wait_until(&mut counts, deadline).timed_out() && counts.active != 0 {
                counts.transitioning = false;
                self.changed.notify_all();
                return Err(MembusError::Busy {
                    retry_after_ms: 50,
                    reason: format!(
                        "timed out waiting for {} in-flight write(s) to drain before slot role transition",
                        counts.active
                    ),
                });
            }
        }
        Ok(TransitionPermit(self))
    }
}

impl Drop for WritePermit<'_> {
    fn drop(&mut self) {
        let mut counts = self.0.counts.lock();
        counts.active -= 1;
        if counts.active == 0 && counts.transitioning {
            self.0.changed.notify_all();
        }
    }
}

impl Drop for TransitionPermit<'_> {
    fn drop(&mut self) {
        self.0.counts.lock().transitioning = false;
        self.0.changed.notify_all();
    }
}

impl RolePolicy {
    pub(super) fn new(storage: &dyn StorageEngine, initial_role: SlotRole) -> Self {
        let (state, flag_ignored) = load_or_init_slot_role(storage, initial_role);
        Self {
            packed: AtomicU64::new(pack_slot_role(state)),
            fence: RoleFence::default(),
            flag_ignored,
        }
    }
}

impl ServerContext {
    pub fn slot_role_state(&self) -> SlotRoleState {
        unpack_slot_role(self.role_policy.packed.load(Ordering::Acquire))
    }

    pub fn slot_role_flag_ignored(&self) -> bool {
        self.role_policy.flag_ignored
    }

    /// CAS-transition the resident's [`SlotRole`], monotonically incrementing `role_epoch`
    /// and persisting atomically to `CF_META` (`sys:slot_role`).
    ///
    /// Closes write admission and waits for all in-flight mutations to complete
    /// before the transition commits and returns, preventing post-fence writes.
    pub fn transition_slot_role(
        &self,
        expected_role: SlotRole,
        expected_role_epoch: u64,
        new_role: SlotRole,
    ) -> Result<SlotRoleState, MembusError> {
        self.transition_slot_role_until(
            expected_role,
            expected_role_epoch,
            new_role,
            Instant::now() + DEFAULT_ROLE_DRAIN_TIMEOUT,
        )
    }

    /// Bounded CAS-transition of the resident's [`SlotRole`] with an explicit drain `deadline`.
    ///
    /// Either drains in-flight writes before `deadline` and commits atomically to `CF_META`, or
    /// aborts without committing, restores write admission, and returns [`MembusError::Busy`].
    /// Health-advertised state is authoritative for CAS comparison: when memory holds the
    /// fail-closed startup sentinel (`role_epoch == 0`), `expected` is compared against the
    /// sentinel while guarding the CAS on raw disk bytes and advancing `role_epoch` monotonically
    /// past any valid persisted epoch.
    pub fn transition_slot_role_until(
        &self,
        expected_role: SlotRole,
        expected_role_epoch: u64,
        new_role: SlotRole,
        deadline: Instant,
    ) -> Result<SlotRoleState, MembusError> {
        let _write_gate = self.role_policy.fence.drain_until(deadline)?;
        let prev_raw = self.storage.meta_get(META_KEY_SLOT_ROLE)?;
        let disk_state = match &prev_raw {
            Some(bytes) => Some(decode_persisted_slot_role(bytes).map_err(|err| {
                MembusError::Corruption(format!("corrupt sys:slot_role metadata: {err}"))
            })?),
            None => None,
        };
        let mem_state = self.slot_role_state();
        let (comparable, epoch_base) = if mem_state.role_epoch == 0 {
            // Fail-closed sentinel: compare expected against the health-advertised sentinel,
            // guard CAS on raw disk bytes, and advance monotonically past any valid disk epoch.
            let base = disk_state.map_or(0, |d| d.role_epoch);
            (mem_state, base)
        } else {
            let current = match disk_state {
                Some(disk) => {
                    if disk != mem_state {
                        self.role_policy
                            .packed
                            .store(pack_slot_role(disk), Ordering::Release);
                    }
                    disk
                }
                None => mem_state,
            };
            (current, current.role_epoch)
        };
        if comparable.role != expected_role || comparable.role_epoch != expected_role_epoch {
            // Return `Conflict` (always HTTP 409) rather than `RoleFenced` (which maps `Draining` to 503).
            return Err(MembusError::Conflict {
                namespace: "_admin:slot_role".to_owned(),
                key: format!(
                    "expected={}:{},actual={}:{}",
                    expected_role.as_str(),
                    expected_role_epoch,
                    comparable.role.as_str(),
                    comparable.role_epoch
                )
                .into_bytes(),
                expected: ExpectedVersion::Version(expected_role_epoch),
                actual: Some(comparable.role_epoch),
            });
        }
        if !transition_allowed(comparable.role, new_role) {
            return Err(MembusError::Conflict {
                namespace: "_sys:slot_role".to_owned(),
                key: format!(
                    "illegal_role_transition:{}:{}",
                    comparable.role.as_str(),
                    new_role.as_str()
                )
                .into_bytes(),
                expected: ExpectedVersion::Version(expected_role_epoch),
                actual: Some(comparable.role_epoch),
            });
        }
        let next_epoch = epoch_base
            .checked_add(1)
            .ok_or_else(|| MembusError::Storage("role_epoch overflow".to_owned()))?;
        if next_epoch > ROLE_EPOCH_MASK {
            return Err(MembusError::Storage(
                "role_epoch exceeds maximum".to_owned(),
            ));
        }
        let next = SlotRoleState {
            role: new_role,
            role_epoch: next_epoch,
        };
        let encoded = serde_json::to_vec(&next)
            .map_err(|err| MembusError::Storage(format!("encode sys:slot_role failed: {err}")))?;
        if let Err(err) = self.storage.meta_cas_batch(
            &[MetaCasGuard {
                key: META_KEY_SLOT_ROLE.to_vec(),
                expected: prev_raw,
            }],
            &[(META_KEY_SLOT_ROLE.to_vec(), encoded)],
            &[],
            true,
        ) {
            if let Ok(Some(re_read)) = self.storage.meta_get(META_KEY_SLOT_ROLE) {
                if decode_persisted_slot_role(&re_read).ok() == Some(next) {
                    self.role_policy
                        .packed
                        .store(pack_slot_role(next), Ordering::Release);
                    return Ok(next);
                }
            }
            return Err(err);
        }
        self.role_policy
            .packed
            .store(pack_slot_role(next), Ordering::Release);
        Ok(next)
    }

    /// Enforce slot-role write fencing for normal client data-plane mutations.
    pub fn check_client_write_allowed(
        &self,
        supplied_role_epoch: Option<u64>,
    ) -> Result<SlotRoleState, MembusError> {
        let state = self.slot_role_state();
        if state.role != SlotRole::Active {
            return Err(MembusError::RoleFenced {
                role: state.role,
                role_epoch: state.role_epoch,
                reason: format!(
                    "client writes are rejected while slot role is '{}'",
                    state.role.as_str()
                ),
            });
        }
        if let Some(req_epoch) = supplied_role_epoch {
            if req_epoch != state.role_epoch {
                let kind = if req_epoch < state.role_epoch {
                    "stale"
                } else {
                    "mismatched future"
                };
                return Err(MembusError::RoleFenced {
                    role: state.role,
                    role_epoch: state.role_epoch,
                    reason: format!(
                        "{kind} X-Membus-Role-Epoch {req_epoch} != current role_epoch {}",
                        state.role_epoch
                    ),
                });
            }
        }
        Ok(state)
    }

    /// Admit a client write under the current role until its storage commit completes.
    pub(crate) fn acquire_client_write_fence(
        &self,
        supplied_role_epoch: Option<u64>,
    ) -> Result<WritePermit<'_>, MembusError> {
        let guard = self.role_policy.fence.enter();
        self.check_client_write_allowed(supplied_role_epoch)?;
        Ok(guard)
    }

    /// Enforce slot-role fencing for authenticated replicated delta application.
    pub fn check_replicated_apply_allowed(
        &self,
        supplied_role_epoch: Option<u64>,
    ) -> Result<SlotRoleState, MembusError> {
        let state = self.slot_role_state();
        if !matches!(state.role, SlotRole::Active | SlotRole::Shadow) {
            return Err(MembusError::RoleFenced {
                role: state.role,
                role_epoch: state.role_epoch,
                reason: format!(
                    "replicated apply is rejected while slot role is '{}'",
                    state.role.as_str()
                ),
            });
        }
        if let Some(req_epoch) = supplied_role_epoch {
            if req_epoch != state.role_epoch {
                let kind = if req_epoch < state.role_epoch {
                    "stale"
                } else {
                    "mismatched future"
                };
                return Err(MembusError::RoleFenced {
                    role: state.role,
                    role_epoch: state.role_epoch,
                    reason: format!(
                        "{kind} X-Membus-Role-Epoch {req_epoch} != current role_epoch {}",
                        state.role_epoch
                    ),
                });
            }
        }
        Ok(state)
    }

    /// Admit replicated apply under the current role until its commit completes.
    pub(crate) fn acquire_replicated_apply_fence(
        &self,
        supplied_role_epoch: Option<u64>,
    ) -> Result<WritePermit<'_>, MembusError> {
        let guard = self.role_policy.fence.enter();
        self.check_replicated_apply_allowed(supplied_role_epoch)?;
        Ok(guard)
    }

    /// Enforce slot-role fencing for catalog registration and migration metadata writes.
    /// Permits `Active` and `Shadow`; rejects `ReadOnly` (409), `Draining` (503), and stale epochs.
    pub fn check_catalog_write_allowed(
        &self,
        supplied_role_epoch: Option<u64>,
    ) -> Result<SlotRoleState, MembusError> {
        let state = self.slot_role_state();
        if !matches!(state.role, SlotRole::Active | SlotRole::Shadow) {
            return Err(MembusError::RoleFenced {
                role: state.role,
                role_epoch: state.role_epoch,
                reason: format!(
                    "catalog writes are rejected while slot role is '{}'",
                    state.role.as_str()
                ),
            });
        }
        if let Some(req_epoch) = supplied_role_epoch {
            if req_epoch != state.role_epoch {
                let kind = if req_epoch < state.role_epoch {
                    "stale"
                } else {
                    "mismatched future"
                };
                return Err(MembusError::RoleFenced {
                    role: state.role,
                    role_epoch: state.role_epoch,
                    reason: format!(
                        "{kind} X-Membus-Role-Epoch {req_epoch} != current role_epoch {}",
                        state.role_epoch
                    ),
                });
            }
        }
        Ok(state)
    }

    /// Admit a catalog write under the current role until its commit completes.
    pub(crate) fn acquire_catalog_write_fence(
        &self,
        supplied_role_epoch: Option<u64>,
    ) -> Result<WritePermit<'_>, MembusError> {
        let guard = self.role_policy.fence.enter();
        self.check_catalog_write_allowed(supplied_role_epoch)?;
        Ok(guard)
    }
}

fn decode_persisted_slot_role(raw: &[u8]) -> Result<SlotRoleState, String> {
    let state = serde_json::from_slice::<SlotRoleState>(raw).map_err(|err| err.to_string())?;
    if state.role_epoch == 0 || state.role_epoch > ROLE_EPOCH_MASK {
        return Err(format!(
            "persisted role_epoch {} out of valid range 1..={ROLE_EPOCH_MASK}",
            state.role_epoch
        ));
    }
    Ok(state)
}

fn load_or_init_slot_role(
    storage: &dyn StorageEngine,
    initial_role: SlotRole,
) -> (SlotRoleState, bool) {
    let fail_closed = SlotRoleState {
        role: SlotRole::ReadOnly,
        role_epoch: 0,
    };
    match storage.meta_get(META_KEY_SLOT_ROLE) {
        Ok(Some(raw)) => match decode_persisted_slot_role(&raw) {
            Ok(state) => {
                let flag_ignored = state.role != initial_role;
                if flag_ignored {
                    eprintln!(
                        "WARN: --slot-role '{}' ignored on initialized data dir; persisted sys:slot_role is '{}' (role_epoch={})",
                        initial_role.as_str(),
                        state.role.as_str(),
                        state.role_epoch
                    );
                }
                (state, flag_ignored)
            }
            Err(err) => {
                eprintln!(
                    "ERROR: corrupt persisted sys:slot_role metadata ({err}); failing closed into read_only"
                );
                (fail_closed, false)
            }
        },
        Err(err) => {
            eprintln!(
                "ERROR: failed to read sys:slot_role metadata ({err}); failing closed into read_only"
            );
            (fail_closed, false)
        }
        Ok(None) => {
            let initial = SlotRoleState {
                role: initial_role,
                role_epoch: 1,
            };
            let Ok(encoded) = serde_json::to_vec(&initial) else {
                eprintln!("ERROR: failed to serialize initial sys:slot_role; failing closed into read_only");
                return (fail_closed, false);
            };
            match storage.meta_cas_batch(
                &[MetaCasGuard {
                    key: META_KEY_SLOT_ROLE.to_vec(),
                    expected: None,
                }],
                &[(META_KEY_SLOT_ROLE.to_vec(), encoded)],
                &[],
                true,
            ) {
                Ok(()) => (initial, false),
                Err(cas_err) => match storage.meta_get(META_KEY_SLOT_ROLE) {
                    Ok(Some(raw)) => match decode_persisted_slot_role(&raw) {
                        Ok(state) => (state, state.role != initial_role),
                        Err(err) => {
                            eprintln!(
                                "ERROR: corrupt sys:slot_role after concurrent init ({err}); failing closed into read_only"
                            );
                            (fail_closed, false)
                        }
                    },
                    Ok(None) => {
                        eprintln!(
                            "ERROR: failed to persist initial sys:slot_role ({cas_err}); failing closed into read_only"
                        );
                        (fail_closed, false)
                    }
                    Err(err) => {
                        eprintln!(
                            "ERROR: failed to re-read sys:slot_role ({err}); failing closed into read_only"
                        );
                        (fail_closed, false)
                    }
                },
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn unpack_slot_role_fails_closed_to_read_only_on_unknown_bits() {
        let packed = (0xFu64 << 60) | 7u64;
        let state = super::unpack_slot_role(packed);
        assert_eq!(state.role, crate::types::SlotRole::ReadOnly);
        assert_eq!(state.role_epoch, 7);
    }

    use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
    use std::sync::Arc;
    use std::thread;

    use super::*;
    use crate::signals::{SignalBroker, SignalConfig, SignalRing};
    use crate::storage::{NoopPublisher, RocksDbStorage, StorageConfig};
    use crate::transport::ServerConfig;

    fn make_ctx(storage: Arc<dyn StorageEngine>, initial_role: SlotRole) -> Arc<ServerContext> {
        let cfg = SignalConfig::default();
        let ring = Arc::new(SignalRing::new(cfg));
        let broker = Arc::new(SignalBroker::new(Arc::clone(&storage), ring, cfg));
        let server_cfg = ServerConfig {
            initial_slot_role: initial_role,
            ..ServerConfig::default()
        };
        Arc::new(ServerContext::new(storage, broker, server_cfg))
    }

    #[test]
    fn drain_until_aborts_on_deadline_and_restores_admission() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Arc::new(
            RocksDbStorage::open(
                dir.path(),
                StorageConfig::default(),
                Arc::new(NoopPublisher),
            )
            .unwrap(),
        );
        let ctx = make_ctx(storage as Arc<dyn StorageEngine>, SlotRole::Active);

        // Hold an in-flight write permit while requesting a bounded transition.
        let permit = ctx.acquire_client_write_fence(Some(1)).unwrap();
        let err = ctx
            .transition_slot_role_until(
                SlotRole::Active,
                1,
                SlotRole::Draining,
                Instant::now() + Duration::from_millis(30),
            )
            .unwrap_err();
        assert!(matches!(err, MembusError::Busy { .. }), "{err:?}");
        // Must NOT have committed late; role remains Active:1 and new writes are admitted.
        assert_eq!(
            ctx.slot_role_state(),
            SlotRoleState {
                role: SlotRole::Active,
                role_epoch: 1,
            }
        );
        drop(permit);

        // Admission and subsequent transitions recover cleanly after aborted drain.
        let _w = ctx.acquire_client_write_fence(Some(1)).unwrap();
        drop(_w);
        let next = ctx
            .transition_slot_role_until(
                SlotRole::Active,
                1,
                SlotRole::Draining,
                Instant::now() + Duration::from_secs(1),
            )
            .unwrap();
        assert_eq!(
            next,
            SlotRoleState {
                role: SlotRole::Draining,
                role_epoch: 2,
            }
        );
    }

    #[test]
    fn sentinel_state_accepts_expected_read_only_zero_and_advances_monotonically() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Arc::new(
            RocksDbStorage::open(
                dir.path(),
                StorageConfig::default(),
                Arc::new(NoopPublisher),
            )
            .unwrap(),
        );
        let disk_state = SlotRoleState {
            role: SlotRole::Active,
            role_epoch: 7,
        };
        storage
            .meta_put(
                META_KEY_SLOT_ROLE,
                &serde_json::to_vec(&disk_state).unwrap(),
                true,
            )
            .unwrap();
        let ctx = make_ctx(storage as Arc<dyn StorageEngine>, SlotRole::Active);
        // Simulate startup fail-closed sentinel divergence in memory while disk holds epoch 7.
        ctx.role_policy.packed.store(
            pack_slot_role(SlotRoleState {
                role: SlotRole::ReadOnly,
                role_epoch: 0,
            }),
            AtomicOrdering::Release,
        );
        assert_eq!(
            ctx.slot_role_state(),
            SlotRoleState {
                role: SlotRole::ReadOnly,
                role_epoch: 0,
            }
        );

        let next = ctx
            .transition_slot_role(SlotRole::ReadOnly, 0, SlotRole::Active)
            .unwrap();
        assert_eq!(
            next,
            SlotRoleState {
                role: SlotRole::Active,
                role_epoch: 8,
            }
        );
        assert_eq!(ctx.slot_role_state(), next);
    }

    #[test]
    fn non_sentinel_disk_divergence_adopts_disk_before_comparing() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Arc::new(
            RocksDbStorage::open(
                dir.path(),
                StorageConfig::default(),
                Arc::new(NoopPublisher),
            )
            .unwrap(),
        );
        let ctx = make_ctx(
            Arc::clone(&storage) as Arc<dyn StorageEngine>,
            SlotRole::Active,
        );
        let disk_state = SlotRoleState {
            role: SlotRole::Shadow,
            role_epoch: 5,
        };
        storage
            .meta_put(
                META_KEY_SLOT_ROLE,
                &serde_json::to_vec(&disk_state).unwrap(),
                true,
            )
            .unwrap();

        // Stale memory expectation fails with Conflict AND updates packed to match disk.
        let err = ctx
            .transition_slot_role(SlotRole::Active, 1, SlotRole::Draining)
            .unwrap_err();
        assert!(
            matches!(
                err,
                MembusError::Conflict {
                    actual: Some(5),
                    ..
                }
            ),
            "{err:?}"
        );
        assert_eq!(ctx.slot_role_state(), disk_state);
    }

    #[test]
    fn corrupt_disk_metadata_still_returns_corruption() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Arc::new(
            RocksDbStorage::open(
                dir.path(),
                StorageConfig::default(),
                Arc::new(NoopPublisher),
            )
            .unwrap(),
        );
        let ctx = make_ctx(
            Arc::clone(&storage) as Arc<dyn StorageEngine>,
            SlotRole::Active,
        );
        storage
            .meta_put(META_KEY_SLOT_ROLE, b"not-valid-json", true)
            .unwrap();
        let err = ctx
            .transition_slot_role(SlotRole::Active, 1, SlotRole::ReadOnly)
            .unwrap_err();
        assert!(matches!(err, MembusError::Corruption(_)), "{err:?}");
    }

    #[test]
    fn concurrent_transition_times_out_cleanly_while_first_transition_drains() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Arc::new(
            RocksDbStorage::open(
                dir.path(),
                StorageConfig::default(),
                Arc::new(NoopPublisher),
            )
            .unwrap(),
        );
        let ctx = make_ctx(storage as Arc<dyn StorageEngine>, SlotRole::Active);
        let permit = ctx.acquire_client_write_fence(Some(1)).unwrap();
        let started = Arc::new(AtomicBool::new(false));
        let t1 = {
            let ctx = Arc::clone(&ctx);
            let started = Arc::clone(&started);
            thread::spawn(move || {
                started.store(true, AtomicOrdering::Release);
                ctx.transition_slot_role_until(
                    SlotRole::Active,
                    1,
                    SlotRole::Draining,
                    Instant::now() + Duration::from_millis(200),
                )
            })
        };
        while !started.load(AtomicOrdering::Acquire) {
            thread::yield_now();
        }
        thread::sleep(Duration::from_millis(20));
        let err = ctx
            .transition_slot_role_until(
                SlotRole::Active,
                1,
                SlotRole::ReadOnly,
                Instant::now() + Duration::from_millis(20),
            )
            .unwrap_err();
        assert!(matches!(err, MembusError::Busy { .. }), "{err:?}");
        drop(permit);
        let res = t1.join().unwrap().unwrap();
        assert_eq!(res.role, SlotRole::Draining);
        assert_eq!(res.role_epoch, 2);
    }
}
