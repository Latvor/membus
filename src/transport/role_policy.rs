use std::sync::atomic::{AtomicU64, Ordering};

use parking_lot::{Condvar, Mutex};

use crate::storage::{MetaCasGuard, StorageEngine};
use crate::types::{ExpectedVersion, MembusError, SlotRole, SlotRoleState};

use super::ServerContext;

/// `CF_META` key persisting the resident's [`SlotRoleState`] (`role` + monotonic `role_epoch`).
pub const META_KEY_SLOT_ROLE: &[u8] = b"sys:slot_role";

const ROLE_EPOCH_MASK: u64 = (1u64 << 60) - 1;

fn pack_slot_role(state: SlotRoleState) -> u64 {
    ((u64::from(state.role.as_u8())) << 60) | (state.role_epoch & ROLE_EPOCH_MASK)
}

fn unpack_slot_role(packed: u64) -> SlotRoleState {
    let role_bits = (packed >> 60) as u8;
    let role = SlotRole::from_u8(role_bits).unwrap_or(SlotRole::Active);
    let role_epoch = packed & ROLE_EPOCH_MASK;
    SlotRoleState { role, role_epoch }
}

pub(super) struct RolePolicy {
    packed: AtomicU64,
    fence: RoleFence,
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

    fn drain(&self) -> TransitionPermit<'_> {
        let mut counts = self.counts.lock();
        self.changed.wait_while(&mut counts, |c| c.transitioning);
        counts.transitioning = true;
        self.changed.wait_while(&mut counts, |c| c.active != 0);
        TransitionPermit(self)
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
        Self {
            packed: AtomicU64::new(pack_slot_role(load_or_init_slot_role(
                storage,
                initial_role,
            ))),
            fence: RoleFence::default(),
        }
    }
}

impl ServerContext {
    pub fn slot_role_state(&self) -> SlotRoleState {
        unpack_slot_role(self.role_policy.packed.load(Ordering::Acquire))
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
        let _write_gate = self.role_policy.fence.drain();
        let prev_raw = self.storage.meta_get(META_KEY_SLOT_ROLE)?;
        let current = match &prev_raw {
            Some(bytes) => {
                let state = serde_json::from_slice::<SlotRoleState>(bytes).map_err(|err| {
                    MembusError::Corruption(format!("corrupt sys:slot_role metadata: {err}"))
                })?;
                if state.role_epoch == 0 || state.role_epoch > ROLE_EPOCH_MASK {
                    return Err(MembusError::Corruption(format!(
                        "corrupt sys:slot_role role_epoch {}",
                        state.role_epoch
                    )));
                }
                state
            }
            None => self.slot_role_state(),
        };
        if current.role != expected_role || current.role_epoch != expected_role_epoch {
            // Return `Conflict` (always HTTP 409) rather than `RoleFenced` (which maps `Draining` to 503).
            return Err(MembusError::Conflict {
                namespace: "_admin:slot_role".to_owned(),
                key: format!(
                    "expected={}:{},actual={}:{}",
                    expected_role.as_str(),
                    expected_role_epoch,
                    current.role.as_str(),
                    current.role_epoch
                )
                .into_bytes(),
                expected: ExpectedVersion::Version(expected_role_epoch),
                actual: Some(current.role_epoch),
            });
        }
        let next_epoch = current
            .role_epoch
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
        self.storage.meta_cas_batch(
            &[MetaCasGuard {
                key: META_KEY_SLOT_ROLE.to_vec(),
                expected: prev_raw,
            }],
            &[(META_KEY_SLOT_ROLE.to_vec(), encoded)],
            &[],
            true,
        )?;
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
            if req_epoch < state.role_epoch {
                return Err(MembusError::RoleFenced {
                    role: state.role,
                    role_epoch: state.role_epoch,
                    reason: format!(
                        "stale X-Membus-Role-Epoch {req_epoch} < current role_epoch {}",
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
            if req_epoch < state.role_epoch {
                return Err(MembusError::RoleFenced {
                    role: state.role,
                    role_epoch: state.role_epoch,
                    reason: format!(
                        "stale X-Membus-Role-Epoch {req_epoch} < current role_epoch {}",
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
            if req_epoch < state.role_epoch {
                return Err(MembusError::RoleFenced {
                    role: state.role,
                    role_epoch: state.role_epoch,
                    reason: format!(
                        "stale X-Membus-Role-Epoch {req_epoch} < current role_epoch {}",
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

fn load_or_init_slot_role(storage: &dyn StorageEngine, initial_role: SlotRole) -> SlotRoleState {
    let fail_closed = SlotRoleState {
        role: SlotRole::ReadOnly,
        role_epoch: 0,
    };
    match storage.meta_get(META_KEY_SLOT_ROLE) {
        Ok(Some(raw)) => match decode_persisted_slot_role(&raw) {
            Ok(state) => state,
            Err(err) => {
                eprintln!(
                    "ERROR: corrupt persisted sys:slot_role metadata ({err}); failing closed into read_only"
                );
                fail_closed
            }
        },
        Err(err) => {
            eprintln!(
                "ERROR: failed to read sys:slot_role metadata ({err}); failing closed into read_only"
            );
            fail_closed
        }
        Ok(None) => {
            let initial = SlotRoleState {
                role: initial_role,
                role_epoch: 1,
            };
            let Ok(encoded) = serde_json::to_vec(&initial) else {
                eprintln!("ERROR: failed to serialize initial sys:slot_role; failing closed into read_only");
                return fail_closed;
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
                Ok(()) => initial,
                Err(cas_err) => match storage.meta_get(META_KEY_SLOT_ROLE) {
                    Ok(Some(raw)) => match decode_persisted_slot_role(&raw) {
                        Ok(state) => state,
                        Err(err) => {
                            eprintln!(
                                "ERROR: corrupt sys:slot_role after concurrent init ({err}); failing closed into read_only"
                            );
                            fail_closed
                        }
                    },
                    Ok(None) => {
                        eprintln!(
                            "ERROR: failed to persist initial sys:slot_role ({cas_err}); failing closed into read_only"
                        );
                        fail_closed
                    }
                    Err(err) => {
                        eprintln!(
                            "ERROR: failed to re-read sys:slot_role ({err}); failing closed into read_only"
                        );
                        fail_closed
                    }
                },
            }
        }
    }
}
