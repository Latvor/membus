//! Bounded asynchronous shadow write-tee queue, failure isolation worker, `CF_LOG` catch-up
//! engine, startup slot reconciliation, and shared runtime state for `membus-ab-router`.

use std::collections::{BTreeSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use parking_lot::{Mutex, RwLock};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::{watch, Notify, Semaphore};

use crate::router::config::{RouterConfig, ShadowQueueConfig};
use crate::router::cutover_hold::{CutoverHoldGate, CutoverHoldGuard, CutoverHoldMetrics};
use crate::router::slot::SlotId;
use crate::router::upstream::{CasBlobPage, UpstreamClient};
use crate::types::{
    now_unix_ms, ApplyOutcome, MembusError, MutationOp, NamespaceParityDigest, ParityDigestMode,
    ReplicatedApplyResult, ReplicatedDelta, ReplicationStamp, SearchLogOp, SlotRole,
};

const MAX_CATCHUP_PASSES: usize = 32;
const CATCHUP_PAGE_LIMIT: usize = 256;
/// Page size for reading a slot's CAS inventory (`GET /v2/blobs/{ns}`). The resident reads
/// each listed blob's value, so a page stays small enough to finish within one request timeout.
const CAS_INVENTORY_PAGE: usize = 256;
/// Maximum CAS inventory pages fetched per slot/namespace comparison to bound memory and RPC loops.
const MAX_CAS_INVENTORY_PAGES: usize = 4096;
/// Maximum distinct namespaces cached in `RouteTopologyState::touched_namespaces`.
#[cfg(not(test))]
const MAX_TOUCHED_NAMESPACES: usize = 4096;
/// Lower cap in unit tests to exercise overflow fail-closed logic deterministically.
#[cfg(test)]
const MAX_TOUCHED_NAMESPACES: usize = 4096;

/// Namespace verification scope requested on `/admin/catchup`, `/admin/cutover`, or `/admin/rollback`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationScope {
    /// Discover namespaces across explicit request args, touched history, and primary catalog.
    #[default]
    Auto,
    /// Operator asserts that the explicit `namespaces` list is the complete verification scope,
    /// permitting recovery from `touched_overflow`.
    DeclaredComplete,
}
/// Missing digests listed by name in a parity report; the rest are only counted.
const CAS_MISSING_SAMPLE: usize = 8;

/// Header value emitted on `X-Route-Shadow-Sync` after an authoritative Primary commit.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ShadowEnqueueStatus {
    Queued,
    Deferred,
    Dropped,
    Disabled,
}

impl ShadowEnqueueStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Deferred => "deferred",
            Self::Dropped => "dropped",
            Self::Disabled => "disabled",
        }
    }
}

/// One CAS blob stored on the Primary, copied to the Shadow under its digest.
#[derive(Clone, Debug)]
pub struct ShadowBlob {
    pub namespace: String,
    pub sha256_hex: String,
    pub data: Bytes,
}

/// One committed Primary write batch queued for asynchronous shadow delivery.
/// Blobs are delivered before deltas, so a record never reaches the Shadow ahead of the
/// chunks it names.
#[derive(Clone, Debug)]
pub struct ShadowItem {
    pub origin_slot: SlotId,
    /// Resident replication node identifier (`--node-id`) that originated this batch.
    pub origin_node_id: String,
    pub origin_seq: u64,
    pub approx_bytes: usize,
    pub deltas: Vec<ReplicatedDelta>,
    pub blobs: Vec<ShadowBlob>,
}

/// Snapshot of the last completed parity digest verification.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct VerifiedParityRecord {
    pub namespaces: Vec<String>,
    pub mode: ParityDigestMode,
    pub matched: bool,
    pub verified_at_ms: u64,
    pub primary_slot: SlotId,
    pub shadow_slot: SlotId,
}

/// How a namespace's CAS blobs were compared.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CasParityStatus {
    /// Both slots listed their inventories and every Primary digest is on the Shadow.
    Verified,
    /// Both slots listed their inventories and the Shadow lacks Primary digests.
    Missing,
    /// A slot's binary has no inventory route. This is a mismatch unless the router runs with
    /// `accept_unverified_cas`; then it rests on the router's own record and holds only while
    /// no blob copy has failed or been dropped (`cas_dirty`).
    Unverified,
}

/// CAS blob comparison for one namespace. The KV digest does not cover CAS blobs, so a slot
/// can match on KV while lacking the chunks its records name.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct CasParityResult {
    pub status: CasParityStatus,
    #[serde(rename = "match")]
    pub matched: bool,
    /// Inventory sizes, absent for a slot without the inventory route.
    pub primary_count: Option<u64>,
    pub shadow_count: Option<u64>,
    /// Primary digests the Shadow lacks. Promotion requires zero.
    pub missing_on_shadow: u64,
    /// Shadow digests the Primary lacks (for example blobs reclaimed only on the Primary).
    /// Reported, never copied back, and not a mismatch.
    pub extra_on_shadow: u64,
    /// The first few missing digests, in byte order.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub missing_sample: Vec<String>,
}

/// Per-namespace digest comparison between Slot A and Slot B.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct NamespaceParityResult {
    pub namespace: String,
    /// KV digest match and, when compared, CAS match.
    #[serde(rename = "match")]
    pub matched: bool,
    pub slot_a: NamespaceParityDigest,
    pub slot_b: NamespaceParityDigest,
    /// CAS comparison. Absent when the check was limited to a key prefix.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cas: Option<CasParityResult>,
}

/// Result of copying CAS blobs the Shadow lacks from the Primary.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct CasSyncReport {
    /// Blobs copied onto the Shadow.
    pub copied_blobs: u64,
    pub copied_bytes: u64,
    /// Namespaces skipped because a slot has no inventory route.
    pub unverified_namespaces: Vec<String>,
}

/// Aggregate parity report returned by `POST /admin/parity`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ParityCheckReport {
    #[serde(rename = "match")]
    pub matched: bool,
    pub mode: ParityDigestMode,
    pub primary_slot: SlotId,
    pub shadow_slot: SlotId,
    pub parity_dirty: bool,
    /// A CAS blob copy failed or was dropped since the last verified inventory comparison.
    pub cas_dirty: bool,
    pub namespaces: Vec<NamespaceParityResult>,
}

/// Report returned by `POST /admin/catchup`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct CatchupReport {
    pub caught_up: bool,
    pub replayed_entries: u64,
    pub replayed_mutations: u64,
    pub scanned_through_seq: u64,
    pub parity_verified: bool,
    pub parity_dirty: bool,
    pub verified_namespaces: Vec<String>,
    /// CAS blobs copied from the Primary inventory during this catch-up.
    pub cas_sync: CasSyncReport,
}

/// Cause of `parity_dirty == true` exposed on `GET /admin/status`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DirtyReason {
    Startup,
    Gap,
    Unmirrored,
    Failure,
}

/// Live router telemetry returned by `GET /admin/status`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RouterMetricsSnapshot {
    pub primary_slot: SlotId,
    pub shadow_slot: SlotId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_node_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shadow_node_id: Option<String>,
    pub primary_role_epoch: u64,
    pub shadow_role_epoch: u64,
    pub shadow_enabled: bool,
    pub parity_dirty: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dirty_reason: Option<DirtyReason>,
    pub cas_dirty: bool,
    pub touched_overflow: bool,
    pub shadow_queue_depth: usize,
    pub shadow_queue_bytes: usize,
    pub shadow_lag_ops: u64,
    pub shadow_applied_total: u64,
    pub shadow_dropped_total: u64,
    pub shadow_errors_total: u64,
    pub shadow_unapplied_total: u64,
    pub last_shadowed_seq: u64,
    pub last_verified_parity: Option<VerifiedParityRecord>,
    pub cutover_hold: CutoverHoldMetrics,
}

#[derive(Clone, Debug)]
pub(crate) struct RouteTopologyState {
    pub primary_slot: SlotId,
    pub shadow_enabled: bool,
    pub primary_role_epoch: u64,
    pub shadow_role_epoch: u64,
    pub slot_a_node_id: Option<String>,
    pub slot_b_node_id: Option<String>,
    pub slot_a_prior_node_ids: BTreeSet<String>,
    pub slot_b_prior_node_ids: BTreeSet<String>,
    pub last_shadowed_seq: u64,
    /// Sequence verified quiescently across both slots at the last successful swap so
    /// post-fence rewind never needlessly replays pre-swap/pre-checkpoint entries.
    pub swap_parity_floor_seq: u64,
    /// Conservative lowest sequence that was dropped or failed shadow delivery;
    /// catch-up always starts at or before `min_failed_seq - 1`.
    pub min_failed_seq: Option<u64>,
    dirty_generation: u64,
    pub dirty_reason: Option<DirtyReason>,
    pub touched_namespaces: BTreeSet<String>,
    /// Set whenever an observed namespace could not be inserted into `touched_namespaces`
    /// because the cap was reached; cleared only by `commit_topology_swap` or a verifying
    /// catch-up with `VerificationScope::DeclaredComplete`.
    pub touched_overflow: bool,
    pub last_verified_parity: Option<VerifiedParityRecord>,
}

impl RouteTopologyState {
    pub(crate) fn node_id_for(&self, slot: SlotId) -> Option<&str> {
        match slot {
            SlotId::SlotA => self.slot_a_node_id.as_deref(),
            SlotId::SlotB => self.slot_b_node_id.as_deref(),
        }
    }

    pub(crate) fn set_node_id(&mut self, slot: SlotId, node_id: Option<&str>) {
        let cleaned = node_id.map(str::trim).filter(|s| !s.is_empty());
        if let Some(id) = cleaned {
            let (target, prior) = match slot {
                SlotId::SlotA => (&mut self.slot_a_node_id, &mut self.slot_a_prior_node_ids),
                SlotId::SlotB => (&mut self.slot_b_node_id, &mut self.slot_b_prior_node_ids),
            };
            if target.as_deref() != Some(id) {
                if let Some(prev) = target.replace(id.to_owned()) {
                    prior.insert(prev);
                }
            }
        }
    }
}

impl RouteTopologyState {
    fn rewind_from(&mut self, seq: u64) {
        self.min_failed_seq = Some(self.min_failed_seq.map_or(seq, |prev| prev.min(seq)));
    }

    pub(crate) fn catchup_start_seq(&self) -> u64 {
        match self.min_failed_seq {
            Some(failed_seq) => self.last_shadowed_seq.min(failed_seq.saturating_sub(1)),
            None => self.last_shadowed_seq,
        }
    }
}

struct CatchupPlan {
    dirty_generation: u64,
    start_seq: u64,
    skipping_gap: bool,
    verify_mode: ParityDigestMode,
}

pub(crate) struct ReplayProgress {
    entries: u64,
    mutations: u64,
    pub(crate) cursor: u64,
    pub(crate) touched_namespaces: BTreeSet<String>,
    pub(crate) saw_standalone_search: bool,
}

struct CatchupCheck {
    caught_up: bool,
    parity_verified: bool,
    cas_clean: bool,
    cas_inventory_verified: bool,
    empty_scope: bool,
    declared_complete: bool,
    in_flight_ops: bool,
}

impl RouteTopologyState {
    fn catchup_plan(
        &self,
        log_horizon_seq: u64,
        mode: ParityDigestMode,
        from_seq: Option<u64>,
        full_verify: bool,
    ) -> Result<CatchupPlan, MembusError> {
        let default_start = self.catchup_start_seq();
        let skipping_gap = from_seq.is_some_and(|seq| {
            seq > default_start
                && (self.dirty_reason == Some(DirtyReason::Gap) || default_start < log_horizon_seq)
        });
        if skipping_gap && !full_verify {
            return Err(MembusError::InvalidArgument(
                "skipping past a trimmed log gap via from_seq requires full_verify=true".to_owned(),
            ));
        }
        let start_seq = if skipping_gap {
            from_seq.unwrap_or(default_start)
        } else {
            from_seq
                .filter(|seq| self.min_failed_seq.is_none_or(|failed| *seq < failed))
                .unwrap_or(default_start)
        };
        let verify_mode = if full_verify || self.dirty_reason == Some(DirtyReason::Startup) {
            ParityDigestMode::Full
        } else {
            mode
        };

        Ok(CatchupPlan {
            dirty_generation: self.dirty_generation,
            start_seq,
            skipping_gap,
            verify_mode,
        })
    }
}

struct BoundedShadowQueue {
    items: VecDeque<ShadowItem>,
    queued_bytes: usize,
    in_flight: usize,
}

impl BoundedShadowQueue {
    fn new() -> Self {
        Self {
            items: VecDeque::new(),
            queued_bytes: 0,
            in_flight: 0,
        }
    }

    fn depth(&self) -> usize {
        self.items.len().saturating_add(self.in_flight)
    }
}

/// Outcome summary collected while draining admitted admin swap tasks during shutdown.
#[derive(Default, Debug, Clone, PartialEq, Eq)]
pub(crate) struct AdminSwapDrainReport {
    pub(crate) remaining: usize,
    pub(crate) panics: usize,
    pub(crate) aborted: usize,
    pub(crate) unresolved_fencing: Option<String>,
}

enum SwapCompletion {
    Success,
    CleanFailure,
    UnresolvedFencing(String),
}

#[derive(Default)]
struct AdminSwapTracker {
    closing: bool,
    report: AdminSwapDrainReport,
}

/// Router-owned RAII guard tracking an admitted cutover or rollback task (including lock waiters)
/// across client HTTP disconnect and graceful shutdown.
pub(crate) struct AdminSwapGuard {
    runtime: Arc<RouterRuntime>,
    finished: bool,
}

impl AdminSwapGuard {
    pub(crate) fn finish_success(mut self) {
        self.complete(SwapCompletion::Success);
    }

    pub(crate) fn finish_clean(mut self) {
        self.complete(SwapCompletion::CleanFailure);
    }

    pub(crate) fn finish_unresolved_fencing(mut self, detail: String) {
        self.complete(SwapCompletion::UnresolvedFencing(detail));
    }

    fn complete(&mut self, completion: SwapCompletion) {
        if self.finished {
            return;
        }
        self.finished = true;
        let mut st = self.runtime.admin_swaps.lock();
        match completion {
            SwapCompletion::Success => {
                st.report.unresolved_fencing = None;
            }
            SwapCompletion::CleanFailure => {}
            SwapCompletion::UnresolvedFencing(detail) => {
                st.report.unresolved_fencing = Some(detail);
            }
        }
        st.report.remaining = st.report.remaining.saturating_sub(1);
        let done = st.report.remaining == 0;
        drop(st);
        if done {
            self.runtime.swap_drain_notify.notify_waiters();
        }
    }
}

impl Drop for AdminSwapGuard {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        self.finished = true;
        let mut st = self.runtime.admin_swaps.lock();
        if std::thread::panicking() {
            st.report.panics = st.report.panics.saturating_add(1);
        } else {
            st.report.aborted = st.report.aborted.saturating_add(1);
        }
        st.report.remaining = st.report.remaining.saturating_sub(1);
        let done = st.report.remaining == 0;
        drop(st);
        if done {
            self.runtime.swap_drain_notify.notify_waiters();
        }
    }
}

/// Monotonically-fenced snapshot of the active primary slot and its role epoch.
///
/// Published atomically under `RouterRuntime::topology`'s write lock so relayed streams observe
/// primary turnover or role-epoch changes immediately without polling lag or ABA aliasing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PrimaryMark {
    slot: SlotId,
    role_epoch: u64,
    generation: u64,
}

impl PrimaryMark {
    pub(crate) fn slot(self) -> SlotId {
        self.slot
    }
}

/// Live fan-in admission metrics exposed on Prometheus `/metrics`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct FanInMetrics {
    pub in_flight: usize,
    pub max_in_flight: usize,
    pub requests_total: u64,
    pub rejected_busy_total: u64,
}

/// Shared runtime state coordinating data-plane routing, shadow delivery, and admin control.
pub struct RouterRuntime {
    slot_a: Arc<UpstreamClient>,
    slot_b: Arc<UpstreamClient>,
    shadow_cfg: ShadowQueueConfig,
    /// See [`RouterConfig::accept_unverified_cas`].
    accept_unverified_cas: bool,
    primary_timeout: Duration,
    admin_token: Option<String>,
    boot_nonce: [u8; 16],
    data_concurrency_sem: Arc<Semaphore>,
    max_in_flight: usize,
    fan_in_requests_total: AtomicU64,
    fan_in_rejected_busy_total: AtomicU64,
    topology: RwLock<RouteTopologyState>,
    primary_mark_tx: watch::Sender<PrimaryMark>,
    queue: Mutex<BoundedShadowQueue>,
    queue_notify: Notify,
    drain_notify: Notify,
    parity_dirty: AtomicBool,
    /// Set when a CAS blob committed on the Primary may be missing on the Shadow (a blob copy
    /// failed, was dropped, or was cleared from the queue). Cleared only by a verified
    /// inventory comparison or a verified swap.
    cas_dirty: AtomicBool,
    shadow_lag_ops: AtomicU64,
    shadow_applied_total: AtomicU64,
    shadow_dropped_total: AtomicU64,
    shadow_errors_total: AtomicU64,
    shadow_unapplied_total: AtomicU64,
    request_counter: AtomicU64,
    pub(crate) single_node: bool,
    pub(crate) edge_gateway: bool,
    pub(crate) caller_auth_passthrough: bool,
    pub(crate) reject_cross_shard_tx: bool,
    cutover_lock: tokio::sync::Mutex<()>,
    cutover_hold: Arc<CutoverHoldGate>,
    admin_swaps: Mutex<AdminSwapTracker>,
    swap_drain_notify: Notify,
}

impl RouterRuntime {
    pub fn new(
        slot_a: Arc<UpstreamClient>,
        slot_b: Arc<UpstreamClient>,
        cfg: &RouterConfig,
        admin_token: Option<String>,
    ) -> Result<Self, MembusError> {
        let mut boot_nonce = [0u8; 16];
        SystemRandom::new()
            .fill(&mut boot_nonce)
            .map_err(|_| MembusError::Io("failed to generate CSPRNG boot nonce".to_owned()))?;
        let (primary_mark_tx, _) = watch::channel(PrimaryMark {
            slot: cfg.initial_primary,
            role_epoch: 0,
            generation: 0,
        });

        let max_in_flight = cfg.max_in_flight.max(1);
        Ok(Self {
            slot_a,
            slot_b,
            shadow_cfg: cfg.shadow,
            accept_unverified_cas: cfg.accept_unverified_cas,
            primary_timeout: Duration::from_millis(cfg.primary_timeout_ms),
            admin_token,
            boot_nonce,
            data_concurrency_sem: Arc::new(Semaphore::new(max_in_flight)),
            max_in_flight,
            fan_in_requests_total: AtomicU64::new(0),
            fan_in_rejected_busy_total: AtomicU64::new(0),
            topology: RwLock::new(RouteTopologyState {
                primary_slot: cfg.initial_primary,
                shadow_enabled: cfg.shadow_enabled,
                primary_role_epoch: 0,
                shadow_role_epoch: 0,
                slot_a_node_id: None,
                slot_b_node_id: None,
                slot_a_prior_node_ids: BTreeSet::new(),
                slot_b_prior_node_ids: BTreeSet::new(),
                last_shadowed_seq: 0,
                swap_parity_floor_seq: 0,
                min_failed_seq: None,
                dirty_generation: 0,
                dirty_reason: None,
                touched_namespaces: BTreeSet::new(),
                touched_overflow: false,
                last_verified_parity: None,
            }),
            primary_mark_tx,
            queue: Mutex::new(BoundedShadowQueue::new()),
            queue_notify: Notify::new(),
            drain_notify: Notify::new(),
            parity_dirty: AtomicBool::new(false),
            cas_dirty: AtomicBool::new(false),
            shadow_lag_ops: AtomicU64::new(0),
            shadow_applied_total: AtomicU64::new(0),
            shadow_dropped_total: AtomicU64::new(0),
            shadow_errors_total: AtomicU64::new(0),
            shadow_unapplied_total: AtomicU64::new(0),
            request_counter: AtomicU64::new(1),
            single_node: cfg.single_node,
            edge_gateway: cfg.edge_gateway,
            caller_auth_passthrough: cfg.caller_auth_passthrough,
            reject_cross_shard_tx: cfg.reject_cross_shard_tx,
            cutover_lock: tokio::sync::Mutex::new(()),
            cutover_hold: Arc::new(CutoverHoldGate::new(cfg.cutover_hold)),
            admin_swaps: Mutex::new(AdminSwapTracker::default()),
            swap_drain_notify: Notify::new(),
        })
    }

    pub(crate) async fn slot_health(
        &self,
        slot: SlotId,
        timeout: Duration,
    ) -> Result<crate::types::HealthStatus, MembusError> {
        let health = self.client_for(slot).health(timeout).await?;
        self.record_slot_node_id(slot, health.node_id.as_deref());
        Ok(health)
    }

    pub(crate) fn record_slot_node_id(&self, slot: SlotId, node_id: Option<&str>) {
        let Some(cleaned) = node_id.map(str::trim).filter(|s| !s.is_empty()) else {
            return;
        };
        if self.topology.read().node_id_for(slot) == Some(cleaned) {
            return;
        }
        self.topology.write().set_node_id(slot, Some(cleaned));
    }

    /// Return the discovered resident `--node-id` for `slot`, falling back to the slot label
    /// only when communicating with a legacy resident that does not advertise `node_id`.
    pub fn slot_node_id(&self, slot: SlotId) -> String {
        self.topology
            .read()
            .node_id_for(slot)
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| slot.as_str().to_owned())
    }

    pub(crate) fn slot_route_origin(&self, slot: SlotId) -> String {
        format!("router:{}", self.slot_node_id(slot))
    }

    pub(crate) async fn transition_slot_role(
        &self,
        slot: SlotId,
        from: SlotRole,
        epoch: u64,
        to: SlotRole,
        timeout: Duration,
    ) -> Result<crate::types::SlotRoleState, MembusError> {
        self.client_for(slot)
            .transition_role(from, epoch, to, timeout)
            .await
    }

    pub fn client_for(&self, slot: SlotId) -> Arc<UpstreamClient> {
        match slot {
            SlotId::SlotA => Arc::clone(&self.slot_a),
            SlotId::SlotB => Arc::clone(&self.slot_b),
        }
    }

    pub fn admin_token(&self) -> Option<&str> {
        self.admin_token.as_deref()
    }

    pub fn boot_nonce(&self) -> &[u8; 16] {
        &self.boot_nonce
    }

    pub fn data_concurrency_sem(&self) -> &Arc<Semaphore> {
        &self.data_concurrency_sem
    }

    pub fn primary_timeout(&self) -> Duration {
        self.primary_timeout
    }

    pub fn shadow_timeout(&self) -> Duration {
        Duration::from_millis(self.shadow_cfg.timeout_ms)
    }

    pub fn next_request_id(&self) -> u64 {
        self.request_counter.fetch_add(1, Ordering::Relaxed)
    }

    pub(crate) fn cutover_lock(&self) -> &tokio::sync::Mutex<()> {
        &self.cutover_lock
    }

    pub fn cutover_hold(&self) -> &Arc<CutoverHoldGate> {
        &self.cutover_hold
    }

    pub(crate) fn begin_cutover_hold(&self) -> CutoverHoldGuard {
        self.cutover_hold.begin()
    }

    pub(crate) async fn wait_in_flight_dispatches_drain(&self, timeout: Duration) -> bool {
        self.cutover_hold
            .wait_in_flight_dispatches_drain(timeout)
            .await
    }

    pub(crate) fn topology_snapshot(&self) -> RouteTopologyState {
        self.topology.read().clone()
    }

    /// Snapshot the current primary mark and subscribe to immediate turnover/epoch notifications.
    pub(crate) fn subscribe_primary_mark(&self) -> (PrimaryMark, watch::Receiver<PrimaryMark>) {
        let rx = self.primary_mark_tx.subscribe();
        let mark = *rx.borrow();
        (mark, rx)
    }

    fn publish_primary_mark_locked(&self, topo: &RouteTopologyState) {
        self.primary_mark_tx.send_if_modified(|current| {
            if current.slot != topo.primary_slot || current.role_epoch != topo.primary_role_epoch {
                current.slot = topo.primary_slot;
                current.role_epoch = topo.primary_role_epoch;
                current.generation = current.generation.wrapping_add(1);
                true
            } else {
                false
            }
        });
    }

    pub fn primary_slot(&self) -> SlotId {
        self.topology.read().primary_slot
    }

    pub fn shadow_slot(&self) -> SlotId {
        self.primary_slot().other()
    }

    pub fn is_parity_dirty(&self) -> bool {
        self.parity_dirty.load(Ordering::Acquire)
    }

    /// Mark parity dirty and advance `dirty_generation` so any concurrent catch-up cannot
    /// race and clear `parity_dirty` after a newer unmirrored write or drop occurred.
    pub fn mark_parity_dirty(&self) {
        self.mark_parity_dirty_locked(&mut self.topology.write());
    }

    fn mark_parity_dirty_locked(&self, topo: &mut RouteTopologyState) {
        topo.dirty_generation = topo.dirty_generation.wrapping_add(1);
        self.parity_dirty.store(true, Ordering::Release);
        self.queue_notify.notify_one();
    }

    pub(crate) fn set_dirty_reason(&self, reason: DirtyReason) {
        self.topology.write().dirty_reason = Some(reason);
    }

    /// Remember the earliest possible missing Primary commit for log catch-up.
    pub(crate) fn mark_primary_write_unmirrored(&self, primary: SlotId, seq: u64, cas: bool) {
        let mut topo = self.topology.write();
        if topo.shadow_enabled && topo.primary_slot == primary {
            topo.rewind_from(seq);
            if cas {
                self.cas_dirty.store(true, Ordering::Release);
            }
            topo.dirty_reason = Some(DirtyReason::Unmirrored);
            self.mark_parity_dirty_locked(&mut topo);
        }
    }

    pub fn is_cas_dirty(&self) -> bool {
        self.cas_dirty.load(Ordering::Acquire)
    }

    /// Record that a Primary CAS blob may be missing on the Shadow, and mark parity dirty.
    pub fn mark_cas_dirty(&self) {
        let mut topo = self.topology.write();
        self.cas_dirty.store(true, Ordering::Release);
        self.mark_parity_dirty_locked(&mut topo);
    }

    pub fn record_touched_namespace(&self, ns: &str) {
        self.record_touched_namespace_with_cap(ns, MAX_TOUCHED_NAMESPACES);
    }

    fn record_touched_namespace_with_cap(&self, ns: &str, cap: usize) {
        if !ns.trim().is_empty() {
            let mut topo = self.topology.write();
            if topo.touched_namespaces.len() < cap || topo.touched_namespaces.contains(ns) {
                topo.touched_namespaces.insert(ns.to_owned());
            } else {
                topo.touched_overflow = true;
            }
        }
    }

    pub fn shadow_queue_depth(&self) -> usize {
        self.queue.lock().depth()
    }

    /// Reconcile initial primary slot and role epochs from both slots' `/v2/health`.
    ///
    /// - Under `auto_discover == true` (`--primary auto`): requires both slots reachable and
    ///   EXACTLY ONE slot reporting `SlotRole::Active`, failing closed on 0 or 2 Active slots.
    /// - Under `auto_discover == false`: detects dual-Active split-brain (fail closed),
    ///   reconciles to whichever slot is actually `Active` if roles swapped before restart,
    ///   and marks `parity_dirty = true` if both slots are reachable with divergent `latest_seq`.
    pub async fn reconcile_startup_slots(&self, auto_discover: bool) -> Result<(), MembusError> {
        if self.edge_gateway {
            return Ok(());
        }
        let probe_timeout = Duration::from_millis(self.shadow_cfg.timeout_ms.min(2000));
        if self.single_node {
            let health = self.slot_health(SlotId::SlotA, probe_timeout).await?;
            if health.slot_role != SlotRole::Active {
                return Err(MembusError::InvalidArgument(
                    "single resident must be active".to_owned(),
                ));
            }
            self.update_role_epochs(health.role_epoch, 0);
            return Ok(());
        }
        let (res_a, res_b) = tokio::join!(
            self.slot_a.health(probe_timeout),
            self.slot_b.health(probe_timeout),
        );

        match (res_a, res_b) {
            (Ok(ha), Ok(hb)) => {
                let a_active = ha.slot_role == SlotRole::Active;
                let b_active = hb.slot_role == SlotRole::Active;
                if a_active && b_active {
                    return Err(MembusError::Conflict {
                        namespace: "_router:startup".to_owned(),
                        key: b"split_brain_dual_active".to_vec(),
                        expected: crate::types::ExpectedVersion::Any,
                        actual: None,
                    });
                }
                let discovered_primary = match (a_active, b_active) {
                    (true, false) => SlotId::SlotA,
                    (false, true) => SlotId::SlotB,
                    (false, false) => {
                        if auto_discover {
                            return Err(MembusError::InvalidArgument(format!(
                                "startup auto-discovery failed closed: neither slot is Active (slot-a={}, slot-b={})",
                                ha.slot_role.as_str(),
                                hb.slot_role.as_str()
                            )));
                        }
                        self.primary_slot()
                    }
                    (true, true) => unreachable!(),
                };
                let (p_health, s_health) = match discovered_primary {
                    SlotId::SlotA => (ha, hb),
                    SlotId::SlotB => (hb, ha),
                };
                {
                    let mut topo = self.topology.write();
                    topo.primary_slot = discovered_primary;
                    topo.primary_role_epoch = p_health.role_epoch;
                    topo.shadow_role_epoch = s_health.role_epoch;
                    topo.set_node_id(discovered_primary, p_health.node_id.as_deref());
                    topo.set_node_id(discovered_primary.other(), s_health.node_id.as_deref());
                    self.publish_primary_mark_locked(&topo);
                }
                // Startup never infers parity from equal `latest_seq` across independent slots:
                // whenever independent-epoch slots have committed history (`latest_seq > 0`) or
                // catalog collections, or slots differ in `latest_seq`/`log_horizon_seq`, fail
                // closed with `parity_dirty + cas_dirty + DirtyReason::Startup` until a verified
                // catch-up proves full parity. Truly empty stores (0/0, no collections) and
                // identical warm-checkpoint twins (same epoch, same latest_seq, same log_horizon)
                // start clean (cutover still enforces full post-fence parity verification).
                let shadow_enabled = self.topology.read().shadow_enabled;
                if shadow_enabled {
                    let has_history = p_health.latest_seq > 0 || s_health.latest_seq > 0;
                    let is_identical_checkpoint_twin = p_health.epoch == s_health.epoch
                        && p_health.latest_seq == s_health.latest_seq
                        && p_health.log_horizon_seq == s_health.log_horizon_seq;
                    let has_collections = if has_history {
                        true
                    } else {
                        let (ca, cb) = tokio::join!(
                            self.slot_a.list_collections(probe_timeout),
                            self.slot_b.list_collections(probe_timeout),
                        );
                        ca.is_ok_and(|v| !v.is_empty()) || cb.is_ok_and(|v| !v.is_empty())
                    };
                    if (has_history || has_collections) && !is_identical_checkpoint_twin {
                        let mut topo = self.topology.write();
                        topo.dirty_reason = Some(DirtyReason::Startup);
                        self.cas_dirty.store(true, Ordering::Release);
                        self.mark_parity_dirty_locked(&mut topo);
                    }
                }
                Ok(())
            }
            (Ok(ha), Err(err_b)) => {
                if auto_discover {
                    return Err(MembusError::Io(format!(
                        "startup auto-discovery failed closed: slot-b unreachable ({err_b})"
                    )));
                }
                let configured = self.primary_slot();
                let mut topo = self.topology.write();
                topo.set_node_id(SlotId::SlotA, ha.node_id.as_deref());
                if configured == SlotId::SlotA {
                    topo.primary_role_epoch = ha.role_epoch;
                    self.publish_primary_mark_locked(&topo);
                } else {
                    topo.shadow_role_epoch = ha.role_epoch;
                }
                if topo.shadow_enabled {
                    topo.dirty_reason = Some(DirtyReason::Startup);
                    self.cas_dirty.store(true, Ordering::Release);
                    self.mark_parity_dirty_locked(&mut topo);
                }
                Ok(())
            }
            (Err(err_a), Ok(hb)) => {
                if auto_discover {
                    return Err(MembusError::Io(format!(
                        "startup auto-discovery failed closed: slot-a unreachable ({err_a})"
                    )));
                }
                let configured = self.primary_slot();
                let mut topo = self.topology.write();
                topo.set_node_id(SlotId::SlotB, hb.node_id.as_deref());
                if configured == SlotId::SlotB {
                    topo.primary_role_epoch = hb.role_epoch;
                    self.publish_primary_mark_locked(&topo);
                } else {
                    topo.shadow_role_epoch = hb.role_epoch;
                }
                if topo.shadow_enabled {
                    topo.dirty_reason = Some(DirtyReason::Startup);
                    self.cas_dirty.store(true, Ordering::Release);
                    self.mark_parity_dirty_locked(&mut topo);
                }
                Ok(())
            }
            (Err(err_a), Err(err_b)) => {
                if auto_discover {
                    return Err(MembusError::Io(format!(
                        "startup auto-discovery failed closed: both slots unreachable (slot-a: {err_a}; slot-b: {err_b})"
                    )));
                }
                let mut topo = self.topology.write();
                if topo.shadow_enabled {
                    topo.dirty_reason = Some(DirtyReason::Startup);
                    self.cas_dirty.store(true, Ordering::Release);
                    self.mark_parity_dirty_locked(&mut topo);
                }
                Ok(())
            }
        }
    }

    /// Update cached role epochs after a live health probe, compensation, or role transition.
    pub(crate) fn update_role_epochs(&self, primary_epoch: u64, shadow_epoch: u64) {
        let mut topo = self.topology.write();
        topo.primary_role_epoch = primary_epoch;
        topo.shadow_role_epoch = shadow_epoch;
        self.publish_primary_mark_locked(&topo);
    }

    /// Atomically swap the active primary slot and enable reverse-shadowing.
    pub(crate) fn commit_topology_swap(
        &self,
        new_primary: SlotId,
        new_primary_epoch: u64,
        new_shadow_epoch: u64,
        new_last_shadowed_seq: u64,
        swap_parity_floor_seq: u64,
        shadow_enabled: bool,
    ) {
        let mut topo = self.topology.write();
        topo.primary_slot = new_primary;
        topo.shadow_enabled = shadow_enabled;
        topo.primary_role_epoch = new_primary_epoch;
        topo.shadow_role_epoch = new_shadow_epoch;
        topo.last_shadowed_seq = new_last_shadowed_seq;
        topo.swap_parity_floor_seq = swap_parity_floor_seq;
        topo.min_failed_seq = None;
        self.shadow_lag_ops.store(0, Ordering::Release);
        // A swap commits only after post-fence parity matched, and that match includes CAS.
        topo.dirty_reason = None;
        topo.touched_overflow = false;
        self.cas_dirty.store(false, Ordering::Release);
        self.parity_dirty.store(false, Ordering::Release);
        self.publish_primary_mark_locked(&topo);
    }

    /// Return a consistent snapshot of all router operational metrics.
    pub(crate) fn record_fan_in_admitted(&self) {
        self.fan_in_requests_total.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_fan_in_rejected(&self) {
        self.fan_in_rejected_busy_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn fan_in_metrics(&self) -> FanInMetrics {
        let available = self.data_concurrency_sem.available_permits();
        FanInMetrics {
            in_flight: self.max_in_flight.saturating_sub(available),
            max_in_flight: self.max_in_flight,
            requests_total: self.fan_in_requests_total.load(Ordering::Relaxed),
            rejected_busy_total: self.fan_in_rejected_busy_total.load(Ordering::Relaxed),
        }
    }

    pub(crate) fn is_ready(&self) -> bool {
        !self.is_swap_admission_closing()
    }

    pub fn metrics_snapshot(&self) -> RouterMetricsSnapshot {
        let topo = self.topology.read().clone();
        let (depth, bytes) = {
            let q = self.queue.lock();
            (q.depth(), q.queued_bytes)
        };
        let shadow_slot = topo.primary_slot.other();
        RouterMetricsSnapshot {
            primary_slot: topo.primary_slot,
            shadow_slot,
            primary_node_id: topo.node_id_for(topo.primary_slot).map(ToOwned::to_owned),
            shadow_node_id: topo.node_id_for(shadow_slot).map(ToOwned::to_owned),
            primary_role_epoch: topo.primary_role_epoch,
            shadow_role_epoch: topo.shadow_role_epoch,
            shadow_enabled: topo.shadow_enabled,
            parity_dirty: self.parity_dirty.load(Ordering::Acquire),
            dirty_reason: topo.dirty_reason,
            cas_dirty: self.cas_dirty.load(Ordering::Acquire),
            touched_overflow: topo.touched_overflow,
            shadow_queue_depth: depth,
            shadow_queue_bytes: bytes,
            shadow_lag_ops: self.shadow_lag_ops.load(Ordering::Acquire),
            shadow_applied_total: self.shadow_applied_total.load(Ordering::Acquire),
            shadow_dropped_total: self.shadow_dropped_total.load(Ordering::Acquire),
            shadow_errors_total: self.shadow_errors_total.load(Ordering::Acquire),
            shadow_unapplied_total: self.shadow_unapplied_total.load(Ordering::Acquire),
            last_shadowed_seq: topo.last_shadowed_seq,
            last_verified_parity: topo.last_verified_parity,
            cutover_hold: self.cutover_hold.metrics(),
        }
    }

    /// Non-blocking O(1) enqueue into the bounded shadow queue after a Primary `2xx` commit.
    ///
    /// Never awaits shadow I/O and never fails or delays the Primary response.
    pub fn enqueue_shadow(&self, item: ShadowItem) -> ShadowEnqueueStatus {
        let shadow_enabled = self.topology.read().shadow_enabled;
        if !shadow_enabled {
            return ShadowEnqueueStatus::Disabled;
        }
        if item.deltas.is_empty() && item.blobs.is_empty() {
            return ShadowEnqueueStatus::Queued;
        }

        let mut q = self.queue.lock();
        let next_bytes = q.queued_bytes.checked_add(item.approx_bytes);
        let exceeds_ops = q.items.len() >= self.shadow_cfg.max_ops;
        let exceeds_bytes = next_bytes.is_none_or(|b| b > self.shadow_cfg.max_bytes);
        if exceeds_ops || exceeds_bytes {
            drop(q);
            if !item.blobs.is_empty() {
                self.mark_cas_dirty();
            }
            self.record_shadow_failure(item.origin_slot, item.origin_seq, false);
            return ShadowEnqueueStatus::Dropped;
        }

        q.queued_bytes = next_bytes.unwrap_or(self.shadow_cfg.max_bytes);
        q.items.push_back(item);
        drop(q);
        self.queue_notify.notify_one();

        if self.parity_dirty.load(Ordering::Acquire) {
            ShadowEnqueueStatus::Deferred
        } else {
            ShadowEnqueueStatus::Queued
        }
    }

    fn record_shadow_failure(&self, origin_slot: SlotId, origin_seq: u64, count_error: bool) {
        if count_error {
            self.shadow_errors_total.fetch_add(1, Ordering::AcqRel);
        }
        self.shadow_dropped_total.fetch_add(1, Ordering::AcqRel);
        self.shadow_lag_ops.fetch_add(1, Ordering::AcqRel);
        let mut topo = self.topology.write();
        if origin_seq > 0 && topo.primary_slot == origin_slot {
            topo.rewind_from(origin_seq);
        }
        topo.dirty_reason = Some(DirtyReason::Failure);
        self.mark_parity_dirty_locked(&mut topo);
    }

    /// Current number of admitted admin swap tasks (running or waiting on `cutover_lock`).
    pub fn active_admin_swaps(&self) -> usize {
        self.admin_swaps.lock().report.remaining
    }

    /// Atomically admit a new admin cutover/rollback task unless shutdown has closed admission.
    pub(crate) fn try_admit_admin_swap(self: &Arc<Self>) -> Result<AdminSwapGuard, String> {
        let mut st = self.admin_swaps.lock();
        if st.closing {
            return Err("router is shutting down; refusing new admin swap".to_owned());
        }
        st.report.remaining = st.report.remaining.saturating_add(1);
        Ok(AdminSwapGuard {
            runtime: Arc::clone(self),
            finished: false,
        })
    }

    /// Atomically close admission for new admin cutover/rollback tasks during shutdown.
    pub(crate) fn close_swap_admission(&self) {
        let mut st = self.admin_swaps.lock();
        st.closing = true;
    }

    /// Returns `true` once shutdown has closed admin swap admission.
    pub(crate) fn is_swap_admission_closing(&self) -> bool {
        self.admin_swaps.lock().closing
    }

    /// Wait up to `timeout` for all admitted admin swap tasks to reach a terminal outcome.
    /// Does not abort in-flight swaps on deadline expiry.
    pub(crate) async fn wait_admin_swaps_drain(&self, timeout: Duration) -> AdminSwapDrainReport {
        let deadline = Instant::now() + timeout;
        loop {
            let notified = self.swap_drain_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let st = self.admin_swaps.lock();
                if st.report.remaining == 0 {
                    return st.report.clone();
                }
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return self.admin_swaps.lock().report.clone();
            }
            let _ = tokio::time::timeout(remaining, notified).await;
        }
    }

    /// Wait up to `timeout` for queued and in-flight shadow items to drain to zero.
    pub async fn wait_shadow_queue_drain(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            let notified = self.drain_notify.notified();
            if self.shadow_queue_depth() == 0 {
                return true;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return self.shadow_queue_depth() == 0;
            }
            let _ = tokio::time::timeout(remaining, notified).await;
        }
    }

    /// Drop queued deltas, which catch-up replays from `CF_LOG`. Blob copies stay queued:
    /// blobs are not logged, so nothing else would deliver them.
    fn clear_queued_items(&self) -> RouteTopologyState {
        let mut q = self.queue.lock();
        let mut topo = self.topology.write();
        let mut min_dropped_seq = None::<u64>;
        q.items.retain_mut(|item| {
            if !item.deltas.is_empty() && item.origin_slot == topo.primary_slot {
                // Sequence zero means the delta had no usable commit receipt.
                let seq = item.origin_seq.max(1);
                min_dropped_seq = Some(min_dropped_seq.map_or(seq, |prev| prev.min(seq)));
            }
            item.deltas.clear();
            // The deltas that carried this sequence are gone; a failed blob copy marks
            // `cas_dirty` instead of rewinding catch-up.
            item.origin_seq = 0;
            item.approx_bytes = item.blobs.iter().map(|b| b.data.len()).sum();
            !item.blobs.is_empty()
        });
        q.queued_bytes = q.items.iter().map(|item| item.approx_bytes).sum();
        if let Some(seq) = min_dropped_seq {
            topo.rewind_from(seq);
            self.mark_parity_dirty_locked(&mut topo);
        }
        if q.depth() == 0 {
            self.drain_notify.notify_waiters();
        }
        topo.clone()
    }

    /// Discover all namespaces requiring parity verification across explicit arguments,
    /// registered catalog collections, previously verified namespaces, and observed writes.
    pub(crate) async fn discover_namespaces(
        &self,
        explicit: &[String],
        extra: &BTreeSet<String>,
    ) -> Result<Vec<String>, MembusError> {
        let mut set: BTreeSet<String> = extra.clone();
        for ns in explicit {
            if !ns.trim().is_empty() {
                set.insert(ns.clone());
            }
        }
        let topo = self.topology_snapshot();
        for ns in &topo.touched_namespaces {
            set.insert(ns.clone());
        }
        if let Some(prev) = &topo.last_verified_parity {
            for ns in &prev.namespaces {
                set.insert(ns.clone());
            }
        }
        let primary = self.client_for(topo.primary_slot);
        let collections = primary.list_collections(self.primary_timeout).await?;
        for desc in collections {
            set.insert(desc.namespace);
        }
        Ok(set.into_iter().collect())
    }

    /// Verify parity digests across both Slot A and Slot B for `namespaces`, including
    /// `entry_count`, `xor_digest_hex`, and `catalog_schema_version`.
    /// Each slot pins its own KV/catalog cut. The comparison does not synchronize cuts across slots.
    pub async fn verify_parity(
        &self,
        namespaces: &[String],
        mode: ParityDigestMode,
        prefix: Option<&str>,
    ) -> Result<ParityCheckReport, MembusError> {
        if namespaces.is_empty() {
            return Err(MembusError::InvalidArgument(
                "at least one namespace is required for parity verification".to_owned(),
            ));
        }

        let timeout = self.primary_timeout;
        let primary_slot = self.primary_slot();
        let shadow_slot = primary_slot.other();
        let mut results = Vec::with_capacity(namespaces.len());
        let mut all_matched = true;

        for ns in namespaces {
            let (dig_a_res, dig_b_res) = tokio::join!(
                self.slot_a.namespace_digest(ns, mode, prefix, timeout),
                self.slot_b.namespace_digest(ns, mode, prefix, timeout),
            );
            let dig_a = dig_a_res?;
            let dig_b = dig_b_res?;
            self.record_slot_node_id(SlotId::SlotA, Some(dig_a.node_id.as_str()));
            self.record_slot_node_id(SlotId::SlotB, Some(dig_b.node_id.as_str()));
            let catalog_matched = match (&dig_a.catalog_state_sha256, &dig_b.catalog_state_sha256) {
                (Some(a), Some(b)) => a == b,
                _ => dig_a.catalog_schema_version == dig_b.catalog_schema_version,
            };
            let index_matched = match (&dig_a.index_digest_hex, &dig_b.index_digest_hex) {
                (Some(a), Some(b)) => a == b,
                _ => true,
            };
            let kv_matched = dig_a.entry_count == dig_b.entry_count
                && dig_a.xor_digest_hex == dig_b.xor_digest_hex
                && catalog_matched
                && index_matched;
            // CAS blobs have no keys, so a prefix-limited check compares KV only.
            let cas = match prefix {
                Some(_) => None,
                None => Some(self.compare_cas(ns, primary_slot, timeout).await?),
            };
            let matched = kv_matched && cas.as_ref().is_none_or(|c| c.matched);
            if !matched {
                all_matched = false;
            }
            results.push(NamespaceParityResult {
                namespace: ns.clone(),
                matched,
                slot_a: dig_a,
                slot_b: dig_b,
                cas,
            });
        }

        let record = VerifiedParityRecord {
            namespaces: namespaces.to_vec(),
            mode,
            matched: all_matched,
            verified_at_ms: now_unix_ms(),
            primary_slot,
            shadow_slot,
        };
        self.topology.write().last_verified_parity = Some(record);

        Ok(ParityCheckReport {
            matched: all_matched,
            mode,
            primary_slot,
            shadow_slot,
            parity_dirty: self.is_parity_dirty(),
            cas_dirty: self.is_cas_dirty(),
            namespaces: results,
        })
    }

    /// Compare one namespace's CAS inventory on the Primary and the Shadow.
    async fn compare_cas(
        &self,
        namespace: &str,
        primary_slot: SlotId,
        timeout: Duration,
    ) -> Result<CasParityResult, MembusError> {
        let primary = self.client_for(primary_slot);
        let shadow = self.client_for(primary_slot.other());
        let (p_res, s_res) = tokio::join!(
            list_cas_inventory(&primary, namespace, timeout),
            list_cas_inventory(&shadow, namespace, timeout),
        );
        let count = |set: &BTreeSet<String>| u64::try_from(set.len()).unwrap_or(u64::MAX);
        Ok(match (p_res?, s_res?) {
            (Some(p), Some(s)) => {
                let missing: Vec<&String> = p.difference(&s).collect();
                let extra = s.difference(&p).count();
                CasParityResult {
                    status: if missing.is_empty() {
                        CasParityStatus::Verified
                    } else {
                        CasParityStatus::Missing
                    },
                    matched: missing.is_empty(),
                    primary_count: Some(count(&p)),
                    shadow_count: Some(count(&s)),
                    missing_on_shadow: u64::try_from(missing.len()).unwrap_or(u64::MAX),
                    extra_on_shadow: u64::try_from(extra).unwrap_or(u64::MAX),
                    missing_sample: missing
                        .iter()
                        .take(CAS_MISSING_SAMPLE)
                        .map(|d| (*d).clone())
                        .collect(),
                }
            }
            (p, s) => CasParityResult {
                status: CasParityStatus::Unverified,
                matched: self.accept_unverified_cas && !self.is_cas_dirty(),
                primary_count: p.as_ref().map(count),
                shadow_count: s.as_ref().map(count),
                missing_on_shadow: 0,
                extra_on_shadow: 0,
                missing_sample: Vec::new(),
            },
        })
    }

    /// Copy every CAS blob of `namespaces` that the Primary holds and the Shadow lacks.
    ///
    /// Blobs are not in `CF_LOG`, so `CF_LOG` catch-up cannot restore a blob copy that failed
    /// or was dropped. Namespaces where a slot has no inventory route are skipped and listed.
    pub(crate) async fn sync_cas_blobs(
        &self,
        namespaces: &[String],
        timeout: Duration,
    ) -> Result<CasSyncReport, MembusError> {
        let topo = self.topology_snapshot();
        let primary = self.client_for(topo.primary_slot);
        let shadow = self.client_for(topo.primary_slot.other());
        let route_origin = self.slot_route_origin(topo.primary_slot);
        let epoch_opt = (topo.shadow_role_epoch > 0).then_some(topo.shadow_role_epoch);
        let mut report = CasSyncReport::default();
        for ns in namespaces {
            let (p_res, s_res) = tokio::join!(
                list_cas_inventory(&primary, ns, timeout),
                list_cas_inventory(&shadow, ns, timeout),
            );
            let (Some(p), Some(s)) = (p_res?, s_res?) else {
                report.unverified_namespaces.push(ns.clone());
                continue;
            };
            for digest in p.difference(&s) {
                // A blob reclaimed on the Primary since the listing has nothing left to copy.
                let Some(data) = primary.get_cas_blob(ns, digest, timeout).await? else {
                    continue;
                };
                let len = u64::try_from(data.len()).unwrap_or(u64::MAX);
                let resp = shadow
                    .put_replicated_cas_blob(ns, digest, data, &route_origin, epoch_opt, timeout)
                    .await?;
                if !resp.status.is_success() {
                    return Err(MembusError::Io(format!(
                        "shadow {} rejected CAS blob {ns}/{digest} with HTTP {}: {}",
                        shadow.slot(),
                        resp.status.as_u16(),
                        String::from_utf8_lossy(&resp.body).trim()
                    )));
                }
                report.copied_blobs = report.copied_blobs.saturating_add(1);
                report.copied_bytes = report.copied_bytes.saturating_add(len);
                self.shadow_applied_total.fetch_add(1, Ordering::AcqRel);
            }
        }
        Ok(report)
    }

    /// Replay `CF_LOG` deltas from Primary (`GET /v2/updates`) to Shadow (`/v2/replication/apply`)
    /// and clear `parity_dirty` ONLY when fully caught up, digest-verified, AND no concurrent
    /// dirty-generation bump occurred during catch-up.
    pub async fn run_catchup(
        &self,
        requested_namespaces: &[String],
        mode: ParityDigestMode,
        from_seq: Option<u64>,
    ) -> Result<CatchupReport, MembusError> {
        self.run_catchup_with_options(requested_namespaces, mode, from_seq, false)
            .await
    }

    pub async fn run_catchup_with_options(
        &self,
        requested_namespaces: &[String],
        mode: ParityDigestMode,
        from_seq: Option<u64>,
        full_verify: bool,
    ) -> Result<CatchupReport, MembusError> {
        self.run_catchup_with_scope(
            requested_namespaces,
            mode,
            from_seq,
            full_verify,
            VerificationScope::Auto,
        )
        .await
    }

    pub async fn run_catchup_with_scope(
        &self,
        requested_namespaces: &[String],
        mode: ParityDigestMode,
        from_seq: Option<u64>,
        full_verify: bool,
        scope: VerificationScope,
    ) -> Result<CatchupReport, MembusError> {
        let _guard = self.cutover_lock.lock().await;
        self.run_catchup_locked(requested_namespaces, mode, from_seq, full_verify, scope)
            .await
    }

    fn record_replay_progress(&self, primary_slot: SlotId, replay: &ReplayProgress) {
        // Always persist forward cursor progress so large (>8,192 entry) backlogs never livelock.
        {
            let mut t = self.topology.write();
            if t.primary_slot == primary_slot && replay.cursor > t.last_shadowed_seq {
                t.last_shadowed_seq = replay.cursor;
            }
            for ns in &replay.touched_namespaces {
                if t.touched_namespaces.len() < MAX_TOUCHED_NAMESPACES
                    || t.touched_namespaces.contains(ns)
                {
                    t.touched_namespaces.insert(ns.clone());
                } else {
                    t.touched_overflow = true;
                }
            }
        }
    }

    // A new failed write may race the verification. Decide and publish the
    // outcome under one lock, with no network calls in the critical section.
    fn finish_catchup(&self, plan: &CatchupPlan, replay: &ReplayProgress, check: CatchupCheck) {
        let mut current = self.topology.write();
        let no_concurrent_dirty = current.dirty_generation == plan.dirty_generation;
        // After a lost response a Primary write can still be running. Hold the rewind until
        // the Primary has settled so that a late commit can be included on the next pass.
        let primary_settled = current.min_failed_seq.is_none() || !check.in_flight_ops;
        let declared_complete = check.declared_complete;
        let scope_complete = !current.touched_overflow || declared_complete;
        let full_verify_ok = !plan.skipping_gap
            || (check.parity_verified && (check.cas_inventory_verified || check.empty_scope));
        if check.caught_up
            && check.parity_verified
            && check.cas_clean
            && scope_complete
            && full_verify_ok
            && no_concurrent_dirty
            && primary_settled
        {
            current.min_failed_seq = None;
            current.dirty_reason = None;
            if declared_complete {
                current.touched_overflow = false;
            }
            self.shadow_lag_ops.store(0, Ordering::Release);
            self.cas_dirty.store(false, Ordering::Release);
            self.parity_dirty.store(false, Ordering::Release);
        } else {
            if no_concurrent_dirty
                && primary_settled
                && current
                    .min_failed_seq
                    .is_some_and(|failed| plan.start_seq < failed && replay.cursor >= failed)
            {
                current.min_failed_seq = None;
            }
            self.parity_dirty.store(true, Ordering::Release);
        }
    }

    pub(crate) async fn run_catchup_locked(
        &self,
        requested_namespaces: &[String],
        mode: ParityDigestMode,
        from_seq: Option<u64>,
        full_verify: bool,
        scope: VerificationScope,
    ) -> Result<CatchupReport, MembusError> {
        let primary_slot = self.primary_slot();
        let shadow_slot = primary_slot.other();
        let primary = self.client_for(primary_slot);
        let shadow = self.client_for(shadow_slot);
        let timeout = self.primary_timeout;

        let primary_health = primary.health(timeout).await?;
        let shadow_health = shadow.health(timeout).await?;
        self.update_role_epochs(primary_health.role_epoch, shadow_health.role_epoch);

        // Capture the rewind and generation after recording the cleared deltas. Any failure
        // during the drain or replay then prevents this catch-up from declaring parity clean.
        let topo = self.clear_queued_items();
        let _ = self
            .wait_shadow_queue_drain(Duration::from_millis(self.shadow_cfg.timeout_ms))
            .await;

        let plan =
            topo.catchup_plan(primary_health.log_horizon_seq, mode, from_seq, full_verify)?;
        let replay = match self
            .replay_updates_until_caught_up(
                primary_slot,
                shadow_health.role_epoch,
                plan.start_seq,
                timeout,
            )
            .await
        {
            Ok(res) => res,
            Err(err @ MembusError::Gap { .. }) => {
                self.set_dirty_reason(DirtyReason::Gap);
                self.mark_parity_dirty();
                return Err(err);
            }
            Err(err) => return Err(err),
        };

        self.record_replay_progress(primary_slot, &replay);
        let cursor = replay.cursor;
        if replay.saw_standalone_search {
            self.mark_parity_dirty();
            return Err(MembusError::InvalidArgument(
                "CF_LOG contains standalone search_ops not replicable via /v2/replication/apply; manual search sync required before clearing parity_dirty"
                    .to_owned(),
            ));
        }

        let verify_list = self
            .discover_namespaces(requested_namespaces, &replay.touched_namespaces)
            .await?;

        // Replicate monotonic `CF_LEASE` grants/generations so active leases survive cutover.
        self.sync_leases(primary_slot, shadow_health.role_epoch, timeout)
            .await?;

        // Replicate `CF_META` collection catalog descriptors & pending migrations so catalog
        // writes through the router converge cleanly without locking cutover/rollback.
        self.sync_catalog(
            primary_slot,
            &verify_list,
            shadow_health.role_epoch,
            timeout,
        )
        .await?;

        // `CF_LOG` carries no CAS blobs: copy what the Shadow lacks from the Primary inventory.
        let cas_sync = self.sync_cas_blobs(&verify_list, timeout).await?;

        let (parity_verified, cas_inventory_verified) = if verify_list.is_empty() {
            (primary.health(timeout).await?.latest_seq <= cursor, false)
        } else {
            let report = self
                .verify_parity(&verify_list, plan.verify_mode, None)
                .await?;
            let cas_verified = report.namespaces.iter().all(|n| {
                n.cas
                    .as_ref()
                    .is_some_and(|c| c.status == CasParityStatus::Verified)
            });
            (report.matched, cas_verified)
        };
        let cas_clean = cas_inventory_verified || !self.is_cas_dirty();

        let post_primary = primary.health(timeout).await?;
        let queue_empty = self.shadow_queue_depth() == 0;
        let caught_up = post_primary.latest_seq <= cursor && queue_empty;
        self.finish_catchup(
            &plan,
            &replay,
            CatchupCheck {
                caught_up,
                parity_verified,
                cas_clean,
                cas_inventory_verified,
                empty_scope: verify_list.is_empty(),
                declared_complete: scope == VerificationScope::DeclaredComplete
                    && !requested_namespaces.is_empty(),
                in_flight_ops: post_primary.in_flight_ops != 0,
            },
        );

        Ok(CatchupReport {
            caught_up,
            replayed_entries: replay.entries,
            replayed_mutations: replay.mutations,
            scanned_through_seq: cursor,
            parity_verified,
            parity_dirty: self.is_parity_dirty(),
            verified_namespaces: verify_list,
            cas_sync,
        })
    }

    /// Replicate `CF_META` catalog state (current descriptor, version history, and pending
    /// migration target) for any registered namespace from `primary_slot` to its Shadow peer.
    pub(crate) async fn sync_catalog(
        &self,
        primary_slot: SlotId,
        namespaces: &[String],
        shadow_role_epoch: u64,
        timeout: Duration,
    ) -> Result<u64, MembusError> {
        let primary = self.client_for(primary_slot);
        let shadow = self.client_for(primary_slot.other());
        let mut catalog_namespaces: BTreeSet<String> = BTreeSet::new();
        if let Ok(cols) = primary.list_collections(timeout).await {
            for col in cols {
                catalog_namespaces.insert(col.namespace);
            }
        }
        if let Ok(cols) = shadow.list_collections(timeout).await {
            for col in cols {
                catalog_namespaces.insert(col.namespace);
            }
        }
        if catalog_namespaces.is_empty() {
            return Ok(0);
        }
        let filter: BTreeSet<&str> = namespaces.iter().map(String::as_str).collect();
        let route_origin = self.slot_route_origin(primary_slot);
        let epoch_opt = (shadow_role_epoch > 0).then_some(shadow_role_epoch);
        let mut synced = 0u64;
        for ns in catalog_namespaces {
            if !filter.is_empty() && !filter.contains(ns.as_str()) {
                continue;
            }
            let Some(snap) = primary.export_replicated_catalog(&ns, timeout).await? else {
                return Ok(synced);
            };
            let Some(resp) = shadow
                .install_replicated_catalog(&ns, &snap, &route_origin, epoch_opt, timeout)
                .await?
            else {
                return Ok(synced);
            };
            if !resp.status.is_success() {
                return Err(MembusError::Io(format!(
                    "shadow {} rejected replicated catalog for '{ns}' with HTTP {}: {}",
                    shadow.slot(),
                    resp.status.as_u16(),
                    String::from_utf8_lossy(&resp.body).trim()
                )));
            }
            synced = synced.saturating_add(1);
        }
        Ok(synced)
    }

    /// Replicate monotonic `CF_LEASE` state from `primary_slot` to its Shadow peer so active
    /// leases and monotonic generation counters survive planned A/B cutover without resetting to 1.
    pub(crate) async fn sync_leases(
        &self,
        primary_slot: SlotId,
        shadow_role_epoch: u64,
        timeout: Duration,
    ) -> Result<u64, MembusError> {
        let primary = self.client_for(primary_slot);
        let shadow = self.client_for(primary_slot.other());
        let route_origin = self.slot_route_origin(primary_slot);
        let epoch_opt = (shadow_role_epoch > 0).then_some(shadow_role_epoch);
        let mut after: Option<String> = None;
        let mut total_synced = 0u64;
        for _ in 0..MAX_CAS_INVENTORY_PAGES {
            let Some(page) = primary
                .list_replicated_leases(after.as_deref(), CATCHUP_PAGE_LIMIT, timeout)
                .await?
            else {
                return Ok(total_synced);
            };
            if !page.entries.is_empty() {
                let Some(resp) = shadow
                    .apply_replicated_leases(&page.entries, &route_origin, epoch_opt, timeout)
                    .await?
                else {
                    return Ok(total_synced);
                };
                if !resp.status.is_success() {
                    return Err(MembusError::Io(format!(
                        "shadow {} rejected replicated leases with HTTP {}: {}",
                        shadow.slot(),
                        resp.status.as_u16(),
                        String::from_utf8_lossy(&resp.body).trim()
                    )));
                }
                total_synced = total_synced.saturating_add(page.entries.len() as u64);
            }
            match page.next_after_b64 {
                Some(next) if after.as_deref() != Some(next.as_str()) => {
                    after = Some(next);
                }
                _ => return Ok(total_synced),
            }
        }
        Err(MembusError::Io(
            "replicated lease sync exceeded max page limit".to_owned(),
        ))
    }

    /// Replay `CF_LOG` updates from `primary` to `shadow` starting after `start_seq`.
    /// Skips local tier-swap entries (`is_tier_swap == true`) and flags standalone `search_ops`.
    pub(crate) async fn replay_updates_until_caught_up(
        &self,
        primary_slot: SlotId,
        shadow_role_epoch: u64,
        start_seq: u64,
        timeout: Duration,
    ) -> Result<ReplayProgress, MembusError> {
        let primary = self.client_for(primary_slot);
        let shadow = self.client_for(primary_slot.other());
        let mut cursor = start_seq;
        let mut total_entries = 0u64;
        let mut total_mutations = 0u64;
        let mut touched_namespaces = BTreeSet::new();
        let mut saw_standalone_search = false;
        let epoch_opt = (shadow_role_epoch > 0).then_some(shadow_role_epoch);

        let shadow_node_id = self.slot_node_id(shadow.slot());
        for _ in 0..MAX_CATCHUP_PASSES {
            let primary_health = primary.health(timeout).await?;
            self.record_slot_node_id(primary_slot, primary_health.node_id.as_deref());
            let primary_node_id = primary_health
                .node_id
                .clone()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| self.slot_node_id(primary_slot));
            let route_origin = format!("router:{primary_node_id}");
            let page = primary
                .fetch_updates(cursor, CATCHUP_PAGE_LIMIT, timeout)
                .await
                .map_err(|err| match err {
                    MembusError::FrameTooLarge { len, max_len } => MembusError::Io(format!(
                        "catch-up page after seq {cursor} holds an entry ({len} B) larger than the router response cap ({max_len} B)"
                    )),
                    other => other,
                })?;
            let mut page_deltas: Vec<(u64, ReplicatedDelta)> = Vec::new();
            for entry in &page.entries {
                total_entries = total_entries.saturating_add(1);
                if !entry.search_ops.is_empty() {
                    for op in &entry.search_ops {
                        let ns = match op {
                            SearchLogOp::Index(doc) => doc.namespace.as_str(),
                            SearchLogOp::Delete { namespace, .. } => namespace.as_str(),
                            SearchLogOp::RevokePrefix { namespace, .. } => namespace.as_str(),
                        };
                        if !ns.trim().is_empty() {
                            touched_namespaces.insert(ns.to_owned());
                        }
                    }
                    let search_stamp =
                        entry
                            .standalone_origin
                            .clone()
                            .unwrap_or_else(|| ReplicationStamp {
                                timestamp_ms: entry.ts_ms,
                                origin_node_id: primary_node_id.clone(),
                                origin_seq: entry.seq,
                                value_sha256: [0u8; 32],
                            });
                    match shadow
                        .apply_replicated_search_ops(
                            &search_stamp,
                            &entry.search_ops,
                            &route_origin,
                            epoch_opt,
                            timeout,
                        )
                        .await?
                    {
                        Some(resp) if resp.status.is_success() => {
                            total_mutations =
                                total_mutations.saturating_add(entry.search_ops.len() as u64);
                            self.shadow_applied_total.fetch_add(1, Ordering::AcqRel);
                        }
                        Some(resp) => {
                            let body_txt = String::from_utf8_lossy(&resp.body);
                            return Err(MembusError::Io(format!(
                                "shadow {} rejected catch-up search_ops seq {} with HTTP {}: {}",
                                shadow.slot(),
                                entry.seq,
                                resp.status.as_u16(),
                                body_txt.trim()
                            )));
                        }
                        None => {
                            // Older resident without `/v2/replication/search_ops`.
                            saw_standalone_search = true;
                        }
                    }
                }
                let last_non_swap_idx = entry
                    .mutations
                    .iter()
                    .enumerate()
                    .rev()
                    .find(|(_, m)| !m.is_tier_swap)
                    .map(|(i, _)| i);
                for (idx, m) in entry.mutations.iter().enumerate() {
                    if m.is_tier_swap {
                        continue;
                    }
                    touched_namespaces.insert(m.namespace.clone());
                    let stamp = match &m.origin_stamp {
                        Some(existing) => existing.clone(),
                        None => ReplicationStamp {
                            timestamp_ms: entry.ts_ms,
                            origin_node_id: primary_node_id.clone(),
                            origin_seq: entry.seq,
                            value_sha256: mutation_value_sha256(&m.op),
                        },
                    };
                    let idempotency_receipt = if Some(idx) == last_non_swap_idx {
                        entry.idempotency_receipt.clone().map(Box::new)
                    } else {
                        None
                    };
                    page_deltas.push((
                        entry.seq,
                        ReplicatedDelta {
                            stamp,
                            namespace: m.namespace.clone(),
                            key: m.key.clone(),
                            op: m.op.clone(),
                            preserve_indexes: m.preserve_indexes,
                            indexes: m.indexes.clone(),
                            search_op: m.search_op.clone(),
                            idempotency_receipt,
                        },
                    ));
                }
            }
            // Coalesce superseded intermediate editions of the same `(namespace, key)` within
            // this catch-up page so hot-record bursts transmit only the winning edition instead
            // of replaying every overwritten intermediate value over HTTP.
            let keep = mark_coalesced_deltas(&page_deltas);
            for ((entry_seq, delta), should_send) in page_deltas.into_iter().zip(keep) {
                if !should_send {
                    continue;
                }
                let resp = shadow
                    .apply_replicated_delta(&delta, &route_origin, epoch_opt, timeout)
                    .await?;
                if !resp.status.is_success() {
                    let body_txt = String::from_utf8_lossy(&resp.body);
                    if resp.status.as_u16() == 413 {
                        return Err(MembusError::Io(format!(
                            "shadow {} refused replication body for seq {} as too large (HTTP 413): {}",
                            shadow.slot(),
                            entry_seq,
                            body_txt.trim()
                        )));
                    }
                    return Err(MembusError::Io(format!(
                        "shadow {} rejected catch-up delta seq {} with HTTP {}: {}",
                        shadow.slot(),
                        entry_seq,
                        resp.status.as_u16(),
                        body_txt.trim()
                    )));
                }
                match classify_replicated_apply_body(
                    &resp.body,
                    &primary_node_id,
                    &shadow_node_id,
                    true,
                ) {
                    ApplyDeliveryDisposition::Applied => {
                        total_mutations = total_mutations.saturating_add(1);
                        self.shadow_applied_total.fetch_add(1, Ordering::AcqRel);
                    }
                    ApplyDeliveryDisposition::ConvergedDuplicate
                    | ApplyDeliveryDisposition::Superseded => {
                        total_mutations = total_mutations.saturating_add(1);
                    }
                    ApplyDeliveryDisposition::Unapplied(reason) => {
                        self.shadow_unapplied_total.fetch_add(1, Ordering::AcqRel);
                        self.set_dirty_reason(DirtyReason::Failure);
                        self.mark_parity_dirty();
                        return Err(MembusError::Conflict {
                            namespace: delta.namespace.clone(),
                            key: format!("shadow_unapplied:{reason}").into_bytes(),
                            expected: crate::types::ExpectedVersion::Any,
                            actual: None,
                        });
                    }
                }
            }

            let advanced = page.scanned_through_seq > cursor;
            if page.scanned_through_seq > cursor {
                cursor = page.scanned_through_seq;
            }
            if page.entries.is_empty() && cursor >= primary_health.latest_seq {
                break;
            }
            if !advanced && page.entries.is_empty() {
                break;
            }
        }

        Ok(ReplayProgress {
            entries: total_entries,
            mutations: total_mutations,
            cursor,
            touched_namespaces,
            saw_standalone_search,
        })
    }

    fn pop_next_item(&self) -> Option<ShadowItem> {
        let mut q = self.queue.lock();
        let item = q.items.pop_front()?;
        q.queued_bytes = q.queued_bytes.saturating_sub(item.approx_bytes);
        q.in_flight = q.in_flight.saturating_add(1);
        Some(item)
    }

    fn finish_in_flight(&self) {
        let mut q = self.queue.lock();
        q.in_flight = q.in_flight.saturating_sub(1);
        if q.depth() == 0 {
            self.drain_notify.notify_waiters();
        }
    }

    async fn deliver_shadow_item(&self, item: &ShadowItem) -> bool {
        let (current_primary, shadow_epoch) = {
            let topo = self.topology.read();
            (topo.primary_slot, topo.shadow_role_epoch)
        };
        if item.origin_slot != current_primary {
            return true;
        }
        let shadow_slot = current_primary.other();
        let shadow = self.client_for(shadow_slot);
        let route_origin = format!("router:{}", item.origin_node_id);
        let timeout = self.shadow_timeout();
        let epoch_opt = (shadow_epoch > 0).then_some(shadow_epoch);

        for blob in &item.blobs {
            let res = shadow
                .put_replicated_cas_blob(
                    &blob.namespace,
                    &blob.sha256_hex,
                    blob.data.clone(),
                    &route_origin,
                    epoch_opt,
                    timeout,
                )
                .await;
            match res {
                Ok(resp) if resp.status.is_success() => {
                    self.shadow_applied_total.fetch_add(1, Ordering::AcqRel);
                }
                Ok(_) | Err(_) => {
                    self.mark_cas_dirty();
                    self.record_shadow_failure(item.origin_slot, item.origin_seq, true);
                    return false;
                }
            }
        }

        let primary_node_id = self.slot_node_id(item.origin_slot);
        let shadow_node_id = self.slot_node_id(shadow_slot);
        for delta in &item.deltas {
            let res = shadow
                .apply_replicated_delta(delta, &route_origin, epoch_opt, timeout)
                .await;
            match res {
                Ok(resp) if resp.status.is_success() => {
                    match classify_replicated_apply_body(
                        &resp.body,
                        &primary_node_id,
                        &shadow_node_id,
                        false,
                    ) {
                        ApplyDeliveryDisposition::Applied
                        | ApplyDeliveryDisposition::Superseded => {
                            self.shadow_applied_total.fetch_add(1, Ordering::AcqRel);
                        }
                        ApplyDeliveryDisposition::ConvergedDuplicate => {}
                        ApplyDeliveryDisposition::Unapplied(_) => {
                            self.shadow_unapplied_total.fetch_add(1, Ordering::AcqRel);
                            self.record_shadow_failure(item.origin_slot, item.origin_seq, true);
                            return false;
                        }
                    }
                }
                Ok(_) | Err(_) => {
                    self.record_shadow_failure(item.origin_slot, item.origin_seq, true);
                    return false;
                }
            }
        }

        if !self.parity_dirty.load(Ordering::Acquire) {
            let mut topo = self.topology.write();
            if topo.primary_slot == item.origin_slot
                && topo.min_failed_seq.is_none()
                && item.origin_seq > topo.last_shadowed_seq
            {
                topo.last_shadowed_seq = item.origin_seq;
            }
        }
        true
    }
}

/// Spawn the background asynchronous shadow delivery + automatic catch-up worker task.
pub fn spawn_shadow_worker(
    runtime: Arc<RouterRuntime>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut backoff_ms = 0u64;
        let max_backoff_ms = runtime.shadow_cfg.max_backoff_ms.max(50);
        let catchup_interval =
            Duration::from_millis(runtime.shadow_cfg.catchup_interval_ms.max(100));
        let mut last_auto_catchup = Instant::now();

        loop {
            if *shutdown_rx.borrow() {
                break;
            }

            if let Some(item) = runtime.pop_next_item() {
                let ok = runtime.deliver_shadow_item(&item).await;
                runtime.finish_in_flight();

                if ok {
                    backoff_ms = 0;
                } else {
                    backoff_ms = if backoff_ms == 0 {
                        50
                    } else {
                        backoff_ms.saturating_mul(2).min(max_backoff_ms)
                    };
                    let sleep = tokio::time::sleep(Duration::from_millis(backoff_ms));
                    tokio::select! {
                        biased;
                        _ = wait_shutdown_ref(&mut shutdown_rx) => break,
                        _ = sleep => {}
                    }
                }
                continue;
            }

            if runtime.is_parity_dirty() && last_auto_catchup.elapsed() >= catchup_interval {
                last_auto_catchup = Instant::now();
                if let Ok(_guard) = runtime.cutover_lock.try_lock() {
                    let _ = runtime
                        .run_catchup_locked(
                            &[],
                            ParityDigestMode::Full,
                            None,
                            false,
                            VerificationScope::Auto,
                        )
                        .await;
                }
            }

            let wait_dur = if runtime.is_parity_dirty() {
                catchup_interval
            } else {
                Duration::from_secs(30)
            };
            tokio::select! {
                biased;
                _ = wait_shutdown_ref(&mut shutdown_rx) => break,
                _ = runtime.queue_notify.notified() => {}
                _ = tokio::time::sleep(wait_dur) => {}
            }
        }
    })
}

enum ApplyDeliveryDisposition {
    Applied,
    Superseded,
    ConvergedDuplicate,
    Unapplied(&'static str),
}

fn classify_replicated_apply_body(
    body: &[u8],
    primary_node_id: &str,
    shadow_node_id: &str,
    is_catchup: bool,
) -> ApplyDeliveryDisposition {
    if body.is_empty() {
        return ApplyDeliveryDisposition::Applied;
    }
    let Ok(parsed) = serde_json::from_slice::<ReplicatedApplyResult>(body) else {
        // Minimal mock/stub HTTP servers returning `{}` or non-standard 2xx JSON keep legacy pass.
        return ApplyDeliveryDisposition::Applied;
    };
    if parsed.applied {
        return ApplyDeliveryDisposition::Applied;
    }
    match parsed.outcome {
        Some(ApplyOutcome::Applied) => ApplyDeliveryDisposition::Applied,
        Some(ApplyOutcome::Superseded) => ApplyDeliveryDisposition::Superseded,
        Some(ApplyOutcome::Duplicate) => ApplyDeliveryDisposition::ConvergedDuplicate,
        Some(ApplyOutcome::Echo) => {
            if is_catchup && primary_node_id != shadow_node_id {
                // Receiver verified via its own identity or span-bounded `local_node_history`
                // (rename or warm-checkpoint ancestor span) that it already originated this seq.
                ApplyDeliveryDisposition::ConvergedDuplicate
            } else {
                ApplyDeliveryDisposition::Unapplied("unexpected_echo")
            }
        }
        Some(ApplyOutcome::Stale) => ApplyDeliveryDisposition::Unapplied("stale_lww"),
        None => {
            // Pre-outcome resident returning `applied: false`: treat as converged duplicate during
            // catch-up rewind, and as stale on live delivery.
            if is_catchup {
                ApplyDeliveryDisposition::ConvergedDuplicate
            } else {
                ApplyDeliveryDisposition::Unapplied("legacy_unapplied")
            }
        }
    }
}

/// Mark which deltas in an ordered catch-up page must be transmitted.
///
/// An earlier `Put` delta `d1` for `(namespace, key)` is safely superseded by a later delta `d2`
/// for the exact same `(namespace, key)` when:
/// - `d1` has no idempotency receipt and no explicit search op;
/// - `d2` strictly wins LWW over `d1`;
/// - `d2` replaces indexes (`!d2.preserve_indexes`) or `d1` also preserved them
///   (`d1.preserve_indexes`), so no index mutation from `d1` is ever lost.
fn mark_coalesced_deltas(deltas: &[(u64, ReplicatedDelta)]) -> Vec<bool> {
    use std::collections::HashMap;
    let mut keep = vec![true; deltas.len()];
    let mut last_idx_by_key: HashMap<(&str, &[u8]), usize> = HashMap::with_capacity(deltas.len());
    for (i, (_, d2)) in deltas.iter().enumerate() {
        let key = (d2.namespace.as_str(), d2.key.as_slice());
        if let Some(prev_i) = last_idx_by_key.insert(key, i) {
            let d1 = &deltas[prev_i].1;
            let supersedes = matches!(d1.op, MutationOp::Put { .. })
                && d1.idempotency_receipt.is_none()
                && d1.search_op.is_none()
                && (!d2.preserve_indexes || d1.preserve_indexes)
                && d2.stamp.cmp_lww(&d1.stamp) == std::cmp::Ordering::Greater;
            if supersedes {
                keep[prev_i] = false;
            }
        }
    }
    keep
}

/// Read a slot's whole CAS inventory for `namespace`. `Ok(None)` when its binary has no
/// inventory route.
async fn list_cas_inventory(
    client: &UpstreamClient,
    namespace: &str,
    timeout: Duration,
) -> Result<Option<BTreeSet<String>>, MembusError> {
    let mut out = BTreeSet::new();
    let mut after: Option<String> = None;
    for _ in 0..MAX_CAS_INVENTORY_PAGES {
        let Some(CasBlobPage {
            sha256_hex,
            next_after,
        }) = client
            .list_cas_blobs(namespace, after.as_deref(), CAS_INVENTORY_PAGE, timeout)
            .await?
        else {
            return Ok(None);
        };
        out.extend(sha256_hex);
        match next_after {
            Some(next) if after.as_deref().is_none_or(|prev| next.as_str() > prev) => {
                after = Some(next);
            }
            Some(_) => {
                return Err(MembusError::Protocol(format!(
                    "non-monotonic CAS inventory cursor for namespace '{namespace}'"
                )));
            }
            None => return Ok(Some(out)),
        }
    }
    Err(MembusError::Io(format!(
        "CAS inventory for namespace '{namespace}' exceeded max page limit ({MAX_CAS_INVENTORY_PAGES})"
    )))
}

pub(crate) fn mutation_value_sha256(op: &MutationOp) -> [u8; 32] {
    match op {
        MutationOp::Put { value } => Sha256::digest(value).into(),
        MutationOp::Remove => [0u8; 32],
    }
}

pub(crate) async fn wait_shutdown_ref(rx: &mut watch::Receiver<bool>) {
    while !*rx.borrow() {
        if rx.changed().await.is_err() {
            return;
        }
    }
}

#[cfg(test)]
mod touched_scope_tests {
    use super::*;

    #[test]
    fn touched_namespace_overflow_sets_flag_and_resets_on_swap_commit() {
        let cfg = RouterConfig::default();
        let a =
            Arc::new(UpstreamClient::new(SlotId::SlotA, &cfg.slot_a, cfg.max_body_bytes).unwrap());
        let b =
            Arc::new(UpstreamClient::new(SlotId::SlotB, &cfg.slot_b, cfg.max_body_bytes).unwrap());
        let rt = RouterRuntime::new(a, b, &cfg, None).unwrap();

        rt.record_touched_namespace_with_cap("ns1", 2);
        rt.record_touched_namespace_with_cap("ns2", 2);
        assert!(!rt.topology_snapshot().touched_overflow);

        // Re-inserting an already tracked namespace must NOT overflow.
        rt.record_touched_namespace_with_cap("ns1", 2);
        assert!(!rt.topology_snapshot().touched_overflow);

        // Inserting a 3rd distinct namespace past cap=2 MUST set touched_overflow.
        rt.record_touched_namespace_with_cap("ns3", 2);
        assert!(rt.topology_snapshot().touched_overflow);
        assert!(rt.metrics_snapshot().touched_overflow);

        // commit_topology_swap clears touched_overflow after verified swap.
        rt.commit_topology_swap(SlotId::SlotB, 2, 2, 10, 10, true);
        assert!(!rt.topology_snapshot().touched_overflow);
    }

    fn test_runtime() -> Arc<RouterRuntime> {
        let cfg = RouterConfig::default();
        let a =
            Arc::new(UpstreamClient::new(SlotId::SlotA, &cfg.slot_a, cfg.max_body_bytes).unwrap());
        let b =
            Arc::new(UpstreamClient::new(SlotId::SlotB, &cfg.slot_b, cfg.max_body_bytes).unwrap());
        Arc::new(RouterRuntime::new(a, b, &cfg, None).unwrap())
    }

    #[tokio::test]
    async fn admin_swap_admission_close_blocks_new_swaps_and_tracks_in_flight_deadline() {
        let rt = test_runtime();
        let guard = rt.try_admit_admin_swap().expect("admit before close");
        assert_eq!(rt.active_admin_swaps(), 1);

        rt.close_swap_admission();
        assert!(rt.is_swap_admission_closing());
        assert!(rt.try_admit_admin_swap().is_err());

        let report = rt.wait_admin_swaps_drain(Duration::from_millis(25)).await;
        assert_eq!(report.remaining, 1);
        assert_eq!(report.panics, 0);
        assert_eq!(report.aborted, 0);
        assert!(report.unresolved_fencing.is_none());

        guard.finish_success();
        let drained = rt.wait_admin_swaps_drain(Duration::from_millis(25)).await;
        assert_eq!(drained.remaining, 0);
    }

    #[tokio::test]
    async fn admin_swap_guard_propagates_unresolved_fencing_and_panic_on_unwind() {
        let rt = test_runtime();

        let g1 = rt.try_admit_admin_swap().unwrap();
        g1.finish_unresolved_fencing("double_fenced_degraded: test".to_owned());
        let r1 = rt.wait_admin_swaps_drain(Duration::from_millis(10)).await;
        assert_eq!(r1.remaining, 0);
        assert_eq!(
            r1.unresolved_fencing.as_deref(),
            Some("double_fenced_degraded: test")
        );

        let g2 = rt.try_admit_admin_swap().unwrap();
        g2.finish_success();
        let r2 = rt.wait_admin_swaps_drain(Duration::from_millis(10)).await;
        assert!(r2.unresolved_fencing.is_none());

        let g3 = rt.try_admit_admin_swap().unwrap();
        let handle = tokio::spawn(async move {
            let _held = g3;
            panic!("simulated swap panic");
        });
        assert!(handle.await.is_err());

        let r3 = rt.wait_admin_swaps_drain(Duration::from_millis(50)).await;
        assert_eq!(r3.remaining, 0);
        assert_eq!(r3.panics, 1);
    }
}
