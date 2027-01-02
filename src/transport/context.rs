//! Shared server state, configuration and admission for every transport.

use super::leases::LeaseRenewals;
use super::observations::{PostingGapWrites, UnknownRequestFields};
use super::role_policy::{RolePolicy, WriteKind, WritePermit, DEFAULT_ROLE_DRAIN_TIMEOUT};
use crate::{
    auth::{AuthConfig, AuthStore, LeaseManager},
    catalog::CollectionCatalog,
    protocol::DEFAULT_MAX_FRAME_BODY,
    search::SearchEngine,
    signals::SignalBroker,
    storage::{
        cluster::pins::{CutPins, DEFAULT_MAX_CUT_PINS, DEFAULT_MAX_CUT_TTL_MS},
        StorageEngine,
    },
    types::{HealthStatus, MembusError, OsCacheSamplerStatus, SlotRole, SlotRoleState},
};
use std::{
    path::PathBuf,
    sync::{
        atomic::{AtomicU64, AtomicUsize, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Configuration for the multiplexed async server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerConfig {
    pub max_frame_body: usize,
    pub max_in_flight_per_conn: usize,
    pub max_snapshots_per_conn: usize,
    pub snapshot_ttl: Duration,
    pub max_subscriptions_per_conn: usize,
    pub outbound_queue_capacity: usize,
    /// Optional root directory restricting `Request::Checkpoint` destinations.
    /// When `None`, remote checkpoint RPCs are refused.
    pub checkpoint_root: Option<PathBuf>,
    /// Global maximum concurrent in-flight HTTP/REST data-plane requests.
    pub max_http_in_flight: usize,
    /// Independent cap for HTTP role transitions.
    pub max_http_control_in_flight: usize,
    /// Reject unknown top-level JSON fields on observed HTTP routes.
    pub strict_request_fields: bool,
    /// Maximum queued and running HTTP KV and transaction write workers.
    pub max_http_write_workers: usize,
    /// Global maximum concurrent active SSE, WebSocket, and binary subscription streams.
    pub max_active_streams: usize,
    /// Optional timeout applied to blocking scan, index, graph, and search queries.
    pub query_timeout: Option<Duration>,
    /// Maximum duration an unauthenticated binary connection may remain idle before authenticating
    /// when `AuthMode::Enforced` is active.
    pub preauth_timeout: Duration,
    /// Break-glass override permitting non-loopback listener binds without both Auth and TLS.
    pub allow_insecure_non_loopback: bool,
    /// Allow unauthenticated `GET /v2/health` liveness/readiness probes even when `AuthMode::Enforced`.
    pub public_health_probe: bool,
    /// Default runtime slot role initialized on fresh storage (`Active` by default).
    /// Existing storage preserves its persisted `CF_META` (`sys:slot_role`) state across restarts.
    pub initial_slot_role: SlotRole,
    /// Optional explicit node/slot identifier used for parity digests and replication echo-loop guards.
    pub node_id: Option<String>,
    /// Maximum simultaneously retained paginated read cuts (shared by pinned scans and
    /// multi-page `batch-neighbors`). Underlying MVCC snapshots are deduplicated by cut.
    pub max_cut_pins: usize,
    /// Maximum retention TTL (ms) for a single pinned read cut.
    pub max_cut_ttl_ms: u64,
    /// Maximum time an SSE `/v2/signals/{ns}/stream` task waits for a stalled client to drain
    /// before closing the stream and releasing its global stream permit.
    pub sse_send_stall: Duration,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            max_frame_body: DEFAULT_MAX_FRAME_BODY,
            max_in_flight_per_conn: 2048,
            max_snapshots_per_conn: 64,
            snapshot_ttl: Duration::from_secs(300),
            max_subscriptions_per_conn: 256,
            outbound_queue_capacity: 4096,
            checkpoint_root: None,
            max_http_in_flight: 1024,
            max_http_control_in_flight: 4,
            strict_request_fields: false,
            max_http_write_workers: 512,
            max_active_streams: 1024,
            query_timeout: Some(Duration::from_secs(30)),
            preauth_timeout: Duration::from_secs(10),
            allow_insecure_non_loopback: false,
            public_health_probe: false,
            initial_slot_role: SlotRole::Active,
            node_id: None,
            max_cut_pins: DEFAULT_MAX_CUT_PINS,
            max_cut_ttl_ms: DEFAULT_MAX_CUT_TTL_MS,
            sse_send_stall: Duration::from_secs(30),
        }
    }
}

/// RAII guard holding one global active stream slot (SSE, WS, or binary subscription).
pub(crate) struct StreamGuard {
    counter: Arc<AtomicUsize>,
    _permit: OwnedSemaphorePermit,
}

impl Drop for StreamGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Shared runtime state owned by a running [`MembusServer`] across binary, HTTP, WS, and SSE transports.
#[derive(Clone)]
pub struct ServerContext {
    pub(crate) storage: Arc<dyn StorageEngine>,
    pub(crate) broker: Arc<SignalBroker>,
    pub(crate) auth: Arc<AuthStore>,
    /// Captured before resolving the caller, carried into queued blocking work.
    pub(super) auth_generation: u64,
    pub(crate) leases: Arc<LeaseManager>,
    pub(crate) catalog: Arc<CollectionCatalog>,
    pub(crate) search: Option<Arc<SearchEngine>>,
    pub(crate) os_cache_sampler: Option<Arc<parking_lot::RwLock<OsCacheSamplerStatus>>>,
    pub(crate) config: ServerConfig,
    pub(crate) node_id: Arc<String>,
    pub(super) role_policy: Arc<RolePolicy>,
    pub(crate) active_connections: Arc<AtomicUsize>,
    pub(crate) active_streams: Arc<AtomicUsize>,
    pub(crate) stream_sem: Arc<Semaphore>,
    pub(crate) http_in_flight_sem: Arc<Semaphore>,
    pub(crate) http_control_in_flight_sem: Arc<Semaphore>,
    pub(crate) http_write_sem: Arc<Semaphore>,
    pub(crate) unknown_request_fields: Arc<UnknownRequestFields>,
    /// Record writes with declared `relations` and no edges (flag-only; see `posting_gap`).
    pub(crate) posting_gap_writes: Arc<PostingGapWrites>,
    /// Retained MVCC views backing cut-bound continuation cursors.
    pub(crate) cut_pins: Arc<CutPins>,
    /// Per-key turn-taking for server-side record patches.
    pub(crate) record_patch_locks: Arc<super::helpers::KeyStripes>,
    /// Shared resident-wide lease renewal admission gate and worker pool (HTTP + binary).
    pub(crate) renewals: Arc<LeaseRenewals>,
    /// Resident-wide monotonic snapshot ID allocator preventing cross-connection ID aliasing.
    pub(crate) next_snapshot_id: Arc<AtomicU64>,
    /// Lock-free Prometheus metrics for the HTTP server (`/metrics`).
    pub(crate) http_metrics: Arc<crate::transport::http::metrics::HttpMetrics>,
}

/// Both guards live through the storage operation, even after a client disconnects.
pub(crate) struct MutationPermit<'a> {
    _policy: crate::auth::tenant::AuthPolicyGuard<'a>,
    _role: WritePermit<'a>,
}

impl ServerContext {
    fn acquire_mutation(
        &self,
        kind: WriteKind,
        epoch: Option<u64>,
    ) -> Result<MutationPermit<'_>, MembusError> {
        Ok(MutationPermit {
            _policy: self.auth.write_policy(self.auth_generation)?,
            _role: self.role_policy.acquire(kind, epoch)?,
        })
    }

    pub fn new(
        storage: Arc<dyn StorageEngine>,
        broker: Arc<SignalBroker>,
        config: ServerConfig,
    ) -> Self {
        let leases = Arc::new(LeaseManager::new(Arc::clone(&storage)));
        let catalog = Arc::new(CollectionCatalog::new(Arc::clone(&storage)));
        let stream_sem = Arc::new(Semaphore::new(config.max_active_streams.max(1)));
        let http_in_flight_sem = Arc::new(Semaphore::new(config.max_http_in_flight.max(1)));
        let http_control_in_flight_sem =
            Arc::new(Semaphore::new(config.max_http_control_in_flight.max(1)));
        let http_write_sem = Arc::new(Semaphore::new(config.max_http_write_workers.max(1)));
        let node_id = config
            .node_id
            .clone()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("node-{:016x}", storage.epoch()));
        let _ = storage.register_local_node_id(&node_id);
        let role_policy = Arc::new(RolePolicy::new(storage.as_ref(), config.initial_slot_role));
        let cut_pins = Arc::new(CutPins::new(config.max_cut_pins, config.max_cut_ttl_ms));
        Self {
            storage,
            broker,
            auth: Arc::new(AuthStore::disabled()),
            auth_generation: 1,
            leases,
            catalog,
            search: None,
            os_cache_sampler: None,
            config,
            node_id: Arc::new(node_id),
            role_policy,
            active_connections: Arc::new(AtomicUsize::new(0)),
            active_streams: Arc::new(AtomicUsize::new(0)),
            stream_sem,
            http_in_flight_sem,
            http_control_in_flight_sem,
            http_write_sem,
            unknown_request_fields: Arc::default(),
            posting_gap_writes: Arc::default(),
            cut_pins,
            record_patch_locks: Arc::default(),
            renewals: Arc::new(LeaseRenewals::new()),
            next_snapshot_id: Arc::new(AtomicU64::new(1)),
            http_metrics: Arc::default(),
        }
    }

    pub fn with_auth(mut self, auth: AuthConfig) -> Self {
        self.auth = Arc::new(AuthStore::new(auth));
        self.auth_generation = self.auth.generation();
        self
    }

    pub fn with_auth_store(mut self, auth: Arc<AuthStore>) -> Self {
        self.auth_generation = auth.generation();
        self.auth = auth;
        self
    }

    pub fn auth_store(&self) -> Arc<AuthStore> {
        Arc::clone(&self.auth)
    }

    pub fn catalog(&self) -> Arc<CollectionCatalog> {
        Arc::clone(&self.catalog)
    }

    pub fn with_search(mut self, search: Arc<SearchEngine>) -> Self {
        self.search = Some(search);
        self
    }

    pub fn with_os_cache_sampler(
        mut self,
        status: Arc<parking_lot::RwLock<OsCacheSamplerStatus>>,
    ) -> Self {
        self.os_cache_sampler = Some(status);
        self
    }

    pub fn with_node_id(mut self, node_id: impl Into<String>) -> Self {
        let id = node_id.into();
        if !id.is_empty() {
            let _ = self.storage.register_local_node_id(&id);
            self.node_id = Arc::new(id);
        }
        self
    }

    pub fn node_id(&self) -> &str {
        self.node_id.as_str()
    }

    pub fn active_connections(&self) -> usize {
        self.active_connections.load(Ordering::Acquire)
    }

    pub fn active_streams(&self) -> usize {
        self.active_streams.load(Ordering::Acquire)
    }

    pub(crate) fn try_acquire_stream_guard(&self) -> Result<StreamGuard, MembusError> {
        let permit = Arc::clone(&self.stream_sem)
            .try_acquire_owned()
            .map_err(|_| MembusError::Busy {
                retry_after_ms: 10,
                reason: format!(
                    "global active stream limit reached ({})",
                    self.config.max_active_streams.max(1)
                ),
            })?;
        self.active_streams.fetch_add(1, Ordering::AcqRel);
        Ok(StreamGuard {
            counter: Arc::clone(&self.active_streams),
            _permit: permit,
        })
    }

    pub fn health_status(&self) -> HealthStatus {
        let (search_ingest_deferred_total, search_dirty, search_overlay_entries) =
            self.search.as_ref().map_or((0, false, None), |s| {
                (
                    s.deferred_ingest_total(),
                    s.is_dirty(),
                    Some(s.overlay_len()),
                )
            });
        let os_cache_sampler = self
            .os_cache_sampler
            .as_ref()
            .map(|status| status.read().clone());
        let os_cache_stats = self.storage.os_cache_stats();
        let tier_read_stats = self.storage.tier_read_stats();
        let role_state = self.slot_role_state();
        let (unknown_request_fields_total, unknown_request_fields, unknown_request_fields_admitted) =
            self.unknown_request_fields.snapshot();
        let (posting_gap_writes_total, posting_gap_writes) = self.posting_gap_writes.snapshot();
        HealthStatus {
            node_id: Some(self.node_id().to_owned()),
            epoch: self.storage.epoch(),
            latest_seq: self.storage.latest_seq(),
            log_horizon_seq: self.storage.log_horizon_seq(),
            in_flight_ops: self.storage.in_flight_ops(),
            in_flight_bytes: self.storage.in_flight_bytes(),
            active_connections: self.active_connections(),
            active_subscriptions: self.broker.active_subscriptions(),
            active_snapshots: self.storage.active_snapshots(),
            active_streams: self.active_streams(),
            search_ingest_deferred_total,
            search_dirty,
            search_overlay_entries,
            os_cache_sampler,
            os_cache_stats,
            tier_read_stats,
            lease_renewal_refusals: self.renewals.refusals(),
            slot_role: role_state.role,
            role_epoch: role_state.role_epoch,
            slot_role_flag_ignored: self.slot_role_flag_ignored().then_some(true),
            unknown_request_fields_total,
            unknown_request_fields,
            unknown_request_fields_admitted,
            posting_gap_writes_total,
            posting_gap_writes,
        }
    }
}

impl ServerContext {
    pub fn slot_role_state(&self) -> SlotRoleState {
        self.role_policy.state()
    }

    pub fn slot_role_flag_ignored(&self) -> bool {
        self.role_policy.flag_ignored()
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
        self.role_policy.transition(
            self.storage.as_ref(),
            expected_role,
            expected_role_epoch,
            new_role,
            deadline,
        )
    }

    /// Enforce slot-role write fencing for normal client data-plane mutations.
    pub fn check_client_write_allowed(
        &self,
        supplied_role_epoch: Option<u64>,
    ) -> Result<SlotRoleState, MembusError> {
        self.role_policy
            .check(WriteKind::Client, supplied_role_epoch)
    }

    /// Admit a client write under the current role until its storage commit completes.
    pub(crate) fn acquire_client_write_fence(
        &self,
        supplied_role_epoch: Option<u64>,
    ) -> Result<MutationPermit<'_>, MembusError> {
        self.acquire_mutation(WriteKind::Client, supplied_role_epoch)
    }

    /// Enforce slot-role fencing for authenticated replicated delta application.
    pub fn check_replicated_apply_allowed(
        &self,
        supplied_role_epoch: Option<u64>,
    ) -> Result<SlotRoleState, MembusError> {
        self.role_policy
            .check(WriteKind::Replication, supplied_role_epoch)
    }

    /// Admit replicated apply under the current role until its commit completes.
    pub(crate) fn acquire_replicated_apply_fence(
        &self,
        supplied_role_epoch: Option<u64>,
    ) -> Result<MutationPermit<'_>, MembusError> {
        self.acquire_mutation(WriteKind::Replication, supplied_role_epoch)
    }

    /// Enforce slot-role fencing for catalog registration and migration metadata writes.
    /// Permits `Active` and `Shadow`; rejects `ReadOnly` (409), `Draining` (503), and stale epochs.
    pub fn check_catalog_write_allowed(
        &self,
        supplied_role_epoch: Option<u64>,
    ) -> Result<SlotRoleState, MembusError> {
        self.role_policy
            .check(WriteKind::Catalog, supplied_role_epoch)
    }

    /// Admit a catalog write under the current role until its commit completes.
    pub(crate) fn acquire_catalog_write_fence(
        &self,
        supplied_role_epoch: Option<u64>,
    ) -> Result<MutationPermit<'_>, MembusError> {
        self.acquire_mutation(WriteKind::Catalog, supplied_role_epoch)
    }
}
