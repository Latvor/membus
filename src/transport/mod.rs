#[cfg(feature = "server")]
pub mod connection;
#[cfg(feature = "server")]
pub(crate) mod helpers;
#[cfg(feature = "server")]
pub mod http;
mod listener;
pub mod named_pipe;
#[cfg(feature = "server")]
mod role_policy;
pub mod tcp;
pub mod tls;
#[cfg(feature = "server")]
pub mod write_coord;

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

use crate::types::MembusError;
pub use listener::Endpoint;
pub use named_pipe::validate_local_pipe_name;
pub(crate) use tls::connect_tcp_tls as connect_tls_endpoint;
pub use tls::TlsClientConfig;

#[cfg(feature = "server")]
pub use self::{
    listener::{validate_listener_bind_security, ServerHandle},
    role_policy::META_KEY_SLOT_ROLE,
    tls::TlsServerConfig,
    write_coord::CoordinatedCommit,
};
#[cfg(feature = "server")]
use crate::{
    auth::{AuthConfig, AuthStore, LeaseManager},
    catalog::CollectionCatalog,
    protocol::DEFAULT_MAX_FRAME_BODY,
    search::SearchEngine,
    signals::SignalBroker,
    storage::{cluster::pins::CutPins, StorageEngine},
    types::{AuthMode, HealthStatus, OsCacheSamplerStatus, SlotRole},
};
#[cfg(feature = "server")]
use role_policy::RolePolicy;
#[cfg(feature = "server")]
use std::{
    net::SocketAddr,
    path::PathBuf,
    sync::{
        atomic::{AtomicU64, AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};
#[cfg(feature = "server")]
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

#[cfg(feature = "server")]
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
    /// Maximum time an SSE `/v2/signals/{ns}/stream` task waits for a stalled client to drain
    /// before closing the stream and releasing its global stream permit.
    pub sse_send_stall: Duration,
}

#[cfg(feature = "server")]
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
            max_http_write_workers: 128,
            max_active_streams: 1024,
            query_timeout: Some(Duration::from_secs(30)),
            preauth_timeout: Duration::from_secs(10),
            allow_insecure_non_loopback: false,
            public_health_probe: false,
            initial_slot_role: SlotRole::Active,
            node_id: None,
            sse_send_stall: Duration::from_secs(30),
        }
    }
}

#[cfg(feature = "server")]
/// RAII guard holding one global active stream slot (SSE, WS, or binary subscription).
pub(crate) struct StreamGuard {
    counter: Arc<AtomicUsize>,
    _permit: OwnedSemaphorePermit,
}

#[cfg(feature = "server")]
impl Drop for StreamGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

#[cfg(feature = "server")]
/// Shared runtime state owned by a running [`MembusServer`] across binary, HTTP, WS, and SSE transports.
#[derive(Clone)]
pub struct ServerContext {
    pub(crate) storage: Arc<dyn StorageEngine>,
    pub(crate) broker: Arc<SignalBroker>,
    pub(crate) auth: Arc<AuthStore>,
    pub(crate) leases: Arc<LeaseManager>,
    pub(crate) catalog: Arc<CollectionCatalog>,
    pub(crate) search: Option<Arc<SearchEngine>>,
    pub(crate) os_cache_sampler: Option<Arc<parking_lot::RwLock<OsCacheSamplerStatus>>>,
    pub(crate) config: ServerConfig,
    pub(crate) node_id: Arc<String>,
    role_policy: Arc<RolePolicy>,
    pub(crate) active_connections: Arc<AtomicUsize>,
    pub(crate) active_streams: Arc<AtomicUsize>,
    pub(crate) stream_sem: Arc<Semaphore>,
    pub(crate) http_in_flight_sem: Arc<Semaphore>,
    pub(crate) http_control_in_flight_sem: Arc<Semaphore>,
    pub(crate) http_write_sem: Arc<Semaphore>,
    pub(crate) unknown_request_fields: Arc<http::UnknownRequestFields>,
    /// Record writes with declared `relations` and no edges (flag-only; see `posting_gap`).
    pub(crate) posting_gap_writes: Arc<http::PostingGapWrites>,
    /// Retained MVCC views backing cut-bound continuation cursors.
    pub(crate) cut_pins: Arc<CutPins>,
    /// Per-key turn-taking for server-side record patches.
    pub(crate) record_patch_locks: Arc<helpers::KeyStripes>,
    /// Shared resident-wide lease renewal admission gate and worker pool (HTTP + binary).
    pub(crate) renewals: Arc<http::leases::LeaseRenewals>,
    /// Resident-wide monotonic snapshot ID allocator preventing cross-connection ID aliasing.
    pub(crate) next_snapshot_id: Arc<AtomicU64>,
}

#[cfg(feature = "server")]
impl ServerContext {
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
        Self {
            storage,
            broker,
            auth: Arc::new(AuthStore::disabled()),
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
            cut_pins: Arc::new(CutPins::default()),
            record_patch_locks: Arc::default(),
            renewals: Arc::new(http::leases::LeaseRenewals::new()),
            next_snapshot_id: Arc::new(AtomicU64::new(1)),
        }
    }

    pub fn with_auth(mut self, auth: AuthConfig) -> Self {
        self.auth = Arc::new(AuthStore::new(auth));
        self
    }

    pub fn with_auth_store(mut self, auth: Arc<AuthStore>) -> Self {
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

#[cfg(feature = "server")]
/// Entrypoint for binding multiplexed Membus v2 listeners (TCP, TLS/mTLS, Named Pipe, Axum HTTP/2+WS+SSE).
pub struct MembusServer {
    ctx: ServerContext,
}

#[cfg(feature = "server")]
impl MembusServer {
    pub fn new(
        storage: Arc<dyn StorageEngine>,
        broker: Arc<SignalBroker>,
        config: ServerConfig,
    ) -> Self {
        Self {
            ctx: ServerContext::new(storage, broker, config),
        }
    }

    pub fn from_context(ctx: ServerContext) -> Self {
        Self { ctx }
    }

    pub fn with_auth(mut self, auth: AuthConfig) -> Self {
        self.ctx = self.ctx.with_auth(auth);
        self
    }

    pub fn with_auth_store(mut self, auth: Arc<AuthStore>) -> Self {
        self.ctx = self.ctx.with_auth_store(auth);
        self
    }

    pub fn auth_store(&self) -> Arc<AuthStore> {
        self.ctx.auth_store()
    }

    pub fn with_search(mut self, search: Arc<SearchEngine>) -> Self {
        self.ctx = self.ctx.with_search(search);
        self
    }

    pub fn with_os_cache_sampler(
        mut self,
        status: Arc<parking_lot::RwLock<OsCacheSamplerStatus>>,
    ) -> Self {
        self.ctx = self.ctx.with_os_cache_sampler(status);
        self
    }

    pub fn with_node_id(mut self, node_id: impl Into<String>) -> Self {
        self.ctx = self.ctx.with_node_id(node_id);
        self
    }

    pub fn context(&self) -> &ServerContext {
        &self.ctx
    }

    pub async fn bind_tcp(&self, addr: SocketAddr) -> Result<ServerHandle, MembusError> {
        validate_listener_bind_security(
            "binary TCP",
            addr,
            self.ctx.auth.mode() == AuthMode::Enforced,
            false,
            self.ctx.config.allow_insecure_non_loopback,
        )?;
        tcp::spawn_tcp_listener(addr, self.ctx.clone()).await
    }

    pub async fn bind_tcp_tls(
        &self,
        addr: SocketAddr,
        tls_cfg: &TlsServerConfig,
    ) -> Result<ServerHandle, MembusError> {
        validate_listener_bind_security(
            "binary TCP/TLS",
            addr,
            self.ctx.auth.mode() == AuthMode::Enforced,
            true,
            self.ctx.config.allow_insecure_non_loopback,
        )?;
        tls::spawn_tls_tcp_listener(addr, tls_cfg, self.ctx.clone()).await
    }

    pub async fn bind_http(&self, addr: SocketAddr) -> Result<ServerHandle, MembusError> {
        validate_listener_bind_security(
            "HTTP",
            addr,
            self.ctx.auth.mode() == AuthMode::Enforced,
            false,
            self.ctx.config.allow_insecure_non_loopback,
        )?;
        http::spawn_http_listener(addr, self.ctx.clone()).await
    }

    pub async fn bind_http_tls(
        &self,
        addr: SocketAddr,
        tls_cfg: &TlsServerConfig,
    ) -> Result<ServerHandle, MembusError> {
        validate_listener_bind_security(
            "HTTPS",
            addr,
            self.ctx.auth.mode() == AuthMode::Enforced,
            true,
            self.ctx.config.allow_insecure_non_loopback,
        )?;
        http::spawn_http_tls_listener(addr, tls_cfg, self.ctx.clone()).await
    }

    pub async fn bind_named_pipe(&self, pipe_name: &str) -> Result<ServerHandle, MembusError> {
        named_pipe::spawn_named_pipe_listener(pipe_name.to_owned(), self.ctx.clone()).await
    }
}

/// Platform-unified bidirectional async stream dialed by [`connect_endpoint`].
pub enum TransportStream {
    Tcp(TcpStream),
    TcpTls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
    #[cfg(windows)]
    NamedPipe(tokio::net::windows::named_pipe::NamedPipeClient),
}

impl AsyncRead for TransportStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_read(cx, buf),
            Self::TcpTls(s) => Pin::new(s).poll_read(cx, buf),
            #[cfg(windows)]
            Self::NamedPipe(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for TransportStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_write(cx, buf),
            Self::TcpTls(s) => Pin::new(s).poll_write(cx, buf),
            #[cfg(windows)]
            Self::NamedPipe(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_flush(cx),
            Self::TcpTls(s) => Pin::new(s).poll_flush(cx),
            #[cfg(windows)]
            Self::NamedPipe(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_shutdown(cx),
            Self::TcpTls(s) => Pin::new(s).poll_shutdown(cx),
            #[cfg(windows)]
            Self::NamedPipe(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

/// Connect to a plaintext TCP or Windows Named Pipe [`Endpoint`].
pub async fn connect_endpoint(endpoint: &Endpoint) -> Result<TransportStream, MembusError> {
    match endpoint {
        Endpoint::Tcp(addr) => Ok(TransportStream::Tcp(tcp::connect_tcp(*addr).await?)),
        Endpoint::NamedPipe(pipe_name) => named_pipe::connect_named_pipe_stream(pipe_name).await,
        Endpoint::TcpTls(_) => Err(MembusError::InvalidArgument(
            "use Client::connect_tcp_tls with TlsClientConfig for TcpTls endpoints".to_owned(),
        )),
        Endpoint::Http(_) | Endpoint::HttpTls(_) => Err(MembusError::InvalidArgument(
            "Http/HttpTls endpoints use HTTP/WS/SSE rather than binary membus/2 framing".to_owned(),
        )),
    }
}
