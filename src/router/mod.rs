//! Reusable primary-isolated multi-route A/B write-tee gateway for Membus v2.
//!
//! Data and admin routes use the router runtime, which owns the upstream clients and shadow queue.

pub mod admin;
pub mod coalesce;
pub mod config;
pub mod cutover_hold;
mod endpoint;
mod http_headers;
pub mod local_ipc;
pub mod proxy;
mod route_effect;
pub mod shadow_queue;
pub mod shard_map;
mod slot;
mod stream;
pub mod upstream;

use std::future::Future;
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::types::MembusError;

pub use coalesce::{CoalesceMetrics, DEFAULT_COALESCE_WINDOW_MS, MAX_COALESCE_WINDOW_MS};
pub use config::{
    load_secret_file, parse_router_args, parse_router_args_with_env, router_usage_text,
    validate_router_bind_security, validate_router_config, CutoverHoldConfig, RouterCliCommand,
    RouterConfig, ShadowQueueConfig, ShardRouteConfig, SlotEndpointConfig, SlotId,
    DEFAULT_H2_LANES, DEFAULT_MAX_IN_FLIGHT, DEFAULT_ROUTER_DRAIN_TIMEOUT, MAX_H2_LANES,
};
pub use cutover_hold::{CutoverHoldError, CutoverHoldGate, CutoverHoldGuard, CutoverHoldMetrics};
pub use shadow_queue::{
    CasParityResult, CasParityStatus, CasSyncReport, CatchupReport, DirtyReason,
    NamespaceParityResult, ParityCheckReport, RouterMetricsSnapshot, RouterRuntime, ShadowBlob,
    ShadowEnqueueStatus, VerificationScope, VerifiedParityRecord,
};
pub use upstream::{CasBlobPage, UpstreamClient, UpstreamResponse};

/// Running handle to a live [`AbRouterServer`] exposing separate data and admin listeners.
pub struct RouterHandle {
    data_addr: SocketAddr,
    admin_addr: SocketAddr,
    data_pipe: Option<String>,
    data_uds: Option<PathBuf>,
    runtime: Arc<RouterRuntime>,
    coalescer: Arc<coalesce::ReadCoalescer>,
    listener_shutdown_tx: watch::Sender<bool>,
    worker_shutdown_tx: watch::Sender<bool>,
    data_task: Option<JoinHandle<()>>,
    pipe_task: Option<JoinHandle<()>>,
    uds_task: Option<JoinHandle<()>>,
    admin_task: Option<JoinHandle<()>>,
    worker_task: Option<JoinHandle<()>>,
}

impl RouterHandle {
    pub fn data_addr(&self) -> SocketAddr {
        self.data_addr
    }

    pub fn admin_addr(&self) -> SocketAddr {
        self.admin_addr
    }

    pub fn data_pipe(&self) -> Option<&str> {
        self.data_pipe.as_deref()
    }

    pub fn data_uds(&self) -> Option<&Path> {
        self.data_uds.as_deref()
    }

    pub fn coalesce_metrics(&self) -> CoalesceMetrics {
        self.coalescer.metrics()
    }

    pub fn runtime(&self) -> &Arc<RouterRuntime> {
        &self.runtime
    }

    /// Trigger graceful shutdown in strict drain order:
    /// 1. Atomically close swap admission, stop accepting new HTTP traffic, and drain
    ///    `data_task` + `admin_task`.
    /// 2. Wait for all admitted admin swap tasks (including detached swaps and lock waiters)
    ///    to reach a terminal outcome while `worker_task` remains available.
    /// 3. Flush remaining queued shadow deltas within the remaining drain budget.
    /// 4. Stop and join `worker_task`.
    pub async fn shutdown_with_timeout(mut self, timeout: Duration) -> Result<(), MembusError> {
        let deadline = Instant::now() + timeout;
        let mut errors = Vec::new();

        // Phase 1: Close admin swap admission atomically, then drain data and admin listeners.
        self.runtime.close_swap_admission();
        let _ = self.listener_shutdown_tx.send(true);
        for (label, slot) in [
            ("data listener", &mut self.data_task),
            ("pipe listener", &mut self.pipe_task),
            ("uds listener", &mut self.uds_task),
            ("admin listener", &mut self.admin_task),
        ] {
            if let Some(mut handle) = slot.take() {
                let budget = deadline
                    .saturating_duration_since(Instant::now())
                    .max(Duration::from_millis(50));
                match tokio::time::timeout(budget, &mut handle).await {
                    Ok(Ok(())) => {}
                    Ok(Err(err)) => {
                        errors.push(format!("{label} panicked during shutdown: {err}"));
                    }
                    Err(_) => {
                        handle.abort();
                        errors.push(format!("{label} drain timed out after {budget:?}"));
                    }
                }
            }
        }

        // Phase 2: Wait for admitted cutovers/rollbacks (including detached swaps whose HTTP
        // caller disconnected and queued lock waiters) while the shadow worker is still running.
        // Never abort an in-flight fenced swap to claim clean shutdown.
        let swap_budget = deadline.saturating_duration_since(Instant::now());
        let swap_report = self.runtime.wait_admin_swaps_drain(swap_budget).await;
        if swap_report.remaining > 0 {
            errors.push(format!(
                "{} admitted admin swap task(s) still in flight at the drain deadline; \
                 topology recovery responsibility retained",
                swap_report.remaining
            ));
        }
        if swap_report.panics > 0 {
            errors.push(format!(
                "{} admitted admin swap task(s) panicked before reaching a terminal outcome; \
                 topology recovery responsibility retained",
                swap_report.panics
            ));
        }
        if swap_report.aborted > 0 {
            errors.push(format!(
                "{} admitted admin swap task(s) terminated without a terminal outcome; \
                 topology recovery responsibility retained",
                swap_report.aborted
            ));
        }
        if let Some(detail) = swap_report.unresolved_fencing {
            errors.push(format!(
                "admitted admin swap ended with unresolved fencing ({detail}); \
                 topology recovery responsibility retained"
            ));
        }

        // Phase 3: Allow the shadow worker to flush queued items within remaining budget. What is
        // still queued once the worker has stopped is judged after phase 4.
        let flush_budget = deadline
            .saturating_duration_since(Instant::now())
            .min(Duration::from_secs(5));
        if !flush_budget.is_zero() {
            let _ = self.runtime.wait_shadow_queue_drain(flush_budget).await;
        }

        // Phase 4: Signal and join the background shadow worker.
        let _ = self.worker_shutdown_tx.send(true);
        if let Some(mut handle) = self.worker_task.take() {
            let budget = deadline
                .saturating_duration_since(Instant::now())
                .max(Duration::from_millis(50));
            match tokio::time::timeout(budget, &mut handle).await {
                Ok(Ok(())) => {}
                Ok(Err(err)) => {
                    errors.push(format!("shadow worker panicked during shutdown: {err}"));
                }
                Err(_) => {
                    handle.abort();
                    errors.push(format!("shadow worker drain timed out after {budget:?}"));
                }
            }
        }

        // Shadow items still queued once the worker has stopped were never delivered. Queued
        // deltas are recoverable from the primary's change log by the next generation's catch-up,
        // but a queued blob is not logged anywhere else, so the result must not read as clean.
        // An empty queue after a failed delivery is the recoverable case: it stays a success and
        // `parity_dirty` (on `/admin/status`, and in the notice below) is the signal.
        let pending = self.runtime.shadow_queue_depth();
        if pending > 0 {
            errors.push(format!(
                "{pending} shadow item(s) still queued and undelivered at the drain deadline \
                 (parity_dirty={}, cas_dirty={})",
                self.runtime.is_parity_dirty(),
                self.runtime.is_cas_dirty()
            ));
        } else if self.runtime.is_parity_dirty() {
            eprintln!(
                "membus-ab-router shutdown: shadow queue is empty but parity is dirty (cas_dirty={}); \
                 the next generation must catch up and verify parity before any cutover",
                self.runtime.is_cas_dirty()
            );
        }

        if errors.is_empty() {
            Ok(())
        } else {
            Err(MembusError::Io(format!(
                "ab-router graceful shutdown failed: {}",
                errors.join("; ")
            )))
        }
    }

    /// Trigger graceful shutdown using the default bounded drain timeout.
    pub async fn shutdown(self) {
        if let Err(err) = self
            .shutdown_with_timeout(DEFAULT_ROUTER_DRAIN_TIMEOUT)
            .await
        {
            eprintln!("membus-ab-router shutdown error: {err}");
        }
    }
}

impl Drop for RouterHandle {
    fn drop(&mut self) {
        self.runtime.close_swap_admission();
        let _ = self.listener_shutdown_tx.send(true);
        let _ = self.worker_shutdown_tx.send(true);
        for task in [
            &mut self.data_task,
            &mut self.pipe_task,
            &mut self.uds_task,
            &mut self.admin_task,
            &mut self.worker_task,
        ] {
            if let Some(h) = task.take() {
                h.abort();
            }
        }
    }
}

/// Composition root binding separate data (`:8080`) and admin (`:8081`) listeners
/// with an asynchronous bounded shadow write-tee worker.
pub struct AbRouterServer;

impl AbRouterServer {
    pub async fn start(cfg: RouterConfig) -> Result<RouterHandle, MembusError> {
        validate_router_config(&cfg)?;

        let slot_a = Arc::new(UpstreamClient::new_with_h2_lanes(
            SlotId::SlotA,
            &cfg.slot_a,
            cfg.max_body_bytes,
            cfg.h2_lanes,
        )?);
        let slot_b = Arc::new(UpstreamClient::new_with_h2_lanes(
            SlotId::SlotB,
            &cfg.slot_b,
            cfg.max_body_bytes,
            cfg.h2_lanes,
        )?);

        let admin_token = match (&cfg.admin_inline_token, &cfg.admin_token_file) {
            (Some(tok), _) if !tok.trim().is_empty() => Some(tok.trim().to_owned()),
            (_, Some(path)) => Some(load_secret_file(path)?),
            _ => None,
        };

        let runtime = Arc::new(RouterRuntime::new(slot_a, slot_b, &cfg, admin_token)?);
        runtime.reconcile_startup_slots(cfg.primary_auto).await?;

        let data_listener = crate::transport::tcp::ConfiguredTcpListener::new(
            crate::transport::tcp::bind_tcp_listener(cfg.data_listen)?,
        );
        let data_addr = data_listener.local_addr()?;
        let admin_listener = crate::transport::tcp::ConfiguredTcpListener::new(
            crate::transport::tcp::bind_tcp_listener(cfg.admin_listen)?,
        );
        let admin_addr = admin_listener.local_addr()?;

        let (listener_shutdown_tx, listener_shutdown_rx) = watch::channel(false);
        let (worker_shutdown_tx, worker_shutdown_rx) = watch::channel(false);

        let worker_task =
            shadow_queue::spawn_shadow_worker(Arc::clone(&runtime), worker_shutdown_rx);

        let coalescer = Arc::new(coalesce::ReadCoalescer::new(
            cfg.coalesce_enabled,
            cfg.coalesce_window_ms,
        ));
        let shard_router = Arc::new(shard_map::ShardRouter::new_with_options(
            &cfg.shard_map,
            cfg.max_body_bytes,
            cfg.h2_lanes,
            cfg.reject_cross_shard_tx,
        )?);

        let data_app = proxy::build_data_router_full(
            Arc::clone(&runtime),
            cfg.max_body_bytes,
            Some(listener_shutdown_rx.clone()),
            Arc::clone(&coalescer),
            Arc::clone(&shard_router),
        );

        let (data_pipe, pipe_task) = match &cfg.data_pipe {
            Some(pipe_name) => {
                #[cfg(windows)]
                {
                    let pipe_listener = local_ipc::LocalPipeListener::bind(pipe_name)?;
                    let bound_name = pipe_listener.pipe_name().to_owned();
                    let pipe_app = data_app.clone();
                    let mut pipe_shutdown = listener_shutdown_rx.clone();
                    let task = tokio::spawn(async move {
                        if let Err(err) = axum::serve(pipe_listener, pipe_app)
                            .with_graceful_shutdown(async move {
                                shadow_queue::wait_shutdown_ref(&mut pipe_shutdown).await;
                            })
                            .await
                        {
                            eprintln!("membus-ab-router pipe listener error: {err}");
                        }
                    });
                    (Some(bound_name), Some(task))
                }
                #[cfg(not(windows))]
                {
                    let _ = pipe_name;
                    return Err(MembusError::InvalidArgument(
                        "--data-pipe is only supported on Windows".to_owned(),
                    ));
                }
            }
            None => (None, None),
        };

        let (data_uds, uds_task) = match &cfg.data_uds {
            Some(uds_path) => {
                #[cfg(unix)]
                {
                    let uds_listener = local_ipc::LocalUdsListener::bind(uds_path)?;
                    let bound_path = uds_listener.path().to_path_buf();
                    let uds_app = data_app.clone();
                    let mut uds_shutdown = listener_shutdown_rx.clone();
                    let task = tokio::spawn(async move {
                        if let Err(err) = axum::serve(uds_listener, uds_app)
                            .with_graceful_shutdown(async move {
                                shadow_queue::wait_shutdown_ref(&mut uds_shutdown).await;
                            })
                            .await
                        {
                            eprintln!("membus-ab-router uds listener error: {err}");
                        }
                    });
                    (Some(bound_path), Some(task))
                }
                #[cfg(not(unix))]
                {
                    let _ = uds_path;
                    return Err(MembusError::InvalidArgument(
                        "--data-uds is only supported on Unix".to_owned(),
                    ));
                }
            }
            None => (None, None),
        };

        let mut data_shutdown = listener_shutdown_rx.clone();
        let data_task = tokio::spawn(async move {
            if let Err(err) = axum::serve(data_listener, data_app)
                .with_graceful_shutdown(async move {
                    shadow_queue::wait_shutdown_ref(&mut data_shutdown).await;
                })
                .await
            {
                eprintln!("membus-ab-router data listener error: {err}");
            }
        });

        let admin_app = admin::build_admin_router_with_telemetry(
            Arc::clone(&runtime),
            Arc::clone(&coalescer),
            shard_router,
        );
        let mut admin_shutdown = listener_shutdown_rx;
        let admin_task = tokio::spawn(async move {
            if let Err(err) = axum::serve(admin_listener, admin_app)
                .with_graceful_shutdown(async move {
                    shadow_queue::wait_shutdown_ref(&mut admin_shutdown).await;
                })
                .await
            {
                eprintln!("membus-ab-router admin listener error: {err}");
            }
        });

        Ok(RouterHandle {
            data_addr,
            admin_addr,
            data_pipe,
            data_uds,
            runtime,
            coalescer,
            listener_shutdown_tx,
            worker_shutdown_tx,
            data_task: Some(data_task),
            pipe_task,
            uds_task,
            admin_task: Some(admin_task),
            worker_task: Some(worker_task),
        })
    }
}

/// Execute a parsed CLI command for `membus-ab-router`.
pub async fn run_router_cli(cmd: RouterCliCommand) -> Result<(), MembusError> {
    run_router_cli_until(cmd, |_, _| wait_shutdown_signal()).await
}

/// Execute a parsed CLI command, stopping a running router when `stop` resolves instead of on a
/// process signal. `stop` receives the bound data and admin addresses and resolves with the name
/// of what stopped the router; the result is the router's shutdown result.
pub async fn run_router_cli_until<F, Fut>(cmd: RouterCliCommand, stop: F) -> Result<(), MembusError>
where
    F: FnOnce(SocketAddr, SocketAddr) -> Fut,
    Fut: Future<Output = Result<&'static str, MembusError>>,
{
    match cmd {
        RouterCliCommand::Help(text) => {
            println!("{text}");
            Ok(())
        }
        RouterCliCommand::Run(cfg) => {
            let drain_timeout = cfg.shutdown_drain_timeout;
            let handle = AbRouterServer::start(*cfg).await?;
            println!(
                "listening data={} admin={}",
                handle.data_addr(),
                handle.admin_addr()
            );
            let _ = std::io::stdout().flush();

            let signal_name = stop(handle.data_addr(), handle.admin_addr()).await?;
            eprintln!(
                "membus-ab-router received {signal_name}; draining listeners and shadow worker..."
            );
            handle.shutdown_with_timeout(drain_timeout).await
        }
    }
}

/// Process exit status for a finished `membus-ab-router` command: 0 on success and 1 on any
/// error, including a shutdown that left shadow work undelivered.
pub fn router_cli_exit_code(result: &Result<(), MembusError>) -> u8 {
    u8::from(result.is_err())
}

async fn wait_shutdown_signal() -> Result<&'static str, MembusError> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate())
            .map_err(|err| MembusError::Io(format!("failed to register SIGTERM handler: {err}")))?;
        tokio::select! {
            res = tokio::signal::ctrl_c() => {
                res?;
                Ok("SIGINT")
            }
            _ = sigterm.recv() => Ok("SIGTERM"),
        }
    }
    #[cfg(windows)]
    {
        use tokio::signal::windows::{ctrl_break, ctrl_close, ctrl_shutdown};
        let mut brk = ctrl_break().map_err(|err| {
            MembusError::Io(format!("failed to register CTRL_BREAK handler: {err}"))
        })?;
        let mut close = ctrl_close().map_err(|err| {
            MembusError::Io(format!("failed to register CTRL_CLOSE handler: {err}"))
        })?;
        let mut shut = ctrl_shutdown().map_err(|err| {
            MembusError::Io(format!("failed to register CTRL_SHUTDOWN handler: {err}"))
        })?;
        tokio::select! {
            res = tokio::signal::ctrl_c() => {
                res?;
                Ok("SIGINT")
            }
            _ = brk.recv() => Ok("CTRL_BREAK"),
            _ = close.recv() => Ok("CTRL_CLOSE"),
            _ = shut.recv() => Ok("CTRL_SHUTDOWN"),
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        tokio::signal::ctrl_c().await?;
        Ok("SIGINT")
    }
}
