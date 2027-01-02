mod admin;
mod anchor;
mod atomic_kv;
mod blobs;
mod catalog;
mod graph_batch;
mod graph_chain;
mod graph_proof;
mod graph_select;
pub(crate) mod graph_write;
mod index_search;
mod kv;
mod leases;
pub(crate) mod metrics;
mod posting_gap;
mod pressure;
mod record_patch;
pub(crate) mod replication;
mod request_fields;
mod routes;
mod scan_pin;
mod signals;
mod state;
mod transaction;
mod write_dispatch;
mod ws;

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::DefaultBodyLimit;
use axum::http::{HeaderName, HeaderValue};
use axum::{middleware, Extension, Router};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch, Semaphore};
use tokio_rustls::server::TlsStream;

use crate::transport::tls::{build_http_tls_acceptor, MAX_CONCURRENT_TLS_HANDSHAKES};
use crate::transport::{Endpoint, ServerContext, ServerHandle, TlsServerConfig};
use crate::types::MembusError;

use request_fields::RequestFieldPolicy;
use state::{enforce_http_concurrency_limit, wait_shutdown, wait_shutdown_ref};

pub(crate) use state::HttpState;

/// Axum [`axum::serve::Listener`] adapter terminating TLS/mTLS off the accept loop
/// with bounded concurrent handshakes and per-handshake timeout.
struct TlsHttpListener {
    local_addr: SocketAddr,
    accepted_rx: mpsc::Receiver<(TlsStream<TcpStream>, SocketAddr)>,
    accept_loop: Option<tokio::task::JoinHandle<()>>,
}

impl Drop for TlsHttpListener {
    fn drop(&mut self) {
        if let Some(handle) = self.accept_loop.take() {
            handle.abort();
        }
    }
}

impl axum::serve::Listener for TlsHttpListener {
    type Io = TlsStream<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        match self.accepted_rx.recv().await {
            Some(conn) => conn,
            None => std::future::pending().await,
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        Ok(self.local_addr)
    }
}

/// Bind an Axum HTTP/2 + HTTP/1.1 REST, SSE, and WebSocket listener sharing `ServerContext`.
pub async fn spawn_http_listener(
    addr: SocketAddr,
    ctx: ServerContext,
) -> Result<ServerHandle, MembusError> {
    let listener = crate::transport::tcp::ConfiguredTcpListener::new(
        crate::transport::tcp::bind_tcp_listener(addr)?,
    );
    let local_addr = listener.local_addr()?;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let active_connections = Arc::clone(&ctx.active_connections);

    let state = HttpState {
        ctx,
        shutdown_rx: shutdown_rx.clone(),
    };
    let app = build_router(state);

    let accept_task = tokio::spawn(async move {
        if let Err(err) = axum::serve(listener, app)
            .with_graceful_shutdown(wait_shutdown(shutdown_rx))
            .await
        {
            eprintln!("membus HTTP listener error: {err}");
        }
    });

    Ok(ServerHandle::new(
        Endpoint::Http(local_addr),
        shutdown_tx,
        accept_task,
        active_connections,
    ))
}

/// Bind an Axum HTTPS (TLS/mTLS with HTTP/2 + HTTP/1.1 ALPN) REST, SSE, and WebSocket listener.
pub async fn spawn_http_tls_listener(
    addr: SocketAddr,
    tls_cfg: &TlsServerConfig,
    ctx: ServerContext,
) -> Result<ServerHandle, MembusError> {
    let acceptor = build_http_tls_acceptor(tls_cfg)?;
    let listener = crate::transport::tcp::bind_tcp_listener(addr)?;
    let local_addr = listener.local_addr()?;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let active_connections = Arc::clone(&ctx.active_connections);
    let app = build_router(HttpState {
        ctx,
        shutdown_rx: shutdown_rx.clone(),
    });

    let (accepted_tx, accepted_rx) = mpsc::channel::<(TlsStream<TcpStream>, SocketAddr)>(256);
    let handshake_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_TLS_HANDSHAKES));
    let mut loop_shutdown = shutdown_rx.clone();

    let accept_loop = tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                _ = wait_shutdown_ref(&mut loop_shutdown) => break,
                accepted = listener.accept() => {
                    match accepted {
                        Ok((tcp_stream, peer)) => {
                            let Ok(permit) = Arc::clone(&handshake_sem).try_acquire_owned() else {
                                drop(tcp_stream);
                                continue;
                            };
                            crate::transport::tcp::configure_tcp_stream(&tcp_stream);
                            let acceptor_ref = acceptor.clone();
                            let tx = accepted_tx.clone();
                            let mut hs_shutdown = loop_shutdown.clone();
                            tokio::spawn(async move {
                                let hs_res = {
                                    let _hs_permit = permit;
                                    tokio::select! {
                                        biased;
                                        _ = wait_shutdown_ref(&mut hs_shutdown) => None,
                                        res = tokio::time::timeout(
                                            Duration::from_secs(10),
                                            acceptor_ref.accept(tcp_stream),
                                        ) => res.ok().and_then(Result::ok),
                                    }
                                };
                                if let Some(tls_stream) = hs_res {
                                    tokio::select! {
                                        biased;
                                        _ = wait_shutdown_ref(&mut hs_shutdown) => {}
                                        _ = tx.send((tls_stream, peer)) => {}
                                    }
                                }
                            });
                        }
                        Err(_) => {
                            tokio::time::sleep(Duration::from_millis(2)).await;
                        }
                    }
                }
            }
        }
    });

    let tls_listener = TlsHttpListener {
        local_addr,
        accepted_rx,
        accept_loop: Some(accept_loop),
    };

    let accept_task = tokio::spawn(async move {
        if let Err(err) = axum::serve(tls_listener, app)
            .with_graceful_shutdown(wait_shutdown(shutdown_rx))
            .await
        {
            eprintln!("membus HTTPS listener error: {err}");
        }
    });

    Ok(ServerHandle::new(
        Endpoint::HttpTls(local_addr),
        shutdown_tx,
        accept_task,
        active_connections,
    ))
}

pub(crate) const HEADER_MEMBUS_H2: HeaderName = HeaderName::from_static("x-membus-h2");

async fn advertise_h2_capability(
    req: axum::extract::Request,
    next: middleware::Next,
) -> axum::response::Response {
    let mut resp = next.run(req).await;
    resp.headers_mut()
        .insert(HEADER_MEMBUS_H2, HeaderValue::from_static("1"));
    resp
}

async fn observe_http_conflicts(
    axum::extract::State(state): axum::extract::State<HttpState>,
    req: axum::extract::Request,
    next: middleware::Next,
) -> axum::response::Response {
    let resp = next.run(req).await;
    if let Some(kind) = resp.extensions().get::<metrics::ConflictKind>().copied() {
        state.ctx.http_metrics.record_conflict(kind);
    }
    resp
}

fn build_router(state: HttpState) -> Router {
    let state = Arc::new(state);
    let max_body = state.ctx.config.max_frame_body;
    let http_metrics = Arc::clone(&state.ctx.http_metrics);
    let unknown_fields = Extension(RequestFieldPolicy {
        counters: Arc::clone(&state.ctx.unknown_request_fields),
        strict: state.ctx.config.strict_request_fields,
    });
    // Keep `/v2/health` and `/metrics` outside the data-plane concurrency gate so liveness/readiness
    // probes and Prometheus scrapes remain observable even while data-plane traffic is saturated.
    let health_router = routes::health_routes().with_state(state.clone());

    let metrics_renewal = Arc::clone(&http_metrics);
    let renewal_router = routes::renewal_routes()
        .layer(unknown_fields.clone())
        .layer(middleware::from_fn(move |req, next| {
            pressure::measure(max_body, Arc::clone(&metrics_renewal), req, next)
        }))
        .layer(DefaultBodyLimit::max(max_body))
        .with_state(state.clone());

    let metrics_control = Arc::clone(&http_metrics);
    let control_router = routes::control_routes()
        .layer(unknown_fields.clone())
        .layer(middleware::from_fn(move |req, next| {
            pressure::measure(max_body, Arc::clone(&metrics_control), req, next)
        }))
        .layer(DefaultBodyLimit::max(max_body))
        .with_state(state.clone());

    let metrics_data = Arc::clone(&http_metrics);
    let data_router = routes::data_routes()
        .layer(unknown_fields)
        .layer(middleware::from_fn(move |req, next| {
            pressure::measure(max_body, Arc::clone(&metrics_data), req, next)
        }))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            enforce_http_concurrency_limit,
        ))
        .layer(DefaultBodyLimit::max(max_body))
        .with_state(state.clone());

    health_router
        .merge(renewal_router)
        .merge(control_router)
        .merge(data_router)
        .layer(middleware::from_fn_with_state(state, observe_http_conflicts))
        .layer(middleware::from_fn(advertise_h2_capability))
}
