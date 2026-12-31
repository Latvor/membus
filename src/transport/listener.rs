//! Endpoint identity, listener bind policy, and shutdown ownership.

use std::net::SocketAddr;

#[cfg(feature = "server")]
use crate::types::MembusError;
#[cfg(feature = "server")]
use std::{
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};
#[cfg(feature = "server")]
use tokio::{sync::watch, task::JoinHandle};

/// Concrete transport endpoint for serving or connecting.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Endpoint {
    Tcp(SocketAddr),
    TcpTls(SocketAddr),
    Http(SocketAddr),
    HttpTls(SocketAddr),
    NamedPipe(String),
}

#[cfg(feature = "server")]
/// Fail-closed bind guard rejecting non-loopback TCP/HTTP listeners unless BOTH auth and TLS
/// are configured or the explicit `allow_insecure_non_loopback` break-glass override is set.
pub fn validate_listener_bind_security(
    listener_kind: &str,
    addr: SocketAddr,
    auth_enabled: bool,
    tls_enabled: bool,
    allow_insecure_non_loopback: bool,
) -> Result<(), MembusError> {
    if addr.ip().is_loopback() {
        return Ok(());
    }
    if auth_enabled && tls_enabled {
        return Ok(());
    }
    if allow_insecure_non_loopback {
        eprintln!(
            "WARNING: binding {listener_kind} listener on non-loopback address {addr} with allow_insecure_non_loopback override (auth_enabled={auth_enabled}, tls_enabled={tls_enabled})"
        );
        return Ok(());
    }
    let mut missing = Vec::new();
    if !auth_enabled {
        missing.push("auth");
    }
    if !tls_enabled {
        missing.push("TLS");
    }
    Err(MembusError::InvalidArgument(format!(
        "refusing to bind {listener_kind} listener on non-loopback address {addr} without {} enabled; configure both auth and TLS or pass --allow-insecure-non-loopback / allow_insecure_non_loopback=true to override",
        missing.join(" and ")
    )))
}

#[cfg(feature = "server")]
/// Handle to a running TCP, TLS/mTLS TCP, HTTP/2+WS+SSE, HTTPS/mTLS, or Named Pipe listener.
pub struct ServerHandle {
    endpoint: Endpoint,
    shutdown_tx: watch::Sender<bool>,
    accept_task: Option<JoinHandle<()>>,
    active_connections: Arc<AtomicUsize>,
}

#[cfg(feature = "server")]
impl ServerHandle {
    pub(crate) fn new(
        endpoint: Endpoint,
        shutdown_tx: watch::Sender<bool>,
        accept_task: JoinHandle<()>,
        active_connections: Arc<AtomicUsize>,
    ) -> Self {
        Self {
            endpoint,
            shutdown_tx,
            accept_task: Some(accept_task),
            active_connections,
        }
    }

    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    pub fn active_connections(&self) -> usize {
        self.active_connections.load(Ordering::Acquire)
    }

    /// Trigger graceful shutdown and wait up to `timeout` for the listener accept loop to exit,
    /// returning an explicit error on join panic or drain timeout.
    pub async fn shutdown_with_timeout(mut self, timeout: Duration) -> Result<(), MembusError> {
        let _ = self.shutdown_tx.send(true);
        if let Some(mut task) = self.accept_task.take() {
            match tokio::time::timeout(timeout, &mut task).await {
                Ok(Ok(())) => Ok(()),
                Ok(Err(join_err)) => Err(MembusError::Storage(format!(
                    "listener {:?} accept task failed during shutdown: {join_err}",
                    self.endpoint
                ))),
                Err(_) => {
                    task.abort();
                    Err(MembusError::Io(format!(
                        "listener {:?} graceful shutdown timed out after {:?}",
                        self.endpoint, timeout
                    )))
                }
            }
        } else {
            Ok(())
        }
    }

    /// Trigger graceful shutdown and wait for the listener accept loop to exit.
    pub async fn shutdown(self) {
        if let Err(err) = self.shutdown_with_timeout(Duration::from_secs(30)).await {
            eprintln!("membus listener shutdown error: {err}");
        }
    }
}

#[cfg(feature = "server")]
impl Drop for ServerHandle {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(task) = self.accept_task.take() {
            task.abort();
        }
    }
}
