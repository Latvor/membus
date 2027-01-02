use std::io;
use std::net::SocketAddr;
#[cfg(feature = "server")]
use std::sync::Arc;
use std::time::Duration;

#[cfg(feature = "server")]
use socket2::{Domain, Protocol, Socket, Type};
use socket2::{SockRef, TcpKeepalive};
use tokio::net::TcpStream;
#[cfg(feature = "server")]
use tokio::{net::TcpListener, sync::watch, task::JoinSet};

/// TCP listen backlog sized above typical multi-agent burst concurrency (182–600+ workers)
/// so Windows does not drop SYNs past Rust std's hardcoded 128 backlog into 500ms retransmits.
#[cfg(feature = "server")]
pub(crate) const TCP_LISTEN_BACKLOG: i32 = 1024;

#[cfg(feature = "server")]
/// Bind a non-blocking TCP listener with a burst-safe listen backlog (`1024`).
/// On Unix this enables `SO_REUSEADDR` (matching `std::net::TcpListener::bind`);
/// on Windows `SO_REUSEADDR` is deliberately left unset to prevent port hijacking.
pub(crate) fn bind_tcp_listener(addr: SocketAddr) -> io::Result<TcpListener> {
    let socket = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    #[cfg(unix)]
    socket.set_reuse_address(true)?;
    socket.bind(&addr.into())?;
    socket.listen(TCP_LISTEN_BACKLOG)?;
    socket.set_nonblocking(true)?;
    TcpListener::from_std(socket.into())
}

#[cfg(feature = "server")]
use super::{
    connection::serve_connection,
    context::ServerContext,
    listener::{Endpoint, ServerHandle},
};
use crate::types::MembusError;

/// Default connect timeout enforced by [`connect_tcp`].
pub const DEFAULT_TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Default TCP keepalive idle time before probes begin (30 seconds).
pub const DEFAULT_TCP_KEEPALIVE_IDLE: Duration = Duration::from_secs(30);
/// Default TCP keepalive probe interval (10 seconds).
pub const DEFAULT_TCP_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);

/// Configure `TCP_NODELAY` and `SO_KEEPALIVE` (30s idle / 10s interval) on every accepted or dialed TCP stream.
pub fn configure_tcp_stream(stream: &TcpStream) {
    let _ = stream.set_nodelay(true);
    let sock_ref = SockRef::from(stream);
    let keepalive = TcpKeepalive::new()
        .with_time(DEFAULT_TCP_KEEPALIVE_IDLE)
        .with_interval(DEFAULT_TCP_KEEPALIVE_INTERVAL);
    let _ = sock_ref.set_tcp_keepalive(&keepalive);
}

/// [`axum::serve::Listener`] wrapper around [`tokio::net::TcpListener`] that applies
/// [`configure_tcp_stream`] (`TCP_NODELAY` + `SO_KEEPALIVE`) to every accepted HTTP socket.
#[cfg(feature = "server")]
pub(crate) struct ConfiguredTcpListener {
    inner: TcpListener,
}

#[cfg(feature = "server")]
impl ConfiguredTcpListener {
    pub(crate) fn new(inner: TcpListener) -> Self {
        Self { inner }
    }

    pub(crate) fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }
}

#[cfg(feature = "server")]
impl axum::serve::Listener for ConfiguredTcpListener {
    type Io = TcpStream;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            match self.inner.accept().await {
                Ok((stream, addr)) => {
                    configure_tcp_stream(&stream);
                    return (stream, addr);
                }
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
            }
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.inner.local_addr()
    }
}

#[cfg(feature = "server")]
/// Bind a TCP listener and run an async accept loop with `TCP_NODELAY` and `SO_KEEPALIVE`.
pub async fn spawn_tcp_listener(
    addr: SocketAddr,
    ctx: ServerContext,
) -> Result<ServerHandle, MembusError> {
    let listener = bind_tcp_listener(addr)?;
    let local_addr = listener.local_addr()?;
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let active_connections = Arc::clone(&ctx.active_connections);

    let accept_task = tokio::spawn(async move {
        let mut conn_tasks: JoinSet<()> = JoinSet::new();
        loop {
            while conn_tasks.try_join_next().is_some() {}
            tokio::select! {
                biased;
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                accepted = listener.accept() => {
                    match accepted {
                        Ok((stream, _peer)) => {
                            configure_tcp_stream(&stream);
                            let conn_ctx = ctx.clone();
                            let conn_shutdown = shutdown_rx.clone();
                            conn_tasks.spawn(serve_connection(stream, conn_ctx, conn_shutdown));
                        }
                        Err(_) => {
                            tokio::time::sleep(std::time::Duration::from_millis(2)).await;
                        }
                    }
                }
            }
        }
        // Drain active connection tasks cleanly before listener shutdown completes.
        while conn_tasks.join_next().await.is_some() {}
    });

    Ok(ServerHandle::new(
        Endpoint::Tcp(local_addr),
        shutdown_tx,
        accept_task,
        active_connections,
    ))
}

/// Dial a TCP server endpoint with a bounded connect timeout, `TCP_NODELAY`, and `SO_KEEPALIVE`.
pub async fn connect_tcp_with_timeout(
    addr: SocketAddr,
    timeout: Duration,
) -> Result<TcpStream, MembusError> {
    let stream = tokio::time::timeout(timeout, TcpStream::connect(addr))
        .await
        .map_err(|_| {
            MembusError::Io(format!(
                "timed out connecting to TCP endpoint {addr} after {timeout:?}"
            ))
        })??;
    configure_tcp_stream(&stream);
    Ok(stream)
}

/// Dial a TCP server endpoint with default bounded connect timeout, `TCP_NODELAY`, and `SO_KEEPALIVE`.
pub async fn connect_tcp(addr: SocketAddr) -> Result<TcpStream, MembusError> {
    connect_tcp_with_timeout(addr, DEFAULT_TCP_CONNECT_TIMEOUT).await
}
