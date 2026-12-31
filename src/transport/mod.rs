#[cfg(feature = "server")]
pub mod connection;
#[cfg(feature = "server")]
mod context;
#[cfg(feature = "server")]
pub(crate) mod helpers;
#[cfg(feature = "server")]
pub mod http;
#[cfg(feature = "server")]
mod leases;
mod listener;
pub mod named_pipe;
#[cfg(feature = "server")]
mod observations;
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
    context::{ServerConfig, ServerContext},
    listener::{validate_listener_bind_security, ServerHandle},
    role_policy::META_KEY_SLOT_ROLE,
    tls::TlsServerConfig,
    write_coord::CoordinatedCommit,
};
#[cfg(feature = "server")]
use crate::{
    auth::{AuthConfig, AuthStore},
    search::SearchEngine,
    signals::SignalBroker,
    storage::StorageEngine,
    types::{AuthMode, OsCacheSamplerStatus},
};
#[cfg(feature = "server")]
use std::{net::SocketAddr, sync::Arc};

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
