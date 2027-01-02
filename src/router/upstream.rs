//! Reusable HTTP/1.1 + optional TLS/mTLS upstream slot client built on existing
//! `hyper`, `hyper-util`, `http-body-util`, `tokio`, and `tokio-rustls` crates.
//!
//! Strictly separates client data-plane forwarding (`forward_client_raw`, which NEVER injects
//! the router's control-plane bearer token) from authenticated internal control-plane calls
//! (`send_json`).

use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use axum::http::header::{self, HeaderMap, HeaderName, HeaderValue};
use axum::http::{Method, StatusCode, Version};
use bytes::Bytes;
use http_body_util::Full;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use serde::de::DeserializeOwned;
use serde::Serialize;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::mesh::{WireDeltaLogPage, WireReplicatedDelta};
use crate::router::endpoint::{load_secret_file, SlotEndpointConfig};
use crate::router::http_headers::{is_hop_by_hop, strip_hop_by_hop_headers};
use crate::router::route_effect;
use crate::router::slot::SlotId;
use crate::transport::http::HEADER_MEMBUS_H2;
use crate::transport::tls::{build_http_tls_connector, TlsClientConfig};
use crate::types::{
    Ack, CollectionDescriptor, DeltaLogPage, HealthStatus, MembusError, NamespaceParityDigest,
    ParityDigestMode, ReplicatedDelta, SlotRole, SlotRoleState,
};

/// Upper bound on idle HTTP/1.1 keep-alive connections retained per upstream slot (fallback path).
const MAX_IDLE_CONNS: usize = 512;
/// Default persistent multiplexed HTTP/2 (`h2` / `h2c`) connection lanes per upstream slot.
/// 8 lanes eliminate single-TCP-socket HOL blocking while capping upstream sockets at 8 total
/// (0 `TIME_WAIT` churn even under 10,000+ concurrent agents).
pub const DEFAULT_H2_LANES: usize = 8;
/// Hard upper bound on persistent HTTP/2 lanes per upstream slot.
pub const MAX_H2_LANES: usize = 256;
/// Bounded retries for transient pre-send TCP connect errors (`AddrInUse` / reset) before
/// any request bytes leave the router.
const MAX_TRANSIENT_CONNECT_RETRIES: usize = 2;
/// Idle connections older than this are discarded instead of reused, so a peer-side idle timeout
/// rarely turns into a stale-connection retry.
const IDLE_CONN_TTL: Duration = Duration::from_secs(30);
/// How long a pooled connection may take to report itself ready before it is discarded.
const IDLE_READY_PROBE: Duration = Duration::from_millis(100);

const H2_MODE_UNKNOWN: u8 = 0;
const H2_MODE_ENABLED: u8 = 1;
const H2_MODE_DISABLED: u8 = 2;
/// Peer advertised `x-membus-h2: 1`; verify one HTTP/2 exchange succeeds before locking in H2
/// so an HTTP/1.1-only middlebox forwarding backend headers transparently falls back to HTTP/1.1.
const H2_MODE_PROBING: u8 = 3;

type H2Sender = hyper::client::conn::http2::SendRequest<Full<Bytes>>;

struct H2SendArgs<'a> {
    method: &'a Method,
    path_and_query: &'a str,
    headers: &'a HeaderMap,
    body: &'a Bytes,
    attach_control_auth: bool,
    replay_safe: bool,
    probing: bool,
}

struct H2Lane {
    sender: parking_lot::Mutex<Option<H2Sender>>,
    connect_lock: tokio::sync::Mutex<()>,
}

impl H2Lane {
    fn new() -> Self {
        Self {
            sender: parking_lot::Mutex::new(None),
            connect_lock: tokio::sync::Mutex::new(()),
        }
    }
}

mod response;
use response::UpstreamSender;
pub use response::{ClientStream, UpstreamResponse};

const H2_WAIT_RING_CAP: usize = 1024;

#[derive(Default)]
struct H2StreamWaitRing {
    samples: Vec<u64>,
    next_idx: usize,
    total: u64,
    max_ns: u64,
}

impl H2StreamWaitRing {
    fn record(&mut self, ns: u64) {
        self.total = self.total.saturating_add(1);
        if ns > self.max_ns {
            self.max_ns = ns;
        }
        if self.samples.len() < H2_WAIT_RING_CAP {
            self.samples.push(ns);
        } else {
            self.samples[self.next_idx] = ns;
            self.next_idx = (self.next_idx + 1) % H2_WAIT_RING_CAP;
        }
    }

    fn snapshot(&self) -> (u64, u64, u64) {
        if self.samples.is_empty() {
            return (0, 0, 0);
        }
        let mut sorted = self.samples.clone();
        sorted.sort_unstable();
        let idx = ((sorted.len() - 1) as f64 * 0.99).ceil() as usize;
        let p99_ns = sorted[idx.min(sorted.len() - 1)];
        (self.total, p99_ns, self.max_ns)
    }
}

/// Snapshot of persistent HTTP/2 lane and fallback HTTP/1.1 pool health for one upstream client.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct H2LaneMetrics {
    pub configured_lanes: usize,
    pub active_lanes: usize,
    pub h2_mode: u8,
    pub idle_http1_conns: usize,
    pub stream_wait_samples_total: u64,
    pub stream_wait_p99_ns: u64,
    pub stream_wait_max_ns: u64,
}

struct IdleConn {
    sender: UpstreamSender,
    since: Instant,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Scheme {
    Http,
    Https,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ParsedUpstreamUrl {
    scheme: Scheme,
    host: String,
    port: u16,
    authority: String,
    base_path: String,
}

impl ParsedUpstreamUrl {
    fn parse(raw: &str) -> Result<Self, MembusError> {
        let trimmed = raw.trim();
        if trimmed.contains('?') || trimmed.contains('#') {
            return Err(MembusError::InvalidArgument(format!(
                "upstream URL '{raw}' must not contain query ('?') or fragment ('#') components"
            )));
        }
        let (scheme, rest) = if let Some(r) = trimmed.strip_prefix("http://") {
            (Scheme::Http, r)
        } else if let Some(r) = trimmed.strip_prefix("https://") {
            (Scheme::Https, r)
        } else {
            return Err(MembusError::InvalidArgument(format!(
                "upstream URL '{raw}' must start with http:// or https://"
            )));
        };

        let (authority_raw, path_raw) = match rest.find('/') {
            Some(pos) => (&rest[..pos], &rest[pos..]),
            None => (rest, ""),
        };
        if authority_raw.is_empty() {
            return Err(MembusError::InvalidArgument(format!(
                "upstream URL '{raw}' is missing host"
            )));
        }
        if authority_raw.contains('@') {
            return Err(MembusError::InvalidArgument(format!(
                "upstream URL '{raw}' must not embed userinfo credentials"
            )));
        }

        let default_port = match scheme {
            Scheme::Http => 80,
            Scheme::Https => 443,
        };
        let (host, port) = parse_host_port(authority_raw, default_port, raw)?;
        let authority = if host.contains(':') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };
        let base_path = path_raw.trim_end_matches('/').to_owned();

        Ok(Self {
            scheme,
            host,
            port,
            authority,
            base_path,
        })
    }

    fn connect_addr(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    fn resolve_path(&self, path_and_query: &str) -> String {
        if self.base_path.is_empty() {
            if path_and_query.starts_with('/') {
                path_and_query.to_owned()
            } else {
                format!("/{path_and_query}")
            }
        } else if path_and_query.starts_with('/') {
            format!("{}{}", self.base_path, path_and_query)
        } else {
            format!("{}/{}", self.base_path, path_and_query)
        }
    }
}

fn parse_host_port(
    authority: &str,
    default_port: u16,
    raw_url: &str,
) -> Result<(String, u16), MembusError> {
    if let Some(after_open) = authority.strip_prefix('[') {
        let Some(close_idx) = after_open.find(']') else {
            return Err(MembusError::InvalidArgument(format!(
                "unterminated IPv6 literal in upstream URL '{raw_url}'"
            )));
        };
        let host = &after_open[..close_idx];
        let remainder = &after_open[close_idx + 1..];
        let port = if remainder.is_empty() {
            default_port
        } else if let Some(port_str) = remainder.strip_prefix(':') {
            port_str.parse::<u16>().map_err(|err| {
                MembusError::InvalidArgument(format!(
                    "invalid port in upstream URL '{raw_url}': {err}"
                ))
            })?
        } else {
            return Err(MembusError::InvalidArgument(format!(
                "invalid authority in upstream URL '{raw_url}'"
            )));
        };
        return Ok((host.to_owned(), port));
    }

    match authority.rsplit_once(':') {
        Some((host, port_str)) if !host.is_empty() => {
            let port = port_str.parse::<u16>().map_err(|err| {
                MembusError::InvalidArgument(format!(
                    "invalid port in upstream URL '{raw_url}': {err}"
                ))
            })?;
            Ok((host.to_owned(), port))
        }
        _ => Ok((authority.to_owned(), default_port)),
    }
}

enum UpstreamStream {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl AsyncRead for UpstreamStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for UpstreamStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

/// HTTP/2 (`h2` / `h2c`) multiplexed + HTTP/1.1 keep-alive + optional TLS/mTLS client targeting
/// one Membus slot.
pub struct UpstreamClient {
    slot: SlotId,
    url: ParsedUpstreamUrl,
    control_bearer_token: Option<String>,
    tls: Option<(TlsConnector, rustls_pki_types::ServerName<'static>)>,
    max_body_bytes: usize,
    /// Protocol capability state: switches to multiplexed HTTP/2 once the slot advertises
    /// `x-membus-h2: 1` (plaintext `h2c`) or negotiates ALPN `h2` (TLS).
    h2_mode: AtomicU8,
    /// Fixed pool of persistent multiplexed HTTP/2 connections (`h2_lanes` TCP sockets total).
    h2_lanes: Box<[H2Lane]>,
    h2_next_lane: AtomicUsize,
    h2_stream_wait: parking_lot::Mutex<H2StreamWaitRing>,
    /// Bounded LIFO pool of idle HTTP/1.1 keep-alive connections for legacy/HTTP1-only peers.
    idle: Mutex<Vec<IdleConn>>,
}

impl UpstreamClient {
    pub fn new(
        slot: SlotId,
        cfg: &SlotEndpointConfig,
        max_body_bytes: usize,
    ) -> Result<Self, MembusError> {
        Self::new_with_h2_lanes(slot, cfg, max_body_bytes, DEFAULT_H2_LANES)
    }

    pub fn new_with_h2_lanes(
        slot: SlotId,
        cfg: &SlotEndpointConfig,
        max_body_bytes: usize,
        h2_lanes: usize,
    ) -> Result<Self, MembusError> {
        if h2_lanes == 0 || h2_lanes > MAX_H2_LANES {
            return Err(MembusError::InvalidArgument(format!(
                "h2_lanes ({h2_lanes}) must be within 1..={MAX_H2_LANES}"
            )));
        }
        let url = ParsedUpstreamUrl::parse(&cfg.url)?;
        let control_bearer_token = match (&cfg.inline_token, &cfg.token_file) {
            (Some(inline), _) if !inline.trim().is_empty() => Some(inline.trim().to_owned()),
            (_, Some(path)) => Some(load_secret_file(path)?),
            _ => None,
        };

        let tls = match url.scheme {
            Scheme::Http => {
                if cfg.tls_ca_file.is_some()
                    || cfg.tls_cert_file.is_some()
                    || cfg.tls_key_file.is_some()
                    || cfg.tls_server_name.is_some()
                {
                    return Err(MembusError::InvalidArgument(format!(
                        "HTTP upstream for {} ('{}') must not specify TLS options",
                        slot, cfg.url
                    )));
                }
                None
            }
            Scheme::Https => {
                let ca_path = cfg.tls_ca_file.clone().ok_or_else(|| {
                    MembusError::InvalidArgument(format!(
                        "HTTPS upstream for {} ('{}') requires --{}-tls-ca <PATH>",
                        slot,
                        cfg.url,
                        slot.as_str()
                    ))
                })?;
                let server_name = cfg
                    .tls_server_name
                    .clone()
                    .unwrap_or_else(|| url.host.clone());
                let tls_cfg = TlsClientConfig {
                    ca_pem_path: ca_path,
                    server_name,
                    client_cert_pem_path: cfg.tls_cert_file.clone(),
                    client_key_pem_path: cfg.tls_key_file.clone(),
                };
                Some(build_http_tls_connector(&tls_cfg)?)
            }
        };

        Ok(Self {
            slot,
            url,
            control_bearer_token,
            tls,
            max_body_bytes: max_body_bytes.max(1024),
            h2_mode: AtomicU8::new(H2_MODE_UNKNOWN),
            h2_lanes: (0..h2_lanes).map(|_| H2Lane::new()).collect(),
            h2_next_lane: AtomicUsize::new(0),
            h2_stream_wait: parking_lot::Mutex::new(H2StreamWaitRing::default()),
            idle: Mutex::new(Vec::new()),
        })
    }

    pub fn slot(&self) -> SlotId {
        self.slot
    }

    pub fn authority(&self) -> &str {
        &self.url.authority
    }

    pub(crate) fn h2_metrics(&self) -> H2LaneMetrics {
        let active_lanes = self
            .h2_lanes
            .iter()
            .filter(|lane| {
                lane.sender
                    .lock()
                    .as_ref()
                    .is_some_and(|s| s.is_ready())
            })
            .count();
        let idle_http1_conns = self.idle.lock().map_or(0, |v| v.len());
        let (stream_wait_samples_total, stream_wait_p99_ns, stream_wait_max_ns) =
            self.h2_stream_wait.lock().snapshot();
        H2LaneMetrics {
            configured_lanes: self.h2_lanes.len(),
            active_lanes,
            h2_mode: self.h2_mode.load(Ordering::Relaxed),
            idle_http1_conns,
            stream_wait_samples_total,
            stream_wait_p99_ns,
            stream_wait_max_ns,
        }
    }

    /// Forward an untrusted client data-plane HTTP request to this slot within `timeout`.
    ///
    /// Security invariant: forwards ONLY the caller's own `Authorization` header (if present)
    /// and **NEVER** injects the router's privileged `control_bearer_token`.
    pub async fn forward_client_raw(
        &self,
        method: Method,
        path_and_query: &str,
        inbound_headers: HeaderMap,
        body: Bytes,
        timeout: Duration,
    ) -> Result<UpstreamResponse, MembusError> {
        let clean_headers = strip_hop_by_hop_headers(&inbound_headers);
        self.send_http_with_timeout(method, path_and_query, clean_headers, body, false, timeout)
            .await
    }

    /// Open an untrusted client request whose response body is streamed rather than buffered,
    /// such as a server-sent signal stream. It uses a dedicated connection, never the idle pool,
    /// forwards only the caller's own `Authorization`, and `timeout` bounds connecting and the
    /// response head only.
    pub async fn open_client_stream(
        &self,
        method: Method,
        path_and_query: &str,
        inbound_headers: HeaderMap,
        timeout: Duration,
    ) -> Result<ClientStream, MembusError> {
        let clean_headers = strip_hop_by_hop_headers(&inbound_headers);
        let opened = tokio::time::timeout(timeout, async {
            let mut sender = self.connect_new().await?;
            let req = self.build_request(
                &method,
                path_and_query,
                &clean_headers,
                &Bytes::new(),
                false,
            )?;
            let resp = sender.send_request(req).await.map_err(|err| {
                MembusError::Io(format!(
                    "upstream {} stream request failed: {err}",
                    self.slot
                ))
            })?;
            Ok::<_, MembusError>((sender, resp))
        })
        .await
        .map_err(|_| {
            MembusError::Io(format!(
                "upstream {} stream did not answer within {timeout:?}",
                self.slot
            ))
        })?;
        let (sender, resp) = opened?;
        Ok(ClientStream::new(sender, resp))
    }

    /// Send an authenticated internal control-plane JSON request using `control_bearer_token`.
    pub async fn send_json<T: Serialize>(
        &self,
        method: Method,
        path_and_query: &str,
        extra_headers: &[(&str, &str)],
        payload: Option<&T>,
        timeout: Duration,
    ) -> Result<UpstreamResponse, MembusError> {
        let mut headers = HeaderMap::new();
        for (k, v) in extra_headers {
            let name = HeaderName::from_bytes(k.as_bytes()).map_err(|err| {
                MembusError::InvalidArgument(format!("invalid header name '{k}': {err}"))
            })?;
            let val = HeaderValue::from_str(v).map_err(|err| {
                MembusError::InvalidArgument(format!("invalid header value for '{k}': {err}"))
            })?;
            headers.insert(name, val);
        }
        let body =
            match payload {
                Some(p) => {
                    headers.insert(
                        header::CONTENT_TYPE,
                        HeaderValue::from_static("application/json"),
                    );
                    Bytes::from(serde_json::to_vec(p).map_err(|err| {
                        MembusError::Protocol(format!("JSON encode failed: {err}"))
                    })?)
                }
                None => Bytes::new(),
            };
        self.send_http_with_timeout(method, path_and_query, headers, body, true, timeout)
            .await
    }

    async fn send_http_with_timeout(
        &self,
        method: Method,
        path_and_query: &str,
        headers: HeaderMap,
        body: Bytes,
        attach_control_auth: bool,
        timeout: Duration,
    ) -> Result<UpstreamResponse, MembusError> {
        tokio::time::timeout(
            timeout,
            self.send_http_inner(method, path_and_query, headers, body, attach_control_auth),
        )
        .await
        .map_err(|_| {
            MembusError::Io(format!(
                "upstream {} request timed out after {}ms",
                self.slot,
                timeout.as_millis()
            ))
        })?
    }

    /// Pop the freshest usable idle connection, discarding expired or closed ones.
    fn take_idle(&self) -> Option<UpstreamSender> {
        let mut pool = self
            .idle
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        while let Some(conn) = pool.pop() {
            if conn.since.elapsed() < IDLE_CONN_TTL && !conn.sender.is_closed() {
                return Some(conn.sender);
            }
        }
        None
    }

    /// Return a connection whose response body was fully consumed to the idle pool.
    fn put_idle(&self, sender: UpstreamSender) {
        if sender.is_closed() {
            return;
        }
        let mut pool = self
            .idle
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        // Always evict expired or closed entries so LIFO reuse never buries aged sockets.
        pool.retain(|c| c.since.elapsed() < IDLE_CONN_TTL && !c.sender.is_closed());
        if pool.len() < MAX_IDLE_CONNS {
            pool.push(IdleConn {
                sender,
                since: Instant::now(),
            });
        }
    }

    async fn dial_stream(&self) -> Result<(UpstreamStream, bool), MembusError> {
        let addr = self.url.connect_addr();
        let mut attempt = 0usize;
        let tcp = loop {
            match TcpStream::connect(&addr).await {
                Ok(stream) => break stream,
                Err(err)
                    if attempt < MAX_TRANSIENT_CONNECT_RETRIES
                        && matches!(
                            err.kind(),
                            io::ErrorKind::AddrInUse
                                | io::ErrorKind::ConnectionReset
                                | io::ErrorKind::ConnectionAborted
                                | io::ErrorKind::WouldBlock
                                | io::ErrorKind::TimedOut
                        ) =>
                {
                    attempt += 1;
                    let backoff_ms = 10u64.saturating_mul(attempt as u64);
                    tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                }
                Err(err) => {
                    return Err(MembusError::Io(format!(
                        "failed to connect to {} ({}): {err}",
                        self.slot, self.url.authority
                    )));
                }
            }
        };
        let _ = tcp.set_nodelay(true);

        match &self.tls {
            Some((connector, server_name)) => {
                let tls_stream =
                    connector
                        .connect(server_name.clone(), tcp)
                        .await
                        .map_err(|err| {
                            MembusError::Io(format!(
                                "TLS handshake to {} ({}) failed: {err}",
                                self.slot, self.url.authority
                            ))
                        })?;
                let alpn_h2 = tls_stream.get_ref().1.alpn_protocol() == Some(b"h2");
                Ok((UpstreamStream::Tls(Box::new(tls_stream)), alpn_h2))
            }
            None => Ok((UpstreamStream::Plain(tcp), false)),
        }
    }

    async fn handshake_h2(&self, stream: UpstreamStream) -> Result<H2Sender, MembusError> {
        let io = TokioIo::new(stream);
        let mut builder = hyper::client::conn::http2::Builder::new(TokioExecutor::new());
        builder
            .timer(TokioTimer::new())
            .initial_stream_window_size(2 * 1024 * 1024)
            .initial_connection_window_size(16 * 1024 * 1024)
            .adaptive_window(true)
            .keep_alive_interval(Duration::from_secs(15))
            .keep_alive_timeout(Duration::from_secs(10))
            .keep_alive_while_idle(true);
        let (sender, conn) = builder.handshake(io).await.map_err(|err| {
            MembusError::Io(format!("HTTP/2 handshake to {} failed: {err}", self.slot))
        })?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        Ok(sender)
    }

    async fn connect_new(&self) -> Result<UpstreamSender, MembusError> {
        let (stream, _alpn_h2) = self.dial_stream().await?;
        let io = TokioIo::new(stream);
        let (sender, conn) = hyper::client::conn::http1::handshake(io)
            .await
            .map_err(|err| {
                MembusError::Io(format!("HTTP/1.1 handshake to {} failed: {err}", self.slot))
            })?;
        // The driver task ends (closing the socket) once the `SendRequest` handle is dropped.
        tokio::spawn(async move {
            let _ = conn.await;
        });
        Ok(sender)
    }

    async fn get_h2_sender(&self, lane_idx: usize) -> Result<H2Sender, MembusError> {
        let lane = &self.h2_lanes[lane_idx];
        if let Some(existing) = lane.sender.lock().as_ref().filter(|s| !s.is_closed()) {
            return Ok(existing.clone());
        }
        let _connect_guard = lane.connect_lock.lock().await;
        if let Some(existing) = lane.sender.lock().as_ref().filter(|s| !s.is_closed()) {
            return Ok(existing.clone());
        }
        let (stream, alpn_h2) = self.dial_stream().await?;
        if self.tls.is_some() && !alpn_h2 {
            self.h2_mode.store(H2_MODE_DISABLED, Ordering::Release);
            return Err(MembusError::Io("TLS peer did not negotiate h2 ALPN".into()));
        }
        let sender = self.handshake_h2(stream).await?;
        *lane.sender.lock() = Some(sender.clone());
        Ok(sender)
    }

    fn build_h2_request(
        &self,
        method: &Method,
        path_and_query: &str,
        headers: &HeaderMap,
        body: &Bytes,
        attach_control_auth: bool,
    ) -> Result<hyper::Request<Full<Bytes>>, MembusError> {
        let scheme = match self.url.scheme {
            Scheme::Http => "http",
            Scheme::Https => "https",
        };
        let target_path = self.url.resolve_path(path_and_query);
        let full_uri = format!("{scheme}://{}{target_path}", self.url.authority);
        let mut builder = hyper::Request::builder()
            .method(method.clone())
            .uri(&full_uri)
            .version(Version::HTTP_2);

        for (name, value) in headers {
            if is_hop_by_hop(name) || *name == header::HOST {
                continue;
            }
            if attach_control_auth && *name == header::AUTHORIZATION {
                continue;
            }
            builder = builder.header(name, value);
        }
        if attach_control_auth {
            if let Some(tok) = &self.control_bearer_token {
                builder = builder.header(header::AUTHORIZATION, format!("Bearer {tok}"));
            }
        }

        builder.body(Full::new(body.clone())).map_err(|err| {
            MembusError::Protocol(format!("failed to build upstream HTTP/2 request: {err}"))
        })
    }

    async fn send_h2(&self, args: H2SendArgs<'_>) -> Result<UpstreamResponse, MembusError> {
        let lane_idx = if args.probing {
            0
        } else {
            self.h2_next_lane.fetch_add(1, Ordering::Relaxed) % self.h2_lanes.len()
        };
        let mut retried = false;
        loop {
            let mut sender = self.get_h2_sender(lane_idx).await?;
            let wait_started = Instant::now();
            let ready_res = sender.ready().await;
            let wait_ns = wait_started
                .elapsed()
                .as_nanos()
                .min(u128::from(u64::MAX)) as u64;
            self.h2_stream_wait.lock().record(wait_ns);
            if ready_res.is_err() {
                *self.h2_lanes[lane_idx].sender.lock() = None;
                if !args.probing && !retried {
                    retried = true;
                    continue;
                }
                return Err(MembusError::Io(format!(
                    "upstream {} HTTP/2 lane not ready",
                    self.slot
                )));
            }
            let req = self.build_h2_request(
                args.method,
                args.path_and_query,
                args.headers,
                args.body,
                args.attach_control_auth,
            )?;
            match sender.try_send_request(req).await {
                Ok(resp) => {
                    if args.probing {
                        let _ = self.h2_mode.compare_exchange(
                            H2_MODE_PROBING,
                            H2_MODE_ENABLED,
                            Ordering::AcqRel,
                            Ordering::Acquire,
                        );
                    }
                    let mut response = UpstreamResponse::read(resp, self.max_body_bytes).await?;
                    response.headers.remove(&HEADER_MEMBUS_H2);
                    return Ok(response);
                }
                Err(err) => {
                    *self.h2_lanes[lane_idx].sender.lock() = None;
                    if !args.probing && !retried && (err.message().is_some() || args.replay_safe) {
                        retried = true;
                        continue;
                    }
                    return Err(MembusError::Io(format!(
                        "upstream {} HTTP/2 request failed: {}",
                        self.slot,
                        err.error()
                    )));
                }
            }
        }
    }

    fn build_request(
        &self,
        method: &Method,
        path_and_query: &str,
        headers: &HeaderMap,
        body: &Bytes,
        attach_control_auth: bool,
    ) -> Result<hyper::Request<Full<Bytes>>, MembusError> {
        let target_uri = self.url.resolve_path(path_and_query);
        let mut builder = hyper::Request::builder()
            .method(method.clone())
            .uri(&target_uri)
            .header(header::HOST, &self.url.authority);

        for (name, value) in headers {
            if is_hop_by_hop(name) {
                continue;
            }
            if attach_control_auth && *name == header::AUTHORIZATION {
                continue;
            }
            builder = builder.header(name, value);
        }
        if attach_control_auth {
            if let Some(tok) = &self.control_bearer_token {
                builder = builder.header(header::AUTHORIZATION, format!("Bearer {tok}"));
            }
        }

        builder.body(Full::new(body.clone())).map_err(|err| {
            MembusError::Protocol(format!("failed to build upstream request: {err}"))
        })
    }

    async fn send_http_inner(
        &self,
        method: Method,
        path_and_query: &str,
        headers: HeaderMap,
        body: Bytes,
        attach_control_auth: bool,
    ) -> Result<UpstreamResponse, MembusError> {
        let path = path_and_query
            .split_once('?')
            .map_or(path_and_query, |(path, _)| path);
        let replay_safe = route_effect::replay_allowed(&method, path, &headers);

        match self.h2_mode.load(Ordering::Acquire) {
            H2_MODE_ENABLED => {
                return self
                    .send_h2(H2SendArgs {
                        method: &method,
                        path_and_query,
                        headers: &headers,
                        body: &body,
                        attach_control_auth,
                        replay_safe,
                        probing: false,
                    })
                    .await;
            }
            H2_MODE_PROBING if replay_safe => {
                match self
                    .send_h2(H2SendArgs {
                        method: &method,
                        path_and_query,
                        headers: &headers,
                        body: &body,
                        attach_control_auth,
                        replay_safe: true,
                        probing: true,
                    })
                    .await
                {
                    Ok(resp) => return Ok(resp),
                    Err(_) => {
                        // Middlebox or peer rejected HTTP/2 prior-knowledge preface: permanently
                        // disable H2 for this client and transparently fall back to HTTP/1.1.
                        self.h2_mode.store(H2_MODE_DISABLED, Ordering::Release);
                    }
                }
            }
            _ => {}
        }

        // For HTTPS upstreams on first connect, inspect ALPN directly so TLS h2 activates on
        // the very first request without an extra round trip.
        if self.tls.is_some() && self.h2_mode.load(Ordering::Acquire) == H2_MODE_UNKNOWN {
            let lane = &self.h2_lanes[0];
            let _connect_guard = lane.connect_lock.lock().await;
            if self.h2_mode.load(Ordering::Acquire) == H2_MODE_UNKNOWN {
                let (stream, alpn_h2) = self.dial_stream().await?;
                if alpn_h2 {
                    let sender = self.handshake_h2(stream).await?;
                    *lane.sender.lock() = Some(sender);
                    self.h2_mode.store(H2_MODE_ENABLED, Ordering::Release);
                    drop(_connect_guard);
                    return self
                        .send_h2(H2SendArgs {
                            method: &method,
                            path_and_query,
                            headers: &headers,
                            body: &body,
                            attach_control_auth,
                            replay_safe,
                            probing: false,
                        })
                        .await;
                }
                self.h2_mode.store(H2_MODE_DISABLED, Ordering::Release);
                let io = TokioIo::new(stream);
                let (sender, conn) = hyper::client::conn::http1::handshake(io)
                    .await
                    .map_err(|err| {
                        MembusError::Io(format!("HTTP/1.1 handshake to {} failed: {err}", self.slot))
                    })?;
                tokio::spawn(async move {
                    let _ = conn.await;
                });
                self.put_idle(sender);
            } else if self.h2_mode.load(Ordering::Acquire) == H2_MODE_ENABLED {
                drop(_connect_guard);
                return self
                    .send_h2(H2SendArgs {
                        method: &method,
                        path_and_query,
                        headers: &headers,
                        body: &body,
                        attach_control_auth,
                        replay_safe,
                        probing: false,
                    })
                    .await;
            }
        }

        let mut allow_pooled = true;
        const MAX_IDLE_READY_PROBES: usize = 3;
        let mut stale_idle_probes = 0usize;
        loop {
            let pooled = if allow_pooled { self.take_idle() } else { None };
            let reused = pooled.is_some();
            let mut sender = match pooled {
                Some(mut s) => {
                    match tokio::time::timeout(IDLE_READY_PROBE, s.ready()).await {
                        Ok(Ok(())) => s,
                        // Not ready or closed underneath us: drop it; after a few stale hits,
                        // purge the rest of the pool and dial a fresh socket directly.
                        _ => {
                            stale_idle_probes += 1;
                            if stale_idle_probes >= MAX_IDLE_READY_PROBES {
                                self.idle.lock().unwrap_or_else(|e| e.into_inner()).clear();
                                allow_pooled = false;
                            }
                            continue;
                        }
                    }
                }
                None => self.connect_new().await?,
            };

            let req = self.build_request(
                &method,
                path_and_query,
                &headers,
                &body,
                attach_control_auth,
            )?;

            let resp = match sender.try_send_request(req).await {
                Ok(resp) => resp,
                Err(err) => {
                    // Hyper returns the request only if serialization never started.
                    if reused && (err.message().is_some() || replay_safe) {
                        allow_pooled = false;
                        continue;
                    }
                    return Err(MembusError::Io(format!(
                        "upstream {} request failed: {}",
                        self.slot,
                        err.error()
                    )));
                }
            };

            let keep_alive = resp.version() != Version::HTTP_10
                && !resp.headers().get_all(header::CONNECTION).iter().any(|v| {
                    v.to_str()
                        .map(|s| s.split(',').any(|t| t.trim().eq_ignore_ascii_case("close")))
                        .unwrap_or(true)
                });
            let mut response = UpstreamResponse::read(resp, self.max_body_bytes).await?;
            let advertised_h2 = response
                .headers
                .remove(&HEADER_MEMBUS_H2)
                .and_then(|v| v.to_str().ok().map(|s| s.trim() == "1"))
                .unwrap_or(false);
            if advertised_h2 {
                // Backend advertised native HTTP/2 (`h2c`): transition UNKNOWN -> PROBING so the
                // next replay-safe request verifies no HTTP/1.1-only middlebox sits in between
                // before switching all traffic onto the fixed multiplexed H2 lane pool.
                if self
                    .h2_mode
                    .compare_exchange(
                        H2_MODE_UNKNOWN,
                        H2_MODE_PROBING,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    )
                    .is_ok()
                {
                    self.idle.lock().unwrap_or_else(|e| e.into_inner()).clear();
                } else if keep_alive && self.h2_mode.load(Ordering::Acquire) != H2_MODE_ENABLED {
                    self.put_idle(sender);
                }
            } else if keep_alive {
                self.put_idle(sender);
            }
            return Ok(response);
        }
    }

    /// Query `GET /v2/health` on this slot.
    pub async fn health(&self, timeout: Duration) -> Result<HealthStatus, MembusError> {
        let resp = self
            .send_json::<serde_json::Value>(Method::GET, "/v2/health", &[], None, timeout)
            .await?;
        decode_json_response(self.slot, "GET /v2/health", resp)
    }

    /// Query `GET /v2/catalog/collections` on this slot.
    pub async fn list_collections(
        &self,
        timeout: Duration,
    ) -> Result<Vec<CollectionDescriptor>, MembusError> {
        let resp = self
            .send_json::<serde_json::Value>(
                Method::GET,
                "/v2/catalog/collections",
                &[],
                None,
                timeout,
            )
            .await?;
        decode_json_response(self.slot, "GET /v2/catalog/collections", resp)
    }

    /// Query `POST /v2/namespaces/{ns}/digest` on this slot.
    pub async fn namespace_digest(
        &self,
        namespace: &str,
        mode: ParityDigestMode,
        prefix: Option<&str>,
        timeout: Duration,
    ) -> Result<NamespaceParityDigest, MembusError> {
        #[derive(Serialize)]
        struct DigestBody<'a> {
            mode: ParityDigestMode,
            #[serde(skip_serializing_if = "Option::is_none")]
            prefix_utf8: Option<&'a str>,
        }
        let encoded_ns = percent_encode_segment(namespace);
        let path = format!("/v2/namespaces/{encoded_ns}/digest");
        let resp = self
            .send_json(
                Method::POST,
                &path,
                &[],
                Some(&DigestBody {
                    mode,
                    prefix_utf8: prefix,
                }),
                timeout,
            )
            .await?;
        decode_json_response(self.slot, &path, resp)
    }

    /// CAS-transition slot role via `POST /v2/admin/role`.
    pub async fn transition_role(
        &self,
        expected_role: SlotRole,
        expected_role_epoch: u64,
        new_role: SlotRole,
        timeout: Duration,
    ) -> Result<SlotRoleState, MembusError> {
        #[derive(Serialize)]
        struct RoleReq {
            expected_role: SlotRole,
            expected_role_epoch: u64,
            new_role: SlotRole,
            drain_timeout_ms: u64,
        }
        let drain_timeout_ms = u64::try_from((timeout / 2).as_millis())
            .unwrap_or(u64::MAX)
            .max(1);
        let resp = self
            .send_json(
                Method::POST,
                "/v2/admin/role",
                &[],
                Some(&RoleReq {
                    expected_role,
                    expected_role_epoch,
                    new_role,
                    drain_timeout_ms,
                }),
                timeout,
            )
            .await?;
        // Only the resident admission gate proves the CAS never started.
        // Other 503s (including drain failures) still require reconciliation.
        if resp.status == StatusCode::SERVICE_UNAVAILABLE {
            if let Ok(body) = serde_json::from_slice::<serde_json::Value>(&resp.body) {
                let detail = &body["detail"];
                if body["error"] == "busy" && detail["gate"] == "http_control" {
                    if let Some(retry_after_ms) = detail["retry_after_ms"]
                        .as_u64()
                        .and_then(|ms| u32::try_from(ms).ok())
                    {
                        return Err(MembusError::Busy {
                            retry_after_ms,
                            reason: "HTTP role transition limit reached".to_owned(),
                        });
                    }
                }
            }
        }
        decode_json_response(self.slot, "POST /v2/admin/role", resp)
    }

    /// Fetch committed `CF_LOG` deltas after `since_seq` via compact base64 `GET /v2/updates?encoding=wire`,
    /// falling back to legacy JSON byte arrays when talking to an older resident binary.
    pub async fn fetch_updates(
        &self,
        since_seq: u64,
        limit: usize,
        timeout: Duration,
    ) -> Result<DeltaLogPage, MembusError> {
        let path = format!(
            "/v2/updates?since_seq={since_seq}&limit={limit}&encoding=wire&max_bytes={}",
            self.max_body_bytes
        );
        let resp = self
            .send_json::<serde_json::Value>(Method::GET, &path, &[], None, timeout)
            .await?;
        if resp.status == StatusCode::UNPROCESSABLE_ENTITY {
            if let Ok(err_json) = serde_json::from_slice::<serde_json::Value>(&resp.body) {
                if err_json.get("error").and_then(|v| v.as_str()) == Some("size_budget_too_small") {
                    let detail = err_json.get("detail");
                    let budget = detail
                        .and_then(|d| d.get("budget"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("updates_page")
                        .to_owned();
                    let required_bytes = detail
                        .and_then(|d| d.get("required_bytes"))
                        .and_then(|v| v.as_u64())
                        .unwrap_or(0);
                    let max_bytes = detail
                        .and_then(|d| d.get("max_bytes"))
                        .and_then(|v| v.as_u64())
                        .unwrap_or(u64::try_from(self.max_body_bytes).unwrap_or(u64::MAX));
                    return Err(MembusError::SizeBudgetTooSmall {
                        budget,
                        required_bytes,
                        max_bytes,
                    });
                }
            }
        }
        if resp.status == StatusCode::GONE {
            let mut earliest_available_seq = 0u64;
            let mut current_epoch = 0u64;
            if let Ok(err_json) = serde_json::from_slice::<serde_json::Value>(&resp.body) {
                if let Some(detail) = err_json.get("detail") {
                    earliest_available_seq = detail
                        .get("earliest_available_seq")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(0);
                    current_epoch = detail
                        .get("current_epoch")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(0);
                }
                if earliest_available_seq == 0 {
                    if let Some(msg) = err_json.get("message").and_then(|v| v.as_str()) {
                        earliest_available_seq =
                            parse_u64_after(msg, "earliest available seq ").unwrap_or(0);
                        current_epoch = parse_u64_after(msg, "epoch ").unwrap_or(current_epoch);
                    }
                }
            }
            return Err(MembusError::Gap {
                earliest_available_seq,
                current_epoch,
            });
        }
        if !resp.status.is_success() {
            let msg = String::from_utf8_lossy(&resp.body);
            return Err(MembusError::Io(format!(
                "upstream {} {path} returned HTTP {}: {}",
                self.slot,
                resp.status.as_u16(),
                msg.trim()
            )));
        }
        if let Ok(wire_page) = serde_json::from_slice::<WireDeltaLogPage>(&resp.body) {
            return Ok(DeltaLogPage::from(wire_page));
        }
        serde_json::from_slice::<DeltaLogPage>(&resp.body).map_err(|err| {
            MembusError::Protocol(format!(
                "failed to decode JSON from {} {path}: {err}",
                self.slot
            ))
        })
    }

    /// Apply a single replicated delta via `POST /v2/replication/apply` using compact base64 `wire_delta`,
    /// falling back once to legacy `delta` if a rolling-upgrade peer rejects `wire_delta`.
    pub async fn apply_replicated_delta(
        &self,
        delta: &ReplicatedDelta,
        route_origin: &str,
        role_epoch: Option<u64>,
        timeout: Duration,
    ) -> Result<UpstreamResponse, MembusError> {
        #[derive(Serialize)]
        struct WireApplyReq<'a> {
            wire_delta: WireReplicatedDelta,
            ack: Ack,
            route_origin: &'a str,
        }
        #[derive(Serialize)]
        struct LegacyApplyReq<'a> {
            delta: &'a ReplicatedDelta,
            ack: Ack,
            route_origin: &'a str,
        }
        let mut extra: Vec<(&str, String)> =
            vec![("X-Membus-Route-Origin", route_origin.to_owned())];
        if let Some(ep) = role_epoch {
            extra.push(("X-Membus-Role-Epoch", ep.to_string()));
        }
        let header_refs: Vec<(&str, &str)> = extra.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let resp = self
            .send_json(
                Method::POST,
                "/v2/replication/apply",
                &header_refs,
                Some(&WireApplyReq {
                    wire_delta: WireReplicatedDelta::from(delta.clone()),
                    ack: Ack::Fast,
                    route_origin,
                }),
                timeout,
            )
            .await?;
        if resp.status == StatusCode::BAD_REQUEST {
            let txt = String::from_utf8_lossy(&resp.body);
            if txt.contains("wire_delta") || txt.contains("missing field `delta`") {
                return self
                    .send_json(
                        Method::POST,
                        "/v2/replication/apply",
                        &header_refs,
                        Some(&LegacyApplyReq {
                            delta,
                            ack: Ack::Fast,
                            route_origin,
                        }),
                        timeout,
                    )
                    .await;
            }
        }
        Ok(resp)
    }

    /// Read one page of the namespace's CAS inventory via `GET /v2/blobs/{ns}`.
    ///
    /// Returns `Ok(None)` when the slot's binary has no inventory route (HTTP 404 or 405), so
    /// callers can tell an older resident from an empty inventory.
    pub async fn list_cas_blobs(
        &self,
        namespace: &str,
        after: Option<&str>,
        limit: usize,
        timeout: Duration,
    ) -> Result<Option<CasBlobPage>, MembusError> {
        let encoded_ns = percent_encode_segment(namespace);
        let path = match after {
            Some(a) => format!("/v2/blobs/{encoded_ns}?limit={limit}&after={a}"),
            None => format!("/v2/blobs/{encoded_ns}?limit={limit}"),
        };
        let resp = self
            .send_json::<serde_json::Value>(Method::GET, &path, &[], None, timeout)
            .await?;
        if matches!(
            resp.status,
            StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED
        ) {
            return Ok(None);
        }
        decode_json_response(self.slot, &path, resp).map(Some)
    }

    /// Read one page of `CF_LEASE` records via `GET /v2/replication/leases`.
    /// Returns `Ok(None)` when talking to an older resident binary without this route.
    pub(crate) async fn list_replicated_leases(
        &self,
        after_b64: Option<&str>,
        limit: usize,
        timeout: Duration,
    ) -> Result<Option<crate::transport::http::replication::LeaseSnapshotPage>, MembusError> {
        let path = match after_b64 {
            Some(a) => format!(
                "/v2/replication/leases?limit={limit}&after_b64={}",
                percent_encode_segment(a)
            ),
            None => format!("/v2/replication/leases?limit={limit}"),
        };
        let resp = self
            .send_json::<serde_json::Value>(Method::GET, &path, &[], None, timeout)
            .await?;
        if matches!(
            resp.status,
            StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED
        ) {
            return Ok(None);
        }
        decode_json_response(self.slot, &path, resp).map(Some)
    }

    /// Monotonically merge a batch of replicated `CF_LEASE` records via `POST /v2/replication/leases`.
    /// Returns `Ok(None)` if talking to an older resident binary without this route.
    pub(crate) async fn apply_replicated_leases(
        &self,
        entries: &[crate::transport::http::replication::ReplicatedLeaseItem],
        route_origin: &str,
        role_epoch: Option<u64>,
        timeout: Duration,
    ) -> Result<Option<UpstreamResponse>, MembusError> {
        #[derive(Serialize)]
        struct Req<'a> {
            entries: &'a [crate::transport::http::replication::ReplicatedLeaseItem],
        }
        let mut extra: Vec<(&str, String)> =
            vec![("X-Membus-Route-Origin", route_origin.to_owned())];
        if let Some(ep) = role_epoch {
            extra.push(("X-Membus-Role-Epoch", ep.to_string()));
        }
        let header_refs: Vec<(&str, &str)> = extra.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let resp = self
            .send_json(
                Method::POST,
                "/v2/replication/leases",
                &header_refs,
                Some(&Req { entries }),
                timeout,
            )
            .await?;
        if matches!(
            resp.status,
            StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED
        ) {
            return Ok(None);
        }
        Ok(Some(resp))
    }

    /// Export a namespace's canonical `CF_META` catalog snapshot via `GET /v2/replication/catalog/{ns}`.
    /// Returns `Ok(None)` when talking to an older resident binary without this route.
    pub(crate) async fn export_replicated_catalog(
        &self,
        namespace: &str,
        timeout: Duration,
    ) -> Result<Option<crate::catalog::ReplicatedCatalogSnapshot>, MembusError> {
        let encoded_ns = percent_encode_segment(namespace);
        let path = format!("/v2/replication/catalog/{encoded_ns}");
        let resp = self
            .send_json::<serde_json::Value>(Method::GET, &path, &[], None, timeout)
            .await?;
        if matches!(
            resp.status,
            StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED
        ) {
            return Ok(None);
        }
        decode_json_response(self.slot, &path, resp).map(Some)
    }

    /// Install a canonical `CF_META` catalog snapshot via `PUT /v2/replication/catalog/{ns}`.
    /// Returns `Ok(None)` when talking to an older resident binary without this route.
    pub(crate) async fn install_replicated_catalog(
        &self,
        namespace: &str,
        snapshot: &crate::catalog::ReplicatedCatalogSnapshot,
        route_origin: &str,
        role_epoch: Option<u64>,
        timeout: Duration,
    ) -> Result<Option<UpstreamResponse>, MembusError> {
        let encoded_ns = percent_encode_segment(namespace);
        let path = format!("/v2/replication/catalog/{encoded_ns}");
        let mut extra: Vec<(&str, String)> =
            vec![("X-Membus-Route-Origin", route_origin.to_owned())];
        if let Some(ep) = role_epoch {
            extra.push(("X-Membus-Role-Epoch", ep.to_string()));
        }
        let header_refs: Vec<(&str, &str)> = extra.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let resp = self
            .send_json(Method::PUT, &path, &header_refs, Some(snapshot), timeout)
            .await?;
        if matches!(
            resp.status,
            StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED
        ) {
            return Ok(None);
        }
        Ok(Some(resp))
    }

    /// Deliver standalone search ops via `POST /v2/replication/search_ops`.
    /// Returns `Ok(None)` when talking to an older resident binary without this route.
    pub(crate) async fn apply_replicated_search_ops(
        &self,
        stamp: &crate::types::ReplicationStamp,
        ops: &[crate::types::SearchLogOp],
        route_origin: &str,
        role_epoch: Option<u64>,
        timeout: Duration,
    ) -> Result<Option<UpstreamResponse>, MembusError> {
        #[derive(Serialize)]
        struct Req<'a> {
            stamp: &'a crate::types::ReplicationStamp,
            ops: &'a [crate::types::SearchLogOp],
            ack: Ack,
        }
        let mut extra: Vec<(&str, String)> =
            vec![("X-Membus-Route-Origin", route_origin.to_owned())];
        if let Some(ep) = role_epoch {
            extra.push(("X-Membus-Role-Epoch", ep.to_string()));
        }
        let header_refs: Vec<(&str, &str)> = extra.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let resp = self
            .send_json(
                Method::POST,
                "/v2/replication/search_ops",
                &header_refs,
                Some(&Req {
                    stamp,
                    ops,
                    ack: Ack::Fast,
                }),
                timeout,
            )
            .await?;
        if matches!(
            resp.status,
            StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED
        ) {
            return Ok(None);
        }
        Ok(Some(resp))
    }

    /// Fetch one CAS blob's bytes via `GET /v2/blobs/{ns}/{sha256}`. `Ok(None)` when absent.
    pub async fn get_cas_blob(
        &self,
        namespace: &str,
        sha256_hex: &str,
        timeout: Duration,
    ) -> Result<Option<Bytes>, MembusError> {
        let encoded_ns = percent_encode_segment(namespace);
        let path = format!("/v2/blobs/{encoded_ns}/{sha256_hex}");
        let resp = self
            .send_http_with_timeout(
                Method::GET,
                &path,
                HeaderMap::new(),
                Bytes::new(),
                true,
                timeout,
            )
            .await?;
        if resp.status == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !resp.status.is_success() {
            let msg = String::from_utf8_lossy(&resp.body);
            return Err(MembusError::Io(format!(
                "upstream {} GET {path} returned HTTP {}: {}",
                self.slot,
                resp.status.as_u16(),
                msg.trim()
            )));
        }
        Ok(Some(resp.body))
    }

    /// Copy one CAS blob onto this slot via `PUT /v2/replication/blobs/{ns}`. The slot checks
    /// the body against `sha256_hex` before storing it.
    pub async fn put_replicated_cas_blob(
        &self,
        namespace: &str,
        sha256_hex: &str,
        data: Bytes,
        route_origin: &str,
        role_epoch: Option<u64>,
        timeout: Duration,
    ) -> Result<UpstreamResponse, MembusError> {
        let encoded_ns = percent_encode_segment(namespace);
        let path = format!("/v2/replication/blobs/{encoded_ns}?ack=Fast&sha256={sha256_hex}");
        let mut headers = HeaderMap::new();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream"),
        );
        let origin = HeaderValue::from_str(route_origin).map_err(|err| {
            MembusError::InvalidArgument(format!("invalid route origin '{route_origin}': {err}"))
        })?;
        headers.insert(HeaderName::from_static("x-membus-route-origin"), origin);
        if let Some(ep) = role_epoch {
            headers.insert(
                HeaderName::from_static("x-membus-role-epoch"),
                HeaderValue::from(ep),
            );
        }
        self.send_http_with_timeout(Method::PUT, &path, headers, data, true, timeout)
            .await
    }
}

/// One page of a slot's CAS inventory, as returned by `GET /v2/blobs/{ns}`.
#[derive(Clone, Debug, PartialEq, Eq, serde::Deserialize)]
pub struct CasBlobPage {
    pub sha256_hex: Vec<String>,
    pub next_after: Option<String>,
}

fn parse_u64_after(haystack: &str, marker: &str) -> Option<u64> {
    let idx = haystack.find(marker)?;
    let rest = &haystack[idx + marker.len()..];
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        None
    } else {
        digits.parse::<u64>().ok()
    }
}

fn decode_json_response<T: DeserializeOwned>(
    slot: SlotId,
    op: &str,
    resp: UpstreamResponse,
) -> Result<T, MembusError> {
    if !resp.status.is_success() {
        let msg = String::from_utf8_lossy(&resp.body);
        return Err(MembusError::Io(format!(
            "upstream {slot} {op} returned HTTP {}: {}",
            resp.status.as_u16(),
            msg.trim()
        )));
    }
    serde_json::from_slice(&resp.body).map_err(|err| {
        MembusError::Protocol(format!("failed to decode JSON from {slot} {op}: {err}"))
    })
}

fn percent_encode_segment(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        let unreserved = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~');
        if unreserved {
            out.push(char::from(b));
        } else {
            use std::fmt::Write as _;
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    /// Minimal HTTP/1.1 peer that counts accepted TCP connections.
    async fn spawn_peer(
        close_after_response: bool,
        announce_close: bool,
    ) -> (SocketAddr, Arc<AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let accepts = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&accepts);
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                counter.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf: Vec<u8> = Vec::new();
                    let mut tmp = [0u8; 1024];
                    loop {
                        let n = match sock.read(&mut tmp).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => n,
                        };
                        buf.extend_from_slice(&tmp[..n]);
                        while let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            buf.drain(..pos + 4);
                            let hdr = if announce_close {
                                "connection: close\r\n"
                            } else {
                                ""
                            };
                            let resp =
                                format!("HTTP/1.1 200 OK\r\ncontent-length: 2\r\n{hdr}\r\nok");
                            if sock.write_all(resp.as_bytes()).await.is_err() {
                                return;
                            }
                            if close_after_response {
                                return;
                            }
                        }
                    }
                });
            }
        });
        (addr, accepts)
    }

    fn client_for(addr: SocketAddr) -> UpstreamClient {
        UpstreamClient::new(
            SlotId::SlotA,
            &SlotEndpointConfig::new(format!("http://{addr}")),
            1 << 20,
        )
        .expect("client")
    }

    async fn get(client: &UpstreamClient) -> Result<UpstreamResponse, MembusError> {
        client
            .forward_client_raw(
                Method::GET,
                "/ping",
                HeaderMap::new(),
                Bytes::new(),
                Duration::from_secs(5),
            )
            .await
    }

    #[tokio::test]
    async fn sequential_requests_reuse_one_keep_alive_connection() {
        let (addr, accepts) = spawn_peer(false, false).await;
        let client = client_for(addr);
        for _ in 0..50 {
            let resp = get(&client).await.expect("response");
            assert_eq!(resp.status, StatusCode::OK);
            assert_eq!(&resp.body[..], b"ok");
        }
        assert_eq!(
            accepts.load(Ordering::SeqCst),
            1,
            "one TCP connection for 50 requests"
        );
    }

    #[tokio::test]
    async fn concurrent_requests_stay_bounded_and_pool_is_capped() {
        let (addr, accepts) = spawn_peer(false, false).await;
        let client = Arc::new(client_for(addr));
        for _round in 0..3 {
            let mut tasks = Vec::new();
            for _ in 0..16 {
                let c = Arc::clone(&client);
                tasks.push(tokio::spawn(async move { get(&c).await.map(|r| r.status) }));
            }
            for t in tasks {
                assert_eq!(t.await.expect("join").expect("response"), StatusCode::OK);
            }
        }
        assert!(
            accepts.load(Ordering::SeqCst) <= 16,
            "rounds reuse pooled connections instead of opening 48 sockets"
        );
        let idle = client.idle.lock().expect("lock").len();
        assert!(idle <= MAX_IDLE_CONNS);
    }

    #[tokio::test]
    async fn healthy_connection_survives_a_pause_between_bursts() {
        let (addr, accepts) = spawn_peer(false, false).await;
        let client = client_for(addr);
        assert_eq!(get(&client).await.unwrap().status, StatusCode::OK);
        client.idle.lock().unwrap()[0].since = Instant::now() - Duration::from_secs(15);
        assert_eq!(get(&client).await.unwrap().status, StatusCode::OK);
        assert_eq!(accepts.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn connection_close_responses_are_not_pooled() {
        let (addr, accepts) = spawn_peer(true, true).await;
        let client = client_for(addr);
        for _ in 0..5 {
            assert_eq!(get(&client).await.expect("response").status, StatusCode::OK);
        }
        assert_eq!(accepts.load(Ordering::SeqCst), 5);
        assert!(client.idle.lock().expect("lock").is_empty());
    }

    #[tokio::test]
    async fn stale_keep_alive_socket_is_replayed_once_on_a_fresh_connection() {
        // The peer closes every socket right after answering, without announcing it, so each
        // pooled connection is dead by the time it would be reused.
        let (addr, accepts) = spawn_peer(true, false).await;
        let client = client_for(addr);
        for _ in 0..5 {
            assert_eq!(get(&client).await.expect("response").status, StatusCode::OK);
        }
        assert_eq!(accepts.load(Ordering::SeqCst), 5);
    }

    #[tokio::test]
    async fn unreachable_peer_reports_connect_error() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        drop(listener);
        let client = client_for(addr);
        let err = get(&client).await.expect_err("connect must fail");
        assert!(err.to_string().contains("failed to connect"), "{err}");
    }

    /// Spawn a peer that answers the first request on each TCP connection with 200 OK,
    /// then reads the next request head and closes the socket without replying.
    async fn spawn_stale_after_first_peer() -> (SocketAddr, Arc<AtomicUsize>, Arc<AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let accepts = Arc::new(AtomicUsize::new(0));
        let heads = Arc::new(AtomicUsize::new(0));
        let accepts_c = Arc::clone(&accepts);
        let heads_c = Arc::clone(&heads);
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                accepts_c.fetch_add(1, Ordering::SeqCst);
                let heads_h = Arc::clone(&heads_c);
                tokio::spawn(async move {
                    let mut buf: Vec<u8> = Vec::new();
                    let mut tmp = [0u8; 1024];
                    let mut served = 0usize;
                    loop {
                        let n = match sock.read(&mut tmp).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => n,
                        };
                        buf.extend_from_slice(&tmp[..n]);
                        while let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            buf.drain(..pos + 4);
                            heads_h.fetch_add(1, Ordering::SeqCst);
                            if served == 0 {
                                served += 1;
                                let resp = "HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok";
                                if sock.write_all(resp.as_bytes()).await.is_err() {
                                    return;
                                }
                            } else {
                                // Drop connection silently after reading the second request head.
                                return;
                            }
                        }
                    }
                });
            }
        });
        (addr, accepts, heads)
    }

    #[tokio::test]
    async fn stale_socket_never_replays_keyless_post_but_replays_keyed_put_once() {
        // (i) Keyless POST /v2/leases/acquire on a stale reused socket MUST NOT replay.
        let (addr, accepts, heads) = spawn_stale_after_first_peer().await;
        let client = client_for(addr);
        assert_eq!(
            get(&client).await.expect("seed pool").status,
            StatusCode::OK
        );
        assert_eq!(accepts.load(Ordering::SeqCst), 1);

        let err = client
            .forward_client_raw(
                Method::POST,
                "/v2/leases/acquire",
                HeaderMap::new(),
                Bytes::from_static(b"{}"),
                Duration::from_secs(5),
            )
            .await
            .expect_err("keyless POST on stale socket must not silently replay");
        assert!(matches!(err, MembusError::Io(_)), "{err:?}");
        assert_eq!(accepts.load(Ordering::SeqCst), 1, "no second TCP connect");
        assert_eq!(heads.load(Ordering::SeqCst), 2, "seed GET + single POST");

        // (ii) Keyed PUT /v2/kv/ns/k with x-membus-idempotency-key replays once on a fresh socket!
        let (addr2, accepts2, heads2) = spawn_stale_after_first_peer().await;
        let client2 = client_for(addr2);
        assert_eq!(
            get(&client2).await.expect("seed pool").status,
            StatusCode::OK
        );
        let mut hdrs = HeaderMap::new();
        hdrs.insert(
            "x-membus-idempotency-key",
            "idem-stale-replay".parse().unwrap(),
        );
        let resp = client2
            .forward_client_raw(
                Method::PUT,
                "/v2/kv/ns/k",
                hdrs,
                Bytes::from_static(b"{}"),
                Duration::from_secs(5),
            )
            .await
            .expect("keyed PUT must replay once on fresh socket");
        assert_eq!(resp.status, StatusCode::OK);
        assert_eq!(accepts2.load(Ordering::SeqCst), 2);
        assert_eq!(heads2.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn response_exceeding_max_body_bytes_returns_frame_too_large_and_leaves_pool_empty() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut tmp = [0u8; 512];
                let _ = sock.read(&mut tmp).await;
                let big = "x".repeat(4096);
                let resp = format!("HTTP/1.1 200 OK\r\ncontent-length: 4096\r\n\r\n{big}");
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });
        let client = UpstreamClient::new(
            SlotId::SlotA,
            &SlotEndpointConfig::new(format!("http://{addr}")),
            1024,
        )
        .expect("client");
        let err = get(&client).await.expect_err("oversized body must fail");
        assert!(
            matches!(err, MembusError::FrameTooLarge { max_len: 1024, .. }),
            "{err:?}"
        );
        assert!(
            client.idle.lock().expect("lock").is_empty(),
            "oversized response must not return socket to idle pool"
        );
    }

    #[tokio::test]
    async fn put_idle_evicts_expired_sockets_even_below_pool_cap() {
        let (addr, _accepts) = spawn_peer(false, false).await;
        let client = client_for(addr);
        let s1 = client.connect_new().await.expect("connect 1");
        let s2 = client.connect_new().await.expect("connect 2");
        {
            let mut pool = client.idle.lock().expect("lock");
            pool.push(IdleConn {
                sender: s1,
                since: Instant::now() - IDLE_CONN_TTL - Duration::from_secs(1),
            });
        }
        client.put_idle(s2);
        let pool = client.idle.lock().expect("lock");
        assert_eq!(
            pool.len(),
            1,
            "expired bottom entry must be evicted below cap"
        );
    }

    #[tokio::test]
    async fn h2c_multiplexing_caps_tcp_sockets_under_200_concurrent_requests() {
        use axum::routing::get as axum_get;
        use axum::Router;
        use tokio::net::TcpListener;

        struct CountingListener {
            inner: TcpListener,
            accepts: Arc<AtomicUsize>,
        }
        impl axum::serve::Listener for CountingListener {
            type Io = TcpStream;
            type Addr = SocketAddr;
            async fn accept(&mut self) -> (Self::Io, Self::Addr) {
                loop {
                    if let Ok(pair) = self.inner.accept().await {
                        self.accepts.fetch_add(1, Ordering::SeqCst);
                        return pair;
                    }
                }
            }
            fn local_addr(&self) -> io::Result<Self::Addr> {
                self.inner.local_addr()
            }
        }

        let inner = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = inner.local_addr().expect("addr");
        let accepts = Arc::new(AtomicUsize::new(0));
        let listener = CountingListener {
            inner,
            accepts: Arc::clone(&accepts),
        };
        let app = Router::new().route(
            "/ping",
            axum_get(|| async {
                let mut resp = axum::response::IntoResponse::into_response("ok");
                resp.headers_mut()
                    .insert(HEADER_MEMBUS_H2, HeaderValue::from_static("1"));
                resp
            }),
        );
        let server_task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = Arc::new(client_for(addr));
        // Request 1 discovers `x-membus-h2: 1` (PROBING); request 2 verifies H2 end-to-end (ENABLED).
        assert_eq!(get(&client).await.unwrap().status, StatusCode::OK);
        assert_eq!(client.h2_mode.load(Ordering::Acquire), H2_MODE_PROBING);
        assert_eq!(get(&client).await.unwrap().status, StatusCode::OK);
        assert_eq!(client.h2_mode.load(Ordering::Acquire), H2_MODE_ENABLED);

        let mut tasks = Vec::new();
        for _ in 0..200 {
            let c = Arc::clone(&client);
            tasks.push(tokio::spawn(async move { get(&c).await.unwrap().status }));
        }
        for t in tasks {
            assert_eq!(t.await.unwrap(), StatusCode::OK);
        }
        let total_accepts = accepts.load(Ordering::SeqCst);
        assert!(
            total_accepts <= 1 + DEFAULT_H2_LANES,
            "expected <= {} TCP sockets for 202 requests via H2 multiplexing, got {total_accepts}",
            1 + DEFAULT_H2_LANES
        );
        server_task.abort();
    }
}
