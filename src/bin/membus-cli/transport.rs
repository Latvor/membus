use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{
    client::conn::http1::{handshake, SendRequest},
    header::{self, HeaderValue},
    http::uri::Authority,
    HeaderMap, Method, Request, Uri,
};
use hyper_util::rt::TokioIo;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{json, Value};
use std::fmt::Write;
#[cfg(unix)]
use std::path::PathBuf;
use std::time::Duration;
use tokio::net::TcpStream;

/// Maximum automatic retries for idempotent read commands on transient HTTP 502/503 responses.
const MAX_IDEMPOTENT_READ_RETRIES: usize = 2;

pub type Result<T> = std::result::Result<T, Failure>;
pub type Message = Request<Full<Bytes>>;

#[derive(Debug, Serialize)]
pub struct Failure {
    pub kind: &'static str,
    pub status: Option<u16>,
    pub error: Option<String>,
    pub outcome: Option<&'static str>,
}

impl Failure {
    fn new(kind: &'static str, status: Option<u16>) -> Self {
        Self {
            kind,
            status,
            error: None,
            outcome: None,
        }
    }
    pub fn input(reason: &str) -> Self {
        Self {
            error: Some(reason.into()),
            ..Self::new("input", None)
        }
    }
    pub fn protocol() -> Self {
        Self::new("protocol", Some(200))
    }
    pub fn output(self) -> Value {
        json!({"ok":false,"failure":self})
    }
}

pub struct Reply {
    pub headers: HeaderMap,
    data: Bytes,
}
impl Reply {
    pub fn json<T: DeserializeOwned>(&self) -> Result<T> {
        if self.data.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
            return Err(Failure::protocol());
        }
        serde_json::from_slice(&self.data).map_err(|_| Failure::protocol())
    }
}

// Encode every path component once, including embedded slashes and dot segments.
pub fn kv_path(ns: &str, key: &str) -> Result<String> {
    if ns.is_empty() || key.is_empty() {
        return Err(Failure::input("empty_path_component"));
    }
    let mut path = String::from("/v2/kv");
    for segment in [ns, key] {
        path.push('/');
        for byte in segment.bytes() {
            if byte.is_ascii_alphanumeric()
                || matches!(byte, b'-' | b'_' | b'~')
                || (byte == b'.' && !matches!(segment, "." | ".."))
            {
                path.push(char::from(byte));
            } else {
                write!(path, "%{byte:02X}").expect("writing to a string");
            }
        }
    }
    Ok(path)
}

/// Reusable HTTP request template for idempotent read commands that may retry on transient 502/503.
pub struct ReadRequest {
    method: Method,
    path: String,
    body: Option<Bytes>,
}

impl ReadRequest {
    pub fn get(path: &str) -> Result<Self> {
        // Validate path syntax eagerly before contacting the peer.
        let _ = get(path)?;
        Ok(Self {
            method: Method::GET,
            path: path.to_owned(),
            body: None,
        })
    }

    pub fn post(path: &str, body: &impl Serialize) -> Result<Self> {
        let data = serde_json::to_vec(body).map_err(|_| Failure::input("json"))?;
        let _ = body_request(Method::POST, path, Vec::new())?;
        Ok(Self {
            method: Method::POST,
            path: path.to_owned(),
            body: Some(Bytes::from(data)),
        })
    }

    fn build(&self) -> Result<Message> {
        match &self.body {
            Some(bytes) => Request::builder()
                .method(self.method.clone())
                .uri(&self.path)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Full::new(bytes.clone()))
                .map_err(|_| Failure::input("path")),
            None => Request::builder()
                .method(self.method.clone())
                .uri(&self.path)
                .body(Full::new(Bytes::new()))
                .map_err(|_| Failure::input("path")),
        }
    }
}

pub fn get(path: &str) -> Result<Message> {
    Request::get(path)
        .body(Full::new(Bytes::new()))
        .map_err(|_| Failure::input("path"))
}
pub fn body_request(method: Method, path: &str, data: Vec<u8>) -> Result<Message> {
    Request::builder()
        .method(method)
        .uri(path)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(data)))
        .map_err(|_| Failure::input("path"))
}

enum Endpoint {
    Http(Authority),
    #[cfg(windows)]
    Pipe(String),
    #[cfg(unix)]
    Uds(PathBuf),
}

pub struct Client {
    endpoint: Endpoint,
    host_header: HeaderValue,
    bearer: Option<HeaderValue>,
    connection: Option<SendRequest<Full<Bytes>>>,
}

fn parse_bearer(token: Option<String>) -> Result<Option<HeaderValue>> {
    token
        .map(|token| {
            if !token.bytes().all(|b| b.is_ascii_graphic()) {
                return Err(Failure::input("invalid_bearer"));
            }
            let mut value = HeaderValue::from_str(&format!("Bearer {token}"))
                .map_err(|_| Failure::input("invalid_bearer"))?;
            value.set_sensitive(true);
            Ok(value)
        })
        .transpose()
}

impl Client {
    pub fn new(origin: &str, token: Option<String>) -> Result<Self> {
        let invalid = || Failure::input("invalid_http_origin");
        let uri: Uri = origin.parse().map_err(|_| invalid())?;
        let authority = uri.authority().ok_or_else(invalid)?.clone();
        let host = authority.host();
        let suffix = authority.as_str().strip_prefix(host).ok_or_else(invalid)?;
        if uri.scheme_str() != Some("http")
            || host.is_empty()
            || origin.contains(['@', '#', '?', '\\'])
            || uri.path() != "/"
            || (!suffix.is_empty() && authority.port_u16().is_none())
        {
            return Err(invalid());
        }
        let host_header =
            HeaderValue::from_str(authority.as_str()).map_err(|_| Failure::input("host"))?;
        Ok(Self {
            endpoint: Endpoint::Http(authority),
            host_header,
            bearer: parse_bearer(token)?,
            connection: None,
        })
    }

    pub fn new_pipe(pipe: &str, token: Option<String>) -> Result<Self> {
        #[cfg(windows)]
        {
            let trimmed = pipe.trim();
            let Some(suffix) = trimmed.strip_prefix(r"\\.\pipe\") else {
                return Err(Failure::input("invalid_pipe"));
            };
            if suffix.is_empty()
                || suffix.contains(['\\', '/', '\0'])
                || suffix.contains("..")
                || suffix.len() > 200
            {
                return Err(Failure::input("invalid_pipe"));
            }
            Ok(Self {
                endpoint: Endpoint::Pipe(trimmed.to_owned()),
                host_header: HeaderValue::from_static("localhost"),
                bearer: parse_bearer(token)?,
                connection: None,
            })
        }
        #[cfg(not(windows))]
        {
            let _ = (pipe, token);
            Err(Failure::input("unsupported_transport"))
        }
    }

    pub fn new_uds(path: &str, token: Option<String>) -> Result<Self> {
        #[cfg(unix)]
        {
            let trimmed = path.trim();
            if trimmed.is_empty() || trimmed.contains('\0') {
                return Err(Failure::input("invalid_uds"));
            }
            Ok(Self {
                endpoint: Endpoint::Uds(PathBuf::from(trimmed)),
                host_header: HeaderValue::from_static("localhost"),
                bearer: parse_bearer(token)?,
                connection: None,
            })
        }
        #[cfg(not(unix))]
        {
            let _ = (path, token);
            Err(Failure::input("unsupported_transport"))
        }
    }

    pub fn from_a2s_socket(socket: &str, token: Option<String>) -> Result<Self> {
        let trimmed = socket.trim();
        if trimmed.starts_with(r"\\.\pipe\") {
            Self::new_pipe(trimmed, token)
        } else {
            Self::new_uds(trimmed, token)
        }
    }

    async fn connect(&self) -> Result<SendRequest<Full<Bytes>>> {
        match &self.endpoint {
            Endpoint::Http(authority) => {
                let host = authority.host().trim_matches(['[', ']']);
                let socket = TcpStream::connect((host, authority.port_u16().unwrap_or(80)))
                    .await
                    .map_err(|_| Failure::new("connect", None))?;
                let _ = socket.set_nodelay(true);
                let (sender, driver) = handshake(TokioIo::new(socket))
                    .await
                    .map_err(|_| Failure::new("connect", None))?;
                tokio::spawn(async move {
                    let _ = driver.await;
                });
                Ok(sender)
            }
            #[cfg(windows)]
            Endpoint::Pipe(pipe_name) => {
                const ERROR_PIPE_BUSY: i32 = 231;
                let mut attempts = 0usize;
                let pipe = loop {
                    match tokio::net::windows::named_pipe::ClientOptions::new().open(pipe_name) {
                        Ok(client) => break client,
                        Err(err) if err.raw_os_error() == Some(ERROR_PIPE_BUSY) && attempts < 40 => {
                            attempts += 1;
                            tokio::time::sleep(Duration::from_millis(5)).await;
                        }
                        Err(_) => return Err(Failure::new("connect", None)),
                    }
                };
                let (sender, driver) = handshake(TokioIo::new(pipe))
                    .await
                    .map_err(|_| Failure::new("connect", None))?;
                tokio::spawn(async move {
                    let _ = driver.await;
                });
                Ok(sender)
            }
            #[cfg(unix)]
            Endpoint::Uds(path) => {
                let stream = tokio::net::UnixStream::connect(path)
                    .await
                    .map_err(|_| Failure::new("connect", None))?;
                let (sender, driver) = handshake(TokioIo::new(stream))
                    .await
                    .map_err(|_| Failure::new("connect", None))?;
                tokio::spawn(async move {
                    let _ = driver.await;
                });
                Ok(sender)
            }
        }
    }

    pub fn discard(&mut self) {
        self.connection = None;
    }

    /// Execute an idempotent read request with bounded retry (up to 2 retries) on transient
    /// HTTP `502 Bad Gateway` or `503 Service Unavailable` responses. Never call for writes.
    pub async fn send_idempotent(&mut self, request: &ReadRequest) -> Result<Reply> {
        let mut attempt = 0usize;
        loop {
            match self.send(request.build()?).await {
                Ok(reply) => return Ok(reply),
                Err(err)
                    if attempt < MAX_IDEMPOTENT_READ_RETRIES
                        && err.kind == "http"
                        && matches!(err.status, Some(502 | 503)) =>
                {
                    if err.status == Some(502) {
                        self.discard();
                    }
                    attempt += 1;
                    let backoff_ms = 25u64.saturating_mul(attempt as u64);
                    tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                }
                Err(err) => return Err(err),
            }
        }
    }

    pub async fn send(&mut self, mut request: Message) -> Result<Reply> {
        let headers = request.headers_mut();
        headers.insert(header::HOST, self.host_header.clone());
        if let Some(auth) = &self.bearer {
            headers.insert(header::AUTHORIZATION, auth.clone());
        }
        // Reconnect only before submission. Never retry a dispatched operation.
        let mut sender = match self.connection.take() {
            Some(mut previous) => {
                if previous.ready().await.is_ok() {
                    previous
                } else {
                    self.connect().await?
                }
            }
            None => self.connect().await?,
        };
        let response = sender.send_request(request).await.map_err(|err| {
            Failure::new(
                if err.is_parse() {
                    "protocol"
                } else {
                    "transport"
                },
                None,
            )
        })?;
        let (parts, body) = response.into_parts();
        let status = parts.status.as_u16();
        let headers = parts.headers;
        let bad = || Failure::new("framing", Some(status));
        let length = framing(&headers).ok_or_else(bad)?;
        let data = body.collect().await.map_err(|_| bad())?.to_bytes();
        if length.is_some_and(|n| n != data.len()) {
            return Err(bad());
        }
        if !headers.get_all(header::CONNECTION).iter().any(|v| {
            v.to_str().is_ok_and(|s| {
                s.split(',')
                    .any(|part| part.trim().eq_ignore_ascii_case("close"))
            })
        }) {
            self.connection = Some(sender);
        }
        if status != 200 {
            #[derive(Deserialize)]
            struct ErrorBody {
                error: String,
            }
            // Never include a remote diagnostic or the request body in a failure.
            let error = serde_json::from_slice::<ErrorBody>(&data)
                .ok()
                .map(|e| e.error)
                .filter(|id| {
                    !id.is_empty()
                        && id.bytes().all(|c| c.is_ascii_lowercase() || c == b'_')
                        && self
                            .bearer
                            .as_ref()
                            .is_none_or(|b| !id.contains(&b.to_str().expect("ASCII bearer")[7..]))
                });
            return Err(Failure {
                error,
                ..Failure::new("http", Some(status))
            });
        }
        Ok(Reply { headers, data })
    }
}

// V2 JSON responses are length-delimited or chunked. EOF alone cannot prove completion.
fn framing(headers: &HeaderMap) -> Option<Option<usize>> {
    let mut lengths = headers.get_all(header::CONTENT_LENGTH).iter();
    let mut codings = headers.get_all(header::TRANSFER_ENCODING).iter();
    let expected = match (lengths.next(), codings.next()) {
        (Some(n), None) => Some(n.to_str().ok()?.parse().ok()?),
        (None, Some(v)) if v.as_bytes().eq_ignore_ascii_case(b"chunked") => None,
        _ => return None,
    };
    (lengths.next().is_none() && codings.next().is_none()).then_some(expected)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_http_origins() {
        for origin in [
            "https://host",
            "http://user@host",
            "http://host/path",
            "http://host?x",
            "http://host#x",
            "http://host:99999",
            "host",
        ] {
            assert!(Client::new(origin, None).is_err(), "{origin}");
        }
        assert!(Client::new("http://[::1]:8080/", None).is_ok());
        assert!(Client::new("http://localhost", Some("x\r\ny".into())).is_err());
    }
    #[test]
    fn component_boundaries() {
        assert_eq!(kv_path("a/b", "..").unwrap(), "/v2/kv/a%2Fb/%2E%2E");
        assert_eq!(
            kv_path("n", "/%2F+ ?#").unwrap(),
            "/v2/kv/n/%2F%252F%2B%20%3F%23"
        );
    }
}
