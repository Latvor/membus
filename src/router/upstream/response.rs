//! Dedicated responses hold their sender until cancellation. Pooled responses
//! must be consumed in full before returning the sender to the idle pool.

use axum::http::{HeaderMap, StatusCode};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{
    body::{Frame, Incoming},
    client::conn::http1::SendRequest,
    Response,
};

use crate::router::http_headers::strip_hop_by_hop_headers;
use crate::types::MembusError;

pub(super) type UpstreamSender = SendRequest<Full<Bytes>>;

/// A streamed upstream response. Dropping it closes its dedicated connection.
pub struct ClientStream {
    pub status: StatusCode,
    pub headers: HeaderMap,
    body: Incoming,
    _connection: UpstreamSender,
}

impl ClientStream {
    pub(super) fn new(sender: UpstreamSender, response: Response<Incoming>) -> Self {
        let (parts, body) = response.into_parts();
        Self {
            status: parts.status,
            headers: strip_hop_by_hop_headers(&parts.headers),
            body,
            _connection: sender,
        }
    }

    pub(crate) async fn frame(&mut self) -> Option<Result<Frame<Bytes>, hyper::Error>> {
        self.body.frame().await
    }
}

/// Raw buffered response returned from an upstream Membus slot.
#[derive(Clone, Debug)]
pub struct UpstreamResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Bytes,
}

impl UpstreamResponse {
    pub(super) async fn read(
        response: Response<Incoming>,
        max_bytes: usize,
    ) -> Result<Self, MembusError> {
        let (parts, body) = response.into_parts();
        Ok(Self {
            status: parts.status,
            headers: strip_hop_by_hop_headers(&parts.headers),
            body: read_bounded_body(body, max_bytes).await?,
        })
    }
}

async fn read_bounded_body(mut body: Incoming, max_bytes: usize) -> Result<Bytes, MembusError> {
    let mut buf = Vec::new();
    while let Some(frame_res) = body.frame().await {
        let frame = frame_res.map_err(|err| {
            MembusError::Io(format!("failed to read upstream response body: {err}"))
        })?;
        if let Some(data) = frame.data_ref() {
            if buf.len().saturating_add(data.len()) > max_bytes {
                return Err(MembusError::FrameTooLarge {
                    len: buf.len().saturating_add(data.len()),
                    max_len: max_bytes,
                });
            }
            buf.extend_from_slice(data);
        }
    }
    Ok(Bytes::from(buf))
}
