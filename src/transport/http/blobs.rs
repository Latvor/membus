use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response as AxumResponse};
use axum::Json;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::storage::{encode_sha256_hex, CasReadSource};
use crate::transport::helpers::run_blocking_query;
use crate::transport::http::state::{
    authenticate_http, parse_ack_param, parse_role_epoch_header, HttpError, HttpState,
};
use crate::types::{MembusError, Permission};

fn parse_sha256_hex(raw: &str) -> Result<[u8; 32], MembusError> {
    if raw.len() != 64 {
        return Err(MembusError::InvalidArgument(
            "sha256 hex digest must be exactly 64 hex characters".to_owned(),
        ));
    }
    let mut out = [0u8; 32];
    let bytes = raw.as_bytes();
    for i in 0..32 {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, MembusError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(MembusError::InvalidArgument(
            "invalid hex character in sha256 digest".to_owned(),
        )),
    }
}

#[derive(Deserialize)]
pub(super) struct BlobPutQuery {
    ack: Option<String>,
}

#[derive(Serialize)]
pub(super) struct BlobPutResp {
    sha256_hex: String,
}

pub(super) async fn handle_blob_put(
    State(state): State<HttpState>,
    headers: HeaderMap,
    Path(ns): Path<String>,
    Query(q): Query<BlobPutQuery>,
    body: Bytes,
) -> Result<Json<BlobPutResp>, HttpError> {
    let principal = authenticate_http(&state, &headers)?;
    state
        .ctx
        .auth
        .authorize(principal.as_ref(), &ns, b"", Permission::Write)?;
    let role_epoch = parse_role_epoch_header(&headers)?;
    state.ctx.check_client_write_allowed(role_epoch)?;
    let ack = parse_ack_param(q.ack.as_deref())?;
    let ctx = state.ctx.clone();
    let storage = Arc::clone(&state.ctx.storage);
    let data = body.to_vec();
    let digest = tokio::task::spawn_blocking(move || {
        let _fence = ctx.acquire_client_write_fence(role_epoch)?;
        storage.put_cas_blob(&ns, &data, ack)
    })
    .await
    .map_err(|e| MembusError::Storage(format!("put_cas_blob failed: {e}")))??;
    Ok(Json(BlobPutResp {
        sha256_hex: encode_sha256_hex(&digest),
    }))
}

/// Default and largest page of CAS digests returned by one `GET /v2/blobs/{ns}` request.
const DEFAULT_CAS_LIST_LIMIT: usize = 1024;
const MAX_CAS_LIST_LIMIT: usize = 4096;

#[derive(Deserialize)]
pub(super) struct BlobListQuery {
    after: Option<String>,
    limit: Option<usize>,
}

#[derive(Serialize)]
pub(super) struct BlobListResp {
    namespace: String,
    /// CAS digests in ascending byte order.
    sha256_hex: Vec<String>,
    /// Pass as `after` to read the next page. Null once the inventory is exhausted.
    next_after: Option<String>,
}

/// `GET /v2/blobs/{ns}?after=<hex>&limit=<n>`: one page of the namespace's CAS inventory.
pub(super) async fn handle_blob_list(
    State(state): State<HttpState>,
    headers: HeaderMap,
    Path(ns): Path<String>,
    Query(q): Query<BlobListQuery>,
) -> Result<Json<BlobListResp>, HttpError> {
    let principal = authenticate_http(&state, &headers)?;
    state
        .ctx
        .auth
        .authorize(principal.as_ref(), &ns, b"", Permission::Read)?;
    let after = q.after.as_deref().map(parse_sha256_hex).transpose()?;
    let limit = q
        .limit
        .unwrap_or(DEFAULT_CAS_LIST_LIMIT)
        .clamp(1, MAX_CAS_LIST_LIMIT);
    let storage = Arc::clone(&state.ctx.storage);
    let list_ns = ns.clone();
    let mut digests = run_blocking_query(
        state.ctx.config.query_timeout,
        "list_cas_blobs",
        move || storage.list_cas_blobs(&list_ns, after.as_ref(), limit + 1),
    )
    .await?;
    let more = digests.len() > limit;
    digests.truncate(limit);
    let sha256_hex: Vec<String> = digests.iter().map(encode_sha256_hex).collect();
    let next_after = if more {
        sha256_hex.last().cloned()
    } else {
        None
    };
    Ok(Json(BlobListResp {
        namespace: ns,
        sha256_hex,
        next_after,
    }))
}

#[derive(Deserialize)]
pub(super) struct ReplicatedBlobPutQuery {
    ack: Option<String>,
    /// Expected SHA-256 of the body; a mismatch is rejected before anything is stored.
    sha256: Option<String>,
}

/// `PUT /v2/replication/blobs/{ns}`: store a CAS blob copied from another slot.
///
/// CAS blobs are immutable and named by their digest, so a copy cannot overwrite or reorder
/// anything. Unlike `PUT /v2/blobs/{ns}`, a `shadow` slot accepts it, under the same role fence
/// as `/v2/replication/apply`: `read_only` and `draining` slots refuse it.
pub(super) async fn handle_replicated_blob_put(
    State(state): State<HttpState>,
    headers: HeaderMap,
    Path(ns): Path<String>,
    Query(q): Query<ReplicatedBlobPutQuery>,
    body: Bytes,
) -> Result<Json<BlobPutResp>, HttpError> {
    let principal = authenticate_http(&state, &headers)?;
    state
        .ctx
        .auth
        .authorize(principal.as_ref(), &ns, b"", Permission::Write)?;
    let role_epoch = parse_role_epoch_header(&headers)?;
    state.ctx.check_replicated_apply_allowed(role_epoch)?;
    let ack = parse_ack_param(q.ack.as_deref())?;
    if let Some(expected) = q.sha256.as_deref().map(parse_sha256_hex).transpose()? {
        let actual: [u8; 32] = Sha256::digest(&body).into();
        if actual != expected {
            return Err(HttpError(MembusError::InvalidArgument(
                "replicated CAS blob does not hash to the expected sha256".to_owned(),
            )));
        }
    }
    let ctx = state.ctx.clone();
    let storage = Arc::clone(&state.ctx.storage);
    let data = body.to_vec();
    let digest = tokio::task::spawn_blocking(move || {
        let _fence = ctx.acquire_replicated_apply_fence(role_epoch)?;
        storage.put_cas_blob(&ns, &data, ack)
    })
    .await
    .map_err(|e| MembusError::Storage(format!("replicated put_cas_blob failed: {e}")))??;
    Ok(Json(BlobPutResp {
        sha256_hex: encode_sha256_hex(&digest),
    }))
}

pub(super) async fn handle_blob_get(
    State(state): State<HttpState>,
    headers: HeaderMap,
    Path((ns, sha256_hex)): Path<(String, String)>,
) -> Result<AxumResponse, HttpError> {
    let principal = authenticate_http(&state, &headers)?;
    state
        .ctx
        .auth
        .authorize(principal.as_ref(), &ns, b"", Permission::Read)?;
    let digest = parse_sha256_hex(&sha256_hex)?;
    let storage = Arc::clone(&state.ctx.storage);
    let data = run_blocking_query(state.ctx.config.query_timeout, "get_cas_blob", move || {
        storage.get_cas_blob_with_source(&ns, &digest)
    })
    .await?;
    match data {
        Some((bytes, source)) => {
            let source = match source {
                CasReadSource::Unreported => "unreported",
                CasReadSource::Hot => "hot",
                CasReadSource::Cold => "cold",
                CasReadSource::OsCache => "os-cache",
                CasReadSource::HotFallback => "hot-fallback",
            };
            Ok((
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE.as_str(), "application/octet-stream"),
                    ("x-membus-cas-read-source", source),
                ],
                bytes,
            )
                .into_response())
        }
        None => Err(HttpError(MembusError::NotFound(
            "blob not found".to_owned(),
        ))),
    }
}

pub(super) async fn handle_blob_place(
    State(state): State<HttpState>,
    headers: HeaderMap,
    Path((ns, sha256_hex)): Path<(String, String)>,
) -> Result<StatusCode, HttpError> {
    let principal = authenticate_http(&state, &headers)?;
    state
        .ctx
        .auth
        .authorize_admin(principal.as_ref(), Some(&ns))?;
    let role_epoch = parse_role_epoch_header(&headers)?;
    state.ctx.check_client_write_allowed(role_epoch)?;
    let digest = parse_sha256_hex(&sha256_hex)?;
    let ctx = state.ctx.clone();
    let storage = Arc::clone(&state.ctx.storage);
    let placed = tokio::task::spawn_blocking(move || {
        let _fence = ctx.acquire_client_write_fence(role_epoch)?;
        storage.place_cas_blob(&ns, &digest)
    })
    .await
    .map_err(|e| MembusError::Storage(format!("blob placement failed: {e}")))??;
    if placed {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(HttpError(MembusError::NotFound(
            "blob not found".to_owned(),
        )))
    }
}

pub(super) async fn handle_blob_head(
    State(state): State<HttpState>,
    headers: HeaderMap,
    Path((ns, sha256_hex)): Path<(String, String)>,
) -> Result<StatusCode, HttpError> {
    let principal = authenticate_http(&state, &headers)?;
    state
        .ctx
        .auth
        .authorize(principal.as_ref(), &ns, b"", Permission::Read)?;
    let digest = parse_sha256_hex(&sha256_hex)?;
    let storage = Arc::clone(&state.ctx.storage);
    let exists = run_blocking_query(state.ctx.config.query_timeout, "has_cas_blob", move || {
        storage.has_cas_blob(&ns, &digest)
    })
    .await?;
    if exists {
        Ok(StatusCode::OK)
    } else {
        Err(HttpError(MembusError::NotFound(
            "blob not found".to_owned(),
        )))
    }
}
