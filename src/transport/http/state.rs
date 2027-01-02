use std::sync::Arc;

use axum::extract::{FromRequestParts, Request as AxumRequest, State};
use axum::http::request::Parts;
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response as AxumResponse};
use axum::Json;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use serde::Serialize;
use tokio::sync::watch;

use crate::signals::{EachChangeSubscription, LiveCoalescedSubscription};
use crate::storage::admission::{STORAGE_BYTE_LIMIT, STORAGE_OP_LIMIT};
use crate::transport::leases::LEASE_RENEWAL_LIMIT_REASON;
use crate::transport::ServerContext;
use crate::types::{
    Ack, CommitResult, CoordinatedCommit, ExpectedVersion, MembusError, Principal,
    SearchSyncStatus, SignalEvent, SlotRole, MAX_IDEMPOTENCY_KEY_BYTES,
};

pub(super) const WRITE_LIMIT_REASON: &str = "HTTP write dispatch limit reached";
pub(super) const WRITE_START_TIMEOUT_REASON: &str =
    "HTTP write dispatch deadline elapsed before execution";
pub(super) const HEADER_SEARCH_SYNC: HeaderName = HeaderName::from_static("x-membus-search-sync");
pub(super) const HEADER_ROLE_EPOCH: HeaderName = HeaderName::from_static("x-membus-role-epoch");
pub(super) const HEADER_IDEMPOTENCY_KEY: HeaderName =
    HeaderName::from_static("x-membus-idempotency-key");
pub(super) const HEADER_IDEMPOTENT_REPLAY: HeaderName =
    HeaderName::from_static("x-membus-idempotent-replay");
pub(super) const HEADER_INCLUDE_RECEIPT: HeaderName =
    HeaderName::from_static("x-membus-include-receipt");
pub(super) const HEADER_IDEMPOTENCY_RECEIPT: HeaderName =
    HeaderName::from_static("x-membus-idempotency-receipt");
pub(super) const HEADER_COMMIT_TS_MS: HeaderName = HeaderName::from_static("x-membus-commit-ts-ms");
pub(super) const HEADER_NODE_ID: HeaderName = HeaderName::from_static("x-membus-node-id");
pub(super) const HEADER_ROUTE_ORIGIN: HeaderName = HeaderName::from_static("x-membus-route-origin");
pub(super) const HEADER_ECHO_LOOP: HeaderName = HeaderName::from_static("x-membus-echo-loop");
const HEADER_RETRY_AFTER_MS: HeaderName = HeaderName::from_static("x-membus-retry-after-ms");
const HTTP_CONTROL_LIMIT: &str = "HTTP role transition limit";
const HTTP_REQUEST_LIMIT: &str = "global HTTP in-flight request limit";

#[derive(Clone)]
pub(crate) struct HttpState {
    pub(crate) ctx: ServerContext,
    pub(crate) shutdown_rx: watch::Receiver<bool>,
}

// Axum extracts fresh state for each request, including renewals and admin routes.
impl axum::extract::FromRef<Arc<HttpState>> for HttpState {
    fn from_ref(shared: &Arc<HttpState>) -> Self {
        let mut state = (**shared).clone();
        state.ctx.auth_generation = state.ctx.auth.generation();
        state
    }
}

pub(super) async fn enforce_http_concurrency_limit(
    State(state): State<HttpState>,
    req: AxumRequest,
    next: Next,
) -> AxumResponse {
    let Ok(_permit) = Arc::clone(&state.ctx.http_in_flight_sem).try_acquire_owned() else {
        return HttpError(MembusError::Busy {
            retry_after_ms: 10,
            reason: format!(
                "{HTTP_REQUEST_LIMIT} reached ({})",
                state.ctx.config.max_http_in_flight.max(1)
            ),
        })
        .into_response();
    };
    next.run(req).await
}

pub(super) fn try_acquire_http_control_permit(
    state: &HttpState,
) -> Result<tokio::sync::OwnedSemaphorePermit, HttpError> {
    Arc::clone(&state.ctx.http_control_in_flight_sem)
        .try_acquire_owned()
        .map_err(|_| {
            HttpError(MembusError::Busy {
                retry_after_ms: 10,
                reason: format!(
                    "{HTTP_CONTROL_LIMIT} reached ({})",
                    state.ctx.config.max_http_control_in_flight.max(1)
                ),
            })
        })
}

#[derive(Serialize)]
pub(super) struct HttpCommitResp {
    #[serde(flatten)]
    pub(super) commit: CommitResult,
    pub(super) search_sync: SearchSyncStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) search_committed_seq: Option<u64>,
    pub(super) idempotent_replay: bool,
}

impl From<CoordinatedCommit> for HttpCommitResp {
    fn from(result: CoordinatedCommit) -> Self {
        Self {
            commit: result.commit,
            search_sync: result.search_sync,
            search_committed_seq: result.search_committed_seq,
            idempotent_replay: result.idempotent_replay,
        }
    }
}

pub(super) fn coordinated_commit_response(res: CoordinatedCommit) -> AxumResponse {
    coordinated_commit_response_with_ts(res, None)
}

pub(super) fn coordinated_commit_response_with_ts(
    res: CoordinatedCommit,
    commit_ts_ms: Option<u64>,
) -> AxumResponse {
    let header_val = HeaderValue::from_static(res.search_sync.as_str());
    let replayed = res.idempotent_replay;
    let body = HttpCommitResp::from(res);
    let mut resp = (StatusCode::OK, Json(body)).into_response();
    resp.headers_mut().insert(HEADER_SEARCH_SYNC, header_val);
    if let Some(ts_ms) = commit_ts_ms {
        if let Ok(val) = HeaderValue::from_str(&ts_ms.to_string()) {
            resp.headers_mut().insert(HEADER_COMMIT_TS_MS, val);
        }
    }
    if replayed {
        resp.headers_mut()
            .insert(HEADER_IDEMPOTENT_REPLAY, HeaderValue::from_static("true"));
    }
    resp
}

pub(super) fn wants_idempotency_receipt(headers: &HeaderMap) -> bool {
    headers
        .get(&HEADER_INCLUDE_RECEIPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| s.trim().eq_ignore_ascii_case("true") || s.trim() == "1")
}

pub(super) fn attach_node_id_header(resp: &mut AxumResponse, node_id: &str) {
    if let Ok(val) = HeaderValue::from_str(node_id) {
        resp.headers_mut().insert(HEADER_NODE_ID, val);
    }
}

pub(super) fn attach_idempotency_receipt_header(
    resp: &mut AxumResponse,
    idempotency: Option<&crate::types::IdempotencyContext>,
    commit: &CommitResult,
    atomic_result: Option<crate::types::AtomicKvResult>,
) {
    let Some(idem) = idempotency else {
        return;
    };
    let receipt = crate::types::ReplicatedIdempotencyReceipt {
        lookup_key: crate::storage::metadata::encode_idempotency_key(idem),
        request_fingerprint_sha256: idem.request_fingerprint_sha256,
        committed_seq: commit.seq,
        committed_epoch: commit.epoch,
        committed_version: commit.seq,
        committed_versions: commit.versions.clone(),
        atomic_result,
    };
    let wire = crate::mesh::WireReplicatedIdempotencyReceipt::from(receipt);
    if let Ok(json_bytes) = serde_json::to_vec(&wire) {
        let encoded = B64.encode(json_bytes);
        if let Ok(val) = HeaderValue::from_str(&encoded) {
            resp.headers_mut().insert(HEADER_IDEMPOTENCY_RECEIPT, val);
        }
    }
}

#[derive(Serialize)]
struct ErrorBody {
    error: &'static str,
    message: String,
    /// Structured fields of typed refusals, so callers act without parsing `message`.
    #[serde(skip_serializing_if = "Option::is_none")]
    detail: Option<serde_json::Value>,
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum BusyGate {
    HttpRequests,
    HttpControl,
    LeaseRenewals,
    WriteDispatch,
    WriteStartTimeout,
    StorageOps,
    StorageBytes,
    Other,
}

impl BusyGate {
    // Busy keeps its existing wire shape across transports; classify the reasons at HTTP egress.
    fn from_reason(reason: &str) -> Self {
        for (prefix, gate) in [
            (HTTP_REQUEST_LIMIT, Self::HttpRequests),
            (HTTP_CONTROL_LIMIT, Self::HttpControl),
            (LEASE_RENEWAL_LIMIT_REASON, Self::LeaseRenewals),
            ("HTTP lease renewal", Self::LeaseRenewals),
            (WRITE_LIMIT_REASON, Self::WriteDispatch),
            (WRITE_START_TIMEOUT_REASON, Self::WriteStartTimeout),
            (STORAGE_OP_LIMIT, Self::StorageOps),
            (STORAGE_BYTE_LIMIT, Self::StorageBytes),
        ] {
            if reason.starts_with(prefix) {
                return gate;
            }
        }
        Self::Other
    }
}

fn error_detail(err: &MembusError) -> Option<serde_json::Value> {
    match err {
        MembusError::Busy {
            retry_after_ms,
            reason,
        } => Some(serde_json::json!({
            "retry_after_ms": retry_after_ms,
            "gate": BusyGate::from_reason(reason),
        })),
        MembusError::SizeBudgetTooSmall {
            budget,
            required_bytes,
            max_bytes,
        } => Some(serde_json::json!({
            "budget": budget,
            "required_bytes": required_bytes,
            "max_bytes": max_bytes,
        })),
        MembusError::RecordBudgetRefused(report) => serde_json::to_value(report.as_ref()).ok(),
        MembusError::PointerConflict {
            pointer,
            version,
            actual_sha256,
            ..
        } => Some(serde_json::json!({
            "pointer": pointer,
            "version": version,
            "actual_sha256": actual_sha256,
        })),
        MembusError::Conflict { actual, .. } => Some(serde_json::json!({ "actual": actual })),
        _ => None,
    }
}

pub(super) struct HttpError(pub(super) MembusError);

impl From<MembusError> for HttpError {
    fn from(value: MembusError) -> Self {
        Self(value)
    }
}

pub(super) const MISSING_VALUE_MESSAGE: &str =
    "missing required value: specify 'value_utf8' or 'value_b64' (pass \"value_utf8\": \"\" to store an empty value); nothing was written";

impl HttpError {
    /// A strict unknown-field rejection. `detail.accepted_fields` lists the route's sorted
    /// top-level field names when they can be introspected and is omitted otherwise.
    pub(super) fn unknown_request_fields(
        names: Vec<String>,
        accepted: Option<Vec<&'static str>>,
        summary: &str,
        write_route: bool,
    ) -> AxumResponse {
        let mut detail = serde_json::json!({ "unknown_fields": names });
        if let Some(accepted) = accepted {
            detail["accepted_fields"] = serde_json::json!(accepted);
        }
        let message = if write_route {
            format!("unknown request fields: {summary} (nothing was written)")
        } else {
            format!("unknown request fields: {summary}")
        };
        (
            StatusCode::BAD_REQUEST,
            Json(ErrorBody {
                error: "invalid_argument",
                message,
                detail: Some(detail),
            }),
        )
            .into_response()
    }

    /// A typed refusal for a PUT body carrying neither `value_utf8` nor `value_b64`.
    pub(super) fn missing_value(accepted: Option<Vec<&'static str>>) -> AxumResponse {
        let mut detail = serde_json::json!({
            "missing_one_of": ["value_utf8", "value_b64"],
        });
        if let Some(accepted) = accepted {
            detail["accepted_fields"] = serde_json::json!(accepted);
        }
        (
            StatusCode::BAD_REQUEST,
            Json(ErrorBody {
                error: "invalid_argument",
                message: MISSING_VALUE_MESSAGE.to_owned(),
                detail: Some(detail),
            }),
        )
            .into_response()
    }

    /// A typed refusal when a readable `graph:<namespace>:<key>` locator is supplied on a UTF-8
    /// graph node/seed field instead of an indexed node ID.
    pub(super) fn unsupported_graph_locator(
        locator: &str,
        utf8_field: &str,
        b64_field: &str,
    ) -> AxumResponse {
        (
            StatusCode::BAD_REQUEST,
            Json(ErrorBody {
                error: "invalid_argument",
                message: format!(
                    "unsupported graph locator '{locator}' in '{utf8_field}': readable graph:<namespace>:<key> locators are not resolved by this endpoint; pass the indexed node bytes via '{b64_field}'"
                ),
                detail: Some(serde_json::json!({
                    "unsupported_locator": locator,
                    "locator_scheme": "graph",
                    "field": utf8_field,
                    "literal_bytes_field": b64_field,
                })),
            }),
        )
            .into_response()
    }
}

impl IntoResponse for HttpError {
    fn into_response(self) -> AxumResponse {
        let (status, code) = match &self.0 {
            MembusError::Unauthorized(_) => (StatusCode::UNAUTHORIZED, "unauthorized"),
            MembusError::NotFound(_) => (StatusCode::NOT_FOUND, "not_found"),
            MembusError::InvalidArgument(_) => (StatusCode::BAD_REQUEST, "invalid_argument"),
            MembusError::Protocol(_) => (StatusCode::BAD_REQUEST, "protocol"),
            MembusError::Conflict { .. } => (StatusCode::CONFLICT, "conflict"),
            MembusError::TxConflict(_) => (StatusCode::CONFLICT, "tx_conflict"),
            MembusError::LeaseHeld { .. } => (StatusCode::CONFLICT, "lease_held"),
            MembusError::RoleFenced { role, .. } => {
                let st = if *role == SlotRole::Draining {
                    StatusCode::SERVICE_UNAVAILABLE
                } else {
                    StatusCode::CONFLICT
                };
                (st, "role_fenced")
            }
            MembusError::IdempotencyConflict(_) => (StatusCode::CONFLICT, "idempotency_conflict"),
            MembusError::Busy { .. } => (StatusCode::SERVICE_UNAVAILABLE, "busy"),
            MembusError::Gap { .. } => (StatusCode::GONE, "gap"),
            MembusError::FrameTooLarge { .. } => (StatusCode::PAYLOAD_TOO_LARGE, "frame_too_large"),
            MembusError::Corruption(_) => (StatusCode::INTERNAL_SERVER_ERROR, "corruption"),
            MembusError::Storage(_) => (StatusCode::INTERNAL_SERVER_ERROR, "storage"),
            MembusError::Io(_) => (StatusCode::INTERNAL_SERVER_ERROR, "io"),
            MembusError::Closed => (StatusCode::SERVICE_UNAVAILABLE, "closed"),
            MembusError::StaleRoute { .. } => (StatusCode::CONFLICT, "stale_route"),
            MembusError::CutExpired(_) => (StatusCode::GONE, "cut_expired"),
            MembusError::ReadRefused(_) => (StatusCode::SERVICE_UNAVAILABLE, "read_refused"),
            MembusError::ShardRefused { class, .. } => {
                use crate::types::ShardRefusal;
                let st = match class {
                    ShardRefusal::NotLeader | ShardRefusal::Deposed => {
                        StatusCode::SERVICE_UNAVAILABLE
                    }
                    ShardRefusal::Stale | ShardRefusal::Quarantined => StatusCode::CONFLICT,
                    ShardRefusal::ConfigMismatch
                    | ShardRefusal::ForeignLineage
                    | ShardRefusal::Exhausted => StatusCode::UNPROCESSABLE_ENTITY,
                };
                (st, "shard_refused")
            }
            MembusError::SizeBudgetTooSmall { .. } => {
                (StatusCode::UNPROCESSABLE_ENTITY, "size_budget_too_small")
            }
            MembusError::RecordBudgetRefused(_) => {
                (StatusCode::PAYLOAD_TOO_LARGE, "record_budget_refused")
            }
            MembusError::PointerConflict { .. } => (StatusCode::CONFLICT, "pointer_conflict"),
        };
        let conflict_kind = match &self.0 {
            MembusError::Conflict { .. } => Some(super::metrics::ConflictKind::Cas),
            MembusError::TxConflict(_) => Some(super::metrics::ConflictKind::Tx),
            MembusError::LeaseHeld { .. } => Some(super::metrics::ConflictKind::LeaseHeld),
            MembusError::IdempotencyConflict(_) => Some(super::metrics::ConflictKind::Idempotency),
            MembusError::PointerConflict { .. } => Some(super::metrics::ConflictKind::Pointer),
            MembusError::RoleFenced { role, .. } if *role != SlotRole::Draining => {
                Some(super::metrics::ConflictKind::RoleFenced)
            }
            MembusError::StaleRoute { .. } => Some(super::metrics::ConflictKind::StaleRoute),
            _ => None,
        };
        let mut response = (
            status,
            Json(ErrorBody {
                error: code,
                message: self.0.to_string(),
                detail: error_detail(&self.0),
            }),
        )
            .into_response();
        if let Some(kind) = conflict_kind {
            response.extensions_mut().insert(kind);
        }
        if let MembusError::Busy { retry_after_ms, .. } = self.0 {
            response.headers_mut().insert(
                header::RETRY_AFTER,
                HeaderValue::from(retry_after_ms.div_ceil(1_000)),
            );
            response
                .headers_mut()
                .insert(HEADER_RETRY_AFTER_MS, HeaderValue::from(retry_after_ms));
        }
        response
    }
}

pub(super) fn extract_single_header<'a>(
    headers: &'a HeaderMap,
    name: &HeaderName,
    display: &str,
) -> Result<Option<&'a str>, MembusError> {
    let mut iter = headers.get_all(name).iter();
    let Some(first) = iter.next() else {
        return Ok(None);
    };
    if iter.next().is_some() {
        return Err(MembusError::InvalidArgument(format!(
            "duplicate {display} header is not permitted"
        )));
    }
    let s = first.to_str().map_err(|_| {
        MembusError::InvalidArgument(format!("{display} header must be valid UTF-8"))
    })?;
    Ok(Some(s))
}

pub(super) fn parse_role_epoch_header(headers: &HeaderMap) -> Result<Option<u64>, MembusError> {
    let Some(s) = extract_single_header(headers, &HEADER_ROLE_EPOCH, "X-Membus-Role-Epoch")? else {
        return Ok(None);
    };
    let parsed = s.trim().parse::<u64>().map_err(|_| {
        MembusError::InvalidArgument(format!(
            "invalid X-Membus-Role-Epoch header '{s}' (expected unsigned 64-bit integer)"
        ))
    })?;
    Ok(Some(parsed))
}

pub(super) fn parse_idempotency_key_header(
    headers: &HeaderMap,
) -> Result<Option<String>, MembusError> {
    let Some(s) =
        extract_single_header(headers, &HEADER_IDEMPOTENCY_KEY, "X-Membus-Idempotency-Key")?
    else {
        return Ok(None);
    };
    if s.is_empty() || s.len() > MAX_IDEMPOTENCY_KEY_BYTES {
        return Err(MembusError::InvalidArgument(format!(
            "X-Membus-Idempotency-Key length must be 1..={MAX_IDEMPOTENCY_KEY_BYTES} bytes"
        )));
    }
    if s.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(MembusError::InvalidArgument(
            "X-Membus-Idempotency-Key must not contain ASCII control characters".to_owned(),
        ));
    }
    Ok(Some(s.to_owned()))
}

pub(super) fn extract_bearer_token(headers: &HeaderMap) -> Option<&str> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = raw.split_once(' ')?;
    if scheme.eq_ignore_ascii_case("bearer") {
        Some(token.trim())
    } else {
        None
    }
}

pub(super) fn authenticate_http(
    state: &HttpState,
    headers: &HeaderMap,
) -> Result<Option<Principal>, HttpError> {
    let token = extract_bearer_token(headers);
    let start = std::time::Instant::now();
    let mode = state.ctx.auth.mode();
    let res = state.ctx.auth.http_principal(token);
    let elapsed_ns = u64::try_from(start.elapsed().as_nanos()).unwrap_or(u64::MAX);
    state.ctx.http_metrics.record_auth_verify(mode, elapsed_ns);
    Ok(res?)
}

pub(super) fn authenticate_http_arc(
    state: &HttpState,
    headers: &HeaderMap,
) -> Result<Option<Arc<Principal>>, HttpError> {
    let token = extract_bearer_token(headers);
    let start = std::time::Instant::now();
    let mode = state.ctx.auth.mode();
    let res = state.ctx.auth.http_principal_arc(token);
    let elapsed_ns = u64::try_from(start.elapsed().as_nanos()).unwrap_or(u64::MAX);
    state.ctx.http_metrics.record_auth_verify(mode, elapsed_ns);
    Ok(res?)
}

pub(super) struct WsUpgradeAuth {
    pub(super) principal: Option<Principal>,
    pub(super) token_digest: Option<[u8; 32]>,
    pub(super) auth_generation: u64,
}

impl FromRequestParts<Arc<HttpState>> for WsUpgradeAuth {
    type Rejection = HttpError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<HttpState>,
    ) -> Result<Self, Self::Rejection> {
        use sha2::{Digest, Sha256};
        let auth_generation = state.ctx.auth.generation();
        let token = extract_bearer_token(&parts.headers);
        let principal = state.ctx.auth.http_principal(token)?;
        let token_digest = token
            .filter(|t| !t.is_empty())
            .map(|t| Sha256::digest(t.as_bytes()).into());
        Ok(Self {
            principal,
            token_digest,
            auth_generation,
        })
    }
}

pub(super) fn decode_bytes_field(
    utf8: Option<String>,
    b64: Option<String>,
    field: &str,
) -> Result<Vec<u8>, MembusError> {
    match (utf8, b64) {
        (Some(s), None) => Ok(s.into_bytes()),
        (None, Some(encoded)) => B64.decode(encoded).map_err(|err| {
            MembusError::InvalidArgument(format!("invalid base64 for '{field}': {err}"))
        }),
        (Some(_), Some(_)) => Err(MembusError::InvalidArgument(format!(
            "specify only one of '{field}_utf8' or '{field}_b64'"
        ))),
        (None, None) => Ok(Vec::new()),
    }
}

pub(super) fn require_value(
    utf8: Option<String>,
    b64: Option<String>,
) -> Result<Vec<u8>, MembusError> {
    match (utf8, b64) {
        (None, None) => Err(MembusError::InvalidArgument(
            MISSING_VALUE_MESSAGE.to_owned(),
        )),
        (u, b) => decode_bytes_field(u, b, "value"),
    }
}

/// Whether `raw` has the readable cross-graph relation locator form `graph:<namespace>:<key>`.
pub(super) fn is_readable_graph_locator(raw: &str) -> bool {
    let Some(rest) = raw.strip_prefix("graph:") else {
        return false;
    };
    let Some((namespace, key)) = rest.split_once(':') else {
        return false;
    };
    !namespace.is_empty() && !key.is_empty() && !namespace.bytes().any(|b| b.is_ascii_whitespace())
}

pub(super) fn decode_opt_bytes_field(
    utf8: Option<String>,
    b64: Option<String>,
    field: &str,
) -> Result<Option<Vec<u8>>, MembusError> {
    match (utf8, b64) {
        (None, None) => Ok(None),
        (u, b) => Ok(Some(decode_bytes_field(u, b, field)?)),
    }
}

pub(super) fn default_ack() -> Ack {
    Ack::Fast
}

pub(super) fn default_expected() -> ExpectedVersion {
    ExpectedVersion::Any
}

pub(super) fn parse_ack_param(raw: Option<&str>) -> Result<Ack, MembusError> {
    match raw {
        None => Ok(Ack::Fast),
        Some(s) if s.eq_ignore_ascii_case("fast") => Ok(Ack::Fast),
        Some(s) if s.eq_ignore_ascii_case("flush") => Ok(Ack::Flush),
        Some(other) => Err(MembusError::InvalidArgument(format!(
            "invalid ack mode '{other}' (expected 'fast' or 'flush')"
        ))),
    }
}

pub(super) enum StreamSub {
    EachChange(EachChangeSubscription),
    Live(LiveCoalescedSubscription),
}

impl StreamSub {
    pub(super) async fn next_event(&mut self) -> Result<Option<SignalEvent>, MembusError> {
        match self {
            Self::EachChange(s) => s.next_event().await,
            Self::Live(s) => s.next_event().await,
        }
    }
}

pub(super) async fn wait_shutdown_ref(rx: &mut watch::Receiver<bool>) {
    while !*rx.borrow() {
        if rx.changed().await.is_err() {
            return;
        }
    }
}

pub(super) async fn wait_shutdown(mut rx: watch::Receiver<bool>) {
    wait_shutdown_ref(&mut rx).await;
}
