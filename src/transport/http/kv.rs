use std::sync::Arc;
use std::time::Instant;

use axum::body::Bytes;
use axum::extract::{MatchedPath, Path, Query, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response as AxumResponse};
use axum::{Extension, Json};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde::de::IgnoredAny;
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};

use super::pressure::{elapsed_ns, Meter, Mode, ReadCost};
use crate::storage::{OwnedSnapshot, StorageEngine};
use crate::transport::helpers::run_blocking_query;
use crate::transport::http::state::{
    attach_idempotency_receipt_header, attach_node_id_header, authenticate_http,
    coordinated_commit_response_with_ts, decode_bytes_field, decode_opt_bytes_field, default_ack,
    default_expected, parse_idempotency_key_header, parse_role_epoch_header,
    wants_idempotency_receipt, HttpError, HttpState,
};
use crate::transport::write_coord::{
    coordinated_put_indexed, coordinated_remove_indexed, lookup_commit_ts_ms, CoordinatedPutArgs,
    CoordinatedRemoveArgs,
};
use crate::types::{
    Ack, AuthMode, ExpectedVersion, IdempotencyContext, IndexMutations, LeaseGuard, MembusError,
    Permission, RecordMeta, ScanOptions, ScanPage, SearchLogOp, StoredRecord,
};

use super::graph_write::{normalize_indexes, HttpIndexes, GRAPH_OWNER_ROUTE};
use super::request_fields::{accepted_fields, struct_fields, RequestFields};
use super::scan_pin::{ScanPinRequest, ScanSnapshot};
use super::write_dispatch::dispatch_write;

fn fingerprint_kv_put(
    ns: &str,
    key: &[u8],
    value: &[u8],
    expected: ExpectedVersion,
    indexes: Option<&IndexMutations>,
    search_op: Option<&SearchLogOp>,
    lease_guard: Option<&LeaseGuard>,
) -> Result<[u8; 32], MembusError> {
    let mut h = Sha256::new();
    h.update(b"membus:idem:kv_put:v1\0");
    h.update((ns.len() as u32).to_be_bytes());
    h.update(ns.as_bytes());
    h.update((key.len() as u32).to_be_bytes());
    h.update(key);
    h.update((value.len() as u32).to_be_bytes());
    h.update(value);
    let aux = serde_json::to_vec(&(expected, indexes, search_op))
        .map_err(|err| MembusError::Storage(format!("fingerprint encode failed: {err}")))?;
    h.update((aux.len() as u32).to_be_bytes());
    h.update(&aux);
    if let Some(lg) = lease_guard {
        h.update(b"membus:idem:kv_lease_guard:v1\0");
        let lg_id = (
            lg.namespace.as_str(),
            lg.resource.as_str(),
            lg.holder.as_str(),
            lg.generation,
        );
        let lg_bytes = serde_json::to_vec(&lg_id).map_err(|err| {
            MembusError::Storage(format!("lease fingerprint encode failed: {err}"))
        })?;
        h.update((lg_bytes.len() as u32).to_be_bytes());
        h.update(&lg_bytes);
    }
    Ok(h.finalize().into())
}

fn fingerprint_kv_delete(
    ns: &str,
    key: &[u8],
    expected: ExpectedVersion,
    search_op: Option<&SearchLogOp>,
    lease_guard: Option<&LeaseGuard>,
) -> Result<[u8; 32], MembusError> {
    let mut h = Sha256::new();
    h.update(b"membus:idem:kv_delete:v1\0");
    h.update((ns.len() as u32).to_be_bytes());
    h.update(ns.as_bytes());
    h.update((key.len() as u32).to_be_bytes());
    h.update(key);
    let aux = serde_json::to_vec(&(expected, search_op))
        .map_err(|err| MembusError::Storage(format!("fingerprint encode failed: {err}")))?;
    h.update((aux.len() as u32).to_be_bytes());
    h.update(&aux);
    if let Some(lg) = lease_guard {
        h.update(b"membus:idem:kv_lease_guard:v1\0");
        let lg_id = (
            lg.namespace.as_str(),
            lg.resource.as_str(),
            lg.holder.as_str(),
            lg.generation,
        );
        let lg_bytes = serde_json::to_vec(&lg_id).map_err(|err| {
            MembusError::Storage(format!("lease fingerprint encode failed: {err}"))
        })?;
        h.update((lg_bytes.len() as u32).to_be_bytes());
        h.update(&lg_bytes);
    }
    Ok(h.finalize().into())
}

/// Optional `?version=` on `GET /v2/kv/{ns}/{key}`. Only the newest version of a key is stored, so
/// the parameter is a guard: it is honored when it names the current version and refused otherwise.
#[derive(Deserialize)]
pub(super) struct KvGetQuery {
    version: Option<u64>,
    projection: Option<String>,
}

#[derive(Serialize)]
struct ProjectedGet {
    projection: &'static str,
    #[serde(flatten)]
    record: HttpPrefixRecord,
}

pub(super) async fn handle_kv_get(
    State(state): State<HttpState>,
    headers: HeaderMap,
    Path((ns, key)): Path<(String, String)>,
    Query(query): Query<KvGetQuery>,
    meter: Option<Extension<Meter>>,
) -> Result<AxumResponse, HttpError> {
    let principal = authenticate_http(&state, &headers)?;
    state
        .ctx
        .auth
        .authorize(principal.as_ref(), &ns, key.as_bytes(), Permission::Read)?;
    let storage = Arc::clone(&state.ctx.storage);
    let meter = meter.map(|Extension(meter)| meter).unwrap_or_default();
    let mode = match query.projection.as_deref() {
        None => Mode::Full,
        Some("records-base64/1") => Mode::Projected,
        Some(_) => {
            return Err(MembusError::InvalidArgument(
                "point read projection must be records-base64/1".to_owned(),
            )
            .into());
        }
    };
    meter.mode(mode);
    meter.queued();
    let wanted = query.version;
    let rec = tokio::task::spawn_blocking(move || {
        meter.started();
        let record = storage.get(&ns, key.as_bytes())?;
        if let (Some(wanted), Some(record)) = (wanted, record.as_ref()) {
            if record.meta.version != wanted {
                return Err(MembusError::Conflict {
                    namespace: ns,
                    key: key.into_bytes(),
                    expected: ExpectedVersion::Version(wanted),
                    actual: Some(record.meta.version),
                });
            }
        }
        meter.cost(&ReadCost {
            reads: 1,
            stored_bytes: record.as_ref().map_or(0, |r| r.key.len() + r.value.len()),
            ..ReadCost::default()
        });
        Ok::<_, MembusError>(record)
    })
    .await
    .map_err(|e| MembusError::Storage(format!("kv get failed: {e}")))??;
    match rec {
        Some(record) if matches!(mode, Mode::Projected) => Ok(Json(ProjectedGet {
            projection: "records-base64/1",
            record: HttpPrefixRecord {
                key: STANDARD.encode(record.key),
                value: STANDARD.encode(record.value),
                meta: record.meta,
            },
        })
        .into_response()),
        Some(record) => Ok(Json(record).into_response()),
        None => Err(HttpError(MembusError::NotFound("key not found".to_owned()))),
    }
}

#[derive(Deserialize)]
pub(super) struct HttpKvPutReq {
    value_utf8: Option<String>,
    value_b64: Option<String>,
    #[serde(default = "default_ack")]
    ack: Ack,
    #[serde(default = "default_expected")]
    expected: ExpectedVersion,
    indexes: Option<HttpIndexes>,
    search_op: Option<SearchLogOp>,
    #[serde(default)]
    lease_guard: Option<LeaseGuard>,
}

impl RequestFields for HttpKvPutReq {}

pub(super) async fn handle_kv_put(
    State(state): State<HttpState>,
    path: MatchedPath,
    headers: HeaderMap,
    Path((ns, key)): Path<(String, String)>,
    Json(req): Json<HttpKvPutReq>,
) -> Result<AxumResponse, HttpError> {
    let principal = authenticate_http(&state, &headers)?;
    state
        .ctx
        .auth
        .authorize(principal.as_ref(), &ns, key.as_bytes(), Permission::Write)?;
    if !matches!(req.expected, ExpectedVersion::Any) {
        state
            .ctx
            .auth
            .authorize(principal.as_ref(), &ns, key.as_bytes(), Permission::Read)?;
    }
    let indexes = normalize_indexes(req.indexes, path.as_str() == GRAPH_OWNER_ROUTE)?;
    if let Some(idx) = &indexes {
        state
            .ctx
            .auth
            .authorize_index_mutations(principal.as_ref(), &ns, idx)?;
    }
    if let Some(op) = &req.search_op {
        state.ctx.auth.authorize_search_op(principal.as_ref(), op)?;
    }
    if let Some(lg) = &req.lease_guard {
        state.ctx.auth.authorize(
            principal.as_ref(),
            &lg.namespace,
            lg.resource.as_bytes(),
            Permission::Write,
        )?;
    }
    let role_epoch = parse_role_epoch_header(&headers)?;
    state.ctx.check_client_write_allowed(role_epoch)?;
    let idem_key = parse_idempotency_key_header(&headers)?;
    let include_receipt = wants_idempotency_receipt(&headers);
    if req.value_utf8.is_none() && req.value_b64.is_none() {
        return Ok(HttpError::missing_value(accepted_fields::<HttpKvPutReq>()));
    }
    let value = decode_bytes_field(req.value_utf8, req.value_b64, "value")?;
    state.ctx.posting_gap_writes.observe_put(
        &ns,
        key.as_bytes(),
        &value,
        indexes.as_ref().is_some_and(|idx| !idx.edges.is_empty()),
    );
    let principal_id = if state.ctx.auth.mode() == AuthMode::Enforced {
        principal.as_ref().map(|p| p.id.clone())
    } else {
        None
    };
    let idempotency = match idem_key {
        Some(k) => Some(IdempotencyContext {
            scope_namespace: ns.clone(),
            principal_id,
            is_tx: false,
            key: k,
            request_fingerprint_sha256: fingerprint_kv_put(
                &ns,
                key.as_bytes(),
                &value,
                req.expected,
                indexes.as_ref(),
                req.search_op.as_ref(),
                req.lease_guard.as_ref(),
            )?,
        }),
        None => None,
    };
    let receipt_idem = if include_receipt {
        idempotency.clone()
    } else {
        None
    };
    let lease_guard = req.lease_guard;
    let ctx = state.ctx.clone();
    let storage = Arc::clone(&state.ctx.storage);
    let search = state.ctx.search.clone();
    let (coord, commit_ts_ms) = dispatch_write(
        &state.ctx.http_write_sem,
        "kv put",
        Meter::default(),
        move || {
            let _fence = ctx.acquire_client_write_fence(role_epoch)?;
            let coord = coordinated_put_indexed(
                &storage,
                search.as_ref(),
                CoordinatedPutArgs {
                    namespace: &ns,
                    key: key.as_bytes(),
                    value: &value,
                    ack: req.ack,
                    expected: req.expected,
                    indexes: indexes.as_ref(),
                    search_op: req.search_op,
                    idempotency: idempotency.as_ref(),
                    lease_guard: lease_guard.as_ref(),
                },
            )?;
            let ts_ms = lookup_commit_ts_ms(storage.as_ref(), coord.commit.seq);
            Ok::<_, MembusError>((coord, ts_ms))
        },
    )
    .await?;
    let commit_copy = coord.commit.clone();
    let mut resp = coordinated_commit_response_with_ts(coord, commit_ts_ms);
    attach_node_id_header(&mut resp, state.ctx.node_id());
    if include_receipt {
        attach_idempotency_receipt_header(&mut resp, receipt_idem.as_ref(), &commit_copy, None);
    }
    Ok(resp)
}

#[derive(Deserialize)]
pub(super) struct HttpKvDeleteReq {
    #[serde(default = "default_ack")]
    ack: Ack,
    #[serde(default = "default_expected")]
    expected: ExpectedVersion,
    search_op: Option<SearchLogOp>,
    #[serde(default)]
    lease_guard: Option<LeaseGuard>,
}

impl RequestFields for HttpKvDeleteReq {}

impl Default for HttpKvDeleteReq {
    fn default() -> Self {
        Self {
            ack: default_ack(),
            expected: default_expected(),
            search_op: None,
            lease_guard: None,
        }
    }
}

pub(super) async fn handle_kv_delete(
    State(state): State<HttpState>,
    headers: HeaderMap,
    Path((ns, key)): Path<(String, String)>,
    body: Bytes,
) -> Result<AxumResponse, HttpError> {
    let principal = authenticate_http(&state, &headers)?;
    state
        .ctx
        .auth
        .authorize(principal.as_ref(), &ns, key.as_bytes(), Permission::Write)?;
    let req: HttpKvDeleteReq = if body.is_empty() {
        HttpKvDeleteReq::default()
    } else {
        serde_json::from_slice(&body).map_err(|err| {
            MembusError::InvalidArgument(format!("invalid delete request JSON: {err}"))
        })?
    };
    if !matches!(req.expected, ExpectedVersion::Any) {
        state
            .ctx
            .auth
            .authorize(principal.as_ref(), &ns, key.as_bytes(), Permission::Read)?;
    }
    if let Some(op) = &req.search_op {
        state.ctx.auth.authorize_search_op(principal.as_ref(), op)?;
    }
    if let Some(lg) = &req.lease_guard {
        state.ctx.auth.authorize(
            principal.as_ref(),
            &lg.namespace,
            lg.resource.as_bytes(),
            Permission::Write,
        )?;
    }
    let role_epoch = parse_role_epoch_header(&headers)?;
    state.ctx.check_client_write_allowed(role_epoch)?;
    let idem_key = parse_idempotency_key_header(&headers)?;
    let include_receipt = wants_idempotency_receipt(&headers);
    let principal_id = if state.ctx.auth.mode() == AuthMode::Enforced {
        principal.as_ref().map(|p| p.id.clone())
    } else {
        None
    };
    let idempotency = match idem_key {
        Some(k) => Some(IdempotencyContext {
            scope_namespace: ns.clone(),
            principal_id,
            is_tx: false,
            key: k,
            request_fingerprint_sha256: fingerprint_kv_delete(
                &ns,
                key.as_bytes(),
                req.expected,
                req.search_op.as_ref(),
                req.lease_guard.as_ref(),
            )?,
        }),
        None => None,
    };
    let receipt_idem = if include_receipt {
        idempotency.clone()
    } else {
        None
    };
    let lease_guard = req.lease_guard;
    let ctx = state.ctx.clone();
    let storage = Arc::clone(&state.ctx.storage);
    let search = state.ctx.search.clone();
    let (coord, commit_ts_ms) = dispatch_write(
        &state.ctx.http_write_sem,
        "kv delete",
        Meter::default(),
        move || {
            let _fence = ctx.acquire_client_write_fence(role_epoch)?;
            let coord = coordinated_remove_indexed(
                &storage,
                search.as_ref(),
                CoordinatedRemoveArgs {
                    namespace: &ns,
                    key: key.as_bytes(),
                    ack: req.ack,
                    expected: req.expected,
                    search_op: req.search_op,
                    idempotency: idempotency.as_ref(),
                    lease_guard: lease_guard.as_ref(),
                },
            )?;
            let ts_ms = lookup_commit_ts_ms(storage.as_ref(), coord.commit.seq);
            Ok::<_, MembusError>((coord, ts_ms))
        },
    )
    .await?;
    let commit_copy = coord.commit.clone();
    let mut resp = coordinated_commit_response_with_ts(coord, commit_ts_ms);
    attach_node_id_header(&mut resp, state.ctx.node_id());
    if include_receipt {
        attach_idempotency_receipt_header(&mut resp, receipt_idem.as_ref(), &commit_copy, None);
    }
    Ok(resp)
}

#[derive(Deserialize)]
pub(super) struct HttpScanPrefixReq {
    namespace: String,
    prefix_utf8: Option<String>,
    prefix_b64: Option<String>,
    after_key_b64: Option<String>,
    #[serde(default, rename = "cursor", deserialize_with = "field_present")]
    legacy_cursor: bool,
    limit: Option<usize>,
    max_bytes: Option<usize>,
    projection: Option<serde_json::Value>,
    #[serde(default)]
    pin: bool,
    #[serde(alias = "at_seq")]
    snapshot_seq: Option<u64>,
    snapshot_pin: Option<u64>,
    retain_ms: Option<u64>,
}

impl RequestFields for HttpScanPrefixReq {
    fn is_known(field: &str) -> bool {
        // The handler recognizes the legacy spelling only to refuse it with migration guidance.
        field != "cursor" && struct_fields::<Self>().is_some_and(|fields| fields.contains(&field))
    }
}

fn field_present<'de, D: Deserializer<'de>>(deserializer: D) -> Result<bool, D::Error> {
    IgnoredAny::deserialize(deserializer).map(|_| true)
}

#[derive(Serialize)]
struct HttpPrefixPage<T> {
    projection: &'static str,
    records: Vec<T>,
    next_cursor: Option<String>,
    truncated: bool,
    snapshot_seq: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    snapshot_pin: Option<u64>,
}

impl<T: Serialize> HttpPrefixPage<T> {
    fn response<U>(
        page: ScanPage<U>,
        snapshot_pin: Option<u64>,
        projection: &'static str,
        encode: impl Fn(U) -> T,
    ) -> AxumResponse {
        Json(Self {
            projection,
            records: page.records.into_iter().map(encode).collect(),
            next_cursor: page.next_cursor.map(|cursor| STANDARD.encode(cursor)),
            truncated: page.truncated,
            snapshot_seq: page.snapshot_seq,
            snapshot_pin,
        })
        .into_response()
    }
}

/// A native scan page with the handle of the retained snapshot it was read from, if any.
#[derive(Serialize)]
pub(super) struct HttpScanPage<T = StoredRecord> {
    #[serde(flatten)]
    page: ScanPage<T>,
    #[serde(skip_serializing_if = "Option::is_none")]
    snapshot_pin: Option<u64>,
}

#[derive(Serialize)]
struct HttpPrefixKey {
    key: String,
}

#[derive(Serialize)]
struct HttpPrefixRecord {
    key: String,
    value: String,
    meta: RecordMeta,
}

enum PrefixScanPage {
    Keys(ScanPage<Vec<u8>>),
    Records(ScanPage),
}

impl PrefixScanPage {
    fn truncated(&self) -> bool {
        match self {
            Self::Keys(page) => page.truncated,
            Self::Records(page) => page.truncated,
        }
    }
}

pub(super) async fn handle_scan_prefix(
    State(state): State<HttpState>,
    headers: HeaderMap,
    meter: Option<Extension<Meter>>,
    Json(req): Json<HttpScanPrefixReq>,
) -> Result<AxumResponse, HttpError> {
    let principal = authenticate_http(&state, &headers)?;
    let prefix = decode_bytes_field(req.prefix_utf8, req.prefix_b64, "prefix")?;
    state.ctx.auth.authorize(
        principal.as_ref(),
        &req.namespace,
        &prefix,
        Permission::Read,
    )?;
    if req.legacy_cursor {
        return Err(MembusError::InvalidArgument(
            "'cursor' is unsupported for prefix scans. Send only 'after_key_b64' with the previous \
             page's 'next_cursor' (base64-encode a byte array or copy a compact base64 string)."
                .to_owned(),
        )
        .into());
    }
    let defaults = ScanOptions::default();
    let options = ScanOptions {
        after_key: decode_opt_bytes_field(None, req.after_key_b64, "after_key")?,
        limit: req.limit.unwrap_or(defaults.limit),
        max_bytes: req.max_bytes.unwrap_or(defaults.max_bytes),
    };
    let pinning = ScanPinRequest {
        pin: req.pin,
        snapshot_seq: req.snapshot_seq,
        snapshot_pin: req.snapshot_pin,
        retain_ms: req.retain_ms,
    };
    let pins = Arc::clone(&state.ctx.cut_pins);
    let storage = Arc::clone(&state.ctx.storage);
    let meter = meter.map(|Extension(meter)| meter).unwrap_or_default();
    let projection = parse_scan_projection(
        req.projection.as_ref(),
        &["keys-base64/1", "records-base64/1"],
    )?;
    let keys_only = projection == Some("keys-base64/1");
    meter.mode(match projection {
        Some(_) => Mode::Projected,
        None => Mode::Full,
    });
    meter.queued();
    let encode_meter = meter.clone();
    let (held, page) =
        run_blocking_query(state.ctx.config.query_timeout, "scan_prefix", move || {
            meter.started();
            let begin = Instant::now();
            let held = ScanSnapshot::acquire(storage.as_ref(), &pins, &pinning)?;
            let snapshot_ns = elapsed_ns(begin);
            // On error `held` drops here: an opened view is released, a named one kept.
            let page = scan_prefix_page(
                storage.as_ref(),
                held.snapshot(),
                &req.namespace,
                &prefix,
                &options,
                keys_only,
                &meter,
                snapshot_ns,
                begin,
            )?;
            Ok((held, page))
        })
        .await?;
    // Reached only when the page is delivered. A timed-out or cancelled job drops its
    // `(held, page)` output on the blocking pool and `ScanSnapshot::drop` applies the
    // failed-page rule there (no orphaned opened view; named views survive for retry).
    let snapshot_pin = held.settle(page.truncated());
    let response = encode_meter.encode(|| match (page, projection) {
        (PrefixScanPage::Keys(page), _) => {
            HttpPrefixPage::response(page, snapshot_pin, "keys-base64/1", |key| HttpPrefixKey {
                key: STANDARD.encode(key),
            })
        }
        (PrefixScanPage::Records(page), Some("records-base64/1")) => {
            HttpPrefixPage::response(page, snapshot_pin, "records-base64/1", |record| {
                HttpPrefixRecord {
                    key: STANDARD.encode(record.key),
                    value: STANDARD.encode(record.value),
                    meta: record.meta,
                }
            })
        }
        (PrefixScanPage::Records(page), _) => {
            Json(HttpScanPage { page, snapshot_pin }).into_response()
        }
    });
    Ok(response)
}

#[allow(clippy::too_many_arguments)]
fn scan_prefix_page(
    storage: &dyn StorageEngine,
    snap: &OwnedSnapshot,
    namespace: &str,
    prefix: &[u8],
    options: &ScanOptions,
    keys_only: bool,
    meter: &Meter,
    snapshot_ns: u64,
    begin: Instant,
) -> Result<PrefixScanPage, MembusError> {
    if keys_only {
        let page = storage.scan_prefix_keys(snap, namespace, prefix, options)?;
        meter.storage(snapshot_ns, elapsed_ns(begin).saturating_sub(snapshot_ns));
        if meter.enabled() {
            meter.cost(&ReadCost {
                reads: page.records.len(),
                stored_bytes: page.records.iter().map(Vec::len).sum(),
                ..ReadCost::default()
            });
        }
        return Ok(PrefixScanPage::Keys(page));
    }
    let page = storage.scan_prefix(snap, namespace, prefix, options)?;
    meter.storage(snapshot_ns, elapsed_ns(begin).saturating_sub(snapshot_ns));
    if meter.enabled() {
        meter.cost(&ReadCost {
            reads: page.records.len(),
            stored_bytes: page
                .records
                .iter()
                .map(|r| r.key.len() + r.value.len())
                .sum(),
            ..ReadCost::default()
        });
    }
    Ok(PrefixScanPage::Records(page))
}

fn parse_scan_projection<'a>(
    raw: Option<&'a serde_json::Value>,
    allowed: &[&str],
) -> Result<Option<&'a str>, MembusError> {
    let Some(val) = raw else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    if let Some(name) = val.as_str() {
        if allowed.contains(&name) {
            return Ok(Some(name));
        }
    }
    Err(MembusError::InvalidArgument(format!(
        "projection must be one of {}",
        allowed.join(", ")
    )))
}

#[derive(Deserialize)]
pub(super) struct HttpScanRangeReq {
    namespace: String,
    start_key_utf8: Option<String>,
    start_key_b64: Option<String>,
    end_key_utf8: Option<String>,
    end_key_b64: Option<String>,
    after_key_b64: Option<String>,
    limit: Option<usize>,
    max_bytes: Option<usize>,
    #[serde(default)]
    pin: bool,
    #[serde(alias = "at_seq")]
    snapshot_seq: Option<u64>,
    snapshot_pin: Option<u64>,
    retain_ms: Option<u64>,
    projection: Option<serde_json::Value>,
}

impl RequestFields for HttpScanRangeReq {}

pub(super) async fn handle_scan_range(
    State(state): State<HttpState>,
    headers: HeaderMap,
    Json(req): Json<HttpScanRangeReq>,
) -> Result<AxumResponse, HttpError> {
    let principal = authenticate_http(&state, &headers)?;
    let start_key = decode_bytes_field(req.start_key_utf8, req.start_key_b64, "start_key")?;
    let end_key = decode_bytes_field(req.end_key_utf8, req.end_key_b64, "end_key")?;
    state.ctx.auth.authorize_range(
        principal.as_ref(),
        &req.namespace,
        &start_key,
        &end_key,
        Permission::Read,
    )?;
    let projection = parse_scan_projection(req.projection.as_ref(), &["records-base64/1"])?;
    let defaults = ScanOptions::default();
    let options = ScanOptions {
        after_key: decode_opt_bytes_field(None, req.after_key_b64, "after_key")?,
        limit: req.limit.unwrap_or(defaults.limit),
        max_bytes: req.max_bytes.unwrap_or(defaults.max_bytes),
    };
    let pinning = ScanPinRequest {
        pin: req.pin,
        snapshot_seq: req.snapshot_seq,
        snapshot_pin: req.snapshot_pin,
        retain_ms: req.retain_ms,
    };
    let pins = Arc::clone(&state.ctx.cut_pins);
    let storage = Arc::clone(&state.ctx.storage);
    let (held, page) =
        run_blocking_query(state.ctx.config.query_timeout, "scan_range", move || {
            let held = ScanSnapshot::acquire(storage.as_ref(), &pins, &pinning)?;
            let page = storage.scan_range(
                held.snapshot(),
                &req.namespace,
                &start_key,
                &end_key,
                &options,
            )?;
            Ok((held, page))
        })
        .await?;
    let snapshot_pin = held.settle(page.truncated);
    let response = match projection {
        Some("records-base64/1") => {
            HttpPrefixPage::response(page, snapshot_pin, "records-base64/1", |record| {
                HttpPrefixRecord {
                    key: STANDARD.encode(record.key),
                    value: STANDARD.encode(record.value),
                    meta: record.meta,
                }
            })
        }
        _ => Json(HttpScanPage { page, snapshot_pin }).into_response(),
    };
    Ok(response)
}
