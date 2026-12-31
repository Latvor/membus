//! `/v2/anchor/*`: coarse-chunk manifests, typed fine selectors and deterministic
//! re-anchoring over HTTP. See [`crate::anchor`].
//!
//! - `POST /v2/anchor/revision` commits an artifact revision (inline or stored chunks).
//! - `POST /v2/anchor/manifest` reads a committed manifest.
//! - `POST /v2/anchor/select` creates a selector, and stores and indexes it when `store`.
//! - `POST /v2/anchor/resolve` resolves a stored or supplied selector against a revision and
//!   answers `exact`, `reanchored` (with `shift_summary`) or `stale` (with `reason`).
//! - `POST /v2/anchor/selectors` lists stored selector ids by chunk digest or by artifact.
//!
//! Manifests and selectors live under the `anchor/` key prefix of the namespace, so access is
//! authorized against that prefix; committing inline chunks also needs namespace blob write
//! access, and committing stored chunks also needs namespace blob read access.

use std::sync::Arc;
use std::time::Instant;

use axum::extract::State;
use axum::http::HeaderMap;
use axum::Json;
use serde::{Deserialize, Serialize};

use crate::anchor::{
    AnchorStore, ArtifactManifest, ChunkData, Digest, ResolveOutcome, ResolvePolicy, RevisionSpec,
    SelectRequest, Selector, DEFAULT_KEY_PREFIX,
};
use crate::storage::StorageEngine;
use crate::transport::helpers::run_blocking_query;
use crate::transport::http::state::{
    authenticate_http, default_ack, parse_role_epoch_header, HttpError, HttpState,
};
use crate::types::{validate_namespace, Ack, MembusError, Permission};

type Store = AnchorStore<dyn StorageEngine>;

fn authorize(
    state: &HttpState,
    headers: &HeaderMap,
    namespace: &str,
    permission: Permission,
) -> Result<(), HttpError> {
    validate_namespace(namespace)?;
    let principal = authenticate_http(state, headers)?;
    state.ctx.auth.authorize(
        principal.as_ref(),
        namespace,
        DEFAULT_KEY_PREFIX.as_bytes(),
        permission,
    )?;
    Ok(())
}

async fn blocking<T: Send + 'static>(
    what: &'static str,
    f: impl FnOnce() -> Result<T, MembusError> + Send + 'static,
) -> Result<T, MembusError> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| MembusError::Storage(format!("{what} task failed: {e}")))?
}

fn store(state: &HttpState, namespace: &str) -> Result<Store, MembusError> {
    AnchorStore::new(Arc::clone(&state.ctx.storage), namespace)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RevisionReq {
    namespace: String,
    revision: RevisionSpec,
    #[serde(default = "default_ack")]
    ack: Ack,
}

pub(super) async fn handle_revision(
    State(state): State<HttpState>,
    headers: HeaderMap,
    Json(req): Json<RevisionReq>,
) -> Result<Json<ArtifactManifest>, HttpError> {
    authorize(&state, &headers, &req.namespace, Permission::Write)?;
    let has_inline = req
        .revision
        .chunks
        .iter()
        .any(|c| matches!(c.data, ChunkData::Inline { .. }));
    let has_stored = req
        .revision
        .chunks
        .iter()
        .any(|c| matches!(c.data, ChunkData::Stored { .. }));
    if has_inline || has_stored {
        let principal = authenticate_http(&state, &headers)?;
        if has_inline {
            state
                .ctx
                .auth
                .authorize(principal.as_ref(), &req.namespace, b"", Permission::Write)?;
        }
        if has_stored {
            state
                .ctx
                .auth
                .authorize(principal.as_ref(), &req.namespace, b"", Permission::Read)?;
        }
    }
    let role_epoch = parse_role_epoch_header(&headers)?;
    state.ctx.check_client_write_allowed(role_epoch)?;
    let ctx = state.ctx.clone();
    let store = store(&state, &req.namespace)?;
    let manifest = blocking("anchor revision", move || {
        let _fence = ctx.acquire_client_write_fence(role_epoch)?;
        store.commit_revision(req.revision, req.ack)
    })
    .await?;
    Ok(Json(manifest))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ManifestReq {
    namespace: String,
    artifact: String,
    revision: String,
    expected_digest: Option<Digest>,
}

pub(super) async fn handle_manifest(
    State(state): State<HttpState>,
    headers: HeaderMap,
    Json(req): Json<ManifestReq>,
) -> Result<Json<ArtifactManifest>, HttpError> {
    authorize(&state, &headers, &req.namespace, Permission::Read)?;
    let store = store(&state, &req.namespace)?;
    let manifest = run_blocking_query(
        state.ctx.config.query_timeout,
        "anchor manifest",
        move || {
            let manifest = store
                .manifest(&req.artifact, &req.revision)?
                .ok_or_else(|| {
                    MembusError::NotFound(format!(
                        "revision {}@{} is not committed",
                        req.artifact, req.revision
                    ))
                })?;
            if req
                .expected_digest
                .is_some_and(|pin| pin != manifest.digest)
            {
                return Err(MembusError::TxConflict(
                    "anchor manifest digest moved".into(),
                ));
            }
            Ok(manifest)
        },
    )
    .await?;
    Ok(Json(manifest))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SelectReq {
    namespace: String,
    artifact: String,
    revision: String,
    request: SelectRequest,
    /// Store the selector and index it by chunk and artifact.
    #[serde(default)]
    store: bool,
    #[serde(default = "default_ack")]
    ack: Ack,
}

#[derive(Serialize)]
pub(super) struct SelectResp {
    selector_id: Digest,
    stored: bool,
    selector: Selector,
}

pub(super) async fn handle_select(
    State(state): State<HttpState>,
    headers: HeaderMap,
    Json(req): Json<SelectReq>,
) -> Result<Json<SelectResp>, HttpError> {
    let permission = if req.store {
        Permission::Write
    } else {
        Permission::Read
    };
    authorize(&state, &headers, &req.namespace, permission)?;
    let role_epoch = parse_role_epoch_header(&headers)?;
    if req.store {
        state.ctx.check_client_write_allowed(role_epoch)?;
    }
    let ctx = state.ctx.clone();
    let store = store(&state, &req.namespace)?;
    let resp = if req.store {
        blocking("anchor select", move || {
            let selector = store.select(&req.artifact, &req.revision, &req.request)?;
            let _fence = ctx.acquire_client_write_fence(role_epoch)?;
            let selector_id = store.put_selector(&selector, req.ack)?;
            Ok(SelectResp {
                selector_id,
                stored: true,
                selector,
            })
        })
        .await?
    } else {
        run_blocking_query(state.ctx.config.query_timeout, "anchor select", move || {
            let selector = store.select(&req.artifact, &req.revision, &req.request)?;
            let selector_id = selector.id();
            Ok(SelectResp {
                selector_id,
                stored: false,
                selector,
            })
        })
        .await?
    };
    Ok(Json(resp))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ResolveReq {
    namespace: String,
    /// Target revision of the selector's artifact.
    revision: String,
    #[serde(default)]
    selector_id: Option<Digest>,
    #[serde(default)]
    selector: Option<Selector>,
    #[serde(default)]
    policy: Option<ResolvePolicy>,
}

#[derive(Serialize)]
pub(super) struct ResolveResp {
    #[serde(flatten)]
    outcome: ResolveOutcome,
    /// Id of the resolved selector, absent when stale.
    #[serde(skip_serializing_if = "Option::is_none")]
    selector_id: Option<Digest>,
}

pub(super) async fn handle_resolve(
    State(state): State<HttpState>,
    headers: HeaderMap,
    Json(req): Json<ResolveReq>,
) -> Result<Json<ResolveResp>, HttpError> {
    authorize(&state, &headers, &req.namespace, Permission::Read)?;
    let mut store = store(&state, &req.namespace)?;
    let server_policy = ResolvePolicy::default();
    let clamped = match req.policy {
        Some(req_policy) => ResolvePolicy {
            wide_search: server_policy.wide_search && req_policy.wide_search,
            min_wide_search_bytes: server_policy
                .min_wide_search_bytes
                .max(req_policy.min_wide_search_bytes),
            min_wide_search_parts: server_policy
                .min_wide_search_parts
                .max(req_policy.min_wide_search_parts),
        },
        None => server_policy,
    };
    store = store.with_policy(clamped);
    if let Some(timeout) = state.ctx.config.query_timeout {
        if let Some(deadline) = Instant::now().checked_add(timeout) {
            store = store.with_deadline(deadline);
        }
    }
    let resp = run_blocking_query(
        state.ctx.config.query_timeout,
        "anchor resolve",
        move || {
            let outcome = match (req.selector_id, req.selector) {
                (Some(id), None) => store.resolve_id(&id, &req.revision)?,
                (None, Some(selector)) => store.resolve(&selector, &req.revision)?,
                _ => {
                    return Err(MembusError::InvalidArgument(
                        "give exactly one of selector_id and selector".into(),
                    ))
                }
            };
            let selector_id = outcome.selector().map(Selector::id);
            Ok(ResolveResp {
                outcome,
                selector_id,
            })
        },
    )
    .await?;
    Ok(Json(resp))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SelectorsReq {
    namespace: String,
    #[serde(default)]
    chunk: Option<Digest>,
    #[serde(default)]
    artifact: Option<String>,
}

#[derive(Serialize)]
pub(super) struct SelectorsResp {
    selector_ids: Vec<Digest>,
}

pub(super) async fn handle_selectors(
    State(state): State<HttpState>,
    headers: HeaderMap,
    Json(req): Json<SelectorsReq>,
) -> Result<Json<SelectorsResp>, HttpError> {
    authorize(&state, &headers, &req.namespace, Permission::Read)?;
    let store = store(&state, &req.namespace)?;
    let selector_ids = run_blocking_query(
        state.ctx.config.query_timeout,
        "anchor selectors",
        move || match (req.chunk, req.artifact) {
            (Some(chunk), None) => store.selectors_for_chunk(&chunk),
            (None, Some(artifact)) => store.selectors_for_artifact(&artifact),
            _ => Err(MembusError::InvalidArgument(
                "give exactly one of chunk and artifact".into(),
            )),
        },
    )
    .await?;
    Ok(Json(SelectorsResp { selector_ids }))
}
