use std::sync::{mpsc, Arc};
use std::thread;

use axum::extract::{Path, Request, State};
use axum::http::HeaderMap;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response as AxumResponse};
use axum::{Extension, Json};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::{oneshot, OwnedSemaphorePermit, Semaphore};

use super::pressure::Meter;
use crate::transport::http::state::{
    authenticate_http, parse_role_epoch_header, HttpError, HttpState,
};
use crate::types::{LeaseGrant, MembusError, Permission, Principal};

use super::request_fields::RequestFields;

const RENEWAL_WORKERS: usize = 4;
const MAX_RENEWALS_IN_FLIGHT: usize = 64;
type RenewalJob = Box<dyn FnOnce() + Send>;

/// Keep renewals schedulable even when bulk requests occupy the Tokio blocking pool.
#[derive(Clone)]
pub(super) struct LeaseRenewals {
    permits: Arc<Semaphore>,
    jobs: mpsc::Sender<RenewalJob>,
}

pub(super) struct RenewalWorkers(Vec<oneshot::Receiver<()>>);

impl RenewalWorkers {
    pub(super) async fn drain(self) {
        for done in self.0 {
            let _ = done.await;
        }
    }
}

impl LeaseRenewals {
    pub(super) fn new() -> Result<(Self, RenewalWorkers), MembusError> {
        let (jobs, receiver) = mpsc::channel::<RenewalJob>();
        let receiver = Arc::new(Mutex::new(receiver));
        let mut workers = Vec::with_capacity(RENEWAL_WORKERS);
        for id in 0..RENEWAL_WORKERS {
            let receiver = Arc::clone(&receiver);
            let (finished, done) = oneshot::channel();
            thread::Builder::new()
                .name(format!("membus-http-renew-{id}"))
                .spawn(move || {
                    while let Ok(job) = {
                        let receiver = receiver.lock();
                        receiver.recv()
                    } {
                        job();
                    }
                    let _ = finished.send(());
                })?;
            workers.push(done);
        }
        Ok((
            Self {
                permits: Arc::new(Semaphore::new(MAX_RENEWALS_IN_FLIGHT)),
                jobs,
            },
            RenewalWorkers(workers),
        ))
    }
}

pub(super) async fn admit_renewal(
    State(renewals): State<LeaseRenewals>,
    mut req: Request,
    next: Next,
) -> AxumResponse {
    let Ok(permit) = Arc::clone(&renewals.permits).try_acquire_owned() else {
        return HttpError(MembusError::Busy {
            retry_after_ms: 10,
            reason: "HTTP lease renewal request limit reached".to_owned(),
        })
        .into_response();
    };
    req.extensions_mut().insert(Arc::new(permit));
    next.run(req).await
}

#[derive(Deserialize)]
pub(super) struct LeaseAcquireReq {
    namespace: String,
    resource: String,
    holder: String,
    ttl_ms: u64,
    // Retain a fresh 32-byte random secret at the caller until the grant is received.
    recovery_secret: Option<String>,
}

impl RequestFields for LeaseAcquireReq {}

fn recovery_digest(
    secret: &str,
    principal: Option<&Principal>,
    ttl_ms: u64,
) -> Result<[u8; 32], MembusError> {
    if secret.len() != 64
        || !secret
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err(MembusError::InvalidArgument(
            "recovery_secret must contain 64 lowercase hex digits".into(),
        ));
    }
    let mut hash = Sha256::new();
    hash.update(b"membus:lease:acquire-recovery:v1\0");
    hash.update(secret.as_bytes());
    hash.update(ttl_ms.to_be_bytes());
    if let Some(principal) = principal {
        hash.update([1]);
        hash.update(principal.id.as_bytes());
    } else {
        hash.update([0]);
    }
    Ok(hash.finalize().into())
}

pub(super) async fn handle_lease_acquire(
    State(state): State<HttpState>,
    headers: HeaderMap,
    Json(req): Json<LeaseAcquireReq>,
) -> Result<Json<LeaseGrant>, HttpError> {
    let principal = authenticate_http(&state, &headers)?;
    state.ctx.auth.authorize(
        principal.as_ref(),
        &req.namespace,
        req.resource.as_bytes(),
        Permission::Write,
    )?;
    let role_epoch = parse_role_epoch_header(&headers)?;
    state.ctx.check_client_write_allowed(role_epoch)?;
    let recovery = req
        .recovery_secret
        .as_deref()
        .map(|secret| recovery_digest(secret, principal.as_ref(), req.ttl_ms))
        .transpose()?;
    let ctx = state.ctx.clone();
    let leases = Arc::clone(&state.ctx.leases);
    let grant = tokio::task::spawn_blocking(move || {
        let _fence = ctx.acquire_client_write_fence(role_epoch)?;
        leases.acquire_lease_with_recovery(
            &req.namespace,
            &req.resource,
            &req.holder,
            req.ttl_ms,
            recovery,
        )
    })
    .await
    .map_err(|e| MembusError::Storage(format!("acquire_lease failed: {e}")))??;
    Ok(Json(grant))
}

#[derive(Deserialize)]
pub(super) struct LeaseRenewReq {
    namespace: String,
    resource: String,
    holder: String,
    generation: u64,
    token: String,
    ttl_ms: u64,
}

impl RequestFields for LeaseRenewReq {}

pub(super) async fn handle_lease_renew(
    State(state): State<HttpState>,
    Extension(renewals): Extension<LeaseRenewals>,
    Extension(permit): Extension<Arc<OwnedSemaphorePermit>>,
    headers: HeaderMap,
    meter: Option<Extension<Meter>>,
    Json(req): Json<LeaseRenewReq>,
) -> Result<Json<LeaseGrant>, HttpError> {
    let principal = authenticate_http(&state, &headers)?;
    state.ctx.auth.authorize(
        principal.as_ref(),
        &req.namespace,
        req.resource.as_bytes(),
        Permission::Write,
    )?;
    let role_epoch = parse_role_epoch_header(&headers)?;
    state.ctx.check_client_write_allowed(role_epoch)?;
    let ctx = state.ctx.clone();
    let meter = meter.map(|Extension(meter)| meter).unwrap_or_default();
    let (reply, result) = oneshot::channel();
    meter.queued();
    renewals
        .jobs
        .send(Box::new(move || {
            // Keep admission charged through durable completion, even if the client disconnects.
            let _permit = permit;
            meter.started();
            let grant = ctx.acquire_client_write_fence(role_epoch).and_then(|_fence| {
                ctx.leases.renew_lease(
                    &req.namespace,
                    &req.resource,
                    &req.holder,
                    req.generation,
                    &req.token,
                    req.ttl_ms,
                )
            });
            let _ = reply.send(grant);
        }))
        .map_err(|_| MembusError::Closed)?;
    let grant = result
        .await
        .map_err(|e| MembusError::Storage(format!("renew_lease failed: {e}")))??;
    Ok(Json(grant))
}

#[derive(Deserialize)]
pub(super) struct LeaseTokenReq {
    namespace: String,
    resource: String,
    holder: String,
    generation: u64,
    token: String,
}

impl RequestFields for LeaseTokenReq {}

#[derive(Serialize)]
pub(super) struct BoolResp {
    ok: bool,
}

pub(super) async fn handle_lease_release(
    State(state): State<HttpState>,
    headers: HeaderMap,
    Json(req): Json<LeaseTokenReq>,
) -> Result<Json<BoolResp>, HttpError> {
    let principal = authenticate_http(&state, &headers)?;
    state.ctx.auth.authorize(
        principal.as_ref(),
        &req.namespace,
        req.resource.as_bytes(),
        Permission::Write,
    )?;
    let role_epoch = parse_role_epoch_header(&headers)?;
    state.ctx.check_client_write_allowed(role_epoch)?;
    let ctx = state.ctx.clone();
    let leases = Arc::clone(&state.ctx.leases);
    tokio::task::spawn_blocking(move || {
        let _fence = ctx.acquire_client_write_fence(role_epoch)?;
        leases.release_lease(
            &req.namespace,
            &req.resource,
            &req.holder,
            req.generation,
            &req.token,
        )
    })
    .await
    .map_err(|e| MembusError::Storage(format!("release_lease failed: {e}")))??;
    Ok(Json(BoolResp { ok: true }))
}

pub(super) async fn handle_lease_validate(
    State(state): State<HttpState>,
    headers: HeaderMap,
    Json(req): Json<LeaseTokenReq>,
) -> Result<Json<BoolResp>, HttpError> {
    let principal = authenticate_http(&state, &headers)?;
    state.ctx.auth.authorize(
        principal.as_ref(),
        &req.namespace,
        req.resource.as_bytes(),
        Permission::Read,
    )?;
    let leases = Arc::clone(&state.ctx.leases);
    let valid = tokio::task::spawn_blocking(move || {
        leases.validate_lease(
            &req.namespace,
            &req.resource,
            &req.holder,
            req.generation,
            &req.token,
        )
    })
    .await
    .map_err(|e| MembusError::Storage(format!("validate_lease failed: {e}")))??;
    Ok(Json(BoolResp { ok: valid }))
}

pub(super) async fn handle_lease_inspect(
    State(state): State<HttpState>,
    headers: HeaderMap,
    Path((ns, resource)): Path<(String, String)>,
) -> Result<AxumResponse, HttpError> {
    let principal = authenticate_http(&state, &headers)?;
    state.ctx.auth.authorize(
        principal.as_ref(),
        &ns,
        resource.as_bytes(),
        Permission::Read,
    )?;
    let leases = Arc::clone(&state.ctx.leases);
    let lease = tokio::task::spawn_blocking(move || leases.inspect_lease(&ns, &resource))
        .await
        .map_err(|e| MembusError::Storage(format!("inspect_lease failed: {e}")))??;
    match lease {
        Some(grant) => Ok(Json(grant).into_response()),
        None => Err(HttpError(MembusError::NotFound(
            "active lease not found".to_owned(),
        ))),
    }
}
