use axum::extract::{MatchedPath, State};
use axum::http::HeaderMap;
use axum::response::Response as AxumResponse;
use axum::Extension;
use serde::Deserialize;
use sha2::{Digest, Sha256};

use super::graph_write::{normalize_mutations, HttpIndexedMutation, GRAPH_OWNERS_ROUTE};
use super::pressure::{Meter, Mode};
use super::state::{authenticate_http_arc, default_ack, HttpError, HttpState};
use crate::transport::write_coord::coordinated_commit_indexed_tx_idempotent_with_guards;
use crate::types::{
    encode_sha256_hex, Ack, IdempotencyContext, IndexedMutation, LeaseGuard, MembusError,
    OrderedIndexVersionGuard, Permission, VersionGuard,
};

use super::request_fields::{ObservedJson, RequestFields};
use super::write_dispatch::WriteHeaders;

fn tx_namespace_scope(
    guards: &[VersionGuard],
    lease_guards: &[LeaseGuard],
    ordered_index_guards: &[OrderedIndexVersionGuard],
    mutations: &[IndexedMutation],
) -> String {
    let mut namespaces: Vec<&str> = Vec::with_capacity(
        guards.len() + lease_guards.len() + ordered_index_guards.len() + mutations.len(),
    );
    for g in guards {
        namespaces.push(g.namespace.as_str());
    }
    for lg in lease_guards {
        namespaces.push(lg.namespace.as_str());
    }
    for og in ordered_index_guards {
        namespaces.push(og.namespace.as_str());
    }
    for m in mutations {
        namespaces.push(m.mutation.namespace.as_str());
    }
    namespaces.sort_unstable();
    namespaces.dedup();
    let mut h = Sha256::new();
    h.update(b"membus:idem:tx_scope:v1\0");
    h.update((namespaces.len() as u32).to_be_bytes());
    for ns in namespaces {
        h.update((ns.len() as u32).to_be_bytes());
        h.update(ns.as_bytes());
    }
    let digest: [u8; 32] = h.finalize().into();
    encode_sha256_hex(&digest)
}

fn fingerprint_tx(
    guards: &[VersionGuard],
    lease_guards: &[LeaseGuard],
    ordered_index_guards: &[OrderedIndexVersionGuard],
    mutations: &[IndexedMutation],
) -> Result<[u8; 32], MembusError> {
    let mut h = Sha256::new();
    h.update(b"membus:idem:tx:v1\0");
    let body = serde_json::to_vec(&(guards, mutations))
        .map_err(|err| MembusError::Storage(format!("fingerprint encode failed: {err}")))?;
    h.update((body.len() as u32).to_be_bytes());
    h.update(&body);
    if !lease_guards.is_empty() {
        // Hash non-secret lease identity tuples only; never persist or hash raw lease tokens.
        h.update(b"membus:idem:tx_lease_guards:v1\0");
        let lease_ids: Vec<(&str, &str, &str, u64)> = lease_guards
            .iter()
            .map(|lg| {
                (
                    lg.namespace.as_str(),
                    lg.resource.as_str(),
                    lg.holder.as_str(),
                    lg.generation,
                )
            })
            .collect();
        let lease_bytes = serde_json::to_vec(&lease_ids).map_err(|err| {
            MembusError::Storage(format!("lease fingerprint encode failed: {err}"))
        })?;
        h.update((lease_bytes.len() as u32).to_be_bytes());
        h.update(&lease_bytes);
    }
    if !ordered_index_guards.is_empty() {
        h.update(b"membus:idem:tx_ordered_index_guards:v1\0");
        let ord_bytes = serde_json::to_vec(ordered_index_guards).map_err(|err| {
            MembusError::Storage(format!(
                "ordered_index_guards fingerprint encode failed: {err}"
            ))
        })?;
        h.update((ord_bytes.len() as u32).to_be_bytes());
        h.update(&ord_bytes);
    }
    Ok(h.finalize().into())
}

#[derive(Deserialize)]
pub(super) struct HttpTxReq {
    #[serde(default = "default_ack")]
    ack: Ack,
    #[serde(default)]
    guards: Vec<VersionGuard>,
    #[serde(default)]
    lease_guards: Vec<LeaseGuard>,
    #[serde(default)]
    ordered_index_guards: Vec<OrderedIndexVersionGuard>,
    mutations: Vec<HttpIndexedMutation>,
}

impl RequestFields for HttpTxReq {
    const DECODE_ONCE: bool = true;
}

pub(super) async fn handle_tx(
    State(state): State<HttpState>,
    path: MatchedPath,
    headers: HeaderMap,
    meter: Option<Extension<Meter>>,
    ObservedJson(req): ObservedJson<HttpTxReq>,
) -> Result<AxumResponse, HttpError> {
    let principal = authenticate_http_arc(&state, &headers)?;
    state.ctx.auth.require_authenticated(principal.as_deref())?;
    for g in &req.guards {
        state
            .ctx
            .auth
            .authorize(principal.as_deref(), &g.namespace, &g.key, Permission::Read)?;
    }
    for lg in &req.lease_guards {
        state.ctx.auth.authorize(
            principal.as_deref(),
            &lg.namespace,
            lg.resource.as_bytes(),
            Permission::Write,
        )?;
    }
    for og in &req.ordered_index_guards {
        state
            .ctx
            .auth
            .authorize(principal.as_deref(), &og.namespace, b"", Permission::Read)?;
    }
    let mutations = normalize_mutations(req.mutations, path.as_str() == GRAPH_OWNERS_ROUTE)?;
    for m in &mutations {
        state.ctx.auth.authorize(
            principal.as_deref(),
            &m.mutation.namespace,
            &m.mutation.key,
            Permission::Write,
        )?;
        if let Some(idx) = &m.indexes {
            state.ctx.auth.authorize_index_mutations(
                principal.as_deref(),
                &m.mutation.namespace,
                idx,
            )?;
        }
        if let Some(op) = &m.search_op {
            state.ctx.auth.authorize_search_op(principal.as_deref(), op)?;
        }
    }
    for m in &mutations {
        state.ctx.posting_gap_writes.observe_mutation(m);
    }
    let write = WriteHeaders::parse(&state, &headers)?;
    let write = write.prepare(&state, principal.as_deref(), |k, principal_id| {
        Ok(IdempotencyContext {
            scope_namespace: tx_namespace_scope(
                &req.guards,
                &req.lease_guards,
                &req.ordered_index_guards,
                &mutations,
            ),
            principal_id,
            is_tx: true,
            key: k,
            request_fingerprint_sha256: fingerprint_tx(
                &req.guards,
                &req.lease_guards,
                &req.ordered_index_guards,
                &mutations,
            )?,
        })
    })?;
    let meter = meter.map(|Extension(meter)| meter).unwrap_or_default();
    meter.mode(Mode::Full);
    write
        .commit(&state, "tx", meter, move |ctx, idempotency| {
            coordinated_commit_indexed_tx_idempotent_with_guards(
                &ctx.storage,
                ctx.search.as_ref(),
                &req.guards,
                &req.lease_guards,
                &req.ordered_index_guards,
                mutations,
                req.ack,
                idempotency,
            )
        })
        .await
}
