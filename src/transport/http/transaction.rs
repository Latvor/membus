use std::sync::Arc;

use axum::extract::{MatchedPath, State};
use axum::http::HeaderMap;
use axum::response::Response as AxumResponse;
use axum::{Extension, Json};
use serde::Deserialize;
use sha2::{Digest, Sha256};

use super::graph_write::{normalize_mutations, HttpIndexedMutation, GRAPH_OWNERS_ROUTE};
use super::pressure::{Meter, Mode};
use super::state::{
    attach_idempotency_receipt_header, attach_node_id_header, authenticate_http,
    coordinated_commit_response_with_ts,
    default_ack, parse_idempotency_key_header, parse_role_epoch_header, wants_idempotency_receipt,
    HttpError, HttpState,
};
use crate::transport::write_coord::{
    coordinated_commit_indexed_tx_idempotent_with_guards, lookup_commit_ts_ms,
};
use crate::types::{
    encode_sha256_hex, Ack, AuthMode, IdempotencyContext, IndexedMutation, LeaseGuard, MembusError,
    MutationOp, OrderedIndexVersionGuard, Permission, VersionGuard,
};

use super::request_fields::RequestFields;
use super::write_dispatch::dispatch_write;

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
            MembusError::Storage(format!("ordered_index_guards fingerprint encode failed: {err}"))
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

impl RequestFields for HttpTxReq {}

pub(super) async fn handle_tx(
    State(state): State<HttpState>,
    path: MatchedPath,
    headers: HeaderMap,
    meter: Option<Extension<Meter>>,
    Json(req): Json<HttpTxReq>,
) -> Result<AxumResponse, HttpError> {
    let principal = authenticate_http(&state, &headers)?;
    state.ctx.auth.require_authenticated(principal.as_ref())?;
    for g in &req.guards {
        state
            .ctx
            .auth
            .authorize(principal.as_ref(), &g.namespace, &g.key, Permission::Read)?;
    }
    for lg in &req.lease_guards {
        state.ctx.auth.authorize(
            principal.as_ref(),
            &lg.namespace,
            lg.resource.as_bytes(),
            Permission::Write,
        )?;
    }
    for og in &req.ordered_index_guards {
        state
            .ctx
            .auth
            .authorize(principal.as_ref(), &og.namespace, b"", Permission::Read)?;
    }
    let mutations = normalize_mutations(req.mutations, path.as_str() == GRAPH_OWNERS_ROUTE)?;
    for m in &mutations {
        state.ctx.auth.authorize(
            principal.as_ref(),
            &m.mutation.namespace,
            &m.mutation.key,
            Permission::Write,
        )?;
        if let Some(idx) = &m.indexes {
            state.ctx.auth.authorize_index_mutations(
                principal.as_ref(),
                &m.mutation.namespace,
                idx,
            )?;
        }
        if let Some(op) = &m.search_op {
            state.ctx.auth.authorize_search_op(principal.as_ref(), op)?;
        }
        if let MutationOp::Put { value } = &m.mutation.op {
            state.ctx.posting_gap_writes.observe_put(
                &m.mutation.namespace,
                &m.mutation.key,
                value,
                m.indexes.as_ref().is_some_and(|idx| !idx.edges.is_empty()),
            );
        }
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
        }),
        None => None,
    };
    let receipt_idem = if include_receipt {
        idempotency.clone()
    } else {
        None
    };
    let ctx = state.ctx.clone();
    let storage = Arc::clone(&state.ctx.storage);
    let search = state.ctx.search.clone();
    let meter = meter.map(|Extension(meter)| meter).unwrap_or_default();
    meter.mode(Mode::Full);
    let (coord, commit_ts_ms) = dispatch_write(&state.ctx.http_write_sem, "tx", meter, move || {
        let _fence = ctx.acquire_client_write_fence(role_epoch)?;
        let coord = coordinated_commit_indexed_tx_idempotent_with_guards(
            &storage,
            search.as_ref(),
            &req.guards,
            &req.lease_guards,
            &req.ordered_index_guards,
            mutations,
            req.ack,
            idempotency.as_ref(),
        )?;
        let ts_ms = lookup_commit_ts_ms(storage.as_ref(), coord.commit.seq);
        Ok::<_, MembusError>((coord, ts_ms))
    })
    .await?;
    let commit_copy = coord.commit.clone();
    let mut resp = coordinated_commit_response_with_ts(coord, commit_ts_ms);
    attach_node_id_header(&mut resp, state.ctx.node_id());
    if include_receipt {
        attach_idempotency_receipt_header(&mut resp, receipt_idem.as_ref(), &commit_copy, None);
    }
    Ok(resp)
}
