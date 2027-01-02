use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::transport::write_coord::{
    coordinated_commit_indexed_tx_idempotent, lookup_commit_ts_ms, project_tx_search,
};
use crate::types::{
    Ack, AuthMode, CommitResult, CoordinatedCommit, ExpectedVersion, IdempotencyContext,
    IndexedMutation, MembusError, MutationOp, Permission, Principal, StoredRecord, VersionGuard,
};

use super::graph_proof::{
    bound, digest, encode, invalid, key, require_capability, snapshot, Cut, HeadReader, Projection,
    Proof, ProofBudget, CAPABILITY, MAX_HEADS, MAX_PROOF_BYTES, MAX_STORED_BYTES, SHAPE,
};
use super::pressure::{Meter, Mode};
use super::state::{
    attach_node_id_header, authenticate_http, default_ack, parse_idempotency_key_header,
    parse_role_epoch_header, HttpCommitResp, HttpError, HttpState, HEADER_COMMIT_TS_MS,
    HEADER_IDEMPOTENT_REPLAY, HEADER_SEARCH_SYNC,
};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Head {
    key_b64: String,
    version: Option<u64>,
    value_sha256: Option<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Chain {
    capability: String,
    namespace: String,
    storage_epoch: u64,
    heads: Vec<Head>,
    mutations: Vec<IndexedMutation>,
    fields: Vec<String>,
    max_stored_bytes: usize,
    max_proof_bytes: usize,
    #[serde(default = "default_ack")]
    ack: Ack,
}

#[derive(Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
enum Readback {
    Verified { cut: Cut, records: Vec<Proof> },
    Unverified { reason: &'static str },
}

#[derive(Serialize)]
struct Receipt {
    capability: &'static str,
    projection: &'static str,
    fields: Vec<String>,
    #[serde(flatten)]
    commit: HttpCommitResp,
    readback: Readback,
}

struct Plan {
    request: Chain,
    projection: Projection,
    pins: BTreeMap<Vec<u8>, (ExpectedVersion, Option<String>)>,
    guards: Vec<VersionGuard>,
    writes: Vec<(Vec<u8>, Option<String>)>,
    idempotency: IdempotencyContext,
}

impl Plan {
    fn compile(
        state: &HttpState,
        principal: Option<&Principal>,
        request: Chain,
        idem_key: String,
    ) -> Result<Self, MembusError> {
        let ctx = &state.ctx;
        require_capability(&request.capability)?;
        bound(request.heads.len(), MAX_HEADS)?;
        bound(request.mutations.len(), request.heads.len())?;
        bound(request.max_stored_bytes, MAX_STORED_BYTES)?;
        bound(request.max_proof_bytes, MAX_PROOF_BYTES)?;
        let projection = Projection {
            fields: request.fields.clone(),
            filter: None,
        };
        projection.validate()?;
        let pins = bind_pins(state, principal, &request)?;
        let mut writes = BTreeMap::new();
        let mut budget = ProofBudget::new(request.max_stored_bytes, request.max_proof_bytes);
        for item in &request.mutations {
            let mutation = &item.mutation;
            if mutation.namespace != request.namespace {
                return Err(invalid("graph mutation namespace differs from the plan"));
            }
            let Some((expected, _)) = pins.get(&mutation.key) else {
                return Err(invalid("graph mutation requires an exact head pin"));
            };
            authorize_write(state, principal, item)?;
            let value = match &mutation.op {
                MutationOp::Put { value } => {
                    budget.store(mutation.key.len() + value.len())?;
                    Some(value.as_slice())
                }
                MutationOp::Remove if *expected == ExpectedVersion::Absent => {
                    return Err(invalid("graph plan cannot remove an absent head"));
                }
                MutationOp::Remove => None,
            };
            // Check return shape and budget before the write. A max-width version
            // gives an upper bound on the independent readback's proof bytes.
            projection.project(&mutation.key, value.map(|raw| (u64::MAX, raw)), &mut budget)?;
            if writes
                .insert(mutation.key.clone(), value.map(digest))
                .is_some()
            {
                return Err(invalid("duplicate graph mutation key"));
            }
        }
        let guards = pins
            .iter()
            .map(|(key, (expected, _))| VersionGuard {
                namespace: request.namespace.clone(),
                key: key.clone(),
                expected: *expected,
            })
            .collect();
        let idempotency = IdempotencyContext {
            scope_namespace: digest(&encode(&(CAPABILITY, &request.namespace))?),
            principal_id: if ctx.auth.mode() != AuthMode::Disabled {
                principal.map(|p| p.id.clone())
            } else {
                None
            },
            is_tx: true,
            key: idem_key,
            request_fingerprint_sha256: Sha256::digest(encode(&request)?).into(),
        };
        // Versions returned by the commit are in mutation order.
        let writes = request
            .mutations
            .iter()
            .map(|item| {
                let key = &item.mutation.key;
                (
                    key.clone(),
                    writes.remove(key).expect("each mutation has a write"),
                )
            })
            .collect();
        Ok(Self {
            request,
            projection,
            pins,
            guards,
            writes,
            idempotency,
        })
    }

    fn verify_pins(
        &self,
        state: &HttpState,
        budget: &mut ProofBudget,
    ) -> Result<bool, MembusError> {
        let storage = &state.ctx.storage;
        // Pins compare versions and digests of their own keys. They need one consistent view,
        // not an exact cut, so commits to other keys cannot fail them.
        let (_, snap) = state
            .ctx
            .cut_pins
            .acquire_snapshot(storage.as_ref(), crate::types::GroupId(0))?;
        let mut heads = HeadReader::new(
            storage.as_ref(),
            &snap,
            &self.request.namespace,
            self.pins.keys(),
        );
        for (key, (expected, digest_expected)) in &self.pins {
            let record = heads.read(key, budget)?;
            budget.admit(record.as_ref())?;
            let matches = match (expected, record.as_ref(), digest_expected) {
                (ExpectedVersion::Absent, None, _) => true,
                (ExpectedVersion::Version(version), Some(record), Some(sha)) => {
                    record.meta.version == *version && digest(&record.value) == *sha
                }
                _ => false,
            };
            if !matches {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn execute(
        mut self,
        state: &HttpState,
        role_epoch: Option<u64>,
        deadline: Option<Instant>,
        meter: &Meter,
    ) -> Result<Response, MembusError> {
        let ctx = &state.ctx;
        let storage = &ctx.storage;
        let mut budget =
            ProofBudget::new(self.request.max_stored_bytes, self.request.max_proof_bytes);
        let mut readback_budget =
            ProofBudget::new(self.request.max_stored_bytes, self.request.max_proof_bytes);
        let result = (|| {
            if storage.epoch() != self.request.storage_epoch {
                return Err(MembusError::TxConflict(
                    "graph chain storage epoch differs".to_owned(),
                ));
            }
            let _fence = ctx.acquire_client_write_fence(role_epoch)?;
            check_deadline(deadline)?;
            let commit = self.commit(state, deadline, &mut budget)?;
            let readback = self
                .readback(state, &commit.commit, &mut readback_budget)
                .unwrap_or(Readback::Unverified {
                    reason: "readback_unavailable",
                });
            if matches!(readback, Readback::Verified { .. }) {
                budget.cost.proof_bytes = readback_budget.cost.proof_bytes;
            }
            let ts = lookup_commit_ts_ms(storage.as_ref(), commit.commit.seq);
            Ok(self.response(commit, ts, readback, ctx.node_id()))
        })();
        let mut cost = budget.report_cost();
        let readback = readback_budget.report_cost();
        cost.stored_bytes += readback.stored_bytes;
        cost.decoded_bytes += readback.decoded_bytes;
        cost.reads += readback.reads;
        cost.revalidations = readback_budget.cost.reads;
        meter.cost(&cost);
        result
    }

    fn commit(
        &mut self,
        state: &HttpState,
        deadline: Option<Instant>,
        budget: &mut ProofBudget,
    ) -> Result<CoordinatedCommit, MembusError> {
        let ctx = &state.ctx;
        let storage = &ctx.storage;
        let ack = self.request.ack;
        let mut replay = storage.lookup_idempotent_commit(&self.idempotency, ack)?;
        if replay.is_none() {
            let matches = self.verify_pins(state, budget)?;
            check_deadline(deadline)?;
            if matches {
                return coordinated_commit_indexed_tx_idempotent(
                    storage,
                    ctx.search.as_ref(),
                    &self.guards,
                    std::mem::take(&mut self.request.mutations),
                    ack,
                    Some(&self.idempotency),
                );
            }
            // A concurrent delivery may have committed between the receipt lookup
            // and the pinned read. A replay check here cannot perform a write.
            replay = storage.lookup_idempotent_commit(&self.idempotency, ack)?;
        }
        let receipt = replay
            .ok_or_else(|| MembusError::TxConflict("graph chain predecessor differs".to_owned()))?;
        Ok(project_tx_search(
            ctx.search.as_ref(),
            receipt,
            true,
            true,
            std::mem::take(&mut self.request.mutations),
        ))
    }

    fn readback(
        &self,
        state: &HttpState,
        commit: &CommitResult,
        budget: &mut ProofBudget,
    ) -> Result<Readback, MembusError> {
        let storage = &state.ctx.storage;
        let snap = snapshot(storage.as_ref())?;
        let cut = snap.cut;
        if self.writes.len() != commit.versions.len() || cut.storage_epoch != commit.epoch {
            return Err(MembusError::Corruption(
                "graph chain receipt shape differs".to_owned(),
            ));
        }
        let mut records = Vec::with_capacity(self.writes.len());
        let mut heads = HeadReader::new(
            storage.as_ref(),
            &snap.inner,
            &self.request.namespace,
            self.writes.iter().map(|(key, _)| key),
        );
        for ((key, expected_sha), version) in self.writes.iter().zip(&commit.versions) {
            let record = heads.read(key, budget)?;
            budget.admit(record.as_ref())?;
            if !matches_write(record.as_ref(), *version, expected_sha.as_deref()) {
                return Ok(Readback::Unverified {
                    reason: "head_changed",
                });
            }
            let occurrence = record
                .as_ref()
                .map(|r| (r.meta.version, r.value.as_slice()));
            if let Some(proof) = self.projection.project(key, occurrence, budget)? {
                records.push(proof);
            }
        }
        Ok(Readback::Verified { cut, records })
    }

    fn response(
        self,
        commit: CoordinatedCommit,
        ts: Option<u64>,
        readback: Readback,
        node_id: &str,
    ) -> Response {
        let search_sync = commit.search_sync.as_str();
        let replay = commit.idempotent_replay;
        let mut response = Json(Receipt {
            capability: CAPABILITY,
            projection: SHAPE,
            fields: self.request.fields,
            commit: commit.into(),
            readback,
        })
        .into_response();
        let headers = response.headers_mut();
        headers.insert(
            HEADER_SEARCH_SYNC,
            axum::http::HeaderValue::from_static(search_sync),
        );
        if let Some(ts) = ts {
            headers.insert(HEADER_COMMIT_TS_MS, ts.into());
        }
        if replay {
            headers.insert(
                HEADER_IDEMPOTENT_REPLAY,
                axum::http::HeaderValue::from_static("true"),
            );
        }
        attach_node_id_header(&mut response, node_id);
        response
    }
}

type Pins = BTreeMap<Vec<u8>, (ExpectedVersion, Option<String>)>;

fn bind_pins(
    state: &HttpState,
    principal: Option<&Principal>,
    request: &Chain,
) -> Result<Pins, MembusError> {
    let ctx = &state.ctx;
    let mut pins = BTreeMap::new();
    for head in &request.heads {
        let key = key(&head.key_b64)?;
        ctx.auth
            .authorize(principal, &request.namespace, &key, Permission::Read)?;
        let expected = match (head.version, head.value_sha256.as_deref()) {
            (None, None) => ExpectedVersion::Absent,
            (Some(version), Some(sha)) if version > 0 && valid_sha(sha) => {
                ExpectedVersion::Version(version)
            }
            _ => {
                return Err(invalid(
                    "graph head requires a positive version and lowercase SHA-256, or absence",
                ))
            }
        };
        if pins
            .insert(key, (expected, head.value_sha256.clone()))
            .is_some()
        {
            return Err(invalid("duplicate graph head pin"));
        }
    }
    Ok(pins)
}

fn valid_sha(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn authorize_write(
    state: &HttpState,
    principal: Option<&Principal>,
    item: &IndexedMutation,
) -> Result<(), MembusError> {
    let ctx = &state.ctx;
    let ns = &item.mutation.namespace;
    ctx.auth
        .authorize(principal, ns, &item.mutation.key, Permission::Write)?;
    if let Some(indexes) = &item.indexes {
        ctx.auth.authorize_index_mutations(principal, ns, indexes)?;
    }
    if let Some(op) = &item.search_op {
        ctx.auth.authorize_search_op(principal, op)?;
    }
    Ok(())
}

fn matches_write(record: Option<&StoredRecord>, version: u64, sha: Option<&str>) -> bool {
    match (record, sha) {
        (None, None) => true,
        (Some(record), Some(sha)) => record.meta.version == version && digest(&record.value) == sha,
        _ => false,
    }
}

fn check_deadline(deadline: Option<Instant>) -> Result<(), MembusError> {
    if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
        return Err(MembusError::Busy {
            retry_after_ms: 50,
            reason: "graph chain timed out before commit".to_owned(),
        });
    }
    Ok(())
}

pub(super) async fn handle_graph_chain(
    State(state): State<HttpState>,
    headers: HeaderMap,
    meter: Option<Extension<Meter>>,
    Json(req): Json<Chain>,
) -> Result<Response, HttpError> {
    let started = Instant::now();
    let deadline = state
        .ctx
        .config
        .query_timeout
        .and_then(|timeout: Duration| started.checked_add(timeout));
    let principal = authenticate_http(&state, &headers)?;
    state.ctx.auth.require_authenticated(principal.as_ref())?;
    let role_epoch = parse_role_epoch_header(&headers)?;
    state.ctx.check_client_write_allowed(role_epoch)?;
    let idem = parse_idempotency_key_header(&headers)?
        .ok_or_else(|| invalid("graph chain requires an idempotency key"))?;
    let meter = meter.map(|Extension(meter)| meter).unwrap_or_default();
    meter.mode(Mode::Projected);
    meter.queued();
    let result = tokio::task::spawn_blocking(move || {
        meter.started();
        check_deadline(deadline)?;
        let plan = Plan::compile(&state, principal.as_ref(), req, idem)?;
        // Count authorized attempts, including idempotent retries, as /v2/tx does.
        for item in &plan.request.mutations {
            state.ctx.posting_gap_writes.observe_mutation(item);
        }
        plan.execute(&state, role_epoch, deadline, &meter)
    })
    .await
    .map_err(|err| MembusError::Storage(format!("graph chain task failed: {err}")))??;
    Ok(result)
}
