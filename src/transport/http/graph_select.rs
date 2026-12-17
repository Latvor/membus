use std::collections::BTreeSet;

use axum::extract::State;
use axum::http::HeaderMap;
use axum::{Extension, Json};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde::{Deserialize, Serialize};

use crate::index::{GraphPostingQueryOptions, NeighborQueryOptions};
use crate::transport::helpers::run_blocking_query;
use crate::types::{
    GraphDirection, GraphPosting, MembusError, Permission, ScanOptions, StoredRecord,
};

use super::graph_proof::{
    bound, digest, encode, invalid, key, require_capability, snapshot, Cut, GraphSnapshot,
    Projection, Proof, ProofBudget, CAPABILITY, MAX_FIELDS, MAX_HEADS, MAX_PROOF_BYTES,
    MAX_STORED_BYTES, PROOF_BUDGET, SHAPE, STORED_BUDGET,
};
use super::pressure::{Meter, Mode};
use super::state::{authenticate_http, HttpError, HttpState};

pub(super) async fn handle_graph_capabilities(
    State(state): State<HttpState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, HttpError> {
    let principal = authenticate_http(&state, &headers)?;
    state.ctx.auth.require_authenticated(principal.as_ref())?;
    Ok(Json(serde_json::json!({
        "capability": CAPABILITY,
        "projection": SHAPE,
        "sources": ["keys", "prefix", "postings"],
        "chain": ["read", "cas", "readback"],
        "max_heads": MAX_HEADS,
        "max_fields": MAX_FIELDS,
        "max_stored_bytes": MAX_STORED_BYTES,
        "max_proof_bytes": MAX_PROOF_BYTES,
    })))
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Selection {
    Keys {
        keys_b64: Vec<String>,
    },
    Prefix {
        prefix_b64: String,
    },
    Postings {
        index_id: String,
        node_b64: String,
        direction: GraphDirection,
        relation_b64: String,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Request {
    capability: String,
    namespace: String,
    source: Selection,
    projection: Projection,
    limit: usize,
    max_stored_bytes: usize,
    max_proof_bytes: usize,
    cut: Option<Cut>,
    continuation: Option<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Cursor {
    scope_sha256: String,
    cut: Cut,
    after: Vec<u8>,
}

#[derive(Serialize)]
pub(super) struct Page {
    capability: &'static str,
    projection: &'static str,
    fields: Vec<String>,
    scope_sha256: String,
    cut: Cut,
    complete: bool,
    continuation: Option<String>,
    records: Vec<Proof>,
}

enum Source {
    Keys(BTreeSet<Vec<u8>>),
    Prefix(Vec<u8>),
    Postings {
        index_id: String,
        node: Vec<u8>,
        direction: GraphDirection,
        relation: Vec<u8>,
    },
}

impl Source {
    fn decode(input: Selection, limit: usize) -> Result<Self, MembusError> {
        Ok(match input {
            Selection::Keys { keys_b64 } => {
                bound(keys_b64.len(), limit)?;
                let keys = keys_b64
                    .iter()
                    .map(|k| key(k))
                    .collect::<Result<BTreeSet<_>, _>>()?;
                if keys.len() != keys_b64.len() {
                    return Err(invalid("duplicate graph selection key"));
                }
                Self::Keys(keys)
            }
            Selection::Prefix { prefix_b64 } => Self::Prefix(if prefix_b64.is_empty() {
                Vec::new()
            } else {
                key(&prefix_b64)?
            }),
            Selection::Postings {
                index_id,
                node_b64,
                direction,
                relation_b64,
            } => Self::Postings {
                index_id,
                node: key(&node_b64)?,
                direction,
                relation: key(&relation_b64)?,
            },
        })
    }
}

pub(super) async fn handle_graph_select(
    State(state): State<HttpState>,
    headers: HeaderMap,
    meter: Option<Extension<Meter>>,
    Json(req): Json<Request>,
) -> Result<Json<Page>, HttpError> {
    let principal = authenticate_http(&state, &headers)?;
    require_capability(&req.capability)?;
    req.projection.validate()?;
    bound(req.limit, MAX_HEADS)?;
    bound(req.max_stored_bytes, MAX_STORED_BYTES)?;
    bound(req.max_proof_bytes, MAX_PROOF_BYTES)?;
    let scope_sha256 = digest(&encode(&(&req.namespace, &req.source, &req.projection))?);
    let cursor = req.continuation.as_deref().map(decode_cursor).transpose()?;
    if cursor
        .as_ref()
        .is_some_and(|c| c.scope_sha256 != scope_sha256)
    {
        return Err(invalid("graph continuation scope differs").into());
    }
    let source = Source::decode(req.source, req.limit)?;
    let authorize = |key| {
        state
            .ctx
            .auth
            .authorize(principal.as_ref(), &req.namespace, key, Permission::Read)
    };
    match &source {
        Source::Keys(keys) => {
            if cursor.is_some() {
                return Err(invalid("graph key selection does not paginate").into());
            }
            for key in keys {
                authorize(key)?;
            }
        }
        Source::Prefix(prefix) => authorize(prefix)?,
        Source::Postings { .. } => authorize(b"")?,
    }
    let timeout = state.ctx.config.query_timeout;
    let meter = meter.map(|Extension(meter)| meter).unwrap_or_default();
    meter.mode(Mode::Projected);
    meter.queued();
    let page = run_blocking_query(timeout, "graph_select", move || {
        meter.started();
        let mut budget = ProofBudget::new(req.max_stored_bytes, req.max_proof_bytes);
        let result = ReadPage {
            state: &state,
            namespace: &req.namespace,
            projection: req.projection,
            limit: req.limit,
            max_stored_bytes: req.max_stored_bytes,
            cut: req.cut,
        }
        .execute(source, cursor, scope_sha256, &mut budget);
        meter.cost(&budget.report_cost());
        result
    })
    .await?;
    Ok(Json(page))
}

fn decode_cursor(token: &str) -> Result<Cursor, MembusError> {
    let raw = STANDARD
        .decode(token)
        .map_err(|_| invalid("invalid graph continuation"))?;
    serde_json::from_slice(&raw).map_err(|_| invalid("invalid graph continuation"))
}

/// Whether one entry fit the rest of the page budget.
enum Fit {
    Taken,
    Full(MembusError),
}

/// Run `charge`. On a size refusal, restore the budget and proofs and report the page full.
fn try_fit(
    budget: &mut ProofBudget,
    proofs: &mut Vec<Proof>,
    charge: impl FnOnce(&mut ProofBudget, &mut Vec<Proof>) -> Result<(), MembusError>,
) -> Result<Fit, MembusError> {
    let saved = budget.cost;
    let len = proofs.len();
    match charge(budget, proofs) {
        Ok(()) => Ok(Fit::Taken),
        Err(err @ MembusError::SizeBudgetTooSmall { .. }) => {
            budget.cost = saved;
            proofs.truncate(len);
            Ok(Fit::Full(err))
        }
        Err(err) => Err(err),
    }
}

/// A truncated page must resume strictly after the position it started from.
fn advances(after: Option<&[u8]>, next: Option<&[u8]>) -> bool {
    match (after, next) {
        (_, None) => false,
        (None, Some(_)) => true,
        (Some(after), Some(next)) => next > after,
    }
}

/// Stored bytes of one posting, counted as the storage page counts them.
fn posting_bytes(posting: &GraphPosting) -> usize {
    let edge = &posting.edge;
    edge.src_id.len()
        + edge.rel_label.len()
        + edge.dst_id.len()
        + posting.owner_key.len()
        + edge.meta.len()
}

struct Candidates {
    records: Vec<Proof>,
    after: Option<Vec<u8>>,
    truncated: bool,
}

struct ReadPage<'a> {
    state: &'a HttpState,
    namespace: &'a str,
    projection: Projection,
    limit: usize,
    max_stored_bytes: usize,
    cut: Option<Cut>,
}

impl ReadPage<'_> {
    fn execute(
        self,
        source: Source,
        cursor: Option<Cursor>,
        scope_sha256: String,
        budget: &mut ProofBudget,
    ) -> Result<Page, MembusError> {
        let storage = self.state.ctx.storage.as_ref();
        let snap = snapshot(storage)?;
        // Keep the first page's cut for the whole traversal. Rebasing the
        // cursor every page would renew its allowance indefinitely.
        let cut = cursor.as_ref().map_or(snap.cut, |c| c.cut);
        let expired = || MembusError::TxConflict("graph selection cut expired".to_owned());
        if cut.storage_epoch != snap.cut.storage_epoch
            || (cut.rocksdb_seq != snap.cut.rocksdb_seq
                && !storage.only_foreign_leases_since(
                    self.namespace,
                    cut.rocksdb_seq,
                    snap.cut.rocksdb_seq,
                ))
        {
            return Err(expired());
        }
        // A standalone cut pins an exact snapshot. Alongside a continuation
        // it can also name the verified original cut.
        if let Some(expected) = self.cut {
            if expected.storage_epoch != cut.storage_epoch
                || (expected.rocksdb_seq != cut.rocksdb_seq
                    && expected.rocksdb_seq != snap.cut.rocksdb_seq)
            {
                return Err(expired());
            }
        }
        let candidates = self.collect(&snap, source, cursor.map(|c| c.after), budget)?;
        let continuation = candidates
            .after
            .map(|after| {
                encode(&Cursor {
                    scope_sha256: scope_sha256.clone(),
                    cut,
                    after,
                })
                .map(|raw| STANDARD.encode(raw))
            })
            .transpose()?;
        Ok(Page {
            capability: CAPABILITY,
            projection: SHAPE,
            fields: self.projection.fields,
            scope_sha256,
            cut,
            complete: !candidates.truncated,
            continuation,
            records: candidates.records,
        })
    }

    fn collect(
        &self,
        snap: &GraphSnapshot,
        source: Source,
        after: Option<Vec<u8>>,
        budget: &mut ProofBudget,
    ) -> Result<Candidates, MembusError> {
        let storage = &self.state.ctx.storage;
        let mut proofs = Vec::new();
        let (next, truncated) = match source {
            Source::Keys(keys) => {
                self.project_keys(snap, keys, budget, &mut proofs, false)?;
                (None, false)
            }
            Source::Prefix(prefix) => {
                let page = storage.scan_prefix(
                    &snap.inner,
                    self.namespace,
                    &prefix,
                    &ScanOptions {
                        after_key: after.clone(),
                        limit: self.limit,
                        max_bytes: self.max_stored_bytes,
                    },
                )?;
                let mut taken = 0;
                let mut full = None;
                for record in &page.records {
                    match self.try_project(0, &record.key, Some(record), budget, &mut proofs)? {
                        Fit::Taken => taken += 1,
                        Fit::Full(err) => {
                            full = Some(err);
                            break;
                        }
                    }
                }
                match full {
                    None => (page.next_cursor, page.truncated),
                    Some(err) if taken == 0 => {
                        let first = &page.records[0];
                        return Err(self.refusal(err, 0, &first.key, Some(first), budget));
                    }
                    // Resume after the last record this page carried.
                    Some(_) => (Some(page.records[taken - 1].key.clone()), true),
                }
            }
            Source::Postings {
                index_id,
                node,
                direction,
                relation,
            } => {
                let query = |after: Option<Vec<u8>>, limit: usize| {
                    storage
                        .query_graph_postings(
                            &snap.inner,
                            self.namespace,
                            &index_id,
                            &node,
                            &GraphPostingQueryOptions {
                                neighbors: NeighborQueryOptions {
                                    direction,
                                    rel_filter: Some(relation.clone()),
                                    after_cursor: after,
                                    limit,
                                    max_bytes: None,
                                },
                                max_bytes: self.max_stored_bytes,
                            },
                        )
                        .map_err(|err| match err {
                            // Postings are charged to this request's stored-byte budget.
                            MembusError::SizeBudgetTooSmall {
                                required_bytes,
                                max_bytes,
                                ..
                            } => MembusError::SizeBudgetTooSmall {
                                budget: STORED_BUDGET.to_owned(),
                                required_bytes,
                                max_bytes,
                            },
                            other => other,
                        })
                };
                let page = query(after.clone(), self.limit)?;
                // Owners are projected in posting order, each once, and each posting is
                // charged as it is consumed, so a page can end after any posting.
                let mut seen = BTreeSet::new();
                let mut consumed = 0;
                let mut full = None;
                for posting in &page.postings {
                    let bytes = posting_bytes(posting);
                    let owner = &posting.owner_key;
                    let record = if seen.contains(owner) {
                        None
                    } else {
                        let record = storage.get_in_snapshot(&snap.inner, self.namespace, owner)?;
                        if record.is_none() {
                            return Err(MembusError::Corruption(
                                "graph posting owner is absent".to_owned(),
                            ));
                        }
                        record
                    };
                    let fit = match &record {
                        Some(record) => {
                            self.try_project(bytes, owner, Some(record), budget, &mut proofs)?
                        }
                        None => try_fit(budget, &mut proofs, |budget, _| budget.store(bytes))?,
                    };
                    match fit {
                        Fit::Taken => {
                            seen.insert(owner.clone());
                            consumed += 1;
                        }
                        Fit::Full(err) => {
                            full = Some((err, bytes, record));
                            break;
                        }
                    }
                }
                match full {
                    None => (page.next_cursor, page.truncated),
                    Some((err, bytes, record)) if consumed == 0 => {
                        let owner = &page.postings[0].owner_key;
                        return Err(self.refusal(err, bytes, owner, record.as_ref(), budget));
                    }
                    Some(_) => {
                        // The same snapshot yields the same postings, so this re-read ends
                        // exactly after the last posting the page consumed.
                        let carried = query(after.clone(), consumed)?;
                        (carried.next_cursor, true)
                    }
                }
            }
        };
        if truncated && !advances(after.as_deref(), next.as_deref()) {
            return Err(MembusError::Corruption(
                "graph selection page did not advance its continuation".to_owned(),
            ));
        }
        Ok(Candidates {
            records: proofs,
            after: next,
            truncated,
        })
    }

    /// Charge `pre_stored` bytes, then read and project one record. The budget is left
    /// unchanged when the entry does not fit.
    fn try_project(
        &self,
        pre_stored: usize,
        key: &[u8],
        record: Option<&StoredRecord>,
        budget: &mut ProofBudget,
        proofs: &mut Vec<Proof>,
    ) -> Result<Fit, MembusError> {
        try_fit(budget, proofs, |budget, proofs| {
            budget.store(pre_stored)?;
            self.project(key, record, budget, proofs)
        })
    }

    /// The refusal for a first entry that cannot fit, carrying exactly what it needs.
    fn refusal(
        &self,
        err: MembusError,
        pre_stored: usize,
        key: &[u8],
        record: Option<&StoredRecord>,
        budget: &mut ProofBudget,
    ) -> MembusError {
        let MembusError::SizeBudgetTooSmall {
            budget: name,
            max_bytes,
            ..
        } = &err
        else {
            return err;
        };
        let mut probe = ProofBudget::unbounded();
        let mut sink = Vec::new();
        if !matches!(
            self.try_project(pre_stored, key, record, &mut probe, &mut sink),
            Ok(Fit::Taken)
        ) {
            budget.record_diagnostic_decode(probe.report_cost().decoded_bytes);
            return err;
        }
        let cost = probe.cost;
        budget.record_diagnostic_decode(cost.decoded_bytes);
        let required = if name == PROOF_BUDGET {
            cost.proof_bytes
        } else {
            cost.stored_bytes.max(cost.decoded_bytes)
        };
        MembusError::SizeBudgetTooSmall {
            budget: name.clone(),
            required_bytes: required as u64,
            max_bytes: *max_bytes,
        }
    }

    fn project_keys(
        &self,
        snap: &GraphSnapshot,
        keys: BTreeSet<Vec<u8>>,
        budget: &mut ProofBudget,
        proofs: &mut Vec<Proof>,
        require_owner: bool,
    ) -> Result<(), MembusError> {
        for key in keys {
            let record =
                self.state
                    .ctx
                    .storage
                    .get_in_snapshot(&snap.inner, self.namespace, &key)?;
            if require_owner && record.is_none() {
                return Err(MembusError::Corruption(
                    "graph posting owner is absent".to_owned(),
                ));
            }
            self.project(&key, record.as_ref(), budget, proofs)?;
        }
        Ok(())
    }

    fn project(
        &self,
        key: &[u8],
        record: Option<&StoredRecord>,
        budget: &mut ProofBudget,
        proofs: &mut Vec<Proof>,
    ) -> Result<(), MembusError> {
        budget.read(record)?;
        let occurrence = record.map(|r| (r.meta.version, r.value.as_slice()));
        if let Some(proof) = self.projection.project(key, occurrence, budget)? {
            proofs.push(proof);
        }
        Ok(())
    }
}
