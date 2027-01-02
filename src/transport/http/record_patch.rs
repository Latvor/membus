//! `POST /v2/record/patch`: guarded JSON-pointer edits to one record, applied server-side.
//!
//! Many writers often keep independent entries inside one JSON record. If each of them reads
//! the whole record and writes it back under a version CAS, every commit invalidates every
//! other writer's read: with `n` synchronized writers the last one needs `n` attempts even
//! though no two edits touch the same entry. Here the server applies each request to the
//! latest record itself. Requests for one key take turns on a per-key stripe, so they never
//! lose a CAS race to each other, and a request is refused only when one of its own
//! pointer guards fails (`409 pointer_conflict`, with the record version and the digest of
//! the value found there so the writer can tell whether it already holds that value).
//!
//! A request may also carry a byte budget with a recovery reserve. Ordinary writes
//! (`admit: true`) must leave `reserve_bytes` unused; recovery writes (`admit: false`) may
//! spend it up to `max_bytes`; a write that does not grow the record is always admitted.
//! `dry_run` evaluates guards and the budget without writing, so a caller can inspect the
//! remaining reserve before admission. A refused write returns `413 record_budget_refused`
//! with the same report.

use std::time::Duration;

use axum::extract::State;
use axum::http::HeaderMap;
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::transport::http::state::{
    authenticate_http, decode_bytes_field, default_ack, parse_role_epoch_header, HttpError,
    HttpState,
};
use crate::types::{
    encode_sha256_hex, validate_key, validate_namespace, Ack, ExpectedVersion, MembusError,
    Permission, RecordBudgetReport, StoredRecord,
};

/// Most operations accepted in one patch.
pub(super) const MAX_PATCH_OPS: usize = 256;
const MAX_POINTER_BYTES: usize = 1024;
/// Write attempts per request. Patches never race each other; only a plain write to the
/// same key between the read and the commit costs an attempt.
const PATCH_ATTEMPTS: u32 = 8;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PatchReq {
    namespace: String,
    key_utf8: Option<String>,
    key_b64: Option<String>,
    #[serde(default)]
    ops: Vec<PatchOp>,
    budget: Option<PatchBudget>,
    #[serde(default)]
    dry_run: bool,
    #[serde(default = "default_ack")]
    ack: Ack,
}

/// One edit. Guards are evaluated against the stored record before any edit applies.
#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum PatchOp {
    Set {
        pointer: String,
        value: Value,
        #[serde(default)]
        expect: Option<Expect>,
    },
    Remove {
        pointer: String,
        #[serde(default)]
        expect: Option<Expect>,
    },
}

impl PatchOp {
    fn pointer(&self) -> &str {
        match self {
            Self::Set { pointer, .. } | Self::Remove { pointer, .. } => pointer,
        }
    }

    fn expect(&self) -> Option<&Expect> {
        match self {
            Self::Set { expect, .. } | Self::Remove { expect, .. } => expect.as_ref(),
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum Expect {
    Absent,
    Equals(Value),
}

#[derive(Clone, Copy, Deserialize)]
#[serde(deny_unknown_fields)]
struct PatchBudget {
    max_bytes: u64,
    #[serde(default)]
    reserve_bytes: u64,
    #[serde(default = "default_admit")]
    admit: bool,
}

fn default_admit() -> bool {
    true
}

#[derive(Debug, Serialize)]
pub(super) struct PatchReceipt {
    committed: bool,
    dry_run: bool,
    changed: bool,
    /// Storage write attempts used, 0 when nothing was written.
    attempts: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    seq: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    epoch: Option<u64>,
    /// Record version after the request, `None` while the record is absent.
    version: Option<u64>,
    before_bytes: u64,
    after_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    budget: Option<RecordBudgetReport>,
}

fn invalid(message: &str) -> MembusError {
    MembusError::InvalidArgument(message.to_owned())
}

fn validate_pointer(pointer: &str) -> Result<(), MembusError> {
    if pointer.is_empty() {
        return Ok(());
    }
    let bytes = pointer.as_bytes();
    if !pointer.starts_with('/') || pointer.len() > MAX_POINTER_BYTES {
        return Err(invalid("patch pointer must be empty or start with '/'"));
    }
    let bad_escape = bytes
        .iter()
        .enumerate()
        .any(|(i, &b)| b == b'~' && !matches!(bytes.get(i + 1), Some(b'0' | b'1')));
    if bad_escape {
        return Err(invalid("patch pointer has an invalid '~' escape"));
    }
    Ok(())
}

/// Split a non-empty pointer into its parent pointer and unescaped last token.
fn split_last(pointer: &str) -> (&str, String) {
    let at = pointer.rfind('/').unwrap_or(0);
    let last = pointer[at + 1..].replace("~1", "/").replace("~0", "~");
    (&pointer[..at], last)
}

fn array_index(token: &str, len: usize) -> Option<usize> {
    if token.is_empty() || (token.len() > 1 && token.starts_with('0')) {
        return None;
    }
    if !token.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    token.parse::<usize>().ok().filter(|&i| i < len)
}

fn lookup<'a>(doc: &'a Value, exists: bool, pointer: &str) -> Option<&'a Value> {
    if pointer.is_empty() && !exists {
        return None;
    }
    doc.pointer(pointer)
}

fn set(doc: &mut Value, pointer: &str, value: Value) -> Result<(), MembusError> {
    if pointer.is_empty() {
        *doc = value;
        return Ok(());
    }
    let (parent, last) = split_last(pointer);
    match doc.pointer_mut(parent) {
        Some(Value::Object(map)) => {
            map.insert(last, value);
            Ok(())
        }
        Some(Value::Array(items)) if last == "-" => {
            items.push(value);
            Ok(())
        }
        Some(Value::Array(items)) => {
            let at = array_index(&last, items.len())
                .ok_or_else(|| invalid("patch pointer names no element of its array"))?;
            items[at] = value;
            Ok(())
        }
        Some(_) => Err(invalid("patch pointer parent is not an object or array")),
        None => Err(invalid("patch pointer parent does not exist")),
    }
}

fn remove(doc: &mut Value, pointer: &str) -> Result<(), MembusError> {
    if pointer.is_empty() {
        return Err(invalid("record patch cannot remove the whole record"));
    }
    let (parent, last) = split_last(pointer);
    match doc.pointer_mut(parent) {
        Some(Value::Object(map)) => {
            map.remove(&last);
        }
        Some(Value::Array(items)) => {
            if let Some(at) = array_index(&last, items.len()) {
                items.remove(at);
            }
        }
        // Nothing is stored there, so it is already removed.
        _ => {}
    }
    Ok(())
}

fn value_sha256(value: &Value) -> Option<String> {
    let raw = serde_json::to_vec(value).ok()?;
    Some(encode_sha256_hex(&Sha256::digest(raw).into()))
}

/// The record as a JSON document, whether it exists, its version, and its size.
fn load(record: Option<&StoredRecord>) -> Result<(Value, Option<u64>, u64), MembusError> {
    let Some(record) = record else {
        return Ok((Value::Object(Map::new()), None, 0));
    };
    if record.meta.flags != 0 {
        return Err(invalid(
            "record patch requires a hot record without header flags",
        ));
    }
    let doc = serde_json::from_slice(&record.value)
        .map_err(|_| invalid("record patch requires a JSON record"))?;
    Ok((doc, Some(record.meta.version), record.value.len() as u64))
}

struct Patch<'a> {
    state: &'a HttpState,
    namespace: &'a str,
    key: &'a [u8],
    req: &'a PatchReq,
    role_epoch: Option<u64>,
}

impl Patch<'_> {
    fn run(&self) -> Result<PatchReceipt, MembusError> {
        let storage = &self.state.ctx.storage;
        let _turn = self
            .state
            .ctx
            .record_patch_locks
            .lock(self.namespace, self.key);
        for attempt in 1..=PATCH_ATTEMPTS {
            let current = storage.get(self.namespace, self.key)?;
            let (mut doc, version, before_bytes) = load(current.as_ref())?;
            let exists = version.is_some();
            self.check_guards(&doc, exists, version)?;
            let changed = if exists && self.req.ops.len() == 1 {
                // Fast path: avoid cloning the entire JSON document for single-op patches.
                match &self.req.ops[0] {
                    PatchOp::Set { pointer, value, .. } => {
                        let same = lookup(&doc, true, pointer) == Some(value);
                        set(&mut doc, pointer, value.clone())?;
                        !same
                    }
                    PatchOp::Remove { pointer, .. } => {
                        let existed = lookup(&doc, true, pointer).is_some();
                        remove(&mut doc, pointer)?;
                        existed
                    }
                }
            } else {
                let original = exists.then(|| doc.clone());
                let mut wrote_set = false;
                for op in &self.req.ops {
                    match op {
                        PatchOp::Set { pointer, value, .. } => {
                            set(&mut doc, pointer, value.clone())?;
                            wrote_set = true;
                        }
                        PatchOp::Remove { pointer, .. } => remove(&mut doc, pointer)?,
                    }
                }
                match original {
                    Some(orig) => doc != orig,
                    None => wrote_set,
                }
            };
            let encoded = if changed {
                serde_json::to_vec(&doc)
                    .map_err(|err| MembusError::Protocol(format!("encode record patch: {err}")))?
            } else {
                Vec::new()
            };
            let after_bytes = if changed {
                encoded.len() as u64
            } else {
                before_bytes
            };
            let budget = self.req.budget.map(|b| {
                RecordBudgetReport::evaluate(
                    b.max_bytes,
                    b.reserve_bytes,
                    b.admit,
                    before_bytes,
                    after_bytes,
                )
            });
            let receipt = PatchReceipt {
                committed: false,
                dry_run: self.req.dry_run,
                changed,
                attempts: 0,
                seq: None,
                epoch: None,
                version,
                before_bytes,
                after_bytes,
                budget,
            };
            if self.req.dry_run || !changed {
                return Ok(receipt);
            }
            if let Some(report) = &receipt.budget {
                if !report.admitted {
                    return Err(MembusError::RecordBudgetRefused(Box::new(report.clone())));
                }
            }
            let expected = version.map_or(ExpectedVersion::Absent, ExpectedVersion::Version);
            // Release the write fence before conflict back-off sleep so role transitions
            // never stall on retry pauses.
            let outcome = {
                let _fence = self.state.ctx.acquire_client_write_fence(self.role_epoch)?;
                // Indexes describe the record's entity, not its bytes, so keep them.
                storage.put_with_flags(
                    self.namespace,
                    self.key,
                    &encoded,
                    0,
                    true,
                    self.req.ack,
                    expected,
                )
            };
            match outcome {
                Ok(commit) => {
                    return Ok(PatchReceipt {
                        committed: true,
                        attempts: attempt,
                        seq: Some(commit.seq),
                        epoch: Some(commit.epoch),
                        version: Some(commit.versions.first().copied().unwrap_or(commit.seq)),
                        ..receipt
                    });
                }
                // A plain write landed between the read and the commit. Re-read and
                // re-apply after a deterministic pause.
                Err(MembusError::Conflict { .. } | MembusError::TxConflict(_)) => {
                    std::thread::sleep(Duration::from_millis(u64::from(attempt)));
                }
                Err(err) => return Err(err),
            }
        }
        Err(MembusError::Busy {
            retry_after_ms: 10,
            reason: format!(
                "record kept changing under plain writes for {PATCH_ATTEMPTS} patch attempts"
            ),
        })
    }

    fn check_guards(
        &self,
        doc: &Value,
        exists: bool,
        version: Option<u64>,
    ) -> Result<(), MembusError> {
        for op in &self.req.ops {
            let Some(expect) = op.expect() else {
                continue;
            };
            let actual = lookup(doc, exists, op.pointer());
            let holds = match expect {
                Expect::Absent => actual.is_none(),
                Expect::Equals(value) => actual == Some(value),
            };
            if !holds {
                return Err(MembusError::PointerConflict {
                    namespace: self.namespace.to_owned(),
                    key: self.key.to_vec(),
                    pointer: op.pointer().to_owned(),
                    version,
                    actual_sha256: actual.and_then(value_sha256),
                });
            }
        }
        Ok(())
    }
}

fn validate(req: &PatchReq, key: &[u8]) -> Result<(), MembusError> {
    validate_namespace(&req.namespace)?;
    validate_key(key)?;
    if req.ops.len() > MAX_PATCH_OPS {
        return Err(invalid("record patch has too many ops"));
    }
    if req.ops.is_empty() && !req.dry_run {
        return Err(invalid(
            "record patch requires an op unless it is a dry run",
        ));
    }
    for op in &req.ops {
        validate_pointer(op.pointer())?;
    }
    if let Some(budget) = &req.budget {
        if budget.max_bytes == 0 || budget.reserve_bytes > budget.max_bytes {
            return Err(invalid(
                "record budget requires max_bytes > 0 and reserve_bytes <= max_bytes",
            ));
        }
    }
    Ok(())
}

pub(super) async fn handle_record_patch(
    State(state): State<HttpState>,
    headers: HeaderMap,
    Json(mut req): Json<PatchReq>,
) -> Result<Json<PatchReceipt>, HttpError> {
    let principal = authenticate_http(&state, &headers)?;
    let key = decode_bytes_field(req.key_utf8.take(), req.key_b64.take(), "key")?;
    validate(&req, &key)?;
    let permission = if req.dry_run {
        Permission::Read
    } else {
        Permission::Write
    };
    state
        .ctx
        .auth
        .authorize(principal.as_ref(), &req.namespace, &key, permission)?;
    let role_epoch = parse_role_epoch_header(&headers)?;
    if !req.dry_run {
        state.ctx.check_client_write_allowed(role_epoch)?;
    }
    let receipt = tokio::task::spawn_blocking(move || {
        Patch {
            state: &state,
            namespace: &req.namespace,
            key: &key,
            req: &req,
            role_epoch,
        }
        .run()
    })
    .await
    .map_err(|err| MembusError::Storage(format!("record patch task failed: {err}")))??;
    Ok(Json(receipt))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn pointer_edits_follow_rfc6901_tokens() {
        let mut doc = json!({"a/b": {"~k": 1}, "list": [1, 2]});
        set(&mut doc, "/a~1b/~0k", json!(2)).unwrap();
        set(&mut doc, "/list/-", json!(3)).unwrap();
        set(&mut doc, "/list/0", json!(0)).unwrap();
        remove(&mut doc, "/list/1").unwrap();
        remove(&mut doc, "/missing/deeper").unwrap();
        assert_eq!(doc, json!({"a/b": {"~k": 2}, "list": [0, 3]}));
        assert!(set(&mut doc, "/list/9", json!(1)).is_err());
        assert!(set(&mut doc, "/list/01", json!(1)).is_err());
        assert!(set(&mut doc, "/nope/x", json!(1)).is_err());
        assert!(validate_pointer("/bad~2").is_err());
        assert!(validate_pointer("relative").is_err());
        assert!(remove(&mut doc, "").is_err());
    }

    #[test]
    fn budget_admits_shrinking_writes_and_reports_reserve() {
        let grow = RecordBudgetReport::evaluate(1000, 100, true, 850, 901);
        assert!(!grow.admitted);
        assert_eq!(grow.admission_limit_bytes, 900);
        assert_eq!(grow.remaining_admission_bytes, -1);
        assert_eq!(grow.remaining_reserve_bytes, 99);
        let recovery = RecordBudgetReport::evaluate(1000, 100, false, 850, 901);
        assert!(recovery.admitted);
        assert_eq!(recovery.limit_bytes, 1000);
        let shrink = RecordBudgetReport::evaluate(1000, 100, true, 990, 950);
        assert!(
            shrink.admitted,
            "a write that does not grow the record is admitted"
        );
    }
}
