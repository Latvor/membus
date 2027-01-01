//! POST an atomic operation to the same KV path used by GET and PUT.
//! A guard miss returns 200 with swapped=false. Missing counters start at zero.
//! DEC defaults to a zero floor. An explicit null floor permits negative results.
//! A supplied idempotency key covers a successful mutation, including its original observation.
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use sha2::{Digest, Sha256};

use super::pressure::Meter;
use super::state::{
    attach_idempotency_receipt_header, attach_node_id_header, authenticate_http,
    decode_opt_bytes_field, default_ack, parse_idempotency_key_header, parse_role_epoch_header,
    wants_idempotency_receipt, HttpError, HttpState, HEADER_COMMIT_TS_MS, HEADER_IDEMPOTENT_REPLAY,
};
use super::write_dispatch::dispatch_write;
use crate::types::{
    Ack, AtomicKvOp, AuthMode, CasExpected, IdempotencyContext, MembusError, Permission,
};

#[derive(Deserialize)]
pub(super) struct AtomicRequest {
    #[serde(default = "default_ack")]
    ack: Ack,
    #[serde(flatten)]
    operation: Operation,
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum Operation {
    #[serde(alias = "CAS")]
    Cas {
        #[serde(alias = "expected_seq")]
        expected_version: Option<u64>,
        expected_value_b64: Option<String>,
        expected_value_utf8: Option<String>,
        #[serde(default)]
        expected_absent: bool,
        value_b64: Option<String>,
        value_utf8: Option<String>,
    },
    #[serde(alias = "SWAP")]
    Swap {
        value_b64: Option<String>,
        value_utf8: Option<String>,
    },
    #[serde(alias = "inc", alias = "INC", alias = "FETCH_ADD")]
    FetchAdd {
        #[serde(default = "one")]
        amount: u64,
        max_cap: Option<i64>,
    },
    #[serde(alias = "dec", alias = "DEC", alias = "FETCH_SUB")]
    FetchSub {
        #[serde(default = "one")]
        amount: u64,
        #[serde(default = "zero_floor")]
        min_floor: Option<i64>,
    },
}

fn one() -> u64 {
    1
}
fn zero_floor() -> Option<i64> {
    Some(0)
}

fn replacement(utf8: Option<String>, b64: Option<String>) -> Result<Vec<u8>, MembusError> {
    decode_opt_bytes_field(utf8, b64, "value")?
        .ok_or_else(|| MembusError::InvalidArgument("replacement value required".into()))
}

impl Operation {
    fn decode(self) -> Result<AtomicKvOp, MembusError> {
        Ok(match self {
            Self::Cas {
                expected_version,
                expected_value_b64,
                expected_value_utf8,
                expected_absent,
                value_b64,
                value_utf8,
            } => {
                let bytes = decode_opt_bytes_field(
                    expected_value_utf8,
                    expected_value_b64,
                    "expected_value",
                )?;
                let expected = match (expected_version, bytes, expected_absent) {
                    (Some(v), None, false) => CasExpected::Version(v),
                    (None, Some(v), false) => CasExpected::Value(v),
                    (None, None, true) => CasExpected::Absent,
                    _ => {
                        return Err(MembusError::InvalidArgument(
                            "CAS requires exactly one expected version, value or absence".into(),
                        ))
                    }
                };
                AtomicKvOp::Cas {
                    expected,
                    value: replacement(value_utf8, value_b64)?,
                }
            }
            Self::Swap {
                value_utf8,
                value_b64,
            } => AtomicKvOp::Swap {
                value: replacement(value_utf8, value_b64)?,
            },
            Self::FetchAdd { amount, max_cap } => AtomicKvOp::FetchAdd { amount, max_cap },
            Self::FetchSub { amount, min_floor } => AtomicKvOp::FetchSub { amount, min_floor },
        })
    }
}

pub(super) async fn handle_atomic_kv(
    State(state): State<HttpState>,
    headers: HeaderMap,
    Path((ns, key)): Path<(String, String)>,
    Json(req): Json<AtomicRequest>,
) -> Result<Response, HttpError> {
    let principal = authenticate_http(&state, &headers)?;
    for permission in [Permission::Read, Permission::Write] {
        state
            .ctx
            .auth
            .authorize(principal.as_ref(), &ns, key.as_bytes(), permission)?;
    }
    let epoch = parse_role_epoch_header(&headers)?;
    state.ctx.check_client_write_allowed(epoch)?;
    let operation = req.operation.decode()?;
    let idem = match parse_idempotency_key_header(&headers)? {
        None => None,
        Some(token) => {
            let mut digest = Sha256::new();
            digest.update(b"membus:idem:atomic:v1\0");
            serde_json::to_writer(&mut digest, &(&ns, &key, &operation))
                .map_err(|e| MembusError::Storage(e.to_string()))?;
            Some(IdempotencyContext {
                scope_namespace: ns.clone(),
                principal_id: principal
                    .filter(|_| state.ctx.auth.mode() != AuthMode::Disabled)
                    .map(|p| p.id.clone()),
                is_tx: false,
                key: token,
                request_fingerprint_sha256: digest.finalize().into(),
            })
        }
    };
    let include_receipt = wants_idempotency_receipt(&headers);
    let receipt_idem = if include_receipt { idem.clone() } else { None };
    let storage_epoch = state.ctx.storage.epoch();
    let ctx = state.ctx.clone();
    let (result, replayed) = dispatch_write(
        &state.ctx.http_write_sem,
        "atomic KV",
        Meter::default(),
        move || {
            let _permit = ctx.acquire_client_write_fence(epoch)?;
            ctx.storage
                .atomic_kv(&ns, key.as_bytes(), &operation, req.ack, idem.as_ref())
        },
    )
    .await?;
    let ts = result.commit_ts_ms;
    let result_for_receipt = if include_receipt && result.swapped {
        Some(result.clone())
    } else {
        None
    };
    let mut response = Json(result).into_response();
    attach_node_id_header(&mut response, state.ctx.node_id());
    if let Some(ts) = ts {
        response
            .headers_mut()
            .insert(HEADER_COMMIT_TS_MS, HeaderValue::from(ts));
    }
    if replayed {
        response
            .headers_mut()
            .insert(HEADER_IDEMPOTENT_REPLAY, HeaderValue::from_static("true"));
    }
    if let Some(ar) = result_for_receipt {
        if let Some(seq) = ar.version {
            let commit = crate::types::CommitResult {
                seq,
                epoch: storage_epoch,
                versions: vec![seq],
            };
            attach_idempotency_receipt_header(
                &mut response,
                receipt_idem.as_ref(),
                &commit,
                Some(ar),
            );
        }
    }
    Ok(response)
}
