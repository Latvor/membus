use crate::types::{
    sanitize_score, CommitResult, HealthStatus, MembusError, RecordMeta, ScanPage, ShardRefusal,
    SignalEvent, SignalKind, SlotRole, StoredRecord,
};
use bytes::{BufMut, Bytes, BytesMut};
use serde::Serialize;

use super::wire::{
    bounded_vec_cap, ensure_empty, put_bytes, put_expected, put_opt_u64, put_str, take_bytes,
    take_count, take_expected, take_json, take_opt_u64, take_sha256, take_string, take_u32,
    take_u64, take_u8,
};
use super::Response;

const RESP_GET: u8 = 1;
const RESP_GET_MANY: u8 = 2;
const RESP_COMMIT: u8 = 3;
const RESP_SNAPSHOT_OPENED: u8 = 4;
const RESP_UNIT: u8 = 5;
const RESP_SCAN: u8 = 6;
const RESP_SUBSCRIBED: u8 = 7;
const RESP_CHECKPOINT: u8 = 8;
const RESP_HEALTH: u8 = 9;
const RESP_BLOB: u8 = 10;
const RESP_AUTHENTICATED: u8 = 11;
const RESP_ORDERED_INDEX: u8 = 12;
const RESP_NEIGHBORS: u8 = 13;
const RESP_BFS: u8 = 14;
const RESP_CAS_BLOB_DIGEST: u8 = 15;
const RESP_BOOL: u8 = 16;
const RESP_LEASE: u8 = 17;
const RESP_OPT_LEASE: u8 = 18;
const RESP_COLLECTION: u8 = 19;
const RESP_OPT_COLLECTION: u8 = 20;
const RESP_COLLECTIONS: u8 = 21;
const RESP_SEARCH: u8 = 22;
const RESP_HEALTH_V2: u8 = 23;
const RESP_NAMESPACE_DIGEST: u8 = 24;
const RESP_SLOT_ROLE: u8 = 25;
const RESP_REPLICATED_APPLY: u8 = 26;
const RESP_ATOMIC_KV: u8 = 27;
const RESP_BATCH_NEIGHBORS: u8 = 28;
const RESP_ERROR: u8 = 255;

const ERR_INVALID_ARG: u8 = 1;
const ERR_CONFLICT: u8 = 2;
const ERR_TX_CONFLICT: u8 = 3;
const ERR_BUSY: u8 = 4;
const ERR_GAP: u8 = 5;
const ERR_NOT_FOUND: u8 = 6;
const ERR_CORRUPTION: u8 = 7;
const ERR_STORAGE: u8 = 8;
const ERR_PROTOCOL: u8 = 9;
const ERR_IO: u8 = 10;
const ERR_CLOSED: u8 = 11;
const ERR_FRAME_TOO_LARGE: u8 = 12;
const ERR_UNAUTHORIZED: u8 = 13;
const ERR_LEASE_HELD: u8 = 14;
const ERR_ROLE_FENCED: u8 = 15;
const ERR_IDEMPOTENCY_CONFLICT: u8 = 16;
const ERR_STALE_ROUTE: u8 = 17;
const ERR_CUT_EXPIRED: u8 = 18;
const ERR_READ_REFUSED: u8 = 19;
const ERR_SIZE_BUDGET_TOO_SMALL: u8 = 20;
const ERR_RECORD_BUDGET_REFUSED: u8 = 21;
const ERR_POINTER_CONFLICT: u8 = 22;
const ERR_SHARD_REFUSED: u8 = 23;

pub fn encode_response(resp: &Response) -> Bytes {
    let mut buf = BytesMut::with_capacity(128);
    match resp {
        Response::AtomicKv(result) => {
            buf.put_u8(RESP_ATOMIC_KV);
            put_json_infallible(&mut buf, result);
        }
        Response::Get(rec) => {
            buf.put_u8(RESP_GET);
            put_opt_record(&mut buf, rec.as_ref());
        }
        Response::GetMany(recs) => {
            buf.put_u8(RESP_GET_MANY);
            buf.put_u32(recs.len() as u32);
            for rec in recs {
                put_opt_record(&mut buf, rec.as_ref());
            }
        }
        Response::Commit(commit) => {
            buf.put_u8(RESP_COMMIT);
            buf.put_u64(commit.seq);
            buf.put_u64(commit.epoch);
            buf.put_u32(commit.versions.len() as u32);
            for ver in &commit.versions {
                buf.put_u64(*ver);
            }
        }
        Response::SnapshotOpened {
            snapshot_id,
            snapshot_seq,
        } => {
            buf.put_u8(RESP_SNAPSHOT_OPENED);
            buf.put_u64(*snapshot_id);
            buf.put_u64(*snapshot_seq);
        }
        Response::Unit => {
            buf.put_u8(RESP_UNIT);
        }
        Response::Scan(page) => {
            buf.put_u8(RESP_SCAN);
            buf.put_u64(page.snapshot_seq);
            buf.put_u8(u8::from(page.truncated));
            match &page.next_cursor {
                Some(cursor) => {
                    buf.put_u8(1);
                    put_bytes(&mut buf, cursor);
                }
                None => buf.put_u8(0),
            }
            buf.put_u32(page.records.len() as u32);
            for rec in &page.records {
                put_record(&mut buf, rec);
            }
        }
        Response::Subscribed { epoch, start_seq } => {
            buf.put_u8(RESP_SUBSCRIBED);
            buf.put_u64(*epoch);
            buf.put_u64(*start_seq);
        }
        Response::Checkpoint { seq } => {
            buf.put_u8(RESP_CHECKPOINT);
            buf.put_u64(*seq);
        }
        Response::Health(h) => {
            buf.put_u8(RESP_HEALTH);
            buf.put_u64(h.epoch);
            buf.put_u64(h.latest_seq);
            buf.put_u64(h.log_horizon_seq);
            buf.put_u64(h.in_flight_ops as u64);
            buf.put_u64(h.in_flight_bytes as u64);
            buf.put_u64(h.active_connections as u64);
            buf.put_u64(h.active_subscriptions as u64);
        }
        Response::HealthV2(h) => {
            buf.put_u8(RESP_HEALTH_V2);
            put_json_infallible(&mut buf, h);
        }
        Response::Blob(data) => {
            buf.put_u8(RESP_BLOB);
            match data {
                Some(bytes) => {
                    buf.put_u8(1);
                    put_bytes(&mut buf, bytes);
                }
                None => buf.put_u8(0),
            }
        }
        Response::Authenticated { principal_id } => {
            buf.put_u8(RESP_AUTHENTICATED);
            put_str(&mut buf, principal_id);
        }
        Response::OrderedIndex(page) => {
            buf.put_u8(RESP_ORDERED_INDEX);
            put_json_infallible(&mut buf, page);
        }
        Response::Neighbors(page) => {
            buf.put_u8(RESP_NEIGHBORS);
            put_json_infallible(&mut buf, page);
        }
        Response::Bfs(res) => {
            buf.put_u8(RESP_BFS);
            put_json_infallible(&mut buf, res);
        }
        Response::BatchNeighbors(page) => {
            buf.put_u8(RESP_BATCH_NEIGHBORS);
            put_json_infallible(&mut buf, page);
        }
        Response::CasBlobDigest(digest) => {
            buf.put_u8(RESP_CAS_BLOB_DIGEST);
            buf.put_slice(digest);
        }
        Response::Bool(v) => {
            buf.put_u8(RESP_BOOL);
            buf.put_u8(u8::from(*v));
        }
        Response::Lease(grant) => {
            buf.put_u8(RESP_LEASE);
            put_json_infallible(&mut buf, grant);
        }
        Response::OptLease(grant) => {
            buf.put_u8(RESP_OPT_LEASE);
            put_json_infallible(&mut buf, grant);
        }
        Response::Collection(desc) => {
            buf.put_u8(RESP_COLLECTION);
            put_json_infallible(&mut buf, desc);
        }
        Response::OptCollection(desc) => {
            buf.put_u8(RESP_OPT_COLLECTION);
            put_json_infallible(&mut buf, desc);
        }
        Response::Collections(list) => {
            buf.put_u8(RESP_COLLECTIONS);
            put_json_infallible(&mut buf, list);
        }
        Response::Search(page) => {
            buf.put_u8(RESP_SEARCH);
            let mut clean = page.clone();
            for hit in &mut clean.hits {
                hit.score = sanitize_score(hit.score);
            }
            put_json_infallible(&mut buf, &clean);
        }
        Response::NamespaceDigest(digest) => {
            buf.put_u8(RESP_NAMESPACE_DIGEST);
            put_json_infallible(&mut buf, digest);
        }
        Response::SlotRole(state) => {
            buf.put_u8(RESP_SLOT_ROLE);
            put_json_infallible(&mut buf, state);
        }
        Response::ReplicatedApply(res) => {
            buf.put_u8(RESP_REPLICATED_APPLY);
            put_json_infallible(&mut buf, res);
        }
        Response::Error(err) => {
            buf.put_u8(RESP_ERROR);
            put_error(&mut buf, err);
        }
    }
    buf.freeze()
}

pub fn decode_response(raw: &[u8]) -> Result<Response, MembusError> {
    let mut cur = raw;
    let tag = take_u8(&mut cur)?;
    let resp = match tag {
        RESP_GET => Response::Get(take_opt_record(&mut cur)?),
        RESP_GET_MANY => {
            let count = take_count(&mut cur)?;
            let mut recs = Vec::with_capacity(bounded_vec_cap(count, cur.len()));
            for _ in 0..count {
                recs.push(take_opt_record(&mut cur)?);
            }
            Response::GetMany(recs)
        }
        RESP_COMMIT => {
            let seq = take_u64(&mut cur)?;
            let epoch = take_u64(&mut cur)?;
            let count = take_count(&mut cur)?;
            let mut versions = Vec::with_capacity(bounded_vec_cap(count, cur.len()));
            for _ in 0..count {
                versions.push(take_u64(&mut cur)?);
            }
            Response::Commit(CommitResult {
                seq,
                epoch,
                versions,
            })
        }
        RESP_SNAPSHOT_OPENED => Response::SnapshotOpened {
            snapshot_id: take_u64(&mut cur)?,
            snapshot_seq: take_u64(&mut cur)?,
        },
        RESP_UNIT => Response::Unit,
        RESP_SCAN => {
            let snapshot_seq = take_u64(&mut cur)?;
            let truncated = take_u8(&mut cur)? != 0;
            let next_cursor = match take_u8(&mut cur)? {
                0 => None,
                1 => Some(take_bytes(&mut cur)?),
                other => {
                    return Err(MembusError::Protocol(format!(
                        "invalid cursor presence tag: {other}"
                    )));
                }
            };
            let count = take_count(&mut cur)?;
            let mut records = Vec::with_capacity(bounded_vec_cap(count, cur.len()));
            for _ in 0..count {
                records.push(take_record(&mut cur)?);
            }
            Response::Scan(ScanPage {
                records,
                next_cursor,
                truncated,
                snapshot_seq,
            })
        }
        RESP_SUBSCRIBED => Response::Subscribed {
            epoch: take_u64(&mut cur)?,
            start_seq: take_u64(&mut cur)?,
        },
        RESP_CHECKPOINT => Response::Checkpoint {
            seq: take_u64(&mut cur)?,
        },
        RESP_HEALTH => Response::Health(HealthStatus {
            epoch: take_u64(&mut cur)?,
            latest_seq: take_u64(&mut cur)?,
            log_horizon_seq: take_u64(&mut cur)?,
            in_flight_ops: take_u64(&mut cur)? as usize,
            in_flight_bytes: take_u64(&mut cur)? as usize,
            active_connections: take_u64(&mut cur)? as usize,
            active_subscriptions: take_u64(&mut cur)? as usize,
            ..HealthStatus::default()
        }),
        RESP_ATOMIC_KV => Response::AtomicKv(take_json(&mut cur)?),
        RESP_HEALTH_V2 => Response::HealthV2(take_json(&mut cur)?),
        RESP_BLOB => {
            let blob = match take_u8(&mut cur)? {
                0 => None,
                1 => Some(take_bytes(&mut cur)?),
                other => {
                    return Err(MembusError::Protocol(format!(
                        "invalid blob presence tag: {other}"
                    )));
                }
            };
            Response::Blob(blob)
        }
        RESP_AUTHENTICATED => Response::Authenticated {
            principal_id: take_string(&mut cur)?,
        },
        RESP_ORDERED_INDEX => Response::OrderedIndex(take_json(&mut cur)?),
        RESP_NEIGHBORS => Response::Neighbors(take_json(&mut cur)?),
        RESP_BFS => Response::Bfs(take_json(&mut cur)?),
        RESP_BATCH_NEIGHBORS => Response::BatchNeighbors(take_json(&mut cur)?),
        RESP_CAS_BLOB_DIGEST => Response::CasBlobDigest(take_sha256(&mut cur)?),
        RESP_BOOL => Response::Bool(take_u8(&mut cur)? != 0),
        RESP_LEASE => Response::Lease(take_json(&mut cur)?),
        RESP_OPT_LEASE => Response::OptLease(take_json(&mut cur)?),
        RESP_COLLECTION => Response::Collection(take_json(&mut cur)?),
        RESP_OPT_COLLECTION => Response::OptCollection(take_json(&mut cur)?),
        RESP_COLLECTIONS => Response::Collections(take_json(&mut cur)?),
        RESP_SEARCH => Response::Search(take_json(&mut cur)?),
        RESP_NAMESPACE_DIGEST => Response::NamespaceDigest(take_json(&mut cur)?),
        RESP_SLOT_ROLE => Response::SlotRole(take_json(&mut cur)?),
        RESP_REPLICATED_APPLY => Response::ReplicatedApply(take_json(&mut cur)?),
        RESP_ERROR => Response::Error(take_error(&mut cur)?),
        other => {
            return Err(MembusError::Protocol(format!(
                "unknown response tag: {other}"
            )));
        }
    };
    ensure_empty(cur)?;
    Ok(resp)
}

pub fn encode_signal_event(ev: &SignalEvent) -> Bytes {
    let mut buf = BytesMut::with_capacity(64 + ev.namespace.len() + ev.key.len());
    buf.put_u64(ev.seq);
    buf.put_u64(ev.epoch);
    buf.put_u64(ev.version);
    buf.put_u8(ev.kind as u8);
    put_str(&mut buf, &ev.namespace);
    put_bytes(&mut buf, &ev.key);
    match &ev.value_hint {
        Some(hint) => {
            buf.put_u8(1);
            put_bytes(&mut buf, hint);
        }
        None => buf.put_u8(0),
    }
    buf.freeze()
}

pub fn decode_signal_event(raw: &[u8]) -> Result<SignalEvent, MembusError> {
    let mut cur = raw;
    let seq = take_u64(&mut cur)?;
    let epoch = take_u64(&mut cur)?;
    let version = take_u64(&mut cur)?;
    let kind = SignalKind::from_u8(take_u8(&mut cur)?)?;
    let namespace = take_string(&mut cur)?;
    let key = take_bytes(&mut cur)?;
    let value_hint = match take_u8(&mut cur)? {
        0 => None,
        1 => Some(take_bytes(&mut cur)?),
        other => {
            return Err(MembusError::Protocol(format!(
                "invalid value_hint tag: {other}"
            )));
        }
    };
    ensure_empty(cur)?;
    Ok(SignalEvent {
        seq,
        epoch,
        namespace,
        key,
        version,
        kind,
        value_hint,
    })
}

pub fn encode_stream_end(err: Option<&MembusError>) -> Bytes {
    let mut buf = BytesMut::with_capacity(32);
    match err {
        None => buf.put_u8(0),
        Some(e) => {
            buf.put_u8(1);
            put_error(&mut buf, e);
        }
    }
    buf.freeze()
}

pub fn decode_stream_end(raw: &[u8]) -> Result<Option<MembusError>, MembusError> {
    let mut cur = raw;
    let out = match take_u8(&mut cur)? {
        0 => None,
        1 => Some(take_error(&mut cur)?),
        other => {
            return Err(MembusError::Protocol(format!(
                "invalid stream_end tag: {other}"
            )));
        }
    };
    ensure_empty(cur)?;
    Ok(out)
}

fn put_error(buf: &mut BytesMut, err: &MembusError) {
    match err {
        MembusError::InvalidArgument(msg) => {
            buf.put_u8(ERR_INVALID_ARG);
            put_str(buf, msg);
        }
        MembusError::Unauthorized(msg) => {
            buf.put_u8(ERR_UNAUTHORIZED);
            put_str(buf, msg);
        }
        MembusError::Conflict {
            namespace,
            key,
            expected,
            actual,
        } => {
            buf.put_u8(ERR_CONFLICT);
            put_str(buf, namespace);
            put_bytes(buf, key);
            put_expected(buf, *expected);
            put_opt_u64(buf, *actual);
        }
        MembusError::LeaseHeld {
            resource,
            holder,
            generation,
            expires_at_ms,
        } => {
            buf.put_u8(ERR_LEASE_HELD);
            put_str(buf, resource);
            put_str(buf, holder);
            buf.put_u64(*generation);
            buf.put_u64(*expires_at_ms);
        }
        MembusError::TxConflict(msg) => {
            buf.put_u8(ERR_TX_CONFLICT);
            put_str(buf, msg);
        }
        MembusError::RoleFenced {
            role,
            role_epoch,
            reason,
        } => {
            buf.put_u8(ERR_ROLE_FENCED);
            buf.put_u8(role.as_u8());
            buf.put_u64(*role_epoch);
            put_str(buf, reason);
        }
        MembusError::IdempotencyConflict(msg) => {
            buf.put_u8(ERR_IDEMPOTENCY_CONFLICT);
            put_str(buf, msg);
        }
        MembusError::Busy {
            retry_after_ms,
            reason,
        } => {
            buf.put_u8(ERR_BUSY);
            buf.put_u32(*retry_after_ms);
            put_str(buf, reason);
        }
        MembusError::Gap {
            earliest_available_seq,
            current_epoch,
        } => {
            buf.put_u8(ERR_GAP);
            buf.put_u64(*earliest_available_seq);
            buf.put_u64(*current_epoch);
        }
        MembusError::NotFound(msg) => {
            buf.put_u8(ERR_NOT_FOUND);
            put_str(buf, msg);
        }
        MembusError::Corruption(msg) => {
            buf.put_u8(ERR_CORRUPTION);
            put_str(buf, msg);
        }
        MembusError::Storage(msg) => {
            buf.put_u8(ERR_STORAGE);
            put_str(buf, msg);
        }
        MembusError::Protocol(msg) => {
            buf.put_u8(ERR_PROTOCOL);
            put_str(buf, msg);
        }
        MembusError::FrameTooLarge { len, max_len } => {
            buf.put_u8(ERR_FRAME_TOO_LARGE);
            buf.put_u64(*len as u64);
            buf.put_u64(*max_len as u64);
        }
        MembusError::Io(msg) => {
            buf.put_u8(ERR_IO);
            put_str(buf, msg);
        }
        MembusError::Closed => {
            buf.put_u8(ERR_CLOSED);
        }
        MembusError::StaleRoute {
            client_epoch,
            map_epoch,
        } => {
            buf.put_u8(ERR_STALE_ROUTE);
            buf.put_u64(*client_epoch);
            buf.put_u64(*map_epoch);
        }
        MembusError::CutExpired(msg) => {
            buf.put_u8(ERR_CUT_EXPIRED);
            put_str(buf, msg);
        }
        MembusError::ReadRefused(msg) => {
            buf.put_u8(ERR_READ_REFUSED);
            put_str(buf, msg);
        }
        MembusError::ShardRefused { class, reason } => {
            buf.put_u8(ERR_SHARD_REFUSED);
            buf.put_u8(class.as_u8());
            put_str(buf, reason);
        }
        MembusError::SizeBudgetTooSmall {
            budget,
            required_bytes,
            max_bytes,
        } => {
            buf.put_u8(ERR_SIZE_BUDGET_TOO_SMALL);
            put_str(buf, budget);
            buf.put_u64(*required_bytes);
            buf.put_u64(*max_bytes);
        }
        MembusError::RecordBudgetRefused(report) => {
            buf.put_u8(ERR_RECORD_BUDGET_REFUSED);
            // The report is plain integers and booleans, so encoding cannot fail.
            let raw = serde_json::to_vec(report.as_ref()).unwrap_or_default();
            put_bytes(buf, &raw);
        }
        MembusError::PointerConflict {
            namespace,
            key,
            pointer,
            version,
            actual_sha256,
        } => {
            buf.put_u8(ERR_POINTER_CONFLICT);
            put_str(buf, namespace);
            put_bytes(buf, key);
            put_str(buf, pointer);
            put_opt_u64(buf, *version);
            put_str(buf, actual_sha256.as_deref().unwrap_or_default());
        }
    }
}

fn take_error(cur: &mut &[u8]) -> Result<MembusError, MembusError> {
    match take_u8(cur)? {
        ERR_INVALID_ARG => Ok(MembusError::InvalidArgument(take_string(cur)?)),
        ERR_UNAUTHORIZED => Ok(MembusError::Unauthorized(take_string(cur)?)),
        ERR_CONFLICT => Ok(MembusError::Conflict {
            namespace: take_string(cur)?,
            key: take_bytes(cur)?,
            expected: take_expected(cur)?,
            actual: take_opt_u64(cur)?,
        }),
        ERR_LEASE_HELD => Ok(MembusError::LeaseHeld {
            resource: take_string(cur)?,
            holder: take_string(cur)?,
            generation: take_u64(cur)?,
            expires_at_ms: take_u64(cur)?,
        }),
        ERR_TX_CONFLICT => Ok(MembusError::TxConflict(take_string(cur)?)),
        ERR_ROLE_FENCED => Ok(MembusError::RoleFenced {
            role: SlotRole::from_u8(take_u8(cur)?)?,
            role_epoch: take_u64(cur)?,
            reason: take_string(cur)?,
        }),
        ERR_IDEMPOTENCY_CONFLICT => Ok(MembusError::IdempotencyConflict(take_string(cur)?)),
        ERR_BUSY => Ok(MembusError::Busy {
            retry_after_ms: take_u32(cur)?,
            reason: take_string(cur)?,
        }),
        ERR_GAP => Ok(MembusError::Gap {
            earliest_available_seq: take_u64(cur)?,
            current_epoch: take_u64(cur)?,
        }),
        ERR_NOT_FOUND => Ok(MembusError::NotFound(take_string(cur)?)),
        ERR_CORRUPTION => Ok(MembusError::Corruption(take_string(cur)?)),
        ERR_STORAGE => Ok(MembusError::Storage(take_string(cur)?)),
        ERR_PROTOCOL => Ok(MembusError::Protocol(take_string(cur)?)),
        ERR_FRAME_TOO_LARGE => Ok(MembusError::FrameTooLarge {
            len: take_u64(cur)? as usize,
            max_len: take_u64(cur)? as usize,
        }),
        ERR_IO => Ok(MembusError::Io(take_string(cur)?)),
        ERR_CLOSED => Ok(MembusError::Closed),
        ERR_STALE_ROUTE => Ok(MembusError::StaleRoute {
            client_epoch: take_u64(cur)?,
            map_epoch: take_u64(cur)?,
        }),
        ERR_CUT_EXPIRED => Ok(MembusError::CutExpired(take_string(cur)?)),
        ERR_READ_REFUSED => Ok(MembusError::ReadRefused(take_string(cur)?)),
        ERR_SHARD_REFUSED => Ok(MembusError::ShardRefused {
            class: ShardRefusal::from_u8(take_u8(cur)?)?,
            reason: take_string(cur)?,
        }),
        ERR_SIZE_BUDGET_TOO_SMALL => Ok(MembusError::SizeBudgetTooSmall {
            budget: take_string(cur)?,
            required_bytes: take_u64(cur)?,
            max_bytes: take_u64(cur)?,
        }),
        ERR_RECORD_BUDGET_REFUSED => {
            let raw = take_bytes(cur)?;
            let report = serde_json::from_slice(&raw).map_err(|err| {
                MembusError::Protocol(format!("invalid record budget report: {err}"))
            })?;
            Ok(MembusError::RecordBudgetRefused(Box::new(report)))
        }
        ERR_POINTER_CONFLICT => Ok(MembusError::PointerConflict {
            namespace: take_string(cur)?,
            key: take_bytes(cur)?,
            pointer: take_string(cur)?,
            version: take_opt_u64(cur)?,
            actual_sha256: Some(take_string(cur)?).filter(|s| !s.is_empty()),
        }),
        other => Err(MembusError::Protocol(format!(
            "unknown wire error tag: {other}"
        ))),
    }
}

fn put_record(buf: &mut BytesMut, rec: &StoredRecord) {
    put_bytes(buf, &rec.key);
    put_bytes(buf, &rec.value);
    buf.put_u64(rec.meta.version);
    buf.put_u8(rec.meta.flags);
    buf.put_u64(rec.meta.ts_ms);
    buf.put_u32(rec.meta.crc32);
}

fn put_opt_record(buf: &mut BytesMut, rec: Option<&StoredRecord>) {
    match rec {
        Some(r) => {
            buf.put_u8(1);
            put_record(buf, r);
        }
        None => buf.put_u8(0),
    }
}

fn take_record(cur: &mut &[u8]) -> Result<StoredRecord, MembusError> {
    let key = take_bytes(cur)?;
    let value = take_bytes(cur)?;
    let version = take_u64(cur)?;
    let flags = take_u8(cur)?;
    let ts_ms = take_u64(cur)?;
    let crc32 = take_u32(cur)?;
    Ok(StoredRecord {
        key,
        value,
        meta: RecordMeta {
            version,
            flags,
            ts_ms,
            crc32,
        },
    })
}

fn take_opt_record(cur: &mut &[u8]) -> Result<Option<StoredRecord>, MembusError> {
    match take_u8(cur)? {
        0 => Ok(None),
        1 => Ok(Some(take_record(cur)?)),
        other => Err(MembusError::Protocol(format!(
            "invalid optional record tag: {other}"
        ))),
    }
}

fn put_json_infallible<T: Serialize>(buf: &mut BytesMut, val: &T) {
    let bytes = serde_json::to_vec(val).unwrap_or_default();
    put_bytes(buf, &bytes);
}
