use crate::types::{
    Ack, CollectionDescriptor, IndexMutations, IndexedMutation, LeaseGuard, MembusError,
    MutationOp, OrderedIndexVersionGuard, ReplicatedDelta, ScanOptions, SearchDocument,
    SearchLogOp, SlotRole, VersionGuard, WriteMutation,
};
use bytes::{BufMut, Bytes, BytesMut};
use serde::{Deserialize, Serialize};

use super::wire::{
    bounded_vec_cap, ensure_empty, put_bytes, put_expected, put_json, put_opt_u64, put_str,
    take_bytes, take_count, take_expected, take_json, take_opt_u64, take_sha256, take_string,
    take_u32, take_u64, take_u8, MAX_BATCH_ITEMS,
};
use super::{
    BatchNeighborOptions, BfsOptions, NeighborQueryOptions, OrderedKeyFilter, OrderedQueryOptions,
    Request, WriteOptions,
};
use crate::index::MAX_BATCH_FRONTIER;
use crate::types::MAX_IDEMPOTENCY_KEY_BYTES;

const OP_GET: u8 = 1;
const OP_GET_MANY: u8 = 2;
const OP_PUT: u8 = 3;
const OP_REMOVE: u8 = 4;
const OP_COMMIT_TX: u8 = 5;
const OP_OPEN_SNAPSHOT: u8 = 6;
pub(crate) const OP_CLOSE_SNAPSHOT: u8 = 7;
const OP_SCAN_PREFIX: u8 = 8;
const OP_SCAN_RANGE: u8 = 9;
pub(crate) const OP_SUBSCRIBE_EACH: u8 = 10;
pub(crate) const OP_SUBSCRIBE_LIVE: u8 = 11;
const OP_CHECKPOINT: u8 = 12;
const OP_HEALTH: u8 = 13;
const OP_PUT_BLOB: u8 = 14;
const OP_GET_BLOB: u8 = 15;
pub(crate) const OP_AUTHENTICATE: u8 = 16;
const OP_PUT_INDEXED: u8 = 17;
const OP_REMOVE_INDEXED: u8 = 18;
const OP_COMMIT_INDEXED_TX: u8 = 19;
const OP_QUERY_ORDERED_INDEX: u8 = 20;
const OP_QUERY_NEIGHBORS: u8 = 21;
const OP_BFS_TRAVERSE: u8 = 22;
const OP_PUT_CAS_BLOB: u8 = 23;
const OP_GET_CAS_BLOB: u8 = 24;
const OP_HAS_CAS_BLOB: u8 = 25;
const OP_ACQUIRE_LEASE: u8 = 26;
pub(crate) const OP_RENEW_LEASE: u8 = 27;
const OP_RELEASE_LEASE: u8 = 28;
const OP_INSPECT_LEASE: u8 = 29;
const OP_VALIDATE_LEASE: u8 = 30;
const OP_REGISTER_COLLECTION: u8 = 31;
const OP_GET_COLLECTION: u8 = 32;
const OP_LIST_COLLECTIONS: u8 = 33;
const OP_GET_COLLECTION_VERSION: u8 = 34;
const OP_BEGIN_MIGRATION: u8 = 35;
const OP_COMMIT_MIGRATION: u8 = 36;
const OP_ABORT_MIGRATION: u8 = 37;
const OP_INDEX_DOCUMENT: u8 = 38;
const OP_DELETE_SEARCH_DOCUMENT: u8 = 39;
const OP_REVOKE_SEARCH_PREFIX: u8 = 40;
const OP_SEARCH: u8 = 41;
const OP_HEALTH_V2: u8 = 42;
const OP_ADVANCE_MIGRATION: u8 = 43;
const OP_ENTER_REVERSE_SHADOW: u8 = 44;
const OP_ROLLBACK_MIGRATION: u8 = 45;
const OP_CONTRACT_MIGRATION: u8 = 46;
const OP_NAMESPACE_DIGEST: u8 = 47;
const OP_TRANSITION_SLOT_ROLE: u8 = 48;
const OP_APPLY_REPLICATED_DELTA: u8 = 49;
const OP_COMMIT_INDEXED_TX_LEASED: u8 = 50;
const OP_ATOMIC_KV: u8 = 51;
const OP_BATCH_NEIGHBORS: u8 = 52;
const OP_WITH_WRITE_OPTIONS: u8 = 53;
const OP_ACQUIRE_LEASE_RECOVERABLE: u8 = 54;
const OP_COMMIT_INDEXED_TX_GUARDED: u8 = 55;

pub fn encode_request(req: &Request) -> Result<Bytes, MembusError> {
    let mut buf = BytesMut::with_capacity(128);
    match req {
        Request::WithWriteOptions { options, inner } => {
            validate_write_options(options, inner)?;
            buf.put_u8(OP_WITH_WRITE_OPTIONS);
            match &options.idempotency_key {
                Some(k) => {
                    buf.put_u8(1);
                    put_str(&mut buf, k);
                }
                None => buf.put_u8(0),
            }
            put_opt_u64(&mut buf, options.role_epoch);
            let encoded_inner = encode_request(inner)?;
            put_bytes(&mut buf, &encoded_inner);
        }
        Request::AcquireLeaseRecoverable {
            namespace,
            resource,
            holder,
            ttl_ms,
            recovery_secret,
        } => {
            buf.put_u8(OP_ACQUIRE_LEASE_RECOVERABLE);
            put_str(&mut buf, namespace);
            put_str(&mut buf, resource);
            put_str(&mut buf, holder);
            buf.put_u64(*ttl_ms);
            put_str(&mut buf, recovery_secret);
        }
        Request::AtomicKv {
            namespace,
            key,
            op,
            ack,
        } => {
            buf.put_u8(OP_ATOMIC_KV);
            put_str(&mut buf, namespace);
            put_bytes(&mut buf, key);
            buf.put_u8(*ack as u8);
            put_json(&mut buf, op)?;
        }
        Request::Get { .. }
        | Request::GetMany { .. }
        | Request::Put { .. }
        | Request::Remove { .. }
        | Request::CommitTx { .. }
        | Request::OpenSnapshot
        | Request::CloseSnapshot { .. }
        | Request::ScanPrefix { .. }
        | Request::ScanRange { .. }
        | Request::SubscribeEachChange { .. }
        | Request::SubscribeLive { .. }
        | Request::Checkpoint { .. }
        | Request::Health
        | Request::PutBlob { .. }
        | Request::GetBlob { .. }
        | Request::Authenticate { .. } => encode_kv_request(req, &mut buf)?,
        Request::PutIndexed { .. }
        | Request::RemoveIndexed { .. }
        | Request::CommitIndexedTx { .. }
        | Request::CommitIndexedTxWithLeases { .. }
        | Request::CommitIndexedTxWithGuards { .. }
        | Request::QueryOrderedIndex { .. }
        | Request::QueryNeighbors { .. }
        | Request::BfsTraverse { .. }
        | Request::BatchNeighbors { .. }
        | Request::PutCasBlob { .. }
        | Request::GetCasBlob { .. }
        | Request::HasCasBlob { .. }
        | Request::AcquireLease { .. }
        | Request::RenewLease { .. }
        | Request::ReleaseLease { .. }
        | Request::InspectLease { .. }
        | Request::ValidateLease { .. } => encode_indexed_request(req, &mut buf)?,
        Request::RegisterCollection { .. }
        | Request::GetCollection { .. }
        | Request::ListCollections
        | Request::GetCollectionVersion { .. }
        | Request::BeginMigration { .. }
        | Request::CommitMigration { .. }
        | Request::AbortMigration { .. }
        | Request::IndexDocument { .. }
        | Request::DeleteSearchDocument { .. }
        | Request::RevokeSearchPrefix { .. }
        | Request::Search(..)
        | Request::HealthV2
        | Request::AdvanceMigrationVerification { .. }
        | Request::EnterReverseShadow { .. }
        | Request::RollbackMigration { .. }
        | Request::ContractMigration { .. }
        | Request::NamespaceDigest { .. }
        | Request::TransitionSlotRole { .. }
        | Request::ApplyReplicatedDelta { .. } => encode_control_request(req, &mut buf)?,
    }
    Ok(buf.freeze())
}

fn encode_kv_request(req: &Request, buf: &mut BytesMut) -> Result<(), MembusError> {
    match req {
        Request::Get {
            namespace,
            key,
            snapshot_id,
        } => {
            buf.put_u8(OP_GET);
            put_str(buf, namespace);
            put_bytes(buf, key);
            put_opt_u64(buf, *snapshot_id);
        }
        Request::GetMany {
            namespace,
            keys,
            snapshot_id,
        } => {
            buf.put_u8(OP_GET_MANY);
            put_str(buf, namespace);
            let key_count = u32::try_from(keys.len()).map_err(|_| {
                MembusError::InvalidArgument("get_many key count exceeds u32".to_owned())
            })?;
            buf.put_u32(key_count);
            for key in keys {
                put_bytes(buf, key);
            }
            put_opt_u64(buf, *snapshot_id);
        }
        Request::Put {
            namespace,
            key,
            value,
            ack,
            expected,
        } => {
            buf.put_u8(OP_PUT);
            put_str(buf, namespace);
            put_bytes(buf, key);
            put_bytes(buf, value);
            buf.put_u8(*ack as u8);
            put_expected(buf, *expected);
        }
        Request::Remove {
            namespace,
            key,
            ack,
            expected,
        } => {
            buf.put_u8(OP_REMOVE);
            put_str(buf, namespace);
            put_bytes(buf, key);
            buf.put_u8(*ack as u8);
            put_expected(buf, *expected);
        }
        Request::CommitTx {
            ack,
            guards,
            mutations,
        } => {
            buf.put_u8(OP_COMMIT_TX);
            put_transaction(buf, *ack, guards, mutations)?;
        }
        Request::OpenSnapshot => {
            buf.put_u8(OP_OPEN_SNAPSHOT);
        }
        Request::CloseSnapshot { snapshot_id } => {
            buf.put_u8(OP_CLOSE_SNAPSHOT);
            buf.put_u64(*snapshot_id);
        }
        Request::ScanPrefix {
            namespace,
            prefix,
            options,
            snapshot_id,
        } => {
            buf.put_u8(OP_SCAN_PREFIX);
            put_str(buf, namespace);
            put_bytes(buf, prefix);
            put_scan_options(buf, options)?;
            put_opt_u64(buf, *snapshot_id);
        }
        Request::ScanRange {
            namespace,
            start_key,
            end_key,
            options,
            snapshot_id,
        } => {
            buf.put_u8(OP_SCAN_RANGE);
            put_str(buf, namespace);
            put_bytes(buf, start_key);
            put_bytes(buf, end_key);
            put_scan_options(buf, options)?;
            put_opt_u64(buf, *snapshot_id);
        }
        Request::SubscribeEachChange {
            namespace,
            key_prefix,
            epoch,
            since_seq,
        } => {
            buf.put_u8(OP_SUBSCRIBE_EACH);
            put_str(buf, namespace);
            put_bytes(buf, key_prefix);
            buf.put_u64(*epoch);
            buf.put_u64(*since_seq);
        }
        Request::SubscribeLive {
            namespace,
            key_prefix,
            max_pending,
        } => {
            buf.put_u8(OP_SUBSCRIBE_LIVE);
            put_str(buf, namespace);
            put_bytes(buf, key_prefix);
            match max_pending {
                Some(v) => {
                    buf.put_u8(1);
                    buf.put_u32(*v);
                }
                None => buf.put_u8(0),
            }
        }
        Request::Checkpoint { dest_dir } => {
            buf.put_u8(OP_CHECKPOINT);
            put_str(buf, dest_dir);
        }
        Request::Health => {
            buf.put_u8(OP_HEALTH);
        }
        Request::PutBlob { digest, data, ack } => {
            buf.put_u8(OP_PUT_BLOB);
            put_bytes(buf, digest);
            put_bytes(buf, data);
            buf.put_u8(*ack as u8);
        }
        Request::GetBlob { digest } => {
            buf.put_u8(OP_GET_BLOB);
            put_bytes(buf, digest);
        }
        Request::Authenticate { token } => {
            buf.put_u8(OP_AUTHENTICATE);
            put_str(buf, token);
        }
        _ => unreachable!("request dispatched to the wrong codec"),
    }
    Ok(())
}

fn encode_indexed_request(req: &Request, buf: &mut BytesMut) -> Result<(), MembusError> {
    match req {
        Request::PutIndexed {
            namespace,
            key,
            value,
            ack,
            expected,
            indexes,
            search_op,
        } => {
            buf.put_u8(OP_PUT_INDEXED);
            put_str(buf, namespace);
            put_bytes(buf, key);
            put_bytes(buf, value);
            buf.put_u8(*ack as u8);
            put_expected(buf, *expected);
            put_json(buf, &(indexes, search_op))?;
        }
        Request::RemoveIndexed {
            namespace,
            key,
            ack,
            expected,
            search_op,
        } => {
            buf.put_u8(OP_REMOVE_INDEXED);
            put_str(buf, namespace);
            put_bytes(buf, key);
            buf.put_u8(*ack as u8);
            put_expected(buf, *expected);
            put_json(buf, search_op)?;
        }
        Request::CommitIndexedTx {
            ack,
            guards,
            mutations,
        } => {
            if guards.len() > MAX_BATCH_ITEMS || mutations.len() > MAX_BATCH_ITEMS {
                return Err(MembusError::InvalidArgument(format!(
                    "commit_indexed_tx batch size exceeds maximum {MAX_BATCH_ITEMS}"
                )));
            }
            buf.put_u8(OP_COMMIT_INDEXED_TX);
            buf.put_u8(*ack as u8);
            put_json(buf, &(guards, mutations))?;
        }
        Request::CommitIndexedTxWithLeases {
            ack,
            guards,
            lease_guards,
            mutations,
        } => {
            if guards.len() > MAX_BATCH_ITEMS
                || lease_guards.len() > MAX_BATCH_ITEMS
                || mutations.len() > MAX_BATCH_ITEMS
            {
                return Err(MembusError::InvalidArgument(format!(
                    "commit_indexed_tx_with_leases batch size exceeds maximum {MAX_BATCH_ITEMS}"
                )));
            }
            buf.put_u8(OP_COMMIT_INDEXED_TX_LEASED);
            buf.put_u8(*ack as u8);
            put_json(buf, &(guards, lease_guards, mutations))?;
        }
        Request::CommitIndexedTxWithGuards {
            ack,
            guards,
            lease_guards,
            ordered_index_guards,
            mutations,
        } => {
            if guards.len() > MAX_BATCH_ITEMS
                || lease_guards.len() > MAX_BATCH_ITEMS
                || ordered_index_guards.len() > MAX_BATCH_ITEMS
                || mutations.len() > MAX_BATCH_ITEMS
            {
                return Err(MembusError::InvalidArgument(format!(
                    "commit_indexed_tx_with_guards batch size exceeds maximum {MAX_BATCH_ITEMS}"
                )));
            }
            buf.put_u8(OP_COMMIT_INDEXED_TX_GUARDED);
            buf.put_u8(*ack as u8);
            put_json(
                buf,
                &(guards, lease_guards, ordered_index_guards, mutations),
            )?;
        }
        Request::QueryOrderedIndex {
            namespace,
            index_id,
            options,
            snapshot_id,
        } => {
            buf.put_u8(OP_QUERY_ORDERED_INDEX);
            put_str(buf, namespace);
            put_str(buf, index_id);
            let wire_opts = WireOrderedQueryOptions::from_options(options)?;
            put_json(buf, &wire_opts)?;
            put_opt_u64(buf, *snapshot_id);
        }
        Request::QueryNeighbors {
            namespace,
            index_id,
            node_id,
            options,
            snapshot_id,
        } => {
            buf.put_u8(OP_QUERY_NEIGHBORS);
            put_str(buf, namespace);
            put_str(buf, index_id);
            put_bytes(buf, node_id);
            let wire_opts = WireNeighborQueryOptions::from_options(options)?;
            put_json(buf, &wire_opts)?;
            put_opt_u64(buf, *snapshot_id);
        }
        Request::BfsTraverse {
            namespace,
            index_id,
            seed_node,
            options,
            snapshot_id,
        } => {
            buf.put_u8(OP_BFS_TRAVERSE);
            put_str(buf, namespace);
            put_str(buf, index_id);
            put_bytes(buf, seed_node);
            let wire_opts = WireBfsOptions::from_options(options)?;
            put_json(buf, &wire_opts)?;
            put_opt_u64(buf, *snapshot_id);
        }
        Request::BatchNeighbors {
            namespace,
            index_id,
            frontier,
            options,
            snapshot_id,
        } => {
            buf.put_u8(OP_BATCH_NEIGHBORS);
            put_str(buf, namespace);
            put_str(buf, index_id);
            if frontier.len() > MAX_BATCH_FRONTIER {
                return Err(MembusError::InvalidArgument(format!(
                    "batch neighbor frontier exceeds {MAX_BATCH_FRONTIER}"
                )));
            }
            let node_count = u32::try_from(frontier.len()).map_err(|_| {
                MembusError::InvalidArgument("batch neighbor frontier count exceeds u32".to_owned())
            })?;
            buf.put_u32(node_count);
            for node in frontier {
                put_bytes(buf, node);
            }
            let wire_opts = WireBatchNeighborOptions::from_options(options)?;
            put_json(buf, &wire_opts)?;
            put_opt_u64(buf, *snapshot_id);
        }
        Request::PutCasBlob {
            namespace,
            data,
            ack,
        } => {
            buf.put_u8(OP_PUT_CAS_BLOB);
            put_str(buf, namespace);
            put_bytes(buf, data);
            buf.put_u8(*ack as u8);
        }
        Request::GetCasBlob { namespace, sha256 } => {
            buf.put_u8(OP_GET_CAS_BLOB);
            put_str(buf, namespace);
            buf.put_slice(sha256);
        }
        Request::HasCasBlob { namespace, sha256 } => {
            buf.put_u8(OP_HAS_CAS_BLOB);
            put_str(buf, namespace);
            buf.put_slice(sha256);
        }
        Request::AcquireLease {
            namespace,
            resource,
            holder,
            ttl_ms,
        } => {
            buf.put_u8(OP_ACQUIRE_LEASE);
            put_str(buf, namespace);
            put_str(buf, resource);
            put_str(buf, holder);
            buf.put_u64(*ttl_ms);
        }
        Request::RenewLease {
            namespace,
            resource,
            holder,
            generation,
            token,
            ttl_ms,
        } => {
            buf.put_u8(OP_RENEW_LEASE);
            put_str(buf, namespace);
            put_str(buf, resource);
            put_str(buf, holder);
            buf.put_u64(*generation);
            put_str(buf, token);
            buf.put_u64(*ttl_ms);
        }
        Request::ReleaseLease {
            namespace,
            resource,
            holder,
            generation,
            token,
        } => {
            buf.put_u8(OP_RELEASE_LEASE);
            put_str(buf, namespace);
            put_str(buf, resource);
            put_str(buf, holder);
            buf.put_u64(*generation);
            put_str(buf, token);
        }
        Request::InspectLease {
            namespace,
            resource,
        } => {
            buf.put_u8(OP_INSPECT_LEASE);
            put_str(buf, namespace);
            put_str(buf, resource);
        }
        Request::ValidateLease {
            namespace,
            resource,
            holder,
            generation,
            token,
        } => {
            buf.put_u8(OP_VALIDATE_LEASE);
            put_str(buf, namespace);
            put_str(buf, resource);
            put_str(buf, holder);
            buf.put_u64(*generation);
            put_str(buf, token);
        }
        _ => unreachable!("request dispatched to the wrong codec"),
    }
    Ok(())
}

fn encode_control_request(req: &Request, buf: &mut BytesMut) -> Result<(), MembusError> {
    match req {
        Request::RegisterCollection {
            expected_version,
            descriptor,
        } => {
            buf.put_u8(OP_REGISTER_COLLECTION);
            put_json(buf, &(expected_version, descriptor))?;
        }
        Request::GetCollection { namespace } => {
            buf.put_u8(OP_GET_COLLECTION);
            put_str(buf, namespace);
        }
        Request::ListCollections => {
            buf.put_u8(OP_LIST_COLLECTIONS);
        }
        Request::GetCollectionVersion { namespace, version } => {
            buf.put_u8(OP_GET_COLLECTION_VERSION);
            put_str(buf, namespace);
            buf.put_u32(*version);
        }
        Request::BeginMigration {
            namespace,
            expected_version,
            target_version,
            target_sha256,
            target_schema_bytes,
        } => {
            buf.put_u8(OP_BEGIN_MIGRATION);
            put_str(buf, namespace);
            buf.put_u32(*expected_version);
            buf.put_u32(*target_version);
            buf.put_slice(target_sha256);
            put_bytes(buf, target_schema_bytes);
        }
        Request::CommitMigration {
            namespace,
            target_version,
            verified_through,
        } => {
            buf.put_u8(OP_COMMIT_MIGRATION);
            put_str(buf, namespace);
            buf.put_u32(*target_version);
            buf.put_u64(*verified_through);
        }
        Request::AbortMigration {
            namespace,
            target_version,
        } => {
            buf.put_u8(OP_ABORT_MIGRATION);
            put_str(buf, namespace);
            buf.put_u32(*target_version);
        }
        Request::IndexDocument { doc, ack } => {
            buf.put_u8(OP_INDEX_DOCUMENT);
            buf.put_u8(*ack as u8);
            put_json(buf, doc)?;
        }
        Request::DeleteSearchDocument {
            namespace,
            doc_id,
            ack,
        } => {
            buf.put_u8(OP_DELETE_SEARCH_DOCUMENT);
            put_str(buf, namespace);
            put_str(buf, doc_id);
            buf.put_u8(*ack as u8);
        }
        Request::RevokeSearchPrefix {
            namespace,
            prefix,
            ack,
        } => {
            buf.put_u8(OP_REVOKE_SEARCH_PREFIX);
            put_str(buf, namespace);
            put_str(buf, prefix);
            buf.put_u8(*ack as u8);
        }
        Request::Search(query) => {
            buf.put_u8(OP_SEARCH);
            put_json(buf, query)?;
        }
        Request::HealthV2 => {
            buf.put_u8(OP_HEALTH_V2);
        }
        Request::AdvanceMigrationVerification {
            namespace,
            target_version,
            verified_through,
        } => {
            buf.put_u8(OP_ADVANCE_MIGRATION);
            put_str(buf, namespace);
            buf.put_u32(*target_version);
            buf.put_u64(*verified_through);
        }
        Request::EnterReverseShadow {
            namespace,
            target_version,
            verified_through,
        } => {
            buf.put_u8(OP_ENTER_REVERSE_SHADOW);
            put_str(buf, namespace);
            buf.put_u32(*target_version);
            buf.put_u64(*verified_through);
        }
        Request::RollbackMigration {
            namespace,
            rollback_version,
        } => {
            buf.put_u8(OP_ROLLBACK_MIGRATION);
            put_str(buf, namespace);
            buf.put_u32(*rollback_version);
        }
        Request::ContractMigration {
            namespace,
            expected_version,
        } => {
            buf.put_u8(OP_CONTRACT_MIGRATION);
            put_str(buf, namespace);
            buf.put_u32(*expected_version);
        }
        Request::NamespaceDigest {
            namespace,
            key_prefix,
            mode,
        } => {
            buf.put_u8(OP_NAMESPACE_DIGEST);
            put_str(buf, namespace);
            put_bytes(buf, key_prefix);
            put_json(buf, mode)?;
        }
        Request::TransitionSlotRole {
            expected_role,
            expected_role_epoch,
            new_role,
        } => {
            buf.put_u8(OP_TRANSITION_SLOT_ROLE);
            buf.put_u8(expected_role.as_u8());
            buf.put_u64(*expected_role_epoch);
            buf.put_u8(new_role.as_u8());
        }
        Request::ApplyReplicatedDelta {
            delta,
            ack,
            route_origin,
        } => {
            buf.put_u8(OP_APPLY_REPLICATED_DELTA);
            buf.put_u8(*ack as u8);
            put_json(buf, &(delta, route_origin))?;
        }
        _ => unreachable!("request dispatched to the wrong codec"),
    }
    Ok(())
}

pub fn decode_request(raw: &[u8]) -> Result<Request, MembusError> {
    let mut cur = raw;
    let op = take_u8(&mut cur)?;
    let req = match op {
        OP_WITH_WRITE_OPTIONS => {
            let has_key = take_u8(&mut cur)?;
            let idempotency_key = match has_key {
                0 => None,
                1 => Some(take_string(&mut cur)?),
                other => {
                    return Err(MembusError::Protocol(format!(
                        "invalid idempotency_key flag {other}"
                    )));
                }
            };
            let role_epoch = take_opt_u64(&mut cur)?;
            let inner_bytes = take_bytes(&mut cur)?;
            let inner = decode_request(&inner_bytes)?;
            let options = WriteOptions {
                idempotency_key,
                role_epoch,
            };
            validate_write_options(&options, &inner)?;
            Request::WithWriteOptions {
                options,
                inner: Box::new(inner),
            }
        }
        OP_ACQUIRE_LEASE_RECOVERABLE => Request::AcquireLeaseRecoverable {
            namespace: take_string(&mut cur)?,
            resource: take_string(&mut cur)?,
            holder: take_string(&mut cur)?,
            ttl_ms: take_u64(&mut cur)?,
            recovery_secret: take_string(&mut cur)?,
        },
        OP_ATOMIC_KV => Request::AtomicKv {
            namespace: take_string(&mut cur)?,
            key: take_bytes(&mut cur)?,
            ack: Ack::from_u8(take_u8(&mut cur)?)?,
            op: take_json(&mut cur)?,
        },
        OP_GET..=OP_AUTHENTICATE => decode_kv_request(op, &mut cur)?,
        OP_PUT_INDEXED..=OP_VALIDATE_LEASE
        | OP_COMMIT_INDEXED_TX_LEASED
        | OP_COMMIT_INDEXED_TX_GUARDED
        | OP_BATCH_NEIGHBORS => decode_indexed_request(op, &mut cur)?,
        OP_REGISTER_COLLECTION..=OP_APPLY_REPLICATED_DELTA => decode_control_request(op, &mut cur)?,
        other => {
            return Err(MembusError::Protocol(format!(
                "unknown request opcode: {other}"
            )));
        }
    };
    ensure_empty(cur)?;
    Ok(req)
}

fn decode_kv_request(op: u8, cur: &mut &[u8]) -> Result<Request, MembusError> {
    Ok(match op {
        OP_GET => {
            let namespace = take_string(cur)?;
            let key = take_bytes(cur)?;
            let snapshot_id = take_opt_u64(cur)?;
            Request::Get {
                namespace,
                key,
                snapshot_id,
            }
        }
        OP_GET_MANY => {
            let namespace = take_string(cur)?;
            let count = take_count(cur)?;
            let mut keys = Vec::with_capacity(bounded_vec_cap(count, cur.len()));
            for _ in 0..count {
                keys.push(take_bytes(cur)?);
            }
            let snapshot_id = take_opt_u64(cur)?;
            Request::GetMany {
                namespace,
                keys,
                snapshot_id,
            }
        }
        OP_PUT => {
            let namespace = take_string(cur)?;
            let key = take_bytes(cur)?;
            let value = take_bytes(cur)?;
            let ack = Ack::from_u8(take_u8(cur)?)?;
            let expected = take_expected(cur)?;
            Request::Put {
                namespace,
                key,
                value,
                ack,
                expected,
            }
        }
        OP_REMOVE => {
            let namespace = take_string(cur)?;
            let key = take_bytes(cur)?;
            let ack = Ack::from_u8(take_u8(cur)?)?;
            let expected = take_expected(cur)?;
            Request::Remove {
                namespace,
                key,
                ack,
                expected,
            }
        }
        OP_COMMIT_TX => {
            let ack = Ack::from_u8(take_u8(cur)?)?;
            let guard_count = take_count(cur)?;
            let mut guards = Vec::with_capacity(bounded_vec_cap(guard_count, cur.len()));
            for _ in 0..guard_count {
                let namespace = take_string(cur)?;
                let key = take_bytes(cur)?;
                let expected = take_expected(cur)?;
                guards.push(VersionGuard {
                    namespace,
                    key,
                    expected,
                });
            }
            let mut_count = take_count(cur)?;
            let mut mutations = Vec::with_capacity(bounded_vec_cap(mut_count, cur.len()));
            for _ in 0..mut_count {
                let namespace = take_string(cur)?;
                let key = take_bytes(cur)?;
                let op_tag = take_u8(cur)?;
                let op = match op_tag {
                    1 => MutationOp::Put {
                        value: take_bytes(cur)?,
                    },
                    2 => MutationOp::Remove,
                    other => {
                        return Err(MembusError::Protocol(format!(
                            "unknown mutation op tag: {other}"
                        )));
                    }
                };
                mutations.push(WriteMutation { namespace, key, op });
            }
            Request::CommitTx {
                ack,
                guards,
                mutations,
            }
        }
        OP_OPEN_SNAPSHOT => Request::OpenSnapshot,
        OP_CLOSE_SNAPSHOT => Request::CloseSnapshot {
            snapshot_id: take_u64(cur)?,
        },
        OP_SCAN_PREFIX => {
            let namespace = take_string(cur)?;
            let prefix = take_bytes(cur)?;
            let options = take_scan_options(cur)?;
            let snapshot_id = take_opt_u64(cur)?;
            Request::ScanPrefix {
                namespace,
                prefix,
                options,
                snapshot_id,
            }
        }
        OP_SCAN_RANGE => {
            let namespace = take_string(cur)?;
            let start_key = take_bytes(cur)?;
            let end_key = take_bytes(cur)?;
            let options = take_scan_options(cur)?;
            let snapshot_id = take_opt_u64(cur)?;
            Request::ScanRange {
                namespace,
                start_key,
                end_key,
                options,
                snapshot_id,
            }
        }
        OP_SUBSCRIBE_EACH => {
            let namespace = take_string(cur)?;
            let key_prefix = take_bytes(cur)?;
            let epoch = take_u64(cur)?;
            let since_seq = take_u64(cur)?;
            Request::SubscribeEachChange {
                namespace,
                key_prefix,
                epoch,
                since_seq,
            }
        }
        OP_SUBSCRIBE_LIVE => {
            let namespace = take_string(cur)?;
            let key_prefix = take_bytes(cur)?;
            let max_pending = match take_u8(cur)? {
                0 => None,
                1 => Some(take_u32(cur)?),
                other => {
                    return Err(MembusError::Protocol(format!(
                        "invalid optional u32 tag: {other}"
                    )));
                }
            };
            Request::SubscribeLive {
                namespace,
                key_prefix,
                max_pending,
            }
        }
        OP_CHECKPOINT => Request::Checkpoint {
            dest_dir: take_string(cur)?,
        },
        OP_HEALTH => Request::Health,
        OP_PUT_BLOB => {
            let digest = take_bytes(cur)?;
            let data = take_bytes(cur)?;
            let ack = Ack::from_u8(take_u8(cur)?)?;
            Request::PutBlob { digest, data, ack }
        }
        OP_GET_BLOB => Request::GetBlob {
            digest: take_bytes(cur)?,
        },
        OP_AUTHENTICATE => Request::Authenticate {
            token: take_string(cur)?,
        },
        _ => unreachable!("opcode dispatched to the wrong codec"),
    })
}

fn decode_indexed_request(op: u8, cur: &mut &[u8]) -> Result<Request, MembusError> {
    Ok(match op {
        OP_PUT_INDEXED => {
            let namespace = take_string(cur)?;
            let key = take_bytes(cur)?;
            let value = take_bytes(cur)?;
            let ack = Ack::from_u8(take_u8(cur)?)?;
            let expected = take_expected(cur)?;
            let (indexes, search_op): (Option<IndexMutations>, Option<SearchLogOp>) =
                take_json(cur)?;
            Request::PutIndexed {
                namespace,
                key,
                value,
                ack,
                expected,
                indexes,
                search_op,
            }
        }
        OP_REMOVE_INDEXED => {
            let namespace = take_string(cur)?;
            let key = take_bytes(cur)?;
            let ack = Ack::from_u8(take_u8(cur)?)?;
            let expected = take_expected(cur)?;
            let search_op: Option<SearchLogOp> = take_json(cur)?;
            Request::RemoveIndexed {
                namespace,
                key,
                ack,
                expected,
                search_op,
            }
        }
        OP_COMMIT_INDEXED_TX => {
            let ack = Ack::from_u8(take_u8(cur)?)?;
            let (guards, mutations): (Vec<VersionGuard>, Vec<IndexedMutation>) = take_json(cur)?;
            if guards.len() > MAX_BATCH_ITEMS || mutations.len() > MAX_BATCH_ITEMS {
                return Err(MembusError::Protocol(format!(
                    "commit_indexed_tx batch size exceeds maximum {MAX_BATCH_ITEMS}"
                )));
            }
            Request::CommitIndexedTx {
                ack,
                guards,
                mutations,
            }
        }
        OP_COMMIT_INDEXED_TX_LEASED => {
            let ack = Ack::from_u8(take_u8(cur)?)?;
            let (guards, lease_guards, mutations): (
                Vec<VersionGuard>,
                Vec<LeaseGuard>,
                Vec<IndexedMutation>,
            ) = take_json(cur)?;
            if guards.len() > MAX_BATCH_ITEMS
                || lease_guards.len() > MAX_BATCH_ITEMS
                || mutations.len() > MAX_BATCH_ITEMS
            {
                return Err(MembusError::Protocol(format!(
                    "commit_indexed_tx_with_leases batch size exceeds maximum {MAX_BATCH_ITEMS}"
                )));
            }
            Request::CommitIndexedTxWithLeases {
                ack,
                guards,
                lease_guards,
                mutations,
            }
        }
        OP_COMMIT_INDEXED_TX_GUARDED => {
            let ack = Ack::from_u8(take_u8(cur)?)?;
            let (guards, lease_guards, ordered_index_guards, mutations): (
                Vec<VersionGuard>,
                Vec<LeaseGuard>,
                Vec<OrderedIndexVersionGuard>,
                Vec<IndexedMutation>,
            ) = take_json(cur)?;
            if guards.len() > MAX_BATCH_ITEMS
                || lease_guards.len() > MAX_BATCH_ITEMS
                || ordered_index_guards.len() > MAX_BATCH_ITEMS
                || mutations.len() > MAX_BATCH_ITEMS
            {
                return Err(MembusError::Protocol(format!(
                    "commit_indexed_tx_with_guards batch size exceeds maximum {MAX_BATCH_ITEMS}"
                )));
            }
            Request::CommitIndexedTxWithGuards {
                ack,
                guards,
                lease_guards,
                ordered_index_guards,
                mutations,
            }
        }
        OP_QUERY_ORDERED_INDEX => {
            let namespace = take_string(cur)?;
            let index_id = take_string(cur)?;
            let wire_opts: WireOrderedQueryOptions = take_json(cur)?;
            let snapshot_id = take_opt_u64(cur)?;
            Request::QueryOrderedIndex {
                namespace,
                index_id,
                options: wire_opts.into_options(),
                snapshot_id,
            }
        }
        OP_QUERY_NEIGHBORS => {
            let namespace = take_string(cur)?;
            let index_id = take_string(cur)?;
            let node_id = take_bytes(cur)?;
            let wire_opts: WireNeighborQueryOptions = take_json(cur)?;
            let snapshot_id = take_opt_u64(cur)?;
            Request::QueryNeighbors {
                namespace,
                index_id,
                node_id,
                options: wire_opts.into_options(),
                snapshot_id,
            }
        }
        OP_BFS_TRAVERSE => {
            let namespace = take_string(cur)?;
            let index_id = take_string(cur)?;
            let seed_node = take_bytes(cur)?;
            let wire_opts: WireBfsOptions = take_json(cur)?;
            let snapshot_id = take_opt_u64(cur)?;
            Request::BfsTraverse {
                namespace,
                index_id,
                seed_node,
                options: wire_opts.into_options(),
                snapshot_id,
            }
        }
        OP_BATCH_NEIGHBORS => {
            let namespace = take_string(cur)?;
            let index_id = take_string(cur)?;
            let count = take_count(cur)?;
            if count > MAX_BATCH_FRONTIER {
                return Err(MembusError::InvalidArgument(format!(
                    "batch neighbor frontier exceeds {MAX_BATCH_FRONTIER}"
                )));
            }
            let mut frontier = Vec::with_capacity(bounded_vec_cap(count, cur.len()));
            for _ in 0..count {
                frontier.push(take_bytes(cur)?);
            }
            let wire_opts: WireBatchNeighborOptions = take_json(cur)?;
            let snapshot_id = take_opt_u64(cur)?;
            Request::BatchNeighbors {
                namespace,
                index_id,
                frontier,
                options: Box::new(wire_opts.into_options()),
                snapshot_id,
            }
        }
        OP_PUT_CAS_BLOB => {
            let namespace = take_string(cur)?;
            let data = take_bytes(cur)?;
            let ack = Ack::from_u8(take_u8(cur)?)?;
            Request::PutCasBlob {
                namespace,
                data,
                ack,
            }
        }
        OP_GET_CAS_BLOB => {
            let namespace = take_string(cur)?;
            let sha256 = take_sha256(cur)?;
            Request::GetCasBlob { namespace, sha256 }
        }
        OP_HAS_CAS_BLOB => {
            let namespace = take_string(cur)?;
            let sha256 = take_sha256(cur)?;
            Request::HasCasBlob { namespace, sha256 }
        }
        OP_ACQUIRE_LEASE => Request::AcquireLease {
            namespace: take_string(cur)?,
            resource: take_string(cur)?,
            holder: take_string(cur)?,
            ttl_ms: take_u64(cur)?,
        },
        OP_RENEW_LEASE => Request::RenewLease {
            namespace: take_string(cur)?,
            resource: take_string(cur)?,
            holder: take_string(cur)?,
            generation: take_u64(cur)?,
            token: take_string(cur)?,
            ttl_ms: take_u64(cur)?,
        },
        OP_RELEASE_LEASE => Request::ReleaseLease {
            namespace: take_string(cur)?,
            resource: take_string(cur)?,
            holder: take_string(cur)?,
            generation: take_u64(cur)?,
            token: take_string(cur)?,
        },
        OP_INSPECT_LEASE => Request::InspectLease {
            namespace: take_string(cur)?,
            resource: take_string(cur)?,
        },
        OP_VALIDATE_LEASE => Request::ValidateLease {
            namespace: take_string(cur)?,
            resource: take_string(cur)?,
            holder: take_string(cur)?,
            generation: take_u64(cur)?,
            token: take_string(cur)?,
        },
        _ => unreachable!("opcode dispatched to the wrong codec"),
    })
}

fn decode_control_request(op: u8, cur: &mut &[u8]) -> Result<Request, MembusError> {
    Ok(match op {
        OP_REGISTER_COLLECTION => {
            let (expected_version, descriptor): (Option<u32>, CollectionDescriptor) =
                take_json(cur)?;
            Request::RegisterCollection {
                expected_version,
                descriptor,
            }
        }
        OP_GET_COLLECTION => Request::GetCollection {
            namespace: take_string(cur)?,
        },
        OP_LIST_COLLECTIONS => Request::ListCollections,
        OP_GET_COLLECTION_VERSION => Request::GetCollectionVersion {
            namespace: take_string(cur)?,
            version: take_u32(cur)?,
        },
        OP_BEGIN_MIGRATION => Request::BeginMigration {
            namespace: take_string(cur)?,
            expected_version: take_u32(cur)?,
            target_version: take_u32(cur)?,
            target_sha256: take_sha256(cur)?,
            target_schema_bytes: take_bytes(cur)?,
        },
        OP_COMMIT_MIGRATION => Request::CommitMigration {
            namespace: take_string(cur)?,
            target_version: take_u32(cur)?,
            verified_through: take_u64(cur)?,
        },
        OP_ABORT_MIGRATION => Request::AbortMigration {
            namespace: take_string(cur)?,
            target_version: take_u32(cur)?,
        },
        OP_INDEX_DOCUMENT => {
            let ack = Ack::from_u8(take_u8(cur)?)?;
            let doc: SearchDocument = take_json(cur)?;
            Request::IndexDocument { doc, ack }
        }
        OP_DELETE_SEARCH_DOCUMENT => Request::DeleteSearchDocument {
            namespace: take_string(cur)?,
            doc_id: take_string(cur)?,
            ack: Ack::from_u8(take_u8(cur)?)?,
        },
        OP_REVOKE_SEARCH_PREFIX => Request::RevokeSearchPrefix {
            namespace: take_string(cur)?,
            prefix: take_string(cur)?,
            ack: Ack::from_u8(take_u8(cur)?)?,
        },
        OP_SEARCH => Request::Search(take_json(cur)?),
        OP_HEALTH_V2 => Request::HealthV2,
        OP_ADVANCE_MIGRATION => Request::AdvanceMigrationVerification {
            namespace: take_string(cur)?,
            target_version: take_u32(cur)?,
            verified_through: take_u64(cur)?,
        },
        OP_ENTER_REVERSE_SHADOW => Request::EnterReverseShadow {
            namespace: take_string(cur)?,
            target_version: take_u32(cur)?,
            verified_through: take_u64(cur)?,
        },
        OP_ROLLBACK_MIGRATION => Request::RollbackMigration {
            namespace: take_string(cur)?,
            rollback_version: take_u32(cur)?,
        },
        OP_CONTRACT_MIGRATION => Request::ContractMigration {
            namespace: take_string(cur)?,
            expected_version: take_u32(cur)?,
        },
        OP_NAMESPACE_DIGEST => Request::NamespaceDigest {
            namespace: take_string(cur)?,
            key_prefix: take_bytes(cur)?,
            mode: take_json(cur)?,
        },
        OP_TRANSITION_SLOT_ROLE => Request::TransitionSlotRole {
            expected_role: SlotRole::from_u8(take_u8(cur)?)?,
            expected_role_epoch: take_u64(cur)?,
            new_role: SlotRole::from_u8(take_u8(cur)?)?,
        },
        OP_APPLY_REPLICATED_DELTA => {
            let ack = Ack::from_u8(take_u8(cur)?)?;
            let (delta, route_origin): (ReplicatedDelta, Option<String>) = take_json(cur)?;
            Request::ApplyReplicatedDelta {
                delta,
                ack,
                route_origin,
            }
        }
        _ => unreachable!("opcode dispatched to the wrong codec"),
    })
}

fn put_transaction(
    buf: &mut BytesMut,
    ack: Ack,
    guards: &[VersionGuard],
    mutations: &[WriteMutation],
) -> Result<(), MembusError> {
    buf.put_u8(ack as u8);
    let guard_count = u32::try_from(guards.len()).map_err(|_| {
        MembusError::InvalidArgument("commit_tx guard count exceeds u32".to_owned())
    })?;
    buf.put_u32(guard_count);
    for guard in guards {
        put_str(buf, &guard.namespace);
        put_bytes(buf, &guard.key);
        put_expected(buf, guard.expected);
    }

    let mutation_count = u32::try_from(mutations.len()).map_err(|_| {
        MembusError::InvalidArgument("commit_tx mutation count exceeds u32".to_owned())
    })?;
    buf.put_u32(mutation_count);
    for mutation in mutations {
        put_str(buf, &mutation.namespace);
        put_bytes(buf, &mutation.key);
        match &mutation.op {
            MutationOp::Put { value } => {
                buf.put_u8(1);
                put_bytes(buf, value);
            }
            MutationOp::Remove => buf.put_u8(2),
        }
    }
    Ok(())
}

fn put_scan_options(buf: &mut BytesMut, opts: &ScanOptions) -> Result<(), MembusError> {
    let limit = u32::try_from(opts.limit).map_err(|_| {
        MembusError::InvalidArgument(format!(
            "scan limit {} exceeds u32 maximum {}",
            opts.limit,
            u32::MAX
        ))
    })?;
    match &opts.after_key {
        Some(k) => {
            buf.put_u8(1);
            put_bytes(buf, k);
        }
        None => buf.put_u8(0),
    }
    buf.put_u32(limit);
    buf.put_u64(opts.max_bytes as u64);
    Ok(())
}

fn take_scan_options(cur: &mut &[u8]) -> Result<ScanOptions, MembusError> {
    let after_key = match take_u8(cur)? {
        0 => None,
        1 => Some(take_bytes(cur)?),
        other => {
            return Err(MembusError::Protocol(format!(
                "invalid after_key tag: {other}"
            )));
        }
    };
    let limit = take_u32(cur)? as usize;
    let max_bytes = take_u64(cur)? as usize;
    Ok(ScanOptions {
        after_key,
        limit,
        max_bytes,
    })
}

#[derive(Serialize, Deserialize)]
enum WireOrderedFilter {
    All,
    Prefix(Vec<u8>),
    Range { start: Vec<u8>, end: Vec<u8> },
}

#[derive(Serialize, Deserialize)]
struct WireOrderedQueryOptions {
    filter: WireOrderedFilter,
    after_cursor: Option<Vec<u8>>,
    limit: u32,
    max_bytes: u64,
}

impl WireOrderedQueryOptions {
    fn from_options(opts: &OrderedQueryOptions) -> Result<Self, MembusError> {
        let limit = u32::try_from(opts.limit).map_err(|_| {
            MembusError::InvalidArgument("ordered query limit exceeds u32".to_owned())
        })?;
        let filter = match &opts.filter {
            OrderedKeyFilter::All => WireOrderedFilter::All,
            OrderedKeyFilter::Prefix(p) => WireOrderedFilter::Prefix(p.clone()),
            OrderedKeyFilter::Range { start, end } => WireOrderedFilter::Range {
                start: start.clone(),
                end: end.clone(),
            },
        };
        Ok(Self {
            filter,
            after_cursor: opts.after_cursor.clone(),
            limit,
            max_bytes: opts.max_bytes as u64,
        })
    }

    fn into_options(self) -> OrderedQueryOptions {
        let filter = match self.filter {
            WireOrderedFilter::All => OrderedKeyFilter::All,
            WireOrderedFilter::Prefix(p) => OrderedKeyFilter::Prefix(p),
            WireOrderedFilter::Range { start, end } => OrderedKeyFilter::Range { start, end },
        };
        OrderedQueryOptions {
            filter,
            after_cursor: self.after_cursor,
            limit: self.limit as usize,
            max_bytes: self.max_bytes as usize,
        }
    }
}

#[derive(Serialize, Deserialize)]
struct WireNeighborQueryOptions {
    direction: crate::types::GraphDirection,
    rel_filter: Option<Vec<u8>>,
    after_cursor: Option<Vec<u8>>,
    limit: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    max_bytes: Option<u64>,
}

impl WireNeighborQueryOptions {
    fn from_options(opts: &NeighborQueryOptions) -> Result<Self, MembusError> {
        let limit = u32::try_from(opts.limit).map_err(|_| {
            MembusError::InvalidArgument("neighbor query limit exceeds u32".to_owned())
        })?;
        let max_bytes = opts
            .max_bytes
            .map(|b| {
                u64::try_from(b).map_err(|_| {
                    MembusError::InvalidArgument("neighbor query max_bytes exceeds u64".to_owned())
                })
            })
            .transpose()?;
        Ok(Self {
            direction: opts.direction,
            rel_filter: opts.rel_filter.clone(),
            after_cursor: opts.after_cursor.clone(),
            limit,
            max_bytes,
        })
    }

    fn into_options(self) -> NeighborQueryOptions {
        NeighborQueryOptions {
            direction: self.direction,
            rel_filter: self.rel_filter,
            after_cursor: self.after_cursor,
            limit: self.limit as usize,
            max_bytes: self
                .max_bytes
                .map(|b| usize::try_from(b).unwrap_or(usize::MAX)),
        }
    }
}

#[derive(Serialize, Deserialize)]
struct WireBfsOptions {
    direction: crate::types::GraphDirection,
    rel_filter: Option<Vec<u8>>,
    max_hops: u8,
    max_nodes: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    max_bytes: Option<u64>,
}

impl WireBfsOptions {
    fn from_options(opts: &BfsOptions) -> Result<Self, MembusError> {
        let max_nodes = u32::try_from(opts.max_nodes)
            .map_err(|_| MembusError::InvalidArgument("bfs max_nodes exceeds u32".to_owned()))?;
        let max_bytes = opts
            .max_bytes
            .map(|b| {
                u64::try_from(b).map_err(|_| {
                    MembusError::InvalidArgument("bfs max_bytes exceeds u64".to_owned())
                })
            })
            .transpose()?;
        Ok(Self {
            direction: opts.direction,
            rel_filter: opts.rel_filter.clone(),
            max_hops: opts.max_hops,
            max_nodes,
            max_bytes,
        })
    }

    fn into_options(self) -> BfsOptions {
        BfsOptions {
            direction: self.direction,
            rel_filter: self.rel_filter,
            max_hops: self.max_hops,
            max_nodes: self.max_nodes as usize,
            max_bytes: self
                .max_bytes
                .map(|b| usize::try_from(b).unwrap_or(usize::MAX)),
        }
    }
}

#[derive(Serialize, Deserialize)]
struct WireBatchNeighborOptions {
    direction: crate::types::GraphDirection,
    rel_filter: Option<Vec<u8>>,
    after_cursor: Option<Vec<u8>>,
    limit: u32,
    max_bytes: u64,
}

impl WireBatchNeighborOptions {
    fn from_options(opts: &BatchNeighborOptions) -> Result<Self, MembusError> {
        let limit = u32::try_from(opts.limit).map_err(|_| {
            MembusError::InvalidArgument("batch neighbor limit exceeds u32".to_owned())
        })?;
        let max_bytes = u64::try_from(opts.max_bytes).map_err(|_| {
            MembusError::InvalidArgument("batch neighbor max_bytes exceeds u64".to_owned())
        })?;
        Ok(Self {
            direction: opts.direction,
            rel_filter: opts.rel_filter.clone(),
            after_cursor: opts.after_cursor.clone(),
            limit,
            max_bytes,
        })
    }

    fn into_options(self) -> BatchNeighborOptions {
        BatchNeighborOptions {
            direction: self.direction,
            rel_filter: self.rel_filter,
            after_cursor: self.after_cursor,
            limit: self.limit as usize,
            max_bytes: usize::try_from(self.max_bytes).unwrap_or(usize::MAX),
        }
    }
}

fn validate_write_options(options: &WriteOptions, inner: &Request) -> Result<(), MembusError> {
    if let Some(key) = &options.idempotency_key {
        if key.is_empty() || key.len() > MAX_IDEMPOTENCY_KEY_BYTES {
            return Err(MembusError::InvalidArgument(format!(
                "idempotency_key length must be 1..={MAX_IDEMPOTENCY_KEY_BYTES} bytes"
            )));
        }
        if key.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err(MembusError::InvalidArgument(
                "idempotency_key must not contain ASCII control characters".to_owned(),
            ));
        }
    }
    match inner {
        Request::WithWriteOptions { .. } => Err(MembusError::Protocol(
            "nested WithWriteOptions frames are not permitted".to_owned(),
        )),
        Request::Put { .. }
        | Request::Remove { .. }
        | Request::PutIndexed { .. }
        | Request::RemoveIndexed { .. }
        | Request::CommitTx { .. }
        | Request::CommitIndexedTx { .. }
        | Request::CommitIndexedTxWithLeases { .. }
        | Request::CommitIndexedTxWithGuards { .. }
        | Request::AtomicKv { .. }
        | Request::AcquireLease { .. }
        | Request::AcquireLeaseRecoverable { .. }
        | Request::RenewLease { .. }
        | Request::ReleaseLease { .. } => Ok(()),
        _ => Err(MembusError::Protocol(
            "WithWriteOptions may wrap only write or lease-mutation requests".to_owned(),
        )),
    }
}
