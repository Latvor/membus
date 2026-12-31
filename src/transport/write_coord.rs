use std::sync::Arc;

use crate::search::SearchEngine;
use crate::storage::StorageEngine;
use crate::types::{
    Ack, CommitResult, ExpectedVersion, IdempotencyContext, IndexMutations, IndexedMutation,
    LeaseGuard, MembusError, MutationOp, OrderedIndexVersionGuard, ReplicatedApplyResult,
    ReplicatedDelta, SearchDocument, SearchLogOp, SearchSyncStatus, VersionGuard,
};

pub use crate::types::CoordinatedCommit;

pub(crate) fn lookup_commit_ts_ms(storage: &dyn StorageEngine, seq: u64) -> Option<u64> {
    storage.commit_timestamp(seq)
}

/// Result of applying a replicated delta paired with echo-loop and secondary search status.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoordinatedReplicatedApply {
    pub result: ReplicatedApplyResult,
    pub echo_rejected: bool,
    pub search_sync: SearchSyncStatus,
}

/// Parameters for a coordinated KV put with optional secondary index, search, and idempotency metadata.
pub(crate) struct CoordinatedPutArgs<'a> {
    pub namespace: &'a str,
    pub key: &'a [u8],
    pub value: &'a [u8],
    pub ack: Ack,
    pub expected: ExpectedVersion,
    pub indexes: Option<&'a IndexMutations>,
    pub search_op: Option<SearchLogOp>,
    pub idempotency: Option<&'a IdempotencyContext>,
    pub lease_guard: Option<&'a LeaseGuard>,
}

/// Parameters for a coordinated KV removal with optional secondary search and idempotency metadata.
pub(crate) struct CoordinatedRemoveArgs<'a> {
    pub namespace: &'a str,
    pub key: &'a [u8],
    pub ack: Ack,
    pub expected: ExpectedVersion,
    pub search_op: Option<SearchLogOp>,
    pub idempotency: Option<&'a IdempotencyContext>,
    pub lease_guard: Option<&'a LeaseGuard>,
}

pub(crate) fn coordinated_put_indexed(
    storage: &Arc<dyn StorageEngine>,
    search: Option<&Arc<SearchEngine>>,
    args: CoordinatedPutArgs<'_>,
) -> Result<CoordinatedCommit, MembusError> {
    let (commit, replayed) = storage.put_indexed_idempotent_with_lease(
        args.namespace,
        args.key,
        args.value,
        args.ack,
        args.expected,
        args.indexes,
        args.search_op.as_ref(),
        args.idempotency,
        args.lease_guard,
    )?;
    Ok(project_search(
        search,
        commit,
        replayed,
        args.idempotency.is_some(),
        args.search_op.into_iter(),
    ))
}

pub(crate) fn coordinated_remove_indexed(
    storage: &Arc<dyn StorageEngine>,
    search: Option<&Arc<SearchEngine>>,
    args: CoordinatedRemoveArgs<'_>,
) -> Result<CoordinatedCommit, MembusError> {
    let (commit, replayed) = storage.remove_indexed_idempotent_with_lease(
        args.namespace,
        args.key,
        args.ack,
        args.expected,
        args.search_op.as_ref(),
        args.idempotency,
        args.lease_guard,
    )?;
    let op = if search.is_some() {
        MutationOp::Remove.search_projection(args.namespace, args.key, args.search_op)
    } else {
        args.search_op
    };
    Ok(project_search(
        search,
        commit,
        replayed,
        args.idempotency.is_some(),
        op.into_iter(),
    ))
}

pub(crate) fn coordinated_commit_indexed_tx(
    storage: &Arc<dyn StorageEngine>,
    search: Option<&Arc<SearchEngine>>,
    guards: &[VersionGuard],
    mutations: Vec<IndexedMutation>,
    ack: Ack,
) -> Result<CoordinatedCommit, MembusError> {
    coordinated_commit_indexed_tx_idempotent(storage, search, guards, mutations, ack, None)
}

pub(crate) fn coordinated_commit_indexed_tx_idempotent(
    storage: &Arc<dyn StorageEngine>,
    search: Option<&Arc<SearchEngine>>,
    guards: &[VersionGuard],
    mutations: Vec<IndexedMutation>,
    ack: Ack,
    idempotency: Option<&IdempotencyContext>,
) -> Result<CoordinatedCommit, MembusError> {
    coordinated_commit_indexed_tx_idempotent_with_leases(
        storage,
        search,
        guards,
        &[],
        mutations,
        ack,
        idempotency,
    )
}

pub(crate) fn coordinated_commit_indexed_tx_idempotent_with_leases(
    storage: &Arc<dyn StorageEngine>,
    search: Option<&Arc<SearchEngine>>,
    guards: &[VersionGuard],
    lease_guards: &[LeaseGuard],
    mutations: Vec<IndexedMutation>,
    ack: Ack,
    idempotency: Option<&IdempotencyContext>,
) -> Result<CoordinatedCommit, MembusError> {
    coordinated_commit_indexed_tx_idempotent_with_guards(
        storage,
        search,
        guards,
        lease_guards,
        &[],
        mutations,
        ack,
        idempotency,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn coordinated_commit_indexed_tx_idempotent_with_guards(
    storage: &Arc<dyn StorageEngine>,
    search: Option<&Arc<SearchEngine>>,
    guards: &[VersionGuard],
    lease_guards: &[LeaseGuard],
    ordered_index_guards: &[OrderedIndexVersionGuard],
    mutations: Vec<IndexedMutation>,
    ack: Ack,
    idempotency: Option<&IdempotencyContext>,
) -> Result<CoordinatedCommit, MembusError> {
    let (commit, replayed) = storage.commit_indexed_tx_idempotent_with_guards(
        guards,
        lease_guards,
        ordered_index_guards,
        &mutations,
        ack,
        idempotency,
    )?;
    Ok(project_tx_search(
        search,
        commit,
        replayed,
        idempotency.is_some(),
        mutations,
    ))
}

pub(crate) fn project_tx_search(
    search: Option<&Arc<SearchEngine>>,
    commit: CommitResult,
    replayed: bool,
    idempotent: bool,
    mutations: Vec<IndexedMutation>,
) -> CoordinatedCommit {
    let ops = mutations.into_iter().filter_map(|item| {
        // Without a search engine only an explicit request can be deferred.
        if search.is_none() {
            return item.search_op;
        }
        let m = item.mutation;
        m.op.search_projection(&m.namespace, &m.key, item.search_op)
    });
    project_search(search, commit, replayed, idempotent, ops)
}

fn project_search(
    search: Option<&Arc<SearchEngine>>,
    commit: CommitResult,
    replayed: bool,
    idempotent: bool,
    mut ops: impl Iterator<Item = SearchLogOp>,
) -> CoordinatedCommit {
    let first_op = ops.next();
    let (search_sync, search_committed_seq) = match (search, first_op) {
        (_, None) => (SearchSyncStatus::Synced, None),
        (None, Some(_)) => (SearchSyncStatus::Deferred, None),
        (Some(engine), Some(first)) => {
            let mut ingested = !replayed;
            if !replayed {
                for (idx, op) in std::iter::once(first).chain(ops).enumerate() {
                    ingested &= ingest_or_defer(engine, commit.seq, idx as u32, commit.epoch, op)
                        == SearchSyncStatus::Synced;
                }
            }
            engine.projection_receipt(commit.seq, commit.epoch, ingested, idempotent)
        }
    };
    CoordinatedCommit {
        commit,
        search_sync,
        search_committed_seq,
        idempotent_replay: replayed,
    }
}

/// Apply one replicated delta with echo-loop detection and post-commit secondary search sync.
pub(crate) fn coordinated_apply_replicated_delta(
    storage: &Arc<dyn StorageEngine>,
    search: Option<&Arc<SearchEngine>>,
    local_node_id: &str,
    route_origin: Option<&str>,
    delta: &ReplicatedDelta,
    ack: Ack,
) -> Result<CoordinatedReplicatedApply, MembusError> {
    crate::storage::mesh_replication::validate_replication_node_id(local_node_id, "local_node_id")?;
    crate::storage::mesh_replication::validate_replication_node_id(
        &delta.stamp.origin_node_id,
        "origin_node_id",
    )?;
    if storage.is_local_origin_stamp(local_node_id, &delta.stamp)
        || route_origin.is_some_and(|origin| is_local_route_origin(origin, local_node_id))
    {
        return Ok(CoordinatedReplicatedApply {
            result: ReplicatedApplyResult {
                applied: false,
                local_seq: None,
                outcome: Some(crate::types::ApplyOutcome::Echo),
            },
            echo_rejected: true,
            search_sync: SearchSyncStatus::Synced,
        });
    }

    let result = storage.apply_replicated_delta(local_node_id, delta, ack)?;
    let search_sync = match (search, result.local_seq) {
        (Some(engine), Some(local_seq)) if result.applied => {
            match delta
                .op
                .search_projection(&delta.namespace, &delta.key, delta.search_op.clone())
            {
                Some(op) => ingest_or_defer(engine, local_seq, 0, storage.epoch(), op),
                None => SearchSyncStatus::Synced,
            }
        }
        _ => SearchSyncStatus::Synced,
    };
    Ok(CoordinatedReplicatedApply {
        result,
        echo_rejected: false,
        search_sync,
    })
}

pub(crate) fn is_local_route_origin(route_origin: &str, local_node_id: &str) -> bool {
    let trimmed = route_origin.trim();
    if trimmed == local_node_id {
        return true;
    }
    if trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("router:") {
        return trimmed[7..].trim() == local_node_id;
    }
    false
}

pub(crate) fn coordinated_index_document(
    search: &Arc<SearchEngine>,
    doc: SearchDocument,
    ack: Ack,
) -> Result<CoordinatedCommit, MembusError> {
    let (commit, search_sync) = search.index_document_coordinated(doc, ack)?;
    Ok(CoordinatedCommit {
        commit,
        search_sync,
        search_committed_seq: Some(search.committed_seq()),
        idempotent_replay: false,
    })
}

pub(crate) fn coordinated_delete_search_document(
    search: &Arc<SearchEngine>,
    namespace: &str,
    doc_id: &str,
    ack: Ack,
) -> Result<CoordinatedCommit, MembusError> {
    let (commit, search_sync) = search.delete_document_coordinated(namespace, doc_id, ack)?;
    Ok(CoordinatedCommit {
        commit,
        search_sync,
        search_committed_seq: Some(search.committed_seq()),
        idempotent_replay: false,
    })
}

pub(crate) fn coordinated_revoke_search_prefix(
    search: &Arc<SearchEngine>,
    namespace: &str,
    prefix: &str,
    ack: Ack,
) -> Result<CoordinatedCommit, MembusError> {
    let (commit, search_sync) = search.revoke_search_prefix_coordinated(namespace, prefix, ack)?;
    Ok(CoordinatedCommit {
        commit,
        search_sync,
        search_committed_seq: Some(search.committed_seq()),
        idempotent_replay: false,
    })
}

fn ingest_or_defer(
    engine: &SearchEngine,
    seq: u64,
    op_idx: u32,
    epoch: u64,
    op: SearchLogOp,
) -> SearchSyncStatus {
    match engine.ingest_committed_op(seq, op_idx, epoch, op) {
        Ok(()) => SearchSyncStatus::Synced,
        Err(err) => {
            engine.record_deferred_ingest(seq, &err);
            SearchSyncStatus::Deferred
        }
    }
}
