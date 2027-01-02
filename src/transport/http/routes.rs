use std::sync::Arc;

use axum::handler::Handler;
use axum::middleware::from_fn;
use axum::routing::{delete, get, post, put};
use axum::Router;

use crate::types::SearchQuery;

use super::admin::{
    handle_admin_auth, handle_admin_maintenance, handle_admin_role_transition, handle_checkpoint,
    handle_cold_checkpoint, handle_health, handle_namespace_digest, AdminAuthReq,
    AdminMaintenanceReq, AdminRoleTransitionReq, CheckpointReq, ColdCheckpointReq,
    HttpNamespaceDigestReq,
};
use super::blobs::{
    handle_blob_get, handle_blob_head, handle_blob_list, handle_blob_place, handle_blob_put,
    handle_replicated_blob_put,
};
use super::catalog::{
    handle_catalog_declare_indexes, handle_catalog_get, handle_catalog_get_version,
    handle_catalog_list, handle_catalog_register, handle_migration_abort,
    handle_migration_advance, handle_migration_begin, handle_migration_commit,
    handle_migration_contract, handle_migration_reverse_shadow, handle_migration_rollback,
    handle_namespaces_list, AbortMigrationReq, AdvanceMigrationReq, BeginMigrationReq,
    CommitMigrationReq, ContractMigrationReq, DeclareIndexesReq, RegisterCollectionReq,
    ReverseShadowReq, RollbackMigrationReq,
};
use super::graph_write::{GRAPH_OWNERS_ROUTE, GRAPH_OWNER_ROUTE};
use super::index_search::{
    handle_graph_bfs, handle_graph_neighbors, handle_graph_postings, handle_ordered_query,
    handle_search_delete_doc, handle_search_index_doc, handle_search_query,
    handle_search_revoke_prefix, HttpBfsReq, HttpGraphPostingsReq, HttpNeighborsReq,
    HttpOrderedQueryReq, IndexDocReq, RevokePrefixReq,
};
use super::kv::{
    handle_kv_delete, handle_kv_get, handle_kv_put, handle_scan_prefix, handle_scan_range,
    HttpKvDeleteReq, HttpKvPutReq, HttpScanPrefixReq, HttpScanRangeReq,
};
use super::leases::{
    handle_lease_acquire, handle_lease_inspect, handle_lease_release, handle_lease_renew,
    handle_lease_validate, LeaseAcquireReq, LeaseRenewReq, LeaseTokenReq,
};
use super::replication::{
    handle_replication_apply, handle_replication_catalog_export,
    handle_replication_catalog_install, handle_replication_leases_apply,
    handle_replication_leases_snapshot, handle_replication_search_ops, handle_updates_scan,
    HttpReplicatedLeasesReq, HttpReplicationApplyReq,
};
use super::request_fields::{observe, observe_query};
use super::signals::{handle_signals_sse, SseQuery};
use super::ws::handle_ws_upgrade;
use super::HttpState;
use super::{anchor, graph_batch, graph_chain, graph_select, record_patch};

use super::transaction::{handle_tx, HttpTxReq};

/// Observe unknown top-level JSON fields and reject them when strict mode is enabled.
/// graph/select, graph/chain, record/patch and anchor/* (outer and nested request types)
/// already reject unknown fields via `deny_unknown_fields`.
macro_rules! observed {
    ($handler:expr, $req:ty) => {
        $handler.layer(from_fn(observe::<$req, false, false>))
    };
}

/// Reject unknown top-level JSON fields on read-only JSON routes by default unless the server is
/// non-strict and the caller sends `X-Membus-Strict-Fields: false` (or `0`).
macro_rules! read_observed {
    ($handler:expr, $req:ty) => {
        $handler.layer(from_fn(observe::<$req, true, false>))
    };
}

/// Reject unknown top-level JSON fields on write routes by default unless the server is non-strict
/// and the caller sends `X-Membus-Strict-Fields: false` (or `0`).
macro_rules! write_observed {
    ($handler:expr, $req:ty) => {
        $handler.layer(from_fn(observe::<$req, true, true>))
    };
}

/// Observe unknown URL query parameters on GET/SSE routes and reject them when strict mode is active.
macro_rules! observed_query {
    ($handler:expr, $req:ty) => {
        $handler.layer(from_fn(observe_query::<$req, false>))
    };
}

pub(super) fn health_routes() -> Router<Arc<HttpState>> {
    Router::new()
        .route("/v2/health", get(handle_health))
        .route("/metrics", get(super::metrics::handle_metrics))
}

pub(super) fn renewal_routes() -> Router<Arc<HttpState>> {
    Router::new().route(
        "/v2/leases/renew",
        post(observed!(handle_lease_renew, LeaseRenewReq)),
    )
}

pub(super) fn control_routes() -> Router<Arc<HttpState>> {
    Router::new().route(
        "/v2/admin/role",
        post(observed!(
            handle_admin_role_transition,
            AdminRoleTransitionReq
        )),
    )
}

pub(super) fn data_routes() -> Router<Arc<HttpState>> {
    Router::new()
        .route(
            "/v2/checkpoint",
            post(observed!(handle_checkpoint, CheckpointReq)),
        )
        .route(
            "/v2/checkpoint/cold",
            post(observed!(handle_cold_checkpoint, ColdCheckpointReq)),
        )
        .route(
            "/v2/kv/{ns}/{*key}",
            get(handle_kv_get)
                .post(super::atomic_kv::handle_atomic_kv)
                .put(write_observed!(handle_kv_put, HttpKvPutReq))
                .delete(write_observed!(handle_kv_delete, HttpKvDeleteReq)),
        )
        .route("/v2/tx", post(write_observed!(handle_tx, HttpTxReq)))
        .route(
            GRAPH_OWNER_ROUTE,
            put(write_observed!(handle_kv_put, HttpKvPutReq)),
        )
        .route(
            GRAPH_OWNERS_ROUTE,
            post(write_observed!(handle_tx, HttpTxReq)),
        )
        .route("/v2/record/patch", post(record_patch::handle_record_patch))
        .route("/v2/anchor/revision", post(anchor::handle_revision))
        .route("/v2/anchor/manifest", post(anchor::handle_manifest))
        .route("/v2/anchor/select", post(anchor::handle_select))
        .route("/v2/anchor/resolve", post(anchor::handle_resolve))
        .route("/v2/anchor/selectors", post(anchor::handle_selectors))
        .route(
            "/v2/graph/capabilities",
            get(graph_select::handle_graph_capabilities),
        )
        .route("/v2/graph/select", post(graph_select::handle_graph_select))
        .route("/v2/graph/chain", post(graph_chain::handle_graph_chain))
        .route(
            "/v2/scan/prefix",
            post(read_observed!(handle_scan_prefix, HttpScanPrefixReq)),
        )
        .route(
            "/v2/scan/range",
            post(read_observed!(handle_scan_range, HttpScanRangeReq)),
        )
        .route(
            "/v2/index/ordered/query",
            post(read_observed!(handle_ordered_query, HttpOrderedQueryReq)),
        )
        .route(
            "/v2/index/graph/neighbors",
            post(read_observed!(handle_graph_neighbors, HttpNeighborsReq)),
        )
        .route(
            "/v2/index/graph/postings",
            post(read_observed!(handle_graph_postings, HttpGraphPostingsReq)),
        )
        .route(
            "/v2/index/graph/batch-neighbors",
            post(graph_batch::handle_batch_neighbors),
        )
        .route(
            "/v2/index/graph/bfs",
            post(read_observed!(handle_graph_bfs, HttpBfsReq)),
        )
        .route("/v2/blobs/{ns}", put(handle_blob_put).get(handle_blob_list))
        .route(
            "/v2/blobs/{ns}/{sha256}",
            get(handle_blob_get).head(handle_blob_head),
        )
        .route(
            "/v2/blobs/{ns}/{sha256}/place-cold",
            post(handle_blob_place),
        )
        .route(
            "/v2/leases/acquire",
            post(observed!(handle_lease_acquire, LeaseAcquireReq)),
        )
        .route(
            "/v2/leases/release",
            post(observed!(handle_lease_release, LeaseTokenReq)),
        )
        .route(
            "/v2/leases/validate",
            post(observed!(handle_lease_validate, LeaseTokenReq)),
        )
        .route("/v2/leases/{ns}/{*resource}", get(handle_lease_inspect))
        .route(
            "/v2/catalog/collections",
            get(handle_catalog_list)
                .post(observed!(handle_catalog_register, RegisterCollectionReq)),
        )
        .route("/v2/namespaces", get(handle_namespaces_list))
        .route("/v2/catalog/collections/{ns}", get(handle_catalog_get))
        .route(
            "/v2/catalog/collections/{ns}/indexes",
            post(observed!(handle_catalog_declare_indexes, DeclareIndexesReq)),
        )
        .route(
            "/v2/catalog/collections/{ns}/versions/{ver}",
            get(handle_catalog_get_version),
        )
        .route(
            "/v2/catalog/collections/{ns}/migrations/begin",
            post(observed!(handle_migration_begin, BeginMigrationReq)),
        )
        .route(
            "/v2/catalog/collections/{ns}/migrations/advance",
            post(observed!(handle_migration_advance, AdvanceMigrationReq)),
        )
        .route(
            "/v2/catalog/collections/{ns}/migrations/reverse-shadow",
            post(observed!(handle_migration_reverse_shadow, ReverseShadowReq)),
        )
        .route(
            "/v2/catalog/collections/{ns}/migrations/rollback",
            post(observed!(handle_migration_rollback, RollbackMigrationReq)),
        )
        .route(
            "/v2/catalog/collections/{ns}/migrations/contract",
            post(observed!(handle_migration_contract, ContractMigrationReq)),
        )
        .route(
            "/v2/catalog/collections/{ns}/migrations/commit",
            post(observed!(handle_migration_commit, CommitMigrationReq)),
        )
        .route(
            "/v2/catalog/collections/{ns}/migrations/abort",
            post(observed!(handle_migration_abort, AbortMigrationReq)),
        )
        .route(
            "/v2/namespaces/{ns}/digest",
            post(observed!(handle_namespace_digest, HttpNamespaceDigestReq)),
        )
        .route(
            "/v2/admin/auth",
            post(observed!(handle_admin_auth, AdminAuthReq)),
        )
        .route(
            "/v2/admin/maintenance",
            post(observed!(handle_admin_maintenance, AdminMaintenanceReq)),
        )
        .route(
            "/v2/replication/apply",
            post(observed!(handle_replication_apply, HttpReplicationApplyReq)),
        )
        .route(
            "/v2/replication/blobs/{ns}",
            put(handle_replicated_blob_put),
        )
        .route(
            "/v2/replication/leases",
            get(handle_replication_leases_snapshot).post(observed!(
                handle_replication_leases_apply,
                HttpReplicatedLeasesReq
            )),
        )
        .route(
            "/v2/replication/catalog/{ns}",
            get(handle_replication_catalog_export).put(handle_replication_catalog_install),
        )
        .route(
            "/v2/replication/search_ops",
            post(handle_replication_search_ops),
        )
        .route("/v2/updates", get(handle_updates_scan))
        .route(
            "/v2/search/documents",
            post(observed!(handle_search_index_doc, IndexDocReq)),
        )
        .route(
            "/v2/search/documents/{ns}/{*doc_id}",
            delete(handle_search_delete_doc),
        )
        .route(
            "/v2/search/revoke-prefix",
            post(observed!(handle_search_revoke_prefix, RevokePrefixReq)),
        )
        .route(
            "/v2/search/query",
            post(read_observed!(handle_search_query, SearchQuery)),
        )
        .route(
            "/v2/signals/{ns}/stream",
            get(observed_query!(handle_signals_sse, SseQuery)),
        )
        .route("/v2/ws", get(handle_ws_upgrade))
}

#[cfg(test)]
mod tests {
    use super::super::request_fields::{struct_fields, unknown_top_level_fields, RequestFields};
    use super::*;

    /// Type name, the observer's field predicate and the introspected field list.
    type Observed = (
        &'static str,
        fn(&str) -> bool,
        Option<&'static [&'static str]>,
    );

    /// Every request type `observed!` attaches above.
    fn observed() -> Vec<Observed> {
        macro_rules! row {
            ($ty:ty) => {
                (
                    stringify!($ty),
                    <$ty as RequestFields>::is_known as fn(&str) -> bool,
                    struct_fields::<$ty>(),
                )
            };
        }
        vec![
            row!(AbortMigrationReq),
            row!(AdminAuthReq),
            row!(AdminMaintenanceReq),
            row!(AdminRoleTransitionReq),
            row!(AdvanceMigrationReq),
            row!(BeginMigrationReq),
            row!(CheckpointReq),
            row!(ColdCheckpointReq),
            row!(CommitMigrationReq),
            row!(ContractMigrationReq),
            row!(DeclareIndexesReq),
            row!(HttpBfsReq),
            row!(HttpGraphPostingsReq),
            row!(HttpKvDeleteReq),
            row!(HttpKvPutReq),
            row!(HttpNamespaceDigestReq),
            row!(HttpNeighborsReq),
            row!(HttpOrderedQueryReq),
            row!(HttpReplicatedLeasesReq),
            row!(HttpReplicationApplyReq),
            row!(HttpScanPrefixReq),
            row!(HttpScanRangeReq),
            row!(HttpTxReq),
            row!(IndexDocReq),
            row!(LeaseAcquireReq),
            row!(LeaseRenewReq),
            row!(LeaseTokenReq),
            row!(RegisterCollectionReq),
            row!(ReverseShadowReq),
            row!(RevokePrefixReq),
            row!(RollbackMigrationReq),
            row!(SearchQuery),
            row!(SseQuery),
        ]
    }

    #[test]
    fn every_observed_request_type_has_a_declared_field_list() {
        let mut unobserved = Vec::new();
        for (name, is_known, fields) in observed() {
            if name == "HttpGraphPostingsReq" {
                // Flattened: introspection is expected to fail; the override must still work.
                assert!(fields.is_none());
                assert!(is_known("max_bytes") && is_known("node_id_b64") && is_known("index_id"));
                assert!(!is_known("max_byte"));
                continue;
            }
            match fields {
                Some(fields) if !fields.is_empty() => {
                    for field in fields {
                        assert_eq!(
                            is_known(field),
                            !(name == "HttpScanPrefixReq" && *field == "cursor"),
                            "{name} {field}"
                        );
                    }
                    assert!(!is_known("__membus_probe_unknown__"), "{name}");
                }
                _ => unobserved.push(name),
            }
        }
        assert_eq!(
            unobserved,
            Vec::<&str>::new(),
            "request types without field lists"
        );
    }

    #[test]
    fn kv_put_and_scan_prefix_report_unsupported_fields() {
        assert!(HttpKvPutReq::is_known("expected"));
        let unknown = unknown_top_level_fields(
            br#"{"value_utf8":"v","expected_version":{"Version":1},"visibility":"Public"}"#,
            HttpKvPutReq::is_known,
            usize::MAX,
        );
        assert_eq!(unknown, ["expected_version", "visibility"]);
        let unknown = unknown_top_level_fields(
            br#"{"namespace":"ns","prefix":"a/","cursor":"YQ==","limit":10,"at_seq":1}"#,
            HttpScanPrefixReq::is_known,
            usize::MAX,
        );
        assert_eq!(unknown, ["prefix", "cursor"]);
    }
}
