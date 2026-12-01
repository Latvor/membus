use axum::routing::{delete, get, post, put};
use axum::Router;

use super::admin::{
    handle_admin_role_transition, handle_checkpoint, handle_health, handle_namespace_digest,
};
use super::blobs::{handle_blob_get, handle_blob_head, handle_blob_put};
use super::catalog::{
    handle_catalog_get, handle_catalog_get_version, handle_catalog_list, handle_catalog_register,
    handle_migration_abort, handle_migration_advance, handle_migration_begin,
    handle_migration_commit, handle_migration_contract, handle_migration_reverse_shadow,
    handle_migration_rollback,
};
use super::index_search::{
    handle_graph_bfs, handle_graph_neighbors, handle_graph_postings, handle_ordered_query,
    handle_search_delete_doc, handle_search_index_doc, handle_search_query,
    handle_search_revoke_prefix,
};
use super::kv::{
    handle_kv_delete, handle_kv_get, handle_kv_put, handle_scan_prefix, handle_scan_range,
};
use super::leases::{
    handle_lease_acquire, handle_lease_inspect, handle_lease_release, handle_lease_renew,
    handle_lease_validate,
};
use super::replication::{handle_replication_apply, handle_updates_scan};
use super::signals::handle_signals_sse;
use super::ws::handle_ws_upgrade;
use super::HttpState;
use super::{graph_chain, graph_select};

use super::transaction::handle_tx;

pub(super) fn health_routes() -> Router<HttpState> {
    Router::new().route("/v2/health", get(handle_health))
}

pub(super) fn renewal_routes() -> Router<HttpState> {
    Router::new().route("/v2/leases/renew", post(handle_lease_renew))
}

pub(super) fn data_routes() -> Router<HttpState> {
    Router::new()
        .route("/v2/checkpoint", post(handle_checkpoint))
        .route(
            "/v2/kv/{ns}/{*key}",
            get(handle_kv_get)
                .put(handle_kv_put)
                .delete(handle_kv_delete),
        )
        .route("/v2/tx", post(handle_tx))
        .route(
            "/v2/graph/capabilities",
            get(graph_select::handle_graph_capabilities),
        )
        .route("/v2/graph/select", post(graph_select::handle_graph_select))
        .route("/v2/graph/chain", post(graph_chain::handle_graph_chain))
        .route("/v2/scan/prefix", post(handle_scan_prefix))
        .route("/v2/scan/range", post(handle_scan_range))
        .route("/v2/index/ordered/query", post(handle_ordered_query))
        .route("/v2/index/graph/neighbors", post(handle_graph_neighbors))
        .route("/v2/index/graph/postings", post(handle_graph_postings))
        .route("/v2/index/graph/bfs", post(handle_graph_bfs))
        .route("/v2/blobs/{ns}", put(handle_blob_put))
        .route(
            "/v2/blobs/{ns}/{sha256}",
            get(handle_blob_get).head(handle_blob_head),
        )
        .route("/v2/leases/acquire", post(handle_lease_acquire))
        .route("/v2/leases/release", post(handle_lease_release))
        .route("/v2/leases/validate", post(handle_lease_validate))
        .route("/v2/leases/{ns}/{*resource}", get(handle_lease_inspect))
        .route(
            "/v2/catalog/collections",
            get(handle_catalog_list).post(handle_catalog_register),
        )
        .route("/v2/catalog/collections/{ns}", get(handle_catalog_get))
        .route(
            "/v2/catalog/collections/{ns}/versions/{ver}",
            get(handle_catalog_get_version),
        )
        .route(
            "/v2/catalog/collections/{ns}/migrations/begin",
            post(handle_migration_begin),
        )
        .route(
            "/v2/catalog/collections/{ns}/migrations/advance",
            post(handle_migration_advance),
        )
        .route(
            "/v2/catalog/collections/{ns}/migrations/reverse-shadow",
            post(handle_migration_reverse_shadow),
        )
        .route(
            "/v2/catalog/collections/{ns}/migrations/rollback",
            post(handle_migration_rollback),
        )
        .route(
            "/v2/catalog/collections/{ns}/migrations/contract",
            post(handle_migration_contract),
        )
        .route(
            "/v2/catalog/collections/{ns}/migrations/commit",
            post(handle_migration_commit),
        )
        .route(
            "/v2/catalog/collections/{ns}/migrations/abort",
            post(handle_migration_abort),
        )
        .route("/v2/namespaces/{ns}/digest", post(handle_namespace_digest))
        .route("/v2/admin/role", post(handle_admin_role_transition))
        .route("/v2/replication/apply", post(handle_replication_apply))
        .route("/v2/updates", get(handle_updates_scan))
        .route("/v2/search/documents", post(handle_search_index_doc))
        .route(
            "/v2/search/documents/{ns}/{*doc_id}",
            delete(handle_search_delete_doc),
        )
        .route(
            "/v2/search/revoke-prefix",
            post(handle_search_revoke_prefix),
        )
        .route("/v2/search/query", post(handle_search_query))
        .route("/v2/signals/{ns}/stream", get(handle_signals_sse))
        .route("/v2/ws", get(handle_ws_upgrade))
}
