//! Register new integration test files here. Each module keeps its own helpers and test names.

#[cfg(feature = "server")]
mod a2s_gateway;
#[cfg(feature = "server")]
mod ab_cutover_qualification;
#[cfg(feature = "server")]
mod ab_deployment;
#[cfg(feature = "server")]
mod ab_router;
#[cfg(feature = "server")]
mod anchor_http;
#[cfg(feature = "server")]
mod anchor_selectors;
#[cfg(feature = "server")]
mod anchor_store;
#[cfg(feature = "server")]
mod anchor_store_flush_retry;
#[cfg(feature = "server")]
mod auth_leases_catalog;
#[cfg(feature = "server")]
mod backup_restore;
#[cfg(feature = "server")]
mod batch_neighbors;
#[cfg(feature = "server")]
mod campaign_writes;
#[cfg(feature = "server")]
mod catalog_parity_state_digest;
#[cfg(feature = "server")]
mod catalog_rollback_archive;
#[cfg(feature = "server")]
mod cli_diag;
#[cfg(feature = "server")]
mod cli_diag_live_guard;
#[cfg(feature = "client")]
mod client_features;
#[cfg(feature = "server")]
mod coord_queue_observation;
#[cfg(feature = "server")]
mod crash_and_checkpoint;
#[cfg(feature = "server")]
mod facade_r3_hardening;
#[cfg(feature = "server")]
mod facade_r4_hardening;
#[cfg(feature = "server")]
mod graph_compact_projection;
#[cfg(feature = "server")]
mod http_request_fields;
#[cfg(feature = "server")]
mod http_ws_tls;
#[cfg(feature = "server")]
mod index_and_graph;
#[cfg(feature = "server")]
mod key_directory;
#[cfg(feature = "server")]
mod lease_guarded_tx;
#[cfg(feature = "server")]
mod mailbox_stream_qualification;
#[cfg(feature = "server")]
mod medium_w1_hardening;
#[cfg(feature = "server")]
mod medium_w2_hardening;
mod membus_cli;
#[cfg(feature = "server")]
mod mesh_publisher_wakeup;
#[cfg(feature = "server")]
mod mesh_zenoh;
#[cfg(feature = "server")]
mod namespaces_http;
#[cfg(feature = "server")]
mod ordered_index_version_guard;
#[cfg(feature = "server")]
mod page_progress;
mod read_cut;
#[cfg(feature = "server")]
mod reclamation_cold_rows;
#[cfg(feature = "server")]
mod replication_hlc_observe_before_commit;
#[cfg(feature = "server")]
mod replication_overlay_backup_hardening;
#[cfg(feature = "server")]
mod restore_incarnation;
#[cfg(feature = "server")]
mod review_hardening;
#[cfg(feature = "server")]
mod routing_affinity;
#[cfg(feature = "server")]
mod scan_snapshot_pin;
#[cfg(feature = "server")]
mod search_backup_point_in_time;
#[cfg(feature = "server")]
mod search_tantivy;
#[cfg(feature = "server")]
mod selected_writes;
#[cfg(feature = "server")]
mod serve_graph_owner_factoring;
#[cfg(feature = "server")]
mod signals_delivery;
#[cfg(feature = "server")]
mod storage_codec;
#[cfg(feature = "server")]
mod storage_core;
#[cfg(feature = "server")]
mod tenant_dynamic_auth;
#[cfg(feature = "server")]
mod tiering_cold;
#[cfg(feature = "server")]
mod tiering_multi_drive;
#[cfg(feature = "server")]
mod transport_and_wire_hardening;
#[cfg(feature = "server")]
mod transport_multiplex;
#[cfg(feature = "server")]
mod tx_graph_backup_cli_hardening;
#[cfg(feature = "server")]
mod windows_resident_stop;
