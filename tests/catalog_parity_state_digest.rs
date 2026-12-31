//! Tests for catalog_state_sha256 parity comparison and discover_namespaces error propagation.

use std::sync::Arc;
use std::time::Duration;

use membus::catalog::CollectionCatalog;
use membus::router::{RouterConfig, RouterRuntime, SlotEndpointConfig, SlotId, UpstreamClient};
use membus::storage::compute_namespace_parity_digest;
use membus::{
    Ack, CollectionDescriptor, CompatibilityMode, Endpoint, ExpectedVersion, MembusServer,
    MigrationState, NamespaceParityDigest, NoopPublisher, ParityDigestMode, RetentionPolicy,
    RocksDbStorage, ServerConfig, SignalBroker, SignalConfig, SignalRing, SlotRole, StorageConfig,
    StorageEngine, StoreProfile,
};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

fn sample_descriptor(ns: &str, version: u32, schema_bytes: &[u8]) -> CollectionDescriptor {
    CollectionDescriptor {
        namespace: ns.to_owned(),
        store_profile: StoreProfile::Kv,
        schema_version: version,
        schema_sha256: Sha256::digest(schema_bytes).into(),
        schema_bytes: schema_bytes.to_vec(),
        declared_indexes: Vec::new(),
        retention_policy: RetentionPolicy::default(),
        migration_state: MigrationState::Active,
        compatible_versions: vec![version],
        compatibility_mode: CompatibilityMode::Strict,
    }
}

#[test]
fn catalog_state_sha256_detects_open_migration_with_unchanged_schema_version() {
    let dir_a = TempDir::new().unwrap();
    let dir_b = TempDir::new().unwrap();
    let st_a = Arc::new(
        RocksDbStorage::open(
            dir_a.path(),
            StorageConfig::default(),
            Arc::new(NoopPublisher),
        )
        .unwrap(),
    );
    let st_b = Arc::new(
        RocksDbStorage::open(
            dir_b.path(),
            StorageConfig::default(),
            Arc::new(NoopPublisher),
        )
        .unwrap(),
    );
    let cat_a = CollectionCatalog::new(Arc::clone(&st_a) as Arc<dyn StorageEngine>);
    let cat_b = CollectionCatalog::new(Arc::clone(&st_b) as Arc<dyn StorageEngine>);

    let v1 = sample_descriptor("orders", 1, b"schema-v1");
    cat_a.register_collection(None, v1.clone()).unwrap();
    cat_b.register_collection(None, v1).unwrap();

    let d_a0 = compute_namespace_parity_digest(
        st_a.as_ref(),
        &cat_a,
        "a",
        "orders",
        b"",
        ParityDigestMode::Full,
    )
    .unwrap();
    let d_b0 = compute_namespace_parity_digest(
        st_b.as_ref(),
        &cat_b,
        "b",
        "orders",
        b"",
        ParityDigestMode::Full,
    )
    .unwrap();
    assert!(d_a0.catalog_state_sha256.is_some());
    assert_eq!(d_a0.catalog_state_sha256, d_b0.catalog_state_sha256);

    // Begin migration on slot A only: schema_version stays 1 on both slots, but migration state diverges!
    let v2_bytes = b"schema-v2".to_vec();
    let v2_sha: [u8; 32] = Sha256::digest(&v2_bytes).into();
    cat_a
        .begin_migration("orders", 1, 2, v2_sha, v2_bytes)
        .unwrap();

    let d_a1 = compute_namespace_parity_digest(
        st_a.as_ref(),
        &cat_a,
        "a",
        "orders",
        b"",
        ParityDigestMode::Full,
    )
    .unwrap();
    let d_b1 = compute_namespace_parity_digest(
        st_b.as_ref(),
        &cat_b,
        "b",
        "orders",
        b"",
        ParityDigestMode::Full,
    )
    .unwrap();
    assert_eq!(d_a1.catalog_schema_version, d_b1.catalog_schema_version);
    assert_ne!(
        d_a1.catalog_state_sha256, d_b1.catalog_state_sha256,
        "open migration must change catalog_state_sha256 even when schema_version is unchanged"
    );
}

#[test]
fn legacy_peer_digest_without_catalog_state_still_deserializes() {
    let raw = serde_json::json!({
        "node_id": "legacy",
        "epoch": 1,
        "latest_seq": 5,
        "log_horizon_seq": 0,
        "entry_count": 2,
        "xor_digest_hex": "00",
        "catalog_schema_version": 1
    });
    let dig: NamespaceParityDigest = serde_json::from_value(raw).unwrap();
    assert_eq!(dig.catalog_schema_version, Some(1));
    assert_eq!(dig.catalog_state_sha256, None);
}

#[tokio::test]
async fn router_verify_parity_detects_catalog_migration_divergence_and_propagates_discovery_error()
{
    let dir_a = TempDir::new().unwrap();
    let dir_b = TempDir::new().unwrap();

    async fn start_slot(
        dir: &std::path::Path,
        role: SlotRole,
    ) -> (
        Arc<RocksDbStorage>,
        membus::ServerHandle,
        std::net::SocketAddr,
    ) {
        let sig_cfg = SignalConfig::default();
        let ring = Arc::new(SignalRing::new(sig_cfg));
        let storage = Arc::new(
            RocksDbStorage::open(
                dir,
                StorageConfig::default(),
                Arc::clone(&ring) as Arc<dyn membus::SignalPublisher>,
            )
            .unwrap(),
        );
        let broker = Arc::new(SignalBroker::new(
            Arc::clone(&storage) as Arc<dyn StorageEngine>,
            ring,
            sig_cfg,
        ));
        let cfg = ServerConfig {
            initial_slot_role: role,
            ..ServerConfig::default()
        };
        let handle = MembusServer::new(Arc::clone(&storage) as Arc<dyn StorageEngine>, broker, cfg)
            .bind_http("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let Endpoint::Http(addr) = *handle.endpoint() else {
            panic!()
        };
        (storage, handle, addr)
    }

    let (st_a, h_a, addr_a) = start_slot(dir_a.path(), SlotRole::Active).await;
    let (st_b, h_b, addr_b) = start_slot(dir_b.path(), SlotRole::Shadow).await;

    let cat_a = CollectionCatalog::new(Arc::clone(&st_a) as Arc<dyn StorageEngine>);
    let cat_b = CollectionCatalog::new(Arc::clone(&st_b) as Arc<dyn StorageEngine>);
    let v1 = sample_descriptor("orders", 1, b"schema-v1");
    cat_a.register_collection(None, v1.clone()).unwrap();
    cat_b.register_collection(None, v1).unwrap();
    st_a.put("orders", b"k1", b"v1", Ack::Flush, ExpectedVersion::Any)
        .unwrap();
    st_b.put("orders", b"k1", b"v1", Ack::Flush, ExpectedVersion::Any)
        .unwrap();

    let cfg = RouterConfig {
        slot_a: SlotEndpointConfig::new(format!("http://{addr_a}")),
        slot_b: SlotEndpointConfig::new(format!("http://{addr_b}")),
        initial_primary: SlotId::SlotA,
        primary_timeout_ms: 2000,
        ..RouterConfig::default()
    };
    let slot_a =
        Arc::new(UpstreamClient::new(SlotId::SlotA, &cfg.slot_a, cfg.max_body_bytes).unwrap());
    let slot_b =
        Arc::new(UpstreamClient::new(SlotId::SlotB, &cfg.slot_b, cfg.max_body_bytes).unwrap());
    let runtime = RouterRuntime::new(slot_a, slot_b, &cfg, None).unwrap();

    let rep_eq = runtime
        .verify_parity(&["orders".to_owned()], ParityDigestMode::Full, None)
        .await
        .unwrap();
    assert!(rep_eq.matched);

    // Begin migration on slot A only -> router verify_parity MUST report matched == false.
    let v2_bytes = b"schema-v2".to_vec();
    let v2_sha: [u8; 32] = Sha256::digest(&v2_bytes).into();
    cat_a
        .begin_migration("orders", 1, 2, v2_sha, v2_bytes)
        .unwrap();
    let rep_div = runtime
        .verify_parity(&["orders".to_owned()], ParityDigestMode::Full, None)
        .await
        .unwrap();
    assert!(
        !rep_div.matched,
        "router verify_parity must detect catalog migration divergence"
    );

    // Shut down primary slot A so list_collections fails: run_catchup must propagate the error.
    h_a.shutdown().await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    let err = runtime
        .run_catchup(&[], ParityDigestMode::Full, None)
        .await
        .unwrap_err();
    assert!(
        !matches!(err, membus::MembusError::InvalidArgument(_)),
        "expected upstream error, got {err:?}"
    );

    h_b.shutdown().await;
}
