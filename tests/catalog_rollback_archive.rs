//! Regression witnesses for authoritative `cat:ver` history and coherent `rollback_migration`.

use std::sync::Arc;

use membus::catalog::CollectionCatalog;
use membus::types::{IndexKind, IndexSpec};
use membus::{
    CollectionDescriptor, CompatibilityMode, MembusError, MigrationState, NoopPublisher,
    RetentionPolicy, RocksDbStorage, StorageConfig, StorageEngine, StoreProfile,
};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

fn make_desc(
    ns: &str,
    version: u32,
    schema: &[u8],
    profile: StoreProfile,
    index_name: &str,
    max_age_secs: Option<u64>,
) -> CollectionDescriptor {
    CollectionDescriptor {
        namespace: ns.to_owned(),
        store_profile: profile,
        schema_version: version,
        schema_sha256: Sha256::digest(schema).into(),
        schema_bytes: schema.to_vec(),
        declared_indexes: vec![IndexSpec {
            index_id: index_name.to_owned(),
            kind: IndexKind::Ordered,
            description: format!("idx-{index_name}"),
        }],
        retention_policy: RetentionPolicy {
            max_age_secs,
            ..RetentionPolicy::default()
        },
        migration_state: MigrationState::Active,
        compatible_versions: vec![version],
        compatibility_mode: CompatibilityMode::Strict,
    }
}

#[test]
fn reregister_rolled_back_version_with_divergent_metadata_is_refused() {
    let dir = TempDir::new().unwrap();
    let storage = Arc::new(
        RocksDbStorage::open(
            dir.path(),
            StorageConfig::default(),
            Arc::new(NoopPublisher),
        )
        .unwrap(),
    );
    let catalog = CollectionCatalog::new(storage as Arc<dyn StorageEngine>);

    let v1 = make_desc(
        "orders",
        1,
        b"schema-v1",
        StoreProfile::Kv,
        "idx_a",
        Some(1000),
    );
    catalog.register_collection(None, v1).unwrap();

    let v2_schema = b"schema-v2".to_vec();
    let v2_sha: [u8; 32] = Sha256::digest(&v2_schema).into();
    catalog
        .begin_migration("orders", 1, 2, v2_sha, v2_schema.clone())
        .unwrap();
    catalog.enter_reverse_shadow("orders", 2, 10).unwrap();
    catalog.rollback_migration("orders", 1).unwrap();

    let archived_v2_before = catalog
        .get_collection_version("orders", 2)
        .unwrap()
        .unwrap();

    // Attempting to re-register v2 with identical schema bytes but divergent declared_indexes MUST Conflict!
    let divergent_idx = make_desc(
        "orders",
        2,
        &v2_schema,
        StoreProfile::Kv,
        "idx_b",
        Some(1000),
    );
    let err = catalog
        .register_collection(Some(1), divergent_idx)
        .expect_err("divergent declared_indexes on archived version must conflict");
    assert!(matches!(err, MembusError::Conflict { .. }), "{err:?}");

    // Divergent retention_policy MUST also Conflict!
    let divergent_ret = make_desc(
        "orders",
        2,
        &v2_schema,
        StoreProfile::Kv,
        "idx_a",
        Some(9999),
    );
    let err = catalog
        .register_collection(Some(1), divergent_ret)
        .expect_err("divergent retention_policy on archived version must conflict");
    assert!(matches!(err, MembusError::Conflict { .. }), "{err:?}");

    // Divergent store_profile MUST also Conflict!
    let divergent_prof = make_desc(
        "orders",
        2,
        &v2_schema,
        StoreProfile::Blob,
        "idx_a",
        Some(1000),
    );
    let err = catalog
        .register_collection(Some(1), divergent_prof)
        .expect_err("divergent store_profile on archived version must conflict");
    assert!(matches!(err, MembusError::Conflict { .. }), "{err:?}");

    // Archived v2 history remains completely untouched.
    let archived_v2_after = catalog
        .get_collection_version("orders", 2)
        .unwrap()
        .unwrap();
    assert_eq!(archived_v2_before, archived_v2_after);
}

#[test]
fn rollback_restores_the_registered_unit() {
    let dir = TempDir::new().unwrap();
    let storage = Arc::new(
        RocksDbStorage::open(
            dir.path(),
            StorageConfig::default(),
            Arc::new(NoopPublisher),
        )
        .unwrap(),
    );
    let catalog = CollectionCatalog::new(storage as Arc<dyn StorageEngine>);

    let v1 = make_desc(
        "orders",
        1,
        b"schema-v1",
        StoreProfile::Kv,
        "idx_a",
        Some(1000),
    );
    catalog.register_collection(None, v1).unwrap();

    let v2_schema = b"schema-v2".to_vec();
    let v2_sha: [u8; 32] = Sha256::digest(&v2_schema).into();
    catalog
        .begin_migration("orders", 1, 2, v2_sha, v2_schema.clone())
        .unwrap();
    catalog.enter_reverse_shadow("orders", 2, 10).unwrap();
    catalog.rollback_migration("orders", 1).unwrap();

    // Re-registering v2 with the EXACT identical registered unit succeeds!
    let v2_same = make_desc(
        "orders",
        2,
        &v2_schema,
        StoreProfile::Kv,
        "idx_a",
        Some(1000),
    );
    catalog
        .register_collection(Some(1), v2_same.clone())
        .unwrap();

    // Advance v2 -> v3 -> reverse_shadow -> rollback to v2: restored descriptor equals v2 history on ALL unit fields.
    let v3_schema = b"schema-v3".to_vec();
    let v3_sha: [u8; 32] = Sha256::digest(&v3_schema).into();
    catalog
        .begin_migration("orders", 2, 3, v3_sha, v3_schema)
        .unwrap();
    catalog.enter_reverse_shadow("orders", 3, 20).unwrap();
    let restored = catalog.rollback_migration("orders", 2).unwrap();

    let hist_v2 = catalog
        .get_collection_version("orders", 2)
        .unwrap()
        .unwrap();
    assert_eq!(restored.schema_version, hist_v2.schema_version);
    assert_eq!(restored.schema_sha256, hist_v2.schema_sha256);
    assert_eq!(restored.schema_bytes, hist_v2.schema_bytes);
    assert_eq!(restored.store_profile, hist_v2.store_profile);
    assert_eq!(restored.declared_indexes, hist_v2.declared_indexes);
    assert_eq!(restored.retention_policy, hist_v2.retention_policy);
    assert_eq!(restored.store_profile, v2_same.store_profile);
}

#[test]
fn promotion_paths_refuse_divergent_metadata_against_archived_target() {
    for use_reverse_shadow in [false, true] {
        let dir = TempDir::new().unwrap();
        let storage = Arc::new(
            RocksDbStorage::open(
                dir.path(),
                StorageConfig::default(),
                Arc::new(NoopPublisher),
            )
            .unwrap(),
        );
        let catalog = CollectionCatalog::new(storage as Arc<dyn StorageEngine>);

        // v1/A -> reverse-shadow v3/A -> rollback to v1/A (leaves archived cat:ver:3 with metadata A).
        let v1_a = make_desc(
            "orders",
            1,
            b"schema-v1",
            StoreProfile::Kv,
            "idx_a",
            Some(1000),
        );
        catalog.register_collection(None, v1_a).unwrap();

        let v3_schema = b"schema-v3".to_vec();
        let v3_sha: [u8; 32] = Sha256::digest(&v3_schema).into();
        catalog
            .begin_migration("orders", 1, 3, v3_sha, v3_schema.clone())
            .unwrap();
        catalog.enter_reverse_shadow("orders", 3, 10).unwrap();
        catalog.rollback_migration("orders", 1).unwrap();

        // Register fresh v2/B (divergent store_profile / indexes / retention) and attempt to migrate to v3!
        let v2_b = make_desc(
            "orders",
            2,
            b"schema-v2",
            StoreProfile::Blob,
            "idx_b",
            Some(9999),
        );
        catalog.register_collection(Some(1), v2_b.clone()).unwrap();

        let err = catalog
            .begin_migration("orders", 2, 3, v3_sha, v3_schema.clone())
            .expect_err("begin_migration must reject divergent unit against archived v3");
        assert!(matches!(err, MembusError::Conflict { .. }), "{err:?}");

        // Current descriptor remains untouched at v2/B with Active/Strict state.
        let cur = catalog.get_collection("orders").unwrap().unwrap();
        assert_eq!(cur.schema_version, 2);
        assert_eq!(cur.store_profile, StoreProfile::Blob);
        assert_eq!(cur.migration_state, MigrationState::Active);

        // Positive control: fresh namespace where v2/A matches archived v3/A metadata succeeds
        // via BOTH commit_migration and enter_reverse_shadow!
        let ns2 = if use_reverse_shadow {
            "orders_ok_rs"
        } else {
            "orders_ok_cm"
        };
        let v1_ok = make_desc(ns2, 1, b"schema-v1", StoreProfile::Kv, "idx_a", Some(1000));
        catalog.register_collection(None, v1_ok).unwrap();
        catalog
            .begin_migration(ns2, 1, 3, v3_sha, v3_schema.clone())
            .unwrap();
        catalog.enter_reverse_shadow(ns2, 3, 10).unwrap();
        catalog.rollback_migration(ns2, 1).unwrap();

        let v2_ok = make_desc(ns2, 2, b"schema-v2", StoreProfile::Kv, "idx_a", Some(1000));
        catalog.register_collection(Some(1), v2_ok).unwrap();
        catalog
            .begin_migration(ns2, 2, 3, v3_sha, v3_schema.clone())
            .unwrap();
        if use_reverse_shadow {
            let promoted = catalog.enter_reverse_shadow(ns2, 3, 20).unwrap();
            assert_eq!(promoted.schema_version, 3);
            let restored = catalog.rollback_migration(ns2, 2).unwrap();
            assert_eq!(restored.schema_version, 2);
            assert_eq!(restored.store_profile, StoreProfile::Kv);
        } else {
            let promoted = catalog.commit_migration(ns2, 3, 20).unwrap();
            assert_eq!(promoted.schema_version, 3);
            assert_eq!(promoted.store_profile, StoreProfile::Kv);
        }
    }
}
