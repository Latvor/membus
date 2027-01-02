use std::collections::HashSet;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::index::validate_index_id;
use crate::storage::{MetaCasGuard, OwnedSnapshot, StorageEngine};
use crate::types::{
    validate_namespace, CollectionDescriptor, CompatibilityMode, ExpectedVersion, IndexSpec,
    MembusError, MigrationState,
};

const CAT_CURRENT_PREFIX: &[u8] = b"cat:cur:";
const CAT_VERSION_PREFIX: &[u8] = b"cat:ver:";
const CAT_MIGRATION_PREFIX: &[u8] = b"cat:mig:";
const CAT_VERIFIED_PREFIX: &[u8] = b"cat:mig_ver:";

/// Maximum permitted raw schema size in bytes (1 MiB).
pub const MAX_SCHEMA_BYTES: usize = 1024 * 1024;
/// Maximum permitted length in bytes for a declared index description.
pub const MAX_INDEX_DESCRIPTION_BYTES: usize = 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingMigrationTarget {
    pub target_version: u32,
    pub target_sha256: [u8; 32],
    #[serde(with = "crate::types::base64_bytes")]
    pub target_schema_bytes: Vec<u8>,
}

/// Complete canonical `CF_META` catalog state for one namespace, transferred across
/// A/B slots via `/v2/replication/catalog/{ns}`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplicatedCatalogSnapshot {
    pub namespace: String,
    pub current: Option<CollectionDescriptor>,
    pub versions: Vec<CollectionDescriptor>,
    pub pending_migration: Option<PendingMigrationTarget>,
    pub verified_through: Option<u64>,
}

/// CAS-fenced versioned collection, store-profile, schema & migration catalog over `meta` CF.
pub struct CollectionCatalog {
    storage: Arc<dyn StorageEngine>,
}

impl CollectionCatalog {
    pub fn new(storage: Arc<dyn StorageEngine>) -> Self {
        Self { storage }
    }

    /// Register or upgrade a collection descriptor with optimistic version fencing,
    /// retaining every historical version immutably for schema lineage audits.
    pub fn register_collection(
        &self,
        expected_version: Option<u32>,
        mut descriptor: CollectionDescriptor,
    ) -> Result<CollectionDescriptor, MembusError> {
        validate_namespace(&descriptor.namespace)?;
        if descriptor.schema_version == 0 {
            return Err(MembusError::InvalidArgument(
                "schema_version must be >= 1".to_owned(),
            ));
        }
        validate_schema_bytes(&descriptor.schema_bytes, &descriptor.schema_sha256)?;
        if descriptor.migration_state != MigrationState::Active {
            return Err(MembusError::InvalidArgument(
                "register_collection requires MigrationState::Active".to_owned(),
            ));
        }
        normalize_registration_compatibility(&mut descriptor)?;

        let cur_key = current_key(&descriptor.namespace);
        let ver_key = version_key(&descriptor.namespace, descriptor.schema_version);

        let prev_raw = self.storage.meta_get(&cur_key)?;
        let prev_desc: Option<CollectionDescriptor> = match &prev_raw {
            Some(bytes) => Some(decode_descriptor(bytes)?),
            None => None,
        };

        match (expected_version, &prev_desc) {
            (None, None) => {}
            (None, Some(existing)) => {
                return Err(MembusError::Conflict {
                    namespace: descriptor.namespace,
                    key: cur_key,
                    expected: ExpectedVersion::Absent,
                    actual: Some(u64::from(existing.schema_version)),
                });
            }
            (Some(exp), None) => {
                return Err(MembusError::Conflict {
                    namespace: descriptor.namespace,
                    key: cur_key,
                    expected: ExpectedVersion::Version(u64::from(exp)),
                    actual: None,
                });
            }
            (Some(exp), Some(existing)) => {
                if existing.schema_version != exp {
                    return Err(MembusError::Conflict {
                        namespace: descriptor.namespace,
                        key: cur_key,
                        expected: ExpectedVersion::Version(u64::from(exp)),
                        actual: Some(u64::from(existing.schema_version)),
                    });
                }
                if existing.migration_state != MigrationState::Active {
                    return Err(MembusError::InvalidArgument(format!(
                        "collection '{}' has an active migration in progress",
                        descriptor.namespace
                    )));
                }
                if descriptor.schema_version <= existing.schema_version {
                    return Err(MembusError::InvalidArgument(format!(
                        "new schema_version {} must exceed current version {}",
                        descriptor.schema_version, existing.schema_version
                    )));
                }
            }
        }

        let encoded = encode_descriptor(&descriptor)?;
        let existing_ver_raw = self.storage.meta_get(&ver_key)?;
        let mut guards = vec![MetaCasGuard {
            key: cur_key.clone(),
            expected: prev_raw,
        }];
        let mut puts = vec![(cur_key, encoded.clone())];
        match existing_ver_raw {
            None => {
                guards.push(MetaCasGuard {
                    key: ver_key.clone(),
                    expected: None,
                });
                puts.push((ver_key, encoded));
            }
            Some(raw) => {
                // Once archived under `cat:ver`, a schema version is immutable across every
                // non-lifecycle unit field (schema_bytes, schema_sha256, store_profile,
                // declared_indexes, retention_policy). Reusing a rolled-back version number with
                // different metadata is refused with Conflict; register a higher version instead.
                let hist = decode_descriptor(&raw)?;
                if !same_registered_unit(&hist, &descriptor) {
                    return Err(MembusError::Conflict {
                        namespace: descriptor.namespace,
                        key: ver_key,
                        expected: ExpectedVersion::Absent,
                        actual: Some(u64::from(hist.schema_version)),
                    });
                }
                guards.push(MetaCasGuard {
                    key: ver_key,
                    expected: Some(raw),
                });
            }
        }
        self.storage.meta_cas_batch(&guards, &puts, &[], true)?;

        Ok(descriptor)
    }

    /// Additively declare one or more secondary indexes on an existing Active collection.
    ///
    /// Preserves `schema_bytes`, `store_profile`, `retention_policy`, and all existing
    /// `declared_indexes`, bumping `schema_version` atomically (archiving into `cat:ver`)
    /// only when at least one new index is added. Identical re-declarations are idempotent;
    /// conflicting re-declarations of an existing `index_id` fail closed with `Conflict`.
    pub fn declare_indexes(
        &self,
        namespace: &str,
        indexes: Vec<IndexSpec>,
    ) -> Result<CollectionDescriptor, MembusError> {
        validate_namespace(namespace)?;
        if indexes.is_empty() {
            return Err(MembusError::InvalidArgument(
                "declare_indexes requires at least one index".to_owned(),
            ));
        }
        let mut seen = HashSet::with_capacity(indexes.len());
        for spec in &indexes {
            validate_index_id(&spec.index_id)?;
            if spec.description.len() > MAX_INDEX_DESCRIPTION_BYTES {
                return Err(MembusError::InvalidArgument(format!(
                    "index '{}' description length {} exceeds maximum {MAX_INDEX_DESCRIPTION_BYTES}",
                    spec.index_id,
                    spec.description.len()
                )));
            }
            if !seen.insert(spec.index_id.clone()) {
                return Err(MembusError::InvalidArgument(format!(
                    "duplicate index_id '{}' in declare_indexes request",
                    spec.index_id
                )));
            }
        }

        let cur_key = current_key(namespace);
        let prev_raw = self
            .storage
            .meta_get(&cur_key)?
            .ok_or_else(|| MembusError::NotFound(format!("collection '{namespace}' not found")))?;
        let current = decode_descriptor(&prev_raw)?;
        if current.migration_state != MigrationState::Active {
            return Err(MembusError::InvalidArgument(format!(
                "collection '{namespace}' has an active migration in progress"
            )));
        }

        let mut merged = current.declared_indexes.clone();
        let mut changed = false;
        for spec in indexes {
            if let Some(existing) = merged.iter().find(|item| item.index_id == spec.index_id) {
                if existing != &spec {
                    return Err(MembusError::Conflict {
                        namespace: namespace.to_owned(),
                        key: cur_key,
                        expected: ExpectedVersion::Version(u64::from(current.schema_version)),
                        actual: Some(u64::from(current.schema_version)),
                    });
                }
            } else {
                merged.push(spec);
                changed = true;
            }
        }
        let synced_schema = sync_json_schema_declared_indexes(&current.schema_bytes, &merged);
        if !changed && synced_schema.is_none() {
            return Ok(current);
        }

        let next_version = current.schema_version.checked_add(1).ok_or_else(|| {
            MembusError::InvalidArgument(format!(
                "collection '{namespace}' schema_version overflow"
            ))
        })?;
        let mut updated = current.clone();
        updated.schema_version = next_version;
        updated.declared_indexes = merged;
        if let Some((new_bytes, new_sha)) = synced_schema {
            updated.schema_bytes = new_bytes;
            updated.schema_sha256 = new_sha;
        }
        match updated.compatibility_mode {
            CompatibilityMode::Strict => {
                updated.compatible_versions = vec![next_version];
            }
            CompatibilityMode::ExpandDual => {
                updated.compatible_versions.push(next_version);
                updated.compatible_versions = sorted_dedup_versions(updated.compatible_versions);
            }
            CompatibilityMode::ReverseShadow => {
                return Err(MembusError::InvalidArgument(format!(
                    "collection '{namespace}' cannot declare indexes in ReverseShadow mode"
                )));
            }
        }

        let ver_key = version_key(namespace, next_version);
        if let Some(raw) = self.storage.meta_get(&ver_key)? {
            let hist = decode_descriptor(&raw)?;
            return Err(MembusError::Conflict {
                namespace: namespace.to_owned(),
                key: ver_key,
                expected: ExpectedVersion::Absent,
                actual: Some(u64::from(hist.schema_version)),
            });
        }

        let encoded = encode_descriptor(&updated)?;
        self.storage.meta_cas_batch(
            &[
                MetaCasGuard {
                    key: cur_key.clone(),
                    expected: Some(prev_raw),
                },
                MetaCasGuard {
                    key: ver_key.clone(),
                    expected: None,
                },
            ],
            &[(cur_key, encoded.clone()), (ver_key, encoded)],
            &[],
            true,
        )?;
        Ok(updated)
    }

    pub fn get_collection(
        &self,
        namespace: &str,
    ) -> Result<Option<CollectionDescriptor>, MembusError> {
        validate_namespace(namespace)?;
        let Some(raw) = self.storage.meta_get(&current_key(namespace))? else {
            return Ok(None);
        };
        Ok(Some(decode_descriptor(&raw)?))
    }

    pub(crate) fn get_collection_in_snapshot(
        &self,
        snapshot: &OwnedSnapshot,
        namespace: &str,
    ) -> Result<Option<CollectionDescriptor>, MembusError> {
        self.storage
            .meta_get_in_snapshot(snapshot, &current_key(namespace))?
            .as_deref()
            .map(decode_descriptor)
            .transpose()
    }

    /// Compute a canonical SHA-256 hex digest over the namespace's current collection descriptor
    /// (`cat:cur:{ns}`) and pending migration record (`cat:mig:{ns}`) in the given MVCC snapshot.
    pub(crate) fn catalog_state_sha256_in_snapshot(
        &self,
        snapshot: &OwnedSnapshot,
        namespace: &str,
    ) -> Result<String, MembusError> {
        #[derive(Serialize)]
        struct CanonicalCatalogState<'a> {
            current: Option<&'a CollectionDescriptor>,
            pending_migration: Option<&'a PendingMigrationTarget>,
        }
        let current = self.get_collection_in_snapshot(snapshot, namespace)?;
        let pending_migration = match self
            .storage
            .meta_get_in_snapshot(snapshot, &migration_key(namespace))?
        {
            Some(raw) => Some(
                serde_json::from_slice::<PendingMigrationTarget>(&raw).map_err(|err| {
                    MembusError::Corruption(format!("corrupt pending migration target: {err}"))
                })?,
            ),
            None => None,
        };
        let encoded = serde_json::to_vec(&CanonicalCatalogState {
            current: current.as_ref(),
            pending_migration: pending_migration.as_ref(),
        })
        .map_err(|err| MembusError::Storage(format!("encode canonical catalog state: {err}")))?;
        let digest: [u8; 32] = Sha256::digest(&encoded).into();
        Ok(crate::types::encode_sha256_hex(&digest))
    }

    /// Export the canonical `CF_META` catalog state for `namespace` for replication to a Shadow slot.
    pub fn export_namespace_snapshot(
        &self,
        namespace: &str,
    ) -> Result<ReplicatedCatalogSnapshot, MembusError> {
        validate_namespace(namespace)?;
        let current = self
            .storage
            .meta_get(&current_key(namespace))?
            .as_deref()
            .map(decode_descriptor)
            .transpose()?;
        let pending_migration = match self.storage.meta_get(&migration_key(namespace))? {
            Some(raw) => Some(
                serde_json::from_slice::<PendingMigrationTarget>(&raw).map_err(|err| {
                    MembusError::Corruption(format!("corrupt pending migration target: {err}"))
                })?,
            ),
            None => None,
        };
        let verified_through = self.last_verified_through(namespace)?;
        let mut ver_prefix = Vec::with_capacity(CAT_VERSION_PREFIX.len() + namespace.len() + 1);
        ver_prefix.extend_from_slice(CAT_VERSION_PREFIX);
        ver_prefix.extend_from_slice(namespace.as_bytes());
        ver_prefix.push(b':');
        let mut versions = Vec::new();
        for (_k, v) in self.storage.meta_scan_prefix(&ver_prefix)? {
            versions.push(decode_descriptor(&v)?);
        }
        versions.sort_by_key(|d| d.schema_version);
        Ok(ReplicatedCatalogSnapshot {
            namespace: namespace.to_owned(),
            current,
            versions,
            pending_migration,
            verified_through,
        })
    }

    /// Atomically install a validated replicated catalog snapshot for `namespace` into `CF_META`.
    pub fn install_namespace_snapshot(
        &self,
        snapshot: &ReplicatedCatalogSnapshot,
    ) -> Result<(), MembusError> {
        validate_namespace(&snapshot.namespace)?;
        let ns = snapshot.namespace.as_str();
        let mut puts: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        let mut deletes: Vec<Vec<u8>> = Vec::new();

        if let Some(cur) = &snapshot.current {
            if cur.namespace != ns {
                return Err(MembusError::InvalidArgument(
                    "replicated catalog current descriptor namespace mismatch".to_owned(),
                ));
            }
            if cur.schema_version == 0 {
                return Err(MembusError::InvalidArgument(
                    "schema_version must be >= 1".to_owned(),
                ));
            }
            validate_schema_bytes(&cur.schema_bytes, &cur.schema_sha256)?;
            puts.push((current_key(ns), encode_descriptor(cur)?));
        } else {
            deletes.push(current_key(ns));
        }

        for ver in &snapshot.versions {
            if ver.namespace != ns {
                return Err(MembusError::InvalidArgument(
                    "replicated catalog version descriptor namespace mismatch".to_owned(),
                ));
            }
            if ver.schema_version == 0 {
                return Err(MembusError::InvalidArgument(
                    "schema_version must be >= 1".to_owned(),
                ));
            }
            validate_schema_bytes(&ver.schema_bytes, &ver.schema_sha256)?;
            puts.push((version_key(ns, ver.schema_version), encode_descriptor(ver)?));
        }

        if let Some(pm) = &snapshot.pending_migration {
            if pm.target_version == 0 {
                return Err(MembusError::InvalidArgument(
                    "pending migration target_version must be >= 1".to_owned(),
                ));
            }
            validate_schema_bytes(&pm.target_schema_bytes, &pm.target_sha256)?;
            let encoded = serde_json::to_vec(pm).map_err(|err| {
                MembusError::Storage(format!("encode pending migration failed: {err}"))
            })?;
            puts.push((migration_key(ns), encoded));
        } else {
            deletes.push(migration_key(ns));
        }

        if let Some(vt) = snapshot.verified_through {
            puts.push((verified_key(ns), vt.to_be_bytes().to_vec()));
        } else {
            deletes.push(verified_key(ns));
        }

        self.storage.meta_cas_batch(&[], &puts, &deletes, true)
    }

    pub fn list_collections(&self) -> Result<Vec<CollectionDescriptor>, MembusError> {
        let pairs = self.storage.meta_scan_prefix(CAT_CURRENT_PREFIX)?;
        let mut out = Vec::with_capacity(pairs.len());
        for (_k, v) in pairs {
            out.push(decode_descriptor(&v)?);
        }
        Ok(out)
    }

    pub fn get_collection_version(
        &self,
        namespace: &str,
        version: u32,
    ) -> Result<Option<CollectionDescriptor>, MembusError> {
        validate_namespace(namespace)?;
        let Some(raw) = self.storage.meta_get(&version_key(namespace, version))? else {
            return Ok(None);
        };
        Ok(Some(decode_descriptor(&raw)?))
    }

    /// Return the persisted `verified_through` sequence recorded by the last committed migration.
    pub fn last_verified_through(&self, namespace: &str) -> Result<Option<u64>, MembusError> {
        validate_namespace(namespace)?;
        let Some(raw) = self.storage.meta_get(&verified_key(namespace))? else {
            return Ok(None);
        };
        if raw.len() != 8 {
            return Err(MembusError::Corruption(
                "corrupt migration verified_through watermark".to_owned(),
            ));
        }
        Ok(Some(u64::from_be_bytes(raw.try_into().unwrap())))
    }

    /// Transition an `Active` collection into `MigrationState::Migrating`.
    pub fn begin_migration(
        &self,
        namespace: &str,
        expected_version: u32,
        target_version: u32,
        target_sha256: [u8; 32],
        target_schema_bytes: Vec<u8>,
    ) -> Result<CollectionDescriptor, MembusError> {
        validate_namespace(namespace)?;
        validate_schema_bytes(&target_schema_bytes, &target_sha256)?;

        let cur_key = current_key(namespace);
        let mig_key = migration_key(namespace);
        let prev_raw = self
            .storage
            .meta_get(&cur_key)?
            .ok_or_else(|| MembusError::NotFound(format!("collection '{namespace}' not found")))?;
        let mut current = decode_descriptor(&prev_raw)?;

        if current.schema_version != expected_version {
            return Err(MembusError::Conflict {
                namespace: namespace.to_owned(),
                key: cur_key,
                expected: ExpectedVersion::Version(u64::from(expected_version)),
                actual: Some(u64::from(current.schema_version)),
            });
        }
        if current.migration_state != MigrationState::Active {
            return Err(MembusError::InvalidArgument(format!(
                "collection '{namespace}' is already migrating"
            )));
        }
        if current.compatibility_mode != CompatibilityMode::Strict {
            return Err(MembusError::InvalidArgument(format!(
                "collection '{namespace}' must be in Strict compatibility_mode to begin a migration (found {:?}); re-register as Strict first",
                current.compatibility_mode
            )));
        }
        if target_version <= current.schema_version {
            return Err(MembusError::InvalidArgument(format!(
                "target_version {target_version} must exceed current schema_version {}",
                current.schema_version
            )));
        }

        // Pre-validate against immutable version history so any registered-unit divergence
        // fails immediately at begin_migration rather than deferring to promotion.
        let target_ver_key = version_key(namespace, target_version);
        let existing_target_ver = self.storage.meta_get(&target_ver_key)?;
        if let Some(raw) = &existing_target_ver {
            let hist = decode_descriptor(raw)?;
            let mut prospective = current.clone();
            prospective.schema_version = target_version;
            prospective.schema_sha256 = target_sha256;
            prospective.schema_bytes = target_schema_bytes.clone();
            if !same_registered_unit(&hist, &prospective) {
                return Err(MembusError::Conflict {
                    namespace: namespace.to_owned(),
                    key: target_ver_key,
                    expected: ExpectedVersion::Absent,
                    actual: Some(u64::from(hist.schema_version)),
                });
            }
        }

        current.migration_state = MigrationState::Migrating {
            target_version,
            target_sha256,
            verified_through: 0,
        };
        current.compatibility_mode = CompatibilityMode::ExpandDual;
        current.compatible_versions =
            sorted_dedup_versions(vec![current.schema_version, target_version]);
        let target_payload = serde_json::to_vec(&PendingMigrationTarget {
            target_version,
            target_sha256,
            target_schema_bytes,
        })
        .map_err(|err| MembusError::Storage(format!("encode migration target failed: {err}")))?;
        let cur_encoded = encode_descriptor(&current)?;

        self.storage.meta_cas_batch(
            &[
                MetaCasGuard {
                    key: cur_key.clone(),
                    expected: Some(prev_raw),
                },
                MetaCasGuard {
                    key: mig_key.clone(),
                    expected: None,
                },
                MetaCasGuard {
                    key: target_ver_key,
                    expected: existing_target_ver,
                },
            ],
            &[(cur_key, cur_encoded), (mig_key, target_payload)],
            &[],
            true,
        )?;

        Ok(current)
    }

    /// Monotonically advance `verified_through` on an active `Migrating` or `ReverseShadow` window.
    pub fn advance_migration_verification(
        &self,
        namespace: &str,
        target_version: u32,
        verified_through: u64,
    ) -> Result<CollectionDescriptor, MembusError> {
        validate_namespace(namespace)?;
        let cur_key = current_key(namespace);
        let prev_raw = self
            .storage
            .meta_get(&cur_key)?
            .ok_or_else(|| MembusError::NotFound(format!("collection '{namespace}' not found")))?;
        let mut current = decode_descriptor(&prev_raw)?;

        match current.migration_state {
            MigrationState::Migrating {
                target_version: active_target,
                target_sha256,
                verified_through: prev_verified,
            } if active_target == target_version => {
                if verified_through < prev_verified {
                    return Err(MembusError::InvalidArgument(format!(
                        "verified_through {verified_through} cannot regress below {prev_verified}"
                    )));
                }
                current.migration_state = MigrationState::Migrating {
                    target_version: active_target,
                    target_sha256,
                    verified_through,
                };
                let cur_encoded = encode_descriptor(&current)?;
                self.storage.meta_cas_batch(
                    &[MetaCasGuard {
                        key: cur_key.clone(),
                        expected: Some(prev_raw),
                    }],
                    &[(cur_key, cur_encoded)],
                    &[],
                    true,
                )?;
                Ok(current)
            }
            MigrationState::ReverseShadow {
                rollback_version,
                rollback_sha256,
                verified_through: prev_verified,
            } if current.schema_version == target_version => {
                if verified_through < prev_verified {
                    return Err(MembusError::InvalidArgument(format!(
                        "verified_through {verified_through} cannot regress below {prev_verified}"
                    )));
                }
                current.migration_state = MigrationState::ReverseShadow {
                    rollback_version,
                    rollback_sha256,
                    verified_through,
                };
                let cur_encoded = encode_descriptor(&current)?;
                self.storage.meta_cas_batch(
                    &[MetaCasGuard {
                        key: cur_key.clone(),
                        expected: Some(prev_raw),
                    }],
                    &[(cur_key, cur_encoded)],
                    &[],
                    true,
                )?;
                Ok(current)
            }
            _ => Err(MembusError::InvalidArgument(format!(
                "collection '{namespace}' has no active migration targeting version {target_version}"
            ))),
        }
    }

    /// Promote an in-flight `Migrating` collection into `MigrationState::ReverseShadow`,
    /// activating `target_version` while retaining dual compatibility `[rollback_version, target_version]`
    /// and sealing the rollback SHA-256 for a zero-loss rollback window.
    pub fn enter_reverse_shadow(
        &self,
        namespace: &str,
        target_version: u32,
        verified_through: u64,
    ) -> Result<CollectionDescriptor, MembusError> {
        validate_namespace(namespace)?;
        let cur_key = current_key(namespace);
        let mig_key = migration_key(namespace);
        let ver_wm_key = verified_key(namespace);
        let prev_raw = self
            .storage
            .meta_get(&cur_key)?
            .ok_or_else(|| MembusError::NotFound(format!("collection '{namespace}' not found")))?;
        let mut current = decode_descriptor(&prev_raw)?;

        match current.migration_state {
            MigrationState::Migrating {
                target_version: active_target,
                target_sha256,
                verified_through: prev_verified,
            } if active_target == target_version => {
                if verified_through < prev_verified {
                    return Err(MembusError::InvalidArgument(format!(
                        "reverse_shadow verified_through {verified_through} regressed below {prev_verified}"
                    )));
                }
                let (pending_guard, pending) =
                    self.read_migration_target(namespace, &mig_key, target_version, target_sha256)?;

                let rollback_version = current.schema_version;
                let rollback_sha256 = current.schema_sha256;
                let rb_ver_key = version_key(namespace, rollback_version);
                let rb_hist_raw = self.storage.meta_get(&rb_ver_key)?.ok_or_else(|| {
                    MembusError::Corruption(format!(
                        "missing immutable rollback schema version {rollback_version} for '{namespace}'"
                    ))
                })?;
                let rb_hist = decode_descriptor(&rb_hist_raw)?;
                if rb_hist.schema_sha256 != rollback_sha256 {
                    return Err(MembusError::Corruption(format!(
                        "immutable rollback schema version {rollback_version} digest mismatch"
                    )));
                }

                current.schema_version = target_version;
                current.schema_sha256 = target_sha256;
                current.schema_bytes = pending.target_schema_bytes;
                current.migration_state = MigrationState::ReverseShadow {
                    rollback_version,
                    rollback_sha256,
                    verified_through,
                };
                current.compatibility_mode = CompatibilityMode::ReverseShadow;
                current.compatible_versions =
                    sorted_dedup_versions(vec![rollback_version, target_version]);

                let ver_key = version_key(namespace, target_version);
                let cur_encoded = encode_descriptor(&current)?;
                let mut archived_target = current.clone();
                archived_target.migration_state = MigrationState::Active;
                archived_target.compatibility_mode = CompatibilityMode::Strict;
                archived_target.compatible_versions = vec![target_version];
                let archived_encoded = encode_descriptor(&archived_target)?;

                let existing_ver_raw = self.storage.meta_get(&ver_key)?;
                let mut guards = vec![
                    MetaCasGuard {
                        key: cur_key.clone(),
                        expected: Some(prev_raw),
                    },
                    pending_guard,
                ];
                let mut puts = vec![
                    (cur_key, cur_encoded),
                    (ver_wm_key, verified_through.to_be_bytes().to_vec()),
                ];
                match existing_ver_raw {
                    None => {
                        guards.push(MetaCasGuard {
                            key: ver_key.clone(),
                            expected: None,
                        });
                        puts.push((ver_key, archived_encoded));
                    }
                    Some(raw) => {
                        let hist = decode_descriptor(&raw)?;
                        if !same_registered_unit(&hist, &archived_target) {
                            return Err(MembusError::Conflict {
                                namespace: namespace.to_owned(),
                                key: ver_key,
                                expected: ExpectedVersion::Absent,
                                actual: Some(u64::from(hist.schema_version)),
                            });
                        }
                        guards.push(MetaCasGuard {
                            key: ver_key,
                            expected: Some(raw),
                        });
                    }
                }

                self.storage
                    .meta_cas_batch(&guards, &puts, &[mig_key], true)?;
                Ok(current)
            }
            _ => Err(MembusError::InvalidArgument(format!(
                "collection '{namespace}' has no active migration targeting version {target_version}"
            ))),
        }
    }

    /// CAS-fenced rollback from `MigrationState::ReverseShadow` back to `rollback_version`,
    /// restoring the immutable archived schema bytes after SHA-256 verification without tripping
    /// monotonic forward-upgrade guards.
    pub fn rollback_migration(
        &self,
        namespace: &str,
        rollback_version: u32,
    ) -> Result<CollectionDescriptor, MembusError> {
        validate_namespace(namespace)?;
        let cur_key = current_key(namespace);
        let prev_raw = self
            .storage
            .meta_get(&cur_key)?
            .ok_or_else(|| MembusError::NotFound(format!("collection '{namespace}' not found")))?;
        let mut current = decode_descriptor(&prev_raw)?;

        match current.migration_state {
            MigrationState::ReverseShadow {
                rollback_version: active_rollback,
                rollback_sha256,
                ..
            } if active_rollback == rollback_version => {
                let rb_ver_key = version_key(namespace, rollback_version);
                let rb_raw = self.storage.meta_get(&rb_ver_key)?.ok_or_else(|| {
                    MembusError::Corruption(format!(
                        "missing archived rollback version {rollback_version} for '{namespace}'"
                    ))
                })?;
                let rb_desc = decode_descriptor(&rb_raw)?;
                if rb_desc.schema_version != rollback_version
                    || rb_desc.schema_sha256 != rollback_sha256
                {
                    return Err(MembusError::Corruption(
                        "archived rollback descriptor metadata mismatch".to_owned(),
                    ));
                }
                let actual_sha: [u8; 32] = Sha256::digest(&rb_desc.schema_bytes).into();
                if actual_sha != rollback_sha256 {
                    return Err(MembusError::Corruption(
                        "archived rollback schema_bytes failed SHA-256 verification".to_owned(),
                    ));
                }

                current.schema_version = rb_desc.schema_version;
                current.schema_sha256 = rb_desc.schema_sha256;
                current.schema_bytes = rb_desc.schema_bytes;
                current.store_profile = rb_desc.store_profile;
                current.declared_indexes = rb_desc.declared_indexes;
                current.retention_policy = rb_desc.retention_policy;
                current.migration_state = MigrationState::Active;
                current.compatibility_mode = CompatibilityMode::Strict;
                current.compatible_versions = vec![rollback_version];

                let cur_encoded = encode_descriptor(&current)?;
                self.storage.meta_cas_batch(
                    &[MetaCasGuard {
                        key: cur_key.clone(),
                        expected: Some(prev_raw),
                    }],
                    &[(cur_key, cur_encoded)],
                    &[],
                    true,
                )?;
                Ok(current)
            }
            _ => Err(MembusError::InvalidArgument(format!(
                "collection '{namespace}' is not in ReverseShadow state for rollback_version {rollback_version}"
            ))),
        }
    }

    /// Close a `ReverseShadow` (or `Active` `ExpandDual`) compatibility window, contracting
    /// atomically to `MigrationState::Active` with `CompatibilityMode::Strict` on `expected_version`.
    pub fn contract_migration(
        &self,
        namespace: &str,
        expected_version: u32,
    ) -> Result<CollectionDescriptor, MembusError> {
        validate_namespace(namespace)?;
        let cur_key = current_key(namespace);
        let ver_wm_key = verified_key(namespace);
        let prev_raw = self
            .storage
            .meta_get(&cur_key)?
            .ok_or_else(|| MembusError::NotFound(format!("collection '{namespace}' not found")))?;
        let mut current = decode_descriptor(&prev_raw)?;

        if current.schema_version != expected_version {
            return Err(MembusError::Conflict {
                namespace: namespace.to_owned(),
                key: cur_key,
                expected: ExpectedVersion::Version(u64::from(expected_version)),
                actual: Some(u64::from(current.schema_version)),
            });
        }

        let wm_update = match current.migration_state {
            MigrationState::ReverseShadow {
                verified_through, ..
            } => Some(verified_through),
            MigrationState::Active
                if current.compatibility_mode == CompatibilityMode::ExpandDual =>
            {
                None
            }
            MigrationState::Migrating { .. } => {
                return Err(MembusError::InvalidArgument(format!(
                    "collection '{namespace}' is still in Migrating state; commit or enter_reverse_shadow before contracting"
                )));
            }
            MigrationState::Active => {
                return Err(MembusError::InvalidArgument(format!(
                    "collection '{namespace}' is already contracted in Strict Active state"
                )));
            }
        };

        current.migration_state = MigrationState::Active;
        current.compatibility_mode = CompatibilityMode::Strict;
        current.compatible_versions = vec![current.schema_version];
        let cur_encoded = encode_descriptor(&current)?;

        let mut puts = vec![(cur_key.clone(), cur_encoded)];
        if let Some(wm) = wm_update {
            puts.push((ver_wm_key, wm.to_be_bytes().to_vec()));
        }
        self.storage.meta_cas_batch(
            &[MetaCasGuard {
                key: cur_key,
                expected: Some(prev_raw),
            }],
            &puts,
            &[],
            true,
        )?;
        Ok(current)
    }

    /// Commit an in-flight migration, re-verifying schema SHA-256, checking monotonic
    /// `verified_through`, persisting the watermark, and archiving the promoted version.
    pub fn commit_migration(
        &self,
        namespace: &str,
        target_version: u32,
        verified_through: u64,
    ) -> Result<CollectionDescriptor, MembusError> {
        validate_namespace(namespace)?;
        let cur_key = current_key(namespace);
        let mig_key = migration_key(namespace);
        let ver_wm_key = verified_key(namespace);
        let prev_raw = self
            .storage
            .meta_get(&cur_key)?
            .ok_or_else(|| MembusError::NotFound(format!("collection '{namespace}' not found")))?;
        let mut current = decode_descriptor(&prev_raw)?;

        match current.migration_state {
            MigrationState::Migrating {
                target_version: active_target,
                target_sha256,
                verified_through: prev_verified,
            } if active_target == target_version => {
                if verified_through < prev_verified {
                    return Err(MembusError::InvalidArgument(format!(
                        "commit verified_through {verified_through} regressed below {prev_verified}"
                    )));
                }
                let (pending_guard, pending) =
                    self.read_migration_target(namespace, &mig_key, target_version, target_sha256)?;

                current.schema_version = target_version;
                current.schema_sha256 = target_sha256;
                current.schema_bytes = pending.target_schema_bytes;
                current.migration_state = MigrationState::Active;
                current.compatibility_mode = CompatibilityMode::Strict;
                current.compatible_versions = vec![target_version];

                let ver_key = version_key(namespace, target_version);
                let cur_encoded = encode_descriptor(&current)?;
                let existing_ver_raw = self.storage.meta_get(&ver_key)?;
                let mut guards = vec![
                    MetaCasGuard {
                        key: cur_key.clone(),
                        expected: Some(prev_raw),
                    },
                    pending_guard,
                ];
                let mut puts = vec![
                    (cur_key, cur_encoded.clone()),
                    (ver_wm_key, verified_through.to_be_bytes().to_vec()),
                ];
                match existing_ver_raw {
                    None => {
                        guards.push(MetaCasGuard {
                            key: ver_key.clone(),
                            expected: None,
                        });
                        puts.push((ver_key, cur_encoded));
                    }
                    Some(raw) => {
                        let hist = decode_descriptor(&raw)?;
                        if !same_registered_unit(&hist, &current) {
                            return Err(MembusError::Conflict {
                                namespace: namespace.to_owned(),
                                key: ver_key,
                                expected: ExpectedVersion::Absent,
                                actual: Some(u64::from(hist.schema_version)),
                            });
                        }
                        guards.push(MetaCasGuard {
                            key: ver_key,
                            expected: Some(raw),
                        });
                    }
                }

                self.storage
                    .meta_cas_batch(&guards, &puts, &[mig_key], true)?;
                Ok(current)
            }
            _ => Err(MembusError::InvalidArgument(format!(
                "collection '{namespace}' has no active migration targeting version {target_version}"
            ))),
        }
    }

    /// Load the sealed migration target and its exact bytes for the commit guard.
    fn read_migration_target(
        &self,
        namespace: &str,
        migration_key: &[u8],
        target_version: u32,
        target_sha256: [u8; 32],
    ) -> Result<(MetaCasGuard, PendingMigrationTarget), MembusError> {
        let mig_raw = self.storage.meta_get(migration_key)?.ok_or_else(|| {
            MembusError::Corruption(format!(
                "missing pending migration payload for '{namespace}'"
            ))
        })?;
        let pending: PendingMigrationTarget = serde_json::from_slice(&mig_raw)
            .map_err(|err| MembusError::Corruption(format!("corrupt migration payload: {err}")))?;
        if pending.target_version != target_version || pending.target_sha256 != target_sha256 {
            return Err(MembusError::Corruption(
                "migration target metadata mismatch".to_owned(),
            ));
        }
        let actual_sha: [u8; 32] = Sha256::digest(&pending.target_schema_bytes).into();
        if actual_sha != target_sha256 {
            return Err(MembusError::Corruption(
                "persisted migration target schema_bytes failed SHA-256 verification".to_owned(),
            ));
        }
        let guard = MetaCasGuard {
            key: migration_key.to_vec(),
            expected: Some(mig_raw),
        };
        Ok((guard, pending))
    }

    /// Abort an in-flight migration cleanly, restoring `MigrationState::Active`.
    pub fn abort_migration(
        &self,
        namespace: &str,
        target_version: u32,
    ) -> Result<CollectionDescriptor, MembusError> {
        validate_namespace(namespace)?;
        let cur_key = current_key(namespace);
        let mig_key = migration_key(namespace);
        let prev_raw = self
            .storage
            .meta_get(&cur_key)?
            .ok_or_else(|| MembusError::NotFound(format!("collection '{namespace}' not found")))?;
        let mut current = decode_descriptor(&prev_raw)?;

        match current.migration_state {
            MigrationState::Migrating {
                target_version: active_target,
                ..
            } if active_target == target_version => {
                let mig_raw = self.storage.meta_get(&mig_key)?;
                current.migration_state = MigrationState::Active;
                current.compatibility_mode = CompatibilityMode::Strict;
                current.compatible_versions = vec![current.schema_version];
                let cur_encoded = encode_descriptor(&current)?;
                self.storage.meta_cas_batch(
                    &[
                        MetaCasGuard {
                            key: cur_key.clone(),
                            expected: Some(prev_raw),
                        },
                        MetaCasGuard {
                            key: mig_key.clone(),
                            expected: mig_raw,
                        },
                    ],
                    &[(cur_key, cur_encoded)],
                    &[mig_key],
                    true,
                )?;
                Ok(current)
            }
            _ => Err(MembusError::InvalidArgument(format!(
                "collection '{namespace}' has no active migration targeting version {target_version}"
            ))),
        }
    }
}

/// Compare all non-lifecycle fields of a registered collection unit so `cat:ver` history stays
/// authoritative for every field `rollback_migration` restores.
fn same_registered_unit(a: &CollectionDescriptor, b: &CollectionDescriptor) -> bool {
    a.schema_sha256 == b.schema_sha256
        && a.schema_bytes == b.schema_bytes
        && a.store_profile == b.store_profile
        && a.declared_indexes == b.declared_indexes
        && a.retention_policy == b.retention_policy
}

/// If `schema_bytes` is a UTF-8 JSON object already carrying a string array under
/// `"declared_indexes"`, return updated `(schema_bytes, schema_sha256)` whenever its
/// list differs from `merged` (preserving all other JSON fields). Opaque or non-matching
/// `schema_bytes` are left untouched (`None`).
fn sync_json_schema_declared_indexes(
    schema_bytes: &[u8],
    merged: &[IndexSpec],
) -> Option<(Vec<u8>, [u8; 32])> {
    let mut doc: serde_json::Value = serde_json::from_slice(schema_bytes).ok()?;
    let obj = doc.as_object_mut()?;
    let cur_arr = obj.get("declared_indexes")?.as_array()?;
    if !cur_arr.iter().all(|v| v.is_string()) {
        return None;
    }
    let desired: Vec<serde_json::Value> = merged
        .iter()
        .map(|spec| serde_json::Value::String(spec.index_id.clone()))
        .collect();
    if *cur_arr == desired {
        return None;
    }
    obj.insert(
        "declared_indexes".to_owned(),
        serde_json::Value::Array(desired),
    );
    let mut encoded = serde_json::to_vec_pretty(&doc).ok()?;
    encoded.push(b'\n');
    if encoded.len() > MAX_SCHEMA_BYTES {
        return None;
    }
    let sha: [u8; 32] = Sha256::digest(&encoded).into();
    Some((encoded, sha))
}

fn sorted_dedup_versions(mut versions: Vec<u32>) -> Vec<u32> {
    versions.sort_unstable();
    versions.dedup();
    versions
}

fn normalize_registration_compatibility(
    desc: &mut CollectionDescriptor,
) -> Result<(), MembusError> {
    if desc.compatible_versions.contains(&0) {
        return Err(MembusError::InvalidArgument(
            "compatible_versions entries must be >= 1".to_owned(),
        ));
    }
    match desc.compatibility_mode {
        CompatibilityMode::Strict => {
            if desc.compatible_versions.is_empty() {
                desc.compatible_versions = vec![desc.schema_version];
            } else {
                let norm = sorted_dedup_versions(desc.compatible_versions.clone());
                if norm != [desc.schema_version] {
                    return Err(MembusError::InvalidArgument(format!(
                        "Strict compatibility_mode requires compatible_versions to equal [{}]",
                        desc.schema_version
                    )));
                }
                desc.compatible_versions = norm;
            }
            Ok(())
        }
        CompatibilityMode::ExpandDual => {
            let mut versions = desc.compatible_versions.clone();
            versions.push(desc.schema_version);
            desc.compatible_versions = sorted_dedup_versions(versions);
            Ok(())
        }
        CompatibilityMode::ReverseShadow => Err(MembusError::InvalidArgument(
            "register_collection cannot start directly in ReverseShadow mode; use enter_reverse_shadow"
                .to_owned(),
        )),
    }
}

fn current_key(namespace: &str) -> Vec<u8> {
    let mut k = Vec::with_capacity(CAT_CURRENT_PREFIX.len() + namespace.len());
    k.extend_from_slice(CAT_CURRENT_PREFIX);
    k.extend_from_slice(namespace.as_bytes());
    k
}

fn version_key(namespace: &str, version: u32) -> Vec<u8> {
    let mut k = Vec::with_capacity(CAT_VERSION_PREFIX.len() + namespace.len() + 5);
    k.extend_from_slice(CAT_VERSION_PREFIX);
    k.extend_from_slice(namespace.as_bytes());
    k.push(b':');
    k.extend_from_slice(&version.to_be_bytes());
    k
}

fn migration_key(namespace: &str) -> Vec<u8> {
    let mut k = Vec::with_capacity(CAT_MIGRATION_PREFIX.len() + namespace.len());
    k.extend_from_slice(CAT_MIGRATION_PREFIX);
    k.extend_from_slice(namespace.as_bytes());
    k
}

fn verified_key(namespace: &str) -> Vec<u8> {
    let mut k = Vec::with_capacity(CAT_VERIFIED_PREFIX.len() + namespace.len());
    k.extend_from_slice(CAT_VERIFIED_PREFIX);
    k.extend_from_slice(namespace.as_bytes());
    k
}

fn validate_schema_bytes(schema_bytes: &[u8], expected: &[u8; 32]) -> Result<(), MembusError> {
    if schema_bytes.len() > MAX_SCHEMA_BYTES {
        return Err(MembusError::InvalidArgument(format!(
            "schema_bytes length {} exceeds maximum {MAX_SCHEMA_BYTES}",
            schema_bytes.len()
        )));
    }
    let actual: [u8; 32] = Sha256::digest(schema_bytes).into();
    if actual != *expected {
        return Err(MembusError::InvalidArgument(
            "schema_sha256 does not match SHA-256 of schema_bytes".to_owned(),
        ));
    }
    Ok(())
}

fn encode_descriptor(desc: &CollectionDescriptor) -> Result<Vec<u8>, MembusError> {
    serde_json::to_vec(desc)
        .map_err(|err| MembusError::Storage(format!("encode collection descriptor failed: {err}")))
}

fn decode_descriptor(raw: &[u8]) -> Result<CollectionDescriptor, MembusError> {
    let mut desc: CollectionDescriptor = serde_json::from_slice(raw)
        .map_err(|err| MembusError::Corruption(format!("corrupt collection descriptor: {err}")))?;
    // Normalize legacy persisted descriptors that predate `compatible_versions` / `compatibility_mode`.
    if desc.compatibility_mode == CompatibilityMode::Strict && desc.compatible_versions.is_empty() {
        desc.compatible_versions = vec![desc.schema_version];
    }
    Ok(desc)
}
