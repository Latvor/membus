pub mod tenant;

pub use tenant::{
    extract_tenant_id, tenant_grant, tenant_namespace, tenant_namespace_pattern,
    tenant_token_binding, validate_tenant_id, validate_workspace_slug, AuthStore,
    MAX_TENANT_ID_LEN, MAX_WORKSPACE_SLUG_LEN, MIN_TENANT_TOKEN_LEN, TENANT_NAMESPACE_PREFIX,
};

use std::collections::{BTreeSet, HashSet};
use std::sync::Arc;

use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::index::validate_index_id;
use crate::storage::codec::encode_kv_key;
use crate::storage::rocksdb_kv::helpers::{
    decode_lease_record, encode_lease_record, lease_matches_active, LeaseRecord,
};
use crate::storage::StorageEngine;
use crate::types::{
    validate_key, validate_namespace, AclGrant, AuthMode, IndexMutations, LeaseGrant, LeaseInfo,
    MembusError, Permission, Principal,
};

/// Maximum permitted lease TTL (24 hours).
pub const MAX_LEASE_TTL_MS: u64 = 24 * 60 * 60 * 1000;

/// Token-to-principal binding configured in [`AuthConfig`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenBinding {
    pub token: String,
    pub principal: Principal,
}

/// Authentication & ACL configuration shared across binary sockets and HTTP/WS/SSE.
///
/// With `mode: "SelectedWrites"`, set `protected_namespaces` to a nonempty array
/// of exact names. Reads stay public. Every protected mutation needs a matching
/// Write or Admin grant, including secondary targets in other namespaces.
/// Namespace administration requires Admin. Include an unprefixed global Admin
/// binding for future control changes. A reload replaces names and tokens together
/// via `POST /v2/admin/auth` with the current `expected_generation` (initially 1).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthConfig {
    pub mode: AuthMode,
    pub tokens: Vec<TokenBinding>,
    /// Exact names, never ACL patterns. The list and token bindings reload together.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub protected_namespaces: BTreeSet<String>,
}

impl AuthConfig {
    pub fn disabled() -> Self {
        Self::default()
    }

    pub fn enforced(tokens: Vec<TokenBinding>) -> Self {
        Self {
            mode: AuthMode::Enforced,
            tokens,
            ..Self::default()
        }
    }

    /// Enforce write grants on exact namespaces and require global Admin for control changes.
    pub fn selected_writes(
        protected_namespaces: impl IntoIterator<Item = String>,
        tokens: Vec<TokenBinding>,
    ) -> Result<Self, MembusError> {
        let config = Self {
            mode: AuthMode::SelectedWrites,
            protected_namespaces: protected_namespaces.into_iter().collect(),
            tokens,
        };
        config.validate()?;
        Ok(config)
    }

    /// Construct an enforced [`AuthConfig`] after verifying token uniqueness and non-empty fields.
    pub fn try_enforced(tokens: Vec<TokenBinding>) -> Result<Self, MembusError> {
        let cfg = Self::enforced(tokens);
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validate that every token binding has a non-empty token and principal ID and that
    /// no two bindings share the same SHA-256 token digest.
    pub fn validate(&self) -> Result<(), MembusError> {
        let selected = self.mode == AuthMode::SelectedWrites;
        let has_targets = !self.protected_namespaces.is_empty();
        if selected != has_targets {
            return Err(MembusError::InvalidArgument(
                "protected_namespaces must be nonempty only in SelectedWrites mode".into(),
            ));
        }
        for namespace in &self.protected_namespaces {
            validate_namespace(namespace)?;
            if namespace.contains('*') || namespace.trim().is_empty() {
                return Err(MembusError::InvalidArgument(
                    "protected_namespaces requires exact namespace names".into(),
                ));
            }
        }
        let mut seen: HashSet<[u8; 32]> = HashSet::with_capacity(self.tokens.len());
        for binding in &self.tokens {
            if binding.token.is_empty() {
                return Err(MembusError::InvalidArgument(
                    "auth config contains an empty token binding".to_owned(),
                ));
            }
            if binding.principal.id.trim().is_empty() {
                return Err(MembusError::InvalidArgument(
                    "auth config token binding has an empty principal_id".to_owned(),
                ));
            }
            for grant in &binding.principal.grants {
                validate_grant(grant)?;
            }
            let digest: [u8; 32] = Sha256::digest(binding.token.as_bytes()).into();
            if !seen.insert(digest) {
                return Err(MembusError::InvalidArgument(
                    "auth config contains duplicate token bindings".to_owned(),
                ));
            }
        }
        Ok(())
    }

    pub fn mode(&self) -> AuthMode {
        self.mode
    }

    fn requires_grant(&self, namespace: Option<&str>, permission: Permission) -> bool {
        match self.mode {
            AuthMode::Disabled => false,
            AuthMode::Enforced => true,
            AuthMode::SelectedWrites => {
                permission != Permission::Read
                    && (self.protected_namespaces.is_empty()
                        || namespace.is_none_or(|ns| self.protected_namespaces.contains(ns)))
            }
        }
    }

    /// Replication normally needs global Admin. In selected mode, an operation
    /// confined to open namespaces retains the disabled-mode behavior. Opaque
    /// receipts and operations spanning the resident remain global.
    pub(crate) fn authorize_replication<'a>(
        &self,
        principal: Option<&Principal>,
        mut targets: impl Iterator<Item = &'a str>,
    ) -> Result<(), MembusError> {
        if self.mode == AuthMode::SelectedWrites
            && targets.all(|ns| !self.requires_grant(Some(ns), Permission::Admin))
        {
            return Ok(());
        }
        self.authorize_admin(principal, None)
    }

    /// Require that a principal is authenticated when `AuthMode::Enforced`.
    pub fn require_authenticated(&self, principal: Option<&Principal>) -> Result<(), MembusError> {
        if self.mode != AuthMode::Enforced {
            return Ok(());
        }
        if principal.is_some() {
            Ok(())
        } else {
            Err(MembusError::Unauthorized(
                "authentication required".to_owned(),
            ))
        }
    }

    /// Authorize `required` permission over a half-open key range `[start_key, end_key)`.
    pub fn authorize_range(
        &self,
        principal: Option<&Principal>,
        namespace: &str,
        start_key: &[u8],
        end_key: &[u8],
        required: Permission,
    ) -> Result<(), MembusError> {
        if !self.requires_grant(Some(namespace), required) {
            return Ok(());
        }
        let principal = principal
            .ok_or_else(|| MembusError::Unauthorized("authentication required".to_owned()))?;
        for grant in &principal.grants {
            if grant.permissions.contains(&Permission::WriteGraphEdges) {
                continue;
            }
            if !namespace_matches(&grant.namespace_pattern, namespace) {
                continue;
            }
            if !permission_satisfied(&grant.permissions, required) {
                continue;
            }
            if grant.key_prefix.is_empty() {
                return Ok(());
            }
            if start_key.starts_with(&grant.key_prefix)
                && !end_key.is_empty()
                && end_key.starts_with(&grant.key_prefix)
            {
                return Ok(());
            }
        }
        Err(MembusError::Unauthorized(format!(
            "principal '{}' lacks {:?} range access to namespace '{}'",
            principal.id, required, namespace
        )))
    }

    /// Authenticate a bearer token using constant-time byte comparison across all bindings.
    pub fn authenticate_token(
        &self,
        token: Option<&str>,
    ) -> Result<Option<Principal>, MembusError> {
        match self.mode {
            AuthMode::Disabled => Ok(None),
            AuthMode::SelectedWrites if token.is_none() => Ok(None),
            AuthMode::SelectedWrites | AuthMode::Enforced => {
                let candidate = token
                    .ok_or_else(|| MembusError::Unauthorized("missing bearer token".to_owned()))?;
                if candidate.is_empty() {
                    return Err(MembusError::Unauthorized("empty bearer token".to_owned()));
                }
                let candidate_hash: [u8; 32] = Sha256::digest(candidate.as_bytes()).into();
                let mut matched: Option<Principal> = None;
                for binding in &self.tokens {
                    let expected_hash: [u8; 32] = Sha256::digest(binding.token.as_bytes()).into();
                    let eq = bool::from(candidate_hash.ct_eq(&expected_hash));
                    if eq {
                        matched = Some(binding.principal.clone());
                    }
                }
                matched
                    .map(Some)
                    .ok_or_else(|| MembusError::Unauthorized("invalid bearer token".to_owned()))
            }
        }
    }

    /// Re-resolve a principal by the SHA-256 digest of its previously authenticated bearer token.
    pub fn authenticate_digest(&self, digest: &[u8; 32]) -> Result<Option<Principal>, MembusError> {
        match self.mode {
            AuthMode::Disabled => Ok(None),
            AuthMode::SelectedWrites | AuthMode::Enforced => {
                let mut matched: Option<Principal> = None;
                for binding in &self.tokens {
                    let expected_hash: [u8; 32] = Sha256::digest(binding.token.as_bytes()).into();
                    if bool::from(digest.ct_eq(&expected_hash)) {
                        matched = Some(binding.principal.clone());
                    }
                }
                matched.map(Some).ok_or_else(|| {
                    MembusError::Unauthorized("revoked or unknown bearer token".to_owned())
                })
            }
        }
    }

    /// Authorize `required` permission on `(namespace, key)` for an authenticated principal.
    pub fn authorize(
        &self,
        principal: Option<&Principal>,
        namespace: &str,
        key: &[u8],
        required: Permission,
    ) -> Result<(), MembusError> {
        if !self.requires_grant(Some(namespace), required) {
            return Ok(());
        }
        let principal = principal
            .ok_or_else(|| MembusError::Unauthorized("authentication required".to_owned()))?;
        for grant in &principal.grants {
            if grant.permissions.contains(&Permission::WriteGraphEdges) {
                continue;
            }
            if !namespace_matches(&grant.namespace_pattern, namespace) {
                continue;
            }
            if !grant.key_prefix.is_empty() && !key.starts_with(&grant.key_prefix) {
                continue;
            }
            if permission_satisfied(&grant.permissions, required) {
                return Ok(());
            }
        }
        Err(MembusError::Unauthorized(format!(
            "principal '{}' lacks {:?} access to namespace '{}'",
            principal.id, required, namespace
        )))
    }

    /// Authorize an administrative operation globally (`namespace = None`) or scoped to a namespace.
    pub fn authorize_admin(
        &self,
        principal: Option<&Principal>,
        namespace: Option<&str>,
    ) -> Result<(), MembusError> {
        if !self.requires_grant(namespace, Permission::Admin) {
            return Ok(());
        }
        let principal = principal.ok_or_else(|| {
            MembusError::Unauthorized("authentication required for admin operation".to_owned())
        })?;
        for grant in &principal.grants {
            if grant.permissions.contains(&Permission::WriteGraphEdges) {
                continue;
            }
            let ns_ok = match namespace {
                Some(ns) => namespace_matches(&grant.namespace_pattern, ns),
                None => grant.namespace_pattern == "*",
            };
            if ns_ok
                && grant.key_prefix.is_empty()
                && grant.permissions.contains(&Permission::Admin)
            {
                return Ok(());
            }
        }
        Err(MembusError::Unauthorized(format!(
            "principal '{}' lacks Admin authorization",
            principal.id
        )))
    }

    /// Authorize a single graph edge mutation in `(namespace, index_id)`.
    ///
    /// Permits either an explicit `Permission::WriteGraphEdges` grant matching `namespace`
    /// with exact `key_prefix == index_id.as_bytes()`, or legacy `Permission::Write`/`Admin`
    /// authorization on both `src_id` and `dst_id` (backwards-compatible static endpoint pins).
    pub fn authorize_graph_edge(
        &self,
        principal: Option<&Principal>,
        namespace: &str,
        index_id: &str,
        src_id: &[u8],
        dst_id: &[u8],
    ) -> Result<(), MembusError> {
        if !self.requires_grant(Some(namespace), Permission::Write) {
            return Ok(());
        }
        validate_index_id(index_id)?;
        let principal = principal
            .ok_or_else(|| MembusError::Unauthorized("authentication required".to_owned()))?;
        let index_bytes = index_id.as_bytes();
        if principal.grants.iter().any(|grant| {
            namespace_matches(&grant.namespace_pattern, namespace)
                && grant.permissions.contains(&Permission::WriteGraphEdges)
                && !grant.key_prefix.is_empty()
                && grant.key_prefix == index_bytes
        }) {
            return Ok(());
        }
        self.authorize(Some(principal), namespace, src_id, Permission::Write)?;
        self.authorize(Some(principal), namespace, dst_id, Permission::Write)?;
        Ok(())
    }

    /// Authorize additive catalog index declaration in `(namespace, index_id)`.
    ///
    /// Permits namespace/global `Permission::Admin`, an exact-index `Permission::WriteGraphEdges`
    /// grant (`key_prefix == index_id.as_bytes()`), or a namespace-wide `Permission::Write` grant
    /// (`key_prefix.is_empty()`). Never accepts prefix-scoped KV writes or wildcard index grants.
    pub fn authorize_declare_index(
        &self,
        principal: Option<&Principal>,
        namespace: &str,
        index_id: &str,
    ) -> Result<(), MembusError> {
        if !self.requires_grant(Some(namespace), Permission::Write) {
            return Ok(());
        }
        validate_index_id(index_id)?;
        let principal = principal
            .ok_or_else(|| MembusError::Unauthorized("authentication required".to_owned()))?;
        let index_bytes = index_id.as_bytes();
        let allowed = principal.grants.iter().any(|grant| {
            if !namespace_matches(&grant.namespace_pattern, namespace) {
                return false;
            }
            if grant.permissions.contains(&Permission::WriteGraphEdges) {
                return !grant.key_prefix.is_empty() && grant.key_prefix == index_bytes;
            }
            grant.key_prefix.is_empty()
                && (grant.permissions.contains(&Permission::Admin)
                    || grant.permissions.contains(&Permission::Write))
        });
        if allowed {
            Ok(())
        } else {
            Err(MembusError::Unauthorized(format!(
                "principal '{}' lacks index declaration access for '{index_id}' in namespace '{namespace}'",
                principal.id
            )))
        }
    }

    /// Authorize write permissions on all graph edges referenced by `indexes`.
    pub(crate) fn authorize_index_mutations(
        &self,
        principal: Option<&Principal>,
        namespace: &str,
        indexes: &IndexMutations,
    ) -> Result<(), MembusError> {
        if !self.requires_grant(Some(namespace), Permission::Write) {
            return Ok(());
        }
        for edge in &indexes.edges {
            self.authorize_graph_edge(
                principal,
                namespace,
                &edge.index_id,
                &edge.src_id,
                &edge.dst_id,
            )?;
        }
        Ok(())
    }
}

/// Validate a single ACL grant, enforcing strict exact-index scoping for `WriteGraphEdges`.
pub(crate) fn validate_grant(grant: &AclGrant) -> Result<(), MembusError> {
    if !grant.permissions.contains(&Permission::WriteGraphEdges) {
        return Ok(());
    }
    if !grant
        .permissions
        .iter()
        .all(|p| *p == Permission::WriteGraphEdges)
    {
        return Err(MembusError::InvalidArgument(
            "WriteGraphEdges grants must not be combined with Read, Write, or Admin".to_owned(),
        ));
    }
    if grant.namespace_pattern.trim().is_empty() || grant.namespace_pattern == "*" {
        return Err(MembusError::InvalidArgument(
            "WriteGraphEdges grants require a scoped namespace_pattern".to_owned(),
        ));
    }
    let index_id = std::str::from_utf8(&grant.key_prefix).map_err(|_| {
        MembusError::InvalidArgument(
            "WriteGraphEdges grant key_prefix must be a valid UTF-8 index_id".to_owned(),
        )
    })?;
    validate_index_id(index_id)?;
    if index_id.contains('*')
        || index_id
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(MembusError::InvalidArgument(format!(
            "WriteGraphEdges grant requires an exact index_id without wildcards or whitespace: '{index_id}'"
        )));
    }
    Ok(())
}

/// Match a namespace against an ACL grant pattern.
///
/// Canonical tenant wildcard grants (`t:<tenant_id>:*`) match a namespace if and only if
/// [`extract_tenant_id`] attributes that namespace to `<tenant_id>`, ensuring every namespace
/// granted to a tenant principal obeys the canonical `t:<tenant_id>:<workspace>` grammar.
fn namespace_matches(pattern: &str, namespace: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    if let Some(rest) = pattern
        .strip_prefix(TENANT_NAMESPACE_PREFIX)
        .and_then(|s| s.strip_suffix(":*"))
    {
        if validate_tenant_id(rest).is_ok() {
            return extract_tenant_id(namespace) == Some(rest);
        }
    }
    if let Some(prefix) = pattern.strip_suffix('*') {
        return namespace.starts_with(prefix);
    }
    pattern == namespace
}

fn permission_satisfied(granted: &[Permission], required: Permission) -> bool {
    granted.contains(&required) || granted.contains(&Permission::Admin)
}

/// Per-resource atomic fenced lease manager backed by `lease` CF (`OptimisticTransactionDB`).
///
/// In-process lease timing is anchored monotonically to prevent NTP/wall-clock jumps from
/// extending or prematurely expiring active leases, while persisting epoch-ms deadlines
/// across process restarts. Lease secret tokens are drawn from OS CSPRNG (`ring::rand::SystemRandom`).
pub struct LeaseManager {
    storage: Arc<dyn StorageEngine>,
    rng: SystemRandom,
}

impl LeaseManager {
    pub fn new(storage: Arc<dyn StorageEngine>) -> Self {
        Self {
            storage,
            rng: SystemRandom::new(),
        }
    }

    /// Monotonically advancing millisecond clock shared with storage-level `T_L` lease checks.
    pub fn monotonic_now_ms(&self) -> u64 {
        self.storage.monotonic_now_ms()
    }

    fn generate_lease_token(&self) -> Result<String, MembusError> {
        let mut raw = [0u8; 32];
        self.rng.fill(&mut raw).map_err(|_| {
            MembusError::Storage("CSPRNG failure generating lease token".to_owned())
        })?;
        Ok(hex_encode(&raw))
    }

    /// Acquire an exclusive fenced lease for `(namespace, resource)`.
    ///
    /// Rejects ANY active non-expired, unreleased lease with [`MembusError::LeaseHeld`],
    /// even if the caller echoes the active `holder` name (active holders MUST renew via
    /// `renew_lease` proving `(generation, token)`). Reclaims expired or released leases
    /// with a strictly monotonic `generation`.
    pub fn acquire_lease(
        &self,
        namespace: &str,
        resource: &str,
        holder: &str,
        ttl_ms: u64,
    ) -> Result<LeaseGrant, MembusError> {
        self.acquire_lease_with_recovery(namespace, resource, holder, ttl_ms, None)
    }

    pub(crate) fn acquire_lease_with_recovery(
        &self,
        namespace: &str,
        resource: &str,
        holder: &str,
        ttl_ms: u64,
        recovery_digest: Option<[u8; 32]>,
    ) -> Result<LeaseGrant, MembusError> {
        validate_lease_inputs(namespace, resource, holder, ttl_ms)?;
        let key = encode_kv_key(namespace, resource.as_bytes());

        for _ in 0..16 {
            let prev_raw = self.storage.lease_get(&key)?;
            let prev: Option<LeaseRecord> = match &prev_raw {
                Some(bytes) => Some(decode_lease_record(bytes)?),
                None => None,
            };
            let now = self.monotonic_now_ms();

            if let Some(rec) = &prev {
                if !rec.released && rec.expires_at_ms > now {
                    let matches = rec
                        .recovery_digest
                        .zip(recovery_digest)
                        .is_some_and(|(stored, supplied)| bool::from(stored.ct_eq(&supplied)));
                    if matches && rec.holder == holder {
                        return Ok(LeaseGrant {
                            namespace: namespace.to_owned(),
                            resource: resource.to_owned(),
                            holder: rec.holder.clone(),
                            generation: rec.generation,
                            token: rec.token.clone(),
                            expires_at_ms: rec.expires_at_ms,
                        });
                    }
                    return Err(MembusError::LeaseHeld {
                        resource: resource.to_owned(),
                        holder: rec.holder.clone(),
                        generation: rec.generation,
                        expires_at_ms: rec.expires_at_ms,
                    });
                }
            }

            let generation = prev.as_ref().map_or(1, |r| r.generation.saturating_add(1));
            let token = self.generate_lease_token()?;
            let expires_at_ms = now.saturating_add(ttl_ms);
            let next = LeaseRecord {
                holder: holder.to_owned(),
                generation,
                token: token.clone(),
                expires_at_ms,
                released: false,
                recovery_digest,
            };
            let encoded = encode_lease_record(&next)?;

            match self.storage.lease_cas(&key, prev_raw.as_deref(), &encoded) {
                Ok(()) => {
                    return Ok(LeaseGrant {
                        namespace: namespace.to_owned(),
                        resource: resource.to_owned(),
                        holder: holder.to_owned(),
                        generation,
                        token,
                        expires_at_ms,
                    });
                }
                Err(MembusError::TxConflict(_)) => continue,
                Err(err) => return Err(err),
            }
        }

        Err(MembusError::TxConflict(format!(
            "lease acquire contention on '{resource}'"
        )))
    }

    /// Extend an active lease matching `(holder, generation, token)`.
    pub fn renew_lease(
        &self,
        namespace: &str,
        resource: &str,
        holder: &str,
        generation: u64,
        token: &str,
        ttl_ms: u64,
    ) -> Result<LeaseGrant, MembusError> {
        validate_lease_inputs(namespace, resource, holder, ttl_ms)?;
        let key = encode_kv_key(namespace, resource.as_bytes());

        for _ in 0..16 {
            let prev_raw = self.storage.lease_get(&key)?;
            let Some(bytes) = &prev_raw else {
                return Err(MembusError::NotFound(format!(
                    "lease '{resource}' does not exist"
                )));
            };
            let prev = decode_lease_record(bytes)?;
            let now = self.monotonic_now_ms();

            if prev.released {
                return Err(MembusError::NotFound(format!(
                    "lease '{resource}' is inactive (already released at generation {})",
                    prev.generation
                )));
            }
            if prev.expires_at_ms <= now {
                return Err(MembusError::NotFound(format!(
                    "lease '{resource}' is inactive (expired at generation {})",
                    prev.generation
                )));
            }
            if !lease_matches_active(&prev, holder, generation, token, now) {
                return Err(MembusError::LeaseHeld {
                    resource: resource.to_owned(),
                    holder: prev.holder,
                    generation: prev.generation,
                    expires_at_ms: prev.expires_at_ms,
                });
            }

            let expires_at_ms = now.saturating_add(ttl_ms);
            let next = LeaseRecord {
                holder: prev.holder.clone(),
                generation: prev.generation,
                token: prev.token.clone(),
                expires_at_ms,
                released: false,
                recovery_digest: prev.recovery_digest,
            };
            let encoded = encode_lease_record(&next)?;

            match self.storage.lease_cas(&key, prev_raw.as_deref(), &encoded) {
                Ok(()) => {
                    return Ok(LeaseGrant {
                        namespace: namespace.to_owned(),
                        resource: resource.to_owned(),
                        holder: next.holder,
                        generation: next.generation,
                        token: next.token,
                        expires_at_ms,
                    });
                }
                Err(MembusError::TxConflict(_)) => continue,
                Err(err) => return Err(err),
            }
        }

        Err(MembusError::TxConflict(format!(
            "lease renew contention on '{resource}'"
        )))
    }

    /// Explicitly release an active lease while preserving monotonic `generation` history.
    pub fn release_lease(
        &self,
        namespace: &str,
        resource: &str,
        holder: &str,
        generation: u64,
        token: &str,
    ) -> Result<(), MembusError> {
        validate_namespace(namespace)?;
        validate_key(resource.as_bytes())?;
        validate_key(holder.as_bytes())?;
        let key = encode_kv_key(namespace, resource.as_bytes());

        for _ in 0..16 {
            let prev_raw = self.storage.lease_get(&key)?;
            let Some(bytes) = &prev_raw else {
                return Err(MembusError::NotFound(format!(
                    "lease '{resource}' does not exist"
                )));
            };
            let prev = decode_lease_record(bytes)?;
            let now = self.monotonic_now_ms();

            if prev.released {
                return Err(MembusError::NotFound(format!(
                    "lease '{resource}' is inactive (already released at generation {})",
                    prev.generation
                )));
            }
            if prev.expires_at_ms <= now {
                return Err(MembusError::NotFound(format!(
                    "lease '{resource}' is inactive (expired at generation {})",
                    prev.generation
                )));
            }
            if !lease_matches_active(&prev, holder, generation, token, now) {
                return Err(MembusError::LeaseHeld {
                    resource: resource.to_owned(),
                    holder: prev.holder,
                    generation: prev.generation,
                    expires_at_ms: prev.expires_at_ms,
                });
            }

            let next = LeaseRecord {
                holder: prev.holder,
                generation: prev.generation,
                token: String::new(),
                expires_at_ms: 0,
                released: true,
                recovery_digest: None,
            };
            let encoded = encode_lease_record(&next)?;

            match self.storage.lease_cas(&key, prev_raw.as_deref(), &encoded) {
                Ok(()) => return Ok(()),
                Err(MembusError::TxConflict(_)) => continue,
                Err(err) => return Err(err),
            }
        }

        Err(MembusError::TxConflict(format!(
            "lease release contention on '{resource}'"
        )))
    }

    /// Inspect public metadata for the currently active lease (never exposes secret `token`).
    pub fn inspect_lease(
        &self,
        namespace: &str,
        resource: &str,
    ) -> Result<Option<LeaseInfo>, MembusError> {
        validate_namespace(namespace)?;
        validate_key(resource.as_bytes())?;
        let key = encode_kv_key(namespace, resource.as_bytes());
        let Some(bytes) = self.storage.lease_get(&key)? else {
            return Ok(None);
        };
        let rec = decode_lease_record(&bytes)?;
        if rec.released || rec.expires_at_ms <= self.monotonic_now_ms() {
            return Ok(None);
        }
        Ok(Some(LeaseInfo {
            namespace: namespace.to_owned(),
            resource: resource.to_owned(),
            holder: rec.holder,
            generation: rec.generation,
            expires_at_ms: rec.expires_at_ms,
        }))
    }

    /// Validate whether `(holder, generation, token)` currently holds an active unexpired lease.
    pub fn validate_lease(
        &self,
        namespace: &str,
        resource: &str,
        holder: &str,
        generation: u64,
        token: &str,
    ) -> Result<bool, MembusError> {
        validate_namespace(namespace)?;
        validate_key(resource.as_bytes())?;
        let key = encode_kv_key(namespace, resource.as_bytes());
        let Some(bytes) = self.storage.lease_get(&key)? else {
            return Ok(false);
        };
        let rec = decode_lease_record(&bytes)?;
        Ok(lease_matches_active(
            &rec,
            holder,
            generation,
            token,
            self.monotonic_now_ms(),
        ))
    }
}

fn validate_lease_inputs(
    namespace: &str,
    resource: &str,
    holder: &str,
    ttl_ms: u64,
) -> Result<(), MembusError> {
    validate_namespace(namespace)?;
    validate_key(resource.as_bytes())?;
    validate_key(holder.as_bytes())?;
    if ttl_ms == 0 || ttl_ms > MAX_LEASE_TTL_MS {
        return Err(MembusError::InvalidArgument(format!(
            "lease ttl_ms {ttl_ms} must be in 1..={MAX_LEASE_TTL_MS}"
        )));
    }
    Ok(())
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}
