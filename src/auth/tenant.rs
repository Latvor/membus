//! Multi-tenant namespace scoping (`t:<tenant_id>:<workspace>`) and hot-reloadable `AuthStore`.
use std::collections::{HashMap, HashSet};
use std::ops::Deref;
use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};
use std::sync::Arc;

use parking_lot::{RwLock, RwLockReadGuard};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::sync::watch;

use crate::auth::{AuthConfig, TokenBinding};
use crate::types::{
    AclGrant, AuthMode, ExpectedVersion, IndexMutations, MembusError, Permission, Principal,
    SearchLogOp,
};

pub const TENANT_NAMESPACE_PREFIX: &str = "t:";
pub const MAX_TENANT_ID_LEN: usize = 64;
pub const MAX_WORKSPACE_SLUG_LEN: usize = 128;
pub const MIN_TENANT_TOKEN_LEN: usize = 16;

/// Validate a tenant identifier (`[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}`, never containing `:`, `*`, or traversal).
pub fn validate_tenant_id(tenant_id: &str) -> Result<(), MembusError> {
    if tenant_id.is_empty() || tenant_id.len() > MAX_TENANT_ID_LEN {
        return Err(MembusError::InvalidArgument(
            "tenant_id length must be in 1..=64".to_owned(),
        ));
    }
    let bytes = tenant_id.as_bytes();
    if !bytes[0].is_ascii_alphanumeric()
        || !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(MembusError::InvalidArgument(format!(
            "invalid tenant_id '{tenant_id}' (only ASCII alphanumeric, '-', '_' allowed)"
        )));
    }
    Ok(())
}

/// Validate a workspace slug within a tenant (`[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}`, no `..`, `:`, `*`).
pub fn validate_workspace_slug(workspace: &str) -> Result<(), MembusError> {
    if workspace.is_empty() || workspace.len() > MAX_WORKSPACE_SLUG_LEN {
        return Err(MembusError::InvalidArgument(
            "workspace length must be in 1..=128".to_owned(),
        ));
    }
    if workspace.contains("..") || workspace.ends_with('.') {
        return Err(MembusError::InvalidArgument(format!(
            "invalid workspace slug '{workspace}'"
        )));
    }
    let bytes = workspace.as_bytes();
    if !bytes[0].is_ascii_alphanumeric()
        || !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(MembusError::InvalidArgument(format!(
            "invalid workspace slug '{workspace}'"
        )));
    }
    Ok(())
}

/// Construct a tenant-isolated namespace `t:<tenant_id>:<workspace>`.
pub fn tenant_namespace(tenant_id: &str, workspace: &str) -> Result<String, MembusError> {
    validate_tenant_id(tenant_id)?;
    validate_workspace_slug(workspace)?;
    Ok(format!("{TENANT_NAMESPACE_PREFIX}{tenant_id}:{workspace}"))
}

/// Construct a strictly delimited namespace ACL pattern `t:<tenant_id>:*`.
///
/// The trailing colon guarantees tenant `foo` (`t:foo:*`) can never match tenant `foobar` (`t:foobar:ws`).
pub fn tenant_namespace_pattern(tenant_id: &str) -> Result<String, MembusError> {
    validate_tenant_id(tenant_id)?;
    Ok(format!("{TENANT_NAMESPACE_PREFIX}{tenant_id}:*"))
}

/// Extract `tenant_id` from a canonical `t:<tenant_id>:<workspace>` namespace, if valid.
pub fn extract_tenant_id(namespace: &str) -> Option<&str> {
    let rest = namespace.strip_prefix(TENANT_NAMESPACE_PREFIX)?;
    let (tenant, ws) = rest.split_once(':')?;
    if validate_tenant_id(tenant).is_ok() && validate_workspace_slug(ws).is_ok() {
        Some(tenant)
    } else {
        None
    }
}

/// Build a tenant-isolated [`AclGrant`] scoped strictly to `t:<tenant_id>:*`.
pub fn tenant_grant(
    tenant_id: &str,
    permissions: Vec<Permission>,
) -> Result<AclGrant, MembusError> {
    if permissions.is_empty() {
        return Err(MembusError::InvalidArgument(
            "tenant_grant requires at least one permission".to_owned(),
        ));
    }
    if permissions.contains(&Permission::WriteGraphEdges) {
        return Err(MembusError::InvalidArgument(
            "tenant_grant does not accept WriteGraphEdges; use an exact index_id grant".to_owned(),
        ));
    }
    Ok(AclGrant {
        namespace_pattern: tenant_namespace_pattern(tenant_id)?,
        key_prefix: Vec::new(),
        permissions,
    })
}

/// Validate a token secret using the same rules enforced by [`tenant_token_binding`]:
/// at least [`MIN_TENANT_TOKEN_LEN`] bytes, no leading/trailing whitespace, and no
/// whitespace or ASCII control characters.
pub fn validate_token_secret(token: &str) -> Result<(), MembusError> {
    if token.len() < MIN_TENANT_TOKEN_LEN
        || token.trim().len() != token.len()
        || token.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(MembusError::InvalidArgument(format!(
            "token must be at least {MIN_TENANT_TOKEN_LEN} bytes with no whitespace or control characters"
        )));
    }
    Ok(())
}

/// Build a validated tenant-scoped [`TokenBinding`] enforcing minimum secret length and isolation.
pub fn tenant_token_binding(
    token: impl Into<String>,
    principal_id: impl Into<String>,
    tenant_id: &str,
    permissions: Vec<Permission>,
) -> Result<TokenBinding, MembusError> {
    let token = token.into();
    validate_token_secret(&token)?;
    let principal_id = principal_id.into();
    if principal_id.trim().is_empty() {
        return Err(MembusError::InvalidArgument(
            "principal_id must be non-empty".to_owned(),
        ));
    }
    let grant = tenant_grant(tenant_id, permissions)?;
    Ok(TokenBinding {
        token,
        principal: Principal {
            id: principal_id,
            grants: vec![grant],
        },
    })
}

fn encode_auth_mode(mode: AuthMode) -> u8 {
    match mode {
        AuthMode::Disabled => 0,
        AuthMode::Enforced => 1,
        AuthMode::SelectedWrites => 2,
    }
}

fn decode_auth_mode(raw: u8) -> AuthMode {
    match raw {
        1 => AuthMode::Enforced,
        2 => AuthMode::SelectedWrites,
        _ => AuthMode::Disabled,
    }
}

#[derive(Debug)]
struct AuthState {
    config: AuthConfig,
    /// Precomputed SHA-256 token digest -> shared `Principal` for O(1) hot-path authentication
    /// without re-hashing every configured token or deep-cloning `Principal` grants per request.
    token_by_digest: HashMap<[u8; 32], Arc<Principal>>,
    /// O(1) exact-namespace protection lookup mirroring `config.protected_namespaces`.
    protected_namespaces: HashSet<String>,
}

impl AuthState {
    fn from_config(config: AuthConfig) -> Self {
        let mut token_by_digest = HashMap::with_capacity(config.tokens.len());
        for binding in &config.tokens {
            let digest: [u8; 32] = Sha256::digest(binding.token.as_bytes()).into();
            token_by_digest.insert(digest, Arc::new(binding.principal.clone()));
        }
        let protected_namespaces = config.protected_namespaces.iter().cloned().collect();
        Self {
            config,
            token_by_digest,
            protected_namespaces,
        }
    }

    fn requires_grant(&self, namespace: Option<&str>, permission: Permission) -> bool {
        match self.config.mode {
            AuthMode::Disabled => false,
            AuthMode::Enforced => true,
            AuthMode::SelectedWrites => {
                permission != Permission::Read
                    && (self.protected_namespaces.is_empty()
                        || namespace.is_none_or(|ns| self.protected_namespaces.contains(ns)))
            }
        }
    }

    fn lookup_digest(&self, digest: &[u8; 32]) -> Option<Arc<Principal>> {
        let (stored_digest, principal) = self.token_by_digest.get_key_value(digest)?;
        if bool::from(stored_digest.ct_eq(digest)) {
            Some(Arc::clone(principal))
        } else {
            None
        }
    }
}

/// RAII read guard holding the admitted [`AuthConfig`] policy across a blocking storage commit.
#[derive(Debug)]
pub(crate) struct AuthPolicyGuard<'a>(RwLockReadGuard<'a, AuthState>);

impl Deref for AuthPolicyGuard<'_> {
    type Target = AuthConfig;

    fn deref(&self) -> &Self::Target {
        &self.0.config
    }
}

/// Thread-safe, hot-reloadable authentication and ACL store for live token rotation and revocation.
///
/// Supports lock-free-friendly concurrent reads via `parking_lot::RwLock` and precomputed
/// SHA-256 token-digest indexing while allowing control planes to atomically upsert, rotate,
/// revoke, or reload tenant tokens without restarting the resident or dropping active connections.
#[derive(Debug)]
pub struct AuthStore {
    inner: RwLock<AuthState>,
    mode: AtomicU8,
    generation: AtomicU64,
    gen_tx: watch::Sender<u64>,
}

impl AuthStore {
    pub fn new(config: AuthConfig) -> Self {
        let mode = encode_auth_mode(config.mode);
        let (gen_tx, _gen_rx) = watch::channel(1u64);
        Self {
            inner: RwLock::new(AuthState::from_config(config)),
            mode: AtomicU8::new(mode),
            generation: AtomicU64::new(1),
            gen_tx,
        }
    }

    /// Monotonic configuration generation incremented on every effective mutation or reload.
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    /// Subscribe to live [`AuthStore`] generation updates so open streams observe revocation/narrowing.
    pub fn subscribe_generation(&self) -> watch::Receiver<u64> {
        self.gen_tx.subscribe()
    }

    fn publish_generation(&self, next: u64) {
        self.generation.store(next, Ordering::Release);
        self.gen_tx.send_replace(next);
    }

    /// Construct an [`AuthStore`] after verifying `config.validate()` (rejects duplicate token digests).
    pub fn try_new(config: AuthConfig) -> Result<Self, MembusError> {
        config.validate()?;
        Ok(Self::new(config))
    }

    pub fn disabled() -> Self {
        Self::new(AuthConfig::disabled())
    }

    pub fn mode(&self) -> AuthMode {
        decode_auth_mode(self.mode.load(Ordering::Acquire))
    }

    /// Keep the admitted policy in force through the blocking storage commit.
    /// A queued request that crossed a reload must authenticate again.
    pub(crate) fn write_policy(&self, generation: u64) -> Result<AuthPolicyGuard<'_>, MembusError> {
        let policy = self.inner.read();
        if self.generation() != generation {
            return Err(MembusError::Unauthorized(
                "authorization changed before commit".into(),
            ));
        }
        Ok(AuthPolicyGuard(policy))
    }

    /// HTTP clients can carry unrelated credentials on public operations.
    /// Unrecognized credentials confer no grants. Explicit socket login remains strict.
    pub(crate) fn http_principal(
        &self,
        token: Option<&str>,
    ) -> Result<Option<Principal>, MembusError> {
        self.http_principal_arc(token)
            .map(|opt| opt.map(|arc| (*arc).clone()))
    }

    /// Zero-clone HTTP principal resolution sharing `Arc<Principal>` from the precompiled index.
    pub(crate) fn http_principal_arc(
        &self,
        token: Option<&str>,
    ) -> Result<Option<Arc<Principal>>, MembusError> {
        match self.mode() {
            AuthMode::Disabled => return Ok(None),
            AuthMode::SelectedWrites if token.is_none() => return Ok(None),
            _ => {}
        }
        let candidate_hash = token
            .filter(|c| !c.is_empty())
            .map(|c| -> [u8; 32] { Sha256::digest(c.as_bytes()).into() });
        let state = self.inner.read();
        match state.config.mode {
            AuthMode::Disabled => Ok(None),
            AuthMode::SelectedWrites => {
                let Some(digest) = candidate_hash else {
                    return Ok(None);
                };
                Ok(state.lookup_digest(&digest))
            }
            AuthMode::Enforced => {
                let Some(candidate) = token else {
                    return Err(MembusError::Unauthorized(
                        "missing bearer token".to_owned(),
                    ));
                };
                if candidate.is_empty() {
                    return Err(MembusError::Unauthorized("empty bearer token".to_owned()));
                }
                let digest =
                    candidate_hash.unwrap_or_else(|| Sha256::digest(candidate.as_bytes()).into());
                state
                    .lookup_digest(&digest)
                    .map(Some)
                    .ok_or_else(|| MembusError::Unauthorized("invalid bearer token".to_owned()))
            }
        }
    }

    /// Snapshot the current [`AuthConfig`].
    pub fn snapshot(&self) -> AuthConfig {
        self.inner.read().config.clone()
    }

    pub(crate) fn check_expected_generation(
        &self,
        expected: Option<u64>,
    ) -> Result<u64, MembusError> {
        let current = self.generation.load(Ordering::Acquire);
        if let Some(exp) = expected {
            if exp != current {
                return Err(MembusError::Conflict {
                    namespace: "_admin:auth".to_owned(),
                    key: b"generation".to_vec(),
                    expected: ExpectedVersion::Version(exp),
                    actual: Some(current),
                });
            }
        }
        Ok(current)
    }

    /// Atomically replace the active [`AuthConfig`] after validating token uniqueness.
    pub fn try_reload(&self, new_config: AuthConfig) -> Result<(), MembusError> {
        self.reload_if_generation(Some(self.generation()), new_config)
            .map(|_| ())
    }

    /// Atomically replace the active [`AuthConfig`] when `expected_generation` matches.
    /// Transitions into, out of, or within selected enforcement require a generation.
    pub fn reload_if_generation(
        &self,
        expected_generation: Option<u64>,
        new_config: AuthConfig,
    ) -> Result<u64, MembusError> {
        new_config.validate()?;
        let next_mode = encode_auth_mode(new_config.mode);
        let next_state = AuthState::from_config(new_config);
        let mut guard = self.inner.write();
        let current = self.check_expected_generation(expected_generation)?;
        if expected_generation.is_none()
            && (guard.config.mode == AuthMode::SelectedWrites
                || next_state.config.mode == AuthMode::SelectedWrites)
        {
            return Err(MembusError::InvalidArgument(
                "expected_generation is required for SelectedWrites".into(),
            ));
        }
        *guard = next_state;
        self.mode.store(next_mode, Ordering::Release);
        let next = current.saturating_add(1);
        self.publish_generation(next);
        Ok(next)
    }

    /// Atomically replace the active [`AuthConfig`], rejecting configs with duplicate token digests.
    pub fn reload(&self, new_config: AuthConfig) -> Result<(), MembusError> {
        self.try_reload(new_config)
    }

    /// Validate and upsert a token binding, replacing any matching binding uniquely.
    pub fn upsert_token(&self, binding: TokenBinding) -> Result<(), MembusError> {
        self.upsert_token_if_generation(None, binding).map(|_| ())
    }

    /// Validate and upsert a token binding when `expected_generation` matches.
    pub fn upsert_token_if_generation(
        &self,
        expected_generation: Option<u64>,
        binding: TokenBinding,
    ) -> Result<u64, MembusError> {
        validate_token_secret(&binding.token)?;
        if binding.principal.id.trim().is_empty() {
            return Err(MembusError::InvalidArgument(
                "token binding must have a non-empty principal_id".to_owned(),
            ));
        }
        for grant in &binding.principal.grants {
            crate::auth::validate_grant(grant)?;
        }
        let digest: [u8; 32] = Sha256::digest(binding.token.as_bytes()).into();
        let principal_arc = Arc::new(binding.principal.clone());
        let mut guard = self.inner.write();
        let current = self.check_expected_generation(expected_generation)?;
        guard
            .config
            .tokens
            .retain(|b| !bool::from(b.token.as_bytes().ct_eq(binding.token.as_bytes())));
        guard.config.tokens.push(binding);
        guard.token_by_digest.insert(digest, principal_arc);
        let next = current.saturating_add(1);
        self.publish_generation(next);
        Ok(next)
    }

    /// Revoke a token binding immediately; returns `true` iff a matching token was removed.
    pub fn revoke_token(&self, token: &str) -> bool {
        self.revoke_token_if_generation(None, token)
            .map(|(removed, _)| removed)
            .unwrap_or(false)
    }

    /// Revoke a token binding when `expected_generation` matches; returns `(removed, new_generation)`.
    pub fn revoke_token_if_generation(
        &self,
        expected_generation: Option<u64>,
        token: &str,
    ) -> Result<(bool, u64), MembusError> {
        let digest: [u8; 32] = Sha256::digest(token.as_bytes()).into();
        let mut guard = self.inner.write();
        let current = self.check_expected_generation(expected_generation)?;
        if token.is_empty() {
            return Ok((false, current));
        }
        let before = guard.config.tokens.len();
        guard
            .config
            .tokens
            .retain(|b| !bool::from(b.token.as_bytes().ct_eq(token.as_bytes())));
        let removed = guard.config.tokens.len() < before;
        let next = if removed {
            guard.token_by_digest.remove(&digest);
            let g = current.saturating_add(1);
            self.publish_generation(g);
            g
        } else {
            current
        };
        Ok((removed, next))
    }

    /// Revoke all tokens belonging to `principal_id`; returns number of revoked bindings.
    pub fn revoke_principal(&self, principal_id: &str) -> usize {
        self.revoke_principal_if_generation(None, principal_id)
            .map(|(count, _)| count)
            .unwrap_or(0)
    }

    /// Revoke all tokens belonging to `principal_id` when `expected_generation` matches.
    pub fn revoke_principal_if_generation(
        &self,
        expected_generation: Option<u64>,
        principal_id: &str,
    ) -> Result<(usize, u64), MembusError> {
        let mut guard = self.inner.write();
        let current = self.check_expected_generation(expected_generation)?;
        let before = guard.config.tokens.len();
        guard
            .config
            .tokens
            .retain(|b| b.principal.id != principal_id);
        let removed = before - guard.config.tokens.len();
        let next = if removed > 0 {
            guard
                .token_by_digest
                .retain(|_, principal| principal.id != principal_id);
            let g = current.saturating_add(1);
            self.publish_generation(g);
            g
        } else {
            current
        };
        Ok((removed, next))
    }

    pub fn require_authenticated(&self, principal: Option<&Principal>) -> Result<(), MembusError> {
        if self.mode() != AuthMode::Enforced {
            return Ok(());
        }
        self.inner.read().config.require_authenticated(principal)
    }

    pub fn authenticate_token(
        &self,
        token: Option<&str>,
    ) -> Result<Option<Principal>, MembusError> {
        match self.mode() {
            AuthMode::Disabled => return Ok(None),
            AuthMode::SelectedWrites if token.is_none() => return Ok(None),
            _ => {}
        }
        let candidate_hash = token
            .filter(|c| !c.is_empty())
            .map(|c| -> [u8; 32] { Sha256::digest(c.as_bytes()).into() });
        let state = self.inner.read();
        match state.config.mode {
            AuthMode::Disabled => Ok(None),
            AuthMode::SelectedWrites if token.is_none() => Ok(None),
            AuthMode::SelectedWrites | AuthMode::Enforced => {
                let candidate = token.ok_or_else(|| {
                    MembusError::Unauthorized("missing bearer token".to_owned())
                })?;
                if candidate.is_empty() {
                    return Err(MembusError::Unauthorized("empty bearer token".to_owned()));
                }
                let digest =
                    candidate_hash.unwrap_or_else(|| Sha256::digest(candidate.as_bytes()).into());
                state
                    .lookup_digest(&digest)
                    .map(|p| Some((*p).clone()))
                    .ok_or_else(|| MembusError::Unauthorized("invalid bearer token".to_owned()))
            }
        }
    }

    pub fn authenticate_digest(&self, digest: &[u8; 32]) -> Result<Option<Principal>, MembusError> {
        if self.mode() == AuthMode::Disabled {
            return Ok(None);
        }
        let state = self.inner.read();
        match state.config.mode {
            AuthMode::Disabled => Ok(None),
            AuthMode::SelectedWrites | AuthMode::Enforced => state
                .lookup_digest(digest)
                .map(|p| Some((*p).clone()))
                .ok_or_else(|| {
                    MembusError::Unauthorized("revoked or unknown bearer token".to_owned())
                }),
        }
    }

    pub fn authorize(
        &self,
        principal: Option<&Principal>,
        namespace: &str,
        key: &[u8],
        required: Permission,
    ) -> Result<(), MembusError> {
        match self.mode() {
            AuthMode::Disabled => return Ok(()),
            AuthMode::SelectedWrites if required == Permission::Read => return Ok(()),
            _ => {}
        }
        let state = self.inner.read();
        if !state.requires_grant(Some(namespace), required) {
            return Ok(());
        }
        state.config.authorize(principal, namespace, key, required)
    }

    pub fn authorize_range(
        &self,
        principal: Option<&Principal>,
        namespace: &str,
        start_key: &[u8],
        end_key: &[u8],
        required: Permission,
    ) -> Result<(), MembusError> {
        match self.mode() {
            AuthMode::Disabled => return Ok(()),
            AuthMode::SelectedWrites if required == Permission::Read => return Ok(()),
            _ => {}
        }
        let state = self.inner.read();
        if !state.requires_grant(Some(namespace), required) {
            return Ok(());
        }
        state
            .config
            .authorize_range(principal, namespace, start_key, end_key, required)
    }

    pub fn authorize_admin(
        &self,
        principal: Option<&Principal>,
        namespace: Option<&str>,
    ) -> Result<(), MembusError> {
        if self.mode() == AuthMode::Disabled {
            return Ok(());
        }
        let state = self.inner.read();
        if !state.requires_grant(namespace, Permission::Admin) {
            return Ok(());
        }
        state.config.authorize_admin(principal, namespace)
    }

    pub fn authorize_declare_index(
        &self,
        principal: Option<&Principal>,
        namespace: &str,
        index_id: &str,
    ) -> Result<(), MembusError> {
        if self.mode() == AuthMode::Disabled {
            return Ok(());
        }
        let state = self.inner.read();
        if !state.requires_grant(Some(namespace), Permission::Write) {
            return Ok(());
        }
        state
            .config
            .authorize_declare_index(principal, namespace, index_id)
    }
}

impl AuthStore {
    pub(crate) fn authorize_replication<'a>(
        &self,
        principal: Option<&Principal>,
        targets: impl Iterator<Item = &'a str>,
    ) -> Result<(), MembusError> {
        if self.mode() == AuthMode::Disabled {
            return Ok(());
        }
        self.inner
            .read()
            .config
            .authorize_replication(principal, targets)
    }

    pub(crate) fn authorize_delta(
        &self,
        principal: Option<&Principal>,
        delta: &crate::types::ReplicatedDelta,
    ) -> Result<(), MembusError> {
        if self.mode() == AuthMode::Disabled {
            return Ok(());
        }
        if delta.idempotency_receipt.is_some() {
            return self.authorize_admin(principal, None);
        }
        self.authorize_replication(
            principal,
            std::iter::once(delta.namespace.as_str())
                .chain(delta.search_op.iter().map(SearchLogOp::namespace)),
        )
    }

    /// Authorize write permissions on all graph edge endpoints referenced by `indexes`.
    pub(crate) fn authorize_index_mutations(
        &self,
        principal: Option<&Principal>,
        namespace: &str,
        indexes: &IndexMutations,
    ) -> Result<(), MembusError> {
        if self.mode() == AuthMode::Disabled {
            return Ok(());
        }
        self.inner
            .read()
            .config
            .authorize_index_mutations(principal, namespace, indexes)
    }

    pub(crate) fn authorize_search_op(
        &self,
        principal: Option<&Principal>,
        op: &SearchLogOp,
    ) -> Result<(), MembusError> {
        if self.mode() == AuthMode::Disabled {
            return Ok(());
        }
        self.inner.read().config.authorize_search_op(principal, op)
    }
}

impl AuthConfig {
    /// Authorize write/admin permissions required for a secondary search log operation.
    pub(crate) fn authorize_search_op(
        &self,
        principal: Option<&Principal>,
        op: &SearchLogOp,
    ) -> Result<(), MembusError> {
        match op {
            SearchLogOp::Index(doc) => self.authorize(
                principal,
                &doc.namespace,
                doc.doc_id.as_bytes(),
                Permission::Write,
            ),
            SearchLogOp::Delete { namespace, doc_id } => {
                self.authorize(principal, namespace, doc_id.as_bytes(), Permission::Write)
            }
            SearchLogOp::RevokePrefix { namespace, .. } => {
                self.authorize_admin(principal, Some(namespace))
            }
        }
    }
}

#[cfg(test)]
mod selected_writes {
    use super::*;

    #[test]
    fn public_reads_exact_names_prefix_grants_and_global_admin() {
        let config = AuthConfig::selected_writes(["private".into()], vec![]).unwrap();
        let writer = Principal {
            id: "writer".into(),
            grants: vec![AclGrant {
                namespace_pattern: "priv*".into(),
                key_prefix: b"ok/".to_vec(),
                permissions: vec![Permission::Write],
            }],
        };
        assert!(config.authenticate_token(None).unwrap().is_none());
        config
            .authorize(None, "private", b"k", Permission::Read)
            .unwrap();
        config
            .authorize_range(None, "private", b"a", b"z", Permission::Read)
            .unwrap();
        config
            .authorize(None, "private2", b"k", Permission::Write)
            .unwrap();
        config.authorize_admin(None, Some("private2")).unwrap();
        assert!(config
            .authorize(None, "private", b"ok/k", Permission::Write)
            .is_err());
        config
            .authorize(Some(&writer), "private", b"ok/k", Permission::Write)
            .unwrap();
        assert!(config
            .authorize(Some(&writer), "private", b"k", Permission::Write)
            .is_err());
        assert!(config
            .authorize_admin(Some(&writer), Some("private"))
            .is_err());
        assert!(config.authorize_admin(None, None).is_err());
        assert!(config
            .authorize_replication(None, ["open", "private"].into_iter())
            .is_err());
        config
            .authorize_replication(None, ["open", "open2"].into_iter())
            .unwrap();
    }

    #[test]
    fn invalid_or_stale_reload_cannot_publish_and_old_work_cannot_commit() {
        let store = AuthStore::disabled();
        let initial = store.generation();
        let policy = AuthConfig::selected_writes(["private".into()], vec![]).unwrap();
        for name in ["", "bad\0name", "*", "private*"] {
            assert!(AuthConfig::selected_writes([name.into()], vec![]).is_err());
        }
        assert!(store.reload_if_generation(None, policy.clone()).is_err());
        let mut invalid = policy.clone();
        invalid.protected_namespaces.clear();
        assert!(store.reload_if_generation(Some(initial), invalid).is_err());
        assert_eq!(store.generation(), initial);
        let active = store
            .reload_if_generation(Some(initial), policy.clone())
            .unwrap();
        assert!(matches!(
            store.write_policy(initial),
            Err(MembusError::Unauthorized(_))
        ));
        assert!(store
            .reload_if_generation(Some(initial), AuthConfig::disabled())
            .is_err());
        assert!(store
            .reload_if_generation(None, AuthConfig::disabled())
            .is_err());
        assert_eq!(store.snapshot(), policy);
        assert_eq!(store.generation(), active);
        let guard = store.write_policy(active).unwrap();
        assert!(store.inner.try_write().is_none());
        drop(guard);
        store
            .reload_if_generation(Some(active), AuthConfig::disabled())
            .unwrap();
        assert!(store.write_policy(active).is_err());
    }

    #[test]
    fn write_graph_edges_grants_are_exact_index_and_namespace_scoped() {
        use crate::types::GraphEdgeEntry;

        let index_writer = Principal {
            id: "code-writer".into(),
            grants: vec![
                AclGrant {
                    namespace_pattern: "repo-code".into(),
                    key_prefix: b"records/mv-main-".to_vec(),
                    permissions: vec![Permission::Write],
                },
                AclGrant {
                    namespace_pattern: "repo-code".into(),
                    key_prefix: b"managed-ai-footprint-v1".to_vec(),
                    permissions: vec![Permission::WriteGraphEdges],
                },
            ],
        };
        let pinned_research = Principal {
            id: "research-writer".into(),
            grants: vec![
                AclGrant {
                    namespace_pattern: "research".into(),
                    key_prefix: b"records/".to_vec(),
                    permissions: vec![Permission::Write],
                },
                AclGrant {
                    namespace_pattern: "research".into(),
                    key_prefix: b"aaaaaaaaaaaaaaaa".to_vec(),
                    permissions: vec![Permission::Write],
                },
                AclGrant {
                    namespace_pattern: "research".into(),
                    key_prefix: b"bbbbbbbbbbbbbbbb".to_vec(),
                    permissions: vec![Permission::Write],
                },
            ],
        };
        let config = AuthConfig::selected_writes(
            ["repo-code".into(), "repo-other".into(), "research".into()],
            vec![
                TokenBinding {
                    token: "a".repeat(20),
                    principal: index_writer.clone(),
                },
                TokenBinding {
                    token: "b".repeat(20),
                    principal: pinned_research.clone(),
                },
            ],
        )
        .unwrap();

        let edge = |index_id: &str, src: &[u8], dst: &[u8]| IndexMutations {
            ordered: vec![],
            edges: vec![GraphEdgeEntry {
                index_id: index_id.into(),
                src_id: src.to_vec(),
                rel_label: b"contains".to_vec(),
                dst_id: dst.to_vec(),
                meta: vec![],
            }],
        };

        // Dynamic unpinned endpoints succeed ONLY in exact authorized (namespace, index_id).
        config
            .authorize_index_mutations(
                Some(&index_writer),
                "repo-code",
                &edge(
                    "managed-ai-footprint-v1",
                    b"fresh-src-digest",
                    b"fresh-dst-digest",
                ),
            )
            .unwrap();
        // Prefix-sharing index_id is rejected (exact match only, never prefix).
        assert!(config
            .authorize_index_mutations(
                Some(&index_writer),
                "repo-code",
                &edge("managed-ai-footprint-v1-other", b"fresh-src", b"fresh-dst"),
            )
            .is_err());
        // Foreign protected namespace is rejected.
        assert!(config
            .authorize_index_mutations(
                Some(&index_writer),
                "repo-other",
                &edge("managed-ai-footprint-v1", b"fresh-src", b"fresh-dst"),
            )
            .is_err());
        // WriteGraphEdges NEVER grants KV write, range, or admin access.
        assert!(config
            .authorize(
                Some(&index_writer),
                "repo-code",
                b"managed-ai-footprint-v1",
                Permission::Write,
            )
            .is_err());
        assert!(config
            .authorize(
                Some(&index_writer),
                "repo-code",
                b"footprint-inbound/x",
                Permission::Write,
            )
            .is_err());
        assert!(config
            .authorize_admin(Some(&index_writer), Some("repo-code"))
            .is_err());

        // Legacy static endpoint pinning remains 100% backwards-compatible.
        config
            .authorize_index_mutations(
                Some(&pinned_research),
                "research",
                &edge(
                    "managed-ai-footprint-v1",
                    b"aaaaaaaaaaaaaaaa",
                    b"bbbbbbbbbbbbbbbb",
                ),
            )
            .unwrap();
        assert!(config
            .authorize_index_mutations(
                Some(&pinned_research),
                "research",
                &edge("managed-ai-footprint-v1", b"aaaaaaaaaaaaaaaa", b"unpinned"),
            )
            .is_err());

        // Invalid WriteGraphEdges grants fail closed on validate() and upsert_token().
        for bad in [
            AclGrant {
                namespace_pattern: "repo-code".into(),
                key_prefix: vec![],
                permissions: vec![Permission::WriteGraphEdges],
            },
            AclGrant {
                namespace_pattern: "repo-code".into(),
                key_prefix: b"managed-ai-*".to_vec(),
                permissions: vec![Permission::WriteGraphEdges],
            },
            AclGrant {
                namespace_pattern: "*".into(),
                key_prefix: b"managed-ai-footprint-v1".to_vec(),
                permissions: vec![Permission::WriteGraphEdges],
            },
            AclGrant {
                namespace_pattern: "repo-code".into(),
                key_prefix: b"managed-ai-footprint-v1".to_vec(),
                permissions: vec![Permission::Write, Permission::WriteGraphEdges],
            },
            AclGrant {
                namespace_pattern: "repo-code".into(),
                key_prefix: vec![0xff, 0xfe],
                permissions: vec![Permission::WriteGraphEdges],
            },
        ] {
            let binding = TokenBinding {
                token: "c".repeat(20),
                principal: Principal {
                    id: "bad".into(),
                    grants: vec![bad],
                },
            };
            assert!(
                AuthConfig::selected_writes(["repo-code".into()], vec![binding.clone()]).is_err()
            );
            let store = AuthStore::try_new(config.clone()).unwrap();
            assert!(store.upsert_token(binding).is_err());
        }
    }
}
