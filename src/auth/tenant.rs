//! Multi-tenant namespace scoping (`t:<tenant_id>:<workspace>`) and hot-reloadable `AuthStore`.
use std::sync::atomic::{AtomicU64, Ordering};

use parking_lot::RwLock;
use tokio::sync::watch;
use subtle::ConstantTimeEq;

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

/// Thread-safe, hot-reloadable authentication and ACL store for live token rotation and revocation.
///
/// Supports lock-free-friendly concurrent reads via `parking_lot::RwLock` while allowing
/// control planes (e.g. a cloud control plane) to atomically upsert, rotate, revoke, or reload
/// tenant tokens without restarting the resident or dropping active connections.
#[derive(Debug)]
pub struct AuthStore {
    inner: RwLock<AuthConfig>,
    generation: AtomicU64,
    gen_tx: watch::Sender<u64>,
}

impl AuthStore {
    pub fn new(config: AuthConfig) -> Self {
        let (gen_tx, _gen_rx) = watch::channel(1u64);
        Self {
            inner: RwLock::new(config),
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
        let _ = self.gen_tx.send(next);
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
        self.inner.read().mode()
    }

    /// Snapshot the current [`AuthConfig`].
    pub fn snapshot(&self) -> AuthConfig {
        self.inner.read().clone()
    }

    fn check_expected_generation(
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
        self.reload_if_generation(None, new_config).map(|_| ())
    }

    /// Atomically replace the active [`AuthConfig`] when `expected_generation` matches.
    pub fn reload_if_generation(
        &self,
        expected_generation: Option<u64>,
        new_config: AuthConfig,
    ) -> Result<u64, MembusError> {
        new_config.validate()?;
        let mut guard = self.inner.write();
        let current = self.check_expected_generation(expected_generation)?;
        *guard = new_config;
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
        let mut guard = self.inner.write();
        let current = self.check_expected_generation(expected_generation)?;
        guard
            .tokens
            .retain(|b| !bool::from(b.token.as_bytes().ct_eq(binding.token.as_bytes())));
        guard.tokens.push(binding);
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
        let mut guard = self.inner.write();
        let current = self.check_expected_generation(expected_generation)?;
        if token.is_empty() {
            return Ok((false, current));
        }
        let before = guard.tokens.len();
        guard
            .tokens
            .retain(|b| !bool::from(b.token.as_bytes().ct_eq(token.as_bytes())));
        let removed = guard.tokens.len() < before;
        let next = if removed {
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
        let before = guard.tokens.len();
        guard.tokens.retain(|b| b.principal.id != principal_id);
        let removed = before - guard.tokens.len();
        let next = if removed > 0 {
            let g = current.saturating_add(1);
            self.publish_generation(g);
            g
        } else {
            current
        };
        Ok((removed, next))
    }

    pub fn require_authenticated(&self, principal: Option<&Principal>) -> Result<(), MembusError> {
        self.inner.read().require_authenticated(principal)
    }

    pub fn authenticate_token(
        &self,
        token: Option<&str>,
    ) -> Result<Option<Principal>, MembusError> {
        self.inner.read().authenticate_token(token)
    }

    pub fn authenticate_digest(
        &self,
        digest: &[u8; 32],
    ) -> Result<Option<Principal>, MembusError> {
        self.inner.read().authenticate_digest(digest)
    }

    pub fn authorize(
        &self,
        principal: Option<&Principal>,
        namespace: &str,
        key: &[u8],
        required: Permission,
    ) -> Result<(), MembusError> {
        self.inner
            .read()
            .authorize(principal, namespace, key, required)
    }

    pub fn authorize_range(
        &self,
        principal: Option<&Principal>,
        namespace: &str,
        start_key: &[u8],
        end_key: &[u8],
        required: Permission,
    ) -> Result<(), MembusError> {
        self.inner
            .read()
            .authorize_range(principal, namespace, start_key, end_key, required)
    }

    pub fn authorize_admin(
        &self,
        principal: Option<&Principal>,
        namespace: Option<&str>,
    ) -> Result<(), MembusError> {
        self.inner.read().authorize_admin(principal, namespace)
    }
}

impl AuthStore {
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
        for edge in &indexes.edges {
            self.authorize(principal, namespace, &edge.src_id, Permission::Write)?;
            self.authorize(principal, namespace, &edge.dst_id, Permission::Write)?;
        }
        Ok(())
    }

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
