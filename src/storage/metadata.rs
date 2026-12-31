use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::types::{
    validate_namespace, CommitResult, IdempotencyContext, MembusError, MAX_IDEMPOTENCY_KEY_BYTES,
};

/// Raw `(key, value)` byte pair returned by low-level `CF_META` prefix scans.
pub type RawKeyValue = (Vec<u8>, Vec<u8>);

/// Atomic compare-and-swap precondition on a raw `CF_META` key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MetaCasGuard {
    pub key: Vec<u8>,
    pub expected: Option<Vec<u8>>,
}

pub(crate) const META_PREFIX_IDEM_KEY: &[u8] = b"idem:k:";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct StoredIdempotencyRecord {
    pub(crate) request_fingerprint_sha256: [u8; 32],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) atomic_result: Option<crate::types::AtomicKvResult>,
    pub(crate) committed_seq: u64,
    pub(crate) committed_epoch: u64,
    pub(crate) committed_version: u64,
    pub(crate) committed_versions: Vec<u64>,
    /// Local sequence key stored in `idem:ord:<seq>` when installed via replication so bounded
    /// pruning matches the local ordering entry while replay preserves original `committed_seq`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) retention_ord_seq: Option<u64>,
}

pub(crate) fn validate_idempotency_context(ctx: &IdempotencyContext) -> Result<(), MembusError> {
    validate_namespace(&ctx.scope_namespace)?;
    if let Some(pid) = &ctx.principal_id {
        if pid.len() > MAX_IDEMPOTENCY_KEY_BYTES || pid.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err(MembusError::InvalidArgument(
                "invalid principal_id for idempotency context".to_owned(),
            ));
        }
    }
    if ctx.key.is_empty() || ctx.key.len() > MAX_IDEMPOTENCY_KEY_BYTES {
        return Err(MembusError::InvalidArgument(format!(
            "idempotency key length must be 1..={MAX_IDEMPOTENCY_KEY_BYTES} bytes"
        )));
    }
    if ctx.key.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(MembusError::InvalidArgument(
            "idempotency key must not contain ASCII control characters".to_owned(),
        ));
    }
    Ok(())
}

pub(crate) fn encode_idempotency_key(ctx: &IdempotencyContext) -> Vec<u8> {
    let domain_tag: u8 = if ctx.is_tx { 0x02 } else { 0x01 };
    let scope_sha: [u8; 32] = Sha256::digest(ctx.scope_namespace.as_bytes()).into();
    let key_sha: [u8; 32] = Sha256::digest(ctx.key.as_bytes()).into();
    let principal_bytes = ctx.principal_id.as_deref().unwrap_or("").as_bytes();
    let mut out = Vec::with_capacity(
        META_PREFIX_IDEM_KEY.len() + 1 + 1 + 4 + principal_bytes.len() + 32 + 32,
    );
    out.extend_from_slice(META_PREFIX_IDEM_KEY);
    out.push(domain_tag);
    out.push(u8::from(ctx.principal_id.is_some()));
    out.extend_from_slice(&(principal_bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(principal_bytes);
    out.extend_from_slice(&scope_sha);
    out.extend_from_slice(&key_sha);
    out
}

/// Validate a raw encoded `CF_META` idempotency lookup key produced by [`encode_idempotency_key`].
pub(crate) fn validate_encoded_idempotency_key(raw: &[u8]) -> Result<(), MembusError> {
    let min_len = META_PREFIX_IDEM_KEY.len() + 1 + 1 + 4 + 32 + 32;
    if raw.len() < min_len || !raw.starts_with(META_PREFIX_IDEM_KEY) {
        return Err(MembusError::InvalidArgument(
            "invalid replicated idempotency lookup_key prefix or length".to_owned(),
        ));
    }
    let rest = &raw[META_PREFIX_IDEM_KEY.len()..];
    let domain_tag = rest[0];
    if domain_tag != 0x01 && domain_tag != 0x02 {
        return Err(MembusError::InvalidArgument(format!(
            "invalid replicated idempotency domain tag: 0x{domain_tag:02x}"
        )));
    }
    let has_principal = rest[1];
    if has_principal > 1 {
        return Err(MembusError::InvalidArgument(format!(
            "invalid replicated idempotency principal flag: {has_principal}"
        )));
    }
    let principal_len = u32::from_be_bytes([rest[2], rest[3], rest[4], rest[5]]) as usize;
    if has_principal == 0 && principal_len != 0 {
        return Err(MembusError::InvalidArgument(
            "replicated idempotency key has non-zero principal_len with has_principal=0".to_owned(),
        ));
    }
    if principal_len > MAX_IDEMPOTENCY_KEY_BYTES {
        return Err(MembusError::InvalidArgument(
            "replicated idempotency principal_id exceeds max length".to_owned(),
        ));
    }
    let expected_rest_len = 6usize
        .checked_add(principal_len)
        .and_then(|n| n.checked_add(64))
        .ok_or_else(|| {
            MembusError::InvalidArgument("idempotency lookup_key length overflow".to_owned())
        })?;
    if rest.len() != expected_rest_len {
        return Err(MembusError::InvalidArgument(
            "replicated idempotency lookup_key length does not match encoded layout".to_owned(),
        ));
    }
    let principal_bytes = &rest[6..6 + principal_len];
    if principal_bytes.iter().any(|&b| b < 0x20 || b == 0x7f)
        || std::str::from_utf8(principal_bytes).is_err()
    {
        return Err(MembusError::InvalidArgument(
            "replicated idempotency principal_id contains invalid bytes".to_owned(),
        ));
    }
    Ok(())
}

pub(crate) fn decode_idempotent_commit(
    raw: &[u8],
    context: &IdempotencyContext,
) -> Result<CommitResult, MembusError> {
    Ok(decode_idempotency_record(raw, context)?.into_commit())
}

impl StoredIdempotencyRecord {
    pub(crate) fn into_commit(self) -> CommitResult {
        CommitResult {
            seq: self.committed_seq,
            epoch: self.committed_epoch,
            versions: self.committed_versions,
        }
    }
}

pub(crate) fn decode_idempotency_record(
    raw: &[u8],
    context: &IdempotencyContext,
) -> Result<StoredIdempotencyRecord, MembusError> {
    let stored: StoredIdempotencyRecord = serde_json::from_slice(raw).map_err(|err| {
        MembusError::Corruption(format!("corrupt idempotency dedup record: {err}"))
    })?;
    if stored.request_fingerprint_sha256 != context.request_fingerprint_sha256 {
        return Err(MembusError::IdempotencyConflict(format!(
            "idempotency key '{}' was already committed for a different payload (seq {})",
            context.key, stored.committed_seq
        )));
    }
    Ok(stored)
}
