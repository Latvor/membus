//! Stable shard-aware prefix cursor.
//!
//! A cursor binds pagination to the routed scope, the prefix, the [`ReadCut`] (which carries the
//! map epoch that planned the read and one retained position per group, pinned sequentially with
//! `cut_ts_ms = None` rather than a closed-timestamp cross-shard snapshot) and the last emitted
//! key. Resuming always reads the remaining range from the groups that owned it at the cut's map
//! epoch, so a later split or merge can neither skip nor repeat keys. When the map epoch or any
//! member's retained view is gone the resume fails with [`MembusError::CutExpired`].

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::types::core::MembusError;
use crate::types::read_cut::ReadCut;
use crate::types::routing::{opt_base64_bytes, RoutingScope};

/// Encoding version of [`PrefixCursor`].
pub const PREFIX_CURSOR_VERSION: u16 = 1;

const CURSOR_MAGIC: &[u8; 4] = b"MBPC";
const CHECKSUM_BYTES: usize = 8;

/// Continuation state for a prefix read over a partitioned scope.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrefixCursor {
    pub version: u16,
    pub scope: RoutingScope,
    #[serde(with = "crate::types::control_mesh::base64_bytes")]
    pub prefix: Vec<u8>,
    pub cut: ReadCut,
    /// Last key handed to the caller. `None` before the first key.
    #[serde(default, with = "opt_base64_bytes")]
    pub last_key: Option<Vec<u8>>,
    /// Advisory deadline in the issuing pin table's monotonic clock; not comparable across
    /// processes or restarts. The authoritative check is resolving each member's pin.
    pub expires_at_ms: u64,
}

impl PrefixCursor {
    pub fn map_epoch(&self) -> u64 {
        self.cut.map_epoch
    }

    /// URL-safe token: `magic | sha256(json)[..8] | json`. The checksum detects corruption, not
    /// forgery; authority comes from the scope/prefix check, the retained map epoch and
    /// unguessable pin handles.
    pub fn encode(&self) -> Result<String, MembusError> {
        let json = serde_json::to_vec(self)
            .map_err(|err| MembusError::Protocol(format!("encode prefix cursor: {err}")))?;
        let mut raw = Vec::with_capacity(CURSOR_MAGIC.len() + CHECKSUM_BYTES + json.len());
        raw.extend_from_slice(CURSOR_MAGIC);
        raw.extend_from_slice(&Sha256::digest(&json)[..CHECKSUM_BYTES]);
        raw.extend_from_slice(&json);
        Ok(URL_SAFE_NO_PAD.encode(raw))
    }

    pub fn decode(token: &str) -> Result<Self, MembusError> {
        let invalid =
            |why: &str| MembusError::InvalidArgument(format!("invalid prefix cursor: {why}"));
        let raw = URL_SAFE_NO_PAD
            .decode(token)
            .map_err(|_| invalid("not base64url"))?;
        let body = raw
            .strip_prefix(CURSOR_MAGIC.as_slice())
            .ok_or_else(|| invalid("bad magic"))?;
        if body.len() < CHECKSUM_BYTES {
            return Err(invalid("truncated"));
        }
        let (checksum, json) = body.split_at(CHECKSUM_BYTES);
        if checksum != &Sha256::digest(json)[..CHECKSUM_BYTES] {
            return Err(invalid("checksum mismatch"));
        }
        let cursor: Self = serde_json::from_slice(json).map_err(|err| invalid(&err.to_string()))?;
        if cursor.version != PREFIX_CURSOR_VERSION {
            return Err(invalid(&format!("unsupported version {}", cursor.version)));
        }
        cursor.cut.validate()?;
        Ok(cursor)
    }

    /// Reject a cursor replayed against a different scope or prefix.
    pub fn check_scope(&self, scope: &RoutingScope, prefix: &[u8]) -> Result<(), MembusError> {
        if &self.scope != scope || self.prefix != prefix {
            return Err(MembusError::InvalidArgument(
                "prefix cursor does not match the requested scope and prefix".to_owned(),
            ));
        }
        Ok(())
    }

    /// Reject a cursor whose retained cut has passed its deadline.
    pub fn check_live(&self, now_ms: u64) -> Result<(), MembusError> {
        if now_ms >= self.expires_at_ms {
            return Err(MembusError::CutExpired(format!(
                "prefix cursor expired at {}ms (now {now_ms}ms)",
                self.expires_at_ms
            )));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::read_cut::ShardPosition;
    use crate::types::routing::GroupId;

    fn cursor() -> PrefixCursor {
        PrefixCursor {
            version: PREFIX_CURSOR_VERSION,
            scope: RoutingScope::new("tenant-a", "docs"),
            prefix: vec![b'p', 0xff],
            cut: ReadCut::new(
                4,
                None,
                vec![ShardPosition {
                    group: GroupId(1),
                    generation: 2,
                    term: 0,
                    index: 17,
                    pin: 3,
                }],
            )
            .expect("cut"),
            last_key: Some(vec![b'p', 0xff, 0x00]),
            expires_at_ms: 99,
        }
    }

    #[test]
    fn round_trips_and_detects_corruption() {
        let token = cursor().encode().expect("encode");
        assert_eq!(PrefixCursor::decode(&token).expect("decode"), cursor());
        let mut raw = URL_SAFE_NO_PAD.decode(&token).expect("b64");
        let last = raw.len() - 2;
        raw[last] ^= 1;
        let err = PrefixCursor::decode(&URL_SAFE_NO_PAD.encode(raw)).expect_err("tampered");
        assert!(matches!(err, MembusError::InvalidArgument(_)));
    }

    #[test]
    fn scope_and_expiry_are_enforced() {
        let c = cursor();
        assert!(c
            .check_scope(&RoutingScope::new("tenant-a", "docs"), &[b'p', 0xff])
            .is_ok());
        assert!(c
            .check_scope(&RoutingScope::new("tenant-b", "docs"), &[b'p', 0xff])
            .is_err());
        assert!(c
            .check_scope(&RoutingScope::new("tenant-a", "docs"), b"p")
            .is_err());
        assert!(c.check_live(98).is_ok());
        assert!(matches!(c.check_live(99), Err(MembusError::CutExpired(_))));
    }
}
