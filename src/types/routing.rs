//! Versioned tenant / namespace / affinity routing contract.
//!
//! A [`PartitionMap`] is an immutable, epoch-stamped description of where every record of a
//! `(tenant, namespace)` scope lives. Records are routed by their *affinity family* (see
//! [`AffinityRule`]) so a record body, its guard keys, key directory entries, index postings,
//! idempotency entries and lease subject can stay in one replica group. Ordered placements split
//! a namespace into contiguous key ranges whose boundaries are family boundaries, which keeps
//! prefix scans prunable. Hashed placements spread independent families of a very large scope
//! across groups at the cost of scattering prefix scans that do not pin a single family.
//!
//! The contract is tenant-agnostic: tenants are opaque identifiers chosen by the embedder.

use std::collections::BTreeMap;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub use crate::types::core::GroupId;
use crate::types::core::{validate_namespace, MembusError, MAX_KEY_BYTES};

/// Version of the routing contract encoded into every [`PartitionMap`] and [`RouteStamp`].
pub const ROUTING_CONTRACT_VERSION: u16 = 1;

/// Maximum tenant identifier length in bytes.
pub const MAX_TENANT_ID_BYTES: usize = 128;

/// Maximum number of ordered splits or hash buckets in one namespace layout.
pub const MAX_LAYOUT_ENTRIES: usize = 65_536;

/// Opaque tenant identifier paired with a namespace.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoutingScope {
    pub tenant: String,
    pub namespace: String,
}

impl RoutingScope {
    pub fn new(tenant: impl Into<String>, namespace: impl Into<String>) -> Self {
        Self {
            tenant: tenant.into(),
            namespace: namespace.into(),
        }
    }

    pub fn validate(&self) -> Result<(), MembusError> {
        validate_tenant_label(&self.tenant)?;
        validate_namespace(&self.namespace)
    }
}

fn validate_tenant_label(tenant: &str) -> Result<(), MembusError> {
    if tenant.is_empty() || tenant.len() > MAX_TENANT_ID_BYTES {
        return Err(MembusError::InvalidArgument(format!(
            "routing tenant must be 1..={MAX_TENANT_ID_BYTES} bytes"
        )));
    }
    if tenant.chars().any(char::is_control) {
        return Err(MembusError::InvalidArgument(
            "routing tenant must not contain control characters".to_owned(),
        ));
    }
    Ok(())
}

/// How a key maps to the affinity family that must stay inside one group.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AffinityRule {
    /// Every key is its own family.
    WholeKey,
    /// The family is the key prefix through the `depth`-th `delimiter` byte (inclusive). Keys
    /// with fewer delimiters are their own family.
    Delimited { delimiter: u8, depth: u8 },
}

impl AffinityRule {
    pub fn validate(&self) -> Result<(), MembusError> {
        match self {
            Self::WholeKey => Ok(()),
            Self::Delimited { depth, .. } if *depth == 0 => Err(MembusError::InvalidArgument(
                "affinity depth must be >= 1".to_owned(),
            )),
            Self::Delimited { .. } => Ok(()),
        }
    }

    /// Position just past the `depth`-th delimiter, if the input has that many.
    fn family_end(&self, bytes: &[u8]) -> Option<usize> {
        let Self::Delimited { delimiter, depth } = *self else {
            return None;
        };
        let mut seen = 0u8;
        for (i, &b) in bytes.iter().enumerate() {
            if b == delimiter {
                seen += 1;
                if seen == depth {
                    return Some(i + 1);
                }
            }
        }
        None
    }

    /// Affinity family of `key`. Always a prefix of `key`.
    pub fn family<'a>(&self, key: &'a [u8]) -> &'a [u8] {
        match self.family_end(key) {
            Some(end) => &key[..end],
            None => key,
        }
    }

    /// The single family shared by every key that starts with `prefix`, if one exists.
    pub fn prefix_family<'a>(&self, prefix: &'a [u8]) -> Option<&'a [u8]> {
        self.family_end(prefix).map(|end| &prefix[..end])
    }

    /// `true` when `key` is its own family, so a range split at `key` never divides a family.
    pub fn is_family_boundary(&self, key: &[u8]) -> bool {
        self.family(key).len() == key.len()
    }
}

/// Half-open key interval `[start, end)`. `end == None` is unbounded.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyRange {
    #[serde(with = "crate::types::control_mesh::base64_bytes")]
    pub start: Vec<u8>,
    #[serde(default, with = "opt_base64_bytes")]
    pub end: Option<Vec<u8>>,
}

impl KeyRange {
    /// Every key starting with `prefix`, including the empty prefix and `0xff` tails.
    pub fn for_prefix(prefix: &[u8]) -> Self {
        Self {
            start: prefix.to_vec(),
            end: prefix_successor(prefix),
        }
    }

    pub fn contains(&self, key: &[u8]) -> bool {
        key >= self.start.as_slice() && self.end.as_deref().is_none_or(|end| key < end)
    }

    pub fn is_empty(&self) -> bool {
        self.end
            .as_deref()
            .is_some_and(|end| end <= self.start.as_slice())
    }

    /// Intersection with `other`, or `None` when disjoint.
    pub fn intersect(&self, other: &KeyRange) -> Option<KeyRange> {
        let start = self.start.clone().max(other.start.clone());
        let end = match (&self.end, &other.end) {
            (None, None) => None,
            (Some(a), None) | (None, Some(a)) => Some(a.clone()),
            (Some(a), Some(b)) => Some(a.min(b).clone()),
        };
        let out = KeyRange { start, end };
        (!out.is_empty()).then_some(out)
    }

    /// The part of this range strictly greater than `key`.
    pub fn after(&self, key: &[u8]) -> Option<KeyRange> {
        let mut next = key.to_vec();
        next.push(0);
        self.intersect(&KeyRange {
            start: next,
            end: None,
        })
    }
}

/// Smallest byte string greater than every string starting with `prefix`; `None` when no such
/// bound exists (empty prefix or a prefix made only of `0xff`).
pub fn prefix_successor(prefix: &[u8]) -> Option<Vec<u8>> {
    let mut out = prefix.to_vec();
    while let Some(last) = out.pop() {
        if last != 0xff {
            out.push(last + 1);
            return Some(out);
        }
    }
    None
}

/// First key of the contiguous range owned by `group` in an ordered layout.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RangeSplit {
    #[serde(with = "crate::types::control_mesh::base64_bytes")]
    pub start: Vec<u8>,
    pub group: GroupId,
}

/// Placement of a scope's families across groups.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Placement {
    /// Contiguous key ranges. The first split starts at the empty key and every split start
    /// must be a family boundary.
    Ordered { splits: Vec<RangeSplit> },
    /// Families hashed into a bucket table. Use for very large scopes with independent families.
    Hashed { buckets: Vec<GroupId> },
}

/// Placement of one `(tenant, namespace)` scope.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NamespaceLayout {
    pub scope: RoutingScope,
    pub affinity: AffinityRule,
    pub placement: Placement,
}

/// Groups and key ranges that must be read to cover a requested key range.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupTarget {
    pub group: GroupId,
    pub ranges: Vec<KeyRange>,
}

/// Pruned plan for a prefix read under one map epoch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrefixPlan {
    pub map_epoch: u64,
    /// Set when every key with the prefix belongs to one affinity family.
    pub family: Option<Vec<u8>>,
    /// Targets ordered by group.
    pub targets: Vec<GroupTarget>,
}

impl PrefixPlan {
    pub fn groups(&self) -> Vec<GroupId> {
        self.targets.iter().map(|t| t.group).collect()
    }
}

/// Routing decision for one key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteStamp {
    pub contract_version: u16,
    pub map_epoch: u64,
    pub group: GroupId,
    #[serde(with = "crate::types::control_mesh::base64_bytes")]
    pub family: Vec<u8>,
}

impl NamespaceLayout {
    pub fn validate(&self) -> Result<(), MembusError> {
        self.scope.validate()?;
        self.affinity.validate()?;
        match &self.placement {
            Placement::Ordered { splits } => self.validate_splits(splits),
            Placement::Hashed { buckets } => {
                if buckets.is_empty() || buckets.len() > MAX_LAYOUT_ENTRIES {
                    return Err(MembusError::InvalidArgument(format!(
                        "hashed placement needs 1..={MAX_LAYOUT_ENTRIES} buckets"
                    )));
                }
                Ok(())
            }
        }
    }

    fn validate_splits(&self, splits: &[RangeSplit]) -> Result<(), MembusError> {
        if splits.is_empty() || splits.len() > MAX_LAYOUT_ENTRIES {
            return Err(MembusError::InvalidArgument(format!(
                "ordered placement needs 1..={MAX_LAYOUT_ENTRIES} splits"
            )));
        }
        if !splits[0].start.is_empty() {
            return Err(MembusError::InvalidArgument(
                "ordered placement must start at the empty key".to_owned(),
            ));
        }
        for pair in splits.windows(2) {
            if pair[1].start <= pair[0].start {
                return Err(MembusError::InvalidArgument(
                    "ordered split starts must be strictly increasing".to_owned(),
                ));
            }
        }
        for split in splits {
            if split.start.len() > MAX_KEY_BYTES {
                return Err(MembusError::InvalidArgument(
                    "ordered split start exceeds maximum key length".to_owned(),
                ));
            }
            if !self.affinity.is_family_boundary(&split.start) {
                return Err(MembusError::InvalidArgument(
                    "ordered split start must be an affinity family boundary".to_owned(),
                ));
            }
        }
        Ok(())
    }

    /// Owning group of `key`, and its affinity family.
    pub fn route<'a>(&self, key: &'a [u8]) -> (GroupId, &'a [u8]) {
        let family = self.affinity.family(key);
        let group = match &self.placement {
            Placement::Ordered { splits } => {
                let idx = splits.partition_point(|s| s.start.as_slice() <= key);
                splits[idx.saturating_sub(1)].group
            }
            Placement::Hashed { buckets } => buckets[hash_bucket(family, buckets.len())],
        };
        (group, family)
    }

    /// Group targets covering `range`. Ranges of one group are merged when adjacent.
    pub fn targets_for(&self, range: &KeyRange, family: Option<&[u8]>) -> Vec<GroupTarget> {
        let mut by_group: BTreeMap<GroupId, Vec<KeyRange>> = BTreeMap::new();
        match (&self.placement, family) {
            (_, Some(family)) => {
                let (group, _) = self.route(family);
                by_group.entry(group).or_default().push(range.clone());
            }
            (Placement::Ordered { splits }, None) => {
                for (i, split) in splits.iter().enumerate() {
                    let owned = KeyRange {
                        start: split.start.clone(),
                        end: splits.get(i + 1).map(|next| next.start.clone()),
                    };
                    let Some(part) = owned.intersect(range) else {
                        continue;
                    };
                    let ranges = by_group.entry(split.group).or_default();
                    match ranges.last_mut() {
                        Some(last) if last.end.as_deref() == Some(part.start.as_slice()) => {
                            last.end = part.end;
                        }
                        _ => ranges.push(part),
                    }
                }
            }
            (Placement::Hashed { buckets }, None) => {
                for group in buckets {
                    by_group
                        .entry(*group)
                        .or_insert_with(|| vec![range.clone()]);
                }
            }
        }
        by_group
            .into_iter()
            .map(|(group, ranges)| GroupTarget { group, ranges })
            .collect()
    }

    pub fn groups(&self) -> Vec<GroupId> {
        let mut out: Vec<GroupId> = match &self.placement {
            Placement::Ordered { splits } => splits.iter().map(|s| s.group).collect(),
            Placement::Hashed { buckets } => buckets.clone(),
        };
        out.sort_unstable();
        out.dedup();
        out
    }
}

fn hash_bucket(family: &[u8], buckets: usize) -> usize {
    let digest = Sha256::digest(family);
    let mut head = [0u8; 8];
    head.copy_from_slice(&digest[..8]);
    (u64::from_be_bytes(head) % buckets as u64) as usize
}

/// Immutable, versioned placement of every routed scope at one map epoch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PartitionMap {
    pub contract_version: u16,
    pub map_epoch: u64,
    pub layouts: Vec<NamespaceLayout>,
}

impl PartitionMap {
    /// Build and validate a map. Layouts are stored sorted by scope.
    pub fn new(map_epoch: u64, mut layouts: Vec<NamespaceLayout>) -> Result<Self, MembusError> {
        layouts.sort_by(|a, b| a.scope.cmp(&b.scope));
        let map = Self {
            contract_version: ROUTING_CONTRACT_VERSION,
            map_epoch,
            layouts,
        };
        map.validate()?;
        Ok(map)
    }

    pub fn validate(&self) -> Result<(), MembusError> {
        if self.contract_version != ROUTING_CONTRACT_VERSION {
            return Err(MembusError::InvalidArgument(format!(
                "unsupported routing contract version {} (expected {ROUTING_CONTRACT_VERSION})",
                self.contract_version
            )));
        }
        if self.map_epoch == 0 {
            return Err(MembusError::InvalidArgument(
                "partition map epoch must be > 0".to_owned(),
            ));
        }
        for pair in self.layouts.windows(2) {
            if pair[0].scope >= pair[1].scope {
                return Err(MembusError::InvalidArgument(format!(
                    "partition map layouts must be sorted and unique (tenant '{}', namespace '{}')",
                    pair[1].scope.tenant, pair[1].scope.namespace
                )));
            }
        }
        self.layouts
            .iter()
            .try_for_each(NamespaceLayout::validate)?;
        let mut owners: BTreeMap<(&str, GroupId), &str> = BTreeMap::new();
        for layout in &self.layouts {
            for group in layout.groups() {
                let owner = *owners
                    .entry((layout.scope.namespace.as_str(), group))
                    .or_insert(layout.scope.tenant.as_str());
                if owner != layout.scope.tenant {
                    return Err(MembusError::InvalidArgument(format!(
                        "tenants '{owner}' and '{}' both place namespace '{}' on {group}; group \
                         storage is keyed by namespace only",
                        layout.scope.tenant, layout.scope.namespace
                    )));
                }
            }
        }
        Ok(())
    }

    /// Decode and validate a JSON map document.
    pub fn from_json(bytes: &[u8]) -> Result<Self, MembusError> {
        let map: Self = serde_json::from_slice(bytes)
            .map_err(|err| MembusError::InvalidArgument(format!("partition map: {err}")))?;
        map.validate()?;
        Ok(map)
    }

    pub fn to_json(&self) -> Result<Vec<u8>, MembusError> {
        serde_json::to_vec(self)
            .map_err(|err| MembusError::Protocol(format!("encode partition map: {err}")))
    }

    pub fn layout(&self, scope: &RoutingScope) -> Result<&NamespaceLayout, MembusError> {
        self.layouts
            .binary_search_by(|l| l.scope.cmp(scope))
            .map(|idx| &self.layouts[idx])
            .map_err(|_| {
                MembusError::NotFound(format!(
                    "no placement for tenant '{}' namespace '{}' at map epoch {}",
                    scope.tenant, scope.namespace, self.map_epoch
                ))
            })
    }

    /// Reject requests routed with a different map epoch.
    pub fn check_epoch(&self, client_epoch: u64) -> Result<(), MembusError> {
        if client_epoch == self.map_epoch {
            Ok(())
        } else {
            Err(MembusError::StaleRoute {
                client_epoch,
                map_epoch: self.map_epoch,
            })
        }
    }

    pub fn route(&self, scope: &RoutingScope, key: &[u8]) -> Result<RouteStamp, MembusError> {
        let (group, family) = self.layout(scope)?.route(key);
        Ok(RouteStamp {
            contract_version: self.contract_version,
            map_epoch: self.map_epoch,
            group,
            family: family.to_vec(),
        })
    }

    /// Prune a prefix read to the groups that can hold matching keys.
    pub fn plan_prefix(
        &self,
        scope: &RoutingScope,
        prefix: &[u8],
    ) -> Result<PrefixPlan, MembusError> {
        let layout = self.layout(scope)?;
        let family = layout.affinity.prefix_family(prefix);
        Ok(PrefixPlan {
            map_epoch: self.map_epoch,
            family: family.map(<[u8]>::to_vec),
            targets: layout.targets_for(&KeyRange::for_prefix(prefix), family),
        })
    }
}

/// Bounded history of installed maps so cursors bound to an older epoch can finish at their cut.
#[derive(Clone, Debug)]
pub struct PartitionMapHistory {
    maps: BTreeMap<u64, Arc<PartitionMap>>,
    newest: Arc<PartitionMap>,
    retain: usize,
}

impl PartitionMapHistory {
    pub fn new(initial: PartitionMap, retain: usize) -> Result<Self, MembusError> {
        initial.validate()?;
        let newest = Arc::new(initial);
        let mut maps = BTreeMap::new();
        maps.insert(newest.map_epoch, Arc::clone(&newest));
        Ok(Self {
            maps,
            newest,
            retain: retain.max(1),
        })
    }

    /// Install a newer map and retire the oldest beyond the retention bound.
    pub fn install(&mut self, map: PartitionMap) -> Result<(), MembusError> {
        map.validate()?;
        let current = self.newest.map_epoch;
        if map.map_epoch <= current {
            return Err(MembusError::StaleRoute {
                client_epoch: map.map_epoch,
                map_epoch: current,
            });
        }
        self.newest = Arc::new(map);
        self.maps
            .insert(self.newest.map_epoch, Arc::clone(&self.newest));
        while self.maps.len() > self.retain {
            self.maps.pop_first();
        }
        Ok(())
    }

    pub fn current(&self) -> Arc<PartitionMap> {
        Arc::clone(&self.newest)
    }

    /// The map at `epoch`, or [`MembusError::CutExpired`] once it has been retired.
    pub fn at(&self, epoch: u64) -> Result<Arc<PartitionMap>, MembusError> {
        self.maps.get(&epoch).map(Arc::clone).ok_or_else(|| {
            MembusError::CutExpired(format!("partition map epoch {epoch} is no longer retained"))
        })
    }
}

pub(crate) mod opt_base64_bytes {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine as _;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(bytes: &Option<Vec<u8>>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match bytes {
            Some(bytes) => serializer.serialize_some(&STANDARD.encode(bytes)),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<Vec<u8>>, D::Error>
    where
        D: Deserializer<'de>,
    {
        Option::<String>::deserialize(deserializer)?
            .map(|encoded| STANDARD.decode(encoded).map_err(serde::de::Error::custom))
            .transpose()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefix_successor_handles_empty_and_ff_tails() {
        assert_eq!(prefix_successor(b""), None);
        assert_eq!(prefix_successor(&[0xff, 0xff]), None);
        assert_eq!(prefix_successor(b"a\xff"), Some(b"b".to_vec()));
        assert_eq!(prefix_successor(b"ab"), Some(b"ac".to_vec()));
        assert_eq!(prefix_successor(b"a\xff\xff"), Some(b"b".to_vec()));
    }

    #[test]
    fn family_is_monotone_prefix_of_key() {
        let rule = AffinityRule::Delimited {
            delimiter: b'/',
            depth: 2,
        };
        assert_eq!(rule.family(b"users/42/profile"), b"users/42/");
        assert_eq!(rule.family(b"users/42"), b"users/42");
        assert_eq!(rule.prefix_family(b"users/42/p"), Some(&b"users/42/"[..]));
        assert_eq!(rule.prefix_family(b"users/4"), None);
        assert!(rule.is_family_boundary(b"users/42/"));
        assert!(!rule.is_family_boundary(b"users/42/x"));
        let mut keys: Vec<&[u8]> = vec![b"a", b"a/", b"a/b/", b"a/b/c", b"a0", b"a/b", b"b/c/d"];
        keys.sort();
        let families: Vec<&[u8]> = keys.iter().map(|k| rule.family(k)).collect();
        assert!(families.windows(2).all(|w| w[0] <= w[1]));
    }

    #[test]
    fn key_range_after_excludes_cursor_key() {
        let range = KeyRange::for_prefix(b"p");
        let rest = range.after(b"p1").expect("rest");
        assert!(!rest.contains(b"p1"));
        assert!(rest.contains(b"p1\x00"));
        assert!(range.after(b"q").is_none());
        let open = KeyRange::for_prefix(b"");
        assert!(open.contains(&[0xff; 4]));
    }
}
