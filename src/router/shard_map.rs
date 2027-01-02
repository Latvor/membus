//! Namespace-prefix shard routing for `membus-ab-router` (`--shard-map`).
//!
//! Matches request namespaces by longest prefix to dedicated upstream [`UpstreamClient`] pools
//! (each with persistent `H2_LANES=8` multiplexing), falling back to the default A/B primary slot
//! when no prefix matches. Cross-shard `/v2/tx` transactions are rejected fail-closed.

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

use axum::http::Method;

use crate::router::endpoint::SlotEndpointConfig;
use crate::router::route_effect::{RouteId, RouteMatch};
use crate::router::slot::SlotId;
use crate::router::upstream::UpstreamClient;
use crate::types::MembusError;

/// One `--shard-map` namespace-prefix routing rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShardRouteConfig {
    pub prefix: String,
    pub url: String,
}

/// Parse one or more comma-separated `PREFIX=URL` shard-map entries.
pub fn parse_shard_map_entries(raw: &str) -> Result<Vec<ShardRouteConfig>, MembusError> {
    let mut entries = Vec::new();
    for part in raw.split(',') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((prefix, url)) = trimmed.split_once('=') else {
            return Err(MembusError::InvalidArgument(format!(
                "invalid --shard-map entry '{trimmed}' (expected PREFIX=URL)"
            )));
        };
        let prefix = prefix.trim();
        let url = url.trim();
        if prefix.is_empty() {
            return Err(MembusError::InvalidArgument(format!(
                "invalid --shard-map entry '{trimmed}': prefix must not be empty"
            )));
        }
        if !(url.starts_with("http://") || url.starts_with("https://")) {
            return Err(MembusError::InvalidArgument(format!(
                "invalid --shard-map URL '{url}' for prefix '{prefix}' (must start with http:// or https://)"
            )));
        }
        if url.contains('?') || url.contains('#') {
            return Err(MembusError::InvalidArgument(format!(
                "invalid --shard-map URL '{url}' for prefix '{prefix}': must not contain query or fragment"
            )));
        }
        entries.push(ShardRouteConfig {
            prefix: prefix.to_owned(),
            url: url.to_owned(),
        });
    }
    if entries.is_empty() {
        return Err(MembusError::InvalidArgument(
            "--shard-map requires at least one PREFIX=URL entry".to_owned(),
        ));
    }
    Ok(entries)
}

struct CompiledShardRule {
    prefix: String,
    shard_id: String,
    client: Arc<UpstreamClient>,
}

/// Resolution outcome for one inbound request.
pub(crate) enum ShardTarget {
    /// Route to the default A/B primary slot.
    Default,
    /// Route to a dedicated mapped shard upstream.
    Mapped {
        shard_id: String,
        client: Arc<UpstreamClient>,
    },
    /// Request spans multiple shards (e.g., cross-shard `/v2/tx`) and must fail closed.
    CrossShard(String),
}

/// Longest-prefix namespace shard router.
pub(crate) struct ShardRouter {
    /// Sorted by descending `prefix.len()`, then lexicographically by `prefix`.
    rules: Vec<CompiledShardRule>,
}

impl ShardRouter {
    pub(crate) fn new(
        entries: &[ShardRouteConfig],
        max_body_bytes: usize,
    ) -> Result<Self, MembusError> {
        let mut by_url: HashMap<String, Arc<UpstreamClient>> = HashMap::new();
        let mut rules = Vec::with_capacity(entries.len());
        let mut seen_prefixes = BTreeSet::new();

        for entry in entries {
            if !seen_prefixes.insert(entry.prefix.clone()) {
                return Err(MembusError::InvalidArgument(format!(
                    "duplicate --shard-map prefix '{}'",
                    entry.prefix
                )));
            }
            let normalized_url = entry.url.trim().trim_end_matches('/').to_owned();
            let client = match by_url.get(&normalized_url) {
                Some(existing) => Arc::clone(existing),
                None => {
                    let ep = SlotEndpointConfig::new(entry.url.clone());
                    let created = Arc::new(UpstreamClient::new(SlotId::SlotA, &ep, max_body_bytes)?);
                    by_url.insert(normalized_url.clone(), Arc::clone(&created));
                    created
                }
            };
            rules.push(CompiledShardRule {
                prefix: entry.prefix.clone(),
                shard_id: format!("shard:{}", entry.prefix),
                client,
            });
        }

        // Longest prefix wins.
        rules.sort_by(|a, b| {
            b.prefix
                .len()
                .cmp(&a.prefix.len())
                .then_with(|| a.prefix.cmp(&b.prefix))
        });

        Ok(Self { rules })
    }

    fn match_namespace(&self, ns: &str) -> Option<&CompiledShardRule> {
        self.rules.iter().find(|r| ns.starts_with(&r.prefix))
    }

    /// Resolve the target shard for an inbound request.
    pub(super) fn resolve(
        &self,
        route: Option<RouteMatch<'_>>,
        method: &Method,
        body: &[u8],
    ) -> ShardTarget {
        if self.rules.is_empty() {
            return ShardTarget::Default;
        }
        let namespaces = extract_namespaces(route, method, body);
        if namespaces.is_empty() {
            return ShardTarget::Default;
        }

        let mut target_id: Option<&str> = None;
        let mut target_rule: Option<&CompiledShardRule> = None;
        let mut distinct_ids: Vec<String> = Vec::new();

        for ns in &namespaces {
            let matched = self.match_namespace(ns);
            let id = matched.map_or("default", |r| r.shard_id.as_str());
            match target_id {
                None => {
                    target_id = Some(id);
                    target_rule = matched;
                    distinct_ids.push(id.to_owned());
                }
                Some(prev) if prev == id => {}
                Some(_) => {
                    if !distinct_ids.iter().any(|s| s == id) {
                        distinct_ids.push(id.to_owned());
                    }
                }
            }
        }

        if distinct_ids.len() > 1 {
            return ShardTarget::CrossShard(format!(
                "cross-shard request rejected fail-closed (spans shards: {})",
                distinct_ids.join(", ")
            ));
        }

        match target_rule {
            Some(rule) => ShardTarget::Mapped {
                shard_id: rule.shard_id.clone(),
                client: Arc::clone(&rule.client),
            },
            None => ShardTarget::Default,
        }
    }
}

fn extract_namespaces(
    route: Option<RouteMatch<'_>>,
    method: &Method,
    body: &[u8],
) -> Vec<String> {
    let Some(found) = route else {
        return Vec::new();
    };
    match found.route {
        RouteId::Kv
        | RouteId::GraphOwner
        | RouteId::Blobs
        | RouteId::Blob
        | RouteId::BlobPlaceCold
        | RouteId::Lease
        | RouteId::Collection
        | RouteId::CollectionIndexes
        | RouteId::CollectionVersion
        | RouteId::MigrationBegin
        | RouteId::MigrationAdvance
        | RouteId::MigrationReverseShadow
        | RouteId::MigrationRollback
        | RouteId::MigrationContract
        | RouteId::MigrationCommit
        | RouteId::MigrationAbort
        | RouteId::NamespaceDigest
        | RouteId::SearchDocument
        | RouteId::SignalsStream => {
            let ns = found.params[0];
            if ns.is_empty() {
                Vec::new()
            } else {
                vec![ns.to_owned()]
            }
        }
        RouteId::Tx if *method == Method::POST => extract_tx_namespaces(body),
        _ if *method == Method::POST && !body.is_empty() => extract_body_namespace(body),
        _ => Vec::new(),
    }
}

fn extract_body_namespace(body: &[u8]) -> Vec<String> {
    let Ok(serde_json::Value::Object(map)) = serde_json::from_slice::<serde_json::Value>(body)
    else {
        return Vec::new();
    };
    if let Some(ns) = map.get("namespace").and_then(serde_json::Value::as_str) {
        if !ns.is_empty() {
            return vec![ns.to_owned()];
        }
    }
    Vec::new()
}

fn extract_tx_namespaces(body: &[u8]) -> Vec<String> {
    let Ok(serde_json::Value::Object(map)) = serde_json::from_slice::<serde_json::Value>(body)
    else {
        return Vec::new();
    };
    let mut found = BTreeSet::new();
    if let Some(guards) = map.get("guards").and_then(serde_json::Value::as_array) {
        for g in guards {
            if let Some(ns) = g.get("namespace").and_then(serde_json::Value::as_str) {
                if !ns.is_empty() {
                    found.insert(ns.to_owned());
                }
            }
        }
    }
    if let Some(mutations) = map.get("mutations").and_then(serde_json::Value::as_array) {
        for m in mutations {
            if let Some(ns) = m
                .get("mutation")
                .and_then(|inner| inner.get("namespace"))
                .and_then(serde_json::Value::as_str)
            {
                if !ns.is_empty() {
                    found.insert(ns.to_owned());
                }
            }
        }
    }
    if let Some(lease_guards) = map
        .get("lease_guards")
        .and_then(serde_json::Value::as_array)
    {
        for lg in lease_guards {
            if let Some(ns) = lg.get("namespace").and_then(serde_json::Value::as_str) {
                if !ns.is_empty() {
                    found.insert(ns.to_owned());
                }
            }
        }
    }
    found.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::router::route_effect;

    #[test]
    fn longest_prefix_wins_and_cross_shard_tx_fails_closed() {
        let entries = parse_shard_map_entries(
            "repo-=http://127.0.0.1:19101,repo-hot-=http://127.0.0.1:19102",
        )
        .unwrap();
        let router = ShardRouter::new(&entries, 1024 * 1024).unwrap();

        let hot = router.resolve(
            route_effect::lookup("/v2/kv/repo-hot-1/k"),
            &Method::GET,
            b"",
        );
        assert!(matches!(
            hot,
            ShardTarget::Mapped { ref shard_id, .. } if shard_id == "shard:repo-hot-"
        ));

        let regular = router.resolve(
            route_effect::lookup("/v2/kv/repo-foo/k"),
            &Method::GET,
            b"",
        );
        assert!(matches!(
            regular,
            ShardTarget::Mapped { ref shard_id, .. } if shard_id == "shard:repo-"
        ));

        let default = router.resolve(
            route_effect::lookup("/v2/kv/other-ns/k"),
            &Method::GET,
            b"",
        );
        assert!(matches!(default, ShardTarget::Default));

        let cross_tx = br#"{"guards":[],"mutations":[{"mutation":{"namespace":"repo-a","key":[1],"op":{"Put":{"value":[1]}}}},{"mutation":{"namespace":"other-b","key":[2],"op":{"Put":{"value":[2]}}}}]}"#;
        let resolved = router.resolve(route_effect::lookup("/v2/tx"), &Method::POST, cross_tx);
        assert!(matches!(resolved, ShardTarget::CrossShard(_)));
    }
}
