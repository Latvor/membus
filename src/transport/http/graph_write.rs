use std::collections::HashMap;

use serde::Deserialize;

use crate::index::MAX_POSTINGS_PER_KEY;
use crate::types::{
    validate_key, GraphEdgeEntry, IndexMutations, IndexedMutation, MembusError, OrderedIndexEntry,
    SearchLogOp, WriteMutation,
};

// Bound expansion even when the request itself contains only one copy of the metadata.
pub(crate) const GRAPH_OWNER_PREFIX: &str = "/v2/index/graph/owner/";
pub(super) const GRAPH_OWNER_ROUTE: &str = "/v2/index/graph/owner/{ns}/{*key}";
pub(crate) const GRAPH_OWNERS_ROUTE: &str = "/v2/index/graph/owners";
const MAX_EXPANDED_PIN_BYTES: usize = 16 * 1024 * 1024;

#[derive(Deserialize)]
struct NodeAlias {
    alias: Vec<u8>,
    canonical: Vec<u8>,
}

#[derive(Deserialize)]
pub(crate) struct HttpIndexes {
    ordered: Vec<OrderedIndexEntry>,
    edges: Vec<GraphEdgeEntry>,
    owner_pin: Option<Vec<u8>>,
    #[serde(default)]
    node_aliases: Vec<NodeAlias>,
}

#[derive(Deserialize)]
pub(crate) struct HttpIndexedMutation {
    mutation: WriteMutation,
    indexes: Option<HttpIndexes>,
    search_op: Option<SearchLogOp>,
}

pub(crate) fn normalize_indexes(
    indexes: Option<HttpIndexes>,
    allow_extended: bool,
) -> Result<Option<IndexMutations>, MembusError> {
    let mut remaining = MAX_EXPANDED_PIN_BYTES;
    indexes
        .map(|indexes| indexes.into_indexes(&mut remaining, allow_extended))
        .transpose()
}

pub(crate) fn normalize_mutations(
    entries: Vec<HttpIndexedMutation>,
    allow_extended: bool,
) -> Result<Vec<IndexedMutation>, MembusError> {
    let mut remaining = MAX_EXPANDED_PIN_BYTES;
    entries
        .into_iter()
        .map(|entry| {
            Ok(IndexedMutation {
                mutation: entry.mutation,
                indexes: entry
                    .indexes
                    .map(|indexes| indexes.into_indexes(&mut remaining, allow_extended))
                    .transpose()?,
                search_op: entry.search_op,
            })
        })
        .collect()
}

impl HttpIndexes {
    fn into_indexes(
        self,
        remaining_pin_bytes: &mut usize,
        allow_extended: bool,
    ) -> Result<IndexMutations, MembusError> {
        let Self {
            ordered,
            mut edges,
            owner_pin,
            node_aliases,
        } = self;
        if !allow_extended && (owner_pin.is_some() || !node_aliases.is_empty()) {
            return Err(MembusError::InvalidArgument(
                "use the graph owner route to supply a pin or aliases".to_owned(),
            ));
        }
        if ordered.len().saturating_add(edges.len()) > MAX_POSTINGS_PER_KEY {
            return Err(MembusError::InvalidArgument(format!(
                "index posting count exceeds maximum {MAX_POSTINGS_PER_KEY}"
            )));
        }
        if node_aliases.len() > 2 * MAX_POSTINGS_PER_KEY {
            return Err(MembusError::InvalidArgument(
                "too many graph node aliases".to_owned(),
            ));
        }
        let mut aliases = HashMap::with_capacity(node_aliases.len());
        for NodeAlias { alias, canonical } in node_aliases {
            validate_key(&alias)?;
            validate_key(&canonical)?;
            if alias == canonical {
                continue;
            }
            if aliases.get(&alias).is_some_and(|old| old != &canonical) {
                return Err(MembusError::InvalidArgument(
                    "conflicting graph node aliases".to_owned(),
                ));
            }
            aliases.insert(alias, canonical);
        }
        if aliases
            .values()
            .any(|canonical| aliases.contains_key(canonical))
        {
            return Err(MembusError::InvalidArgument(
                "graph node aliases must map directly to canonical IDs".to_owned(),
            ));
        }
        if let Some(pin) = &owner_pin {
            if edges.is_empty() || edges.iter().any(|edge| !edge.meta.is_empty()) {
                return Err(MembusError::InvalidArgument(
                    "owner_pin requires graph edges without individual metadata".to_owned(),
                ));
            }
            let expanded_bytes = pin.len().saturating_mul(edges.len());
            *remaining_pin_bytes =
                remaining_pin_bytes
                    .checked_sub(expanded_bytes)
                    .ok_or_else(|| {
                        MembusError::InvalidArgument(
                            "expanded graph owner metadata exceeds its byte limit".to_owned(),
                        )
                    })?;
        }
        for edge in &mut edges {
            if let Some(canonical) = aliases.get(&edge.src_id) {
                edge.src_id.clone_from(canonical);
            }
            if let Some(canonical) = aliases.get(&edge.dst_id) {
                edge.dst_id.clone_from(canonical);
            }
            if let Some(pin) = &owner_pin {
                edge.meta.clone_from(pin);
            }
        }
        Ok(IndexMutations { ordered, edges })
    }
}
