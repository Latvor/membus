use std::collections::HashMap;
use std::sync::Arc;

use crate::types::{
    validate_namespace, MembusError, SearchHit, SearchMode, SearchPage, SearchQuery,
};

use super::collectors::{eval_bm25_tantivy, eval_literal_substring_tantivy};
use super::schema::MAX_SEARCH_LIMIT;
use super::state::SearchEngine;

impl SearchEngine {
    /// Execute a BM25 or exact case-sensitive literal substring search merging Tier-0 RAM
    /// live delta entries and tombstones over committed Tantivy segments (0 ms read-your-writes).
    pub fn search(&self, query: &SearchQuery) -> Result<SearchPage, MembusError> {
        if query.limit == 0 || query.limit > MAX_SEARCH_LIMIT {
            return Err(MembusError::InvalidArgument(format!(
                "search limit {} must be in 1..={MAX_SEARCH_LIMIT}",
                query.limit
            )));
        }
        if let Some(ns) = &query.namespace {
            validate_namespace(ns)?;
        }
        if query.query.is_empty() {
            return Ok(SearchPage {
                hits: Vec::new(),
                total_hits_estimate: 0,
                committed_seq: self.committed_seq(),
            });
        }

        // Capture Tier-0 overlay snapshot BEFORE acquiring Tantivy searcher so any doc pruned
        // from overlay has already been reloaded into the searcher (zero commit-boundary gap).
        let overlay_snap = Arc::new(self.overlay.snapshot());
        let searcher = self.reader.searcher();
        let committed_seq = self.committed_seq();
        let mut merged: HashMap<String, SearchHit> = HashMap::new();

        // 1. Evaluate committed Tantivy segments (and Tier-0 RAM segment for BM25).
        let total_hits_estimate = match query.mode {
            SearchMode::Bm25 => eval_bm25_tantivy(
                &self.index,
                self.fields,
                &searcher,
                &overlay_snap,
                query,
                &mut merged,
            )?
            .max(merged.len()),
            SearchMode::LiteralSubstring => {
                let tantivy_matched = eval_literal_substring_tantivy(
                    self.fields,
                    &searcher,
                    &overlay_snap,
                    query,
                    &mut merged,
                )?;
                let live_hits = overlay_snap.evaluate_literal_hits(query);
                let live_extra = live_hits
                    .iter()
                    .filter(|(k, _)| !merged.contains_key(k))
                    .count();
                for (doc_key, hit) in live_hits {
                    merged.insert(doc_key, hit);
                }
                tantivy_matched.saturating_add(live_extra).max(merged.len())
            }
        };
        let mut hits: Vec<SearchHit> = merged.into_values().collect();
        hits.sort_by(|a, b| {
            b.score
                .total_cmp(&a.score)
                .then_with(|| a.namespace.cmp(&b.namespace))
                .then_with(|| a.doc_id.cmp(&b.doc_id))
        });
        hits.truncate(query.limit);

        Ok(SearchPage {
            hits,
            total_hits_estimate,
            committed_seq,
        })
    }
}
