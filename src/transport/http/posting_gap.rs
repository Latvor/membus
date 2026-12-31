//! Flag-only observation of record writes whose body declares `relations` but whose request
//! carried no graph edges. An explicitly inactive record can retain relations while retracting edges.
//!
//! The engine posts exactly the index entries a writer sends (`indexes` on a PUT or on a
//! transaction mutation) and never reads a record body. A writer that forgets `indexes` therefore
//! leaves a record with relations and no postings. This counter makes that visible on
//! `/v2/health` without refusing, delaying or changing any write.

use std::collections::BTreeMap;

use parking_lot::Mutex;
use serde::Deserialize;
use serde_json::de::from_slice;
use serde_json::value::RawValue;

use crate::types::{IndexedMutation, MutationOp};

const RELATIONS_KEY: &[u8] = b"\"relations\"";
const MAX_SCANNED_VALUE_BYTES: usize = 8 * 1024 * 1024;
const MAX_NAMESPACES: usize = 64;
const OVERFLOW_KEY: &str = "<overflow>";
const LOG_EVERY: u64 = 1000;

#[derive(Default)]
struct GapCounts {
    total: u64,
    by_namespace: BTreeMap<String, u64>,
}

/// Possible missing postings per namespace (bounded).
#[derive(Default)]
pub(crate) struct PostingGapWrites {
    counts: Mutex<GapCounts>,
}

#[derive(Deserialize)]
struct RelationsProbe<'a> {
    #[serde(borrow, default)]
    relations: Option<&'a RawValue>,
    #[serde(borrow, default)]
    active: Option<&'a RawValue>,
}

/// Count top-level relations unless the writer explicitly declared the record inactive.
pub(crate) fn expected_relations(value: &[u8]) -> Option<usize> {
    if value.len() > MAX_SCANNED_VALUE_BYTES
        || !value
            .windows(RELATIONS_KEY.len())
            .any(|w| w == RELATIONS_KEY)
    {
        return None;
    }
    let probe: RelationsProbe<'_> = from_slice(value).ok()?;
    // Only a JSON boolean opts out. Other shapes must not hide a gap.
    if probe.active.is_some_and(|active| active.get() == "false") {
        return None;
    }
    let raw = probe.relations?;
    let items: Vec<&RawValue> = from_slice(raw.get().as_bytes()).ok()?;
    Some(items.len())
}

impl PostingGapWrites {
    pub(super) fn observe_mutation(&self, item: &IndexedMutation) {
        if let MutationOp::Put { value } = &item.mutation.op {
            self.observe_put(
                &item.mutation.namespace,
                &item.mutation.key,
                value,
                item.indexes
                    .as_ref()
                    .is_some_and(|idx| !idx.edges.is_empty()),
            );
        }
    }

    /// Observe one put. `has_edges` is true when the request sent at least one graph edge.
    pub(crate) fn observe_put(&self, namespace: &str, key: &[u8], value: &[u8], has_edges: bool) {
        if has_edges {
            return;
        }
        let Some(relations) = expected_relations(value).filter(|n| *n > 0) else {
            return;
        };
        let (first_for_namespace, namespace_count) = {
            let mut guard = self.counts.lock();
            guard.total += 1;
            let bucket = if guard.by_namespace.contains_key(namespace)
                || guard.by_namespace.len() < MAX_NAMESPACES
            {
                namespace
            } else {
                OVERFLOW_KEY
            };
            let count = guard.by_namespace.entry(bucket.to_owned()).or_insert(0);
            *count += 1;
            (*count == 1, *count)
        };
        if first_for_namespace || namespace_count % LOG_EVERY == 0 {
            eprintln!(
                "membus posting-gap: namespace={namespace} key={} relations={relations} edges=0 count={namespace_count}",
                String::from_utf8_lossy(&key[..key.len().min(160)])
            );
        }
    }

    /// The total and the per-namespace counts.
    pub(crate) fn snapshot(&self) -> (u64, BTreeMap<String, u64>) {
        let guard = self.counts.lock();
        (guard.total, guard.by_namespace.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expected_relations_counts_top_level_array_only() {
        assert_eq!(
            expected_relations(br#"{"id":"a","relations":[{"relation":"bears-on","target":"b"}]}"#),
            Some(1)
        );
        assert_eq!(expected_relations(br#"{"relations":[]}"#), Some(0));
        assert_eq!(
            expected_relations(br#"{"content":{"relations":[1]}}"#),
            None
        );
        assert_eq!(expected_relations(b"not json relations"), None);
        assert_eq!(expected_relations(br#"{"id":"a"}"#), None);
    }

    #[test]
    fn only_explicit_top_level_false_suppresses_a_gap() {
        let gaps = PostingGapWrites::default();
        gaps.observe_put("ns", b"k", br#"{"relations":[1],"active": false }"#, false);
        assert_eq!(gaps.snapshot(), (0, BTreeMap::new()));

        for body in [
            r#"{"active":true,"relations":[1]}"#,
            r#"{"content":{"active":false},"relations":[1]}"#,
            r#"{"active":"false","relations":[1]}"#,
            r#"{"active":null,"relations":[1]}"#,
            r#"{"active":0,"relations":[1]}"#,
        ] {
            gaps.observe_put("ns", b"k", body.as_bytes(), false);
        }
        assert_eq!(gaps.snapshot(), (5, BTreeMap::from([("ns".to_owned(), 5)])));
    }

    #[test]
    fn observe_counts_only_relations_without_edges() {
        let gaps = PostingGapWrites::default();
        let body = br#"{"relations":[{"relation":"supports","target":"x"}]}"#;
        gaps.observe_put("ns-a", b"records/one", body, false);
        gaps.observe_put("ns-a", b"records/two", body, true);
        gaps.observe_put("ns-a", b"records/three", br#"{"relations":[]}"#, false);
        gaps.observe_put("ns-b", b"records/four", b"plain bytes", false);
        gaps.observe_put("ns-b", b"records/five", body, false);
        let (total, by_ns) = gaps.snapshot();
        assert_eq!(total, 2);
        assert_eq!(by_ns.get("ns-a"), Some(&1));
        assert_eq!(by_ns.get("ns-b"), Some(&1));
    }

    #[test]
    fn namespaces_are_bounded() {
        let gaps = PostingGapWrites::default();
        let body = br#"{"relations":[1]}"#;
        for i in 0..(MAX_NAMESPACES + 5) {
            gaps.observe_put(&format!("ns-{i:03}"), b"k", body, false);
        }
        let (total, by_ns) = gaps.snapshot();
        assert_eq!(total, (MAX_NAMESPACES + 5) as u64);
        assert_eq!(by_ns.len(), MAX_NAMESPACES + 1);
        assert_eq!(by_ns.get(OVERFLOW_KEY), Some(&5));
    }
}
