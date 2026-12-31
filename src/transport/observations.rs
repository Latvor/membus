//! Bounded server health counters shared across listeners. Request parsing
//! remains with each protocol, independent of aggregation and reporting.

use parking_lot::Mutex;
use std::collections::BTreeMap;

pub(super) const MAX_NAMESPACES: usize = 64;
pub(super) const MAX_FIELD_NAME_BYTES: usize = 64;
pub(super) const MAX_COUNTERS_PER_ROUTE: usize = 32;
pub(super) const MAX_OBSERVED_FIELDS_PER_REQUEST: usize = 256;
pub(super) const OVERFLOW_KEY: &str = "<overflow>";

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

impl PostingGapWrites {
    pub(super) fn record(&self, namespace: &str) -> (bool, u64) {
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
    }

    /// The total and the per-namespace counts.
    pub(crate) fn snapshot(&self) -> (u64, BTreeMap<String, u64>) {
        let guard = self.counts.lock();
        (guard.total, guard.by_namespace.clone())
    }
}

#[derive(Default)]
struct FieldCounts {
    total: u64,
    overflow: u64,
    by_route: BTreeMap<String, BTreeMap<String, u64>>,
    admitted_by_route: BTreeMap<String, u64>,
}

/// Unknown top-level fields for the router's fixed set of observed method/path pairs.
#[derive(Default)]
pub(crate) struct UnknownRequestFields {
    counts: Mutex<FieldCounts>,
}

impl UnknownRequestFields {
    pub(super) fn record(&self, route: String, fields: &[String]) {
        let mut guard = self.counts.lock();
        let FieldCounts {
            total,
            overflow,
            by_route,
            admitted_by_route: _,
        } = &mut *guard;
        let by_field = by_route.entry(route).or_default();
        *total += fields.len() as u64;
        *overflow += fields.len().saturating_sub(MAX_OBSERVED_FIELDS_PER_REQUEST) as u64;
        for field in fields.iter().take(MAX_OBSERVED_FIELDS_PER_REQUEST) {
            if field.len() > MAX_FIELD_NAME_BYTES {
                *overflow += 1;
            } else if let Some(count) = by_field.get_mut(field) {
                *count += 1;
            } else if by_field.len() < MAX_COUNTERS_PER_ROUTE {
                by_field.insert(field.clone(), 1);
            } else if let Some((evict_key, min_count)) = by_field
                .iter()
                .min_by(|(ka, ca), (kb, cb)| ca.cmp(cb).then_with(|| ka.cmp(kb)))
                .map(|(k, &c)| (k.clone(), c))
            {
                by_field.remove(&evict_key);
                by_field.insert(field.clone(), min_count.saturating_add(1));
            }
        }
    }

    pub(super) fn record_admitted(&self, route: String) {
        let mut guard = self.counts.lock();
        *guard.admitted_by_route.entry(route).or_insert(0) += 1;
    }

    /// The total observation count, per `METHOD route field` counters, and admitted opt-out counts.
    pub(crate) fn snapshot(&self) -> (u64, BTreeMap<String, u64>, BTreeMap<String, u64>) {
        let guard = self.counts.lock();
        let mut counts: BTreeMap<_, _> = guard
            .by_route
            .iter()
            .flat_map(|(route, fields)| {
                fields
                    .iter()
                    .map(move |(field, count)| (format!("{route} {field}"), *count))
            })
            .collect();
        if guard.overflow > 0 {
            counts.insert(OVERFLOW_KEY.to_owned(), guard.overflow);
        }
        (guard.total, counts, guard.admitted_by_route.clone())
    }
}
