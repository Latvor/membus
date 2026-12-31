//! Partition-aware prefix scan at a stable cut.
//!
//! The executor prunes the prefix against the partition map, pins one MVCC view per relevant
//! group, issues one page per group and k-way merges keys in lexical order. Continuations are
//! [`PrefixCursor`]s bound to the map epoch, cut, bounds and last emitted key; a resume reads the
//! remaining range from the groups that owned it at that epoch, so map changes between pages
//! cannot skip or repeat keys. Retired epochs or released views fail with `CutExpired`.

use std::sync::Arc;

use crate::storage::cluster::reader::{GroupScanRequest, GroupScanner, ScanEntry};
use crate::types::{
    GroupId, KeyRange, MembusError, PartitionMap, PartitionMapHistory, PrefixCursor, ReadCut,
    RoutingScope, PREFIX_CURSOR_VERSION,
};

/// Largest page a partitioned prefix scan returns.
pub const MAX_PREFIX_SCAN_LIMIT: usize = 10_000;

/// One page request for a partitioned prefix scan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrefixScanRequest {
    pub scope: RoutingScope,
    pub prefix: Vec<u8>,
    /// Encoded [`PrefixCursor`] from the previous page.
    pub cursor: Option<String>,
    pub limit: usize,
    pub max_bytes: usize,
    /// Retention requested for a newly opened cut.
    pub ttl_ms: u64,
}

/// One merged page.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrefixScanPage {
    pub entries: Vec<ScanEntry>,
    pub next_cursor: Option<String>,
    pub truncated: bool,
    pub cut: ReadCut,
    /// Groups called for this page, in call order.
    pub contacted_groups: Vec<GroupId>,
}

struct CutState {
    map: Arc<PartitionMap>,
    cut: ReadCut,
    last_key: Option<Vec<u8>>,
    expires_at_ms: u64,
}

fn validate_request(req: &PrefixScanRequest) -> Result<(), MembusError> {
    req.scope.validate()?;
    if req.limit == 0 || req.limit > MAX_PREFIX_SCAN_LIMIT {
        return Err(MembusError::InvalidArgument(format!(
            "prefix scan limit must be in 1..={MAX_PREFIX_SCAN_LIMIT}"
        )));
    }
    if req.max_bytes == 0 {
        return Err(MembusError::InvalidArgument(
            "prefix scan max_bytes must be > 0".to_owned(),
        ));
    }
    Ok(())
}

fn resume_cut(
    maps: &PartitionMapHistory,
    reader: &dyn GroupScanner,
    req: &PrefixScanRequest,
    token: &str,
) -> Result<CutState, MembusError> {
    let cursor = PrefixCursor::decode(token)?;
    cursor.check_scope(&req.scope, &req.prefix)?;
    let map = match cursor
        .check_live(reader.now_ms())
        .and_then(|()| maps.at(cursor.map_epoch()))
    {
        Ok(map) => map,
        Err(err) => {
            cursor
                .cut
                .members
                .iter()
                .for_each(|m| reader.release_cut(m));
            return Err(err);
        }
    };
    Ok(CutState {
        map,
        cut: cursor.cut,
        last_key: cursor.last_key,
        expires_at_ms: cursor.expires_at_ms,
    })
}

fn open_cut(
    maps: &PartitionMapHistory,
    reader: &dyn GroupScanner,
    req: &PrefixScanRequest,
) -> Result<CutState, MembusError> {
    let map = maps.current();
    let plan = map.plan_prefix(&req.scope, &req.prefix)?;
    let mut members = Vec::with_capacity(plan.targets.len());
    let mut expires_at_ms = u64::MAX;
    for target in &plan.targets {
        match reader.pin_cut(target.group, req.ttl_ms) {
            Ok(pinned) => {
                expires_at_ms = expires_at_ms.min(pinned.expires_at_ms);
                members.push(pinned.position);
            }
            Err(err) => {
                members.iter().for_each(|m| reader.release_cut(m));
                return Err(err);
            }
        }
    }
    Ok(CutState {
        cut: ReadCut::new(map.map_epoch, None, members)?,
        map,
        last_key: None,
        expires_at_ms,
    })
}

/// Rows must be strictly ascending and inside the requested ranges.
fn check_group_rows(
    group: GroupId,
    rows: &[ScanEntry],
    ranges: &[KeyRange],
) -> Result<(), MembusError> {
    let ordered = rows.windows(2).all(|w| w[0].key < w[1].key);
    let bounded = rows
        .iter()
        .all(|row| ranges.iter().any(|r| r.contains(&row.key)));
    if ordered && bounded {
        Ok(())
    } else {
        Err(MembusError::Protocol(format!(
            "{group} returned rows out of order or outside the requested ranges"
        )))
    }
}

/// Rows gathered from every contacted group, before merging.
struct GroupRows {
    rows: Vec<ScanEntry>,
    /// Smallest last key among groups that reported more rows; nothing above it is safe yet.
    bound: Option<Vec<u8>>,
    contacted: Vec<GroupId>,
}

/// Fetch and validate one page from every group that still has keys after `last_key`.
fn fetch_group_pages(
    reader: &dyn GroupScanner,
    req: &PrefixScanRequest,
    state: &CutState,
) -> Result<GroupRows, MembusError> {
    let plan = state.map.plan_prefix(&req.scope, &req.prefix)?;
    let mut rows = Vec::new();
    let mut bound: Option<Vec<u8>> = None;
    let mut contacted = Vec::new();
    for target in &plan.targets {
        let ranges: Vec<KeyRange> = match &state.last_key {
            Some(last) => target.ranges.iter().filter_map(|r| r.after(last)).collect(),
            None => target.ranges.clone(),
        };
        if ranges.is_empty() {
            continue;
        }
        let position = *state.cut.require(target.group)?;
        let page = reader.scan_group(&GroupScanRequest {
            position,
            namespace: req.scope.namespace.clone(),
            ranges: ranges.clone(),
            limit: req.limit,
            max_bytes: req.max_bytes,
        })?;
        contacted.push(target.group);
        check_group_rows(target.group, &page.entries, &ranges)?;
        if page.more {
            // Keys this group has not returned are all greater than its last row, so nothing
            // beyond the smallest such row may be emitted yet.
            let last = page
                .entries
                .last()
                .map(|row| row.key.clone())
                .ok_or_else(|| {
                    MembusError::Protocol(format!(
                        "{} reported more rows without any",
                        target.group
                    ))
                })?;
            bound = Some(bound.map_or(last.clone(), |b| b.min(last)));
        }
        rows.extend(page.entries);
    }
    Ok(GroupRows {
        rows,
        bound,
        contacted,
    })
}

/// Read one page of `req.prefix` across every group that can hold matching keys.
pub fn scan_prefix_page(
    maps: &PartitionMapHistory,
    reader: &dyn GroupScanner,
    req: &PrefixScanRequest,
) -> Result<PrefixScanPage, MembusError> {
    validate_request(req)?;
    let fresh = req.cursor.is_none();
    let state = match &req.cursor {
        Some(token) => resume_cut(maps, reader, req, token)?,
        None => open_cut(maps, reader, req)?,
    };
    let result = scan_prefix_page_inner(reader, req, &state);
    let dead = matches!(&result, Err(MembusError::CutExpired(_)));
    if result.is_err() && (fresh || dead) {
        state.cut.members.iter().for_each(|m| reader.release_cut(m));
    }
    result
}

fn scan_prefix_page_inner(
    reader: &dyn GroupScanner,
    req: &PrefixScanRequest,
    state: &CutState,
) -> Result<PrefixScanPage, MembusError> {
    let GroupRows {
        mut rows,
        bound,
        contacted,
    } = fetch_group_pages(reader, req, state)?;
    rows.sort_by(|a, b| a.key.cmp(&b.key));
    if rows.windows(2).any(|w| w[0].key == w[1].key) {
        return Err(MembusError::Corruption(
            "a key was served by two groups at one cut".to_owned(),
        ));
    }
    if let Some(bound) = &bound {
        rows.retain(|row| row.key <= *bound);
    }
    let eligible = rows.len();
    let mut bytes = 0usize;
    let mut kept = 0usize;
    for row in &rows {
        let row_bytes = row.key.len() + row.value.len();
        if kept == req.limit || (kept > 0 && bytes + row_bytes > req.max_bytes) {
            break;
        }
        bytes += row_bytes;
        kept += 1;
    }
    rows.truncate(kept);
    let resume_after = if kept < eligible {
        rows.last().map(|row| row.key.clone())
    } else {
        bound
    };
    let next_cursor = match &resume_after {
        Some(last_key) => Some(
            PrefixCursor {
                version: PREFIX_CURSOR_VERSION,
                scope: req.scope.clone(),
                prefix: req.prefix.clone(),
                cut: state.cut.clone(),
                last_key: Some(last_key.clone()),
                expires_at_ms: state.expires_at_ms,
            }
            .encode()?,
        ),
        None => {
            state.cut.members.iter().for_each(|m| reader.release_cut(m));
            None
        }
    };
    Ok(PrefixScanPage {
        entries: rows,
        truncated: next_cursor.is_some(),
        next_cursor,
        cut: state.cut.clone(),
        contacted_groups: contacted,
    })
}
