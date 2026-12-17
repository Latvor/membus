//! Deterministic re-anchoring of selectors onto a new artifact revision.
//!
//! Every resolution ends in exactly one of three outcomes:
//!
//! - [`ResolveOutcome::Exact`]: the selected content sits at the same coordinates under the
//!   same unit key and chunk label in the new revision.
//! - [`ResolveOutcome::Reanchored`]: the selected content still exists unchanged but moved;
//!   the rebased selector and a [`ShiftSummary`] saying how it moved are returned.
//! - [`ResolveOutcome::Stale`]: the content is gone, changed, or cannot be placed uniquely.
//!   No region is returned, so a stale link can never point at a shifted or wrong region.
//!
//! A rebased selector is only returned after it has been rebuilt from the new revision's
//! own bytes or fingerprints and its logical anchor hash equals the original's.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

use serde::{Deserialize, Serialize};

use super::model::{tile_grid, ArtifactManifest, Digest, Locus, LocusKind, LogicalUnit, Modality};
use super::selector::{
    covered_frame_parts, covered_tiles, select_cached, verify_manifest, ByteRange, ChunkCache,
    ChunkSource, FrameRange, PartSpan, PixelRect, SelectRequest, Selector, Target, UnitAnchor,
    SELECTOR_FORMAT,
};
use crate::types::MembusError;

/// Limits on searching outside the selected unit's own key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResolvePolicy {
    /// Search every unit of the same kind when the region left its own unit.
    pub wide_search: bool,
    /// Smallest textual region (bytes) eligible for a wide search.
    pub min_wide_search_bytes: usize,
    /// Smallest fine-part run (frames blocks, primitives, tiles) eligible for a wide search.
    pub min_wide_search_parts: usize,
}

impl Default for ResolvePolicy {
    fn default() -> Self {
        Self {
            wide_search: true,
            min_wide_search_bytes: 32,
            min_wide_search_parts: 2,
        }
    }
}

/// How a unit anchor was found in the new revision.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReanchorMethod {
    /// Same key, same content fingerprint.
    SameKey,
    /// A unique unit of the same kind with the same fingerprint under another key.
    FingerprintMatch,
    /// Several same-fingerprint units; the one with matching neighbors was chosen.
    ContextMatch,
    /// The unit changed; the selected content was found uniquely by bytes or fine parts.
    RegionSearch,
}

/// How far the selected region moved, in the modality's own units.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RegionDelta {
    None,
    Text {
        bytes: i64,
        lines: i64,
    },
    Frames {
        frames: i64,
        from_timecode: String,
        to_timecode: String,
    },
    Primitives {
        parts: i64,
    },
    Pixels {
        dx: i64,
        dy: i64,
    },
}

/// Locus before and after.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocusChange {
    pub from: Locus,
    pub to: Locus,
}

/// The shift of one unit anchor of a selector.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorShift {
    /// `node`, `passage`, `shot`, `layer` or `camera`.
    pub role: String,
    pub method: ReanchorMethod,
    pub from_key: String,
    pub to_key: String,
    pub from_chunk: String,
    pub to_chunk: String,
    /// The unit's content changed outside the selected region.
    pub unit_edited: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locus: Option<LocusChange>,
    pub delta: RegionDelta,
}

/// Why and how a selector moved.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShiftSummary {
    pub anchors: Vec<AnchorShift>,
    /// One-line human summary.
    pub text: String,
}

/// Why a selector no longer resolves.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StaleReason {
    ModalityChanged {
        from: Modality,
        to: Modality,
    },
    SettingsChanged {
        detail: String,
    },
    /// No unit with the key, fingerprint or selected content remains.
    UnitMissing {
        role: String,
        key: String,
    },
    /// The keyed unit remains but the selected content is no longer in it (or anywhere).
    ContentChanged {
        role: String,
        key: String,
    },
    /// The selected content matches several places; candidates are sorted.
    Ambiguous {
        role: String,
        key: String,
        candidates: Vec<String>,
    },
    /// A chunk needed to verify the region is not stored.
    ChunkUnavailable {
        digest: Digest,
    },
    /// A candidate failed re-verification against the new revision.
    VerificationFailed {
        detail: String,
    },
}

/// The explicit three-way result of resolving a selector against a revision.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum ResolveOutcome {
    Exact {
        selector: Selector,
    },
    Reanchored {
        selector: Selector,
        shift_summary: ShiftSummary,
    },
    Stale {
        reason: StaleReason,
    },
}

impl ResolveOutcome {
    /// The resolved selector, absent when stale.
    pub fn selector(&self) -> Option<&Selector> {
        match self {
            ResolveOutcome::Exact { selector } | ResolveOutcome::Reanchored { selector, .. } => {
                Some(selector)
            }
            ResolveOutcome::Stale { .. } => None,
        }
    }

    pub fn is_exact(&self) -> bool {
        matches!(self, ResolveOutcome::Exact { .. })
    }

    pub fn is_stale(&self) -> bool {
        matches!(self, ResolveOutcome::Stale { .. })
    }
}

enum Halt {
    Stale(StaleReason),
    Error(MembusError),
}

impl From<MembusError> for Halt {
    fn from(e: MembusError) -> Self {
        Halt::Error(e)
    }
}

type Step<T> = Result<T, Halt>;

fn stale<T>(reason: StaleReason) -> Step<T> {
    Err(Halt::Stale(reason))
}

/// Check that `selector` was made from `manifest` and still recreates byte for byte.
pub fn verify_selector(
    selector: &Selector,
    manifest: &ArtifactManifest,
    source: &dyn ChunkSource,
) -> Result<(), MembusError> {
    verify_manifest(manifest)?;
    let mut cache = ChunkCache::new(source);
    verify_cached(selector, manifest, &mut cache)
}

fn check_provenance(selector: &Selector, manifest: &ArtifactManifest) -> Result<(), MembusError> {
    if selector.format != SELECTOR_FORMAT {
        return Err(MembusError::InvalidArgument(format!(
            "unknown selector format `{}`",
            selector.format
        )));
    }
    if selector.artifact != manifest.artifact
        || selector.revision != manifest.revision
        || selector.manifest_digest != manifest.digest
    {
        return Err(MembusError::InvalidArgument(
            "selector was not made from the given base manifest".into(),
        ));
    }
    Ok(())
}

fn verify_cached(
    selector: &Selector,
    manifest: &ArtifactManifest,
    cache: &mut ChunkCache<'_>,
) -> Result<(), MembusError> {
    check_provenance(selector, manifest)?;
    let recreated = select_cached(manifest, &selector.to_request(), cache)?;
    if recreated != *selector {
        return Err(MembusError::InvalidArgument(
            "selector does not verify against its own revision".into(),
        ));
    }
    Ok(())
}

fn check_deadline(deadline: Option<Instant>) -> Step<()> {
    if deadline.is_some_and(|d| Instant::now() >= d) {
        return Err(Halt::Error(MembusError::Busy {
            retry_after_ms: 50,
            reason: "anchor resolve deadline exceeded".into(),
        }));
    }
    Ok(())
}

/// Resolve `selector` (made from `base`) against `target`.
///
/// Errors are reserved for misuse and storage faults (wrong base manifest, corrupt chunks);
/// every content outcome, including missing chunks, is reported as a [`ResolveOutcome`].
pub fn resolve(
    selector: &Selector,
    base: &ArtifactManifest,
    target: &ArtifactManifest,
    source: &dyn ChunkSource,
    policy: &ResolvePolicy,
) -> Result<ResolveOutcome, MembusError> {
    resolve_with_deadline(selector, base, target, source, policy, None)
}

/// Resolve `selector` (made from `base`) against `target`, aborting search work with
/// [`MembusError::Busy`] once `deadline` elapses.
pub fn resolve_with_deadline(
    selector: &Selector,
    base: &ArtifactManifest,
    target: &ArtifactManifest,
    source: &dyn ChunkSource,
    policy: &ResolvePolicy,
    deadline: Option<Instant>,
) -> Result<ResolveOutcome, MembusError> {
    verify_manifest(base)?;
    verify_manifest(target)?;
    check_provenance(selector, base)?;
    let base_digests: BTreeSet<Digest> = base.chunks.iter().map(|c| c.digest).collect();
    if selector
        .chunk_digests()
        .iter()
        .any(|d| !base_digests.contains(d))
    {
        return Err(MembusError::InvalidArgument(
            "selector names a chunk outside its base revision".into(),
        ));
    }
    if target.artifact != selector.artifact {
        return Err(MembusError::InvalidArgument(format!(
            "target revision belongs to artifact `{}`, not `{}`",
            target.artifact, selector.artifact
        )));
    }
    if let Err(Halt::Error(e)) = check_deadline(deadline) {
        return Err(e);
    }
    let mut cache = ChunkCache::new(source);
    if base.locus_kind() == Some(LocusKind::Text) {
        for d in selector.chunk_digests() {
            if cache.get(&d)?.is_none() {
                return Ok(ResolveOutcome::Stale {
                    reason: StaleReason::ChunkUnavailable { digest: d },
                });
            }
        }
    }
    verify_cached(selector, base, &mut cache)?;
    if target.modality != base.modality {
        return Ok(ResolveOutcome::Stale {
            reason: StaleReason::ModalityChanged {
                from: base.modality.clone(),
                to: target.modality.clone(),
            },
        });
    }
    match resolve_inner(selector, base, target, &mut cache, policy, deadline) {
        Ok(outcome) => Ok(outcome),
        Err(Halt::Stale(reason)) => Ok(ResolveOutcome::Stale { reason }),
        Err(Halt::Error(e)) => Err(e),
    }
}

struct Move {
    role: &'static str,
    method: ReanchorMethod,
}

struct Plan {
    request: SelectRequest,
    moves: Vec<Move>,
}

fn resolve_inner(
    selector: &Selector,
    base: &ArtifactManifest,
    target: &ArtifactManifest,
    cache: &mut ChunkCache<'_>,
    policy: &ResolvePolicy,
    deadline: Option<Instant>,
) -> Step<ResolveOutcome> {
    check_deadline(deadline)?;
    let plan = match &selector.target {
        Target::TextSpan(t) => plan_text(
            "unit",
            &t.unit,
            t.span.start_byte,
            t.span.end_byte,
            base,
            target,
            cache,
            policy,
            deadline,
        )?,
        Target::TimelineRoi(t) => plan_timeline(t, base, target, policy, deadline)?,
        Target::GraphNode(t) => plan_graph(t, base, target, policy, deadline)?,
        Target::LayerRegion(t) => plan_layer(t, base, target, policy, deadline)?,
    };
    let rebased = match select_cached(target, &plan.request, cache) {
        Ok(s) => s,
        Err(MembusError::InvalidArgument(detail) | MembusError::NotFound(detail)) => {
            return stale(StaleReason::VerificationFailed { detail })
        }
        Err(e) => return Err(Halt::Error(e)),
    };
    if rebased.anchor_hash != selector.anchor_hash {
        return stale(StaleReason::VerificationFailed {
            detail: "rebased region's anchor hash differs from the original".into(),
        });
    }
    let anchors = shifts(&selector.target, &rebased.target, &plan.moves);
    if same_region(&selector.target, &rebased.target) {
        return Ok(ResolveOutcome::Exact { selector: rebased });
    }
    let text = summary_text(&anchors);
    Ok(ResolveOutcome::Reanchored {
        selector: rebased,
        shift_summary: ShiftSummary { anchors, text },
    })
}

enum Located<'a> {
    Unit(&'a LogicalUnit, ReanchorMethod),
    Ambiguous(Vec<String>),
    Missing { same_key: Option<&'a LogicalUnit> },
    Twins { same_key: Option<&'a LogicalUnit> },
}

fn locate<'a>(
    anchor: &UnitAnchor,
    base: &ArtifactManifest,
    target: &'a ArtifactManifest,
) -> Located<'a> {
    let base_twins = base
        .units
        .iter()
        .filter(|b| b.kind == anchor.kind && b.fingerprint == anchor.fingerprint)
        .count()
        > 1;
    let same_key = target.unit(&anchor.key).filter(|u| u.kind == anchor.kind);
    if !base_twins {
        if let Some(u) = same_key {
            if u.fingerprint == anchor.fingerprint {
                return Located::Unit(u, ReanchorMethod::SameKey);
            }
        }
        let candidates: Vec<&LogicalUnit> = target
            .units
            .iter()
            .filter(|u| {
                u.kind == anchor.kind && u.fingerprint == anchor.fingerprint && u.key != anchor.key
            })
            .collect();
        return match candidates.len() {
            0 => Located::Missing { same_key },
            1 => Located::Unit(candidates[0], ReanchorMethod::FingerprintMatch),
            _ => {
                let by_context: Vec<&&LogicalUnit> = candidates
                    .iter()
                    .filter(|u| u.context == anchor.context)
                    .collect();
                if by_context.len() == 1 {
                    Located::Unit(by_context[0], ReanchorMethod::ContextMatch)
                } else {
                    let mut keys: Vec<String> = candidates.iter().map(|u| u.key.clone()).collect();
                    keys.sort();
                    Located::Ambiguous(keys)
                }
            }
        };
    }

    let all_matches: Vec<&LogicalUnit> = target
        .units
        .iter()
        .filter(|u| u.kind == anchor.kind && u.fingerprint == anchor.fingerprint)
        .collect();
    let by_context: Vec<&LogicalUnit> = all_matches
        .iter()
        .copied()
        .filter(|u| u.context == anchor.context)
        .collect();
    if by_context.len() == 1 {
        let u = by_context[0];
        let method = if u.key == anchor.key {
            ReanchorMethod::SameKey
        } else {
            ReanchorMethod::ContextMatch
        };
        return Located::Unit(u, method);
    }
    if all_matches.len() > 1 {
        let mut keys: Vec<String> = all_matches.iter().map(|u| u.key.clone()).collect();
        keys.sort();
        return Located::Ambiguous(keys);
    }
    Located::Twins { same_key }
}

fn base_unit<'a>(base: &'a ArtifactManifest, anchor: &UnitAnchor) -> Step<&'a LogicalUnit> {
    base.unit(&anchor.key).ok_or_else(|| {
        Halt::Error(MembusError::InvalidArgument(format!(
            "unit `{}` is not in the base manifest",
            anchor.key
        )))
    })
}

fn ambiguous<T>(role: &str, anchor: &UnitAnchor, mut candidates: Vec<String>) -> Step<T> {
    candidates.sort();
    candidates.dedup();
    stale(StaleReason::Ambiguous {
        role: role.into(),
        key: anchor.key.clone(),
        candidates,
    })
}

fn gone<T>(role: &str, anchor: &UnitAnchor, same_key: Option<&LogicalUnit>) -> Step<T> {
    let (role, key) = (role.to_owned(), anchor.key.clone());
    stale(if same_key.is_some() {
        StaleReason::ContentChanged { role, key }
    } else {
        StaleReason::UnitMissing { role, key }
    })
}

fn text_bounds(unit: &LogicalUnit) -> (u64, u64) {
    match unit.locus {
        Locus::Text {
            start_byte,
            end_byte,
        } => (start_byte, end_byte),
        _ => (0, 0),
    }
}

fn frame_bounds(unit: &LogicalUnit) -> (u64, u64) {
    match unit.locus {
        Locus::Timeline {
            start_frame,
            end_frame,
        } => (start_frame, end_frame),
        _ => (0, 0),
    }
}

/// All (possibly overlapping) start offsets of `needle` in `hay`, in linear `O(hay + needle)` time
/// via the Knuth-Morris-Pratt prefix function.
fn find_all<T: PartialEq>(hay: &[T], needle: &[T]) -> Vec<usize> {
    let m = needle.len();
    if m == 0 || m > hay.len() {
        return Vec::new();
    }
    let mut pi = vec![0usize; m];
    let mut k = 0usize;
    for i in 1..m {
        while k > 0 && needle[k] != needle[i] {
            k = pi[k - 1];
        }
        if needle[k] == needle[i] {
            k += 1;
        }
        pi[i] = k;
    }
    let mut out = Vec::new();
    let mut matched = 0usize;
    for (i, item) in hay.iter().enumerate() {
        while matched > 0 && needle[matched] != *item {
            matched = pi[matched - 1];
        }
        if needle[matched] == *item {
            matched += 1;
        }
        if matched == m {
            out.push(i + 1 - m);
            matched = pi[matched - 1];
        }
    }
    out
}

fn region_duplicated_in_base_text(
    base: &ArtifactManifest,
    kind: &str,
    region: &[u8],
    cache: &mut ChunkCache<'_>,
    deadline: Option<Instant>,
) -> Step<bool> {
    let mut by_chunk: BTreeMap<u32, Vec<&LogicalUnit>> = BTreeMap::new();
    for u in base.units.iter().filter(|u| u.kind == kind) {
        by_chunk.entry(u.chunk).or_default().push(u);
    }
    let mut hits: BTreeSet<(u32, u64)> = BTreeSet::new();
    for (chunk_idx, units) in by_chunk {
        check_deadline(deadline)?;
        let digest = base.chunks[chunk_idx as usize].digest;
        let Some(bytes) = cache.get(&digest)? else {
            return stale(StaleReason::ChunkUnavailable { digest });
        };
        for u in units {
            check_deadline(deadline)?;
            let (s, e) = text_bounds(u);
            for i in find_all(&bytes[s as usize..e as usize], region) {
                hits.insert((chunk_idx, s + i as u64));
                if hits.len() > 1 {
                    return Ok(true);
                }
            }
        }
    }
    Ok(false)
}

#[allow(clippy::too_many_arguments)]
fn plan_text(
    role: &'static str,
    anchor: &UnitAnchor,
    start: u64,
    end: u64,
    base: &ArtifactManifest,
    target: &ArtifactManifest,
    cache: &mut ChunkCache<'_>,
    policy: &ResolvePolicy,
    deadline: Option<Instant>,
) -> Step<Plan> {
    let old_unit = base_unit(base, anchor)?;
    let rel = start - text_bounds(old_unit).0;
    let len = end - start;
    let region: Vec<u8> = match cache.get(&anchor.chunk_digest)? {
        Some(bytes) => bytes[start as usize..end as usize].to_vec(),
        None => {
            return stale(StaleReason::ChunkUnavailable {
                digest: anchor.chunk_digest,
            })
        }
    };
    let request = |key: &str, at: u64| SelectRequest::TextSpan {
        unit: key.to_owned(),
        bytes: Some(ByteRange {
            start: at,
            end: at + len,
        }),
    };
    let plan = |key: &str, at: u64, method| Plan {
        request: request(key, at),
        moves: vec![Move { role, method }],
    };
    let (same_key, skip_same_key_region) = match locate(anchor, base, target) {
        Located::Unit(u, method) => {
            let digest = target.chunk_of(u).digest;
            if cache.get(&digest)?.is_none() {
                return stale(StaleReason::ChunkUnavailable { digest });
            }
            return Ok(plan(&u.key, text_bounds(u).0 + rel, method));
        }
        Located::Ambiguous(keys) => return ambiguous(role, anchor, keys),
        Located::Missing { same_key } => (same_key, false),
        Located::Twins { same_key } => {
            let uncorroborated_twin =
                same_key.is_some_and(|sk| sk.fingerprint == anchor.fingerprint);
            (same_key, uncorroborated_twin)
        }
    };

    // Region search inside the unit that kept the key (only if its fingerprint changed, never an uncorroborated twin).
    if !skip_same_key_region {
        if let Some(sk) = same_key {
            check_deadline(deadline)?;
            let (s, e) = text_bounds(sk);
            let digest = target.chunk_of(sk).digest;
            let Some(bytes) = cache.get(&digest)? else {
                return stale(StaleReason::ChunkUnavailable { digest });
            };
            let hits: Vec<u64> = find_all(&bytes[s as usize..e as usize], &region)
                .into_iter()
                .map(|i| s + i as u64)
                .collect();
            match hits.len() {
                0 => {}
                1 => return Ok(plan(&sk.key, hits[0], ReanchorMethod::RegionSearch)),
                _ => {
                    let c = hits.iter().map(|h| format!("{}@{h}", sk.key)).collect();
                    return ambiguous(role, anchor, c);
                }
            }
        }
    }

    // Wide search across every unit of the same kind, grouped per chunk, only if the region was unique in base.
    if policy.wide_search && region.len() >= policy.min_wide_search_bytes {
        if region_duplicated_in_base_text(base, &anchor.kind, &region, cache, deadline)? {
            return gone(role, anchor, same_key);
        }
        let mut by_chunk: BTreeMap<u32, Vec<&LogicalUnit>> = BTreeMap::new();
        for u in target.units.iter().filter(|u| u.kind == anchor.kind) {
            by_chunk.entry(u.chunk).or_default().push(u);
        }
        let mut positions: BTreeSet<(u32, u64)> = BTreeSet::new();
        for (chunk_idx, units) in by_chunk {
            check_deadline(deadline)?;
            let digest = target.chunks[chunk_idx as usize].digest;
            let Some(bytes) = cache.get(&digest)? else {
                return stale(StaleReason::ChunkUnavailable { digest });
            };
            for u in units {
                check_deadline(deadline)?;
                let (s, e) = text_bounds(u);
                for i in find_all(&bytes[s as usize..e as usize], &region) {
                    positions.insert((chunk_idx, s + i as u64));
                }
            }
        }
        let placed: Vec<(&LogicalUnit, u64)> = positions
            .iter()
            .filter_map(|&(chunk, at)| {
                target
                    .units
                    .iter()
                    .filter(|u| u.kind == anchor.kind && u.chunk == chunk)
                    .filter(|u| {
                        let (s, e) = text_bounds(u);
                        s <= at && at + len <= e
                    })
                    .min_by_key(|u| {
                        let (s, e) = text_bounds(u);
                        (e - s, u.key.clone())
                    })
                    .map(|u| (u, at))
            })
            .collect();
        match placed.len() {
            0 => {}
            1 => {
                return Ok(plan(
                    &placed[0].0.key,
                    placed[0].1,
                    ReanchorMethod::RegionSearch,
                ))
            }
            _ => {
                let c = placed
                    .iter()
                    .map(|(u, at)| format!("{}@{at}", u.key))
                    .collect();
                return ambiguous(role, anchor, c);
            }
        }
    }
    gone(role, anchor, same_key)
}

/// Search `needle` as a contiguous run of parts in the same-key unit, then (policy
/// permitting) in every unit of the same kind. `accept` maps a hit to a placement or
/// rejects it (for example when the region would overrun the unit).
#[allow(clippy::too_many_arguments)]
fn search_parts<'a, P>(
    role: &'static str,
    anchor: &UnitAnchor,
    needle: &[Digest],
    same_key: Option<&'a LogicalUnit>,
    skip_same_key_region: bool,
    base: &ArtifactManifest,
    target: &'a ArtifactManifest,
    policy: &ResolvePolicy,
    deadline: Option<Instant>,
    accept: impl Fn(&'a LogicalUnit, usize) -> Option<P>,
    describe: impl Fn(&P) -> String,
) -> Step<(&'a LogicalUnit, P)> {
    if needle.is_empty() {
        return gone(role, anchor, same_key);
    }
    if !skip_same_key_region {
        if let Some(sk) = same_key {
            check_deadline(deadline)?;
            let hits: Vec<P> = find_all(&sk.parts, needle)
                .into_iter()
                .filter_map(|i| accept(sk, i))
                .collect();
            match hits.len() {
                0 => {}
                1 => return Ok((sk, hits.into_iter().next().expect("one hit"))),
                _ => {
                    let c = hits
                        .iter()
                        .map(|p| format!("{}@{}", sk.key, describe(p)))
                        .collect();
                    return ambiguous(role, anchor, c);
                }
            }
        }
    }
    if policy.wide_search && needle.len() >= policy.min_wide_search_parts {
        let mut base_occ = 0usize;
        for b in base.units.iter().filter(|u| u.kind == anchor.kind) {
            check_deadline(deadline)?;
            base_occ += find_all(&b.parts, needle).len();
            if base_occ > 1 {
                return gone(role, anchor, same_key);
            }
        }
        let mut hits: Vec<(&LogicalUnit, P)> = Vec::new();
        for u in target.units.iter().filter(|u| {
            u.kind == anchor.kind && Some(u.key.as_str()) != same_key.map(|s| s.key.as_str())
        }) {
            check_deadline(deadline)?;
            for i in find_all(&u.parts, needle) {
                if let Some(p) = accept(u, i) {
                    hits.push((u, p));
                }
            }
        }
        match hits.len() {
            0 => {}
            1 => return Ok(hits.into_iter().next().expect("one hit")),
            _ => {
                let c = hits
                    .iter()
                    .map(|(u, p)| format!("{}@{}", u.key, describe(p)))
                    .collect();
                return ambiguous(role, anchor, c);
            }
        }
    }
    gone(role, anchor, same_key)
}

fn plan_timeline(
    t: &super::selector::TimelineRoiTarget,
    base: &ArtifactManifest,
    target: &ArtifactManifest,
    policy: &ResolvePolicy,
    deadline: Option<Instant>,
) -> Step<Plan> {
    let role = "unit";
    if base.settings.frame_rate != target.settings.frame_rate
        || base.settings.frames_per_part() != target.settings.frames_per_part()
    {
        return stale(StaleReason::SettingsChanged {
            detail: "frame rate or frames per part changed".into(),
        });
    }
    let old_unit = base_unit(base, &t.unit)?;
    let rel = t.frames.start_frame - frame_bounds(old_unit).0;
    let len = t.frames.end_frame - t.frames.start_frame;
    let request = |key: &str, abs: u64| SelectRequest::TimelineRoi {
        unit: key.to_owned(),
        frames: Some(FrameRange {
            start: abs,
            end: abs + len,
        }),
        roi: Some(t.roi),
    };
    let plan = |key: &str, abs: u64, method| Plan {
        request: request(key, abs),
        moves: vec![Move { role, method }],
    };
    let (same_key, skip_same_key_region) = match locate(&t.unit, base, target) {
        Located::Unit(u, method) => return Ok(plan(&u.key, frame_bounds(u).0 + rel, method)),
        Located::Ambiguous(keys) => return ambiguous(role, &t.unit, keys),
        Located::Missing { same_key } => (same_key, false),
        Located::Twins { same_key } => {
            let uncorroborated = same_key.is_some_and(|sk| sk.fingerprint == t.unit.fingerprint);
            (same_key, uncorroborated)
        }
    };
    if old_unit.parts.is_empty() {
        return gone(role, &t.unit, same_key);
    }
    let fpp = base.settings.frames_per_part();
    let (first, last) = covered_frame_parts(&base.settings, rel, len);
    let needle = &old_unit.parts[first as usize..=last as usize];
    let intra = rel % fpp;
    let (unit, abs) = search_parts(
        role,
        &t.unit,
        needle,
        same_key,
        skip_same_key_region,
        base,
        target,
        policy,
        deadline,
        |u, i| {
            let (s, e) = frame_bounds(u);
            let new_rel = i as u64 * fpp + intra;
            (s + new_rel + len <= e).then_some(s + new_rel)
        },
        |abs| format!("frame {abs}"),
    )?;
    Ok(plan(&unit.key, abs, ReanchorMethod::RegionSearch))
}

fn plan_graph(
    t: &super::selector::GraphNodeTarget,
    base: &ArtifactManifest,
    target: &ArtifactManifest,
    policy: &ResolvePolicy,
    deadline: Option<Instant>,
) -> Step<Plan> {
    let old_node = base_unit(base, &t.unit)?;
    let (node_key, parts, node_method) = match locate(&t.unit, base, target) {
        Located::Unit(u, method) => (u.key.clone(), t.parts, method),
        Located::Ambiguous(keys) => return ambiguous("unit", &t.unit, keys),
        Located::Missing { same_key } | Located::Twins { same_key } => {
            let skip_same_key_region =
                same_key.is_some_and(|sk| sk.fingerprint == t.unit.fingerprint);
            let Some(p) = t.parts else {
                return gone("unit", &t.unit, same_key);
            };
            let needle = &old_node.parts[p.start as usize..p.end as usize];
            let width = p.end - p.start;
            let (unit, span) = search_parts(
                "unit",
                &t.unit,
                needle,
                same_key,
                skip_same_key_region,
                base,
                target,
                policy,
                deadline,
                |_, i| {
                    Some(PartSpan {
                        start: i as u32,
                        end: i as u32 + width,
                    })
                },
                |s| format!("part {}", s.start),
            )?;
            (unit.key.clone(), Some(span), ReanchorMethod::RegionSearch)
        }
    };
    let mut moves = vec![Move {
        role: "unit",
        method: node_method,
    }];
    let reference = match &t.reference {
        None => None,
        Some(ref_anchor) => match locate(ref_anchor, base, target) {
            Located::Unit(u, method) => {
                if u.key == node_key {
                    return stale(StaleReason::VerificationFailed {
                        detail: "reference and primary unit resolved to the same unit".into(),
                    });
                }
                moves.push(Move {
                    role: "reference",
                    method,
                });
                Some(u.key.clone())
            }
            Located::Ambiguous(keys) => return ambiguous("reference", ref_anchor, keys),
            Located::Missing { same_key } | Located::Twins { same_key } => {
                return gone("reference", ref_anchor, same_key)
            }
        },
    };
    Ok(Plan {
        request: SelectRequest::GraphNode {
            unit: node_key,
            parts,
            reference,
        },
        moves,
    })
}

fn plan_layer(
    t: &super::selector::LayerRegionTarget,
    base: &ArtifactManifest,
    target: &ArtifactManifest,
    policy: &ResolvePolicy,
    deadline: Option<Instant>,
) -> Step<Plan> {
    let role = "unit";
    let old_unit = base_unit(base, &t.unit)?;
    let tiled = !old_unit.parts.is_empty();
    if tiled && base.settings.tile_px != target.settings.tile_px {
        return stale(StaleReason::SettingsChanged {
            detail: "tile size changed".into(),
        });
    }
    let request = |key: &str, region: PixelRect| SelectRequest::LayerRegion {
        unit: key.to_owned(),
        region: Some(region),
        mask: t.mask,
    };
    let (same_key, skip_same_key_region) = match locate(&t.unit, base, target) {
        Located::Unit(u, method) => {
            return Ok(Plan {
                request: request(&u.key, t.region),
                moves: vec![Move { role, method }],
            })
        }
        Located::Ambiguous(keys) => return ambiguous(role, &t.unit, keys),
        Located::Missing { same_key } => (same_key, false),
        Located::Twins { same_key } => {
            let uncorroborated = same_key.is_some_and(|sk| sk.fingerprint == t.unit.fingerprint);
            (same_key, uncorroborated)
        }
    };
    let (Some(tile), true) = (base.settings.tile_px, tiled) else {
        return gone(role, &t.unit, same_key);
    };
    let Locus::Layer { width, height, .. } = old_unit.locus else {
        return gone(role, &t.unit, same_key);
    };
    let cols = tile_grid(width, height, tile).0;
    let (tx0, ty0, bw, bh) = covered_tiles(&t.region, tile);
    let mut block = Vec::with_capacity((bw * bh) as usize);
    for ty in ty0..ty0 + bh {
        for tx in tx0..tx0 + bw {
            block.push(old_unit.parts[(ty * cols + tx) as usize]);
        }
    }
    let tsz = u64::from(tile);
    let place = |u: &LogicalUnit| -> Vec<PixelRect> {
        let Locus::Layer { width, height, .. } = u.locus else {
            return Vec::new();
        };
        if u.parts.is_empty() {
            return Vec::new();
        }
        let (ncols, nrows) = tile_grid(width, height, tile);
        let mut out = Vec::new();
        if bw > ncols || bh > nrows {
            return out;
        }
        for oy in 0..=nrows - bh {
            for ox in 0..=ncols - bw {
                let hit = (0..bh).all(|dy| {
                    (0..bw).all(|dx| {
                        u.parts[((oy + dy) * ncols + ox + dx) as usize]
                            == block[(dy * bw + dx) as usize]
                    })
                });
                if !hit {
                    continue;
                }
                let x = ox * tsz + u64::from(t.region.x) % tsz;
                let y = oy * tsz + u64::from(t.region.y) % tsz;
                if x + u64::from(t.region.width) <= u64::from(width)
                    && y + u64::from(t.region.height) <= u64::from(height)
                {
                    out.push(PixelRect {
                        x: x as u32,
                        y: y as u32,
                        width: t.region.width,
                        height: t.region.height,
                    });
                }
            }
        }
        out
    };
    let describe = |r: &PixelRect| format!("{},{}", r.x, r.y);
    if !skip_same_key_region {
        if let Some(sk) = same_key {
            check_deadline(deadline)?;
            let hits = place(sk);
            match hits.len() {
                0 => {}
                1 => {
                    return Ok(Plan {
                        request: request(&sk.key, hits[0]),
                        moves: vec![Move {
                            role,
                            method: ReanchorMethod::RegionSearch,
                        }],
                    })
                }
                _ => {
                    let c = hits
                        .iter()
                        .map(|r| format!("{}@{}", sk.key, describe(r)))
                        .collect();
                    return ambiguous(role, &t.unit, c);
                }
            }
        }
    }
    if policy.wide_search && block.len() >= policy.min_wide_search_parts {
        let mut base_occ = 0usize;
        for b in base.units.iter().filter(|u| u.kind == t.unit.kind) {
            check_deadline(deadline)?;
            base_occ += place(b).len();
            if base_occ > 1 {
                return gone(role, &t.unit, same_key);
            }
        }
        let mut hits: Vec<(&LogicalUnit, PixelRect)> = Vec::new();
        for u in target.units.iter().filter(|u| {
            u.kind == t.unit.kind && Some(u.key.as_str()) != same_key.map(|s| s.key.as_str())
        }) {
            check_deadline(deadline)?;
            hits.extend(place(u).into_iter().map(|r| (u, r)));
        }
        match hits.len() {
            0 => {}
            1 => {
                return Ok(Plan {
                    request: request(&hits[0].0.key, hits[0].1),
                    moves: vec![Move {
                        role,
                        method: ReanchorMethod::RegionSearch,
                    }],
                })
            }
            _ => {
                let c = hits
                    .iter()
                    .map(|(u, r)| format!("{}@{}", u.key, describe(r)))
                    .collect();
                return ambiguous(role, &t.unit, c);
            }
        }
    }
    gone(role, &t.unit, same_key)
}

fn same_anchor_place(a: &UnitAnchor, b: &UnitAnchor) -> bool {
    a.key == b.key && a.chunk_label == b.chunk_label
}

/// Exact means: same keys, same chunks, same region coordinates.
fn same_region(old: &Target, new: &Target) -> bool {
    match (old, new) {
        (Target::TextSpan(a), Target::TextSpan(b)) => {
            same_anchor_place(&a.unit, &b.unit)
                && (a.span.start_byte, a.span.end_byte) == (b.span.start_byte, b.span.end_byte)
        }
        (Target::TimelineRoi(a), Target::TimelineRoi(b)) => {
            same_anchor_place(&a.unit, &b.unit)
                && (a.frames.start_frame, a.frames.end_frame)
                    == (b.frames.start_frame, b.frames.end_frame)
                && a.roi == b.roi
        }
        (Target::GraphNode(a), Target::GraphNode(b)) => {
            same_anchor_place(&a.unit, &b.unit)
                && a.unit.locus == b.unit.locus
                && a.parts == b.parts
                && match (&a.reference, &b.reference) {
                    (None, None) => true,
                    (Some(x), Some(y)) => same_anchor_place(x, y) && x.locus == y.locus,
                    _ => false,
                }
        }
        (Target::LayerRegion(a), Target::LayerRegion(b)) => {
            let place = |l: &Locus| match l {
                Locus::Layer { z, x, y, .. } => Some((*z, *x, *y)),
                _ => None,
            };
            same_anchor_place(&a.unit, &b.unit)
                && place(&a.unit.locus) == place(&b.unit.locus)
                && a.region == b.region
        }
        _ => false,
    }
}

fn signed_delta(from: u64, to: u64) -> i64 {
    (i128::from(to) - i128::from(from)) as i64
}

fn shifts(old: &Target, new: &Target, moves: &[Move]) -> Vec<AnchorShift> {
    let delta = match (old, new) {
        (Target::TextSpan(a), Target::TextSpan(b)) => RegionDelta::Text {
            bytes: signed_delta(a.span.start_byte, b.span.start_byte),
            lines: signed_delta(a.span.start_line, b.span.start_line),
        },
        (Target::TimelineRoi(a), Target::TimelineRoi(b)) => RegionDelta::Frames {
            frames: signed_delta(a.frames.start_frame, b.frames.start_frame),
            from_timecode: a.frames.start_timecode.clone(),
            to_timecode: b.frames.start_timecode.clone(),
        },
        (Target::GraphNode(a), Target::GraphNode(b)) => match (a.parts, b.parts) {
            (Some(x), Some(y)) => RegionDelta::Primitives {
                parts: i64::from(y.start) - i64::from(x.start),
            },
            _ => RegionDelta::None,
        },
        (Target::LayerRegion(a), Target::LayerRegion(b)) => {
            let origin = |l: &Locus| match l {
                Locus::Layer { x, y, .. } => (*x, *y),
                _ => (0, 0),
            };
            let (ax, ay) = origin(&a.unit.locus);
            let (bx, by) = origin(&b.unit.locus);
            RegionDelta::Pixels {
                dx: (bx + i64::from(b.region.x)) - (ax + i64::from(a.region.x)),
                dy: (by + i64::from(b.region.y)) - (ay + i64::from(a.region.y)),
            }
        }
        _ => RegionDelta::None,
    };
    let normalize = |d: RegionDelta| match d {
        RegionDelta::Text { bytes: 0, lines: 0 }
        | RegionDelta::Primitives { parts: 0 }
        | RegionDelta::Pixels { dx: 0, dy: 0 } => RegionDelta::None,
        RegionDelta::Frames { frames: 0, .. } => RegionDelta::None,
        other => other,
    };
    old.anchors()
        .into_iter()
        .zip(new.anchors())
        .zip(moves)
        .enumerate()
        .map(|(i, ((a, b), m))| AnchorShift {
            role: m.role.to_owned(),
            method: m.method,
            from_key: a.key.clone(),
            to_key: b.key.clone(),
            from_chunk: a.chunk_label.clone(),
            to_chunk: b.chunk_label.clone(),
            unit_edited: a.fingerprint != b.fingerprint,
            locus: (a.locus != b.locus).then(|| LocusChange {
                from: a.locus.clone(),
                to: b.locus.clone(),
            }),
            delta: if i == 0 {
                normalize(delta.clone())
            } else {
                RegionDelta::None
            },
        })
        .collect()
}

fn method_label(m: ReanchorMethod) -> &'static str {
    match m {
        ReanchorMethod::SameKey => "same key",
        ReanchorMethod::FingerprintMatch => "fingerprint match",
        ReanchorMethod::ContextMatch => "fingerprint and neighbor match",
        ReanchorMethod::RegionSearch => "region search",
    }
}

fn summary_text(anchors: &[AnchorShift]) -> String {
    anchors
        .iter()
        .map(|s| {
            let mut parts = vec![format!("{} `{}`", s.role, s.from_key)];
            if s.to_key != s.from_key {
                parts.push(format!("moved to `{}`", s.to_key));
            }
            if s.to_chunk != s.from_chunk {
                parts.push(format!("from {} to {}", s.from_chunk, s.to_chunk));
            }
            parts.push(format!("by {}", method_label(s.method)));
            if s.unit_edited {
                parts.push("unit edited outside the region".into());
            }
            if s.locus.is_some() {
                parts.push("unit locus changed".into());
            }
            match &s.delta {
                RegionDelta::None => {}
                RegionDelta::Text { bytes, lines } => {
                    parts.push(format!("{lines:+} lines, {bytes:+} bytes"))
                }
                RegionDelta::Frames {
                    frames,
                    from_timecode,
                    to_timecode,
                } => parts.push(format!(
                    "{frames:+} frames ({from_timecode} -> {to_timecode})"
                )),
                RegionDelta::Primitives { parts: p } => parts.push(format!("{p:+} primitives")),
                RegionDelta::Pixels { dx, dy } => parts.push(format!("{dx:+},{dy:+} px")),
            }
            parts.join(", ")
        })
        .collect::<Vec<_>>()
        .join("; ")
}

#[cfg(test)]
mod kmp_tests {
    use super::find_all;

    fn naive_find_all<T: PartialEq>(hay: &[T], needle: &[T]) -> Vec<usize> {
        if needle.is_empty() || needle.len() > hay.len() {
            return Vec::new();
        }
        (0..=hay.len() - needle.len())
            .filter(|&i| hay[i..i + needle.len()] == *needle)
            .collect()
    }

    #[test]
    fn kmp_matches_naive_on_periodic_overlapping_and_edge_inputs() {
        let cases: &[(&[u8], &[u8])] = &[
            (b"", b"a"),
            (b"abc", b""),
            (b"ab", b"abc"),
            (b"aaaaa", b"aa"),
            (b"ababababa", b"aba"),
            (b"aabaaabaaabaa", b"aabaa"),
            (b"mississippi", b"issi"),
            (b"abcdef", b"gh"),
        ];
        for &(hay, needle) in cases {
            assert_eq!(find_all(hay, needle), naive_find_all(hay, needle));
        }
        // Pseudo-random binary strings over small alphabet (high overlap probability).
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state & 3) as u8
        };
        for _ in 0..100 {
            let hay: Vec<u8> = (0..64).map(|_| next()).collect();
            let nlen = ((next() as usize) % 6) + 1;
            let needle: Vec<u8> = (0..nlen).map(|_| next()).collect();
            assert_eq!(find_all(&hay, &needle), naive_find_all(&hay, &needle));
        }
    }
}
