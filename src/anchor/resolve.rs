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

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use super::digest::Digest;
use super::manifest::{tile_grid, verify_manifest, ChunkSource};
use super::model::{ArtifactManifest, Locus, LogicalUnit, Modality};
use super::selector::{
    covered_frame_parts, covered_tiles, select_cached, ByteRange, ChunkCache, FrameRange, PartSpan,
    PixelRect, SelectRequest, Selector, Target, UnitAnchor, SELECTOR_FORMAT,
};
use crate::types::MembusError;

/// Limits on searching outside the selected unit's own key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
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

fn verify_cached(
    selector: &Selector,
    manifest: &ArtifactManifest,
    cache: &mut ChunkCache<'_>,
) -> Result<(), MembusError> {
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
    let recreated = select_cached(manifest, &selector.to_request(), cache)?;
    if recreated != *selector {
        return Err(MembusError::InvalidArgument(
            "selector does not verify against its own revision".into(),
        ));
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
    verify_manifest(base)?;
    verify_manifest(target)?;
    if target.artifact != selector.artifact {
        return Err(MembusError::InvalidArgument(format!(
            "target revision belongs to artifact `{}`, not `{}`",
            target.artifact, selector.artifact
        )));
    }
    let mut cache = ChunkCache::new(source);
    if base.modality.is_textual() {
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
                from: base.modality,
                to: target.modality,
            },
        });
    }
    match resolve_inner(selector, base, target, &mut cache, policy) {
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
) -> Step<ResolveOutcome> {
    let plan = match &selector.target {
        Target::CodeAstSpan(t) => plan_text(
            "node",
            &t.node,
            t.span.start_byte,
            t.span.end_byte,
            base,
            target,
            cache,
            policy,
        )?,
        Target::ManuscriptPassageAnchor(t) => plan_text(
            "passage",
            &t.passage,
            t.span.start_byte,
            t.span.end_byte,
            base,
            target,
            cache,
            policy,
        )?,
        Target::SceneTimecodeRoi(t) => plan_scene(t, base, target, policy)?,
        Target::MeshNodeCamera(t) => plan_mesh(t, base, target, policy)?,
        Target::ImageMaskLayer(t) => plan_image(t, base, target, policy)?,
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
}

fn locate<'a>(anchor: &UnitAnchor, target: &'a ArtifactManifest) -> Located<'a> {
    let same_key = target.unit(&anchor.key).filter(|u| u.kind == anchor.kind);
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
    match candidates.len() {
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
    }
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

/// All (possibly overlapping) start offsets of `needle` in `hay`.
fn find_all<T: PartialEq>(hay: &[T], needle: &[T]) -> Vec<usize> {
    if needle.is_empty() || needle.len() > hay.len() {
        return Vec::new();
    }
    (0..=hay.len() - needle.len())
        .filter(|&i| hay[i] == needle[0] && hay[i..i + needle.len()] == *needle)
        .collect()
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
    let request = |key: &str, at: u64| {
        let range = Some(ByteRange {
            start: at,
            end: at + len,
        });
        if base.modality == Modality::Code {
            SelectRequest::CodeAstSpan {
                node: key.to_owned(),
                bytes: range,
            }
        } else {
            SelectRequest::ManuscriptPassageAnchor {
                passage: key.to_owned(),
                bytes: range,
            }
        }
    };
    let plan = |key: &str, at: u64, method| Plan {
        request: request(key, at),
        moves: vec![Move { role, method }],
    };
    let same_key = match locate(anchor, target) {
        Located::Unit(u, method) => {
            let digest = target.chunk_of(u).digest;
            if cache.get(&digest)?.is_none() {
                return stale(StaleReason::ChunkUnavailable { digest });
            }
            return Ok(plan(&u.key, text_bounds(u).0 + rel, method));
        }
        Located::Ambiguous(keys) => return ambiguous(role, anchor, keys),
        Located::Missing { same_key } => same_key,
    };

    // Region search inside the unit that kept the key.
    if let Some(sk) = same_key {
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

    // Wide search across every unit of the same kind.
    if policy.wide_search && region.len() >= policy.min_wide_search_bytes {
        let mut positions: BTreeSet<(u32, u64)> = BTreeSet::new();
        for u in target.units.iter().filter(|u| u.kind == anchor.kind) {
            let (s, e) = text_bounds(u);
            let digest = target.chunk_of(u).digest;
            let Some(bytes) = cache.get(&digest)? else {
                return stale(StaleReason::ChunkUnavailable { digest });
            };
            for i in find_all(&bytes[s as usize..e as usize], &region) {
                positions.insert((u.chunk, s + i as u64));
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
    target: &'a ArtifactManifest,
    policy: &ResolvePolicy,
    accept: impl Fn(&'a LogicalUnit, usize) -> Option<P>,
    describe: impl Fn(&P) -> String,
) -> Step<(&'a LogicalUnit, P)> {
    if needle.is_empty() {
        return gone(role, anchor, same_key);
    }
    if let Some(sk) = same_key {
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
    if policy.wide_search && needle.len() >= policy.min_wide_search_parts {
        let mut hits: Vec<(&LogicalUnit, P)> = Vec::new();
        for u in target.units.iter().filter(|u| {
            u.kind == anchor.kind && Some(u.key.as_str()) != same_key.map(|s| s.key.as_str())
        }) {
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

fn plan_scene(
    t: &super::selector::SceneTimecodeRoi,
    base: &ArtifactManifest,
    target: &ArtifactManifest,
    policy: &ResolvePolicy,
) -> Step<Plan> {
    let role = "shot";
    if base.settings.frame_rate != target.settings.frame_rate
        || base.settings.frames_per_part() != target.settings.frames_per_part()
    {
        return stale(StaleReason::SettingsChanged {
            detail: "frame rate or frames per part changed".into(),
        });
    }
    let old_unit = base_unit(base, &t.shot)?;
    let rel = t.frames.start_frame - frame_bounds(old_unit).0;
    let len = t.frames.end_frame - t.frames.start_frame;
    let request = |key: &str, abs: u64| SelectRequest::SceneTimecodeRoi {
        shot: key.to_owned(),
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
    let same_key = match locate(&t.shot, target) {
        Located::Unit(u, method) => return Ok(plan(&u.key, frame_bounds(u).0 + rel, method)),
        Located::Ambiguous(keys) => return ambiguous(role, &t.shot, keys),
        Located::Missing { same_key } => same_key,
    };
    if old_unit.parts.is_empty() {
        return gone(role, &t.shot, same_key);
    }
    let fpp = base.settings.frames_per_part();
    let (first, last) = covered_frame_parts(&base.settings, rel, len);
    let needle = &old_unit.parts[first as usize..=last as usize];
    let intra = rel % fpp;
    let (unit, abs) = search_parts(
        role,
        &t.shot,
        needle,
        same_key,
        target,
        policy,
        |u, i| {
            let (s, e) = frame_bounds(u);
            let new_rel = i as u64 * fpp + intra;
            (s + new_rel + len <= e).then_some(s + new_rel)
        },
        |abs| format!("frame {abs}"),
    )?;
    Ok(plan(&unit.key, abs, ReanchorMethod::RegionSearch))
}

fn plan_mesh(
    t: &super::selector::MeshNodeCamera,
    base: &ArtifactManifest,
    target: &ArtifactManifest,
    policy: &ResolvePolicy,
) -> Step<Plan> {
    let old_node = base_unit(base, &t.node)?;
    let (node_key, primitives, node_method) = match locate(&t.node, target) {
        Located::Unit(u, method) => (u.key.clone(), t.primitives, method),
        Located::Ambiguous(keys) => return ambiguous("node", &t.node, keys),
        Located::Missing { same_key } => {
            let Some(p) = t.primitives else {
                return gone("node", &t.node, same_key);
            };
            let needle = &old_node.parts[p.start as usize..p.end as usize];
            let width = p.end - p.start;
            let (unit, span) = search_parts(
                "node",
                &t.node,
                needle,
                same_key,
                target,
                policy,
                |_, i| {
                    Some(PartSpan {
                        start: i as u32,
                        end: i as u32 + width,
                    })
                },
                |s| format!("primitive {}", s.start),
            )?;
            (unit.key.clone(), Some(span), ReanchorMethod::RegionSearch)
        }
    };
    let mut moves = vec![Move {
        role: "node",
        method: node_method,
    }];
    let camera = match &t.camera {
        None => None,
        Some(cam) => match locate(cam, target) {
            Located::Unit(u, method) => {
                if u.key == node_key {
                    return stale(StaleReason::VerificationFailed {
                        detail: "camera and node resolved to the same unit".into(),
                    });
                }
                moves.push(Move {
                    role: "camera",
                    method,
                });
                Some(u.key.clone())
            }
            Located::Ambiguous(keys) => return ambiguous("camera", cam, keys),
            Located::Missing { same_key } => return gone("camera", cam, same_key),
        },
    };
    Ok(Plan {
        request: SelectRequest::MeshNodeCamera {
            node: node_key,
            primitives,
            camera,
        },
        moves,
    })
}

fn plan_image(
    t: &super::selector::ImageMaskLayer,
    base: &ArtifactManifest,
    target: &ArtifactManifest,
    policy: &ResolvePolicy,
) -> Step<Plan> {
    let role = "layer";
    let old_unit = base_unit(base, &t.layer)?;
    let tiled = !old_unit.parts.is_empty();
    if tiled && base.settings.tile_px != target.settings.tile_px {
        return stale(StaleReason::SettingsChanged {
            detail: "tile size changed".into(),
        });
    }
    let request = |key: &str, region: PixelRect| SelectRequest::ImageMaskLayer {
        layer: key.to_owned(),
        region: Some(region),
        mask: t.mask,
    };
    let same_key = match locate(&t.layer, target) {
        Located::Unit(u, method) => {
            return Ok(Plan {
                request: request(&u.key, t.region),
                moves: vec![Move { role, method }],
            })
        }
        Located::Ambiguous(keys) => return ambiguous(role, &t.layer, keys),
        Located::Missing { same_key } => same_key,
    };
    let (Some(tile), true) = (base.settings.tile_px, tiled) else {
        return gone(role, &t.layer, same_key);
    };
    let Locus::Layer { width, height, .. } = old_unit.locus else {
        return gone(role, &t.layer, same_key);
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
    if let Some(sk) = same_key {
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
                return ambiguous(role, &t.layer, c);
            }
        }
    }
    if policy.wide_search && block.len() >= policy.min_wide_search_parts {
        let mut hits: Vec<(&LogicalUnit, PixelRect)> = Vec::new();
        for u in target.units.iter().filter(|u| {
            u.kind == t.layer.kind && Some(u.key.as_str()) != same_key.map(|s| s.key.as_str())
        }) {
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
                return ambiguous(role, &t.layer, c);
            }
        }
    }
    gone(role, &t.layer, same_key)
}

fn same_anchor_place(a: &UnitAnchor, b: &UnitAnchor) -> bool {
    a.key == b.key && a.chunk_label == b.chunk_label
}

/// Exact means: same keys, same chunks, same region coordinates.
fn same_region(old: &Target, new: &Target) -> bool {
    match (old, new) {
        (Target::CodeAstSpan(a), Target::CodeAstSpan(b)) => {
            same_anchor_place(&a.node, &b.node)
                && (a.span.start_byte, a.span.end_byte) == (b.span.start_byte, b.span.end_byte)
        }
        (Target::ManuscriptPassageAnchor(a), Target::ManuscriptPassageAnchor(b)) => {
            same_anchor_place(&a.passage, &b.passage)
                && (a.span.start_byte, a.span.end_byte) == (b.span.start_byte, b.span.end_byte)
        }
        (Target::SceneTimecodeRoi(a), Target::SceneTimecodeRoi(b)) => {
            same_anchor_place(&a.shot, &b.shot)
                && (a.frames.start_frame, a.frames.end_frame)
                    == (b.frames.start_frame, b.frames.end_frame)
                && a.roi == b.roi
        }
        (Target::MeshNodeCamera(a), Target::MeshNodeCamera(b)) => {
            same_anchor_place(&a.node, &b.node)
                && a.node.locus == b.node.locus
                && a.primitives == b.primitives
                && match (&a.camera, &b.camera) {
                    (None, None) => true,
                    (Some(x), Some(y)) => same_anchor_place(x, y) && x.locus == y.locus,
                    _ => false,
                }
        }
        (Target::ImageMaskLayer(a), Target::ImageMaskLayer(b)) => {
            let place = |l: &Locus| match l {
                Locus::Layer { z, x, y, .. } => Some((*z, *x, *y)),
                _ => None,
            };
            same_anchor_place(&a.layer, &b.layer)
                && place(&a.layer.locus) == place(&b.layer.locus)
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
        (Target::CodeAstSpan(a), Target::CodeAstSpan(b)) => RegionDelta::Text {
            bytes: signed_delta(a.span.start_byte, b.span.start_byte),
            lines: signed_delta(a.span.start_line, b.span.start_line),
        },
        (Target::ManuscriptPassageAnchor(a), Target::ManuscriptPassageAnchor(b)) => {
            RegionDelta::Text {
                bytes: signed_delta(a.span.start_byte, b.span.start_byte),
                lines: signed_delta(a.span.start_line, b.span.start_line),
            }
        }
        (Target::SceneTimecodeRoi(a), Target::SceneTimecodeRoi(b)) => RegionDelta::Frames {
            frames: signed_delta(a.frames.start_frame, b.frames.start_frame),
            from_timecode: a.frames.start_timecode.clone(),
            to_timecode: b.frames.start_timecode.clone(),
        },
        (Target::MeshNodeCamera(a), Target::MeshNodeCamera(b)) => {
            match (a.primitives, b.primitives) {
                (Some(x), Some(y)) => RegionDelta::Primitives {
                    parts: i64::from(y.start) - i64::from(x.start),
                },
                _ => RegionDelta::None,
            }
        }
        (Target::ImageMaskLayer(a), Target::ImageMaskLayer(b)) => {
            let origin = |l: &Locus| match l {
                Locus::Layer { x, y, .. } => (*x, *y),
                _ => (0, 0),
            };
            let (ax, ay) = origin(&a.layer.locus);
            let (bx, by) = origin(&b.layer.locus);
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
