//! Typed fine logical selectors over coarse chunks, and how they are created.

use std::collections::{HashMap, VecDeque};

use serde::{Deserialize, Serialize};

use super::manifest::load_verified;
pub(super) use super::manifest::{verify_manifest, ChunkSource};
use super::model::{
    tile_grid, ArtifactManifest, Digest, FieldHasher, Locus, LogicalUnit, ManifestSettings,
    Modality, Rational,
};
use crate::types::MembusError;

/// Selector format tag written into every selector.
pub const SELECTOR_FORMAT: &str = "membus.anchor.selector/1";

/// Region-of-interest scale: coordinates are parts per million of the frame.
pub const ROI_SCALE: u32 = 1_000_000;

/// A pinned reference to one logical unit of one revision.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnitAnchor {
    pub key: String,
    pub kind: String,
    /// Label of the coarse chunk holding the unit (file, reel, asset, image or section).
    pub chunk_label: String,
    /// Content digest of that chunk.
    pub chunk_digest: Digest,
    pub fingerprint: Digest,
    pub locus: Locus,
    pub context: Digest,
}

impl UnitAnchor {
    fn of(manifest: &ArtifactManifest, unit: &LogicalUnit) -> Self {
        let chunk = manifest.chunk_of(unit);
        Self {
            key: unit.key.clone(),
            kind: unit.kind.clone(),
            chunk_label: chunk.label.clone(),
            chunk_digest: chunk.digest,
            fingerprint: unit.fingerprint,
            locus: unit.locus.clone(),
            context: unit.context,
        }
    }
}

/// Half-open byte span in a textual chunk, with 1-based inclusive line numbers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TextSpan {
    pub start_byte: u64,
    pub end_byte: u64,
    pub start_line: u64,
    pub end_line: u64,
}

/// Half-open frame span on a reel with non-drop-frame `HH:MM:SS:FF` labels. The end
/// timecode labels the first frame after the span.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrameSpan {
    pub start_frame: u64,
    pub end_frame: u64,
    pub start_timecode: String,
    pub end_timecode: String,
}

/// Normalized region of interest in parts per million of the frame ([`ROI_SCALE`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Roi {
    pub x_ppm: u32,
    pub y_ppm: u32,
    pub w_ppm: u32,
    pub h_ppm: u32,
}

impl Roi {
    /// The whole frame.
    pub const FULL: Roi = Roi {
        x_ppm: 0,
        y_ppm: 0,
        w_ppm: ROI_SCALE,
        h_ppm: ROI_SCALE,
    };
}

/// Half-open range of fine parts (mesh primitives).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartSpan {
    pub start: u32,
    pub end: u32,
}

/// Pixel rectangle relative to a layer's top-left corner.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PixelRect {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

/// Half-open byte range inside a textual chunk.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ByteRange {
    pub start: u64,
    pub end: u64,
}

/// Half-open absolute frame range on a reel.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrameRange {
    pub start: u64,
    pub end: u64,
}

/// A span inside one AST node of a source file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeAstSpan {
    pub node: UnitAnchor,
    pub span: TextSpan,
}

impl CodeAstSpan {
    /// Path of the file (chunk label) holding the node.
    pub fn file(&self) -> &str {
        &self.node.chunk_label
    }
}

/// A frame range and region of interest inside one shot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SceneTimecodeRoi {
    pub shot: UnitAnchor,
    pub frames: FrameSpan,
    pub roi: Roi,
}

/// A scene-graph node (optionally a primitive range of it) seen through an optional camera.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeshNodeCamera {
    pub node: UnitAnchor,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primitives: Option<PartSpan>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub camera: Option<UnitAnchor>,
}

/// A masked rectangle of one image layer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageMaskLayer {
    pub layer: UnitAnchor,
    pub region: PixelRect,
    /// Optional CAS digest of the mask bitmap restricting the rectangle.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mask: Option<Digest>,
}

/// A span inside one passage of a manuscript section.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManuscriptPassageAnchor {
    pub passage: UnitAnchor,
    pub span: TextSpan,
}

impl ManuscriptPassageAnchor {
    /// Label of the section (chunk) holding the passage, for example a chapter.
    pub fn section(&self) -> &str {
        &self.passage.chunk_label
    }
}

/// The typed fine logical selector of one modality.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "selector", rename_all = "snake_case")]
pub enum Target {
    CodeAstSpan(CodeAstSpan),
    SceneTimecodeRoi(SceneTimecodeRoi),
    MeshNodeCamera(MeshNodeCamera),
    ImageMaskLayer(ImageMaskLayer),
    ManuscriptPassageAnchor(ManuscriptPassageAnchor),
}

impl Target {
    pub fn modality(&self) -> Modality {
        match self {
            Target::CodeAstSpan(_) => Modality::Code,
            Target::SceneTimecodeRoi(_) => Modality::Scene,
            Target::MeshNodeCamera(_) => Modality::Mesh,
            Target::ImageMaskLayer(_) => Modality::Image,
            Target::ManuscriptPassageAnchor(_) => Modality::Manuscript,
        }
    }

    /// Every unit anchor the target pins, primary first.
    pub fn anchors(&self) -> Vec<&UnitAnchor> {
        match self {
            Target::CodeAstSpan(t) => vec![&t.node],
            Target::SceneTimecodeRoi(t) => vec![&t.shot],
            Target::MeshNodeCamera(t) => {
                let mut v = vec![&t.node];
                v.extend(t.camera.as_ref());
                v
            }
            Target::ImageMaskLayer(t) => vec![&t.layer],
            Target::ManuscriptPassageAnchor(t) => vec![&t.passage],
        }
    }
}

/// A verifiable link from a diagram element (or agent) to a region of one artifact revision.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Selector {
    pub format: String,
    pub artifact: String,
    pub revision: String,
    pub manifest_digest: Digest,
    /// Logical anchor hash of the selected region's content. Re-anchoring preserves it.
    pub anchor_hash: Digest,
    pub target: Target,
}

impl Selector {
    /// Content-addressed selector id: SHA-256 of the canonical JSON encoding.
    pub fn id(&self) -> Digest {
        Digest::of(&serde_json::to_vec(self).unwrap_or_default())
    }

    pub fn modality(&self) -> Modality {
        self.target.modality()
    }

    /// Distinct chunk digests the selector references, in anchor order.
    pub fn chunk_digests(&self) -> Vec<Digest> {
        let mut out: Vec<Digest> = Vec::new();
        for a in self.target.anchors() {
            if !out.contains(&a.chunk_digest) {
                out.push(a.chunk_digest);
            }
        }
        out
    }

    /// The request that recreates this selector from its own revision.
    pub fn to_request(&self) -> SelectRequest {
        match &self.target {
            Target::CodeAstSpan(t) => SelectRequest::CodeAstSpan {
                node: t.node.key.clone(),
                bytes: Some(ByteRange {
                    start: t.span.start_byte,
                    end: t.span.end_byte,
                }),
            },
            Target::ManuscriptPassageAnchor(t) => SelectRequest::ManuscriptPassageAnchor {
                passage: t.passage.key.clone(),
                bytes: Some(ByteRange {
                    start: t.span.start_byte,
                    end: t.span.end_byte,
                }),
            },
            Target::SceneTimecodeRoi(t) => SelectRequest::SceneTimecodeRoi {
                shot: t.shot.key.clone(),
                frames: Some(FrameRange {
                    start: t.frames.start_frame,
                    end: t.frames.end_frame,
                }),
                roi: Some(t.roi),
            },
            Target::MeshNodeCamera(t) => SelectRequest::MeshNodeCamera {
                node: t.node.key.clone(),
                primitives: t.primitives,
                camera: t.camera.as_ref().map(|c| c.key.clone()),
            },
            Target::ImageMaskLayer(t) => SelectRequest::ImageMaskLayer {
                layer: t.layer.key.clone(),
                region: Some(t.region),
                mask: t.mask,
            },
        }
    }
}

/// A request to select a region of one revision. Omitted ranges select the whole unit.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "selector", rename_all = "snake_case", deny_unknown_fields)]
pub enum SelectRequest {
    CodeAstSpan {
        node: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        bytes: Option<ByteRange>,
    },
    SceneTimecodeRoi {
        shot: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        frames: Option<FrameRange>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        roi: Option<Roi>,
    },
    MeshNodeCamera {
        node: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        primitives: Option<PartSpan>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        camera: Option<String>,
    },
    ImageMaskLayer {
        layer: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        region: Option<PixelRect>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mask: Option<Digest>,
    },
    ManuscriptPassageAnchor {
        passage: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        bytes: Option<ByteRange>,
    },
}

impl SelectRequest {
    pub fn modality(&self) -> Modality {
        match self {
            SelectRequest::CodeAstSpan { .. } => Modality::Code,
            SelectRequest::SceneTimecodeRoi { .. } => Modality::Scene,
            SelectRequest::MeshNodeCamera { .. } => Modality::Mesh,
            SelectRequest::ImageMaskLayer { .. } => Modality::Image,
            SelectRequest::ManuscriptPassageAnchor { .. } => Modality::Manuscript,
        }
    }
}

fn invalid(msg: String) -> MembusError {
    MembusError::InvalidArgument(msg)
}

/// Maximum verified chunk payload bytes retained in one [`ChunkCache`].
const DEFAULT_CHUNK_CACHE_MAX_BYTES: usize = 32 * 1024 * 1024;
/// Maximum cached digest entries (including negative `None` lookups) in one [`ChunkCache`].
const DEFAULT_CHUNK_CACHE_MAX_ENTRIES: usize = 4096;

/// Bounded memoizing verified chunk loader used while selecting and resolving.
pub(crate) struct ChunkCache<'a> {
    source: &'a dyn ChunkSource,
    loaded: HashMap<Digest, Option<Vec<u8>>>,
    order: VecDeque<Digest>,
    cached_bytes: usize,
    max_bytes: usize,
    max_entries: usize,
}

impl<'a> ChunkCache<'a> {
    pub(crate) fn new(source: &'a dyn ChunkSource) -> Self {
        Self::with_limits(
            source,
            DEFAULT_CHUNK_CACHE_MAX_BYTES,
            DEFAULT_CHUNK_CACHE_MAX_ENTRIES,
        )
    }

    pub(crate) fn with_limits(
        source: &'a dyn ChunkSource,
        max_bytes: usize,
        max_entries: usize,
    ) -> Self {
        Self {
            source,
            loaded: HashMap::new(),
            order: VecDeque::new(),
            cached_bytes: 0,
            max_bytes,
            max_entries: max_entries.max(1),
        }
    }

    pub(crate) fn get(&mut self, digest: &Digest) -> Result<Option<&[u8]>, MembusError> {
        if !self.loaded.contains_key(digest) {
            let bytes = load_verified(self.source, digest)?;
            let entry_bytes = bytes.as_ref().map_or(0, Vec::len);
            while !self.loaded.is_empty()
                && (self.loaded.len() >= self.max_entries
                    || self.cached_bytes.saturating_add(entry_bytes) > self.max_bytes)
            {
                let Some(oldest) = self.order.pop_front() else {
                    break;
                };
                if let Some(Some(evicted)) = self.loaded.remove(&oldest) {
                    self.cached_bytes = self.cached_bytes.saturating_sub(evicted.len());
                }
            }
            self.loaded.insert(*digest, bytes);
            self.order.push_back(*digest);
            self.cached_bytes = self.cached_bytes.saturating_add(entry_bytes);
        }
        Ok(self.loaded.get(digest).and_then(|b| b.as_deref()))
    }
}

/// Create a selector over `manifest`. Textual modalities read the chunk from `source`.
pub fn select(
    manifest: &ArtifactManifest,
    request: &SelectRequest,
    source: &dyn ChunkSource,
) -> Result<Selector, MembusError> {
    verify_manifest(manifest)?;
    let mut cache = ChunkCache::new(source);
    select_cached(manifest, request, &mut cache)
}

pub(crate) fn select_cached(
    manifest: &ArtifactManifest,
    request: &SelectRequest,
    cache: &mut ChunkCache<'_>,
) -> Result<Selector, MembusError> {
    if request.modality() != manifest.modality {
        return Err(invalid(format!(
            "a {} selector cannot address a {} artifact",
            request.modality().as_str(),
            manifest.modality.as_str()
        )));
    }
    let unit_named = |key: &str| {
        manifest.unit(key).ok_or_else(|| {
            MembusError::NotFound(format!(
                "unit `{key}` is not in {}@{}",
                manifest.artifact, manifest.revision
            ))
        })
    };
    let (target, anchor_hash) = match request {
        SelectRequest::CodeAstSpan { node, bytes }
        | SelectRequest::ManuscriptPassageAnchor {
            passage: node,
            bytes,
        } => {
            let unit = unit_named(node)?;
            let chunk = manifest.chunk_of(unit);
            let Locus::Text {
                start_byte,
                end_byte,
            } = unit.locus
            else {
                return Err(invalid(format!("unit `{node}` is not textual")));
            };
            let range = bytes.unwrap_or(ByteRange {
                start: start_byte,
                end: end_byte,
            });
            if range.start >= range.end || range.start < start_byte || range.end > end_byte {
                return Err(invalid(format!(
                    "byte range {}..{} is empty or outside unit `{node}` ({start_byte}..{end_byte})",
                    range.start, range.end
                )));
            }
            let data = cache.get(&chunk.digest)?.ok_or_else(|| {
                MembusError::NotFound(format!("chunk {} is not stored", chunk.digest.hex()))
            })?;
            let region = &data[range.start as usize..range.end as usize];
            let span = text_span(data, range);
            let anchor = UnitAnchor::of(manifest, unit);
            let hash = text_anchor_hash(region);
            let target = if manifest.modality == Modality::Code {
                Target::CodeAstSpan(CodeAstSpan { node: anchor, span })
            } else {
                Target::ManuscriptPassageAnchor(ManuscriptPassageAnchor {
                    passage: anchor,
                    span,
                })
            };
            (target, hash)
        }
        SelectRequest::SceneTimecodeRoi { shot, frames, roi } => {
            let unit = unit_named(shot)?;
            let Locus::Timeline {
                start_frame,
                end_frame,
            } = unit.locus
            else {
                return Err(invalid(format!("unit `{shot}` is not a shot")));
            };
            let range = frames.unwrap_or(FrameRange {
                start: start_frame,
                end: end_frame,
            });
            if range.start >= range.end || range.start < start_frame || range.end > end_frame {
                return Err(invalid(format!(
                    "frame range {}..{} is empty or outside shot `{shot}` ({start_frame}..{end_frame})",
                    range.start, range.end
                )));
            }
            let roi = roi.unwrap_or(Roi::FULL);
            validate_roi(&roi)?;
            let rate = manifest
                .settings
                .frame_rate
                .ok_or_else(|| invalid("scene manifest has no frame rate".into()))?;
            let hash = scene_anchor_hash(
                unit,
                &manifest.settings,
                range.start - start_frame,
                range.end - range.start,
                &roi,
            );
            let target = Target::SceneTimecodeRoi(SceneTimecodeRoi {
                shot: UnitAnchor::of(manifest, unit),
                frames: FrameSpan {
                    start_frame: range.start,
                    end_frame: range.end,
                    start_timecode: timecode(range.start, rate),
                    end_timecode: timecode(range.end, rate),
                },
                roi,
            });
            (target, hash)
        }
        SelectRequest::MeshNodeCamera {
            node,
            primitives,
            camera,
        } => {
            let unit = unit_named(node)?;
            if let Some(p) = primitives {
                if p.start >= p.end || p.end as usize > unit.parts.len() {
                    return Err(invalid(format!(
                        "primitive range {}..{} is empty or outside node `{node}` ({} primitives)",
                        p.start,
                        p.end,
                        unit.parts.len()
                    )));
                }
            }
            let cam = match camera {
                Some(key) if key == node => {
                    return Err(invalid(
                        "camera must be a different unit than the node".into(),
                    ))
                }
                Some(key) => Some(unit_named(key)?),
                None => None,
            };
            let hash = mesh_anchor_hash(unit, *primitives, cam);
            let target = Target::MeshNodeCamera(MeshNodeCamera {
                node: UnitAnchor::of(manifest, unit),
                primitives: *primitives,
                camera: cam.map(|c| UnitAnchor::of(manifest, c)),
            });
            (target, hash)
        }
        SelectRequest::ImageMaskLayer {
            layer,
            region,
            mask,
        } => {
            let unit = unit_named(layer)?;
            let Locus::Layer { width, height, .. } = unit.locus else {
                return Err(invalid(format!("unit `{layer}` is not a layer")));
            };
            let rect = region.unwrap_or(PixelRect {
                x: 0,
                y: 0,
                width,
                height,
            });
            if rect.width == 0
                || rect.height == 0
                || u64::from(rect.x) + u64::from(rect.width) > u64::from(width)
                || u64::from(rect.y) + u64::from(rect.height) > u64::from(height)
            {
                return Err(invalid(format!(
                    "region is empty or outside layer `{layer}` ({width}x{height})"
                )));
            }
            let hash = image_anchor_hash(unit, &manifest.settings, &rect, mask.as_ref());
            let target = Target::ImageMaskLayer(ImageMaskLayer {
                layer: UnitAnchor::of(manifest, unit),
                region: rect,
                mask: *mask,
            });
            (target, hash)
        }
    };
    Ok(Selector {
        format: SELECTOR_FORMAT.to_owned(),
        artifact: manifest.artifact.clone(),
        revision: manifest.revision.clone(),
        manifest_digest: manifest.digest,
        anchor_hash,
        target,
    })
}

fn validate_roi(roi: &Roi) -> Result<(), MembusError> {
    if roi.w_ppm == 0
        || roi.h_ppm == 0
        || u64::from(roi.x_ppm) + u64::from(roi.w_ppm) > u64::from(ROI_SCALE)
        || u64::from(roi.y_ppm) + u64::from(roi.h_ppm) > u64::from(ROI_SCALE)
    {
        return Err(invalid("roi is empty or leaves the frame".into()));
    }
    Ok(())
}

/// 1-based line of `offset` (the line holding the byte at `offset`).
fn line_of(data: &[u8], offset: u64) -> u64 {
    1 + data[..offset as usize]
        .iter()
        .filter(|&&b| b == b'\n')
        .count() as u64
}

fn text_span(data: &[u8], range: ByteRange) -> TextSpan {
    let start_line = line_of(data, range.start);
    let end_line = start_line
        + data[range.start as usize..(range.end - 1) as usize]
            .iter()
            .filter(|&&b| b == b'\n')
            .count() as u64;
    TextSpan {
        start_byte: range.start,
        end_byte: range.end,
        start_line,
        end_line,
    }
}

/// Byte range covering 1-based inclusive lines `start_line..=end_line` of `data`, including
/// the final line's newline when present. `None` when the lines are out of range.
pub fn line_range_bytes(data: &[u8], start_line: u64, end_line: u64) -> Option<ByteRange> {
    if start_line == 0 || end_line < start_line {
        return None;
    }
    let mut line = 1u64;
    let mut start = if start_line == 1 { Some(0u64) } else { None };
    for (i, &b) in data.iter().enumerate() {
        if b == b'\n' {
            if line == end_line {
                return start.map(|s| ByteRange {
                    start: s,
                    end: i as u64 + 1,
                });
            }
            line += 1;
            if line == start_line {
                start = Some(i as u64 + 1);
            }
        }
    }
    match start {
        Some(s) if line == end_line && (s as usize) < data.len() => Some(ByteRange {
            start: s,
            end: data.len() as u64,
        }),
        _ => None,
    }
}

/// Non-drop-frame `HH:MM:SS:FF` label of `frame` at the nominal integer rate.
pub fn timecode(frame: u64, rate: Rational) -> String {
    let fps = rate.nominal_fps().max(1);
    let ff = frame % fps;
    let total = frame / fps;
    format!(
        "{:02}:{:02}:{:02}:{:02}",
        total / 3600,
        (total / 60) % 60,
        total % 60,
        ff
    )
}

pub(crate) fn text_anchor_hash(region: &[u8]) -> Digest {
    FieldHasher::new("anchor/text").bytes(region).finish()
}

fn roi_fields(h: FieldHasher, roi: &Roi) -> FieldHasher {
    h.u64(u64::from(roi.x_ppm))
        .u64(u64::from(roi.y_ppm))
        .u64(u64::from(roi.w_ppm))
        .u64(u64::from(roi.h_ppm))
}

/// Parts `[first, last]` covering relative frames `[rel_start, rel_start + len)`.
pub(crate) fn covered_frame_parts(
    settings: &ManifestSettings,
    rel_start: u64,
    len: u64,
) -> (u64, u64) {
    let fpp = settings.frames_per_part();
    (rel_start / fpp, (rel_start + len - 1) / fpp)
}

pub(crate) fn scene_anchor_hash(
    unit: &LogicalUnit,
    settings: &ManifestSettings,
    rel_start: u64,
    len: u64,
    roi: &Roi,
) -> Digest {
    if unit.parts.is_empty() {
        let h = FieldHasher::new("anchor/scene-unit")
            .digest(&unit.fingerprint)
            .u64(rel_start)
            .u64(len);
        return roi_fields(h, roi).finish();
    }
    let fpp = settings.frames_per_part();
    let (first, last) = covered_frame_parts(settings, rel_start, len);
    let mut h = FieldHasher::new("anchor/scene-parts")
        .u64(fpp)
        .u64(rel_start % fpp)
        .u64(len);
    for p in &unit.parts[first as usize..=last as usize] {
        h = h.digest(p);
    }
    roi_fields(h, roi).finish()
}

pub(crate) fn mesh_anchor_hash(
    node: &LogicalUnit,
    primitives: Option<PartSpan>,
    camera: Option<&LogicalUnit>,
) -> Digest {
    let mut h = FieldHasher::new("anchor/mesh");
    match primitives {
        Some(p) => {
            h = h.bytes(b"primitives").u64(u64::from(p.end - p.start));
            for d in &node.parts[p.start as usize..p.end as usize] {
                h = h.digest(d);
            }
        }
        None => h = h.bytes(b"node").digest(&node.fingerprint),
    }
    h.opt_digest(camera.map(|c| &c.fingerprint)).finish()
}

/// Tile-grid rectangle `(tx0, ty0, cols, rows)` covering `rect` at `tile` pixels.
pub(crate) fn covered_tiles(rect: &PixelRect, tile: u32) -> (u64, u64, u64, u64) {
    let t = u64::from(tile.max(1));
    let tx0 = u64::from(rect.x) / t;
    let ty0 = u64::from(rect.y) / t;
    let tx1 = (u64::from(rect.x) + u64::from(rect.width) - 1) / t;
    let ty1 = (u64::from(rect.y) + u64::from(rect.height) - 1) / t;
    (tx0, ty0, tx1 - tx0 + 1, ty1 - ty0 + 1)
}

pub(crate) fn image_anchor_hash(
    unit: &LogicalUnit,
    settings: &ManifestSettings,
    rect: &PixelRect,
    mask: Option<&Digest>,
) -> Digest {
    let tiled = match (settings.tile_px, &unit.locus) {
        (Some(tile), Locus::Layer { width, height, .. }) if !unit.parts.is_empty() => {
            Some((tile, tile_grid(*width, *height, tile).0))
        }
        _ => None,
    };
    let Some((tile, cols)) = tiled else {
        return FieldHasher::new("anchor/image-unit")
            .digest(&unit.fingerprint)
            .u64(u64::from(rect.x))
            .u64(u64::from(rect.y))
            .u64(u64::from(rect.width))
            .u64(u64::from(rect.height))
            .opt_digest(mask)
            .finish();
    };
    let t = u64::from(tile);
    let (tx0, ty0, bw, bh) = covered_tiles(rect, tile);
    let mut h = FieldHasher::new("anchor/image-tiles")
        .u64(t)
        .u64(u64::from(rect.x) % t)
        .u64(u64::from(rect.y) % t)
        .u64(u64::from(rect.width))
        .u64(u64::from(rect.height))
        .opt_digest(mask);
    for ty in ty0..ty0 + bh {
        for tx in tx0..tx0 + bw {
            h = h.digest(&unit.parts[(ty * cols + tx) as usize]);
        }
    }
    h.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountingSource {
        chunks: HashMap<Digest, Vec<u8>>,
        reads: AtomicUsize,
    }

    impl ChunkSource for CountingSource {
        fn get_chunk(&self, digest: &Digest) -> Result<Option<Vec<u8>>, MembusError> {
            self.reads.fetch_add(1, Ordering::Relaxed);
            Ok(self.chunks.get(digest).cloned())
        }
    }

    #[test]
    fn chunk_cache_evicts_oldest_entries_to_stay_within_byte_budget() {
        let payloads = [vec![b'a'; 16], vec![b'b'; 16], vec![b'c'; 16]];
        let digests: Vec<Digest> = payloads.iter().map(|p| Digest::sha256(p)).collect();
        let source = CountingSource {
            chunks: digests.iter().copied().zip(payloads).collect(),
            reads: AtomicUsize::new(0),
        };
        let mut cache = ChunkCache::with_limits(&source, 32, 16);

        assert_eq!(cache.get(&digests[0]).unwrap().unwrap().len(), 16);
        assert_eq!(cache.get(&digests[1]).unwrap().unwrap().len(), 16);
        assert_eq!(cache.cached_bytes, 32);
        assert_eq!(source.reads.load(Ordering::Relaxed), 2);

        // Cache hit does not re-read from source.
        assert_eq!(cache.get(&digests[0]).unwrap().unwrap().len(), 16);
        assert_eq!(source.reads.load(Ordering::Relaxed), 2);

        // Third chunk exceeds 32-byte budget and evicts oldest (`digests[0]`).
        assert_eq!(cache.get(&digests[2]).unwrap().unwrap().len(), 16);
        assert_eq!(cache.cached_bytes, 32);
        assert_eq!(cache.loaded.len(), 2);
        assert!(!cache.loaded.contains_key(&digests[0]));
        assert_eq!(source.reads.load(Ordering::Relaxed), 3);
    }
}
