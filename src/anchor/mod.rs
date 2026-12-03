//! Coarse-chunk manifests with typed fine logical selectors across five modalities.
//!
//! An artifact revision is stored as a few coarse content-addressed chunks (files, reels,
//! model assets, images, manuscript sections) in the CAS blob store, plus a manifest of the
//! typed logical units a domain toolkit declares over those chunks (AST nodes, shots,
//! scene-graph nodes and cameras, layers, passages). Units carry content fingerprints and
//! optional ordered fine parts (frame blocks, primitives, image tiles), so selectors can be
//! precise without the chunks themselves being cut finely.
//!
//! A [`Selector`] links to one region of one revision through a typed target:
//! [`CodeAstSpan`], [`SceneTimecodeRoi`], [`MeshNodeCamera`], [`ImageMaskLayer`] or
//! [`ManuscriptPassageAnchor`]. It records the chunk digests and unit fingerprints it was
//! made from, and a logical anchor hash of the selected content.
//!
//! [`resolve`] maps a selector onto another revision and always answers with an explicit
//! [`ResolveOutcome`]: `Exact`, `Reanchored { shift_summary }` or `Stale { reason }`. Every
//! search step is deterministic, ties are never broken by guessing, and a rebased selector is
//! returned only when its recomputed anchor hash matches the original.
//!
//! [`AnchorStore`] persists all of this on any [`crate::storage::StorageEngine`].

mod manifest;
mod model;
mod resolve;
mod selector;
mod store;

impl From<model::DigestParseError> for crate::types::MembusError {
    fn from(err: model::DigestParseError) -> Self {
        crate::types::MembusError::InvalidArgument(err.0.to_owned())
    }
}

pub use manifest::{build_manifest, validate_ident, verify_manifest, BuiltManifest, ChunkSource};
pub use model::{
    ArtifactManifest, ChunkData, ChunkRef, ChunkSpec, Digest, DigestParseError, Locus, LogicalUnit,
    ManifestSettings, Modality, Rational, RevisionSpec, UnitSpec, MANIFEST_FORMAT,
};
pub use resolve::{
    resolve, verify_selector, AnchorShift, LocusChange, ReanchorMethod, RegionDelta,
    ResolveOutcome, ResolvePolicy, ShiftSummary, StaleReason,
};
pub use selector::{
    line_range_bytes, select, timecode, ByteRange, CodeAstSpan, FrameRange, FrameSpan,
    ImageMaskLayer, ManuscriptPassageAnchor, MeshNodeCamera, PartSpan, PixelRect, Roi,
    SceneTimecodeRoi, SelectRequest, Selector, Target, TextSpan, UnitAnchor, ROI_SCALE,
    SELECTOR_FORMAT,
};
pub use store::{AnchorStore, DEFAULT_KEY_PREFIX};
