//! Coarse-chunk manifests with typed geometric logical selectors over open modalities.
//!
//! An artifact revision is stored as a few coarse content-addressed chunks in the CAS blob
//! store, plus a manifest of the logical units a domain toolkit declares over those chunks
//! under any open [`Modality`] identifier. Units declare one geometric [`Locus`] (`text`,
//! `timeline`, `graph`, or `layer`), content fingerprints, and optional ordered fine parts, so
//! selectors stay precise without cutting chunks finely.
//!
//! A [`Selector`] links to one region of one revision through a domain-neutral geometric
//! [`Target`]: [`TextSpanTarget`], [`TimelineRoiTarget`], [`GraphNodeTarget`], or
//! [`LayerRegionTarget`]. It records the chunk digests and unit fingerprints it was made from,
//! and a logical anchor hash of the selected content.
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

impl From<model::ModalityParseError> for crate::types::MembusError {
    fn from(err: model::ModalityParseError) -> Self {
        crate::types::MembusError::InvalidArgument(err.0)
    }
}

pub use manifest::{build_manifest, validate_ident, verify_manifest, BuiltManifest, ChunkSource};
pub use model::{
    ArtifactManifest, ChunkData, ChunkRef, ChunkSpec, Digest, DigestParseError, Locus, LocusKind,
    LogicalUnit, ManifestSettings, Modality, ModalityParseError, Rational, RevisionSpec, UnitSpec,
    MANIFEST_FORMAT,
};
pub use resolve::{
    resolve, resolve_with_deadline, verify_selector, AnchorShift, LocusChange, ReanchorMethod,
    RegionDelta, ResolveOutcome, ResolvePolicy, ShiftSummary, StaleReason,
};
pub use selector::{
    line_range_bytes, select, timecode, ByteRange, FrameRange, FrameSpan, GraphNodeTarget,
    LayerRegionTarget, PartSpan, PixelRect, Roi, SelectRequest, Selector, Target, TextSpan,
    TextSpanTarget, TimelineRoiTarget, UnitAnchor, ROI_SCALE, SELECTOR_FORMAT,
};
pub use store::{AnchorStore, DEFAULT_KEY_PREFIX};
