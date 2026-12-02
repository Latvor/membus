//! Coarse-chunk manifest model: content-addressed chunks plus the typed logical units a
//! domain toolkit declares over them.

use base64::Engine as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::digest::Digest;

/// Manifest format tag written into every stored manifest.
pub const MANIFEST_FORMAT: &str = "membus.anchor.manifest/1";

/// The kind of artifact a manifest describes. Each modality fixes which [`Locus`] its units
/// use and which typed selector addresses regions inside it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Modality {
    /// Source code: chunks are files, units are AST nodes over byte ranges.
    Code,
    /// Video: chunks are reels or segments, units are shots over frame ranges.
    Scene,
    /// 3D models: chunks are assets, units are scene-graph nodes and cameras.
    Mesh,
    /// Images and paintings: chunks are images, units are layers with pixel bounds.
    Image,
    /// Long-form text: chunks are sections (chapters), units are passages over byte ranges.
    Manuscript,
}

impl Modality {
    /// True when units are byte ranges inside their chunk and Membus hashes them itself.
    pub fn is_textual(self) -> bool {
        matches!(self, Modality::Code | Modality::Manuscript)
    }

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Modality::Code => "code",
            Modality::Scene => "scene",
            Modality::Mesh => "mesh",
            Modality::Image => "image",
            Modality::Manuscript => "manuscript",
        }
    }
}

/// An exact frame rate `num / den` frames per second (for example 24000/1001).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rational {
    pub num: u32,
    pub den: u32,
}

impl Rational {
    /// Nominal integer frames per second used for non-drop-frame timecode labels.
    pub fn nominal_fps(self) -> u64 {
        if self.den == 0 {
            return 0;
        }
        (u64::from(self.num) + u64::from(self.den) / 2) / u64::from(self.den)
    }
}

/// Per-revision settings that give fine parts their meaning.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestSettings {
    /// Scene: frame rate of every reel. Required for [`Modality::Scene`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frame_rate: Option<Rational>,
    /// Scene: frames covered by each fine part fingerprint (default 1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frames_per_part: Option<u32>,
    /// Image: edge length in pixels of each square tile fingerprint (row-major parts).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tile_px: Option<u32>,
}

impl ManifestSettings {
    pub(crate) fn frames_per_part(&self) -> u64 {
        u64::from(self.frames_per_part.unwrap_or(1).max(1))
    }
}

/// Where a logical unit sits inside its chunk. The variant is fixed by the modality.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Locus {
    /// Half-open byte range `[start_byte, end_byte)` in a textual chunk.
    Text { start_byte: u64, end_byte: u64 },
    /// Half-open frame range `[start_frame, end_frame)` on a reel.
    Timeline { start_frame: u64, end_frame: u64 },
    /// Position in a scene graph: the parent unit key (none for roots) and sibling ordinal.
    Graph {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        parent: Option<String>,
        ordinal: u32,
    },
    /// Stacking order and pixel bounds of a layer on the canvas.
    Layer {
        z: u32,
        x: i64,
        y: i64,
        width: u32,
        height: u32,
    },
}

impl Locus {
    pub(crate) fn sort_key(&self) -> (u64, u64, String, u64) {
        match self {
            Locus::Text {
                start_byte,
                end_byte,
            } => (*start_byte, u64::MAX - *end_byte, String::new(), 0),
            Locus::Timeline {
                start_frame,
                end_frame,
            } => (*start_frame, u64::MAX - *end_frame, String::new(), 0),
            Locus::Graph { parent, ordinal } => (
                0,
                0,
                parent.clone().unwrap_or_default(),
                u64::from(*ordinal),
            ),
            Locus::Layer { z, .. } => (u64::from(*z), 0, String::new(), 0),
        }
    }

    pub(crate) fn fits(&self, modality: Modality) -> bool {
        matches!(
            (modality, self),
            (Modality::Code | Modality::Manuscript, Locus::Text { .. })
                | (Modality::Scene, Locus::Timeline { .. })
                | (Modality::Mesh, Locus::Graph { .. })
                | (Modality::Image, Locus::Layer { .. })
        )
    }
}

/// A coarse content-addressed chunk. Its bytes live in the namespace's CAS blob store.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkRef {
    /// Caller-chosen label, unique within the manifest (a file path, reel or chapter name).
    pub label: String,
    pub digest: Digest,
    pub len: u64,
}

/// A typed logical unit declared over one chunk (an AST node, shot, scene-graph node,
/// camera, layer or passage).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogicalUnit {
    /// Stable logical key, unique within the manifest (for example a symbol path).
    pub key: String,
    /// Toolkit-defined node kind (`fn`, `shot`, `node`, `camera`, `layer`, `passage`, ...).
    pub kind: String,
    /// Index into [`ArtifactManifest::chunks`].
    pub chunk: u32,
    pub locus: Locus,
    /// Content fingerprint of the whole unit. Membus computes it for textual units.
    pub fingerprint: Digest,
    /// Ordered fine fingerprints: frame blocks (scene), primitives (mesh) or row-major tiles
    /// (image). Empty for textual units, whose bytes are searched directly.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parts: Vec<Digest>,
    /// Hash of the fingerprints of this unit's previous and next siblings of the same kind
    /// in the same chunk. Used only to break ties between identical units.
    pub context: Digest,
}

/// A verified, immutable description of one artifact revision.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactManifest {
    pub format: String,
    pub artifact: String,
    pub revision: String,
    pub modality: Modality,
    #[serde(default)]
    pub settings: ManifestSettings,
    pub chunks: Vec<ChunkRef>,
    /// Units in canonical order: by chunk, then locus, then key.
    pub units: Vec<LogicalUnit>,
    /// SHA-256 over the canonical JSON of every other field.
    pub digest: Digest,
}

impl ArtifactManifest {
    /// Unit by exact key.
    pub fn unit(&self, key: &str) -> Option<&LogicalUnit> {
        self.units.iter().find(|u| u.key == key)
    }

    /// Chunk a unit belongs to.
    pub fn chunk_of(&self, unit: &LogicalUnit) -> &ChunkRef {
        &self.chunks[unit.chunk as usize]
    }

    pub(crate) fn computed_digest(&self) -> Digest {
        let mut copy = self.clone();
        copy.digest = Digest::default();
        let bytes = serde_json::to_vec(&copy).unwrap_or_default();
        Digest::of(&bytes)
    }
}

/// Bytes of a chunk supplied with a revision.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ChunkData {
    /// Bytes carried inline (base64 in JSON); stored into CAS when committed.
    Inline {
        #[serde(serialize_with = "ser_b64", deserialize_with = "de_b64")]
        bytes: Vec<u8>,
    },
    /// A blob already in the namespace's CAS store.
    Stored { digest: Digest },
}

fn ser_b64<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(&base64::engine::general_purpose::STANDARD.encode(bytes))
}

fn de_b64<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
    let raw = String::deserialize(d)?;
    base64::engine::general_purpose::STANDARD
        .decode(raw.as_bytes())
        .map_err(serde::de::Error::custom)
}

/// A chunk in a [`RevisionSpec`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkSpec {
    pub label: String,
    pub data: ChunkData,
}

impl ChunkSpec {
    /// A chunk whose bytes are supplied inline.
    pub fn inline(label: impl Into<String>, bytes: impl Into<Vec<u8>>) -> Self {
        Self {
            label: label.into(),
            data: ChunkData::Inline {
                bytes: bytes.into(),
            },
        }
    }

    /// A chunk already stored as a CAS blob.
    pub fn stored(label: impl Into<String>, digest: Digest) -> Self {
        Self {
            label: label.into(),
            data: ChunkData::Stored { digest },
        }
    }
}

/// A unit declaration in a [`RevisionSpec`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnitSpec {
    pub key: String,
    pub kind: String,
    pub chunk: u32,
    pub locus: Locus,
    /// Required for non-textual units. For textual units it may be given as an assertion
    /// and must then equal the SHA-256 of the unit's bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<Digest>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parts: Vec<Digest>,
}

impl UnitSpec {
    /// A textual unit over `[start_byte, end_byte)`; Membus computes its fingerprint.
    pub fn text(
        key: impl Into<String>,
        kind: impl Into<String>,
        chunk: u32,
        start_byte: u64,
        end_byte: u64,
    ) -> Self {
        Self {
            key: key.into(),
            kind: kind.into(),
            chunk,
            locus: Locus::Text {
                start_byte,
                end_byte,
            },
            fingerprint: None,
            parts: Vec::new(),
        }
    }

    /// A non-textual unit with a toolkit-supplied fingerprint and fine parts.
    pub fn fingerprinted(
        key: impl Into<String>,
        kind: impl Into<String>,
        chunk: u32,
        locus: Locus,
        fingerprint: Digest,
        parts: Vec<Digest>,
    ) -> Self {
        Self {
            key: key.into(),
            kind: kind.into(),
            chunk,
            locus,
            fingerprint: Some(fingerprint),
            parts,
        }
    }
}

/// Everything needed to build and commit one artifact revision.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevisionSpec {
    pub artifact: String,
    pub revision: String,
    pub modality: Modality,
    #[serde(default)]
    pub settings: ManifestSettings,
    pub chunks: Vec<ChunkSpec>,
    pub units: Vec<UnitSpec>,
}
