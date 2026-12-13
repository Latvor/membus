//! Coarse-chunk manifest model: SHA-256 digests, content-addressed chunks, and the typed
//! logical units a domain toolkit declares over them.

use std::fmt;

use base64::Engine as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest as _, Sha256};

/// Error returned when parsing a hexadecimal SHA-256 digest fails.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DigestParseError(pub &'static str);

impl fmt::Display for DigestParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for DigestParseError {}

/// A SHA-256 digest. Serialized as 64 lowercase hex characters.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Digest(pub [u8; 32]);

impl Digest {
    /// SHA-256 of `bytes`.
    pub fn of(bytes: &[u8]) -> Self {
        Self(Sha256::digest(bytes).into())
    }

    /// Lowercase hex rendering.
    pub fn hex(&self) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(64);
        for b in self.0 {
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
        out
    }

    /// Parse 64 hex characters (either case).
    pub fn from_hex(raw: &str) -> Result<Self, DigestParseError> {
        let bytes = raw.as_bytes();
        if bytes.len() != 64 {
            return Err(DigestParseError("digest must be exactly 64 hex characters"));
        }
        let mut out = [0u8; 32];
        for (i, slot) in out.iter_mut().enumerate() {
            *slot = (nibble(bytes[i * 2])? << 4) | nibble(bytes[i * 2 + 1])?;
        }
        Ok(Self(out))
    }
}

fn nibble(b: u8) -> Result<u8, DigestParseError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(DigestParseError("invalid hex character in digest")),
    }
}

impl fmt::Debug for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Digest({})", &self.hex()[..12])
    }
}

impl fmt::Display for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.hex())
    }
}

impl Serialize for Digest {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.hex())
    }
}

impl<'de> Deserialize<'de> for Digest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Digest::from_hex(&raw).map_err(serde::de::Error::custom)
    }
}

/// Incremental domain-separated hasher. Every field is length-prefixed so that distinct
/// field sequences can never produce the same byte stream.
pub(crate) struct FieldHasher(Sha256);

impl FieldHasher {
    pub(crate) fn new(domain: &str) -> Self {
        let mut h = Sha256::new();
        h.update(b"membus.anchor/");
        h.update((domain.len() as u64).to_be_bytes());
        h.update(domain.as_bytes());
        Self(h)
    }

    pub(crate) fn bytes(mut self, field: &[u8]) -> Self {
        self.0.update((field.len() as u64).to_be_bytes());
        self.0.update(field);
        self
    }

    pub(crate) fn u64(self, value: u64) -> Self {
        self.bytes(&value.to_be_bytes())
    }

    pub(crate) fn digest(self, value: &Digest) -> Self {
        self.bytes(&value.0)
    }

    pub(crate) fn opt_digest(self, value: Option<&Digest>) -> Self {
        match value {
            Some(d) => self.bytes(&[1]).digest(d),
            None => self.bytes(&[0]),
        }
    }

    pub(crate) fn finish(self) -> Digest {
        Digest(self.0.finalize().into())
    }
}

/// Manifest format tag written into every stored manifest.
pub const MANIFEST_FORMAT: &str = "membus.anchor.manifest/1";

/// Error returned when parsing an invalid open [`Modality`] identifier.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModalityParseError(pub String);

impl std::fmt::Display for ModalityParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ModalityParseError {}

/// Open, domain-neutral modality identifier (`1..=64` ASCII chars `[a-z0-9][a-z0-9_-]*`).
///
/// Vertical domains supply their own modality tokens (for example `text`, `timeline`, `graph`,
/// `layer`, `audio`, `spreadsheet`, `journey`, etc.). Manifest validation and selector geometry
/// are driven by [`LocusKind`] rather than a closed domain enumeration.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Modality(String);

impl Modality {
    /// Validate and construct an open modality identifier.
    pub fn new(raw: impl Into<String>) -> Result<Self, ModalityParseError> {
        let value = raw.into();
        let bytes = value.as_bytes();
        let valid = !bytes.is_empty()
            && bytes.len() <= 64
            && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
            && bytes
                .iter()
                .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-');
        if !valid {
            return Err(ModalityParseError(format!(
                "modality `{value}` must be 1..=64 ASCII characters matching [a-z0-9][a-z0-9_-]*"
            )));
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for Modality {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl std::fmt::Display for Modality {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl PartialEq<str> for Modality {
    fn eq(&self, other: &str) -> bool {
        self.0 == other
    }
}

impl PartialEq<&str> for Modality {
    fn eq(&self, other: &&str) -> bool {
        self.0 == *other
    }
}

impl std::str::FromStr for Modality {
    type Err = ModalityParseError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        Self::new(raw)
    }
}

impl Serialize for Modality {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for Modality {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(d)?;
        Self::new(raw).map_err(serde::de::Error::custom)
    }
}

/// An exact frame rate `num / den` frames per second (for example 24000/1001).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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

/// Per-revision geometric settings that give fine parts their meaning.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestSettings {
    /// Timeline geometry: frame rate of every timeline chunk. Required for [`LocusKind::Timeline`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frame_rate: Option<Rational>,
    /// Timeline geometry: frames covered by each fine part fingerprint (default 1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frames_per_part: Option<u32>,
    /// Layer geometry: edge length in pixels of each square tile fingerprint (row-major parts).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tile_px: Option<u32>,
}

impl ManifestSettings {
    pub(crate) fn frames_per_part(&self) -> u64 {
        u64::from(self.frames_per_part.unwrap_or(1).max(1))
    }
}

/// Domain-neutral geometric coordinate kind shared by all units in a manifest.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocusKind {
    Text,
    Timeline,
    Graph,
    Layer,
}

impl LocusKind {
    pub fn as_str(self) -> &'static str {
        match self {
            LocusKind::Text => "text",
            LocusKind::Timeline => "timeline",
            LocusKind::Graph => "graph",
            LocusKind::Layer => "layer",
        }
    }
}

/// Where a logical unit sits inside its chunk. All units in one manifest share one [`LocusKind`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Locus {
    /// Half-open byte range `[start_byte, end_byte)` in a textual chunk.
    Text { start_byte: u64, end_byte: u64 },
    /// Half-open frame range `[start_frame, end_frame)` on a timeline chunk.
    Timeline { start_frame: u64, end_frame: u64 },
    /// Position in a hierarchical graph: the parent unit key (none for roots) and sibling ordinal.
    Graph {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        parent: Option<String>,
        ordinal: u32,
    },
    /// Stacking order and pixel bounds of a 2D layer on a canvas.
    Layer {
        z: u32,
        x: i64,
        y: i64,
        width: u32,
        height: u32,
    },
}

impl Locus {
    /// Geometric coordinate kind of this locus.
    pub fn kind(&self) -> LocusKind {
        match self {
            Locus::Text { .. } => LocusKind::Text,
            Locus::Timeline { .. } => LocusKind::Timeline,
            Locus::Graph { .. } => LocusKind::Graph,
            Locus::Layer { .. } => LocusKind::Layer,
        }
    }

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

    /// Common geometric [`LocusKind`] of the units in this manifest (or inferred from settings
    /// when `units` is empty).
    pub fn locus_kind(&self) -> Option<LocusKind> {
        if let Some(first) = self.units.first() {
            return Some(first.locus.kind());
        }
        if self.settings.frame_rate.is_some() || self.settings.frames_per_part.is_some() {
            Some(LocusKind::Timeline)
        } else if self.settings.tile_px.is_some() {
            Some(LocusKind::Layer)
        } else {
            None
        }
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
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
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
#[serde(deny_unknown_fields)]
pub struct ChunkSpec {
    pub label: String,
    pub data: ChunkData,
}

pub(crate) fn tile_grid(width: u32, height: u32, tile: u32) -> (u64, u64) {
    let t = u64::from(tile.max(1));
    (u64::from(width).div_ceil(t), u64::from(height).div_ceil(t))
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
#[serde(deny_unknown_fields)]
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
#[serde(deny_unknown_fields)]
pub struct RevisionSpec {
    pub artifact: String,
    pub revision: String,
    pub modality: Modality,
    #[serde(default)]
    pub settings: ManifestSettings,
    pub chunks: Vec<ChunkSpec>,
    pub units: Vec<UnitSpec>,
}

#[cfg(test)]
mod tests;
