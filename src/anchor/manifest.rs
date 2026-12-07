//! Building and validating [`ArtifactManifest`]s from [`RevisionSpec`]s.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use super::model::{
    tile_grid, ArtifactManifest, ChunkData, ChunkRef, Digest, FieldHasher, Locus, LocusKind,
    LogicalUnit, RevisionSpec, MANIFEST_FORMAT,
};
use crate::types::MembusError;

/// Read access to chunk bytes by digest. Implementations must return the exact bytes whose
/// SHA-256 is `digest`, or `None` when the chunk is not present.
pub trait ChunkSource {
    fn load_chunk(&self, digest: &Digest) -> Result<Option<Vec<u8>>, MembusError>;
}

impl ChunkSource for HashMap<Digest, Vec<u8>> {
    fn load_chunk(&self, digest: &Digest) -> Result<Option<Vec<u8>>, MembusError> {
        Ok(self.get(digest).cloned())
    }
}

impl ChunkSource for BTreeMap<Digest, Vec<u8>> {
    fn load_chunk(&self, digest: &Digest) -> Result<Option<Vec<u8>>, MembusError> {
        Ok(self.get(digest).cloned())
    }
}

/// Load a chunk and verify its digest.
pub(crate) fn load_verified(
    source: &dyn ChunkSource,
    digest: &Digest,
) -> Result<Option<Vec<u8>>, MembusError> {
    let Some(bytes) = source.load_chunk(digest)? else {
        return Ok(None);
    };
    if Digest::of(&bytes) != *digest {
        return Err(MembusError::Corruption(format!(
            "chunk {} failed SHA-256 verification",
            digest.hex()
        )));
    }
    Ok(Some(bytes))
}

/// Artifact and revision identifiers become key segments, so they are restricted to a
/// slash-free portable alphabet.
pub fn validate_ident(what: &str, value: &str) -> Result<(), MembusError> {
    let ok_len = !value.is_empty() && value.len() <= 256;
    let ok_chars = value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"._:@+=~-".contains(&b));
    if !ok_len || !ok_chars {
        return Err(MembusError::InvalidArgument(format!(
            "{what} must be 1..=256 characters from [A-Za-z0-9._:@+=~-]"
        )));
    }
    Ok(())
}

fn validate_text(what: &str, value: &str, max: usize) -> Result<(), MembusError> {
    if value.is_empty() || value.len() > max || value.chars().any(char::is_control) {
        return Err(MembusError::InvalidArgument(format!(
            "{what} must be 1..={max} bytes without control characters"
        )));
    }
    Ok(())
}

fn invalid(msg: String) -> MembusError {
    MembusError::InvalidArgument(msg)
}

/// A built manifest plus the inline chunk bytes (by digest) still to be stored.
pub type BuiltManifest = (ArtifactManifest, Vec<(Digest, Vec<u8>)>);

/// Build and validate a manifest. Inline chunk bytes are returned (by digest) so the caller
/// can store them; stored chunks are read from `source` and verified.
pub fn build_manifest(
    spec: RevisionSpec,
    source: &dyn ChunkSource,
) -> Result<BuiltManifest, MembusError> {
    validate_ident("artifact", &spec.artifact)?;
    validate_ident("revision", &spec.revision)?;
    validate_settings(&spec)?;
    if spec.chunks.is_empty() {
        return Err(invalid("a revision needs at least one chunk".into()));
    }

    let mut labels = BTreeSet::new();
    let mut chunks = Vec::with_capacity(spec.chunks.len());
    let mut chunk_bytes: Vec<Vec<u8>> = Vec::with_capacity(spec.chunks.len());
    let mut inline: Vec<(Digest, Vec<u8>)> = Vec::new();
    for chunk in spec.chunks {
        validate_text("chunk label", &chunk.label, 1024)?;
        if !labels.insert(chunk.label.clone()) {
            return Err(invalid(format!("duplicate chunk label `{}`", chunk.label)));
        }
        let (digest, bytes, is_inline) = match chunk.data {
            ChunkData::Inline { bytes } => (Digest::of(&bytes), bytes, true),
            ChunkData::Stored { digest } => {
                let bytes = load_verified(source, &digest)?.ok_or_else(|| {
                    MembusError::NotFound(format!("chunk {} is not stored", digest.hex()))
                })?;
                (digest, bytes, false)
            }
        };
        chunks.push(ChunkRef {
            label: chunk.label,
            digest,
            len: bytes.len() as u64,
        });
        if is_inline && !inline.iter().any(|(d, _)| *d == digest) {
            inline.push((digest, bytes.clone()));
        }
        chunk_bytes.push(bytes);
    }

    let modality = spec.modality;
    let settings = spec.settings;
    let mut keys = BTreeSet::new();
    let mut units = Vec::with_capacity(spec.units.len());
    let expected_locus = spec.units.first().map(|u| u.locus.kind());
    for u in spec.units {
        validate_text("unit key", &u.key, 1024)?;
        validate_text("unit kind", &u.kind, 128)?;
        if !keys.insert(u.key.clone()) {
            return Err(invalid(format!("duplicate unit key `{}`", u.key)));
        }
        let Some(bytes) = chunk_bytes.get(u.chunk as usize) else {
            return Err(invalid(format!(
                "unit `{}` names missing chunk {}",
                u.key, u.chunk
            )));
        };
        if let Some(kind) = expected_locus {
            if u.locus.kind() != kind {
                return Err(invalid(format!(
                    "unit `{}` locus {} conflicts with manifest locus geometry {}",
                    u.key,
                    u.locus.kind().as_str(),
                    kind.as_str()
                )));
            }
        }
        let fingerprint = match &u.locus {
            Locus::Text {
                start_byte,
                end_byte,
            } => {
                if start_byte >= end_byte || *end_byte > bytes.len() as u64 {
                    return Err(invalid(format!(
                        "unit `{}` byte range {start_byte}..{end_byte} is empty or outside its chunk of {} bytes",
                        u.key,
                        bytes.len()
                    )));
                }
                if !u.parts.is_empty() {
                    return Err(invalid(format!(
                        "textual unit `{}` must not carry parts",
                        u.key
                    )));
                }
                let computed = text_fingerprint(&bytes[*start_byte as usize..*end_byte as usize]);
                if let Some(given) = u.fingerprint {
                    if given != computed {
                        return Err(invalid(format!(
                            "unit `{}` fingerprint does not match its bytes",
                            u.key
                        )));
                    }
                }
                computed
            }
            other => {
                let fp = u.fingerprint.ok_or_else(|| {
                    invalid(format!("unit `{}` needs a toolkit fingerprint", u.key))
                })?;
                validate_parts(&u.key, other, &u.parts, &settings)?;
                fp
            }
        };
        units.push(LogicalUnit {
            key: u.key,
            kind: u.kind,
            chunk: u.chunk,
            locus: u.locus,
            fingerprint,
            parts: u.parts,
            context: Digest::default(),
        });
    }
    for u in &units {
        if let Locus::Graph {
            parent: Some(parent),
            ..
        } = &u.locus
        {
            if !keys.contains(parent) || parent == &u.key {
                return Err(invalid(format!(
                    "unit `{}` names unknown parent `{parent}`",
                    u.key
                )));
            }
        }
    }

    units.sort_by(|a, b| {
        (a.chunk, a.locus.sort_key(), &a.key).cmp(&(b.chunk, b.locus.sort_key(), &b.key))
    });
    assign_context(&mut units);

    let mut manifest = ArtifactManifest {
        format: MANIFEST_FORMAT.to_owned(),
        artifact: spec.artifact,
        revision: spec.revision,
        modality,
        settings,
        chunks,
        units,
        digest: Digest::default(),
    };
    manifest.digest = manifest.computed_digest();
    Ok((manifest, inline))
}

/// Check a stored manifest's self-digest and structural invariants.
pub fn verify_manifest(manifest: &ArtifactManifest) -> Result<(), MembusError> {
    if manifest.format != MANIFEST_FORMAT {
        return Err(MembusError::Corruption(format!(
            "unknown manifest format `{}`",
            manifest.format
        )));
    }
    if manifest.computed_digest() != manifest.digest {
        return Err(MembusError::Corruption(format!(
            "manifest {}@{} failed digest verification",
            manifest.artifact, manifest.revision
        )));
    }
    if manifest
        .units
        .iter()
        .any(|u| u.chunk as usize >= manifest.chunks.len())
    {
        return Err(MembusError::Corruption(
            "manifest unit names a missing chunk".into(),
        ));
    }
    if let Some(first) = manifest.units.first() {
        let kind = first.locus.kind();
        if manifest.units.iter().any(|u| u.locus.kind() != kind) {
            return Err(MembusError::Corruption(
                "manifest units mix incompatible locus geometries".into(),
            ));
        }
    }
    Ok(())
}

pub(crate) fn text_fingerprint(bytes: &[u8]) -> Digest {
    FieldHasher::new("text-unit").bytes(bytes).finish()
}

fn validate_settings(spec: &RevisionSpec) -> Result<(), MembusError> {
    let s = &spec.settings;
    let has_timeline_settings = s.frame_rate.is_some() || s.frames_per_part.is_some();
    let has_layer_settings = s.tile_px.is_some();
    if has_timeline_settings && has_layer_settings {
        return Err(invalid(
            "timeline frame settings and layer tile_px cannot be combined".into(),
        ));
    }
    if let Some(rate) = s.frame_rate {
        if rate.num == 0 || rate.den == 0 {
            return Err(invalid("frame_rate num and den must be positive".into()));
        }
    }
    if s.frames_per_part == Some(0) {
        return Err(invalid("frames_per_part must be positive".into()));
    }
    if s.tile_px == Some(0) {
        return Err(invalid("tile_px must be positive".into()));
    }
    if let Some(first) = spec.units.first() {
        match first.locus.kind() {
            LocusKind::Timeline => {
                if s.frame_rate.is_none() {
                    return Err(invalid(
                        "timeline revisions need settings.frame_rate".into(),
                    ));
                }
                if has_layer_settings {
                    return Err(invalid("tile_px applies only to layer revisions".into()));
                }
            }
            LocusKind::Layer => {
                if has_timeline_settings {
                    return Err(invalid(
                        "frame settings apply only to timeline revisions".into(),
                    ));
                }
            }
            LocusKind::Text | LocusKind::Graph => {
                if *s != Default::default() {
                    return Err(invalid(format!(
                        "{} locus revisions take no settings",
                        first.locus.kind().as_str()
                    )));
                }
            }
        }
    }
    Ok(())
}

fn validate_parts(
    key: &str,
    locus: &Locus,
    parts: &[Digest],
    settings: &super::model::ManifestSettings,
) -> Result<(), MembusError> {
    match locus {
        Locus::Timeline {
            start_frame,
            end_frame,
        } => {
            if start_frame >= end_frame {
                return Err(invalid(format!("unit `{key}` frame range is empty")));
            }
            let len = end_frame - start_frame;
            let expected = len.div_ceil(settings.frames_per_part());
            if !parts.is_empty() && parts.len() as u64 != expected {
                return Err(invalid(format!(
                    "unit `{key}` needs {expected} frame-block parts, got {}",
                    parts.len()
                )));
            }
        }
        Locus::Layer { width, height, .. } => {
            if *width == 0 || *height == 0 {
                return Err(invalid(format!("layer `{key}` has an empty extent")));
            }
            if !parts.is_empty() {
                let tile = settings.tile_px.ok_or_else(|| {
                    invalid(format!(
                        "layer `{key}` has tile parts but settings.tile_px is unset"
                    ))
                })?;
                let (cols, rows) = tile_grid(*width, *height, tile);
                if parts.len() as u64 != cols * rows {
                    return Err(invalid(format!(
                        "layer `{key}` needs {cols}x{rows} tile parts, got {}",
                        parts.len()
                    )));
                }
            }
        }
        Locus::Graph { .. } | Locus::Text { .. } => {}
    }
    Ok(())
}

fn assign_context(units: &mut [LogicalUnit]) {
    let n = units.len();
    let mut prev: Vec<Option<Digest>> = vec![None; n];
    let mut next: Vec<Option<Digest>> = vec![None; n];
    let mut last: HashMap<(u32, &str), usize> = HashMap::new();
    for (i, u) in units.iter().enumerate() {
        if let Some(j) = last.insert((u.chunk, u.kind.as_str()), i) {
            prev[i] = Some(units[j].fingerprint);
            next[j] = Some(u.fingerprint);
        }
    }
    let contexts: Vec<Digest> = (0..n)
        .map(|i| {
            FieldHasher::new("context")
                .opt_digest(prev[i].as_ref())
                .opt_digest(next[i].as_ref())
                .finish()
        })
        .collect();
    for (u, c) in units.iter_mut().zip(contexts) {
        u.context = c;
    }
}
