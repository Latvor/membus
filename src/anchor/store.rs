//! Persistence of manifests, chunks and selectors on a [`StorageEngine`].
//!
//! Key layout under the configurable key prefix (default `anchor/`), all in one namespace:
//!
//! | key                                   | value                         |
//! |---------------------------------------|-------------------------------|
//! | `m/{artifact}/{revision}`             | manifest JSON (immutable)     |
//! | `s/{selector-id}`                     | selector JSON (immutable)     |
//! | `c/{chunk-digest}/{selector-id}`      | empty: selectors by chunk     |
//! | `a/{artifact}/{selector-id}`          | empty: selectors by artifact  |
//!
//! Chunk bytes are namespace-scoped CAS blobs, so identical chunks are stored once across
//! revisions and artifacts.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant;

use super::{
    build_manifest, resolve_with_deadline, select, validate_ident, verify_manifest,
    verify_selector, ArtifactManifest, ChunkSource, Digest, ResolveOutcome, ResolvePolicy,
    RevisionSpec, SelectRequest, Selector,
};
use crate::storage::StorageEngine;
use crate::types::{
    validate_namespace, Ack, ExpectedVersion, MembusError, MutationOp, ScanOptions, VersionGuard,
    WriteMutation,
};

/// Default key prefix for anchor records.
pub const DEFAULT_KEY_PREFIX: &str = "anchor/";

const PAGE: usize = 1024;

/// Anchor manifests and selectors stored in one namespace of a storage engine.
pub struct AnchorStore<S: StorageEngine + ?Sized> {
    storage: Arc<S>,
    namespace: String,
    prefix: String,
    policy: ResolvePolicy,
    deadline: Option<Instant>,
}

impl<S: StorageEngine + ?Sized> std::fmt::Debug for AnchorStore<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AnchorStore")
            .field("namespace", &self.namespace)
            .field("prefix", &self.prefix)
            .finish()
    }
}

struct CasSource<'a, S: StorageEngine + ?Sized> {
    storage: &'a S,
    namespace: &'a str,
}

impl<S: StorageEngine + ?Sized> ChunkSource for CasSource<'_, S> {
    fn load_chunk(&self, digest: &Digest) -> Result<Option<Vec<u8>>, MembusError> {
        self.storage.get_cas_blob(self.namespace, &digest.0)
    }
}

struct Overlay<'a> {
    inline: HashMap<Digest, &'a [u8]>,
    fallback: &'a dyn ChunkSource,
}

impl ChunkSource for Overlay<'_> {
    fn load_chunk(&self, digest: &Digest) -> Result<Option<Vec<u8>>, MembusError> {
        match self.inline.get(digest) {
            Some(b) => Ok(Some(b.to_vec())),
            None => self.fallback.load_chunk(digest),
        }
    }
}

impl<S: StorageEngine + ?Sized> AnchorStore<S> {
    /// Store anchors in `namespace` under [`DEFAULT_KEY_PREFIX`].
    pub fn new(storage: Arc<S>, namespace: impl Into<String>) -> Result<Self, MembusError> {
        Self::with_prefix(storage, namespace, DEFAULT_KEY_PREFIX)
    }

    /// Store anchors in `namespace` under a caller-chosen key prefix.
    pub fn with_prefix(
        storage: Arc<S>,
        namespace: impl Into<String>,
        prefix: impl Into<String>,
    ) -> Result<Self, MembusError> {
        let namespace = namespace.into();
        validate_namespace(&namespace)?;
        let prefix = prefix.into();
        if prefix.is_empty() || !prefix.ends_with('/') {
            return Err(MembusError::InvalidArgument(
                "anchor key prefix must be non-empty and end with `/`".into(),
            ));
        }
        Ok(Self {
            storage,
            namespace,
            prefix,
            policy: ResolvePolicy::default(),
            deadline: None,
        })
    }

    /// Replace the resolution policy.
    pub fn with_policy(mut self, policy: ResolvePolicy) -> Self {
        self.policy = policy;
        self
    }

    /// Attach a cooperative server-side deadline to resolution search work.
    pub fn with_deadline(mut self, deadline: Instant) -> Self {
        self.deadline = Some(deadline);
        self
    }

    pub fn namespace(&self) -> &str {
        &self.namespace
    }

    pub fn policy(&self) -> &ResolvePolicy {
        &self.policy
    }

    /// Chunk source reading this namespace's CAS blobs.
    pub fn chunks(&self) -> impl ChunkSource + '_ {
        CasSource {
            storage: &*self.storage,
            namespace: &self.namespace,
        }
    }

    /// Store one coarse chunk as a CAS blob.
    pub fn put_chunk(&self, bytes: &[u8], ack: Ack) -> Result<Digest, MembusError> {
        Ok(Digest(self.storage.put_cas_blob(
            &self.namespace,
            bytes,
            ack,
        )?))
    }

    fn manifest_key(&self, artifact: &str, revision: &str) -> Vec<u8> {
        format!("{}m/{artifact}/{revision}", self.prefix).into_bytes()
    }

    fn selector_key(&self, id: &Digest) -> Vec<u8> {
        format!("{}s/{}", self.prefix, id.hex()).into_bytes()
    }

    fn chunk_index_prefix(&self, chunk: &Digest) -> Vec<u8> {
        format!("{}c/{}/", self.prefix, chunk.hex()).into_bytes()
    }

    fn artifact_index_prefix(&self, artifact: &str) -> Vec<u8> {
        format!("{}a/{artifact}/", self.prefix).into_bytes()
    }

    /// Validate a revision, store its inline chunks and commit its manifest.
    ///
    /// Revisions are immutable: committing an identical revision again returns the stored
    /// manifest, and committing different content under an existing revision is a conflict.
    /// When `ack == Ack::Flush`, an idempotent reuse or equal-winner retry enforces a WAL
    /// sync barrier before returning so the winning manifest is durable.
    pub fn commit_revision(
        &self,
        spec: RevisionSpec,
        ack: Ack,
    ) -> Result<ArtifactManifest, MembusError> {
        let cas = self.chunks();
        let inline_specs: Vec<Vec<u8>> = spec
            .chunks
            .iter()
            .filter_map(|c| match &c.data {
                super::model::ChunkData::Inline { bytes } => Some(bytes.clone()),
                _ => None,
            })
            .collect();
        let overlay = Overlay {
            inline: inline_specs
                .iter()
                .map(|b| (Digest::of(b), b.as_slice()))
                .collect(),
            fallback: &cas,
        };
        let (manifest, inline) = build_manifest(spec, &overlay)?;
        for (digest, bytes) in &inline {
            let stored = self.put_chunk(bytes, ack)?;
            if stored != *digest {
                return Err(MembusError::Corruption(
                    "CAS returned an unexpected digest".into(),
                ));
            }
        }
        let key = self.manifest_key(&manifest.artifact, &manifest.revision);
        let value = serde_json::to_vec(&manifest)
            .map_err(|e| MembusError::Protocol(format!("encode manifest: {e}")))?;
        match self
            .storage
            .put(&self.namespace, &key, &value, ack, ExpectedVersion::Absent)
        {
            Ok(_) => Ok(manifest),
            Err(MembusError::Conflict { .. }) => {
                let existing = self
                    .manifest(&manifest.artifact, &manifest.revision)?
                    .ok_or_else(|| {
                        MembusError::TxConflict("manifest vanished during commit".into())
                    })?;
                if existing.digest == manifest.digest {
                    if ack == Ack::Flush {
                        self.storage.flush_wal(true)?;
                    }
                    Ok(existing)
                } else {
                    Err(MembusError::Conflict {
                        namespace: self.namespace.clone(),
                        key,
                        expected: ExpectedVersion::Absent,
                        actual: None,
                    })
                }
            }
            Err(e) => Err(e),
        }
    }

    /// Load and verify a manifest.
    pub fn manifest(
        &self,
        artifact: &str,
        revision: &str,
    ) -> Result<Option<ArtifactManifest>, MembusError> {
        validate_ident("artifact", artifact)?;
        validate_ident("revision", revision)?;
        let Some(rec) = self
            .storage
            .get(&self.namespace, &self.manifest_key(artifact, revision))?
        else {
            return Ok(None);
        };
        let manifest: ArtifactManifest = serde_json::from_slice(&rec.value)
            .map_err(|e| MembusError::Corruption(format!("decode manifest: {e}")))?;
        verify_manifest(&manifest)?;
        if manifest.artifact != artifact || manifest.revision != revision {
            return Err(MembusError::Corruption(
                "manifest stored under the wrong key".into(),
            ));
        }
        Ok(Some(manifest))
    }

    fn require_manifest(
        &self,
        artifact: &str,
        revision: &str,
    ) -> Result<ArtifactManifest, MembusError> {
        self.manifest(artifact, revision)?.ok_or_else(|| {
            MembusError::NotFound(format!("revision {artifact}@{revision} is not committed"))
        })
    }

    fn scan_suffixes(&self, prefix: &[u8]) -> Result<Vec<String>, MembusError> {
        let snapshot = self.storage.open_snapshot()?;
        let mut out = Vec::new();
        let mut options = ScanOptions {
            after_key: None,
            limit: PAGE,
            max_bytes: 4 * 1024 * 1024,
        };
        loop {
            let page =
                self.storage
                    .scan_prefix_keys(&snapshot, &self.namespace, prefix, &options)?;
            for key in &page.records {
                out.push(String::from_utf8_lossy(&key[prefix.len()..]).into_owned());
            }
            match page.next_cursor {
                Some(cursor) if page.truncated && options.after_key.as_ref() != Some(&cursor) => {
                    options.after_key = Some(cursor);
                }
                _ => break,
            }
        }
        Ok(out)
    }

    /// Committed revisions of an artifact, in key order.
    pub fn revisions(&self, artifact: &str) -> Result<Vec<String>, MembusError> {
        validate_ident("artifact", artifact)?;
        self.scan_suffixes(format!("{}m/{artifact}/", self.prefix).as_bytes())
    }

    /// Create a selector over a committed revision without storing it.
    pub fn select(
        &self,
        artifact: &str,
        revision: &str,
        request: &SelectRequest,
    ) -> Result<Selector, MembusError> {
        let manifest = self.require_manifest(artifact, revision)?;
        select(&manifest, request, &self.chunks())
    }

    /// Verify and store a selector and its chunk and artifact index entries atomically.
    /// Storing the same selector again is a no-op, except that `Ack::Flush` enforces a WAL
    /// sync barrier so the previously stored selector and its index rows are durable.
    /// Returns the selector id.
    pub fn put_selector(&self, selector: &Selector, ack: Ack) -> Result<Digest, MembusError> {
        let manifest = self.require_manifest(&selector.artifact, &selector.revision)?;
        verify_selector(selector, &manifest, &self.chunks())?;
        let id = selector.id();
        let key = self.selector_key(&id);
        if let Some(existing) = self.selector(&id)? {
            if &existing != selector {
                return Err(MembusError::Corruption(format!(
                    "selector {} stored payload differs from expected selector",
                    id.hex()
                )));
            }
            if ack == Ack::Flush {
                self.storage.flush_wal(true)?;
            }
            return Ok(id);
        }
        let value = serde_json::to_vec(selector)
            .map_err(|e| MembusError::Protocol(format!("encode selector: {e}")))?;
        let mut mutations = vec![WriteMutation {
            namespace: self.namespace.clone(),
            key: key.clone(),
            op: MutationOp::Put { value },
        }];
        let mut index_keys: Vec<Vec<u8>> = selector
            .chunk_digests()
            .iter()
            .map(|d| {
                let mut k = self.chunk_index_prefix(d);
                k.extend_from_slice(id.hex().as_bytes());
                k
            })
            .collect();
        let mut by_artifact = self.artifact_index_prefix(&selector.artifact);
        by_artifact.extend_from_slice(id.hex().as_bytes());
        index_keys.push(by_artifact);
        mutations.extend(index_keys.into_iter().map(|k| WriteMutation {
            namespace: self.namespace.clone(),
            key: k,
            op: MutationOp::Put { value: Vec::new() },
        }));
        let guards = [VersionGuard {
            namespace: self.namespace.clone(),
            key,
            expected: ExpectedVersion::Absent,
        }];
        match self.storage.commit_tx(&guards, &mutations, ack) {
            Ok(_) => Ok(id),
            Err(MembusError::Conflict { .. } | MembusError::TxConflict(_))
                if self.selector(&id)?.as_ref() == Some(selector) =>
            {
                if ack == Ack::Flush {
                    self.storage.flush_wal(true)?;
                }
                Ok(id)
            }
            Err(e) => Err(e),
        }
    }

    /// Create and store a selector in one step.
    pub fn link(
        &self,
        artifact: &str,
        revision: &str,
        request: &SelectRequest,
        ack: Ack,
    ) -> Result<(Digest, Selector), MembusError> {
        let selector = self.select(artifact, revision, request)?;
        let id = self.put_selector(&selector, ack)?;
        Ok((id, selector))
    }

    /// Load a stored selector by id, verifying that it hashes to that id.
    pub fn selector(&self, id: &Digest) -> Result<Option<Selector>, MembusError> {
        let Some(rec) = self.storage.get(&self.namespace, &self.selector_key(id))? else {
            return Ok(None);
        };
        let selector: Selector = serde_json::from_slice(&rec.value)
            .map_err(|e| MembusError::Corruption(format!("decode selector: {e}")))?;
        if selector.id() != *id {
            return Err(MembusError::Corruption(format!(
                "selector {} does not hash to its id",
                id.hex()
            )));
        }
        Ok(Some(selector))
    }

    fn stored_digest(suffix: &str) -> Result<Digest, MembusError> {
        match Digest::from_hex(suffix) {
            Ok(d) if d.hex() == suffix => Ok(d),
            _ => Err(MembusError::Corruption(format!(
                "anchor index key suffix `{suffix}` is not a canonical digest"
            ))),
        }
    }

    fn ids(&self, prefix: &[u8]) -> Result<Vec<Digest>, MembusError> {
        self.scan_suffixes(prefix)?
            .iter()
            .map(|s| Self::stored_digest(s))
            .collect()
    }

    /// Ids of stored selectors that reference a chunk digest.
    pub fn selectors_for_chunk(&self, chunk: &Digest) -> Result<Vec<Digest>, MembusError> {
        self.ids(&self.chunk_index_prefix(chunk))
    }

    /// Ids of stored selectors over any revision of an artifact.
    pub fn selectors_for_artifact(&self, artifact: &str) -> Result<Vec<Digest>, MembusError> {
        validate_ident("artifact", artifact)?;
        self.ids(&self.artifact_index_prefix(artifact))
    }

    /// Resolve a selector against another committed revision of its artifact.
    pub fn resolve(
        &self,
        selector: &Selector,
        revision: &str,
    ) -> Result<ResolveOutcome, MembusError> {
        let base = self.require_manifest(&selector.artifact, &selector.revision)?;
        let target = self.require_manifest(&selector.artifact, revision)?;
        resolve_with_deadline(
            selector,
            &base,
            &target,
            &self.chunks(),
            &self.policy,
            self.deadline,
        )
    }

    /// Resolve a stored selector by id.
    pub fn resolve_id(&self, id: &Digest, revision: &str) -> Result<ResolveOutcome, MembusError> {
        let selector = self
            .selector(id)?
            .ok_or_else(|| MembusError::NotFound(format!("selector {} is not stored", id.hex())))?;
        self.resolve(&selector, revision)
    }
}
