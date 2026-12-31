//! AnchorStore on RocksDbStorage: chunks in CAS blobs, manifests and selectors in KV,
//! selector indexes by chunk and artifact, and resolution of stored selectors.

use std::sync::Arc;

use membus::anchor::{
    AnchorStore, ByteRange, ChunkSpec, Digest, Locus, ManifestSettings, Modality, ReanchorMethod,
    ResolveOutcome, RevisionSpec, SelectRequest, StaleReason, UnitSpec,
};
use membus::storage::{NoopPublisher, RocksDbStorage, StorageConfig, StorageEngine};
use membus::{Ack, MembusError};
use tempfile::TempDir;

const NS: &str = "anchor-tests";

fn open(dir: &TempDir) -> Arc<RocksDbStorage> {
    Arc::new(
        RocksDbStorage::open(
            dir.path(),
            StorageConfig::default(),
            Arc::new(NoopPublisher),
        )
        .expect("open storage"),
    )
}

const SECTION_V1: &str = "Opening line of the section.\n\nThe lighthouse keeper wrote every ship's name in the ledger, even the ones that never docked.\n\nClosing line.\n";

fn passages(text: &str) -> Vec<UnitSpec> {
    let mut out = Vec::new();
    let mut offset = 0usize;
    for (i, para) in text.split("\n\n").enumerate() {
        let trimmed = para.trim_end_matches('\n');
        if !trimmed.is_empty() {
            out.push(UnitSpec::text(
                format!("section-a/p{}", i + 1),
                "passage",
                0,
                offset as u64,
                (offset + trimmed.len()) as u64,
            ));
        }
        offset += para.len() + 2;
    }
    out
}

fn spec(revision: &str, chunk: ChunkSpec, text: &str) -> RevisionSpec {
    RevisionSpec {
        artifact: "store-text".into(),
        revision: revision.into(),
        modality: Modality::new("text").unwrap(),
        settings: ManifestSettings::default(),
        chunks: vec![chunk],
        units: passages(text),
    }
}

fn quote_request(text: &str) -> SelectRequest {
    let quote = "wrote every ship's name in the ledger";
    let start = text.find(quote).unwrap() as u64;
    SelectRequest::TextSpan {
        unit: "section-a/p2".into(),
        bytes: Some(ByteRange {
            start,
            end: start + quote.len() as u64,
        }),
    }
}

#[test]
fn commit_link_index_and_resolve_across_reopen() {
    let dir = TempDir::new().unwrap();
    let v2 = SECTION_V1.replace("Opening line", "A much longer opening line");
    let (id, chunk_v1) = {
        let storage = open(&dir);
        let store = AnchorStore::new(Arc::clone(&storage), NS).unwrap();
        let m1 = store
            .commit_revision(
                spec("r1", ChunkSpec::inline("section-a", SECTION_V1), SECTION_V1),
                Ack::Flush,
            )
            .unwrap();
        // The chunk is a CAS blob in the namespace.
        assert!(storage.has_cas_blob(NS, &m1.chunks[0].digest.0).unwrap());

        // The second revision references a chunk uploaded separately through the blob API.
        let d2 = store.put_chunk(v2.as_bytes(), Ack::Flush).unwrap();
        store
            .commit_revision(
                spec("r2", ChunkSpec::stored("section-a", d2), &v2),
                Ack::Flush,
            )
            .unwrap();
        assert_eq!(store.revisions("store-text").unwrap(), vec!["r1", "r2"]);

        let (id, selector) = store
            .link("store-text", "r1", &quote_request(SECTION_V1), Ack::Flush)
            .unwrap();
        assert_eq!(id, selector.id());
        // Linking the same region again is idempotent.
        let (again, _) = store
            .link("store-text", "r1", &quote_request(SECTION_V1), Ack::Flush)
            .unwrap();
        assert_eq!(again, id);
        (id, m1.chunks[0].digest)
    };

    let storage = open(&dir);
    let store = AnchorStore::new(storage, NS).unwrap();
    assert_eq!(store.selectors_for_chunk(&chunk_v1).unwrap(), vec![id]);
    assert_eq!(
        store.selectors_for_artifact("store-text").unwrap(),
        vec![id]
    );
    assert!(store
        .selectors_for_chunk(&Digest::of(b"other"))
        .unwrap()
        .is_empty());

    assert!(store.resolve_id(&id, "r1").unwrap().is_exact());
    match store.resolve_id(&id, "r2").unwrap() {
        ResolveOutcome::Reanchored {
            selector,
            shift_summary,
        } => {
            assert_eq!(selector.revision, "r2");
            assert_eq!(shift_summary.anchors[0].method, ReanchorMethod::SameKey);
            // A rebased selector can itself be stored and indexed under the new chunk.
            let new_id = store.put_selector(&selector, Ack::Fast).unwrap();
            let new_chunk = selector.chunk_digests()[0];
            assert_eq!(store.selectors_for_chunk(&new_chunk).unwrap(), vec![new_id]);
            assert_eq!(store.selectors_for_artifact("store-text").unwrap().len(), 2);
        }
        other => panic!("expected Reanchored, got {other:?}"),
    }
}

#[test]
fn revisions_are_immutable_and_identical_chunks_dedupe() {
    let dir = TempDir::new().unwrap();
    let storage = open(&dir);
    let store = AnchorStore::new(storage, NS).unwrap();
    let a = store
        .commit_revision(
            spec("r1", ChunkSpec::inline("section-a", SECTION_V1), SECTION_V1),
            Ack::Fast,
        )
        .unwrap();
    // Recommitting the identical revision returns the stored manifest.
    let again = store
        .commit_revision(
            spec("r1", ChunkSpec::inline("section-a", SECTION_V1), SECTION_V1),
            Ack::Fast,
        )
        .unwrap();
    assert_eq!(a, again);
    // A different revision with identical bytes shares the chunk digest.
    let b = store
        .commit_revision(
            spec("r2", ChunkSpec::inline("section-a", SECTION_V1), SECTION_V1),
            Ack::Fast,
        )
        .unwrap();
    assert_eq!(a.chunks[0].digest, b.chunks[0].digest);
    // Different content under an existing revision id is refused.
    let other = SECTION_V1.replace("Closing", "Final");
    let err = store
        .commit_revision(
            spec(
                "r1",
                ChunkSpec::inline("section-a", other.as_bytes()),
                &other,
            ),
            Ack::Fast,
        )
        .unwrap_err();
    assert!(matches!(err, MembusError::Conflict { .. }));
}

#[test]
fn store_rejects_unverifiable_inputs() {
    let dir = TempDir::new().unwrap();
    let storage = open(&dir);
    let store = AnchorStore::new(Arc::clone(&storage), NS).unwrap();
    assert!(AnchorStore::with_prefix(Arc::clone(&storage), NS, "no-slash").is_err());

    // A stored chunk that was never uploaded.
    let err = store
        .commit_revision(
            spec(
                "r1",
                ChunkSpec::stored("section-a", Digest::of(b"absent")),
                SECTION_V1,
            ),
            Ack::Fast,
        )
        .unwrap_err();
    assert!(matches!(err, MembusError::NotFound(_)));

    store
        .commit_revision(
            spec("r1", ChunkSpec::inline("section-a", SECTION_V1), SECTION_V1),
            Ack::Fast,
        )
        .unwrap();
    let mut forged = store
        .select("store-text", "r1", &quote_request(SECTION_V1))
        .unwrap();
    forged.anchor_hash = Digest::of(b"forged");
    assert!(store.put_selector(&forged, Ack::Fast).is_err());
    assert!(store.resolve(&forged, "r1").is_err());
    assert!(matches!(
        store.resolve_id(&Digest::of(b"no such selector"), "r1"),
        Err(MembusError::NotFound(_))
    ));
    assert!(matches!(
        store.select("store-text", "r9", &quote_request(SECTION_V1)),
        Err(MembusError::NotFound(_))
    ));
}

#[test]
fn stored_scene_selector_goes_stale_on_regrade() {
    let dir = TempDir::new().unwrap();
    let storage = open(&dir);
    let store = AnchorStore::with_prefix(storage, NS, "links/anchors/").unwrap();
    let frames = |tag: &str| -> Vec<Digest> {
        (0..24)
            .map(|i| Digest::of(format!("{tag}-{i}").as_bytes()))
            .collect()
    };
    let shot = |revision: &str, parts: Vec<Digest>| RevisionSpec {
        artifact: "store-timeline".into(),
        revision: revision.into(),
        modality: Modality::new("audio").unwrap(),
        settings: ManifestSettings {
            frame_rate: Some(membus::anchor::Rational { num: 24, den: 1 }),
            frames_per_part: Some(2),
            tile_px: None,
        },
        chunks: vec![ChunkSpec::inline("reel", revision.as_bytes().to_vec())],
        units: vec![UnitSpec::fingerprinted(
            "shot-1",
            "clip",
            0,
            Locus::Timeline {
                start_frame: 0,
                end_frame: 48,
            },
            Digest::of(&parts.iter().flat_map(|d| d.0).collect::<Vec<u8>>()),
            parts,
        )],
    };
    store
        .commit_revision(shot("r1", frames("a")), Ack::Fast)
        .unwrap();
    let (id, _) = store
        .link(
            "store-timeline",
            "r1",
            &SelectRequest::TimelineRoi {
                unit: "shot-1".into(),
                frames: Some(membus::anchor::FrameRange { start: 10, end: 14 }),
                roi: None,
            },
            Ack::Fast,
        )
        .unwrap();
    let mut graded = frames("a");
    graded[6] = Digest::of(b"regraded");
    store
        .commit_revision(shot("r2", graded), Ack::Fast)
        .unwrap();
    assert!(matches!(
        store.resolve_id(&id, "r2").unwrap(),
        ResolveOutcome::Stale {
            reason: StaleReason::ContentChanged { .. }
        }
    ));
    // A change to a frame block outside the selection keeps it exact.
    let mut touched = frames("a");
    touched[20] = Digest::of(b"touched");
    store
        .commit_revision(shot("r3", touched), Ack::Fast)
        .unwrap();
    assert!(store.resolve_id(&id, "r3").unwrap().is_exact());
}

#[test]
fn resolve_forged_selector_refusal_is_blob_presence_independent() {
    use membus::anchor::{resolve, ChunkSource, ResolvePolicy, Target};
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountingSource<'a> {
        inner: &'a dyn ChunkSource,
        loads: AtomicUsize,
    }
    impl ChunkSource for CountingSource<'_> {
        fn load_chunk(&self, digest: &Digest) -> Result<Option<Vec<u8>>, MembusError> {
            self.loads.fetch_add(1, Ordering::SeqCst);
            self.inner.load_chunk(digest)
        }
    }

    let dir = TempDir::new().unwrap();
    let storage = open(&dir);
    let store = AnchorStore::new(Arc::clone(&storage), NS).unwrap();
    let m1 = store
        .commit_revision(
            spec("r1", ChunkSpec::inline("section-a", SECTION_V1), SECTION_V1),
            Ack::Fast,
        )
        .unwrap();
    let base_sel = store
        .select("store-text", "r1", &quote_request(SECTION_V1))
        .unwrap();
    // Upload an unrelated CAS blob into the same namespace.
    let present_unrelated = store
        .put_chunk(b"unrelated secret blob bytes in namespace", Ack::Fast)
        .unwrap();
    let absent_digest = Digest::of(b"never-uploaded-blob-digest");

    for probe in [present_unrelated, absent_digest] {
        let mut forged = base_sel.clone();
        if let Target::TextSpan(ref mut t) = forged.target {
            t.unit.chunk_digest = probe;
        }
        let inner = store.chunks();
        let counting = CountingSource {
            inner: &inner,
            loads: AtomicUsize::new(0),
        };
        let err = resolve(&forged, &m1, &m1, &counting, &ResolvePolicy::default()).unwrap_err();
        assert!(
            matches!(err, MembusError::InvalidArgument(ref msg) if msg.contains("outside its base revision")),
            "{err:?}"
        );
        assert_eq!(
            counting.loads.load(Ordering::SeqCst),
            0,
            "forged selector must be rejected before any CAS chunk read"
        );
    }
}

#[test]
fn selector_listing_reports_malformed_index_key_as_corruption() {
    let dir = TempDir::new().unwrap();
    let storage = open(&dir);
    let store = AnchorStore::new(Arc::clone(&storage), NS).unwrap();
    let _m1 = store
        .commit_revision(
            spec("r1", ChunkSpec::inline("section-a", SECTION_V1), SECTION_V1),
            Ack::Fast,
        )
        .unwrap();
    let (sel_id, _sel) = store
        .link("store-text", "r1", &quote_request(SECTION_V1), Ack::Fast)
        .unwrap();
    assert_eq!(
        store.selectors_for_artifact("store-text").unwrap(),
        vec![sel_id]
    );

    // Uppercase twin key under anchor/a/<artifact>/ must be reported as Corruption, never duplicated.
    let upper_key = format!("anchor/a/store-text/{}", sel_id.hex().to_uppercase());
    storage
        .put(
            NS,
            upper_key.as_bytes(),
            b"",
            Ack::Fast,
            membus::ExpectedVersion::Any,
        )
        .unwrap();
    let err = store.selectors_for_artifact("store-text").unwrap_err();
    assert!(
        matches!(err, MembusError::Corruption(_)),
        "expected Corruption, got {err:?}"
    );
    storage
        .remove(
            NS,
            upper_key.as_bytes(),
            Ack::Fast,
            membus::ExpectedVersion::Any,
        )
        .unwrap();
    assert_eq!(
        store.selectors_for_artifact("store-text").unwrap(),
        vec![sel_id]
    );

    // Stray non-hex suffix must surface as Corruption (500), never InvalidArgument (400).
    let bad_key = b"anchor/a/store-text/zz-not-hex";
    storage
        .put(NS, bad_key, b"", Ack::Fast, membus::ExpectedVersion::Any)
        .unwrap();
    let err = store.selectors_for_artifact("store-text").unwrap_err();
    assert!(
        matches!(err, MembusError::Corruption(_)),
        "expected Corruption, got {err:?}"
    );
}

#[test]
fn put_selector_refuses_foreign_value_at_selector_key() {
    let dir = TempDir::new().unwrap();
    let storage = open(&dir);
    let store = AnchorStore::new(Arc::clone(&storage), NS).unwrap();
    let _m1 = store
        .commit_revision(
            spec("r1", ChunkSpec::inline("section-a", SECTION_V1), SECTION_V1),
            Ack::Fast,
        )
        .unwrap();
    let sel = store
        .select("store-text", "r1", &quote_request(SECTION_V1))
        .unwrap();
    let id = sel.id();

    // Pre-write foreign JSON at anchor/s/<id>; put_selector must fail with Corruption.
    let sel_key = format!("anchor/s/{}", id.hex());
    storage
        .put(
            NS,
            sel_key.as_bytes(),
            br#"{"not":"a selector"}"#,
            Ack::Fast,
            membus::ExpectedVersion::Any,
        )
        .unwrap();
    let err = store.put_selector(&sel, Ack::Fast).unwrap_err();
    assert!(
        matches!(err, MembusError::Corruption(_)),
        "expected Corruption, got {err:?}"
    );
    assert!(store
        .selectors_for_artifact("store-text")
        .unwrap()
        .is_empty());

    // After removing the corrupt key, putting and re-putting the genuine selector succeeds idempotently.
    storage
        .remove(
            NS,
            sel_key.as_bytes(),
            Ack::Fast,
            membus::ExpectedVersion::Any,
        )
        .unwrap();
    assert_eq!(store.put_selector(&sel, Ack::Fast).unwrap(), id);
    assert_eq!(store.put_selector(&sel, Ack::Flush).unwrap(), id);
    assert_eq!(
        store.selectors_for_artifact("store-text").unwrap(),
        vec![id]
    );
}
