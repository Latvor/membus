//! Coarse-chunk manifests and fine logical selectors: creation, verification and the
//! deterministic Exact / Reanchored / Stale resolution across all five modalities.

use std::collections::HashMap;

use membus::anchor::{
    build_manifest, line_range_bytes, resolve, select, timecode, verify_selector, ArtifactManifest,
    ByteRange, ChunkSpec, Digest, FrameRange, Locus, ManifestSettings, Modality, PartSpan,
    PixelRect, Rational, ReanchorMethod, RegionDelta, ResolveOutcome, ResolvePolicy, RevisionSpec,
    Roi, SelectRequest, Selector, StaleReason, Target, UnitSpec,
};
use membus::MembusError;

// ---------------------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------------------

#[derive(Default)]
struct Repo {
    chunks: HashMap<Digest, Vec<u8>>,
}

impl Repo {
    fn commit(&mut self, spec: RevisionSpec) -> ArtifactManifest {
        let (manifest, inline) = build_manifest(spec, &self.chunks).expect("build manifest");
        for (d, b) in inline {
            self.chunks.insert(d, b);
        }
        manifest
    }

    fn select(&self, m: &ArtifactManifest, req: SelectRequest) -> Selector {
        let s = select(m, &req, &self.chunks).expect("select");
        verify_selector(&s, m, &self.chunks).expect("fresh selector verifies");
        s
    }

    fn resolve(
        &self,
        s: &Selector,
        base: &ArtifactManifest,
        target: &ArtifactManifest,
    ) -> ResolveOutcome {
        self.resolve_with(s, base, target, &ResolvePolicy::default())
    }

    fn resolve_with(
        &self,
        s: &Selector,
        base: &ArtifactManifest,
        target: &ArtifactManifest,
        policy: &ResolvePolicy,
    ) -> ResolveOutcome {
        let first = resolve(s, base, target, &self.chunks, policy).expect("resolve");
        // Determinism: a second run produces the identical outcome and encoding.
        let second = resolve(s, base, target, &self.chunks, policy).expect("resolve again");
        assert_eq!(first, second);
        assert_eq!(
            serde_json::to_string(&first).unwrap(),
            serde_json::to_string(&second).unwrap()
        );
        // Any returned region verifies against the target revision and keeps the anchor hash.
        if let Some(rebased) = first.selector() {
            verify_selector(rebased, target, &self.chunks).expect("rebased selector verifies");
            assert_eq!(rebased.anchor_hash, s.anchor_hash);
            assert_eq!(rebased.revision, target.revision);
        }
        first
    }
}

fn d(label: &str) -> Digest {
    Digest::of(label.as_bytes())
}

fn fp_of(parts: &[Digest]) -> Digest {
    let mut bytes = Vec::new();
    for p in parts {
        bytes.extend_from_slice(&p.0);
    }
    Digest::of(&bytes)
}

fn expect_exact(o: &ResolveOutcome) -> &Selector {
    match o {
        ResolveOutcome::Exact { selector } => selector,
        other => panic!("expected Exact, got {other:#?}"),
    }
}

fn expect_reanchored(o: &ResolveOutcome) -> (&Selector, &membus::anchor::ShiftSummary) {
    match o {
        ResolveOutcome::Reanchored {
            selector,
            shift_summary,
        } => (selector, shift_summary),
        other => panic!("expected Reanchored, got {other:#?}"),
    }
}

fn expect_stale(o: &ResolveOutcome) -> &StaleReason {
    match o {
        ResolveOutcome::Stale { reason } => reason,
        other => panic!("expected Stale, got {other:#?}"),
    }
}

// ---------------------------------------------------------------------------------------
// Code toolkit fixture: top-level `fn name(...) { ... }` items found by brace matching.
// ---------------------------------------------------------------------------------------

fn code_units(chunk: u32, path: &str, src: &str) -> Vec<UnitSpec> {
    let bytes = src.as_bytes();
    let mut units = Vec::new();
    let mut i = 0;
    while let Some(off) = src[i..].find("fn ") {
        let start = i + off;
        let at_line_start = start == 0 || bytes[start - 1] == b'\n';
        if !at_line_start {
            i = start + 3;
            continue;
        }
        let name_end = start + 3 + src[start + 3..].find('(').unwrap();
        let name = &src[start + 3..name_end];
        let open = start + src[start..].find('{').unwrap();
        let mut depth = 0usize;
        let mut end = open;
        for (j, &b) in bytes.iter().enumerate().skip(open) {
            match b {
                b'{' => depth += 1,
                b'}' => {
                    depth -= 1;
                    if depth == 0 {
                        end = j + 1;
                        break;
                    }
                }
                _ => {}
            }
        }
        units.push(UnitSpec::text(
            format!("{path}::{name}"),
            "fn",
            chunk,
            start as u64,
            end as u64,
        ));
        i = end;
    }
    units
}

fn code_revision(revision: &str, files: &[(&str, &str)]) -> RevisionSpec {
    let mut chunks = Vec::new();
    let mut units = Vec::new();
    for (i, (path, src)) in files.iter().enumerate() {
        chunks.push(ChunkSpec::inline(*path, src.as_bytes().to_vec()));
        units.extend(code_units(i as u32, path, src));
    }
    RevisionSpec {
        artifact: "fixture-codebase".into(),
        revision: revision.into(),
        modality: Modality::new("code").unwrap(),
        settings: ManifestSettings::default(),
        chunks,
        units,
    }
}

const PARSER_V1: &str = "\
use std::fmt;

fn parse_header(input: &str) -> Option<u32> {
    let trimmed = input.trim();
    let digits: String = trimmed.chars().filter(|c| c.is_ascii_digit()).collect();
    digits.parse().ok()
}

fn render(value: u32) -> String {
    format!(\"value={value}\")
}
";

fn body_lines(src: &str) -> ByteRange {
    // Lines 4-5 of PARSER_V1: the two `let` lines inside parse_header.
    let start = src.find("    let trimmed").unwrap() as u64;
    let end = src.find("    digits.parse").unwrap() as u64;
    ByteRange { start, end }
}

fn code_selector(repo: &Repo, m: &ArtifactManifest, src: &str) -> Selector {
    repo.select(
        m,
        SelectRequest::TextSpan {
            unit: "src/parser.rs::parse_header".into(),
            bytes: Some(body_lines(src)),
        },
    )
}

#[test]
fn code_selector_records_lines_chunk_and_unit() {
    let mut repo = Repo::default();
    let m = repo.commit(code_revision("r1", &[("src/parser.rs", PARSER_V1)]));
    let s = code_selector(&repo, &m, PARSER_V1);
    let Target::TextSpan(t) = &s.target else {
        panic!("code target")
    };
    assert_eq!(t.chunk_label(), "src/parser.rs");
    assert_eq!(t.unit.kind, "fn");
    assert_eq!((t.span.start_line, t.span.end_line), (4, 5));
    assert_eq!(s.chunk_digests(), vec![m.chunks[0].digest]);
    assert_eq!(
        line_range_bytes(PARSER_V1.as_bytes(), 4, 5),
        Some(body_lines(PARSER_V1))
    );

    // JSON round trip keeps the content-addressed id.
    let json = serde_json::to_string(&s).unwrap();
    let back: Selector = serde_json::from_str(&json).unwrap();
    assert_eq!(back.id(), s.id());
    assert!(json.contains("\"selector\":\"text_span\""));
}

#[test]
fn code_unchanged_and_edits_outside_region_are_exact() {
    let mut repo = Repo::default();
    let m1 = repo.commit(code_revision("r1", &[("src/parser.rs", PARSER_V1)]));
    let s = code_selector(&repo, &m1, PARSER_V1);
    assert_eq!(expect_exact(&repo.resolve(&s, &m1, &m1)), &s);

    // Edit another function and the tail of the selected function.
    let v2 = PARSER_V1
        .replace("format!(\"value={value}\")", "format!(\"v={value}\")")
        .replace("digits.parse().ok()", "digits.parse::<u32>().ok()");
    let m2 = repo.commit(code_revision("r2", &[("src/parser.rs", &v2)]));
    assert_ne!(m1.chunks[0].digest, m2.chunks[0].digest);
    let out = repo.resolve(&s, &m1, &m2);
    let rebased = expect_exact(&out);
    let Target::TextSpan(t) = &rebased.target else {
        panic!()
    };
    assert_ne!(
        t.unit.fingerprint,
        match &s.target {
            Target::TextSpan(o) => o.unit.fingerprint,
            _ => unreachable!(),
        }
    );
    assert_eq!(t.unit.chunk_digest, m2.chunks[0].digest);
}

#[test]
fn code_lines_inserted_above_reanchor_by_same_key() {
    let mut repo = Repo::default();
    let m1 = repo.commit(code_revision("r1", &[("src/parser.rs", PARSER_V1)]));
    let s = code_selector(&repo, &m1, PARSER_V1);
    let v2 = PARSER_V1.replace(
        "use std::fmt;\n",
        "use std::fmt;\nuse std::io;\nuse std::str;\n",
    );
    let m2 = repo.commit(code_revision("r2", &[("src/parser.rs", &v2)]));
    let out = repo.resolve(&s, &m1, &m2);
    let (rebased, summary) = expect_reanchored(&out);
    assert_eq!(summary.anchors.len(), 1);
    let a = &summary.anchors[0];
    assert_eq!(a.method, ReanchorMethod::SameKey);
    assert!(!a.unit_edited);
    assert_eq!(
        a.delta,
        RegionDelta::Text {
            bytes: 27,
            lines: 2
        }
    );
    assert!(summary.text.contains("+2 lines"), "{}", summary.text);
    let Target::TextSpan(t) = &rebased.target else {
        panic!()
    };
    assert_eq!((t.span.start_line, t.span.end_line), (6, 7));
}

#[test]
fn code_function_moved_to_another_file_reanchors_by_fingerprint() {
    let mut repo = Repo::default();
    let m1 = repo.commit(code_revision("r1", &[("src/parser.rs", PARSER_V1)]));
    let s = repo.select(
        &m1,
        SelectRequest::TextSpan {
            unit: "src/parser.rs::render".into(),
            bytes: None,
        },
    );
    let render_fn = &PARSER_V1[PARSER_V1.find("fn render").unwrap()..];
    let without = PARSER_V1.replace(render_fn, "");
    let other = format!("// output helpers\n\n{render_fn}");
    let m2 = repo.commit(code_revision(
        "r2",
        &[("src/parser.rs", &without), ("src/output.rs", &other)],
    ));
    let out = repo.resolve(&s, &m1, &m2);
    let (rebased, summary) = expect_reanchored(&out);
    let a = &summary.anchors[0];
    assert_eq!(a.method, ReanchorMethod::FingerprintMatch);
    assert_eq!(a.to_key, "src/output.rs::render");
    assert_eq!(
        (a.from_chunk.as_str(), a.to_chunk.as_str()),
        ("src/parser.rs", "src/output.rs")
    );
    let Target::TextSpan(t) = &rebased.target else {
        panic!()
    };
    assert_eq!(t.chunk_label(), "src/output.rs");
    assert_eq!(t.span.start_line, 3);
}

#[test]
fn code_renamed_function_reanchors_by_region_search() {
    let mut repo = Repo::default();
    let m1 = repo.commit(code_revision("r1", &[("src/parser.rs", PARSER_V1)]));
    let s = code_selector(&repo, &m1, PARSER_V1);
    let v2 = PARSER_V1.replace("fn parse_header(", "fn parse_preamble(");
    let m2 = repo.commit(code_revision("r2", &[("src/parser.rs", &v2)]));
    let out = repo.resolve(&s, &m1, &m2);
    let (_, summary) = expect_reanchored(&out);
    let a = &summary.anchors[0];
    assert_eq!(a.method, ReanchorMethod::RegionSearch);
    assert_eq!(a.to_key, "src/parser.rs::parse_preamble");
    assert!(a.unit_edited);
    assert!(summary
        .text
        .contains("moved to `src/parser.rs::parse_preamble`"));

    // The same rename is stale when wide search is disabled by policy.
    let strict = ResolvePolicy {
        wide_search: false,
        ..ResolvePolicy::default()
    };
    let out = repo.resolve_with(&s, &m1, &m2, &strict);
    assert_eq!(
        expect_stale(&out),
        &StaleReason::UnitMissing {
            role: "unit".into(),
            key: "src/parser.rs::parse_header".into()
        }
    );
}

#[test]
fn code_edit_inside_region_is_stale_never_shifted() {
    let mut repo = Repo::default();
    let m1 = repo.commit(code_revision("r1", &[("src/parser.rs", PARSER_V1)]));
    let s = code_selector(&repo, &m1, PARSER_V1);
    let v2 = PARSER_V1.replace("input.trim()", "input.trim_start()");
    let m2 = repo.commit(code_revision("r2", &[("src/parser.rs", &v2)]));
    let out = repo.resolve(&s, &m1, &m2);
    assert_eq!(
        expect_stale(&out),
        &StaleReason::ContentChanged {
            role: "unit".into(),
            key: "src/parser.rs::parse_header".into()
        }
    );
    assert!(out.selector().is_none());
}

#[test]
fn code_deleted_function_is_unit_missing() {
    let mut repo = Repo::default();
    let m1 = repo.commit(code_revision("r1", &[("src/parser.rs", PARSER_V1)]));
    let s = repo.select(
        &m1,
        SelectRequest::TextSpan {
            unit: "src/parser.rs::render".into(),
            bytes: None,
        },
    );
    let render_fn = &PARSER_V1[PARSER_V1.find("fn render").unwrap()..];
    let m2 = repo.commit(code_revision(
        "r2",
        &[("src/parser.rs", &PARSER_V1.replace(render_fn, ""))],
    ));
    assert!(matches!(
        expect_stale(&repo.resolve(&s, &m1, &m2)),
        StaleReason::UnitMissing { key, .. } if key == "src/parser.rs::render"
    ));
}

#[test]
fn code_duplicated_region_is_ambiguous_with_sorted_candidates() {
    let mut repo = Repo::default();
    let m1 = repo.commit(code_revision("r1", &[("src/parser.rs", PARSER_V1)]));
    let s = code_selector(&repo, &m1, PARSER_V1);
    let body = &PARSER_V1[body_lines(PARSER_V1).start as usize..body_lines(PARSER_V1).end as usize];
    let v2 = format!(
        "fn zeta(input: &str) -> usize {{\n{body}    digits.len()\n}}\n\nfn alpha(input: &str) -> bool {{\n{body}    digits.is_empty()\n}}\n"
    );
    let m2 = repo.commit(code_revision("r2", &[("src/parser.rs", &v2)]));
    match expect_stale(&repo.resolve(&s, &m1, &m2)) {
        StaleReason::Ambiguous { candidates, .. } => {
            assert_eq!(candidates.len(), 2);
            assert!(candidates[0].starts_with("src/parser.rs::alpha@"));
            assert!(candidates[1].starts_with("src/parser.rs::zeta@"));
        }
        other => panic!("expected ambiguity, got {other:?}"),
    }
}

#[test]
fn code_short_region_does_not_wide_search() {
    let mut repo = Repo::default();
    let m1 = repo.commit(code_revision("r1", &[("src/parser.rs", PARSER_V1)]));
    let start = PARSER_V1.find("input.trim()").unwrap() as u64;
    let s = repo.select(
        &m1,
        SelectRequest::TextSpan {
            unit: "src/parser.rs::parse_header".into(),
            bytes: Some(ByteRange {
                start,
                end: start + 12,
            }),
        },
    );
    // The function is renamed: a 12-byte region is below the wide-search floor.
    let v2 = PARSER_V1.replace("fn parse_header(", "fn parse_other(");
    let m2 = repo.commit(code_revision("r2", &[("src/parser.rs", &v2)]));
    assert!(matches!(
        expect_stale(&repo.resolve(&s, &m1, &m2)),
        StaleReason::UnitMissing { .. }
    ));
}

#[test]
fn code_tampered_or_foreign_selector_is_rejected() {
    let mut repo = Repo::default();
    let m1 = repo.commit(code_revision("r1", &[("src/parser.rs", PARSER_V1)]));
    let mut s = code_selector(&repo, &m1, PARSER_V1);
    s.anchor_hash = d("forged");
    assert!(matches!(
        verify_selector(&s, &m1, &repo.chunks),
        Err(MembusError::InvalidArgument(_))
    ));
    assert!(resolve(&s, &m1, &m1, &repo.chunks, &ResolvePolicy::default()).is_err());

    let s = code_selector(&repo, &m1, PARSER_V1);
    let m2 = repo.commit(code_revision("r2", &[("src/parser.rs", "fn x() {}\n")]));
    // Wrong base manifest is misuse, not staleness.
    assert!(resolve(&s, &m2, &m1, &repo.chunks, &ResolvePolicy::default()).is_err());
}

#[test]
fn code_missing_old_chunk_reports_chunk_unavailable() {
    let mut repo = Repo::default();
    let m1 = repo.commit(code_revision("r1", &[("src/parser.rs", PARSER_V1)]));
    let s = code_selector(&repo, &m1, PARSER_V1);
    let m2 = repo.commit(code_revision("r2", &[("src/parser.rs", PARSER_V1)]));
    let mut partial = repo.chunks.clone();
    partial.remove(&m1.chunks[0].digest);
    let out = resolve(&s, &m1, &m2, &partial, &ResolvePolicy::default()).unwrap();
    assert_eq!(
        expect_stale(&out),
        &StaleReason::ChunkUnavailable {
            digest: m1.chunks[0].digest
        }
    );

    // The base chunk is present but the target revision's chunk is not.
    let v3 = PARSER_V1.replace("use std::fmt;\n", "use std::fmt;\n\n");
    let m3 = repo.commit(code_revision("r3", &[("src/parser.rs", &v3)]));
    let mut partial = repo.chunks.clone();
    partial.remove(&m3.chunks[0].digest);
    let out = resolve(&s, &m1, &m3, &partial, &ResolvePolicy::default()).unwrap();
    assert_eq!(
        expect_stale(&out),
        &StaleReason::ChunkUnavailable {
            digest: m3.chunks[0].digest
        }
    );
}

#[test]
fn modality_mismatch_is_stale_and_wrong_selector_kind_is_rejected() {
    let mut repo = Repo::default();
    let m1 = repo.commit(code_revision("r1", &[("src/parser.rs", PARSER_V1)]));
    let s = code_selector(&repo, &m1, PARSER_V1);
    let mut prose = manuscript_revision("r2", &[("chapter-01", "A passage of text.\n")]);
    prose.artifact = "fixture-codebase".into();
    let m2 = repo.commit(prose);
    assert_eq!(
        expect_stale(&repo.resolve(&s, &m1, &m2)),
        &StaleReason::ModalityChanged {
            from: Modality::new("code").unwrap(),
            to: Modality::new("manuscript").unwrap(),
        }
    );
    let err = select(
        &m1,
        &SelectRequest::LayerRegion {
            unit: "src/parser.rs::render".into(),
            region: None,
            mask: None,
        },
        &repo.chunks,
    );
    assert!(matches!(err, Err(MembusError::InvalidArgument(_))));
}

// ---------------------------------------------------------------------------------------
// Manuscript toolkit fixture: passages are blank-line separated paragraphs.
// ---------------------------------------------------------------------------------------

fn manuscript_revision(revision: &str, sections: &[(&str, &str)]) -> RevisionSpec {
    let mut chunks = Vec::new();
    let mut units = Vec::new();
    for (ci, (label, text)) in sections.iter().enumerate() {
        chunks.push(ChunkSpec::inline(*label, text.as_bytes().to_vec()));
        let mut offset = 0usize;
        for (pi, para) in text.split("\n\n").enumerate() {
            let trimmed = para.trim_end_matches('\n');
            if !trimmed.is_empty() {
                units.push(UnitSpec::text(
                    format!("{label}/p{}", pi + 1),
                    "passage",
                    ci as u32,
                    offset as u64,
                    (offset + trimmed.len()) as u64,
                ));
            }
            offset += para.len() + 2;
        }
    }
    RevisionSpec {
        artifact: "fixture-novel".into(),
        revision: revision.into(),
        modality: Modality::new("manuscript").unwrap(),
        settings: ManifestSettings::default(),
        chunks,
        units,
    }
}

const CH1: &str = "The harbor woke before the town did.\n\nMira counted the boats twice, then a third time, because the count kept coming out wrong.\n\nNobody answered the bell.\n";

fn quote_range(text: &str, quote: &str) -> ByteRange {
    let start = text.find(quote).unwrap() as u64;
    ByteRange {
        start,
        end: start + quote.len() as u64,
    }
}

fn manuscript_selector(repo: &Repo, m: &ArtifactManifest) -> Selector {
    repo.select(
        m,
        SelectRequest::TextSpan {
            unit: "chapter-01/p2".into(),
            bytes: Some(quote_range(CH1, "because the count kept coming out wrong")),
        },
    )
}

#[test]
fn manuscript_inserted_paragraph_reanchors_to_shifted_passage() {
    let mut repo = Repo::default();
    let m1 = repo.commit(manuscript_revision("r1", &[("chapter-01", CH1)]));
    let s = manuscript_selector(&repo, &m1);
    let Target::TextSpan(t) = &s.target else {
        panic!()
    };
    assert_eq!(t.chunk_label(), "chapter-01");
    assert_eq!(t.span.start_line, 3);

    let v2 = CH1.replace("\n\nMira", "\n\nGulls argued over the nets.\n\nMira");
    let m2 = repo.commit(manuscript_revision("r2", &[("chapter-01", &v2)]));
    let out = repo.resolve(&s, &m1, &m2);
    let (rebased, summary) = expect_reanchored(&out);
    let a = &summary.anchors[0];
    assert_eq!(a.method, ReanchorMethod::FingerprintMatch);
    assert_eq!(
        (a.from_key.as_str(), a.to_key.as_str()),
        ("chapter-01/p2", "chapter-01/p3")
    );
    assert_eq!(
        a.delta,
        RegionDelta::Text {
            bytes: 29,
            lines: 2
        }
    );
    let Target::TextSpan(t) = &rebased.target else {
        panic!()
    };
    assert_eq!(
        &v2[t.span.start_byte as usize..t.span.end_byte as usize],
        "because the count kept coming out wrong"
    );
}

#[test]
fn manuscript_typo_fixes_around_the_quote() {
    let mut repo = Repo::default();
    let m1 = repo.commit(manuscript_revision("r1", &[("chapter-01", CH1)]));
    let s = manuscript_selector(&repo, &m1);

    // A fix after the quote in the same passage keeps the quote's coordinates: Exact.
    let after = CH1.replace("out wrong.", "out wrong!");
    let m2 = repo.commit(manuscript_revision("r2", &[("chapter-01", &after)]));
    expect_exact(&repo.resolve(&s, &m1, &m2));

    // A fix before the quote shifts it inside the edited passage: region search.
    let before = CH1.replace("Mira counted", "Mira slowly counted");
    let m3 = repo.commit(manuscript_revision("r3", &[("chapter-01", &before)]));
    let out = repo.resolve(&s, &m1, &m3);
    let (_, summary) = expect_reanchored(&out);
    let a = &summary.anchors[0];
    assert_eq!(a.method, ReanchorMethod::RegionSearch);
    assert_eq!(a.to_key, "chapter-01/p2");
    assert!(a.unit_edited);
    assert_eq!(a.delta, RegionDelta::Text { bytes: 7, lines: 0 });

    // Rewriting the quote itself is stale.
    let rewritten = CH1.replace("kept coming out wrong", "never added up");
    let m4 = repo.commit(manuscript_revision("r4", &[("chapter-01", &rewritten)]));
    assert!(matches!(
        expect_stale(&repo.resolve(&s, &m1, &m4)),
        StaleReason::ContentChanged { key, .. } if key == "chapter-01/p2"
    ));
}

#[test]
fn manuscript_repeated_refrain_disambiguates_by_neighbors() {
    let mut repo = Repo::default();
    let refrain = "And still the tide came in.";
    let v1 = format!("Morning.\n\n{refrain}\n\nNoon.\n\n{refrain}\n\nNight.\n");
    let m1 = repo.commit(manuscript_revision("r1", &[("chapter-02", &v1)]));
    // Select the second refrain (p4), between "Noon." and "Night.".
    let s = repo.select(
        &m1,
        SelectRequest::TextSpan {
            unit: "chapter-02/p4".into(),
            bytes: None,
        },
    );
    // Prepend a passage: both refrains shift keys, neighbors decide which one is ours.
    let v2 = format!("Dawn.\n\n{v1}");
    let m2 = repo.commit(manuscript_revision("r2", &[("chapter-02", &v2)]));
    let out = repo.resolve(&s, &m1, &m2);
    let (_, summary) = expect_reanchored(&out);
    assert_eq!(summary.anchors[0].method, ReanchorMethod::ContextMatch);
    assert_eq!(summary.anchors[0].to_key, "chapter-02/p5");

    // When neighbors no longer tell them apart the outcome is ambiguity, not a guess.
    let v3 = format!("Dawn.\n\n{refrain}\n\nDusk.\n\nDusk.\n\n{refrain}\n\nDusk.\n");
    let m3 = repo.commit(manuscript_revision("r3", &[("chapter-02", &v3)]));
    match expect_stale(&repo.resolve(&s, &m1, &m3)) {
        StaleReason::Ambiguous { candidates, .. } => {
            assert_eq!(
                candidates,
                &vec!["chapter-02/p2".to_owned(), "chapter-02/p5".to_owned()]
            );
        }
        other => panic!("expected ambiguity, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------------------
// Scene toolkit fixture: shots on one reel, one fingerprint part per frame.
// ---------------------------------------------------------------------------------------

fn frames(tag: &str, n: usize) -> Vec<Digest> {
    (0..n).map(|i| d(&format!("{tag}-frame-{i}"))).collect()
}

fn scene_revision(revision: &str, shots: &[(&str, Vec<Digest>)], rate: Rational) -> RevisionSpec {
    let mut units = Vec::new();
    let mut at = 0u64;
    for (key, parts) in shots {
        let len = parts.len() as u64;
        units.push(UnitSpec::fingerprinted(
            *key,
            "shot",
            0,
            Locus::Timeline {
                start_frame: at,
                end_frame: at + len,
            },
            fp_of(parts),
            parts.clone(),
        ));
        at += len;
    }
    RevisionSpec {
        artifact: "fixture-film".into(),
        revision: revision.into(),
        modality: Modality::new("scene").unwrap(),
        settings: ManifestSettings {
            frame_rate: Some(rate),
            frames_per_part: None,
            tile_px: None,
        },
        chunks: vec![ChunkSpec::inline(
            "reel-1",
            format!("reel bytes {revision}").into_bytes(),
        )],
        units,
    }
}

const FPS24: Rational = Rational { num: 24, den: 1 };

fn scene_selector(repo: &Repo, m: &ArtifactManifest) -> Selector {
    // Shot "harbor" spans frames 48..96; select 60..72 in the upper-left quarter.
    repo.select(
        m,
        SelectRequest::TimelineRoi {
            unit: "harbor".into(),
            frames: Some(FrameRange { start: 60, end: 72 }),
            roi: Some(Roi {
                x_ppm: 0,
                y_ppm: 0,
                w_ppm: 500_000,
                h_ppm: 500_000,
            }),
        },
    )
}

#[test]
fn scene_selector_carries_timecodes() {
    let mut repo = Repo::default();
    let m1 = repo.commit(scene_revision(
        "r1",
        &[
            ("opening", frames("opening", 48)),
            ("harbor", frames("harbor", 48)),
        ],
        FPS24,
    ));
    let s = scene_selector(&repo, &m1);
    let Target::TimelineRoi(t) = &s.target else {
        panic!()
    };
    assert_eq!(t.frames.start_timecode, "00:00:02:12");
    assert_eq!(t.frames.end_timecode, "00:00:03:00");
    assert_eq!(timecode(24 * 3661 + 5, FPS24), "01:01:01:05");
    assert_eq!(
        timecode(
            30,
            Rational {
                num: 30000,
                den: 1001
            }
        ),
        "00:00:01:00"
    );
    expect_exact(&repo.resolve(&s, &m1, &m1));
}

#[test]
fn scene_shot_inserted_before_reanchors_with_frame_shift() {
    let mut repo = Repo::default();
    let m1 = repo.commit(scene_revision(
        "r1",
        &[
            ("opening", frames("opening", 48)),
            ("harbor", frames("harbor", 48)),
        ],
        FPS24,
    ));
    let s = scene_selector(&repo, &m1);
    let m2 = repo.commit(scene_revision(
        "r2",
        &[
            ("opening", frames("opening", 48)),
            ("insert", frames("insert", 24)),
            ("harbor", frames("harbor", 48)),
        ],
        FPS24,
    ));
    let out = repo.resolve(&s, &m1, &m2);
    let (rebased, summary) = expect_reanchored(&out);
    let a = &summary.anchors[0];
    assert_eq!(a.method, ReanchorMethod::SameKey);
    assert_eq!(
        a.delta,
        RegionDelta::Frames {
            frames: 24,
            from_timecode: "00:00:02:12".into(),
            to_timecode: "00:00:03:12".into()
        }
    );
    let Target::TimelineRoi(t) = &rebased.target else {
        panic!()
    };
    assert_eq!((t.frames.start_frame, t.frames.end_frame), (84, 96));
    assert_eq!(t.roi.w_ppm, 500_000);
}

#[test]
fn scene_head_trim_and_tail_extension() {
    let mut repo = Repo::default();
    let harbor = frames("harbor", 48);
    let m1 = repo.commit(scene_revision(
        "r1",
        &[
            ("opening", frames("opening", 48)),
            ("harbor", harbor.clone()),
        ],
        FPS24,
    ));
    let s = scene_selector(&repo, &m1);

    // Tail extended: the selected frames keep their coordinates.
    let mut longer = harbor.clone();
    longer.extend(frames("harbor-extra", 12));
    let m2 = repo.commit(scene_revision(
        "r2",
        &[("opening", frames("opening", 48)), ("harbor", longer)],
        FPS24,
    ));
    let out = repo.resolve(&s, &m1, &m2);
    let rebased = expect_exact(&out);
    let Target::TimelineRoi(t) = &rebased.target else {
        panic!()
    };
    assert_eq!((t.frames.start_frame, t.frames.end_frame), (60, 72));

    // Head trimmed by 5 frames: the selected frames move 5 earlier inside the same shot.
    let m3 = repo.commit(scene_revision(
        "r3",
        &[
            ("opening", frames("opening", 48)),
            ("harbor", harbor[5..].to_vec()),
        ],
        FPS24,
    ));
    let out = repo.resolve(&s, &m1, &m3);
    let (rebased, summary) = expect_reanchored(&out);
    assert_eq!(summary.anchors[0].method, ReanchorMethod::RegionSearch);
    assert!(matches!(
        summary.anchors[0].delta,
        RegionDelta::Frames { frames: -5, .. }
    ));
    let Target::TimelineRoi(t) = &rebased.target else {
        panic!()
    };
    assert_eq!((t.frames.start_frame, t.frames.end_frame), (55, 67));
}

#[test]
fn scene_regraded_frames_and_rate_change_are_stale() {
    let mut repo = Repo::default();
    let harbor = frames("harbor", 48);
    let m1 = repo.commit(scene_revision(
        "r1",
        &[
            ("opening", frames("opening", 48)),
            ("harbor", harbor.clone()),
        ],
        FPS24,
    ));
    let s = scene_selector(&repo, &m1);

    let mut graded = harbor.clone();
    graded[15] = d("harbor-frame-15-graded");
    let m2 = repo.commit(scene_revision(
        "r2",
        &[("opening", frames("opening", 48)), ("harbor", graded)],
        FPS24,
    ));
    assert!(matches!(
        expect_stale(&repo.resolve(&s, &m1, &m2)),
        StaleReason::ContentChanged { key, .. } if key == "harbor"
    ));

    let m3 = repo.commit(scene_revision(
        "r3",
        &[("opening", frames("opening", 48)), ("harbor", harbor)],
        Rational { num: 25, den: 1 },
    ));
    assert!(matches!(
        expect_stale(&repo.resolve(&s, &m1, &m3)),
        StaleReason::SettingsChanged { .. }
    ));
}

#[test]
fn scene_footage_reused_in_renamed_shot_reanchors_by_parts() {
    let mut repo = Repo::default();
    let harbor = frames("harbor", 48);
    let m1 = repo.commit(scene_revision(
        "r1",
        &[
            ("opening", frames("opening", 48)),
            ("harbor", harbor.clone()),
        ],
        FPS24,
    ));
    let s = scene_selector(&repo, &m1);
    // The harbor shot is recut into a new shot keyed "dock", with new frames on both ends.
    let mut dock = frames("dock-head", 10);
    dock.extend(harbor[8..30].iter().copied());
    dock.extend(frames("dock-tail", 6));
    let m2 = repo.commit(scene_revision(
        "r2",
        &[("opening", frames("opening", 48)), ("dock", dock)],
        FPS24,
    ));
    let out = repo.resolve(&s, &m1, &m2);
    let (rebased, summary) = expect_reanchored(&out);
    assert_eq!(summary.anchors[0].to_key, "dock");
    assert_eq!(summary.anchors[0].method, ReanchorMethod::RegionSearch);
    let Target::TimelineRoi(t) = &rebased.target else {
        panic!()
    };
    // Old relative frame 12 was harbor[12] = dock[10 + 4].
    assert_eq!(
        (t.frames.start_frame, t.frames.end_frame),
        (48 + 14, 48 + 26)
    );
}

// ---------------------------------------------------------------------------------------
// Mesh toolkit fixture: scene-graph nodes with primitive parts, plus cameras.
// ---------------------------------------------------------------------------------------

struct MeshNode<'a> {
    key: &'a str,
    kind: &'a str,
    parent: Option<&'a str>,
    ordinal: u32,
    parts: Vec<Digest>,
    fp: Option<Digest>,
}

fn node<'a>(
    key: &'a str,
    parent: Option<&'a str>,
    ordinal: u32,
    parts: Vec<Digest>,
) -> MeshNode<'a> {
    MeshNode {
        key,
        kind: "node",
        parent,
        ordinal,
        parts,
        fp: None,
    }
}

fn camera<'a>(key: &'a str, parent: Option<&'a str>, pose: &str) -> MeshNode<'a> {
    MeshNode {
        key,
        kind: "camera",
        parent,
        ordinal: 0,
        parts: Vec::new(),
        fp: Some(d(pose)),
    }
}

fn mesh_revision(revision: &str, nodes: Vec<MeshNode<'_>>) -> RevisionSpec {
    RevisionSpec {
        artifact: "fixture-model".into(),
        revision: revision.into(),
        modality: Modality::new("mesh").unwrap(),
        settings: ManifestSettings::default(),
        chunks: vec![ChunkSpec::inline(
            "model.bin",
            format!("model {revision}").into_bytes(),
        )],
        units: nodes
            .into_iter()
            .map(|n| {
                UnitSpec::fingerprinted(
                    n.key,
                    n.kind,
                    0,
                    Locus::Graph {
                        parent: n.parent.map(str::to_owned),
                        ordinal: n.ordinal,
                    },
                    n.fp.unwrap_or_else(|| fp_of(&n.parts)),
                    n.parts,
                )
            })
            .collect(),
    }
}

fn prims(tag: &str, n: usize) -> Vec<Digest> {
    (0..n).map(|i| d(&format!("{tag}-prim-{i}"))).collect()
}

fn base_mesh(revision: &str) -> RevisionSpec {
    mesh_revision(
        revision,
        vec![
            node("root", None, 0, Vec::new()),
            node("root/hull", Some("root"), 0, prims("hull", 6)),
            node("root/mast", Some("root"), 1, prims("mast", 3)),
            camera("cam/bow", Some("root"), "bow-pose-1"),
        ],
    )
}

fn mesh_selector(repo: &Repo, m: &ArtifactManifest) -> Selector {
    repo.select(
        m,
        SelectRequest::GraphNode {
            unit: "root/hull".into(),
            parts: Some(PartSpan { start: 2, end: 4 }),
            reference: Some("cam/bow".into()),
        },
    )
}

#[test]
fn mesh_unchanged_is_exact_and_reparenting_reanchors() {
    let mut repo = Repo::default();
    let m1 = repo.commit(base_mesh("r1"));
    let s = mesh_selector(&repo, &m1);
    assert_eq!(s.target.anchors().len(), 2);
    expect_exact(&repo.resolve(&s, &m1, &m1));

    let m2 = repo.commit(mesh_revision(
        "r2",
        vec![
            node("root", None, 0, Vec::new()),
            node("root/rig", Some("root"), 0, Vec::new()),
            node("root/hull", Some("root/rig"), 0, prims("hull", 6)),
            node("root/mast", Some("root"), 1, prims("mast", 3)),
            camera("cam/bow", Some("root"), "bow-pose-1"),
        ],
    ));
    let out = repo.resolve(&s, &m1, &m2);
    let (_, summary) = expect_reanchored(&out);
    assert_eq!(summary.anchors.len(), 2);
    assert!(summary.anchors[0].locus.is_some());
    assert_eq!(summary.anchors[0].method, ReanchorMethod::SameKey);
    assert!(summary.anchors[1].locus.is_none());
    assert_eq!(summary.anchors[1].role, "reference");
}

#[test]
fn mesh_primitives_inserted_before_selection_reanchor() {
    let mut repo = Repo::default();
    let m1 = repo.commit(base_mesh("r1"));
    let s = mesh_selector(&repo, &m1);
    let mut hull = prims("hull", 6);
    hull.insert(1, d("hull-prim-new"));
    let m2 = repo.commit(mesh_revision(
        "r2",
        vec![
            node("root", None, 0, Vec::new()),
            node("root/hull", Some("root"), 0, hull),
            node("root/mast", Some("root"), 1, prims("mast", 3)),
            camera("cam/bow", Some("root"), "bow-pose-1"),
        ],
    ));
    let out = repo.resolve(&s, &m1, &m2);
    let (rebased, summary) = expect_reanchored(&out);
    assert_eq!(summary.anchors[0].method, ReanchorMethod::RegionSearch);
    assert_eq!(
        summary.anchors[0].delta,
        RegionDelta::Primitives { parts: 1 }
    );
    let Target::GraphNode(t) = &rebased.target else {
        panic!()
    };
    assert_eq!(t.parts, Some(PartSpan { start: 3, end: 5 }));
}

#[test]
fn mesh_renamed_node_reanchors_and_moved_camera_is_stale() {
    let mut repo = Repo::default();
    let m1 = repo.commit(base_mesh("r1"));
    let s = mesh_selector(&repo, &m1);

    let m2 = repo.commit(mesh_revision(
        "r2",
        vec![
            node("root", None, 0, Vec::new()),
            node("root/keel", Some("root"), 0, prims("hull", 6)),
            node("root/mast", Some("root"), 1, prims("mast", 3)),
            camera("cam/bow", Some("root"), "bow-pose-1"),
        ],
    ));
    let out = repo.resolve(&s, &m1, &m2);
    let (_, summary) = expect_reanchored(&out);
    assert_eq!(summary.anchors[0].method, ReanchorMethod::FingerprintMatch);
    assert_eq!(summary.anchors[0].to_key, "root/keel");

    let m3 = repo.commit(mesh_revision(
        "r3",
        vec![
            node("root", None, 0, Vec::new()),
            node("root/hull", Some("root"), 0, prims("hull", 6)),
            node("root/mast", Some("root"), 1, prims("mast", 3)),
            camera("cam/bow", Some("root"), "bow-pose-2"),
        ],
    ));
    assert_eq!(
        expect_stale(&repo.resolve(&s, &m1, &m3)),
        &StaleReason::ContentChanged {
            role: "reference".into(),
            key: "cam/bow".into()
        }
    );

    // Editing the selected primitives is stale even though the camera is unchanged.
    let mut hull = prims("hull", 6);
    hull[3] = d("hull-prim-3-remodeled");
    let m4 = repo.commit(mesh_revision(
        "r4",
        vec![
            node("root", None, 0, Vec::new()),
            node("root/hull", Some("root"), 0, hull),
            node("root/mast", Some("root"), 1, prims("mast", 3)),
            camera("cam/bow", Some("root"), "bow-pose-1"),
        ],
    ));
    assert!(matches!(
        expect_stale(&repo.resolve(&s, &m1, &m4)),
        StaleReason::ContentChanged { role, .. } if role == "unit"
    ));
}

// ---------------------------------------------------------------------------------------
// Image toolkit fixture: layers with 16-pixel tile fingerprints.
// ---------------------------------------------------------------------------------------

const TILE: u32 = 16;

/// Tile grid where each tile is named by its content coordinates `(cx, cy)` in the source
/// painting, so translated or cropped content keeps its tile fingerprints.
fn tiles(
    tag: &str,
    x0: u32,
    y0: u32,
    cols: u32,
    rows: u32,
    overrides: &[(u32, u32, &str)],
) -> Vec<Digest> {
    let mut out = Vec::new();
    for ty in 0..rows {
        for tx in 0..cols {
            let (cx, cy) = (x0 + tx, y0 + ty);
            let label = overrides
                .iter()
                .find(|(ox, oy, _)| (*ox, *oy) == (cx, cy))
                .map(|(_, _, l)| (*l).to_owned())
                .unwrap_or_else(|| format!("{tag}-{cx}-{cy}"));
            out.push(d(&label));
        }
    }
    out
}

struct Layer<'a> {
    key: &'a str,
    z: u32,
    x: i64,
    y: i64,
    cols: u32,
    rows: u32,
    parts: Vec<Digest>,
}

fn image_revision(revision: &str, layers: Vec<Layer<'_>>) -> RevisionSpec {
    RevisionSpec {
        artifact: "fixture-painting".into(),
        revision: revision.into(),
        modality: Modality::new("image").unwrap(),
        settings: ManifestSettings {
            frame_rate: None,
            frames_per_part: None,
            tile_px: Some(TILE),
        },
        chunks: vec![ChunkSpec::inline(
            "canvas.layers",
            format!("layers {revision}").into_bytes(),
        )],
        units: layers
            .into_iter()
            .map(|l| {
                UnitSpec::fingerprinted(
                    l.key,
                    "layer",
                    0,
                    Locus::Layer {
                        z: l.z,
                        x: l.x,
                        y: l.y,
                        width: l.cols * TILE,
                        height: l.rows * TILE,
                    },
                    fp_of(&l.parts),
                    l.parts,
                )
            })
            .collect(),
    }
}

fn paint(z: u32, x: i64, y: i64, overrides: &[(u32, u32, &str)]) -> Layer<'static> {
    Layer {
        key: "paint",
        z,
        x,
        y,
        cols: 8,
        rows: 6,
        parts: tiles("paint", 0, 0, 8, 6, overrides),
    }
}

fn background() -> Layer<'static> {
    Layer {
        key: "ground",
        z: 0,
        x: 0,
        y: 0,
        cols: 8,
        rows: 6,
        parts: tiles("ground", 0, 0, 8, 6, &[]),
    }
}

fn image_selector(repo: &Repo, m: &ArtifactManifest) -> Selector {
    // A 20x20 face region at (40, 36) inside the paint layer: tiles (2..=3, 2..=3).
    repo.select(
        m,
        SelectRequest::LayerRegion {
            unit: "paint".into(),
            region: Some(PixelRect {
                x: 40,
                y: 36,
                width: 20,
                height: 20,
            }),
            mask: Some(d("face-mask-bitmap")),
        },
    )
}

#[test]
fn image_retouch_outside_mask_is_exact_inside_is_stale() {
    let mut repo = Repo::default();
    let m1 = repo.commit(image_revision(
        "r1",
        vec![background(), paint(1, 0, 0, &[])],
    ));
    let s = image_selector(&repo, &m1);
    let Target::LayerRegion(t) = &s.target else {
        panic!()
    };
    assert_eq!(t.mask, Some(d("face-mask-bitmap")));

    let m2 = repo.commit(image_revision(
        "r2",
        vec![background(), paint(1, 0, 0, &[(7, 5, "retouched-corner")])],
    ));
    let out = repo.resolve(&s, &m1, &m2);
    let rebased = expect_exact(&out);
    let Target::LayerRegion(t) = &rebased.target else {
        panic!()
    };
    assert_ne!(
        t.unit.fingerprint,
        match &s.target {
            Target::LayerRegion(o) => o.unit.fingerprint,
            _ => unreachable!(),
        }
    );

    let m3 = repo.commit(image_revision(
        "r3",
        vec![background(), paint(1, 0, 0, &[(3, 3, "retouched-cheek")])],
    ));
    assert!(matches!(
        expect_stale(&repo.resolve(&s, &m1, &m3)),
        StaleReason::ContentChanged { key, .. } if key == "paint"
    ));
}

#[test]
fn image_layer_translation_and_restack_reanchor() {
    let mut repo = Repo::default();
    let m1 = repo.commit(image_revision(
        "r1",
        vec![background(), paint(1, 0, 0, &[])],
    ));
    let s = image_selector(&repo, &m1);
    let m2 = repo.commit(image_revision(
        "r2",
        vec![background(), paint(3, 25, -8, &[])],
    ));
    let out = repo.resolve(&s, &m1, &m2);
    let (rebased, summary) = expect_reanchored(&out);
    let a = &summary.anchors[0];
    assert_eq!(a.method, ReanchorMethod::SameKey);
    assert_eq!(a.delta, RegionDelta::Pixels { dx: 25, dy: -8 });
    assert!(a.locus.is_some());
    let Target::LayerRegion(t) = &rebased.target else {
        panic!()
    };
    assert_eq!(
        t.region,
        PixelRect {
            x: 40,
            y: 36,
            width: 20,
            height: 20
        }
    );
}

#[test]
fn image_crop_shifts_region_by_whole_tiles() {
    let mut repo = Repo::default();
    let m1 = repo.commit(image_revision(
        "r1",
        vec![background(), paint(1, 0, 0, &[])],
    ));
    let s = image_selector(&repo, &m1);
    // Crop one tile column on the left and one row on top; the layer keeps its key.
    let cropped = Layer {
        key: "paint",
        z: 1,
        x: 16,
        y: 16,
        cols: 7,
        rows: 5,
        parts: tiles("paint", 1, 1, 7, 5, &[]),
    };
    let m2 = repo.commit(image_revision("r2", vec![background(), cropped]));
    let out = repo.resolve(&s, &m1, &m2);
    let (rebased, summary) = expect_reanchored(&out);
    assert_eq!(summary.anchors[0].method, ReanchorMethod::RegionSearch);
    // Same pixels on the canvas: the layer moved +16,+16 while the region moved -16,-16.
    assert_eq!(summary.anchors[0].delta, RegionDelta::None);
    let Target::LayerRegion(t) = &rebased.target else {
        panic!()
    };
    assert_eq!((t.region.x, t.region.y), (24, 20));
}

#[test]
fn image_repeated_texture_is_ambiguous() {
    let mut repo = Repo::default();
    let m1 = repo.commit(image_revision(
        "r1",
        vec![background(), paint(1, 0, 0, &[])],
    ));
    let s = image_selector(&repo, &m1);
    // The selected 2x2 tile block appears twice in an edited layer.
    let block = [(2, 2), (3, 2), (2, 3), (3, 3)];
    let mut overrides: Vec<(u32, u32, String)> = Vec::new();
    for (bx, by) in block {
        overrides.push((bx + 3, by, format!("paint-{bx}-{by}")));
    }
    overrides.push((0, 0, "changed".into()));
    let refs: Vec<(u32, u32, &str)> = overrides
        .iter()
        .map(|(x, y, l)| (*x, *y, l.as_str()))
        .collect();
    let m2 = repo.commit(image_revision(
        "r2",
        vec![background(), paint(1, 0, 0, &refs)],
    ));
    match expect_stale(&repo.resolve(&s, &m1, &m2)) {
        StaleReason::Ambiguous { candidates, .. } => {
            assert_eq!(
                candidates,
                &vec!["paint@40,36".to_owned(), "paint@88,36".to_owned()]
            );
        }
        other => panic!("expected ambiguity, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------------------
// Manifest validation
// ---------------------------------------------------------------------------------------

#[test]
fn manifest_validation_rejects_malformed_revisions() {
    let repo = Repo::default();
    let build = |spec: RevisionSpec| build_manifest(spec, &repo.chunks);

    let mut bad = code_revision("r1", &[("src/a.rs", "fn a() {}\n")]);
    bad.units.push(UnitSpec::text("src/a.rs::a", "fn", 0, 0, 3));
    assert!(build(bad).is_err(), "duplicate unit key");

    let mut bad = code_revision("r1", &[("src/a.rs", "fn a() {}\n")]);
    bad.units[0].locus = Locus::Text {
        start_byte: 0,
        end_byte: 999,
    };
    assert!(build(bad).is_err(), "range outside chunk");

    let mut bad = code_revision("r1", &[("src/a.rs", "fn a() {}\n")]);
    bad.units[0].fingerprint = Some(d("wrong"));
    assert!(build(bad).is_err(), "asserted fingerprint mismatch");

    let mut bad = code_revision("r1", &[("src/a.rs", "fn a() {}\n")]);
    bad.artifact = "has/slash".into();
    assert!(build(bad).is_err(), "artifact id with slash");

    let mut bad = scene_revision("r1", &[("s", frames("s", 4))], FPS24);
    bad.units[0].parts.pop();
    assert!(build(bad).is_err(), "part count must match frame count");

    let mut bad = scene_revision("r1", &[("s", frames("s", 4))], FPS24);
    bad.settings.frame_rate = None;
    assert!(build(bad).is_err(), "scene needs a frame rate");

    let mut bad = image_revision("r1", vec![background()]);
    bad.units[0].parts.pop();
    assert!(build(bad).is_err(), "tile count must match grid");

    let mut bad = mesh_revision("r1", vec![node("child", Some("ghost"), 0, Vec::new())]);
    bad.units[0].fingerprint = Some(d("x"));
    assert!(build(bad).is_err(), "unknown parent");

    let mut bad = base_mesh("r1");
    bad.units[0].fingerprint = None;
    assert!(build(bad).is_err(), "non-textual unit without fingerprint");

    let bad = RevisionSpec {
        artifact: "a".into(),
        revision: "r".into(),
        modality: Modality::new("code").unwrap(),
        settings: ManifestSettings::default(),
        chunks: vec![ChunkSpec::stored("missing.rs", d("not stored"))],
        units: Vec::new(),
    };
    assert!(matches!(build(bad), Err(MembusError::NotFound(_))));
}

#[test]
fn manifest_digest_is_order_independent_and_tamper_evident() {
    let mut repo = Repo::default();
    let spec = code_revision("r1", &[("src/parser.rs", PARSER_V1)]);
    let mut reversed = spec.clone();
    reversed.units.reverse();
    let a = repo.commit(spec);
    let b = repo.commit(reversed);
    assert_eq!(a.digest, b.digest);
    assert_eq!(a, b);

    let mut tampered = a.clone();
    tampered.units[0].key.push('x');
    assert!(membus::anchor::verify_manifest(&tampered).is_err());
}

#[test]
fn wide_search_on_repetitive_multi_mib_unit_is_bounded_and_deadline_enforced() {
    use membus::anchor::resolve_with_deadline;
    use std::time::{Duration, Instant};

    // 2 MiB periodic 'a'*n chunk with a unique 48 KiB needle of 'a'*49151 + 'b'.
    let mut base_body = vec![b'a'; 64 * 1024];
    base_body[49_151] = b'b';
    let needle_start = 0u64;
    let needle_end = 49_152u64;

    let mut target_body = vec![b'a'; 2 * 1024 * 1024];
    let target_pos = 1_500_000usize;
    target_body[target_pos + 49_151] = b'b';

    let mut repo = Repo::default();
    let m1 = repo.commit(RevisionSpec {
        artifact: "kmp-bench".into(),
        revision: "r1".into(),
        modality: Modality::new("text").unwrap(),
        settings: ManifestSettings::default(),
        chunks: vec![ChunkSpec::inline("c", base_body.clone())],
        units: vec![UnitSpec::text("u1", "para", 0, 0, base_body.len() as u64)],
    });
    let sel = repo.select(
        &m1,
        SelectRequest::TextSpan {
            unit: "u1".into(),
            bytes: Some(ByteRange {
                start: needle_start,
                end: needle_end,
            }),
        },
    );
    let m2 = repo.commit(RevisionSpec {
        artifact: "kmp-bench".into(),
        revision: "r2".into(),
        modality: Modality::new("text").unwrap(),
        settings: ManifestSettings::default(),
        chunks: vec![ChunkSpec::inline("c", target_body.clone())],
        units: vec![UnitSpec::text("u2", "para", 0, 0, target_body.len() as u64)],
    });

    // Past deadline returns Busy immediately without scanning.
    let past = Instant::now() - Duration::from_secs(1);
    let busy = resolve_with_deadline(
        &sel,
        &m1,
        &m2,
        &repo.chunks,
        &ResolvePolicy::default(),
        Some(past),
    )
    .unwrap_err();
    assert!(matches!(busy, MembusError::Busy { .. }), "{busy:?}");

    // Linear-time KMP resolves 2 MiB periodic haystack against 48 KiB periodic needle quickly.
    let started = Instant::now();
    let out = resolve_with_deadline(
        &sel,
        &m1,
        &m2,
        &repo.chunks,
        &ResolvePolicy::default(),
        Some(Instant::now() + Duration::from_secs(5)),
    )
    .unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "KMP wide search took too long: {:?}",
        started.elapsed()
    );
    let (rebased, summary) = expect_reanchored(&out);
    assert_eq!(summary.anchors[0].method, ReanchorMethod::RegionSearch);
    assert_eq!(summary.anchors[0].to_key, "u2");
    let Target::TextSpan(t) = &rebased.target else {
        panic!()
    };
    assert_eq!(t.span.start_byte, target_pos as u64);
}

#[test]
fn anchor_locate_base_twin_identity_and_base_unique_wide_search() {
    let make_doc = |rev: &str, paras: &[&str]| -> RevisionSpec {
        let mut body = String::new();
        let mut units = Vec::new();
        for (i, p) in paras.iter().enumerate() {
            if !body.is_empty() {
                body.push_str("\n\n");
            }
            let s = body.len() as u64;
            body.push_str(p);
            let e = body.len() as u64;
            units.push(UnitSpec::text(format!("p{}", i + 1), "para", 0, s, e));
        }
        RevisionSpec {
            artifact: "twin-story".into(),
            revision: rev.into(),
            modality: Modality::new("text").unwrap(),
            settings: ManifestSettings::default(),
            chunks: vec![ChunkSpec::inline("story.txt", body.into_bytes())],
            units,
        }
    };

    let refrain = "The lantern burned steadily across the harbor mist.";
    let mut repo = Repo::default();
    let m1 = repo.commit(make_doc(
        "r1",
        &[
            "Morning arrived quietly.",
            refrain,
            "Noon brought salt wind.",
            refrain,
            "Night settled slowly.",
        ],
    ));

    // 1. manuscript_rewritten_refrain_is_stale_not_twin
    let s_p4 = repo.select(
        &m1,
        SelectRequest::TextSpan {
            unit: "p4".into(),
            bytes: None,
        },
    );
    let m2 = repo.commit(make_doc(
        "r2",
        &[
            "Morning arrived quietly.",
            refrain,
            "Noon brought salt wind.",
            "A completely rewritten fourth passage.",
            "Night settled slowly.",
        ],
    ));
    let out = repo.resolve(&s_p4, &m1, &m2);
    assert!(
        matches!(expect_stale(&out), StaleReason::ContentChanged { .. }),
        "rewritten twin must be Stale(ContentChanged), got {out:?}"
    );

    // 2. manuscript_edit_outside_span_region_searches_own_unit
    let p4_unit = m1.unit("p4").unwrap();
    let Locus::Text { start_byte, .. } = p4_unit.locus else {
        panic!()
    };
    let span_sel = repo.select(
        &m1,
        SelectRequest::TextSpan {
            unit: "p4".into(),
            bytes: Some(ByteRange {
                start: start_byte + 4,
                end: start_byte + 21,
            }),
        },
    );
    let m3 = repo.commit(make_doc(
        "r3",
        &[
            "Morning arrived quietly.",
            refrain,
            "Noon brought salt wind.",
            "Tonight the lantern burned steadily across the quiet cove.",
            "Night settled slowly.",
        ],
    ));
    let out = repo.resolve(&span_sel, &m1, &m3);
    let (_, summary) = expect_reanchored(&out);
    assert_eq!(summary.anchors[0].method, ReanchorMethod::RegionSearch);
    assert_eq!(summary.anchors[0].to_key, "p4");

    // 3. manuscript_deleted_refrain_surviving_twin_never_exact
    let m4 = repo.commit(make_doc(
        "r4",
        &[
            "Prologue one.",
            "Prologue two.",
            "Morning arrived quietly.",
            refrain,
            "Noon brought salt wind.",
            "Night settled slowly.",
        ],
    ));
    let out = repo.resolve(&s_p4, &m1, &m4);
    assert!(
        out.is_stale(),
        "deleted refrain whose twin shifted into key p4 must never resolve Exact, got {out:?}"
    );

    // 4. text_wide_search_refuses_base_duplicated_region
    let shared = "Shared forty-two byte passage right here!!";
    assert!(shared.len() >= 32);
    let dup_m1 = repo.commit(make_doc(
        "dup1",
        &[
            &format!("First prefix. {shared} First suffix."),
            "Middle unrelated paragraph.",
            &format!("Third prefix. {shared} Third suffix."),
        ],
    ));
    let dup_p3 = dup_m1.unit("p3").unwrap();
    let Locus::Text {
        start_byte: p3s, ..
    } = dup_p3.locus
    else {
        panic!()
    };
    let offset_in_p3 = "Third prefix. ".len() as u64;
    let dup_sel = repo.select(
        &dup_m1,
        SelectRequest::TextSpan {
            unit: "p3".into(),
            bytes: Some(ByteRange {
                start: p3s + offset_in_p3,
                end: p3s + offset_in_p3 + shared.len() as u64,
            }),
        },
    );
    let dup_m2 = repo.commit(make_doc(
        "dup2",
        &[
            &format!("First prefix. {shared} First suffix."),
            "Middle unrelated paragraph.",
            "Third paragraph rewritten completely without the phrase.",
        ],
    ));
    let out = repo.resolve(&dup_sel, &dup_m1, &dup_m2);
    assert!(
        matches!(expect_stale(&out), StaleReason::ContentChanged { .. }),
        "wide search must refuse region duplicated in base, got {out:?}"
    );
}
