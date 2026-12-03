use super::Modality;

#[test]
fn modality_spellings_share_canonical_serde_and_string_parsing() {
    let cases: [(Modality, &str, &[&str], bool); 5] = [
        (Modality::Code, "code", &[], true),
        (Modality::Scene, "scene", &["video"], false),
        (Modality::Mesh, "mesh", &["model", "model3d", "3d"], false),
        (Modality::Image, "image", &["texture"], false),
        (
            Modality::Manuscript,
            "manuscript",
            &["novel", "passage", "narrative", "writing"],
            true,
        ),
    ];
    for (expected, canonical, aliases, textual) in cases {
        for raw in std::iter::once(canonical).chain(aliases.iter().copied()) {
            let parsed = raw.parse::<Modality>().unwrap();
            let decoded: Modality = serde_json::from_str(&format!("\"{raw}\"")).unwrap();
            assert_eq!(parsed, expected, "{raw}");
            assert_eq!(decoded, expected, "{raw}");
            assert_eq!(decoded.as_str(), canonical);
            assert_eq!(decoded.is_textual(), textual);
            assert_eq!(
                serde_json::to_string(&decoded).unwrap(),
                format!("\"{canonical}\"")
            );
        }
    }
}

#[test]
fn modality_rejects_unknown_or_noncanonical_inputs() {
    for raw in ["", "audio", "MODEL", " novel", "scene "] {
        assert!(raw.parse::<Modality>().is_err(), "{raw:?}");
        assert!(serde_json::from_str::<Modality>(&format!("\"{raw}\"")).is_err());
    }
    for json in ["null", "1", "[]", "{}"] {
        assert!(serde_json::from_str::<Modality>(json).is_err(), "{json}");
    }
}
