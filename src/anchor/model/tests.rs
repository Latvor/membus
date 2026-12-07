use super::Modality;

#[test]
fn open_modality_accepts_arbitrary_canonical_identifiers() {
    for raw in [
        "text",
        "timeline",
        "graph",
        "layer",
        "audio",
        "spreadsheet",
        "product-journey",
        "cad_2d",
        "code",
        "scene",
        "mesh",
        "image",
        "manuscript",
    ] {
        let parsed = raw.parse::<Modality>().unwrap();
        let decoded: Modality = serde_json::from_str(&format!("\"{raw}\"")).unwrap();
        assert_eq!(parsed, decoded, "{raw}");
        assert_eq!(decoded.as_str(), raw);
        assert_eq!(
            serde_json::to_string(&decoded).unwrap(),
            format!("\"{raw}\"")
        );
    }
}

#[test]
fn modality_rejects_empty_or_noncanonical_inputs() {
    for raw in [
        "",
        "MODEL",
        " novel",
        "scene ",
        "-leading",
        "_leading",
        "has/slash",
        "has space",
    ] {
        assert!(raw.parse::<Modality>().is_err(), "{raw:?}");
        assert!(serde_json::from_str::<Modality>(&format!("\"{raw}\"")).is_err());
    }
    let overlong = "a".repeat(65);
    assert!(overlong.parse::<Modality>().is_err());
    for json in ["null", "1", "[]", "{}"] {
        assert!(serde_json::from_str::<Modality>(json).is_err(), "{json}");
    }
}
