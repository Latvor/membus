//! `/v2/anchor/*` over HTTP: commit revisions, link a code span, resolve it across edits.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::header::CONTENT_TYPE;
use hyper::{HeaderMap, Method, Request, StatusCode};
use hyper_util::rt::TokioIo;
use membus::anchor::{verify_manifest, ArtifactManifest};
use membus::{
    Endpoint, MembusServer, RocksDbStorage, ServerConfig, ServerHandle, SignalBroker, SignalConfig,
    SignalPublisher, SignalRing, StorageConfig, StorageEngine,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tokio::net::TcpStream;

const NS: &str = "anchor-http";

async fn start(dir: &TempDir) -> (ServerHandle, SocketAddr) {
    let signal_cfg = SignalConfig::default();
    let ring = Arc::new(SignalRing::new(signal_cfg));
    let storage = Arc::new(
        RocksDbStorage::open(
            dir.path(),
            StorageConfig::default(),
            Arc::clone(&ring) as Arc<dyn SignalPublisher>,
        )
        .expect("open storage"),
    );
    let broker = Arc::new(SignalBroker::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        ring,
        signal_cfg,
    ));
    let handle = MembusServer::new(
        storage as Arc<dyn StorageEngine>,
        broker,
        ServerConfig::default(),
    )
    .bind_http("127.0.0.1:0".parse().expect("addr"))
    .await
    .expect("bind http");
    let Endpoint::Http(addr) = *handle.endpoint() else {
        panic!("expected http endpoint");
    };
    (handle, addr)
}

async fn post(addr: SocketAddr, path: &str, body: Value) -> (StatusCode, Value) {
    let (status, _, bytes) = request(addr, Method::POST, path, body.to_string().into()).await;
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn request(
    addr: SocketAddr,
    method: Method,
    path: &str,
    body: Bytes,
) -> (StatusCode, HeaderMap, Bytes) {
    let stream = TcpStream::connect(addr).await.expect("connect");
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .expect("handshake");
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .method(method)
        .uri(path)
        .header("host", addr.to_string())
        .header(CONTENT_TYPE, "application/json")
        .body(Full::new(body).boxed())
        .expect("request");
    let resp = sender.send_request(req).await.expect("send");
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    (status, headers, bytes)
}

const LIB_V1: &str =
    "fn alpha() -> u32 {\n    let base = 40;\n    let bump = 2;\n    base + bump\n}\n";

fn revision(name: &str, src: &str) -> Value {
    let end = src.find("}\n").unwrap() + 1;
    json!({
        "artifact": "http-codebase",
        "revision": name,
        "modality": "code",
        "chunks": [{"label": "src/lib.rs", "data": {"type": "inline", "bytes": STANDARD.encode(src)}}],
        "units": [{
            "key": "src/lib.rs::alpha",
            "kind": "fn",
            "chunk": 0,
            "locus": {"type": "text", "start_byte": src.find("fn alpha").unwrap(), "end_byte": end}
        }]
    })
}

#[tokio::test]
async fn modality_aliases_keep_canonical_manifest_digests() {
    let dir = TempDir::new().unwrap();
    let (handle, addr) = start(&dir).await;
    let text = json!({"type": "text", "start_byte": 0, "end_byte": 4});
    // Digests of the same five fixtures in the original canonical /1 format.
    let cases = [
        (
            "code",
            &[][..],
            json!({}),
            text.clone(),
            "2b677cfdc46a2581e8fbdffc93e7f25fc9009cf7156dc080ff6e435c8f7a0ecc",
        ),
        (
            "scene",
            &["video"],
            json!({"frame_rate": {"num": 24, "den": 1}}),
            json!({"type": "timeline", "start_frame": 0, "end_frame": 1}),
            "6295f4a3f2713efc6ca4ae37d1804ee58cc0fa8d1747196758b15e973bfc7405",
        ),
        (
            "mesh",
            &["model", "model3d", "3d"],
            json!({}),
            json!({"type": "graph", "ordinal": 0}),
            "a31f86c5cbda3adb5ad43a3cb26f84bc6a645de89b829138816af953261170df",
        ),
        (
            "image",
            &["texture"],
            json!({}),
            json!({"type": "layer", "z": 0, "x": 0, "y": 0, "width": 1, "height": 1}),
            "5045e8c7bd61542dfa0e4832a7ecb3d0b43ae3313af02d20e2d21e57bf8266b1",
        ),
        (
            "manuscript",
            &["novel", "passage", "narrative", "writing"],
            json!({}),
            text,
            "b6aa232505cdf752214fc8a4f344bf6ea99b5ce38c0c2603a49a9431ed357dc7",
        ),
    ];

    for (canonical, aliases, settings, locus, digest) in cases {
        let mut unit = json!({"key": "unit", "kind": "unit", "chunk": 0, "locus": locus});
        if unit["locus"]["type"] != "text" {
            unit["fingerprint"] = json!(format!("{:x}", Sha256::digest(b"data")));
        }
        let mut spec = json!({
            "artifact": canonical,
            "revision": "r1",
            "modality": canonical,
            "settings": settings,
            "chunks": [{"label": "part", "data": {"type": "inline", "bytes": STANDARD.encode(b"data")}}],
            "units": [unit],
        });
        let (status, manifest) = post(
            addr,
            "/v2/anchor/revision",
            json!({"namespace": NS, "revision": spec}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{manifest}");
        assert_eq!(manifest["modality"], canonical);
        assert_eq!(manifest["digest"], digest, "{canonical}");

        for &alias in aliases {
            spec["modality"] = json!(alias);
            let (status, actual) = post(
                addr,
                "/v2/anchor/revision",
                json!({"namespace": NS, "revision": spec}),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{alias}: {actual}");
            assert_eq!(actual, manifest, "{alias}");

            let mut aliased_manifest = manifest.clone();
            aliased_manifest["modality"] = json!(alias);
            let decoded: ArtifactManifest = serde_json::from_value(aliased_manifest).unwrap();
            verify_manifest(&decoded).unwrap();
            assert_eq!(serde_json::to_value(decoded).unwrap(), manifest, "{alias}");
        }
    }

    handle.shutdown().await;
}

#[tokio::test]
async fn link_and_resolve_code_span_over_http() {
    let dir = TempDir::new().unwrap();
    let (handle, addr) = start(&dir).await;

    let (status, m1) = post(
        addr,
        "/v2/anchor/revision",
        json!({"namespace": NS, "revision": revision("r1", LIB_V1)}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{m1}");
    assert_eq!(m1["format"], "membus.anchor.manifest/1");
    let chunk = m1["chunks"][0]["digest"].as_str().unwrap().to_owned();
    let native = b"separately pinned native rendition";
    let native_pin = format!("{:x}", Sha256::digest(native));
    let (status, _, stored) = request(
        addr,
        Method::PUT,
        &format!("/v2/blobs/{NS}?ack=Flush"),
        Bytes::from_static(native),
    ).await;
    assert_eq!(status, StatusCode::OK);
    let stored: Value = serde_json::from_slice(&stored).unwrap();
    assert_eq!(stored["sha256_hex"], native_pin);

    let started = Instant::now();
    let (status, manifest) = post(
        addr,
        "/v2/anchor/manifest",
        json!({"namespace": NS, "artifact": "http-codebase", "revision": "r1",
               "expected_digest": m1["digest"]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(manifest, m1);
    let (status, headers, restored) = request(
        addr,
        Method::GET,
        &format!("/v2/blobs/{NS}/{chunk}"),
        Bytes::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["x-membus-cas-read-source"], "hot");
    assert_eq!(format!("{:x}", Sha256::digest(&restored)), chunk);
    assert_eq!(&restored[..], LIB_V1.as_bytes());
    let (status, headers, rendition) = request(
        addr,
        Method::GET,
        &format!("/v2/blobs/{NS}/{native_pin}"),
        Bytes::new(),
    ).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["x-membus-cas-read-source"], "hot");
    assert_eq!(format!("{:x}", Sha256::digest(&rendition)), native_pin);
    assert_eq!(&rendition[..], native);
    eprintln!(
        "verified manifest, selected chunk and native rendition restore: {} us",
        started.elapsed().as_micros()
    );
    let (status, _) = post(
        addr,
        "/v2/anchor/manifest",
        json!({"namespace": NS, "artifact": "http-codebase", "revision": "r1",
               "expected_digest": "0".repeat(64)}),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    let start = LIB_V1.find("    let base").unwrap();
    let end = LIB_V1.find("    base + bump").unwrap();
    let (status, linked) = post(
        addr,
        "/v2/anchor/select",
        json!({
            "namespace": NS, "artifact": "http-codebase", "revision": "r1", "store": true,
            "request": {"selector": "code_ast_span", "node": "src/lib.rs::alpha",
                        "bytes": {"start": start, "end": end}}
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{linked}");
    assert_eq!(linked["stored"], true);
    assert_eq!(linked["selector"]["target"]["selector"], "code_ast_span");
    assert_eq!(linked["selector"]["target"]["span"]["start_line"], 2);
    let id = linked["selector_id"].as_str().unwrap().to_owned();

    let (status, listed) = post(
        addr,
        "/v2/anchor/selectors",
        json!({"namespace": NS, "chunk": chunk}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(listed["selector_ids"], json!([id]));

    // r2 adds a doc comment above the function: reanchored by two lines.
    let v2 = format!("/// Adds the bump.\n/// Always 42.\n{LIB_V1}");
    let (status, _) = post(
        addr,
        "/v2/anchor/revision",
        json!({"namespace": NS, "revision": revision("r2", &v2)}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, out) = post(
        addr,
        "/v2/anchor/resolve",
        json!({"namespace": NS, "selector_id": id, "revision": "r2"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{out}");
    assert_eq!(out["outcome"], "reanchored");
    assert_eq!(out["selector"]["target"]["span"]["start_line"], 4);
    assert_eq!(
        out["shift_summary"]["anchors"][0]["delta"],
        json!({"type": "text", "bytes": 34, "lines": 2})
    );
    assert!(out["selector_id"].is_string());

    // r3 edits the selected lines: stale with a reason and no region.
    let v3 = LIB_V1.replace("let bump = 2;", "let bump = 3;");
    let (status, _) = post(
        addr,
        "/v2/anchor/revision",
        json!({"namespace": NS, "revision": revision("r3", &v3)}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, out) = post(
        addr,
        "/v2/anchor/resolve",
        json!({"namespace": NS, "selector_id": id, "revision": "r3"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(out["outcome"], "stale");
    assert_eq!(out["reason"]["kind"], "content_changed");
    assert!(out.get("selector").is_none());
    assert!(out.get("selector_id").is_none());

    // Strict request contract and typed errors.
    let (status, _) = post(
        addr,
        "/v2/anchor/resolve",
        json!({"namespace": NS, "selector_id": id, "revision": "r3", "typo": 1}),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let (status, err) = post(
        addr,
        "/v2/anchor/resolve",
        json!({"namespace": NS, "selector_id": id, "revision": "r9"}),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{err}");
    let (status, _) = post(
        addr,
        "/v2/anchor/revision",
        json!({"namespace": NS, "revision": revision("r1", &v3)}),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    handle.shutdown().await;
}
