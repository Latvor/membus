//! Live A/B cutover qualification: shadow-slot parity and multi-modal fine-selector throughput
//! through `membus-ab-router`.
//!
//! Two residents (slot A `active`, slot B `shadow`) run behind a router. Through the router's
//! data plane the benchmark commits artifact revisions in all five anchor modalities, stores
//! fine selectors and resolves them. It then cuts over to slot B while KV writers and selector
//! readers keep running, resolves every selector on B and writes new artifacts on B. Anchor
//! records are not mirrored by the live tee, so a catch-up clears parity during a pause in
//! writes. It then rolls back to A under live load again and resolves everything once more.
//! It requires:
//!
//! - every resolve outcome after a swap is byte-identical to the one taken before it,
//! - no resolve fails while a swap is in progress, and no acknowledged write is lost,
//! - both slots end with identical KV digests and identical CAS inventories,
//! - read-only anchor calls never mark router parity dirty.
//!
//! Run `cargo test --release --test integration ab_cutover_qualification:: -- --nocapture`
//! to print the throughput report. `MEMBUS_QUAL_ARTIFACTS` sets artifacts per modality
//! (default 6) and `MEMBUS_QUAL_RESOLVE_ROUNDS` the resolve rounds (default 20).
//! `MEMBUS_QUAL_MIN_RESOLVE_OPS` and `MEMBUS_QUAL_MIN_SELECT_OPS` turn the report
//! into a throughput gate.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::{to_bytes, Body};
use axum::extract::Request as AxumRequest;
use axum::response::Response as AxumResponse;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http1::SendRequest;
use hyper::header::{AUTHORIZATION, CONTENT_TYPE};
use hyper::{Method, Request, StatusCode};
use hyper_util::rt::TokioIo;
use membus::anchor::{
    ByteRange, ChunkSpec, Digest, FrameRange, Locus, ManifestSettings, Modality, PartSpan,
    PixelRect, Rational, RevisionSpec, Roi, SelectRequest, UnitSpec,
};
use membus::router::{
    AbRouterServer, RouterConfig, RouterHandle, ShadowQueueConfig, SlotEndpointConfig, SlotId,
};
use membus::{
    AclGrant, AuthConfig, Endpoint, MembusServer, Permission, Principal, RocksDbStorage,
    ServerConfig, ServerHandle, SignalBroker, SignalConfig, SignalPublisher, SignalRing, SlotRole,
    StorageConfig, StorageEngine, TokenBinding,
};
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::net::{TcpListener, TcpStream};

const NS: &str = "artifacts";
const KV_NS: &str = "orders";
const CLIENT: &str = "tok-client";
const ROUTER: &str = "tok-router-control";
const ADMIN: &str = "adm-qualification";

// ---------------------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------------------

struct Slot {
    _dir: TempDir,
    storage: Arc<RocksDbStorage>,
    addr: SocketAddr,
    handle: ServerHandle,
}

impl Slot {
    async fn start(node_id: &str, role: SlotRole) -> Self {
        let dir = TempDir::new().expect("tempdir");
        let signal_cfg = SignalConfig::default();
        let ring = Arc::new(SignalRing::new(signal_cfg));
        let storage = Arc::new(
            RocksDbStorage::open(
                dir.path(),
                StorageConfig {
                    bg_sync_interval: None,
                    ..StorageConfig::default()
                },
                Arc::clone(&ring) as Arc<dyn SignalPublisher>,
            )
            .expect("open rocksdb"),
        );
        let broker = Arc::new(SignalBroker::new(
            Arc::clone(&storage) as Arc<dyn StorageEngine>,
            ring,
            signal_cfg,
        ));
        let cfg = ServerConfig {
            initial_slot_role: role,
            node_id: Some(node_id.to_owned()),
            ..ServerConfig::default()
        };
        let handle = MembusServer::new(Arc::clone(&storage) as Arc<dyn StorageEngine>, broker, cfg)
            .with_auth(auth())
            .bind_http("127.0.0.1:0".parse().expect("addr"))
            .await
            .expect("bind http");
        let Endpoint::Http(addr) = *handle.endpoint() else {
            panic!("expected http endpoint");
        };
        Self {
            _dir: dir,
            storage,
            addr,
            handle,
        }
    }

    async fn shutdown(self) {
        self.handle.shutdown().await;
    }
}

fn auth() -> AuthConfig {
    let grant = |permissions| AclGrant {
        namespace_pattern: "*".to_owned(),
        key_prefix: Vec::new(),
        permissions,
    };
    AuthConfig::enforced(vec![
        TokenBinding {
            token: CLIENT.to_owned(),
            principal: Principal {
                id: "client".to_owned(),
                grants: vec![grant(vec![Permission::Read, Permission::Write])],
            },
        },
        TokenBinding {
            token: ROUTER.to_owned(),
            principal: Principal {
                id: "ab-router-control".to_owned(),
                grants: vec![grant(vec![Permission::Admin])],
            },
        },
    ])
}

async fn start_router(
    slot_a: SocketAddr,
    slot_b: SocketAddr,
    shadow: ShadowQueueConfig,
) -> RouterHandle {
    start_router_with(slot_a, slot_b, shadow, false).await
}

async fn start_router_with(
    slot_a: SocketAddr,
    slot_b: SocketAddr,
    shadow: ShadowQueueConfig,
    accept_unverified_cas: bool,
) -> RouterHandle {
    let mut cfg = RouterConfig {
        data_listen: "127.0.0.1:0".parse().expect("addr"),
        admin_listen: "127.0.0.1:0".parse().expect("addr"),
        slot_a: SlotEndpointConfig::new(format!("http://{slot_a}")),
        slot_b: SlotEndpointConfig::new(format!("http://{slot_b}")),
        initial_primary: SlotId::SlotA,
        shadow_enabled: true,
        admin_inline_token: Some(ADMIN.to_owned()),
        shadow,
        accept_unverified_cas,
        ..RouterConfig::default()
    };
    cfg.slot_a.inline_token = Some(ROUTER.to_owned());
    cfg.slot_b.inline_token = Some(ROUTER.to_owned());
    AbRouterServer::start(cfg).await.expect("start router")
}

/// Keep-alive HTTP/1.1 client bound to one address and bearer token.
struct Client {
    addr: SocketAddr,
    token: &'static str,
    sender: Option<SendRequest<Full<Bytes>>>,
}

impl Client {
    fn new(addr: SocketAddr, token: &'static str) -> Self {
        Self {
            addr,
            token,
            sender: None,
        }
    }

    async fn send_once(
        &mut self,
        method: &Method,
        path: &str,
        headers: &[(&str, &str)],
        body: &Bytes,
        content_type: &str,
    ) -> Result<(StatusCode, Bytes), String> {
        if self.sender.as_ref().is_none_or(|s| s.is_closed()) {
            let stream = TcpStream::connect(self.addr)
                .await
                .map_err(|e| e.to_string())?;
            let _ = stream.set_nodelay(true);
            let (sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
                .await
                .map_err(|e| e.to_string())?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            self.sender = Some(sender);
        }
        let result = async {
            let sender = self.sender.as_mut().ok_or("no connection")?;
            sender.ready().await.map_err(|e| e.to_string())?;
            let mut builder = Request::builder()
                .method(method.clone())
                .uri(path)
                .header("host", self.addr.to_string())
                .header(AUTHORIZATION, format!("Bearer {}", self.token))
                .header(CONTENT_TYPE, content_type);
            for (k, v) in headers {
                builder = builder.header(*k, *v);
            }
            let req = builder
                .body(Full::new(body.clone()))
                .map_err(|e| e.to_string())?;
            let resp = sender.send_request(req).await.map_err(|e| e.to_string())?;
            let status = resp.status();
            let bytes = resp
                .into_body()
                .collect()
                .await
                .map_err(|e| e.to_string())?
                .to_bytes();
            Ok::<_, String>((status, bytes))
        }
        .await;
        if result.is_err() {
            self.sender = None;
        }
        result
    }

    /// Send a request, retrying once on a fresh connection after a transport error. Every
    /// request in this file is idempotent (content-addressed or idempotency-keyed).
    async fn send(
        &mut self,
        method: Method,
        path: &str,
        headers: &[(&str, &str)],
        body: Bytes,
        content_type: &str,
    ) -> Result<(StatusCode, Bytes), String> {
        match self
            .send_once(&method, path, headers, &body, content_type)
            .await
        {
            Ok(r) => Ok(r),
            Err(_) => {
                self.send_once(&method, path, headers, &body, content_type)
                    .await
            }
        }
    }

    async fn try_json(
        &mut self,
        method: Method,
        path: &str,
        headers: &[(&str, &str)],
        body: Option<&Value>,
    ) -> Result<(StatusCode, Value), String> {
        let bytes = body.map_or_else(Bytes::new, |v| Bytes::from(v.to_string()));
        let (status, raw) = self
            .send(method, path, headers, bytes, "application/json")
            .await?;
        let parsed = if raw.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&raw)
                .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&raw).into_owned()))
        };
        Ok((status, parsed))
    }

    async fn json(
        &mut self,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> (StatusCode, Value) {
        self.try_json(method, path, &[], body)
            .await
            .unwrap_or_else(|e| panic!("{path}: transport error {e}"))
    }

    async fn post_ok(&mut self, path: &str, body: &Value) -> Value {
        let (status, out) = self.json(Method::POST, path, Some(body)).await;
        assert_eq!(status, StatusCode::OK, "{path} failed: {out}");
        out
    }
}

async fn admin(
    router: &RouterHandle,
    method: Method,
    path: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    Client::new(router.admin_addr(), ADMIN)
        .json(method, path, body.as_ref())
        .await
}

async fn status(router: &RouterHandle) -> Value {
    let (st, s) = admin(router, Method::GET, "/admin/status", None).await;
    assert_eq!(st, StatusCode::OK, "{s}");
    s
}

async fn wait_status(router: &RouterHandle, what: &str, pred: impl Fn(&Value) -> bool) -> Value {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let s = status(router).await;
        if pred(&s) {
            return s;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {what}: {s}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn env_usize(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .filter(|v| *v > 0)
        .unwrap_or(default)
}

fn env_f64(name: &str) -> Option<f64> {
    std::env::var(name).ok().and_then(|v| v.parse().ok())
}

// ---------------------------------------------------------------------------------------
// Five modality fixtures. Each case commits r1 and r2 and selects a region of r1 that
// re-anchors on r2 (shifted lines, an inserted paragraph, an inserted shot, a reparented node,
// a moved layer).
// ---------------------------------------------------------------------------------------

struct Case {
    modality: &'static str,
    artifact: String,
    r1: RevisionSpec,
    r2: RevisionSpec,
    select: SelectRequest,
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

fn spec(
    artifact: &str,
    revision: &str,
    modality: Modality,
    settings: ManifestSettings,
    chunks: Vec<ChunkSpec>,
    units: Vec<UnitSpec>,
) -> RevisionSpec {
    RevisionSpec {
        artifact: artifact.to_owned(),
        revision: revision.to_owned(),
        modality,
        settings,
        chunks,
        units,
    }
}

fn code_case(artifact: String, i: usize) -> Case {
    let v1 = format!(
        "fn alpha() -> u32 {{\n    let base = {};\n    let bump = 2;\n    base + bump\n}}\n",
        40 + i
    );
    let v2 = format!("/// Adds the bump.\n/// Revision two of {artifact}.\n{v1}");
    let rev = |name: &str, src: &str| {
        let start = src.find("fn alpha").expect("fn") as u64;
        let end = src.find("}\n").expect("end") as u64 + 1;
        spec(
            &artifact,
            name,
            Modality::new("code").expect("modality"),
            ManifestSettings::default(),
            vec![ChunkSpec::inline("src/lib.rs", src.as_bytes().to_vec())],
            vec![UnitSpec::text("src/lib.rs::alpha", "fn", 0, start, end)],
        )
    };
    let select = SelectRequest::TextSpan {
        unit: "src/lib.rs::alpha".into(),
        bytes: Some(ByteRange {
            start: v1.find("    let base").expect("base") as u64,
            end: v1.find("    base + bump").expect("sum") as u64,
        }),
    };
    Case {
        modality: "code",
        r1: rev("r1", &v1),
        r2: rev("r2", &v2),
        artifact,
        select,
    }
}

fn manuscript_case(artifact: String, i: usize) -> Case {
    let quote = "because the count kept coming out wrong";
    let v1 = format!(
        "The harbor woke before the town did on day {i}.\n\nMira counted the boats twice, then a third time, {quote}.\n\nNobody answered the bell.\n"
    );
    let v2 = v1.replace("\n\nMira", "\n\nGulls argued over the nets.\n\nMira");
    let rev = |name: &str, text: &str| {
        let mut units = Vec::new();
        let mut offset = 0usize;
        for (pi, para) in text.split("\n\n").enumerate() {
            let trimmed = para.trim_end_matches('\n');
            if !trimmed.is_empty() {
                units.push(UnitSpec::text(
                    format!("chapter-01/p{}", pi + 1),
                    "passage",
                    0,
                    offset as u64,
                    (offset + trimmed.len()) as u64,
                ));
            }
            offset += para.len() + 2;
        }
        spec(
            &artifact,
            name,
            Modality::new("manuscript").expect("modality"),
            ManifestSettings::default(),
            vec![ChunkSpec::inline("chapter-01", text.as_bytes().to_vec())],
            units,
        )
    };
    let start = v1.find(quote).expect("quote") as u64;
    let select = SelectRequest::TextSpan {
        unit: "chapter-01/p2".into(),
        bytes: Some(ByteRange {
            start,
            end: start + quote.len() as u64,
        }),
    };
    Case {
        modality: "manuscript",
        r1: rev("r1", &v1),
        r2: rev("r2", &v2),
        artifact,
        select,
    }
}

fn scene_case(artifact: String, _i: usize) -> Case {
    let frames = |tag: &str, n: usize| -> Vec<Digest> {
        (0..n)
            .map(|f| d(&format!("{artifact}-{tag}-frame-{f}")))
            .collect()
    };
    let rev = |name: &str, shots: &[(&str, Vec<Digest>)]| {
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
        spec(
            &artifact,
            name,
            Modality::new("scene").expect("modality"),
            ManifestSettings {
                frame_rate: Some(Rational { num: 24, den: 1 }),
                frames_per_part: None,
                tile_px: None,
            },
            vec![ChunkSpec::inline(
                "reel-1",
                format!("reel bytes of {artifact} at {name}").into_bytes(),
            )],
            units,
        )
    };
    let r1 = rev(
        "r1",
        &[
            ("opening", frames("opening", 48)),
            ("harbor", frames("harbor", 48)),
        ],
    );
    let r2 = rev(
        "r2",
        &[
            ("opening", frames("opening", 48)),
            ("insert", frames("insert", 24)),
            ("harbor", frames("harbor", 48)),
        ],
    );
    Case {
        modality: "scene",
        r1,
        r2,
        select: SelectRequest::TimelineRoi {
            unit: "harbor".into(),
            frames: Some(FrameRange { start: 60, end: 72 }),
            roi: Some(Roi {
                x_ppm: 0,
                y_ppm: 0,
                w_ppm: 500_000,
                h_ppm: 500_000,
            }),
        },
        artifact,
    }
}

fn mesh_case(artifact: String, _i: usize) -> Case {
    let prims = |tag: &str, n: usize| -> Vec<Digest> {
        (0..n)
            .map(|p| d(&format!("{artifact}-{tag}-prim-{p}")))
            .collect()
    };
    let node = |key: &str, parent: Option<&str>, ordinal: u32, parts: Vec<Digest>| {
        UnitSpec::fingerprinted(
            key,
            "node",
            0,
            Locus::Graph {
                parent: parent.map(str::to_owned),
                ordinal,
            },
            fp_of(&parts),
            parts,
        )
    };
    let camera = UnitSpec::fingerprinted(
        "cam/bow",
        "camera",
        0,
        Locus::Graph {
            parent: Some("root".into()),
            ordinal: 0,
        },
        d(&format!("{artifact}-bow-pose")),
        Vec::new(),
    );
    let rev = |name: &str, units: Vec<UnitSpec>| {
        spec(
            &artifact,
            name,
            Modality::new("mesh").expect("modality"),
            ManifestSettings::default(),
            vec![ChunkSpec::inline(
                "model.bin",
                format!("model bytes of {artifact} at {name}").into_bytes(),
            )],
            units,
        )
    };
    let r1 = rev(
        "r1",
        vec![
            node("root", None, 0, Vec::new()),
            node("root/hull", Some("root"), 0, prims("hull", 6)),
            node("root/mast", Some("root"), 1, prims("mast", 3)),
            camera.clone(),
        ],
    );
    let r2 = rev(
        "r2",
        vec![
            node("root", None, 0, Vec::new()),
            node("root/rig", Some("root"), 0, Vec::new()),
            node("root/hull", Some("root/rig"), 0, prims("hull", 6)),
            node("root/mast", Some("root"), 1, prims("mast", 3)),
            camera,
        ],
    );
    Case {
        modality: "mesh",
        r1,
        r2,
        select: SelectRequest::GraphNode {
            unit: "root/hull".into(),
            parts: Some(PartSpan { start: 2, end: 4 }),
            reference: Some("cam/bow".into()),
        },
        artifact,
    }
}

fn image_case(artifact: String, _i: usize) -> Case {
    const TILE: u32 = 16;
    let tiles = |tag: &str| -> Vec<Digest> {
        let mut out = Vec::new();
        for y in 0..6 {
            for x in 0..8 {
                out.push(d(&format!("{artifact}-{tag}-{x}-{y}")));
            }
        }
        out
    };
    let layer = |key: &str, z: u32, x: i64, y: i64| {
        let parts = tiles(key);
        UnitSpec::fingerprinted(
            key,
            "layer",
            0,
            Locus::Layer {
                z,
                x,
                y,
                width: 8 * TILE,
                height: 6 * TILE,
            },
            fp_of(&parts),
            parts,
        )
    };
    let rev = |name: &str, units: Vec<UnitSpec>| {
        spec(
            &artifact,
            name,
            Modality::new("image").expect("modality"),
            ManifestSettings {
                frame_rate: None,
                frames_per_part: None,
                tile_px: Some(TILE),
            },
            vec![ChunkSpec::inline(
                "canvas.layers",
                format!("layer bytes of {artifact} at {name}").into_bytes(),
            )],
            units,
        )
    };
    let r1 = rev(
        "r1",
        vec![layer("ground", 0, 0, 0), layer("paint", 1, 0, 0)],
    );
    let r2 = rev(
        "r2",
        vec![layer("ground", 0, 0, 0), layer("paint", 3, 25, -8)],
    );
    Case {
        modality: "image",
        r1,
        r2,
        select: SelectRequest::LayerRegion {
            unit: "paint".into(),
            region: Some(PixelRect {
                x: 40,
                y: 36,
                width: 20,
                height: 20,
            }),
            mask: Some(d("face-mask-bitmap")),
        },
        artifact,
    }
}

fn cases(prefix: &str, per_modality: usize) -> Vec<Case> {
    let builders: [fn(String, usize) -> Case; 5] = [
        code_case,
        manuscript_case,
        scene_case,
        mesh_case,
        image_case,
    ];
    let mut out = Vec::new();
    for i in 0..per_modality {
        for (m, build) in builders.iter().enumerate() {
            out.push(build(format!("{prefix}-m{m}-a{i}"), i));
        }
    }
    out
}

// ---------------------------------------------------------------------------------------
// Measurements
// ---------------------------------------------------------------------------------------

#[derive(Default)]
struct Lat(Vec<Duration>);

impl Lat {
    fn ms(&self, q: f64) -> f64 {
        if self.0.is_empty() {
            return 0.0;
        }
        let mut v = self.0.clone();
        v.sort();
        let idx = ((v.len() as f64 - 1.0) * q).round() as usize;
        v[idx].as_secs_f64() * 1e3
    }

    fn report(&self, wall: Duration) -> Value {
        let n = self.0.len();
        json!({
            "ops": n,
            "ops_per_s": round(n as f64 / wall.as_secs_f64().max(1e-9)),
            "p50_ms": round(self.ms(0.5)),
            "p95_ms": round(self.ms(0.95)),
            "max_ms": round(self.ms(1.0)),
        })
    }
}

fn round(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

/// One stored selector and the outcome it must keep resolving to.
#[derive(Clone)]
struct Stored {
    modality: &'static str,
    selector_id: String,
    outcome: Value,
}

async fn commit_cases(client: &mut Client, cases: &[Case]) -> (Lat, Duration) {
    let mut lat = Lat::default();
    let t0 = Instant::now();
    for case in cases {
        for rev in [&case.r1, &case.r2] {
            let t = Instant::now();
            client
                .post_ok(
                    "/v2/anchor/revision",
                    &json!({"namespace": NS, "revision": serde_json::to_value(rev).unwrap()}),
                )
                .await;
            lat.0.push(t.elapsed());
        }
    }
    (lat, t0.elapsed())
}

async fn store_selectors(
    client: &mut Client,
    cases: &[Case],
) -> (Vec<(String, &'static str)>, Lat, Duration) {
    let mut lat = Lat::default();
    let mut ids = Vec::new();
    let t0 = Instant::now();
    for case in cases {
        let t = Instant::now();
        let out = client
            .post_ok(
                "/v2/anchor/select",
                &json!({
                    "namespace": NS, "artifact": case.artifact, "revision": "r1", "store": true,
                    "request": serde_json::to_value(&case.select).unwrap(),
                }),
            )
            .await;
        lat.0.push(t.elapsed());
        assert_eq!(out["stored"], true);
        ids.push((
            out["selector_id"].as_str().expect("id").to_owned(),
            case.modality,
        ));
    }
    (ids, lat, t0.elapsed())
}

fn resolve_body(selector_id: &str) -> Value {
    json!({"namespace": NS, "selector_id": selector_id, "revision": "r2"})
}

/// Resolve every selector once and record the outcome each must keep.
async fn baseline(client: &mut Client, ids: &[(String, &'static str)]) -> Vec<Stored> {
    let mut out = Vec::new();
    for (id, modality) in ids {
        let outcome = client
            .post_ok("/v2/anchor/resolve", &resolve_body(id))
            .await;
        assert_eq!(
            outcome["outcome"], "reanchored",
            "{modality} selector {id} must re-anchor on r2: {outcome}"
        );
        out.push(Stored {
            modality,
            selector_id: id.clone(),
            outcome,
        });
    }
    out
}

/// Resolve every stored selector against `addr` and require the recorded outcome.
async fn assert_outcomes(addr: SocketAddr, stored: &[Stored], label: &str) {
    let mut client = Client::new(addr, CLIENT);
    for s in stored {
        let got = client
            .post_ok("/v2/anchor/resolve", &resolve_body(&s.selector_id))
            .await;
        assert_eq!(
            got, s.outcome,
            "{label}: {} selector {} resolved differently",
            s.modality, s.selector_id
        );
    }
}

/// Resolve all selectors `rounds` times from `workers` concurrent connections.
async fn resolve_throughput(
    addr: SocketAddr,
    stored: &Arc<Vec<Stored>>,
    workers: usize,
    rounds: usize,
) -> (Lat, Duration) {
    let t0 = Instant::now();
    let mut tasks = Vec::new();
    for w in 0..workers {
        let stored = Arc::clone(stored);
        tasks.push(tokio::spawn(async move {
            let mut client = Client::new(addr, CLIENT);
            let mut lat = Vec::new();
            for _ in 0..rounds {
                for s in stored.iter().skip(w).step_by(workers) {
                    let t = Instant::now();
                    let got = client
                        .post_ok("/v2/anchor/resolve", &resolve_body(&s.selector_id))
                        .await;
                    lat.push(t.elapsed());
                    assert_eq!(got, s.outcome, "{} selector drifted", s.modality);
                }
            }
            lat
        }));
    }
    let mut lat = Lat::default();
    for t in tasks {
        lat.0.extend(t.await.expect("resolve worker"));
    }
    (lat, t0.elapsed())
}

/// Ephemeral (unstored) selections over r1, concurrently.
async fn select_throughput(
    addr: SocketAddr,
    cases: &Arc<Vec<Case>>,
    workers: usize,
    rounds: usize,
) -> (Lat, Duration) {
    let t0 = Instant::now();
    let mut tasks = Vec::new();
    for w in 0..workers {
        let cases = Arc::clone(cases);
        tasks.push(tokio::spawn(async move {
            let mut client = Client::new(addr, CLIENT);
            let mut lat = Vec::new();
            for _ in 0..rounds {
                for case in cases.iter().skip(w).step_by(workers) {
                    let t = Instant::now();
                    let out = client
                        .post_ok(
                            "/v2/anchor/select",
                            &json!({
                                "namespace": NS, "artifact": case.artifact, "revision": "r1",
                                "request": serde_json::to_value(&case.select).unwrap(),
                            }),
                        )
                        .await;
                    lat.push(t.elapsed());
                    assert_eq!(out["stored"], false);
                }
            }
            lat
        }));
    }
    let mut lat = Lat::default();
    for t in tasks {
        lat.0.extend(t.await.expect("select worker"));
    }
    (lat, t0.elapsed())
}

/// Load kept running across a swap: KV writers and selector readers through the router.
struct Load {
    stop: Arc<AtomicBool>,
    acked: Arc<tokio::sync::Mutex<Vec<String>>>,
    resolves_ok: Arc<AtomicU64>,
    resolve_failures: Arc<AtomicU64>,
    write_retries: Arc<AtomicU64>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

/// What one [`Load`] run observed.
#[derive(Default)]
struct LoadResult {
    /// Keys whose write was acknowledged; the value of key `k` is `v-k`.
    acked: Vec<String>,
    resolves_ok: u64,
    resolve_failures: u64,
    write_retries: u64,
}

impl LoadResult {
    fn add(&mut self, other: LoadResult) {
        self.acked.extend(other.acked);
        self.resolves_ok += other.resolves_ok;
        self.resolve_failures += other.resolve_failures;
        self.write_retries += other.write_retries;
    }
}

impl Load {
    fn start(
        data: SocketAddr,
        phase: &'static str,
        stored: Arc<Vec<Stored>>,
        writers: usize,
        readers: usize,
    ) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let next = Arc::new(AtomicU64::new(0));
        let acked = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let resolves_ok = Arc::new(AtomicU64::new(0));
        let resolve_failures = Arc::new(AtomicU64::new(0));
        let write_retries = Arc::new(AtomicU64::new(0));
        let mut tasks = Vec::new();
        for _ in 0..writers {
            let (stop, next, acked, retries) = (
                Arc::clone(&stop),
                Arc::clone(&next),
                Arc::clone(&acked),
                Arc::clone(&write_retries),
            );
            tasks.push(tokio::spawn(async move {
                let mut client = Client::new(data, CLIENT);
                while !stop.load(Ordering::Relaxed) {
                    let id = format!("{phase}-{}", next.fetch_add(1, Ordering::Relaxed) + 1);
                    let idem = format!("qual-{id}");
                    let body = json!({"value_utf8": format!("v-{id}")});
                    let path = format!("/v2/kv/{KV_NS}/{id}");
                    // A fenced primary answers 409 role_fenced for the length of a swap;
                    // the idempotency key makes the retry safe.
                    for attempt in 0..2000 {
                        let res = client
                            .try_json(
                                Method::PUT,
                                &path,
                                &[("X-Membus-Idempotency-Key", idem.as_str())],
                                Some(&body),
                            )
                            .await;
                        if matches!(res, Ok((StatusCode::OK, _))) {
                            acked.lock().await.push(id);
                            break;
                        }
                        if attempt > 0 {
                            retries.fetch_add(1, Ordering::Relaxed);
                        }
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
            }));
        }
        for r in 0..readers {
            let (stop, stored, ok, failures) = (
                Arc::clone(&stop),
                Arc::clone(&stored),
                Arc::clone(&resolves_ok),
                Arc::clone(&resolve_failures),
            );
            tasks.push(tokio::spawn(async move {
                let mut client = Client::new(data, CLIENT);
                let mut i = r;
                while !stop.load(Ordering::Relaxed) {
                    let s = &stored[i % stored.len()];
                    i += 1;
                    match client
                        .try_json(
                            Method::POST,
                            "/v2/anchor/resolve",
                            &[],
                            Some(&resolve_body(&s.selector_id)),
                        )
                        .await
                    {
                        Ok((StatusCode::OK, got)) if got == s.outcome => {
                            ok.fetch_add(1, Ordering::Relaxed);
                        }
                        other => {
                            eprintln!("resolve during swap failed: {other:?}");
                            failures.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
            }));
        }
        Self {
            stop,
            acked,
            resolves_ok,
            resolve_failures,
            write_retries,
            tasks,
        }
    }

    async fn stop(self) -> LoadResult {
        self.stop.store(true, Ordering::Relaxed);
        for t in self.tasks {
            t.await.expect("load task");
        }
        let acked = self.acked.lock().await.clone();
        LoadResult {
            acked,
            resolves_ok: self.resolves_ok.load(Ordering::Relaxed),
            resolve_failures: self.resolve_failures.load(Ordering::Relaxed),
            write_retries: self.write_retries.load(Ordering::Relaxed),
        }
    }
}

async fn catchup(router: &RouterHandle) -> (Value, Duration) {
    let t = Instant::now();
    let (st, report) = admin(
        router,
        Method::POST,
        "/admin/catchup",
        Some(json!({"namespaces": [NS, KV_NS], "mode": "full"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "catchup failed: {report}");
    (report, t.elapsed())
}

async fn parity(router: &RouterHandle) -> (Value, Duration) {
    let t = Instant::now();
    let (st, report) = admin(
        router,
        Method::POST,
        "/admin/parity",
        Some(json!({"namespaces": [NS, KV_NS], "mode": "full"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "parity failed: {report}");
    (report, t.elapsed())
}

fn assert_full_parity(report: &Value) {
    assert_eq!(report["match"], true, "parity mismatch: {report}");
    for ns in report["namespaces"].as_array().expect("namespaces") {
        let cas = &ns["cas"];
        assert_eq!(cas["status"], "verified", "{}: {cas}", ns["namespace"]);
        assert_eq!(cas["missing_on_shadow"], 0, "{}: {cas}", ns["namespace"]);
        assert_eq!(
            cas["primary_count"], cas["shadow_count"],
            "{}: {cas}",
            ns["namespace"]
        );
        assert_eq!(
            ns["slot_a"]["xor_digest_hex"],
            ns["slot_b"]["xor_digest_hex"]
        );
    }
}

async fn swap(router: &RouterHandle, path: &str) -> (Value, Duration) {
    let t = Instant::now();
    let (st, out) = admin(
        router,
        Method::POST,
        path,
        Some(json!({"namespaces": [NS, KV_NS], "mode": "full"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{path} failed: {out}");
    (out, t.elapsed())
}

// ---------------------------------------------------------------------------------------
// Qualification run
// ---------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn live_cutover_and_rollback_keep_parity_and_fine_selectors() {
    let per_modality = env_usize("MEMBUS_QUAL_ARTIFACTS", 6);
    let rounds = env_usize("MEMBUS_QUAL_RESOLVE_ROUNDS", 20);
    let workers = 8;

    let slot_a = Slot::start("slot-a", SlotRole::Active).await;
    let slot_b = Slot::start("slot-b", SlotRole::Shadow).await;
    let router = start_router(slot_a.addr, slot_b.addr, ShadowQueueConfig::default()).await;
    let data = router.data_addr();
    let mut client = Client::new(data, CLIENT);

    // 1. Seed through the router: revisions in five modalities, then stored selectors.
    let seed = cases("pre", per_modality);
    let (commit_lat, commit_wall) = commit_cases(&mut client, &seed).await;
    let (ids, store_lat, store_wall) = store_selectors(&mut client, &seed).await;

    // Anchor writes store records the tee cannot rebuild, so they mark parity dirty until a
    // catch-up replays them from `CF_LOG`. Their chunks are already copied by digest.
    let (pre_catchup, pre_catchup_wall) = catchup(&router).await;
    assert_eq!(pre_catchup["parity_verified"], true, "{pre_catchup}");
    assert_eq!(pre_catchup["parity_dirty"], false, "{pre_catchup}");
    assert_eq!(
        pre_catchup["cas_sync"]["copied_blobs"], 0,
        "the live tee should already have copied every chunk: {pre_catchup}"
    );

    // 2. Read-only anchor calls through the router must keep parity clean.
    let stored = Arc::new(baseline(&mut client, &ids).await);
    let seed = Arc::new(seed);
    let (resolve_lat, resolve_wall) = resolve_throughput(data, &stored, workers, rounds).await;
    let (select_lat, select_wall) = select_throughput(data, &seed, workers, rounds).await;
    client
        .post_ok(
            "/v2/anchor/manifest",
            &json!({"namespace": NS, "artifact": seed[0].artifact, "revision": "r1"}),
        )
        .await;
    client
        .post_ok(
            "/v2/anchor/selectors",
            &json!({"namespace": NS, "artifact": seed[0].artifact}),
        )
        .await;
    let s = status(&router).await;
    assert_eq!(
        s["parity_dirty"], false,
        "read-only anchor calls dirtied parity: {s}"
    );
    assert_eq!(s["cas_dirty"], false, "{s}");

    let (pre_parity, parity_wall) = parity(&router).await;
    assert_full_parity(&pre_parity);

    // 3. Cut over to slot B under live KV writes and selector reads.
    let mut observed = LoadResult::default();
    let load = Load::start(data, "cutover", Arc::clone(&stored), 4, 4);
    tokio::time::sleep(Duration::from_millis(300)).await;
    let (cut, cutover_wall) = swap(&router, "/admin/cutover").await;
    assert_eq!(cut["new_primary"], "slot-b", "{cut}");
    assert_eq!(cut["parity_verified"], true, "{cut}");
    tokio::time::sleep(Duration::from_millis(300)).await;

    // Slot B serves every pre-cutover selector with the same outcome, directly and routed.
    assert_outcomes(slot_b.addr, &stored, "slot B after cutover").await;
    assert_outcomes(data, &stored, "router after cutover").await;

    // 4. New artifacts written on B are reverse-shadowed to A. Their records leave parity dirty
    // until a catch-up, and a catch-up verifies only while no write is in flight: pause the
    // writers for it. Chunks travel with the live tee, so the catch-up copies none.
    let post = cases("post", per_modality.min(2));
    commit_cases(&mut client, &post).await;
    let (post_ids, _, _) = store_selectors(&mut client, &post).await;
    let post_stored = baseline(&mut client, &post_ids).await;
    observed.add(load.stop().await);
    let (reverse_catchup, _) = catchup(&router).await;
    assert_eq!(
        reverse_catchup["parity_verified"], true,
        "{reverse_catchup}"
    );
    assert_eq!(reverse_catchup["parity_dirty"], false, "{reverse_catchup}");
    assert_eq!(
        reverse_catchup["cas_sync"]["copied_blobs"], 0,
        "{reverse_catchup}"
    );

    // 5. Roll back to slot A under live load again.
    let mut all_stored: Vec<Stored> = stored.iter().cloned().collect();
    all_stored.extend(post_stored.iter().cloned());
    let load = Load::start(data, "rollback", Arc::new(all_stored), 4, 4);
    tokio::time::sleep(Duration::from_millis(300)).await;
    let (rb, rollback_wall) = swap(&router, "/admin/rollback").await;
    assert_eq!(rb["new_primary"], "slot-a", "{rb}");
    tokio::time::sleep(Duration::from_millis(300)).await;
    observed.add(load.stop().await);
    let LoadResult {
        acked,
        resolves_ok,
        resolve_failures,
        write_retries,
    } = observed;

    assert_outcomes(slot_a.addr, &stored, "slot A after rollback").await;
    assert_outcomes(
        slot_a.addr,
        &post_stored,
        "slot A after rollback (written on B)",
    )
    .await;
    assert_outcomes(slot_b.addr, &post_stored, "slot B (written on B)").await;

    // 6. Both slots converge: KV digests, CAS inventories and every acknowledged write.
    wait_status(&router, "an empty, clean shadow queue", |s| {
        s["shadow_queue_depth"] == 0 && s["parity_dirty"] == false && s["cas_dirty"] == false
    })
    .await;
    let (final_parity, _) = parity(&router).await;
    assert_full_parity(&final_parity);
    assert_eq!(
        resolve_failures, 0,
        "resolves failed during cutover or rollback"
    );
    assert!(resolves_ok > 0, "no selector was resolved during the swaps");
    assert!(
        acked.len() >= 20,
        "expected >= 20 acknowledged writes, got {}",
        acked.len()
    );
    for key in &acked {
        let want = format!("v-{key}");
        for (label, slot) in [("A", &slot_a), ("B", &slot_b)] {
            let rec = slot
                .storage
                .get(KV_NS, key.as_bytes())
                .expect("read")
                .unwrap_or_else(|| panic!("acknowledged {key} missing on slot {label}"));
            assert_eq!(rec.value, want.as_bytes());
        }
    }

    let cas_ns = final_parity["namespaces"]
        .as_array()
        .expect("namespaces")
        .iter()
        .find(|n| n["namespace"] == NS)
        .expect("artifact namespace")["cas"]
        .clone();
    let report = json!({
        "benchmark": "ab-cutover-fine-selector-qualification",
        "modalities": ["code", "manuscript", "scene", "mesh", "image"],
        "artifacts": seed.len() + post.len(),
        "selectors": stored.len() + post_stored.len(),
        "cas_blobs_per_slot": cas_ns["primary_count"],
        "revision_commit": commit_lat.report(commit_wall),
        "selector_store": store_lat.report(store_wall),
        "select_ephemeral": select_lat.report(select_wall),
        "resolve": resolve_lat.report(resolve_wall),
        "concurrency": workers,
        "catchup_ms": round(pre_catchup_wall.as_secs_f64() * 1e3),
        "parity_check_ms": round(parity_wall.as_secs_f64() * 1e3),
        "cutover_ms": round(cutover_wall.as_secs_f64() * 1e3),
        "rollback_ms": round(rollback_wall.as_secs_f64() * 1e3),
        "during_swaps": {
            "kv_writes_acked": acked.len(),
            "kv_write_retries": write_retries,
            "resolves_ok": resolves_ok,
            "resolve_failures": resolve_failures,
        },
    });
    println!("{}", serde_json::to_string_pretty(&report).unwrap());

    if let Some(min) = env_f64("MEMBUS_QUAL_MIN_RESOLVE_OPS") {
        let got = report["resolve"]["ops_per_s"].as_f64().unwrap_or(0.0);
        assert!(got >= min, "resolve throughput {got} ops/s < floor {min}");
    }
    if let Some(min) = env_f64("MEMBUS_QUAL_MIN_SELECT_OPS") {
        let got = report["select_ephemeral"]["ops_per_s"]
            .as_f64()
            .unwrap_or(0.0);
        assert!(got >= min, "select throughput {got} ops/s < floor {min}");
    }

    router.shutdown().await;
    slot_a.shutdown().await;
    slot_b.shutdown().await;
}

// ---------------------------------------------------------------------------------------
// Chunks whose live copy was dropped are restored from the CAS inventory
// ---------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dropped_chunk_copies_are_restored_before_promotion() {
    let slot_a = Slot::start("slot-a", SlotRole::Active).await;
    let slot_b = Slot::start("slot-b", SlotRole::Shadow).await;
    // A 64-byte queue drops every copy larger than that (the 4 KiB blob and the larger chunks),
    // and a long interval keeps background catch-up out of the way.
    let router = start_router(
        slot_a.addr,
        slot_b.addr,
        ShadowQueueConfig {
            max_bytes: 64,
            catchup_interval_ms: 600_000,
            ..ShadowQueueConfig::default()
        },
    )
    .await;
    let mut client = Client::new(router.data_addr(), CLIENT);

    let seed = cases("drop", 1);
    commit_cases(&mut client, &seed).await;
    let (ids, _, _) = store_selectors(&mut client, &seed).await;
    let stored = baseline(&mut client, &ids).await;
    let blob = vec![7u8; 4096];
    let (st, _) = client
        .send(
            Method::PUT,
            &format!("/v2/blobs/{NS}"),
            &[],
            Bytes::from(blob),
            "application/octet-stream",
        )
        .await
        .expect("blob put");
    assert_eq!(st, StatusCode::OK);

    let s = status(&router).await;
    assert_eq!(
        s["cas_dirty"], true,
        "dropped chunk copies must set cas_dirty: {s}"
    );
    assert_eq!(s["parity_dirty"], true, "{s}");

    // The inventory shows exactly what slot B lacks, although KV alone may match later.
    let (st, before) = admin(
        &router,
        Method::POST,
        "/admin/parity",
        Some(json!({"namespaces": [NS], "mode": "full"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let cas = &before["namespaces"][0]["cas"];
    assert_eq!(cas["status"], "missing", "{before}");
    assert_eq!(before["match"], false, "{before}");
    let primary_blobs = cas["primary_count"].as_u64().expect("count");
    let missing = cas["missing_on_shadow"].as_u64().expect("missing");
    assert!(missing >= 1, "{before}");
    assert_eq!(
        cas["shadow_count"].as_u64(),
        Some(primary_blobs - missing),
        "{before}"
    );
    assert!(
        cas["missing_sample"]
            .as_array()
            .is_some_and(|s| !s.is_empty()),
        "{before}"
    );

    // Cutover refuses while parity is dirty.
    let (st, refused) = admin(
        &router,
        Method::POST,
        "/admin/cutover",
        Some(json!({"namespaces": [NS]})),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{refused}");
    assert_eq!(refused["error"], "parity_dirty");

    // Catch-up replays records from `CF_LOG` and copies the chunks from the inventory.
    let (st, report) = admin(
        &router,
        Method::POST,
        "/admin/catchup",
        Some(json!({"namespaces": [NS], "mode": "full"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{report}");
    assert_eq!(
        report["cas_sync"]["copied_blobs"].as_u64(),
        Some(missing),
        "{report}"
    );
    assert_eq!(report["parity_verified"], true, "{report}");
    assert_eq!(report["parity_dirty"], false, "{report}");
    let s = status(&router).await;
    assert_eq!(s["cas_dirty"], false, "{s}");

    let (st, cut) = admin(
        &router,
        Method::POST,
        "/admin/cutover",
        Some(json!({"namespaces": [NS]})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{cut}");
    assert_outcomes(slot_b.addr, &stored, "slot B after restored chunks").await;

    router.shutdown().await;
    slot_a.shutdown().await;
    slot_b.shutdown().await;
}

// ---------------------------------------------------------------------------------------
// A slot running a binary without the CAS routes
// ---------------------------------------------------------------------------------------

/// Front a real slot as an older binary would serve it: no `GET /v2/blobs/{ns}` inventory and
/// no `PUT /v2/replication/blobs/{ns}`.
async fn legacy_front(upstream: SocketAddr) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind legacy front");
    let addr = listener.local_addr().expect("addr");
    let app = axum::Router::new().fallback(move |req: AxumRequest| async move {
        let path = req.uri().path().to_owned();
        let segments = path.trim_start_matches('/').split('/').count();
        if req.method() == Method::GET && path.starts_with("/v2/blobs/") && segments == 3 {
            return AxumResponse::builder()
                .status(StatusCode::METHOD_NOT_ALLOWED)
                .body(Body::empty())
                .expect("405");
        }
        if path.starts_with("/v2/replication/blobs/") {
            return AxumResponse::builder()
                .status(StatusCode::NOT_FOUND)
                .body(Body::empty())
                .expect("404");
        }
        forward(upstream, req).await
    });
    let task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (addr, task)
}

async fn forward(upstream: SocketAddr, req: AxumRequest) -> AxumResponse {
    let method = req.method().clone();
    let pq = req
        .uri()
        .path_and_query()
        .map_or_else(|| "/".to_owned(), |p| p.as_str().to_owned());
    let headers = req.headers().clone();
    let body = to_bytes(req.into_body(), 64 * 1024 * 1024)
        .await
        .unwrap_or_default();
    let stream = TcpStream::connect(upstream)
        .await
        .expect("connect upstream");
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .expect("handshake");
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let mut b = Request::builder()
        .method(method)
        .uri(pq)
        .header("host", upstream.to_string());
    for (k, v) in &headers {
        if k != "host" && k != "content-length" {
            b = b.header(k, v);
        }
    }
    let resp = sender
        .send_request(b.body(Full::new(body)).expect("request"))
        .await
        .expect("upstream response");
    let mut out = AxumResponse::builder().status(resp.status());
    for (k, v) in resp.headers() {
        if k != "content-length" && k != "transfer-encoding" && k != "connection" {
            out = out.header(k, v);
        }
    }
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    out.body(Body::from(bytes)).expect("response")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn older_slot_without_cas_routes_cuts_over_only_when_asserted_and_blocks_lossy_rollback() {
    let slot_a = Slot::start("slot-a", SlotRole::Active).await;
    let slot_b = Slot::start("slot-b", SlotRole::Shadow).await;
    let (legacy_a, legacy_task) = legacy_front(slot_a.addr).await;
    let quiet = ShadowQueueConfig {
        catchup_interval_ms: 600_000,
        ..ShadowQueueConfig::default()
    };
    let ns_body = || Some(json!({"namespaces": [NS]}));

    // By default an inventory that cannot be listed is a mismatch: the router never saw the
    // blobs written before it started, so it cannot vouch for them.
    let router = start_router(legacy_a, slot_b.addr, quiet).await;
    let mut client = Client::new(router.data_addr(), CLIENT);
    let seed = cases("legacy", 1);
    commit_cases(&mut client, &seed).await;
    let (ids, _, _) = store_selectors(&mut client, &seed).await;
    let stored = baseline(&mut client, &ids).await;
    let (st, report) = admin(&router, Method::POST, "/admin/catchup", ns_body()).await;
    assert_eq!(st, StatusCode::OK, "{report}");
    assert_eq!(report["parity_verified"], false, "{report}");
    assert_eq!(
        report["cas_sync"]["unverified_namespaces"],
        json!([NS]),
        "{report}"
    );
    let (_, p) = admin(&router, Method::POST, "/admin/parity", ns_body()).await;
    assert_eq!(p["namespaces"][0]["cas"]["status"], "unverified", "{p}");
    assert_eq!(p["match"], false, "{p}");
    let (st, refused) = admin(&router, Method::POST, "/admin/cutover", ns_body()).await;
    assert_eq!(st, StatusCode::CONFLICT, "{refused}");
    router.shutdown().await;

    // A restarted router cannot vouch for writes from the previous router. The
    // independent slots already have history and A cannot prove its CAS inventory.
    let router = start_router_with(legacy_a, slot_b.addr, quiet, true).await;
    let (st, report) = admin(&router, Method::POST, "/admin/catchup", ns_body()).await;
    assert_eq!(st, StatusCode::OK, "{report}");
    assert_eq!(report["parity_verified"], false, "{report}");
    assert_eq!(report["parity_dirty"], true, "{report}");
    let (st, refused) = admin(&router, Method::POST, "/admin/cutover", ns_body()).await;
    assert_eq!(st, StatusCode::CONFLICT, "{refused}");
    assert_outcomes(slot_a.addr, &stored, "original A after refused cutover").await;
    router.shutdown().await;
    legacy_task.abort();
    slot_a.shutdown().await;
    slot_b.shutdown().await;

    // Starting with empty slots lets this router witness every write through
    // the live tee, so accept_unverified_cas can cover the legacy inventory.
    let slot_a2 = Slot::start("slot-a", SlotRole::Active).await;
    let slot_b2 = Slot::start("slot-b", SlotRole::Shadow).await;
    let (legacy_a2, legacy_task2) = legacy_front(slot_a2.addr).await;
    let router = start_router_with(legacy_a2, slot_b2.addr, quiet, true).await;
    let mut client = Client::new(router.data_addr(), CLIENT);
    commit_cases(&mut client, &seed).await;
    let (ids, _, _) = store_selectors(&mut client, &seed).await;
    let stored = baseline(&mut client, &ids).await;
    let (st, report) = admin(&router, Method::POST, "/admin/catchup", ns_body()).await;
    assert_eq!(st, StatusCode::OK, "{report}");
    assert_eq!(report["parity_verified"], true, "{report}");
    let (_, p) = admin(&router, Method::POST, "/admin/parity", ns_body()).await;
    assert_eq!(p["namespaces"][0]["cas"]["status"], "unverified", "{p}");
    assert_eq!(p["match"], true, "{p}");
    let (st, cut) = admin(&router, Method::POST, "/admin/cutover", ns_body()).await;
    assert_eq!(st, StatusCode::OK, "{cut}");
    assert_outcomes(
        slot_b2.addr,
        &stored,
        "new slot B after cutover from an older A",
    )
    .await;

    // New B to old A: A cannot take a chunk copy, so the rollback must refuse instead of
    // stranding records that name chunks A never received.
    let (st, _) = client
        .send(
            Method::PUT,
            &format!("/v2/blobs/{NS}"),
            &[],
            Bytes::from_static(b"chunk written after cutover"),
            "application/octet-stream",
        )
        .await
        .expect("blob put");
    assert_eq!(st, StatusCode::OK);
    wait_status(&router, "a failed chunk copy", |s| s["cas_dirty"] == true).await;
    let (st, report) = admin(&router, Method::POST, "/admin/catchup", ns_body()).await;
    assert_eq!(st, StatusCode::OK, "{report}");
    assert_eq!(report["parity_dirty"], true, "{report}");
    let (st, refused) = admin(&router, Method::POST, "/admin/rollback", ns_body()).await;
    assert_eq!(st, StatusCode::CONFLICT, "{refused}");
    assert_eq!(refused["error"], "parity_dirty");
    assert_eq!(status(&router).await["primary_slot"], "slot-b");

    router.shutdown().await;
    legacy_task2.abort();
    slot_a2.shutdown().await;
    slot_b2.shutdown().await;
}
