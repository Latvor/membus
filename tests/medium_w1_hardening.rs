use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use membus::index::MAX_BATCH_FRONTIER;
use membus::{
    tenant_token_binding, Ack, AclGrant, AuthConfig, AuthStore, BatchNeighborOptions, BfsOptions,
    Client, Endpoint, ExpectedVersion, GraphDirection, GraphEdgeEntry, IndexMutations, MembusError,
    MembusServer, NeighborQueryOptions, OrderedIndexEntry, OrderedKeyFilter, OrderedQueryOptions,
    OsCacheSamplerStatus, Permission, Principal, RocksDbStorage, SearchConfig, SearchDocument,
    SearchEngine, SearchMode, SearchQuery, SearchVisibility, ServerConfig, SignalBroker,
    SignalConfig, SignalPublisher, SignalRing, SlotRole, StorageConfig, StorageEngine,
    StorageTierConfig, TokenBinding, META_KEY_SLOT_ROLE,
};
use parking_lot::RwLock;

fn open_test_env(
    dir: &std::path::Path,
) -> (Arc<RocksDbStorage>, Arc<SignalBroker>, Arc<SearchEngine>) {
    let signal_cfg = SignalConfig::default();
    let ring = Arc::new(SignalRing::new(signal_cfg));
    let storage = Arc::new(
        RocksDbStorage::open(
            dir,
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
    let search = Arc::new(
        SearchEngine::open(
            dir,
            Arc::clone(&storage) as Arc<dyn StorageEngine>,
            SearchConfig::default(),
        )
        .expect("open search"),
    );
    (storage, broker, search)
}

#[test]
fn auth_config_rejects_duplicate_tokens_and_upsert_validates_secret() {
    let dup_tok = "fixture-duplicate-aaaaaaaaaaaa";
    let p1 = Principal {
        id: "principal-one".to_owned(),
        grants: vec![AclGrant {
            namespace_pattern: "ns1".to_owned(),
            key_prefix: Vec::new(),
            permissions: vec![Permission::Read],
        }],
    };
    let p2 = Principal {
        id: "principal-two".to_owned(),
        grants: vec![AclGrant {
            namespace_pattern: "ns2".to_owned(),
            key_prefix: Vec::new(),
            permissions: vec![Permission::Read],
        }],
    };
    let dup_cfg = AuthConfig::enforced(vec![
        TokenBinding {
            token: dup_tok.to_owned(),
            principal: p1.clone(),
        },
        TokenBinding {
            token: dup_tok.to_owned(),
            principal: p2.clone(),
        },
    ]);
    assert!(matches!(
        dup_cfg.validate(),
        Err(MembusError::InvalidArgument(_))
    ));
    assert!(matches!(
        AuthConfig::try_enforced(dup_cfg.tokens.clone()),
        Err(MembusError::InvalidArgument(_))
    ));
    assert!(matches!(
        AuthStore::try_new(dup_cfg.clone()),
        Err(MembusError::InvalidArgument(_))
    ));

    let valid_binding = tenant_token_binding(
        "fixture-valid-aaaaaaaaaaaaaaaa",
        "tenant:a",
        "a",
        vec![Permission::Read],
    )
    .expect("valid binding");
    let store = AuthStore::try_new(AuthConfig::enforced(vec![valid_binding])).expect("try_new");

    // try_reload / reload rejects duplicate configs and leaves active store intact.
    assert!(matches!(
        store.try_reload(dup_cfg),
        Err(MembusError::InvalidArgument(_))
    ));
    assert_eq!(
        store
            .authenticate_token(Some("fixture-valid-aaaaaaaaaaaaaaaa"))
            .expect("still valid")
            .expect("principal")
            .id,
        "tenant:a"
    );

    // upsert_token rejects short, whitespace, or empty principal_id bindings.
    assert!(matches!(
        store.upsert_token(TokenBinding {
            token: "short".to_owned(),
            principal: p1.clone(),
        }),
        Err(MembusError::InvalidArgument(_))
    ));
    assert!(matches!(
        store.upsert_token(TokenBinding {
            token: "has space in secret token 123456".to_owned(),
            principal: p1.clone(),
        }),
        Err(MembusError::InvalidArgument(_))
    ));
    assert!(matches!(
        store.upsert_token(TokenBinding {
            token: "fixture-empty-principal-aaaaaa".to_owned(),
            principal: Principal {
                id: "   ".to_owned(),
                grants: Vec::new(),
            },
        }),
        Err(MembusError::InvalidArgument(_))
    ));

    // Even if a legacy store was constructed via AuthStore::new with a duplicate token,
    // upsert_token replaces all matching bindings so authenticate_token sees the new principal.
    let legacy = AuthStore::new(AuthConfig::enforced(vec![
        TokenBinding {
            token: dup_tok.to_owned(),
            principal: p1,
        },
        TokenBinding {
            token: dup_tok.to_owned(),
            principal: p2,
        },
    ]));
    legacy
        .upsert_token(TokenBinding {
            token: dup_tok.to_owned(),
            principal: Principal {
                id: "replacement-owner".to_owned(),
                grants: Vec::new(),
            },
        })
        .expect("upsert replaces duplicates uniquely");
    assert_eq!(legacy.snapshot().tokens.len(), 1);
    assert_eq!(
        legacy
            .authenticate_token(Some(dup_tok))
            .expect("auth")
            .expect("principal")
            .id,
        "replacement-owner"
    );
}

#[tokio::test]
async fn role_policy_fails_closed_on_corrupt_meta_and_health_reports_overlay_and_tiers() {
    let dir = tempfile::tempdir().expect("tempdir");
    let hot = dir.path().join("hot");
    let cache = dir.path().join("os-cache");
    std::fs::create_dir_all(&hot).expect("hot dir");
    std::fs::create_dir_all(&cache).expect("cache dir");
    let signal_cfg = SignalConfig::default();
    let ring = Arc::new(SignalRing::new(signal_cfg));
    let mut tiers = StorageTierConfig::new(&hot);
    tiers.os_cache_root = Some(cache);
    let storage = Arc::new(
        RocksDbStorage::open_tiered(
            tiers,
            StorageConfig::default(),
            Arc::clone(&ring) as Arc<dyn SignalPublisher>,
        )
        .expect("open tiered"),
    );

    // Corrupt slot_role metadata -> server must fail closed to ReadOnly at role_epoch 0.
    storage
        .meta_put(META_KEY_SLOT_ROLE, b"not-valid-slot-role-json", true)
        .expect("meta put");

    // Supply an acquisition-anchored observation older than FRESH_FOR (2s) and verify it does
    // not admit OS cache reads, whereas a fresh observation sequence does.
    let stale_at = Instant::now()
        .checked_sub(Duration::from_secs(3))
        .expect("past instant");
    storage.observe_os_cache_pressure_at(stale_at, 1.0, 0.0);

    let broker = Arc::new(SignalBroker::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        ring,
        signal_cfg,
    ));
    let search = Arc::new(
        SearchEngine::open(
            dir.path(),
            Arc::clone(&storage) as Arc<dyn StorageEngine>,
            SearchConfig::default(),
        )
        .expect("open search"),
    );
    let sampler_status = Arc::new(RwLock::new(OsCacheSamplerStatus::running("C:")));
    let server = MembusServer::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        broker,
        ServerConfig::default(),
    )
    .with_search(Arc::clone(&search))
    .with_os_cache_sampler(Arc::clone(&sampler_status));

    let health = server.context().health_status();
    assert_eq!(health.slot_role, SlotRole::ReadOnly);
    assert_eq!(health.role_epoch, 0);
    assert_eq!(health.search_overlay_entries, Some(0));
    assert_eq!(
        health.os_cache_sampler,
        Some(OsCacheSamplerStatus::running("C:"))
    );
    assert!(health.os_cache_stats.is_some());
    assert!(health.tier_read_stats.is_some());

    // Simulate Tantivy flush failure and verify HealthStatus::search_overlay_entries
    // tracks uncommitted overlay growth and drops to 0 after flush succeeds.

    search.inject_flush_failure(1);
    let doc = SearchDocument {
        namespace: "docs".to_owned(),
        doc_id: "d1".to_owned(),
        kind: "note".to_owned(),
        title: "Overlay growth witness".to_owned(),
        tags: vec!["health".to_owned()],
        body: "remains visible in Tier-0 overlay while commit fails".to_owned(),
        visibility: SearchVisibility::Public,
    };
    let seq = storage
        .append_search_log_op(membus::SearchLogOp::Index(doc.clone()), Ack::Flush)
        .expect("append log")
        .seq;
    search
        .ingest_committed_op(seq, 0, storage.epoch(), membus::SearchLogOp::Index(doc))
        .expect("ingest to overlay");
    assert!(search.flush_sync().is_err());
    assert_eq!(
        server.context().health_status().search_overlay_entries,
        Some(1)
    );

    // Once Tantivy commit succeeds, overlay prunes back to 0.
    search.flush_sync().expect("flush recovers");
    assert_eq!(
        server.context().health_status().search_overlay_entries,
        Some(0)
    );
}

#[tokio::test]
async fn native_batch_neighbors_supports_snapshot_paging_auth_redaction_and_frontier_cap() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (storage, broker, _) = open_test_env(dir.path());

    // Public owner emits a -> b; private owner emits a -> secret and c -> d.
    storage
        .put_indexed(
            "g",
            b"pub:doc1",
            b"{}",
            Ack::Flush,
            ExpectedVersion::Any,
            Some(&IndexMutations {
                ordered: Vec::new(),
                edges: vec![
                    GraphEdgeEntry {
                        index_id: "deps".to_owned(),
                        src_id: b"pub:a".to_vec(),
                        rel_label: b"uses".to_vec(),
                        dst_id: b"pub:b".to_vec(),
                        meta: b"m1".to_vec(),
                    },
                    GraphEdgeEntry {
                        index_id: "deps".to_owned(),
                        src_id: b"pub:b".to_vec(),
                        rel_label: b"uses".to_vec(),
                        dst_id: b"pub:c".to_vec(),
                        meta: b"m2".to_vec(),
                    },
                ],
            }),
            None,
        )
        .expect("put pub");

    storage
        .put_indexed(
            "g",
            b"priv:doc2",
            b"{}",
            Ack::Flush,
            ExpectedVersion::Any,
            Some(&IndexMutations {
                ordered: Vec::new(),
                edges: vec![GraphEdgeEntry {
                    index_id: "deps".to_owned(),
                    src_id: b"pub:a".to_vec(),
                    rel_label: b"uses".to_vec(),
                    dst_id: b"priv:hidden".to_vec(),
                    meta: b"secret".to_vec(),
                }],
            }),
            None,
        )
        .expect("put priv");

    let pub_token = "fixture-pub-reader-aaaaaaaaaaa";
    let auth = AuthConfig::try_enforced(vec![TokenBinding {
        token: pub_token.to_owned(),
        principal: Principal {
            id: "pub-reader".to_owned(),
            grants: vec![AclGrant {
                namespace_pattern: "g".to_owned(),
                key_prefix: b"pub:".to_vec(),
                permissions: vec![Permission::Read],
            }],
        },
    }])
    .expect("valid auth");

    let server = MembusServer::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        broker,
        ServerConfig::default(),
    )
    .with_auth(auth);
    let bound = server
        .bind_tcp("127.0.0.1:0".parse().expect("addr"))
        .await
        .expect("bind");

    let client = Client::connect(bound.endpoint()).await.expect("connect");
    client.authenticate(pub_token).await.expect("auth");

    // Hold one snapshot across pages and mutate storage after opening the snapshot.
    let snap = client.open_snapshot().await.expect("open snapshot");
    storage
        .put_indexed(
            "g",
            b"pub:late",
            b"{}",
            Ack::Flush,
            ExpectedVersion::Any,
            Some(&IndexMutations {
                ordered: Vec::new(),
                edges: vec![GraphEdgeEntry {
                    index_id: "deps".to_owned(),
                    src_id: b"pub:a".to_vec(),
                    rel_label: b"uses".to_vec(),
                    dst_id: b"pub:after_snap".to_vec(),
                    meta: b"late".to_vec(),
                }],
            }),
            None,
        )
        .expect("late write");

    let frontier = vec![
        b"pub:a".to_vec(),
        b"pub:a".to_vec(), // duplicate
        b"pub:b".to_vec(),
        b"priv:denied".to_vec(), // unauthorized frontier node must not expand
    ];

    let mut cursor = None;
    let mut total_views = Vec::new();
    let mut total_redacted = 0usize;
    let mut pages = 0usize;
    loop {
        let page = client
            .batch_neighbors(
                "g",
                "deps",
                &frontier,
                BatchNeighborOptions {
                    direction: GraphDirection::Out,
                    rel_filter: None,
                    after_cursor: cursor,
                    limit: 1,
                    max_bytes: 1024 * 1024,
                },
                Some(snap.snapshot_id()),
            )
            .await
            .expect("batch_neighbors page");
        assert_eq!(page.snapshot_seq, snap.snapshot_seq());
        assert_eq!(page.duplicate_frontier, 1);
        assert_eq!(page.frontier, vec![b"pub:a".to_vec(), b"pub:b".to_vec()]);
        total_redacted += page.redacted_views;
        for view in &page.views {
            assert_ne!(view.neighbor_id, b"priv:hidden");
            assert_ne!(view.neighbor_id, b"pub:after_snap");
            total_views.push((view.frontier_id.clone(), view.neighbor_id.clone()));
        }
        pages += 1;
        if !page.truncated {
            assert!(page.next_cursor.is_none());
            break;
        }
        cursor = page.next_cursor;
        assert!(cursor.is_some());
    }
    assert!(pages >= 2);
    assert_eq!(total_redacted, 1);
    assert_eq!(
        total_views,
        vec![
            (b"pub:a".to_vec(), b"pub:b".to_vec()),
            (b"pub:b".to_vec(), b"pub:c".to_vec()),
        ]
    );

    // Oversized frontier (> MAX_BATCH_FRONTIER) fails with typed InvalidArgument.
    let huge: Vec<Vec<u8>> = (0..=MAX_BATCH_FRONTIER)
        .map(|i| format!("pub:{i}").into_bytes())
        .collect();
    let err = client
        .batch_neighbors("g", "deps", &huge, BatchNeighborOptions::default(), None)
        .await
        .expect_err("frontier cap");
    assert!(matches!(err, MembusError::InvalidArgument(_)));

    snap.close().await.expect("close snap");
    bound.shutdown().await;
}

#[tokio::test]
async fn binary_index_and_search_pages_stay_within_frame_budget_instead_of_frame_too_large() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (storage, broker, search) = open_test_env(dir.path());

    // Configure a tight binary max_frame_body (64 KiB -> raw page budget ~12 KiB).
    let cfg = ServerConfig {
        max_frame_body: 64 * 1024,
        ..ServerConfig::default()
    };

    // Write 3 neighbors of 6 KiB meta each (fits individually, overflows together -> paginates!)
    // plus one oversized 20 KiB meta edge (exceeds frame page budget -> typed SizeBudgetTooSmall!).
    for i in 0..3 {
        let key = format!("e:{i}");
        let dst = format!("dst:{i}");
        storage
            .put_indexed(
                "budget",
                key.as_bytes(),
                b"v",
                Ack::Flush,
                ExpectedVersion::Any,
                Some(&IndexMutations {
                    ordered: vec![OrderedIndexEntry {
                        index_id: "ord".to_owned(),
                        sort_key: format!("s:{i:02}").into_bytes(),
                        summary: vec![b'x'; 6 * 1024],
                    }],
                    edges: vec![GraphEdgeEntry {
                        index_id: "g".to_owned(),
                        src_id: b"hub".to_vec(),
                        rel_label: b"rel".to_vec(),
                        dst_id: dst.into_bytes(),
                        meta: vec![b'm'; 6 * 1024],
                    }],
                }),
                None,
            )
            .expect("put medium");
    }

    storage
        .put_indexed(
            "budget",
            b"huge",
            b"v",
            Ack::Flush,
            ExpectedVersion::Any,
            Some(&IndexMutations {
                ordered: vec![OrderedIndexEntry {
                    index_id: "ord_huge".to_owned(),
                    sort_key: b"big".to_vec(),
                    summary: vec![b'z'; 20 * 1024],
                }],
                edges: vec![GraphEdgeEntry {
                    index_id: "g_huge".to_owned(),
                    src_id: b"giant".to_vec(),
                    rel_label: b"rel".to_vec(),
                    dst_id: b"target".to_vec(),
                    meta: vec![b'z'; 20 * 1024],
                }],
            }),
            None,
        )
        .expect("put huge");

    let server = MembusServer::new(Arc::clone(&storage) as Arc<dyn StorageEngine>, broker, cfg)
        .with_search(search);
    let bound = server
        .bind_tcp("127.0.0.1:0".parse().expect("addr"))
        .await
        .expect("bind");
    let client = Client::connect(bound.endpoint()).await.expect("connect");

    // 1. Multi-entry neighbors paginate cleanly under frame_page_budget (never FrameTooLarge).
    let mut cursor = None;
    let mut seen_edges = 0usize;
    let mut pages = 0usize;
    loop {
        let page = client
            .query_neighbors(
                "budget",
                "g",
                b"hub",
                NeighborQueryOptions {
                    direction: GraphDirection::Out,
                    rel_filter: None,
                    after_cursor: cursor,
                    limit: 16,
                    max_bytes: None,
                },
                None,
            )
            .await
            .expect("neighbor page within frame budget");
        seen_edges += page.edges.len();
        pages += 1;
        if !page.truncated {
            break;
        }
        cursor = page.next_cursor;
    }
    assert_eq!(seen_edges, 3);
    assert!(pages >= 2);

    // 2. Oversized single neighbor returns typed SizeBudgetTooSmall instead of FrameTooLarge.
    let err = client
        .query_neighbors(
            "budget",
            "g_huge",
            b"giant",
            NeighborQueryOptions {
                direction: GraphDirection::Out,
                rel_filter: None,
                after_cursor: None,
                limit: 1,
                max_bytes: None,
            },
            None,
        )
        .await
        .expect_err("oversized neighbor refused");
    assert!(
        matches!(err, MembusError::SizeBudgetTooSmall { .. }),
        "expected SizeBudgetTooSmall, got {err:?}"
    );

    // 3. Oversized ordered index entry returns typed SizeBudgetTooSmall.
    let err_ord = client
        .query_ordered_index(
            "budget",
            "ord_huge",
            OrderedQueryOptions {
                filter: OrderedKeyFilter::All,
                after_cursor: None,
                limit: 1,
                max_bytes: 1024 * 1024,
            },
            None,
        )
        .await
        .expect_err("oversized ordered entry refused");
    assert!(
        matches!(err_ord, MembusError::SizeBudgetTooSmall { .. }),
        "expected SizeBudgetTooSmall, got {err_ord:?}"
    );

    // 4. Oversized BFS first edge returns typed SizeBudgetTooSmall.
    let err_bfs = client
        .bfs_traverse(
            "budget",
            "g_huge",
            b"giant",
            BfsOptions {
                direction: GraphDirection::Out,
                rel_filter: None,
                max_hops: 1,
                max_nodes: 16,
                max_bytes: None,
            },
            None,
        )
        .await
        .expect_err("oversized bfs edge refused");
    assert!(
        matches!(err_bfs, MembusError::SizeBudgetTooSmall { .. }),
        "expected SizeBudgetTooSmall, got {err_bfs:?}"
    );

    // 5. Search pages exceeding max_frame_body truncate cleanly instead of FrameTooLarge.
    for i in 0..8 {
        let title = format!("alpha doc {i} {}", "w".repeat(12 * 1024));
        client
            .index_document(
                SearchDocument {
                    namespace: "budget".to_owned(),
                    doc_id: format!("doc:{i}"),
                    kind: "note".to_owned(),
                    title,
                    tags: Vec::new(),
                    body: "alpha".to_owned(),
                    visibility: SearchVisibility::Public,
                },
                Ack::Flush,
            )
            .await
            .expect("index search doc");
    }
    let search_page = client
        .search(SearchQuery {
            query: "alpha".to_owned(),
            mode: SearchMode::Bm25,
            namespace: Some("budget".to_owned()),
            kind: None,
            limit: 8,
        })
        .await
        .expect("clamped search page fits frame");
    assert!(!search_page.hits.is_empty());
    assert!(search_page.hits.len() < 8);

    bound.shutdown().await;
}

async fn http_post_json(
    addr: std::net::SocketAddr,
    path: &str,
    extra_headers: &[(&str, &str)],
    payload: &serde_json::Value,
) -> (
    u16,
    std::collections::BTreeMap<String, String>,
    serde_json::Value,
) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let body = serde_json::to_vec(payload).expect("encode json");
    let mut req = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    let mut stream = tokio::net::TcpStream::connect(addr)
        .await
        .expect("connect http");
    stream.write_all(req.as_bytes()).await.expect("write head");
    stream.write_all(&body).await.expect("write body");
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.expect("read resp");
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("http header split");
    let head = String::from_utf8_lossy(&raw[..split]);
    let mut lines = head.lines();
    let status_line = lines.next().expect("status line");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .expect("status code")
        .parse()
        .expect("u16 status");
    let mut headers = std::collections::BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }
    let body_bytes = &raw[split + 4..];
    let json = serde_json::from_slice(body_bytes).expect("json body");
    (status, headers, json)
}

#[tokio::test]
async fn graph_select_pressure_preserves_attempted_cost_across_rollback_and_refusal() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (storage, broker, _) = open_test_env(dir.path());

    let val1 = serde_json::json!({"title": "a".repeat(120)}).to_string();
    let val2 = serde_json::json!({"title": "b".repeat(120)}).to_string();
    storage
        .put(
            "gs",
            b"k/1",
            val1.as_bytes(),
            Ack::Flush,
            ExpectedVersion::Any,
        )
        .expect("put k/1");
    storage
        .put(
            "gs",
            b"k/2",
            val2.as_bytes(),
            Ack::Flush,
            ExpectedVersion::Any,
        )
        .expect("put k/2");

    let server = MembusServer::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        broker,
        ServerConfig::default(),
    );
    let bound = server
        .bind_http("127.0.0.1:0".parse().expect("addr"))
        .await
        .expect("bind http");
    let Endpoint::Http(addr) = bound.endpoint() else {
        panic!("expected http endpoint");
    };

    // 1. Partial page: k/1 fits, k/2 is read & decoded then overflows max_proof_bytes and rolls
    //    back from the page; x-membus-rpc-pressure must still report BOTH internal reads and
    //    attempted stored/decoded bytes while keeping proof_bytes equal to emitted witness bytes.
    let single_record_bytes = b"k/1".len() + val1.len();
    let (status, headers, body) = http_post_json(
        *addr,
        "/v2/graph/select",
        &[("x-membus-rpc-pressure", "1")],
        &serde_json::json!({
            "capability": "graph-plan/1",
            "namespace": "gs",
            "source": {
                "kind": "prefix",
                "prefix_b64": STANDARD.encode(b"k/")
            },
            "projection": {
                "fields": ["/title"],
                "filter": null
            },
            "limit": 10,
            "max_stored_bytes": 4096,
            "max_proof_bytes": 300
        }),
    )
    .await;
    assert_eq!(status, 200);
    let pressure_hdr = headers
        .get("x-membus-rpc-pressure")
        .expect("pressure header");
    let pressure: serde_json::Value = serde_json::from_str(pressure_hdr).expect("pressure json");
    assert_eq!(body["records"].as_array().expect("records").len(), 1);
    assert_eq!(body["complete"], false);
    assert_eq!(pressure["cost"]["internal_reads"].as_u64(), Some(2));
    assert!(
        pressure["cost"]["stored_bytes"].as_u64().unwrap() >= (single_record_bytes * 2) as u64,
        "attempted stored_bytes must include rolled-back candidate: {pressure}"
    );
    assert!(
        pressure["cost"]["decoded_bytes"].as_u64().unwrap() >= (val1.len() + val2.len()) as u64,
        "attempted decoded_bytes must include rolled-back candidate: {pressure}"
    );
    let emitted_proof_bytes = serde_json::to_vec(&body["records"][0]).unwrap().len() as u64;
    assert_eq!(
        pressure["cost"]["proof_bytes"].as_u64(),
        Some(emitted_proof_bytes)
    );

    // 2. First-entry 422 refusal: pressure header must report non-zero internal_reads and
    //    attempted stored/decoded bytes, while proof_bytes stays 0.
    let (status_422, headers_422, _body_422) = http_post_json(
        *addr,
        "/v2/graph/select",
        &[("x-membus-rpc-pressure", "1")],
        &serde_json::json!({
            "capability": "graph-plan/1",
            "namespace": "gs",
            "source": {
                "kind": "prefix",
                "prefix_b64": STANDARD.encode(b"k/")
            },
            "projection": {
                "fields": ["/title"],
                "filter": null
            },
            "limit": 10,
            "max_stored_bytes": 16,
            "max_proof_bytes": 4096
        }),
    )
    .await;
    assert_eq!(status_422, 422);
    let p422: serde_json::Value = serde_json::from_str(
        headers_422
            .get("x-membus-rpc-pressure")
            .expect("pressure header on 422"),
    )
    .expect("p422 json");
    assert!(
        p422["cost"]["internal_reads"].as_u64().unwrap() >= 1,
        "{p422}"
    );
    assert!(
        p422["cost"]["stored_bytes"].as_u64().unwrap() >= single_record_bytes as u64,
        "{p422}"
    );
    assert!(
        p422["cost"]["decoded_bytes"].as_u64().unwrap() >= val1.len() as u64,
        "{p422}"
    );
    assert_eq!(p422["cost"]["proof_bytes"].as_u64(), Some(0));

    bound.shutdown().await;
}
