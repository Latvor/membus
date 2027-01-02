use std::sync::Arc;

use futures_util::{SinkExt, StreamExt};
use hyper::{Method, StatusCode};
use membus::{
    Ack, AclGrant, AuthConfig, Client, Endpoint, MembusError, MembusServer, Permission, Principal,
    RocksDbStorage, ServerConfig, SignalBroker, SignalConfig, SignalRing, StorageConfig,
    StorageEngine, TokenBinding,
};
use serde_json::{json, Value};
use tokio_tungstenite::tungstenite::Message;

use super::ab_router::http_json;

fn server(config: AuthConfig) -> (tempfile::TempDir, Arc<RocksDbStorage>, MembusServer) {
    let dir = tempfile::tempdir().unwrap();
    let cfg = SignalConfig::default();
    let ring = Arc::new(SignalRing::new(cfg));
    let storage =
        Arc::new(RocksDbStorage::open(dir.path(), StorageConfig::default(), ring.clone()).unwrap());
    let broker = Arc::new(SignalBroker::new(storage.clone(), ring, cfg));
    let server =
        MembusServer::new(storage.clone(), broker, ServerConfig::default()).with_auth(config);
    (dir, storage, server)
}

fn policy() -> AuthConfig {
    let tokens = [
        ("writer", "locked", Permission::Write),
        ("reader", "locked", Permission::Read),
        ("operator", "*", Permission::Admin),
    ]
    .into_iter()
    .map(|(id, ns, permission)| TokenBinding {
        token: id.into(),
        principal: Principal {
            id: id.into(),
            grants: vec![AclGrant {
                namespace_pattern: ns.into(),
                key_prefix: vec![],
                permissions: vec![permission],
            }],
        },
    })
    .collect();
    AuthConfig::selected_writes(["locked".into(), "other".into()], tokens).unwrap()
}

#[tokio::test]
async fn http_mutations_check_all_targets_before_commit() {
    let (_dir, storage, server) = server(policy());
    let handle = server
        .bind_http("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let Endpoint::Http(addr) = *handle.endpoint() else {
        unreachable!()
    };
    let put = json!({"value_utf8":"v","expected":"Absent"});
    let mutation =
        |ns: &str| json!({"mutation":{"namespace":ns,"key":[107],"op":{"Put":{"value":[118]}}}});
    let mixed = json!({"mutations":[mutation("open"),mutation("locked")]});
    let nested =
        json!({"value_utf8":"v","search_op":{"Delete":{"namespace":"locked","doc_id":"k"}}});
    for (method, path, body) in [
        (Method::PUT, "/v2/kv/locked/k", put.clone()),
        (
            Method::POST,
            "/v2/kv/locked/k",
            json!({"op":"swap","value_utf8":"v"}),
        ),
        (Method::DELETE, "/v2/kv/locked/k", json!({})),
        (Method::PUT, "/v2/kv/open/k", nested),
        (Method::POST, "/v2/tx", mixed.clone()),
        (Method::POST, "/v2/index/graph/owners", mixed.clone()),
        (Method::PUT, "/v2/index/graph/owner/locked/k", put.clone()),
        (
            Method::POST,
            "/v2/anchor/revision",
            json!({"namespace":"locked",
            "revision":{"artifact":"item","revision":"r1","modality":"text","chunks":[],"units":[]}}),
        ),
        (Method::PUT, "/v2/blobs/locked", json!({})),
        (Method::PUT, "/v2/replication/blobs/locked", json!({})),
        (
            Method::POST,
            "/v2/leases/acquire",
            json!({"namespace":"locked","resource":"k","holder":"h","ttl_ms":1000}),
        ),
        (
            Method::POST,
            "/v2/record/patch",
            json!({"namespace":"locked","key_utf8":"k","ops":[{"op":"set","pointer":"/x","value":1}]}),
        ),
        (
            Method::POST,
            "/v2/search/documents",
            json!({"doc":{"namespace":"locked","doc_id":"k","kind":"item","title":"x","tags":[],"body":"x","visibility":"Public"}}),
        ),
        (Method::DELETE, "/v2/search/documents/locked/k", json!({})),
        (
            Method::POST,
            "/v2/search/revoke-prefix",
            json!({"namespace":"locked","prefix":"k"}),
        ),
        (
            Method::POST,
            "/v2/catalog/collections/locked/migrations/abort",
            json!({"target_version":2}),
        ),
        (
            Method::POST,
            "/v2/replication/apply",
            json!({"delta":{
                "namespace":"locked","key":[107],"op":"Remove",
                "stamp":{"timestamp_ms":1,"origin_node_id":"source","origin_seq":1,"value_sha256":vec![0;32]}
            }}),
        ),
        (
            Method::POST,
            "/v2/admin/auth",
            json!({"expected_generation":1,"op":{"action":"reload","config":AuthConfig::disabled()}}),
        ),
    ] {
        let (status, _, _) = http_json(addr, method, path, None, &[], Some(body)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{path}");
    }
    let chain = json!({
        "capability":"graph-plan/1","namespace":"locked","storage_epoch":storage.epoch(),
        "heads":[{"key_b64":"aw=="}],"mutations":[mutation("locked")],
        "fields":["/x"],"max_stored_bytes":4096,"max_proof_bytes":4096
    });
    let (status, _, _) = http_json(
        addr,
        Method::POST,
        "/v2/graph/chain",
        None,
        &[("X-Membus-Idempotency-Key", "chain")],
        Some(chain),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    for token in ["reader", "unknown"] {
        let (status, _, _) = http_json(
            addr,
            Method::PUT,
            "/v2/kv/locked/k",
            Some(token),
            &[],
            Some(put.clone()),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    let two = json!({"mutations":[mutation("locked"), mutation("other")]});
    let (status, _, _) =
        http_json(addr, Method::POST, "/v2/tx", Some("writer"), &[], Some(two)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    for ns in ["open", "locked", "other"] {
        assert!(storage.get(ns, b"k").unwrap().is_none());
    }

    for (method, path, token, body) in [
        (
            Method::PUT,
            "/v2/kv/locked-public/k",
            None,
            Some(put.clone()),
        ),
        (
            Method::PUT,
            "/v2/kv/open/legacy",
            Some("unrelated"),
            Some(put.clone()),
        ),
        (Method::PUT, "/v2/kv/locked/k", Some("writer"), Some(put)),
        (Method::GET, "/v2/kv/locked/k", None, None),
        (Method::DELETE, "/v2/kv/locked/k", Some("writer"), None),
        (Method::POST, "/v2/tx", Some("writer"), Some(mixed)),
    ] {
        let (status, _, _) = http_json(addr, method, path, token, &[], body).await;
        assert_eq!(status, StatusCode::OK, "{path}");
    }
    for ns in ["locked-public", "locked", "open"] {
        assert_eq!(storage.get(ns, b"k").unwrap().unwrap().value, b"v");
    }
    handle.shutdown().await;
}

#[tokio::test]
async fn guarded_reload_changes_live_http_binary_and_websocket_writes() {
    let (_dir, storage, server) = server(AuthConfig::disabled());
    let http = server
        .bind_http("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let tcp = server
        .bind_tcp("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let Endpoint::Http(addr) = *http.endpoint() else {
        unreachable!()
    };
    let client = Client::connect(tcp.endpoint()).await.unwrap();
    let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://{addr}/v2/ws"))
        .await
        .unwrap();
    client
        .put("locked", b"k", b"before", Ack::Fast)
        .await
        .unwrap();

    let reload = |generation: u64, config: AuthConfig| {
        json!({
            "expected_generation": generation, "op": {"action":"reload","config":config}
        })
    };
    for (token, body, expected) in [
        (None, reload(1, policy()), StatusCode::OK),
        (
            None,
            reload(2, AuthConfig::disabled()),
            StatusCode::UNAUTHORIZED,
        ),
        (
            Some("writer"),
            reload(2, AuthConfig::disabled()),
            StatusCode::UNAUTHORIZED,
        ),
        (
            Some("operator"),
            reload(1, AuthConfig::disabled()),
            StatusCode::CONFLICT,
        ),
        (
            Some("operator"),
            json!({"op":{"action":"reload","config":AuthConfig::disabled()}}),
            StatusCode::BAD_REQUEST,
        ),
    ] {
        let (status, _, _) =
            http_json(addr, Method::POST, "/v2/admin/auth", token, &[], Some(body)).await;
        assert_eq!(status, expected);
    }
    assert_eq!(server.auth_store().generation(), 2);
    assert!(matches!(
        client.put("locked", b"k", b"denied", Ack::Fast).await,
        Err(MembusError::Unauthorized(_))
    ));
    client.put("open", b"k", b"ok", Ack::Fast).await.unwrap();
    client.authenticate("writer").await.unwrap();
    client.put("locked", b"k", b"ok", Ack::Fast).await.unwrap();

    let write = json!({"id":1,"op":"put","namespace":"locked","key_utf8":"k","value_utf8":"ws"});
    for (request, allowed) in [
        (write.clone(), false),
        (json!({"id":2,"op":"authenticate","token":"writer"}), true),
        (write.clone(), true),
    ] {
        ws.send(Message::Text(request.to_string().into()))
            .await
            .unwrap();
        let reply: Value =
            serde_json::from_str(ws.next().await.unwrap().unwrap().to_text().unwrap()).unwrap();
        assert_eq!(reply["ok"], allowed);
    }
    let mut rotated = policy();
    rotated.tokens.retain(|t| t.principal.id != "writer");
    rotated.protected_namespaces.remove("other");
    rotated.protected_namespaces.insert("open".into());
    let (status, _, _) = http_json(
        addr,
        Method::POST,
        "/v2/admin/auth",
        Some("operator"),
        &[],
        Some(reload(2, rotated)),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(matches!(
        client.put("locked", b"k", b"revoked", Ack::Fast).await,
        Err(MembusError::Unauthorized(_))
    ));
    assert!(matches!(
        client.put("open", b"k", b"new", Ack::Fast).await,
        Err(MembusError::Unauthorized(_))
    ));
    client
        .put("other", b"k", b"released", Ack::Fast)
        .await
        .unwrap();
    ws.send(Message::Text(write.to_string().into()))
        .await
        .unwrap();
    let reply: Value =
        serde_json::from_str(ws.next().await.unwrap().unwrap().to_text().unwrap()).unwrap();
    assert_eq!(reply["ok"], false);
    assert_eq!(storage.get("locked", b"k").unwrap().unwrap().value, b"ws");
    ws.close(None).await.unwrap();
    drop(client);
    http.shutdown().await;
    tcp.shutdown().await;
}

#[tokio::test]
async fn replication_checks_secondary_targets_before_apply() {
    use sha2::{Digest, Sha256};

    let (_dir, storage, server) = server(policy());
    let handle = server
        .bind_http("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let Endpoint::Http(addr) = *handle.endpoint() else {
        unreachable!()
    };
    let stamp = json!({"origin_node_id":"source","origin_seq":1,"timestamp_ms":1700000000001u64,
        "value_sha256":Sha256::digest(b"v").to_vec()});
    let delta = json!({"namespace":"open","key":[107],"op":{"Put":{"value":[118]}},"stamp":stamp});
    let mut nested = delta.clone();
    let delete = |ns: &str| json!({"Delete":{"namespace":ns,"doc_id":"k"}});
    nested["search_op"] = delete("locked");
    for (path, body) in [
        ("/v2/replication/apply", json!({"delta":nested})),
        (
            "/v2/replication/search_ops",
            json!({"stamp":stamp,"ops":[delete("open"), delete("locked")]}),
        ),
        (
            "/v2/replication/catalog/locked",
            json!({"namespace":"locked","versions":[]}),
        ),
        (
            "/v2/replication/leases",
            json!({"entries":[
                {"key_b64":"AAAABG9wZW5r","record_b64":""},
                {"key_b64":"AAAABmxvY2tlZGs=","record_b64":""}
            ]}),
        ),
    ] {
        let method = if path.contains("catalog") {
            Method::PUT
        } else {
            Method::POST
        };
        let (status, _, _) = http_json(addr, method, path, None, &[], Some(body)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{path}");
    }
    assert!(storage.get("open", b"k").unwrap().is_none());
    let (status, _, _) = http_json(
        addr,
        Method::POST,
        "/v2/replication/apply",
        None,
        &[],
        Some(json!({"delta":delta})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(storage.get("open", b"k").unwrap().unwrap().value, b"v");
    handle.shutdown().await;
}

#[tokio::test]
async fn graph_edge_index_grants_authorize_dynamic_endpoints_without_kv_escalation() {
    use membus::{GraphEdgeEntry, IndexMutations};

    let pin_a = "1".repeat(64);
    let pin_b = "2".repeat(64);
    let fresh_src = "a".repeat(64);
    let fresh_dst = "b".repeat(64);

    let tokens = vec![
        TokenBinding {
            token: "domain-writer".into(),
            principal: Principal {
                id: "domain-writer".into(),
                grants: vec![
                    AclGrant {
                        namespace_pattern: "locked".into(),
                        key_prefix: b"records/mv-main-".to_vec(),
                        permissions: vec![Permission::Write],
                    },
                    AclGrant {
                        namespace_pattern: "locked".into(),
                        key_prefix: b"code-incidence/v2/".to_vec(),
                        permissions: vec![Permission::Write],
                    },
                    AclGrant {
                        namespace_pattern: "locked".into(),
                        key_prefix: b"managed-ai-footprint-v1".to_vec(),
                        permissions: vec![Permission::WriteGraphEdges],
                    },
                    AclGrant {
                        namespace_pattern: "locked".into(),
                        key_prefix: b"managed-ai-footprint-v1-code-semantic".to_vec(),
                        permissions: vec![Permission::WriteGraphEdges],
                    },
                ],
            },
        },
        TokenBinding {
            token: "pinned-research".into(),
            principal: Principal {
                id: "pinned-research".into(),
                grants: vec![
                    AclGrant {
                        namespace_pattern: "other".into(),
                        key_prefix: b"records/".to_vec(),
                        permissions: vec![Permission::Write],
                    },
                    AclGrant {
                        namespace_pattern: "other".into(),
                        key_prefix: pin_a.as_bytes().to_vec(),
                        permissions: vec![Permission::Write],
                    },
                    AclGrant {
                        namespace_pattern: "other".into(),
                        key_prefix: pin_b.as_bytes().to_vec(),
                        permissions: vec![Permission::Write],
                    },
                ],
            },
        },
        TokenBinding {
            token: "operator".into(),
            principal: Principal {
                id: "operator".into(),
                grants: vec![AclGrant {
                    namespace_pattern: "*".into(),
                    key_prefix: vec![],
                    permissions: vec![Permission::Admin],
                }],
            },
        },
    ];

    let config = AuthConfig::selected_writes(["locked".into(), "other".into()], tokens).unwrap();
    let (_dir, storage, server) = server(config);
    let http = server
        .bind_http("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let tcp = server
        .bind_tcp("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let Endpoint::Http(addr) = *http.endpoint() else {
        unreachable!()
    };

    let tx_body = |ns: &str, key: &str, index_id: &str, src: &str, dst: &str| {
        json!({
            "mutations": [{
                "mutation": {
                    "namespace": ns,
                    "key": key.as_bytes().to_vec(),
                    "op": {"Put": {"value": b"payload".to_vec()}}
                },
                "indexes": {
                    "ordered": [],
                    "edges": [{
                        "index_id": index_id,
                        "src_id": src.as_bytes().to_vec(),
                        "rel_label": b"contains".to_vec(),
                        "dst_id": dst.as_bytes().to_vec(),
                        "meta": []
                    }]
                }
            }]
        })
    };

    // 1. Dynamic unpinned 64-hex endpoints succeed on newly minted shard & incidence keys
    //    within authorized (namespace, index_id) over HTTP /v2/tx and /v2/index/graph/owners.
    for (path, key, idx) in [
        (
            "/v2/tx",
            "records/mv-main-gen42-shard",
            "managed-ai-footprint-v1",
        ),
        (
            "/v2/index/graph/owners",
            "code-incidence/v2/posting/fresh",
            "managed-ai-footprint-v1-code-semantic",
        ),
    ] {
        let (status, _, _) = http_json(
            addr,
            Method::POST,
            path,
            Some("domain-writer"),
            &[],
            Some(tx_body("locked", key, idx, &fresh_src, &fresh_dst)),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{path} {idx}");
    }

    // 2. Binary TCP PutIndexed also admits newly minted endpoints within authorized index_id
    //    and denies unauthorized index_id (including prefix-sharing suffix).
    let client = Client::connect(tcp.endpoint()).await.unwrap();
    client.authenticate("domain-writer").await.unwrap();
    let ok_idx = IndexMutations {
        ordered: vec![],
        edges: vec![GraphEdgeEntry {
            index_id: "managed-ai-footprint-v1".into(),
            src_id: fresh_src.as_bytes().to_vec(),
            rel_label: b"observes".to_vec(),
            dst_id: fresh_dst.as_bytes().to_vec(),
            meta: vec![],
        }],
    };
    client
        .put_indexed(
            "locked",
            b"records/mv-main-gen43-tcp",
            b"tcp-payload",
            Ack::Fast,
            membus::ExpectedVersion::Absent,
            Some(ok_idx),
            None,
        )
        .await
        .unwrap();

    let bad_idx = IndexMutations {
        ordered: vec![],
        edges: vec![GraphEdgeEntry {
            index_id: "managed-ai-footprint-v1-products-semantic".into(),
            src_id: fresh_src.as_bytes().to_vec(),
            rel_label: b"observes".to_vec(),
            dst_id: fresh_dst.as_bytes().to_vec(),
            meta: vec![],
        }],
    };
    assert!(matches!(
        client
            .put_indexed(
                "locked",
                b"records/mv-main-gen44-denied",
                b"denied",
                Ack::Fast,
                membus::ExpectedVersion::Absent,
                Some(bad_idx),
                None,
            )
            .await,
        Err(MembusError::Unauthorized(_))
    ));
    assert!(storage
        .get("locked", b"records/mv-main-gen44-denied")
        .unwrap()
        .is_none());

    // 3. Fail-closed denials over HTTP: unauthorized index_id, foreign namespace,
    //    and zero KV/lease/blob escalation from WriteGraphEdges.
    for (method, path, body) in [
        (
            Method::POST,
            "/v2/tx",
            tx_body(
                "locked",
                "records/mv-main-gen45",
                "managed-ai-footprint-v1-extra",
                &fresh_src,
                &fresh_dst,
            ),
        ),
        (
            Method::POST,
            "/v2/tx",
            tx_body(
                "locked",
                "footprint-inbound/spoof",
                "managed-ai-footprint-v1",
                &fresh_src,
                &fresh_dst,
            ),
        ),
        (
            Method::POST,
            "/v2/tx",
            tx_body(
                "other",
                "records/mv-main-gen45",
                "managed-ai-footprint-v1",
                &fresh_src,
                &fresh_dst,
            ),
        ),
        (
            Method::PUT,
            "/v2/kv/locked/managed-ai-footprint-v1",
            json!({"value_utf8": "denied", "expected": "Absent"}),
        ),
        (
            Method::PUT,
            "/v2/kv/locked/unrelated",
            json!({"value_utf8": "denied", "expected": "Absent"}),
        ),
        (
            Method::POST,
            "/v2/leases/acquire",
            json!({"namespace": "locked", "resource": "managed-ai-footprint-v1", "holder": "h", "ttl_ms": 1000}),
        ),
        (Method::PUT, "/v2/blobs/locked", json!({})),
    ] {
        let (status, _, _) =
            http_json(addr, method, path, Some("domain-writer"), &[], Some(body)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{path}");
    }

    // 4. Legacy static endpoint pinning (e.g. research) stays 100% backwards-compatible.
    let (status, _, _) = http_json(
        addr,
        Method::POST,
        "/v2/tx",
        Some("pinned-research"),
        &[],
        Some(tx_body(
            "other",
            "records/research-note",
            "managed-ai-footprint-v1",
            &pin_a,
            &pin_b,
        )),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, _) = http_json(
        addr,
        Method::POST,
        "/v2/tx",
        Some("pinned-research"),
        &[],
        Some(tx_body(
            "other",
            "records/research-note-2",
            "managed-ai-footprint-v1",
            &pin_a,
            &fresh_dst,
        )),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // 5. Admin reload rejects malformed wildcard WriteGraphEdges grants fail-closed.
    let bad_reload = json!({
        "expected_generation": 1,
        "op": {
            "action": "reload",
            "config": {
                "mode": "SelectedWrites",
                "protected_namespaces": ["locked"],
                "tokens": [{
                    "token": "w".repeat(20),
                    "principal": {
                        "id": "wild",
                        "grants": [{
                            "namespace_pattern": "locked",
                            "key_prefix": [],
                            "permissions": ["WriteGraphEdges"]
                        }]
                    }
                }]
            }
        }
    });
    let (status, _, _) = http_json(
        addr,
        Method::POST,
        "/v2/admin/auth",
        Some("operator"),
        &[],
        Some(bad_reload),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    drop(client);
    http.shutdown().await;
    tcp.shutdown().await;
}

#[tokio::test]
async fn admin_maintenance_requires_global_admin_and_executes_flush_compact_trim() {
    let (_dir, storage, server) = server(policy());
    let handle = server
        .bind_http("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let Endpoint::Http(addr) = *handle.endpoint() else {
        unreachable!()
    };

    // Seed several durable mutations so latest_seq advances past 1.
    for i in 0..4 {
        let (status, _, _) = http_json(
            addr,
            Method::PUT,
            &format!("/v2/kv/open/k{i}"),
            None,
            &[],
            Some(json!({"value_utf8": format!("v{i}"), "expected": "Absent"})),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }
    let latest = storage.latest_seq();
    assert!(latest >= 4);

    // Register a search:checkpoint watermark at seq 2 so safe trim respects it.
    let mut wm_bytes = [0u8; 16];
    wm_bytes[..8].copy_from_slice(&storage.epoch().to_be_bytes());
    wm_bytes[8..].copy_from_slice(&2u64.to_be_bytes());
    storage
        .meta_put(b"search:checkpoint", &wm_bytes, true)
        .unwrap();

    // Anonymous, reader, writer, and unknown credentials must all fail closed (401).
    for token in [None, Some("reader"), Some("writer"), Some("unknown")] {
        for op in [
            json!({"op": {"action": "watermarks"}}),
            json!({"op": {"action": "flush"}}),
            json!({"op": {"action": "compact"}}),
            json!({"op": {"action": "trim_log", "keep_from_seq": 2}}),
        ] {
            let (status, _, _) = http_json(
                addr,
                Method::POST,
                "/v2/admin/maintenance",
                token,
                &[],
                Some(op),
            )
            .await;
            assert_eq!(status, StatusCode::UNAUTHORIZED);
        }
    }

    // Global Admin can inspect watermarks, flush all CFs, and compact all CFs.
    let (status, _, parsed) = http_json(
        addr,
        Method::POST,
        "/v2/admin/maintenance",
        Some("operator"),
        &[],
        Some(json!({"op": {"action": "watermarks"}})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(parsed["action"], "watermarks");
    assert_eq!(parsed["latest_seq"], latest);
    assert_eq!(parsed["log_horizon_seq"], 0);
    assert_eq!(parsed["watermarks"][0]["name"], "search:checkpoint");
    assert_eq!(parsed["watermarks"][0]["seq"], 2);

    for action in ["flush", "compact"] {
        let (status, _, parsed) = http_json(
            addr,
            Method::POST,
            "/v2/admin/maintenance",
            Some("operator"),
            &[],
            Some(json!({"op": {"action": action}})),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{action}");
        assert_eq!(parsed["action"], action);
    }

    // Safe trim_log (force=false) past active watermark (seq 2) fails with 409 Conflict.
    let (status, _, _) = http_json(
        addr,
        Method::POST,
        "/v2/admin/maintenance",
        Some("operator"),
        &[],
        Some(json!({"op": {"action": "trim_log", "keep_from_seq": 4}})),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(storage.log_horizon_seq(), 0);

    // Safe trim_log within active watermark (keep_from_seq=3 -> horizon=2) succeeds.
    let (status, _, parsed) = http_json(
        addr,
        Method::POST,
        "/v2/admin/maintenance",
        Some("operator"),
        &[],
        Some(json!({"op": {"action": "trim_log", "keep_from_seq": 3}})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(parsed["action"], "trim_log");
    assert_eq!(parsed["log_horizon_seq"], 2);

    // Explicit force=true advances past the watermark when operator overrides.
    let (status, _, parsed) = http_json(
        addr,
        Method::POST,
        "/v2/admin/maintenance",
        Some("operator"),
        &[],
        Some(json!({"op": {"action": "trim_log", "keep_from_seq": latest, "force": true}})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(parsed["action"], "trim_log");
    assert_eq!(parsed["log_horizon_seq"], latest - 1);

    handle.shutdown().await;
}

#[tokio::test]
async fn admin_delete_cas_blobs_enforces_global_admin_caps_validation_and_gc() {
    let hex_of = |d: &[u8; 32]| d.iter().map(|b| format!("{b:02x}")).collect::<String>();

    let (_dir, storage, server) = server(policy());
    let handle = server
        .bind_http("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let Endpoint::Http(addr) = *handle.endpoint() else {
        unreachable!()
    };

    let d1 = storage
        .put_cas_blob("locked", b"legacy-blob-one", Ack::Flush)
        .unwrap();
    let d2 = storage
        .put_cas_blob("locked", b"legacy-blob-two", Ack::Flush)
        .unwrap();
    let keep = storage
        .put_cas_blob("locked", b"retained-blob", Ack::Flush)
        .unwrap();
    // Same digest stored in a separate namespace must remain untouched.
    let other_d1 = storage
        .put_cas_blob("other", b"legacy-blob-one", Ack::Flush)
        .unwrap();
    assert_eq!(d1, other_d1);

    let h1 = hex_of(&d1);
    let h2 = hex_of(&d2);
    let h_keep = hex_of(&keep);
    let h_missing = "0".repeat(64);

    // 1. Non-admin callers are refused (401 Unauthorized) for both delete_cas_blobs & compact_cas.
    for token in [None, Some("reader"), Some("writer"), Some("unknown")] {
        for op in [
            json!({"op": {"action": "delete_cas_blobs", "namespace": "locked", "digests": [&h1]}}),
            json!({"op": {"action": "compact_cas"}}),
        ] {
            let (status, _, _) = http_json(
                addr,
                Method::POST,
                "/v2/admin/maintenance",
                token,
                &[],
                Some(op),
            )
            .await;
            assert_eq!(status, StatusCode::UNAUTHORIZED);
        }
    }

    // 2. Malformed, empty, duplicate, and over-cap (>256) batches fail closed with 400 Bad Request.
    let over_cap: Vec<String> = (0..257).map(|i| format!("{i:064x}")).collect();
    for bad in [
        json!({"op": {"action": "delete_cas_blobs", "namespace": "locked", "digests": []}}),
        json!({"op": {"action": "delete_cas_blobs", "namespace": "locked", "digests": over_cap}}),
        json!({"op": {"action": "delete_cas_blobs", "namespace": "locked", "digests": ["not-hex"]}}),
        json!({"op": {"action": "delete_cas_blobs", "namespace": "locked", "digests": ["A".repeat(64)]}}),
        json!({"op": {"action": "delete_cas_blobs", "namespace": "locked", "digests": ["a".repeat(63)]}}),
        json!({"op": {"action": "delete_cas_blobs", "namespace": "locked", "digests": [&h1, &h1]}}),
    ] {
        let (status, _, _) = http_json(
            addr,
            Method::POST,
            "/v2/admin/maintenance",
            Some("operator"),
            &[],
            Some(bad),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    // 3. Global Admin deletes targeted digests in "locked" only, returning exact deleted/missing counts.
    let (status, _, parsed) = http_json(
        addr,
        Method::POST,
        "/v2/admin/maintenance",
        Some("operator"),
        &[],
        Some(json!({
            "op": {
                "action": "delete_cas_blobs",
                "namespace": "locked",
                "digests": [&h1, &h2, &h_missing]
            }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(parsed["action"], "delete_cas_blobs");
    assert_eq!(parsed["deleted"], 2);
    assert_eq!(parsed["missing"], 1);

    assert!(!storage.has_cas_blob("locked", &d1).unwrap());
    assert!(!storage.has_cas_blob("locked", &d2).unwrap());
    assert_eq!(
        storage.get_cas_blob("locked", &keep).unwrap().as_deref(),
        Some(b"retained-blob".as_slice())
    );
    assert_eq!(
        storage.get_cas_blob("other", &other_d1).unwrap().as_deref(),
        Some(b"legacy-blob-one".as_slice())
    );

    // 4. Idempotent repeat reports 0 deleted / 3 missing, and compact_cas runs cleanly.
    let (status, _, parsed) = http_json(
        addr,
        Method::POST,
        "/v2/admin/maintenance",
        Some("operator"),
        &[],
        Some(json!({
            "op": {
                "action": "delete_cas_blobs",
                "namespace": "locked",
                "digests": [&h1, &h2, &h_missing]
            }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(parsed["deleted"], 0);
    assert_eq!(parsed["missing"], 3);

    let (status, _, parsed) = http_json(
        addr,
        Method::POST,
        "/v2/admin/maintenance",
        Some("operator"),
        &[],
        Some(json!({"op": {"action": "compact_cas"}})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(parsed["action"], "compact_cas");
    assert_eq!(
        storage.get_cas_blob("locked", &keep).unwrap().as_deref(),
        Some(b"retained-blob".as_slice())
    );
    assert_eq!(
        storage.get_cas_blob("other", &other_d1).unwrap().as_deref(),
        Some(b"legacy-blob-one".as_slice())
    );
    assert!(storage.get_cas_blob("locked", &d1).unwrap().is_none());
    assert!(h_keep.len() == 64);

    handle.shutdown().await;
}

#[tokio::test]
async fn selected_writes_scoped_catalog_index_declaration() {
    use base64::Engine as _;
    use sha2::{Digest, Sha256};

    let config = AuthConfig::selected_writes(
        ["locked".into(), "other".into()],
        vec![
            TokenBinding {
                token: "operator".into(),
                principal: Principal {
                    id: "operator".into(),
                    grants: vec![AclGrant {
                        namespace_pattern: "*".into(),
                        key_prefix: vec![],
                        permissions: vec![Permission::Admin],
                    }],
                },
            },
            TokenBinding {
                token: "index-writer".into(),
                principal: Principal {
                    id: "index-writer".into(),
                    grants: vec![
                        AclGrant {
                            namespace_pattern: "locked".into(),
                            key_prefix: b"records/".to_vec(),
                            permissions: vec![Permission::Write],
                        },
                        AclGrant {
                            namespace_pattern: "locked".into(),
                            key_prefix: b"idx-alpha-v1".to_vec(),
                            permissions: vec![Permission::WriteGraphEdges],
                        },
                    ],
                },
            },
            TokenBinding {
                token: "prefix-only".into(),
                principal: Principal {
                    id: "prefix-only".into(),
                    grants: vec![AclGrant {
                        namespace_pattern: "locked".into(),
                        key_prefix: b"records/".to_vec(),
                        permissions: vec![Permission::Write],
                    }],
                },
            },
            TokenBinding {
                token: "ns-writer".into(),
                principal: Principal {
                    id: "ns-writer".into(),
                    grants: vec![AclGrant {
                        namespace_pattern: "other".into(),
                        key_prefix: vec![],
                        permissions: vec![Permission::Write],
                    }],
                },
            },
            TokenBinding {
                token: "monitor".into(),
                principal: Principal {
                    id: "monitor".into(),
                    grants: vec![],
                },
            },
        ],
    )
    .unwrap();

    let (_dir, _storage, server) = server(config);
    let handle = server
        .bind_http("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let Endpoint::Http(addr) = *handle.endpoint() else {
        unreachable!()
    };

    let schema_bytes = br#"{"declared_indexes":["base-footprint-v1"],"format":"demo/1"}"#;
    let schema_b64 = base64::engine::general_purpose::STANDARD.encode(schema_bytes);
    let schema_sha: Vec<u8> = Sha256::digest(schema_bytes).to_vec();
    for ns in ["locked", "other", "open"] {
        let token = if ns == "open" { None } else { Some("operator") };
        let (st, _, _) = http_json(
            addr,
            Method::POST,
            "/v2/catalog/collections",
            token,
            &[],
            Some(json!({
                "expected_version": null,
                "descriptor": {
                    "namespace": ns,
                    "store_profile": "Mixed",
                    "schema_version": 1,
                    "schema_sha256": schema_sha,
                    "schema_bytes": schema_b64,
                    "declared_indexes": [{
                        "index_id": "base-footprint-v1",
                        "kind": "Graph",
                        "description": "Base footprint"
                    }],
                    "retention_policy": {"max_age_secs": null, "max_entries": null},
                    "migration_state": "Active",
                    "compatible_versions": [1],
                    "compatibility_mode": "Strict"
                }
            })),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "seed {ns}");
    }

    let alpha_req = json!({
        "indexes": [{
            "index_id": "idx-alpha-v1",
            "kind": "Graph",
            "description": "Alpha semantic graph"
        }]
    });

    // 1. Exact WriteGraphEdges principal declares its authorized index without Admin.
    let (st, _, body) = http_json(
        addr,
        Method::POST,
        "/v2/catalog/collections/locked/indexes",
        Some("index-writer"),
        &[],
        Some(alpha_req.clone()),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "declare idx-alpha-v1: {body}");
    assert_eq!(body["schema_version"], 2);
    assert_eq!(body["declared_indexes"].as_array().unwrap().len(), 2);
    let synced_schema_raw = base64::engine::general_purpose::STANDARD
        .decode(body["schema_bytes"].as_str().unwrap())
        .unwrap();
    let synced_schema: Value = serde_json::from_slice(&synced_schema_raw).unwrap();
    assert_eq!(
        synced_schema["declared_indexes"],
        json!(["base-footprint-v1", "idx-alpha-v1"])
    );
    let expected_sha: Vec<u8> = Sha256::digest(&synced_schema_raw).to_vec();
    let actual_sha: Vec<u8> = body["schema_sha256"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_u64().unwrap() as u8)
        .collect();
    assert_eq!(actual_sha, expected_sha);

    // 2. Identical re-declaration is idempotent (no version bump).
    let (st, _, body) = http_json(
        addr,
        Method::POST,
        "/v2/catalog/collections/locked/indexes",
        Some("index-writer"),
        &[],
        Some(alpha_req.clone()),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body["schema_version"], 2);

    // 3. Conflicting re-declaration fails closed with 409 Conflict.
    let (st, _, _) = http_json(
        addr,
        Method::POST,
        "/v2/catalog/collections/locked/indexes",
        Some("index-writer"),
        &[],
        Some(json!({
            "indexes": [{
                "index_id": "idx-alpha-v1",
                "kind": "Ordered",
                "description": "Conflicting kind"
            }]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);

    // 4. Unauthorized index, foreign namespace, prefix-only writer, monitor, and anonymous fail closed.
    for (path, token, payload) in [
        (
            "/v2/catalog/collections/locked/indexes",
            Some("index-writer"),
            json!({"indexes": [{"index_id": "idx-beta-v1", "kind": "Graph", "description": "Denied"}]}),
        ),
        (
            "/v2/catalog/collections/other/indexes",
            Some("index-writer"),
            alpha_req.clone(),
        ),
        (
            "/v2/catalog/collections/locked/indexes",
            Some("prefix-only"),
            alpha_req.clone(),
        ),
        (
            "/v2/catalog/collections/locked/indexes",
            Some("monitor"),
            alpha_req.clone(),
        ),
        (
            "/v2/catalog/collections/locked/indexes",
            None,
            alpha_req.clone(),
        ),
    ] {
        let (st, _, _) =
            http_json(addr, Method::POST, path, token, &[], Some(payload)).await;
        assert_eq!(st, StatusCode::UNAUTHORIZED, "{path} {token:?}");
    }

    // 5. Namespace-wide Write principal declares indexes on its protected namespace.
    let (st, _, body) = http_json(
        addr,
        Method::POST,
        "/v2/catalog/collections/other/indexes",
        Some("ns-writer"),
        &[],
        Some(json!({
            "indexes": [{
                "index_id": "idx-other-v1",
                "kind": "Graph",
                "description": "Other protected graph"
            }]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "ns-writer: {body}");
    assert_eq!(body["schema_version"], 2);

    // 6. Unprotected namespace succeeds without auth, and historical v1 remains archived.
    let (st, _, body) = http_json(
        addr,
        Method::POST,
        "/v2/catalog/collections/open/indexes",
        None,
        &[],
        Some(alpha_req),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "open: {body}");
    assert_eq!(body["schema_version"], 2);

    let (st, _, v1) = http_json(
        addr,
        Method::GET,
        "/v2/catalog/collections/locked/versions/1",
        None,
        &[],
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(v1["declared_indexes"].as_array().unwrap().len(), 1);

    let (st, _, list) = http_json(
        addr,
        Method::GET,
        "/v2/catalog/collections",
        None,
        &[],
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let cols = list.as_array().unwrap();
    let locked = cols.iter().find(|c| c["namespace"] == "locked").unwrap();
    let ids: Vec<&str> = locked["declared_indexes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["index_id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, vec!["base-footprint-v1", "idx-alpha-v1"]);

    handle.shutdown().await;
}
