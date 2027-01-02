use std::sync::Arc;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Method, Request, StatusCode};
use hyper_util::rt::TokioIo;
use membus::{
    Ack, AclGrant, AuthConfig, Client, Endpoint, ExpectedVersion, IndexMutations, IndexedMutation,
    MembusError, MembusServer, MutationOp, OrderedIndexEntry, OrderedIndexVersionGuard,
    OrderedKeyFilter, OrderedQueryOptions, Permission, Principal, ReplicatedDelta,
    ReplicationStamp, RocksDbStorage, ServerConfig, SignalBroker, SignalConfig, SignalPublisher,
    SignalRing, StorageConfig, StorageEngine, TokenBinding, WriteMutation, WriteOptions,
};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tokio::net::TcpStream;

fn build_server(dir: &TempDir, auth: Option<AuthConfig>) -> (Arc<RocksDbStorage>, MembusServer) {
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
    let mut server = MembusServer::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        broker,
        ServerConfig::default(),
    );
    if let Some(a) = auth {
        server = server.with_auth(a);
    }
    (storage, server)
}

async fn http_json(
    addr: std::net::SocketAddr,
    method: Method,
    path: &str,
    headers: &[(&str, &str)],
    body: serde_json::Value,
) -> (StatusCode, serde_json::Value) {
    let stream = TcpStream::connect(addr).await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header("host", addr.to_string())
        .header("content-type", "application/json");
    for (k, v) in headers {
        builder = builder.header(*k, *v);
    }
    let req = builder
        .body(Full::new(Bytes::from(serde_json::to_vec(&body).unwrap())))
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    let status = resp.status();
    let raw = resp.into_body().collect().await.unwrap().to_bytes();
    let json = serde_json::from_slice(&raw)
        .unwrap_or_else(|_| serde_json::json!({ "raw": String::from_utf8_lossy(&raw) }));
    (status, json)
}

#[tokio::test]
async fn http_ordered_index_version_guard_blocks_stale_tx_on_native_put_and_delete() {
    let dir = TempDir::new().unwrap();
    let (storage, server) = build_server(&dir, None);
    let handle = server
        .bind_http("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let Endpoint::Http(addr) = *handle.endpoint() else {
        panic!("expected http endpoint");
    };

    // 1. Untouched index reports index_version == 0.
    let (st, page0) = http_json(
        addr,
        Method::POST,
        "/v2/index/ordered/query",
        &[],
        serde_json::json!({"namespace": "coord", "index_id": "members", "limit": 16}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{page0}");
    assert_eq!(page0["index_version"], 0);

    // 2. Guarded /v2/tx against expected_version=0 succeeds and adds first member -> version=1.
    let (st, tx1) = http_json(
        addr,
        Method::POST,
        "/v2/tx",
        &[],
        serde_json::json!({
            "ack": "Flush",
            "ordered_index_guards": [{"namespace": "coord", "index_id": "members", "expected_version": 0}],
            "mutations": [{
                "mutation": {"namespace": "coord", "key": b"m1".to_vec(), "op": {"Put": {"value": b"v1".to_vec()}}},
                "indexes": {"ordered": [{"index_id": "members", "sort_key": b"001".to_vec(), "summary": b"s1".to_vec()}], "edges": []}
            }]
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{tx1}");

    let (st, page1) = http_json(
        addr,
        Method::POST,
        "/v2/index/ordered/query",
        &[],
        serde_json::json!({"namespace": "coord", "index_id": "members", "limit": 16}),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(page1["index_version"], 1);
    assert_eq!(page1["entries"].as_array().unwrap().len(), 1);

    // 3. Unrelated plain KV PUT & unrelated ordered index PUT do NOT advance 'members'.
    let (st, _) = http_json(
        addr,
        Method::PUT,
        "/v2/kv/coord/plain",
        &[],
        serde_json::json!({"value_utf8": "plain", "ack": "Flush"}),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _) = http_json(
        addr,
        Method::PUT,
        "/v2/kv/coord/other_idx_key",
        &[],
        serde_json::json!({
            "value_utf8": "other",
            "ack": "Flush",
            "indexes": {"ordered": [{"index_id": "other_index", "sort_key": b"a".to_vec(), "summary": b"x".to_vec()}], "edges": []}
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, tx_unrelated_ok) = http_json(
        addr,
        Method::POST,
        "/v2/tx",
        &[],
        serde_json::json!({
            "ack": "Flush",
            "ordered_index_guards": [{"namespace": "coord", "index_id": "members", "expected_version": 1}],
            "mutations": [{
                "mutation": {"namespace": "coord", "key": b"marker1".to_vec(), "op": {"Put": {"value": b"ok".to_vec()}}}
            }]
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{tx_unrelated_ok}");

    // 4. Independent native HTTP PUT adding a member to 'members' bumps version 1 -> 2.
    let (st, _) = http_json(
        addr,
        Method::PUT,
        "/v2/kv/coord/m2",
        &[],
        serde_json::json!({
            "value_utf8": "v2",
            "ack": "Flush",
            "indexes": {"ordered": [{"index_id": "members", "sort_key": b"002".to_vec(), "summary": b"s2".to_vec()}], "edges": []}
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Stale /v2/tx carrying expected_version=1 MUST be rejected with 409 conflict.
    let (st, conflict_put) = http_json(
        addr,
        Method::POST,
        "/v2/tx",
        &[],
        serde_json::json!({
            "ack": "Flush",
            "ordered_index_guards": [{"namespace": "coord", "index_id": "members", "expected_version": 1}],
            "mutations": [{
                "mutation": {"namespace": "coord", "key": b"should_not_exist".to_vec(), "op": {"Put": {"value": b"bad".to_vec()}}}
            }]
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{conflict_put}");
    assert_eq!(conflict_put["error"], "conflict");
    assert!(storage.get("coord", b"should_not_exist").unwrap().is_none());

    // 5. Independent native HTTP DELETE of indexed key m2 bumps version 2 -> 3.
    let (st, _) = http_json(
        addr,
        Method::DELETE,
        "/v2/kv/coord/m2",
        &[],
        serde_json::json!({"ack": "Flush"}),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, page3) = http_json(
        addr,
        Method::POST,
        "/v2/index/ordered/query",
        &[],
        serde_json::json!({"namespace": "coord", "index_id": "members", "limit": 16}),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(page3["index_version"], 3);

    // Stale /v2/tx carrying expected_version=2 MUST fail 409 conflict.
    let (st, conflict_del) = http_json(
        addr,
        Method::POST,
        "/v2/tx",
        &[],
        serde_json::json!({
            "ack": "Flush",
            "ordered_index_guards": [{"namespace": "coord", "index_id": "members", "expected_version": 2}],
            "mutations": [{
                "mutation": {"namespace": "coord", "key": b"after_del_stale".to_vec(), "op": {"Put": {"value": b"bad".to_vec()}}}
            }]
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{conflict_del}");
    assert!(storage.get("coord", b"after_del_stale").unwrap().is_none());

    // 6. Idempotency replay & conflict when ordered_index_guards differ.
    let idem_headers = [("x-membus-idempotency-key", "tx-ordver-idem-1")];
    let body_v3 = serde_json::json!({
        "ack": "Flush",
        "ordered_index_guards": [{"namespace": "coord", "index_id": "members", "expected_version": 3}],
        "mutations": [{
            "mutation": {"namespace": "coord", "key": b"idem_target".to_vec(), "op": {"Put": {"value": b"yes".to_vec()}}},
            "indexes": {"ordered": [{"index_id": "members", "sort_key": b"003".to_vec(), "summary": b"s3".to_vec()}], "edges": []}
        }]
    });
    let (st1, r1) = http_json(addr, Method::POST, "/v2/tx", &idem_headers, body_v3.clone()).await;
    assert_eq!(st1, StatusCode::OK, "{r1}");
    let (st2, r2) = http_json(addr, Method::POST, "/v2/tx", &idem_headers, body_v3).await;
    assert_eq!(st2, StatusCode::OK, "{r2}");
    assert_eq!(r2["seq"], r1["seq"]);
    assert_eq!(r2["idempotent_replay"], true);

    // Same idempotency key with DIFFERENT ordered_index_guards MUST return 409 idempotency_conflict!
    let body_diff = serde_json::json!({
        "ack": "Flush",
        "ordered_index_guards": [{"namespace": "coord", "index_id": "members", "expected_version": 4}],
        "mutations": [{
            "mutation": {"namespace": "coord", "key": b"idem_target".to_vec(), "op": {"Put": {"value": b"yes".to_vec()}}},
            "indexes": {"ordered": [{"index_id": "members", "sort_key": b"003".to_vec(), "summary": b"s3".to_vec()}], "edges": []}
        }]
    });
    let (st3, r3) = http_json(addr, Method::POST, "/v2/tx", &idem_headers, body_diff).await;
    assert_eq!(st3, StatusCode::CONFLICT, "{r3}");
    assert_eq!(r3["error"], "idempotency_conflict");

    handle.shutdown().await;
}

#[tokio::test]
async fn ordered_index_version_guard_requires_read_permission() {
    let dir = TempDir::new().unwrap();
    let auth = AuthConfig::enforced(vec![TokenBinding {
        token: "tok-ordver-wo".to_owned(),
        principal: Principal {
            id: "writer-only".to_owned(),
            grants: vec![AclGrant {
                namespace_pattern: "sec".to_owned(),
                key_prefix: Vec::new(),
                permissions: vec![Permission::Write],
            }],
        },
    }]);
    let (_storage, server) = build_server(&dir, Some(auth));
    let handle = server
        .bind_http("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let Endpoint::Http(addr) = *handle.endpoint() else {
        panic!("expected http endpoint");
    };

    let (st, body) = http_json(
        addr,
        Method::POST,
        "/v2/tx",
        &[("authorization", "Bearer tok-ordver-wo")],
        serde_json::json!({
            "ack": "Flush",
            "ordered_index_guards": [{"namespace": "sec", "index_id": "members", "expected_version": 0}],
            "mutations": [{
                "mutation": {"namespace": "sec", "key": b"k".to_vec(), "op": {"Put": {"value": b"v".to_vec()}}}
            }]
        }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{body}");

    handle.shutdown().await;
}

#[tokio::test]
async fn binary_ordered_index_version_guard_and_options_parity() {
    let dir = TempDir::new().unwrap();
    let (_storage, server) = build_server(&dir, None);
    let handle = server
        .bind_tcp("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let client = Client::connect(handle.endpoint()).await.unwrap();

    let p0 = client
        .query_ordered_index("bin", "idx", OrderedQueryOptions::default(), None)
        .await
        .unwrap();
    assert_eq!(p0.index_version, 0);

    client
        .commit_indexed_tx_with_guards(
            vec![],
            vec![],
            vec![OrderedIndexVersionGuard {
                namespace: "bin".to_owned(),
                index_id: "idx".to_owned(),
                expected_version: 0,
            }],
            vec![IndexedMutation {
                mutation: WriteMutation {
                    namespace: "bin".to_owned(),
                    key: b"k1".to_vec(),
                    op: MutationOp::Put {
                        value: b"v1".to_vec(),
                    },
                },
                indexes: Some(IndexMutations {
                    ordered: vec![OrderedIndexEntry {
                        index_id: "idx".to_owned(),
                        sort_key: b"001".to_vec(),
                        summary: b"s1".to_vec(),
                    }],
                    edges: vec![],
                }),
                search_op: None,
            }],
            Ack::Flush,
        )
        .await
        .unwrap();

    let p1 = client
        .query_ordered_index("bin", "idx", OrderedQueryOptions::default(), None)
        .await
        .unwrap();
    assert_eq!(p1.index_version, 1);

    // Stale expected_version=0 fails with Conflict.
    let err = client
        .commit_indexed_tx_with_guards_options(
            vec![],
            vec![],
            vec![OrderedIndexVersionGuard {
                namespace: "bin".to_owned(),
                index_id: "idx".to_owned(),
                expected_version: 0,
            }],
            vec![IndexedMutation {
                mutation: WriteMutation {
                    namespace: "bin".to_owned(),
                    key: b"k2".to_vec(),
                    op: MutationOp::Put {
                        value: b"v2".to_vec(),
                    },
                },
                indexes: None,
                search_op: None,
            }],
            Ack::Flush,
            WriteOptions {
                idempotency_key: Some("bin-ordver-stale".to_owned()),
                role_epoch: None,
            },
        )
        .await
        .expect_err("stale binary ordered index guard must conflict");
    assert!(matches!(err, MembusError::Conflict { .. }), "{err:?}");
    assert!(client.get("bin", b"k2").await.unwrap().is_none());

    // Fresh expected_version=1 with idempotency key succeeds and replays cleanly.
    let opts = WriteOptions {
        idempotency_key: Some("bin-ordver-ok".to_owned()),
        role_epoch: None,
    };
    let c1 = client
        .commit_indexed_tx_with_guards_options(
            vec![],
            vec![],
            vec![OrderedIndexVersionGuard {
                namespace: "bin".to_owned(),
                index_id: "idx".to_owned(),
                expected_version: 1,
            }],
            vec![IndexedMutation {
                mutation: WriteMutation {
                    namespace: "bin".to_owned(),
                    key: b"k2".to_vec(),
                    op: MutationOp::Put {
                        value: b"v2".to_vec(),
                    },
                },
                indexes: Some(IndexMutations {
                    ordered: vec![OrderedIndexEntry {
                        index_id: "idx".to_owned(),
                        sort_key: b"002".to_vec(),
                        summary: b"s2".to_vec(),
                    }],
                    edges: vec![],
                }),
                search_op: None,
            }],
            Ack::Flush,
            opts.clone(),
        )
        .await
        .unwrap();
    let c2 = client
        .commit_indexed_tx_with_guards_options(
            vec![],
            vec![],
            vec![OrderedIndexVersionGuard {
                namespace: "bin".to_owned(),
                index_id: "idx".to_owned(),
                expected_version: 1,
            }],
            vec![IndexedMutation {
                mutation: WriteMutation {
                    namespace: "bin".to_owned(),
                    key: b"k2".to_vec(),
                    op: MutationOp::Put {
                        value: b"v2".to_vec(),
                    },
                },
                indexes: Some(IndexMutations {
                    ordered: vec![OrderedIndexEntry {
                        index_id: "idx".to_owned(),
                        sort_key: b"002".to_vec(),
                        summary: b"s2".to_vec(),
                    }],
                    edges: vec![],
                }),
                search_op: None,
            }],
            Ack::Flush,
            opts,
        )
        .await
        .unwrap();
    assert_eq!(c2.seq, c1.seq);

    let p2 = client
        .query_ordered_index(
            "bin",
            "idx",
            OrderedQueryOptions {
                filter: OrderedKeyFilter::Range {
                    start: b"zzz".to_vec(),
                    end: b"aaa".to_vec(),
                },
                ..OrderedQueryOptions::default()
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(p2.entries.len(), 0);
    assert_eq!(p2.index_version, 2);

    handle.shutdown().await;
}

#[test]
fn ordered_index_version_maintains_checkpoint_and_replicated_delta_parity() {
    let dir_a = TempDir::new().unwrap();
    let dir_ckpt = TempDir::new().unwrap();
    let ckpt_path = dir_ckpt.path().join("slot_b");

    let slot_a = RocksDbStorage::open(
        dir_a.path(),
        StorageConfig::default(),
        Arc::new(membus::NoopPublisher),
    )
    .unwrap();

    // Primary writes first ordered index entry -> index_version = 1.
    let idx1 = IndexMutations {
        ordered: vec![OrderedIndexEntry {
            index_id: "tasks".to_owned(),
            sort_key: b"001".to_vec(),
            summary: b"t1".to_vec(),
        }],
        edges: vec![],
    };
    slot_a
        .put_indexed(
            "rep",
            b"t1",
            b"one",
            Ack::Flush,
            ExpectedVersion::Any,
            Some(&idx1),
            None,
        )
        .unwrap();

    // Seed slot_b from checkpoint of slot_a -> inherits index_version = 1.
    slot_a.create_checkpoint(&ckpt_path).unwrap();
    let slot_b = RocksDbStorage::open(
        &ckpt_path,
        StorageConfig::default(),
        Arc::new(membus::NoopPublisher),
    )
    .unwrap();
    let snap_b1 = slot_b.open_snapshot().unwrap();
    assert_eq!(
        slot_b
            .query_ordered_index(&snap_b1, "rep", "tasks", &OrderedQueryOptions::default())
            .unwrap()
            .index_version,
        1
    );

    // Apply replicated delta for second ordered entry on slot_b -> advances index_version 1 -> 2.
    let val2 = b"two".to_vec();
    let delta = ReplicatedDelta {
        namespace: "rep".to_owned(),
        key: b"t2".to_vec(),
        op: MutationOp::Put {
            value: val2.clone(),
        },
        preserve_indexes: false,
        indexes: Some(IndexMutations {
            ordered: vec![OrderedIndexEntry {
                index_id: "tasks".to_owned(),
                sort_key: b"002".to_vec(),
                summary: b"t2".to_vec(),
            }],
            edges: vec![],
        }),
        search_op: None,
        stamp: ReplicationStamp {
            timestamp_ms: 1_700_000_000_123,
            origin_node_id: "slot-a".to_owned(),
            origin_seq: 2,
            value_sha256: Sha256::digest(&val2).into(),
        },
        idempotency_receipt: None,
    };
    let r1 = slot_b
        .apply_replicated_delta("slot-b", &delta, Ack::Flush)
        .unwrap();
    assert!(r1.applied);
    // Replaying the same duplicate delta MUST NOT spuriously bump index_version!
    let r2 = slot_b
        .apply_replicated_delta("slot-b", &delta, Ack::Flush)
        .unwrap();
    assert!(!r2.applied);

    let snap_b2 = slot_b.open_snapshot().unwrap();
    assert_eq!(
        slot_b
            .query_ordered_index(&snap_b2, "rep", "tasks", &OrderedQueryOptions::default())
            .unwrap()
            .index_version,
        2
    );

    // After cutover to slot_b: stale expected_version=1 MUST conflict; expected_version=2 commits.
    let stale = slot_b.commit_indexed_tx_idempotent_with_guards(
        &[],
        &[],
        &[OrderedIndexVersionGuard {
            namespace: "rep".to_owned(),
            index_id: "tasks".to_owned(),
            expected_version: 1,
        }],
        &[IndexedMutation {
            mutation: WriteMutation {
                namespace: "rep".to_owned(),
                key: b"post_cutover_stale".to_vec(),
                op: MutationOp::Put {
                    value: b"no".to_vec(),
                },
            },
            indexes: None,
            search_op: None,
        }],
        Ack::Flush,
        None,
    );
    assert!(matches!(stale, Err(MembusError::Conflict { .. })));

    slot_b
        .commit_indexed_tx_idempotent_with_guards(
            &[],
            &[],
            &[OrderedIndexVersionGuard {
                namespace: "rep".to_owned(),
                index_id: "tasks".to_owned(),
                expected_version: 2,
            }],
            &[IndexedMutation {
                mutation: WriteMutation {
                    namespace: "rep".to_owned(),
                    key: b"post_cutover_ok".to_vec(),
                    op: MutationOp::Put {
                        value: b"yes".to_vec(),
                    },
                },
                indexes: None,
                search_op: None,
            }],
            Ack::Flush,
            None,
        )
        .unwrap();
}

#[test]
fn concurrent_native_put_and_guarded_tx_are_linearizable() {
    let dir = TempDir::new().unwrap();
    let storage = Arc::new(
        RocksDbStorage::open(
            dir.path(),
            StorageConfig::default(),
            Arc::new(membus::NoopPublisher),
        )
        .unwrap(),
    );

    // Run 30 concurrent races between native PUT mutating 'members' and guarded tx checking current version.
    for round in 0..30u64 {
        let snap = storage.open_snapshot().unwrap();
        let observed = storage
            .query_ordered_index(&snap, "race", "members", &OrderedQueryOptions::default())
            .unwrap()
            .index_version;
        let barrier = Arc::new(std::sync::Barrier::new(2));

        let s1 = Arc::clone(&storage);
        let b1 = Arc::clone(&barrier);
        let t_native = std::thread::spawn(move || {
            b1.wait();
            let idx = IndexMutations {
                ordered: vec![OrderedIndexEntry {
                    index_id: "members".to_owned(),
                    sort_key: format!("n{round:04}").into_bytes(),
                    summary: b"native".to_vec(),
                }],
                edges: vec![],
            };
            s1.put_indexed(
                "race",
                format!("native-{round}").as_bytes(),
                b"n",
                Ack::Fast,
                ExpectedVersion::Any,
                Some(&idx),
                None,
            )
            .unwrap();
        });

        let s2 = Arc::clone(&storage);
        let b2 = Arc::clone(&barrier);
        let t_tx = std::thread::spawn(move || {
            b2.wait();
            s2.commit_indexed_tx_idempotent_with_guards(
                &[],
                &[],
                &[OrderedIndexVersionGuard {
                    namespace: "race".to_owned(),
                    index_id: "members".to_owned(),
                    expected_version: observed,
                }],
                &[IndexedMutation {
                    mutation: WriteMutation {
                        namespace: "race".to_owned(),
                        key: format!("tx-{round}").as_bytes().to_vec(),
                        op: MutationOp::Put {
                            value: b"tx".to_vec(),
                        },
                    },
                    indexes: Some(IndexMutations {
                        ordered: vec![OrderedIndexEntry {
                            index_id: "members".to_owned(),
                            sort_key: format!("t{round:04}").into_bytes(),
                            summary: b"tx".to_vec(),
                        }],
                        edges: vec![],
                    }),
                    search_op: None,
                }],
                Ack::Fast,
                None,
            )
        });

        t_native.join().unwrap();
        let tx_res = t_tx.join().unwrap();
        let snap_after = storage.open_snapshot().unwrap();
        let after = storage
            .query_ordered_index(
                &snap_after,
                "race",
                "members",
                &OrderedQueryOptions::default(),
            )
            .unwrap()
            .index_version;
        match tx_res {
            Ok(_) => assert_eq!(after, observed + 2),
            Err(MembusError::Conflict { .. }) => {
                assert_eq!(after, observed + 1);
                assert!(storage
                    .get("race", format!("tx-{round}").as_bytes())
                    .unwrap()
                    .is_none());
            }
            Err(other) => panic!("unexpected error in race round {round}: {other:?}"),
        }
    }
}

#[test]
fn disjoint_keys_sharing_ordered_index_never_suffer_false_busy_or_ticket_aborts() {
    let dir = TempDir::new().unwrap();
    let storage = Arc::new(
        RocksDbStorage::open_observed(
            dir.path(),
            StorageConfig {
                bg_sync_interval: None,
                ..Default::default()
            },
            Arc::new(membus::NoopPublisher),
        )
        .unwrap(),
    );

    let workers = 32usize;
    let ops_per_worker = 10usize;
    let barrier = Arc::new(std::sync::Barrier::new(workers));
    let mut handles = Vec::with_capacity(workers);
    for w in 0..workers {
        let st = Arc::clone(&storage);
        let b = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            b.wait();
            for i in 0..ops_per_worker {
                let idx = IndexMutations {
                    ordered: vec![OrderedIndexEntry {
                        index_id: "ts:raw".into(),
                        sort_key: ((w * 1000 + i) as u64).to_be_bytes().to_vec(),
                        summary: b"s".to_vec(),
                    }],
                    edges: vec![],
                };
                st.commit_indexed_tx(
                    &[],
                    &[IndexedMutation {
                        mutation: WriteMutation {
                            namespace: "ord".into(),
                            key: format!("w{w:02}/k{i:03}").into_bytes(),
                            op: MutationOp::Put {
                                value: b"v".to_vec(),
                            },
                        },
                        indexes: Some(idx),
                        search_op: None,
                    }],
                    Ack::Fast,
                )
                .expect("disjoint keys sharing ordered index must never fail with Busy");
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    let obs = storage.publication_observation().unwrap();
    assert_eq!(obs.totals.aborted, 0, "expected zero aborted seq tickets");
    let snap = storage.open_snapshot().unwrap();
    let page = storage
        .query_ordered_index(&snap, "ord", "ts:raw", &OrderedQueryOptions::default())
        .unwrap();
    assert_eq!(page.index_version, (workers * ops_per_worker) as u64);
}
