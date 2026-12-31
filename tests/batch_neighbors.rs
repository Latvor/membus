//! Cut-bound batch neighbor expansion with both traversal views of each logical edge.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::header::{AUTHORIZATION, CONTENT_TYPE};
use hyper::{Method, Request, StatusCode};
use hyper_util::rt::TokioIo;
use membus::{
    expand_frontier, expand_two_hops, Ack, AclGrant, AffinityRule, AuthConfig,
    BatchNeighborOptions, BatchNeighborPage, CutPins, Endpoint, ExpectedVersion, FrontierRequest,
    GraphDirection, GraphEdgeEntry, GroupId, GroupReader, IndexMutations, LocalGroups, MembusError,
    MembusServer, NamespaceLayout, NoopPublisher, PartitionMap, Permission, Placement, Principal,
    RangeSplit, ReadCut, RocksDbStorage, RoutingScope, ServerConfig, ServerHandle, SignalBroker,
    SignalConfig, SignalPublisher, SignalRing, StorageConfig, StorageEngine, TokenBinding,
    TwoHopRequest,
};
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::net::TcpStream;

const NS: &str = "graph";
const IDX: &str = "links";

fn open(dir: &TempDir) -> Arc<RocksDbStorage> {
    Arc::new(
        RocksDbStorage::open(
            dir.path(),
            StorageConfig::default(),
            Arc::new(NoopPublisher),
        )
        .expect("open"),
    )
}

fn edge(src: &str, rel: &str, dst: &str) -> GraphEdgeEntry {
    GraphEdgeEntry {
        index_id: IDX.to_owned(),
        src_id: src.as_bytes().to_vec(),
        rel_label: rel.as_bytes().to_vec(),
        dst_id: dst.as_bytes().to_vec(),
        meta: format!("{src}->{dst}").into_bytes(),
    }
}

fn put_edges(storage: &dyn StorageEngine, owner: &str, edges: Vec<GraphEdgeEntry>) {
    let idx = IndexMutations {
        ordered: Vec::new(),
        edges,
    };
    storage
        .put_indexed(
            NS,
            owner.as_bytes(),
            b"owner",
            Ack::Fast,
            ExpectedVersion::Any,
            Some(&idx),
            None,
        )
        .expect("put_indexed");
}

fn ids(raw: &[&str]) -> Vec<Vec<u8>> {
    raw.iter().map(|s| s.as_bytes().to_vec()).collect()
}

fn batch(
    storage: &dyn StorageEngine,
    frontier: &[Vec<u8>],
    options: &BatchNeighborOptions,
) -> BatchNeighborPage {
    let snap = storage.open_snapshot().expect("snapshot");
    storage
        .batch_neighbors(&snap, NS, IDX, frontier, options, &|_| true)
        .expect("batch")
}

type ViewKey = (Vec<u8>, GraphDirection, Vec<u8>, Vec<u8>);

fn view_keys(page: &BatchNeighborPage) -> Vec<ViewKey> {
    page.views
        .iter()
        .map(|v| {
            let e = &page.edges[v.edge];
            (
                v.frontier_id.clone(),
                v.direction,
                v.neighbor_id.clone(),
                e.owner_key.clone(),
            )
        })
        .collect()
}

// ---------------------------------------------------------------------------------------------
// Storage-level operation
// ---------------------------------------------------------------------------------------------

#[test]
fn one_logical_edge_is_listed_once_with_both_views() {
    let dir = TempDir::new().expect("tempdir");
    let storage = open(&dir);
    put_edges(storage.as_ref(), "e1", vec![edge("a", "follows", "b")]);
    put_edges(storage.as_ref(), "e2", vec![edge("b", "follows", "c")]);

    let page = batch(
        storage.as_ref(),
        &ids(&["c", "b", "a", "b", "a"]),
        &BatchNeighborOptions::default(),
    );
    assert_eq!(page.frontier, ids(&["a", "b", "c"]));
    assert_eq!(page.duplicate_frontier, 2);
    assert_eq!(page.edges.len(), 2, "two logical edges");
    assert!(page.edges.iter().all(|e| e.out_indexed && e.in_indexed));
    let keys = view_keys(&page);
    assert_eq!(
        keys,
        vec![
            (
                b"a".to_vec(),
                GraphDirection::Out,
                b"b".to_vec(),
                b"e1".to_vec()
            ),
            (
                b"b".to_vec(),
                GraphDirection::Out,
                b"c".to_vec(),
                b"e2".to_vec()
            ),
            (
                b"b".to_vec(),
                GraphDirection::In,
                b"a".to_vec(),
                b"e1".to_vec()
            ),
            (
                b"c".to_vec(),
                GraphDirection::In,
                b"b".to_vec(),
                b"e2".to_vec()
            ),
        ]
    );
    // a's Out view and b's In view are the same logical edge.
    assert_eq!(page.views[0].edge, page.views[2].edge);
    let e1 = &page.edges[page.views[0].edge];
    assert_eq!(
        (e1.src_id.as_slice(), e1.dst_id.as_slice()),
        (&b"a"[..], &b"b"[..])
    );
    assert_eq!(e1.meta, b"a->b");
    assert!(!page.truncated && page.next_cursor.is_none());

    let out_only = batch(
        storage.as_ref(),
        &ids(&["b"]),
        &BatchNeighborOptions {
            direction: GraphDirection::Out,
            ..BatchNeighborOptions::default()
        },
    );
    assert_eq!(out_only.views.len(), 1);
    assert_eq!(out_only.views[0].neighbor_id, b"c");
    let in_only = batch(
        storage.as_ref(),
        &ids(&["b"]),
        &BatchNeighborOptions {
            direction: GraphDirection::In,
            ..BatchNeighborOptions::default()
        },
    );
    assert_eq!(in_only.views.len(), 1);
    assert_eq!(in_only.views[0].neighbor_id, b"a");
    assert!(
        in_only.edges[0].out_indexed,
        "the companion Out view is confirmed too"
    );
}

#[test]
fn deleting_or_rewriting_the_owner_retracts_both_views() {
    let dir = TempDir::new().expect("tempdir");
    let storage = open(&dir);
    put_edges(storage.as_ref(), "e1", vec![edge("a", "follows", "b")]);
    put_edges(storage.as_ref(), "e2", vec![edge("a", "likes", "c")]);
    let before = storage.open_snapshot().expect("snapshot");

    storage
        .remove_indexed(NS, b"e1", Ack::Fast, ExpectedVersion::Any, None)
        .expect("remove");
    put_edges(storage.as_ref(), "e2", vec![edge("a", "likes", "d")]);

    let after = batch(
        storage.as_ref(),
        &ids(&["a", "b", "c", "d"]),
        &BatchNeighborOptions::default(),
    );
    let keys = view_keys(&after);
    assert_eq!(
        keys,
        vec![
            (
                b"a".to_vec(),
                GraphDirection::Out,
                b"d".to_vec(),
                b"e2".to_vec()
            ),
            (
                b"d".to_vec(),
                GraphDirection::In,
                b"a".to_vec(),
                b"e2".to_vec()
            ),
        ],
        "both views of the deleted and the rewritten edge are gone"
    );

    // The earlier cut still sees the original edges with both views indexed.
    let old = storage
        .batch_neighbors(
            &before,
            NS,
            IDX,
            &ids(&["a", "b", "c"]),
            &BatchNeighborOptions::default(),
            &|_| true,
        )
        .expect("old cut");
    assert_eq!(old.views.len(), 4);
    assert_eq!(old.edges.len(), 2);
    assert!(old.edges.iter().all(|e| e.out_indexed && e.in_indexed));
}

#[test]
fn page_budgets_and_cursors_cover_every_view_once() {
    let dir = TempDir::new().expect("tempdir");
    let storage = open(&dir);
    for i in 0..25 {
        put_edges(
            storage.as_ref(),
            &format!("hub-e{i:02}"),
            vec![
                edge("hub", "r", &format!("n{i:02}")),
                edge(&format!("n{i:02}"), "r", "sink"),
            ],
        );
    }
    let frontier = ids(&["sink", "hub", "n03", "n17", "zz-missing"]);
    let full = batch(
        storage.as_ref(),
        &frontier,
        &BatchNeighborOptions {
            limit: 1_000,
            ..BatchNeighborOptions::default()
        },
    );
    assert!(!full.truncated);
    let expected = view_keys(&full);
    assert_eq!(expected.len(), 25 + 25 + 2 * 2);

    for (limit, max_bytes) in [(1, 1 << 20), (4, 1 << 20), (7, 1 << 20), (100, 60)] {
        let snap = storage.open_snapshot().expect("snapshot");
        let mut seen = Vec::new();
        let mut cursor = None;
        let mut pages = 0;
        loop {
            let page = storage
                .batch_neighbors(
                    &snap,
                    NS,
                    IDX,
                    &frontier,
                    &BatchNeighborOptions {
                        after_cursor: cursor,
                        limit,
                        max_bytes,
                        ..BatchNeighborOptions::default()
                    },
                    &|_| true,
                )
                .expect("page");
            assert!(page.views.len() <= limit);
            assert!(page.posting_bytes <= max_bytes || page.views.len() == 1);
            seen.extend(view_keys(&page));
            pages += 1;
            cursor = page.next_cursor;
            if cursor.is_none() {
                break;
            }
        }
        assert_eq!(seen, expected, "limit {limit} max_bytes {max_bytes}");
        assert!(pages > 1);
    }

    let tiny = storage.open_snapshot().expect("snapshot");
    let err = storage
        .batch_neighbors(
            &tiny,
            NS,
            IDX,
            &ids(&["hub"]),
            &BatchNeighborOptions {
                max_bytes: 4,
                ..BatchNeighborOptions::default()
            },
            &|_| true,
        )
        .expect_err("single posting exceeds max_bytes");
    assert!(
        matches!(
            err,
            MembusError::SizeBudgetTooSmall { ref budget, required_bytes, max_bytes: 4 }
                if budget == "max_bytes" && required_bytes > 4
        ),
        "{err:?}"
    );
}

#[test]
fn owner_acl_redacts_and_requests_are_validated() {
    let dir = TempDir::new().expect("tempdir");
    let storage = open(&dir);
    put_edges(storage.as_ref(), "pub/e1", vec![edge("a", "r", "b")]);
    put_edges(storage.as_ref(), "secret/e2", vec![edge("a", "r", "c")]);
    let snap = storage.open_snapshot().expect("snapshot");
    let page = storage
        .batch_neighbors(
            &snap,
            NS,
            IDX,
            &ids(&["a"]),
            &BatchNeighborOptions::default(),
            &|owner: &[u8]| owner.starts_with(b"pub/"),
        )
        .expect("batch");
    assert_eq!(page.redacted_views, 1);
    assert_eq!(page.edges.len(), 1);
    assert_eq!(page.edges[0].owner_key, b"pub/e1");
    assert!(page.edges.iter().all(|e| !e.meta.starts_with(b"a->c")));

    let run = |frontier: Vec<Vec<u8>>, options: BatchNeighborOptions| {
        storage.batch_neighbors(&snap, NS, IDX, &frontier, &options, &|_| true)
    };
    assert!(run(
        ids(&["a"]),
        BatchNeighborOptions {
            limit: 0,
            ..Default::default()
        }
    )
    .is_err());
    assert!(run(
        ids(&["a"]),
        BatchNeighborOptions {
            max_bytes: 0,
            ..Default::default()
        }
    )
    .is_err());
    assert!(run(vec![Vec::new()], BatchNeighborOptions::default()).is_err());
    assert!(run(vec![b"x".to_vec(); 4_097], BatchNeighborOptions::default()).is_err());
    let in_cursor = membus::index::encode_batch_cursor(b"a", membus::index::EDGE_DIR_REVERSE, b"");
    let err = run(
        ids(&["a"]),
        BatchNeighborOptions {
            direction: GraphDirection::Out,
            after_cursor: Some(in_cursor),
            ..Default::default()
        },
    )
    .expect_err("In cursor on an Out request");
    assert!(matches!(err, MembusError::InvalidArgument(_)));
    assert!(run(
        ids(&["a"]),
        BatchNeighborOptions {
            after_cursor: Some(vec![0, 0]),
            ..Default::default()
        }
    )
    .is_err());
}

// ---------------------------------------------------------------------------------------------
// Partitioned frontier expansion
// ---------------------------------------------------------------------------------------------

struct GraphCluster {
    _dirs: Vec<TempDir>,
    groups: LocalGroups,
    map: PartitionMap,
}

fn scope() -> RoutingScope {
    RoutingScope::new("tenant-g", NS)
}

impl GraphCluster {
    /// Eight groups; node `gN/...` belongs to group N.
    fn new() -> Self {
        let mut dirs = Vec::new();
        let mut groups = LocalGroups::new(CutPins::new(64, 60_000));
        let mut splits = Vec::new();
        for g in 0..8u32 {
            let dir = TempDir::new().expect("tempdir");
            groups.insert(GroupId(g), open(&dir) as Arc<dyn StorageEngine>);
            dirs.push(dir);
            splits.push(RangeSplit {
                start: if g == 0 {
                    Vec::new()
                } else {
                    format!("g{g}/").into_bytes()
                },
                group: GroupId(g),
            });
        }
        let map = PartitionMap::new(
            1,
            vec![NamespaceLayout {
                scope: scope(),
                affinity: AffinityRule::Delimited {
                    delimiter: b'/',
                    depth: 1,
                },
                placement: Placement::Ordered { splits },
            }],
        )
        .expect("map");
        Self {
            _dirs: dirs,
            groups,
            map,
        }
    }

    fn group_of(&self, node: &str) -> GroupId {
        self.map
            .route(&scope(), node.as_bytes())
            .expect("route")
            .group
    }

    /// Write the owner into the source group and enlist the destination group's posting.
    fn link(&self, owner: &str, src: &str, dst: &str) {
        let mut targets = BTreeSet::new();
        targets.insert(self.group_of(src));
        targets.insert(self.group_of(dst));
        for group in targets {
            put_edges(
                self.groups.storage(group).expect("group").as_ref(),
                owner,
                vec![edge(src, "r", dst)],
            );
        }
    }

    fn cut(&self) -> ReadCut {
        let members = (0..8)
            .map(|g| {
                self.groups
                    .pin_cut(GroupId(g), 60_000)
                    .expect("pin")
                    .position
            })
            .collect();
        ReadCut::new(self.map.map_epoch, None, members).expect("cut")
    }
}

fn neighbor(i: u32, j: u32) -> String {
    format!("g{i}/n{j}")
}

fn seed_fixture(cluster: &GraphCluster) {
    for i in 0..8 {
        for j in 0..8 {
            let n = neighbor(i, j);
            cluster.link(&format!("e/seed/{i}/{j}"), "g0/seed", &n);
            cluster.link(
                &format!("e/{i}/{j}"),
                &n,
                &format!("g{}/leaf{j}", (i + 1) % 8),
            );
        }
    }
}

#[test]
fn two_hops_over_64_neighbors_in_8_groups_use_9_group_calls() {
    let cluster = GraphCluster::new();
    seed_fixture(&cluster);
    let cut = cluster.cut();
    cluster.groups.take_calls();

    let result = expand_two_hops(
        &cluster.map,
        &cut,
        &cluster.groups,
        &TwoHopRequest {
            scope: scope(),
            index_id: IDX.to_owned(),
            seed: b"g0/seed".to_vec(),
            options: BatchNeighborOptions {
                direction: GraphDirection::Out,
                limit: 1_000,
                ..BatchNeighborOptions::default()
            },
        },
        &|_| true,
    )
    .expect("two hops");

    assert_eq!(result.first.group_calls, vec![GroupId(0)]);
    assert_eq!(result.first.views.len(), 64);
    let hop_two_frontier = result.first.neighbor_ids();
    assert_eq!(hop_two_frontier.len(), 64);
    let distinct_groups: BTreeSet<_> = hop_two_frontier
        .iter()
        .map(|n| cluster.map.route(&scope(), n).expect("route").group)
        .collect();
    assert_eq!(distinct_groups.len(), 8);
    assert_eq!(result.second.group_calls.len(), 8);
    assert_eq!(result.second.views.len(), 64);
    assert!(result
        .second
        .edges
        .iter()
        .all(|e| e.out_indexed && e.in_indexed));

    let measured = cluster.groups.take_calls();
    assert_eq!(result.group_calls(), 9);
    assert_eq!(measured.len(), 9, "measured group calls: {measured:?}");
    let per_node_calls = 1 + hop_two_frontier.len();
    assert_eq!(per_node_calls, 65);
    assert!(measured.len() < per_node_calls);
}

#[test]
fn seed_expansion_dedups_authorizes_and_merges_views_across_groups() {
    let cluster = GraphCluster::new();
    seed_fixture(&cluster);
    cluster.link("secret/e", "g1/n0", "g2/n0");
    let cut = cluster.cut();
    cluster.groups.take_calls();

    let can_read = |key: &[u8]| !key.starts_with(b"g3/") && !key.starts_with(b"secret/");
    let request = FrontierRequest {
        scope: scope(),
        index_id: IDX.to_owned(),
        frontier: ids(&["g1/n0", "g2/n0", "g1/n0", "g3/n0", "g2/n0"]),
        options: BatchNeighborOptions {
            limit: 1_000,
            ..BatchNeighborOptions::default()
        },
    };
    let out =
        expand_frontier(&cluster.map, &cut, &cluster.groups, &request, &can_read).expect("expand");
    assert_eq!(out.duplicate_frontier, 2);
    assert_eq!(out.frontier, ids(&["g1/n0", "g2/n0"]));
    assert_eq!(out.denied, ids(&["g3/n0"]));
    assert_eq!(
        out.group_calls,
        vec![GroupId(1), GroupId(2)],
        "g3 is never contacted"
    );
    assert_eq!(cluster.groups.take_calls(), vec![GroupId(1), GroupId(2)]);
    assert_eq!(
        out.redacted_views, 2,
        "secret edge redacted from both groups"
    );
    assert!(out
        .edges
        .iter()
        .all(|e| !e.owner_key.starts_with(b"secret/")));

    // The g1/n0 -> g2/n0 edge is absent, but g1/n0 -> g2/leaf0 (Out from g1/n0) and
    // g1/n0 <- g0/seed (In) are present; each logical edge appears once.
    let mut identities: Vec<_> = out.edges.iter().map(|e| e.identity()).collect();
    let total = identities.len();
    identities.sort();
    identities.dedup();
    assert_eq!(identities.len(), total);
    for view in &out.views {
        let e = &out.edges[view.edge];
        match view.direction {
            GraphDirection::Out => assert_eq!(e.src_id, view.frontier_id),
            GraphDirection::In => assert_eq!(e.dst_id, view.frontier_id),
            GraphDirection::Both => panic!("views are directional"),
        }
    }

    // A logical edge reached from both endpoints in different groups is listed once.
    cluster.link("e/cross", "g4/a", "g5/b");
    let cut = cluster.cut();
    let both = expand_frontier(
        &cluster.map,
        &cut,
        &cluster.groups,
        &FrontierRequest {
            frontier: ids(&["g4/a", "g5/b"]),
            ..request.clone()
        },
        &|_| true,
    )
    .expect("cross");
    assert_eq!(both.group_calls, vec![GroupId(4), GroupId(5)]);
    assert_eq!(both.views.len(), 2);
    assert_eq!(both.edges.len(), 1);
    assert_eq!(both.views[0].edge, both.views[1].edge);
    assert_eq!(both.views[0].direction, GraphDirection::Out);
    assert_eq!(both.views[1].direction, GraphDirection::In);
}

#[test]
fn terminal_group_positions_resume_across_a_cluster_page_boundary() {
    let cluster = GraphCluster::new();
    let a = format!("g4/{}", "a".repeat(52_437));
    let b = format!("g5/{}", "b".repeat(52_436));
    let relation = "r".repeat(52_439);
    let owner = "o".repeat(52_438);
    for node in [&a, &b] {
        let group = cluster.groups.storage(cluster.group_of(node)).unwrap();
        put_edges(group.as_ref(), &owner, vec![edge(&a, &relation, &b)]);
    }
    let cut = cluster.cut();
    let read = |limit, after_cursor| {
        let request = FrontierRequest {
            scope: scope(),
            index_id: IDX.to_owned(),
            frontier: ids(&[&a, &b]),
            options: BatchNeighborOptions {
                after_cursor,
                limit,
                ..BatchNeighborOptions::default()
            },
        };
        expand_frontier(&cluster.map, &cut, &cluster.groups, &request, &|_| true).unwrap()
    };
    let all = read(2, None);
    assert_eq!(all.views.len(), 2);
    let first = read(1, None);
    let cursor = first.next_cursor.unwrap();
    assert_eq!(cursor.len(), 262_209);
    let last = read(1, Some(cursor));
    assert!(!last.truncated);
    assert_eq!([first.views, last.views].concat(), all.views);
    assert_eq!(first.edges, all.edges);
    assert_eq!(last.edges, all.edges);
}

#[test]
fn seed_pages_merge_deterministically_at_one_cut() {
    let cluster = GraphCluster::new();
    seed_fixture(&cluster);
    let cut = cluster.cut();
    let frontier: Vec<Vec<u8>> = (0..8)
        .flat_map(|i| (0..8).map(move |j| neighbor(i, j).into_bytes()))
        .collect();
    let request = |after_cursor, limit, max_bytes| FrontierRequest {
        scope: scope(),
        index_id: IDX.to_owned(),
        frontier: frontier.clone(),
        options: BatchNeighborOptions {
            after_cursor,
            limit,
            max_bytes,
            ..BatchNeighborOptions::default()
        },
    };
    let all = expand_frontier(
        &cluster.map,
        &cut,
        &cluster.groups,
        &request(None, 1_000, 1 << 20),
        &|_| true,
    )
    .expect("all");
    assert!(!all.truncated);
    assert_eq!(all.views.len(), 64 * 2);
    let expected: Vec<_> = all
        .views
        .iter()
        .map(|v| (v.frontier_id.clone(), v.direction, v.neighbor_id.clone()))
        .collect();

    // Writes after the cut are invisible to every page.
    cluster.link("e/late", "g2/n1", "g6/late");

    for (limit, max_bytes) in [(5, 1 << 20), (13, 1 << 20), (1_000, 200)] {
        let mut seen = Vec::new();
        let mut cursor = None;
        let mut calls = 0;
        loop {
            let page = expand_frontier(
                &cluster.map,
                &cut,
                &cluster.groups,
                &request(cursor, limit, max_bytes),
                &|_| true,
            )
            .expect("page");
            assert!(page.views.len() <= limit);
            calls += page.group_calls.len();
            seen.extend(
                page.views
                    .iter()
                    .map(|v| (v.frontier_id.clone(), v.direction, v.neighbor_id.clone())),
            );
            cursor = page.next_cursor;
            if cursor.is_none() {
                break;
            }
        }
        assert_eq!(seen, expected, "limit {limit} max_bytes {max_bytes}");
        assert!(
            calls > 8,
            "pages resume only the groups at or after the cursor"
        );
    }
}

#[test]
fn seed_expansion_is_bound_to_its_cut_and_map_epoch() {
    let cluster = GraphCluster::new();
    seed_fixture(&cluster);
    let cut = cluster.cut();
    let request = FrontierRequest {
        scope: scope(),
        index_id: IDX.to_owned(),
        frontier: ids(&["g0/seed"]),
        options: BatchNeighborOptions::default(),
    };
    let other_epoch = ReadCut::new(2, None, cut.members.clone()).expect("cut");
    assert!(matches!(
        expand_frontier(
            &cluster.map,
            &other_epoch,
            &cluster.groups,
            &request,
            &|_| true
        ),
        Err(MembusError::StaleRoute { .. })
    ));
    for member in &cut.members {
        cluster.groups.release_cut(member);
    }
    assert!(matches!(
        expand_frontier(&cluster.map, &cut, &cluster.groups, &request, &|_| true),
        Err(MembusError::CutExpired(_))
    ));
    let partial = ReadCut::new(1, None, vec![cluster.cut().members[1]]).expect("cut");
    assert!(matches!(
        expand_frontier(&cluster.map, &partial, &cluster.groups, &request, &|_| true),
        Err(MembusError::CutExpired(_))
    ));
}

// ---------------------------------------------------------------------------------------------
// HTTP: POST /v2/index/graph/batch-neighbors
// ---------------------------------------------------------------------------------------------

async fn start(
    dir: &TempDir,
    auth: Option<AuthConfig>,
) -> (ServerHandle, SocketAddr, Arc<RocksDbStorage>) {
    start_with_config(dir, auth, ServerConfig::default()).await
}

async fn start_with_config(
    dir: &TempDir,
    auth: Option<AuthConfig>,
    config: ServerConfig,
) -> (ServerHandle, SocketAddr, Arc<RocksDbStorage>) {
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
        config,
    );
    if let Some(auth) = auth {
        server = server.with_auth(auth);
    }
    let handle = server
        .bind_http("127.0.0.1:0".parse().expect("addr"))
        .await
        .expect("bind http");
    let Endpoint::Http(addr) = *handle.endpoint() else {
        panic!("expected http endpoint");
    };
    (handle, addr, storage)
}

async fn post(addr: SocketAddr, token: Option<&str>, body: Value) -> (StatusCode, Value) {
    let (status, page, pressure) = post_pressure(addr, token, &body, None).await;
    assert!(pressure.is_none());
    (status, page)
}

const PRESSURE: &str = "x-membus-rpc-pressure";

async fn post_pressure(
    addr: SocketAddr,
    token: Option<&str>,
    body: &Value,
    opt_in: Option<&str>,
) -> (StatusCode, Value, Option<Value>) {
    let stream = TcpStream::connect(addr).await.expect("connect");
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .expect("handshake");
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let mut builder = Request::builder()
        .method(Method::POST)
        .uri("/v2/index/graph/batch-neighbors")
        .header("host", addr.to_string())
        .header(CONTENT_TYPE, "application/json");
    if let Some(token) = token {
        builder = builder.header(AUTHORIZATION, format!("Bearer {token}"));
    }
    if let Some(value) = opt_in {
        builder = builder.header(PRESSURE, value);
    }
    let payload = Bytes::from(body.to_string());
    let request_bytes = payload.len();
    let req = builder.body(Full::new(payload).boxed()).expect("request");
    let resp = sender.send_request(req).await.expect("send");
    let status = resp.status();
    let pressure = resp
        .headers()
        .get(PRESSURE)
        .map(|h| serde_json::from_slice::<Value>(h.as_bytes()).expect("pressure JSON"));
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    if let Some(header) = &pressure {
        assert_eq!(header["status"], status.as_u16());
        assert_eq!(header["request_body_bytes"], request_bytes);
        assert_eq!(header["response_body_bytes"], bytes.len());
    }
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        pressure,
    )
}

fn seed_json(raw: &[&str]) -> Value {
    Value::Array(raw.iter().map(|s| json!({ "utf8": s })).collect())
}

fn bytes_of(v: &Value) -> Vec<u8> {
    v.as_array()
        .expect("byte array")
        .iter()
        .map(|b| u8::try_from(b.as_u64().expect("byte")).expect("u8"))
        .collect()
}

fn http_views(page: &Value) -> Vec<(Vec<u8>, String, Vec<u8>)> {
    page["views"]
        .as_array()
        .expect("views")
        .iter()
        .map(|v| {
            (
                bytes_of(&v["frontier_id"]),
                v["direction"].as_str().expect("dir").to_owned(),
                bytes_of(&v["neighbor_id"]),
            )
        })
        .collect()
}

#[tokio::test]
async fn http_batch_neighbors_pages_at_a_retained_cut() {
    let dir = TempDir::new().expect("tempdir");
    let (_handle, addr, storage) = start(&dir, None).await;
    for i in 0..6 {
        put_edges(
            storage.as_ref(),
            &format!("o{i}"),
            vec![edge("a", "r", &format!("n{i}"))],
        );
    }
    put_edges(storage.as_ref(), "back", vec![edge("n0", "r", "a")]);

    let base = json!({
        "namespace": NS,
        "index_id": IDX,
        "frontier": seed_json(&["a", "n0", "a"]),
        "limit": 3,
    });
    let (status, first) = post(addr, None, base.clone()).await;
    assert_eq!(status, StatusCode::OK, "{first}");
    assert_eq!(first["duplicate_frontier"], 1);
    assert_eq!(first["truncated"], true);
    let cut = first["read_cut"].clone();
    assert!(cut["pin"].as_u64().expect("pin") > 0);
    let mut seen = http_views(&first);

    // Writes between pages are not observed by the continuation.
    put_edges(storage.as_ref(), "late", vec![edge("a", "r", "n9")]);

    let mut cursor = first["next_cursor"].as_str().expect("cursor").to_owned();
    loop {
        let mut req = base.clone();
        req["after_cursor"] = json!(cursor);
        let (status, page) = post(addr, None, req).await;
        assert_eq!(status, StatusCode::OK, "{page}");
        assert_eq!(page["read_cut"], cut, "every page reads the same cut");
        seen.extend(http_views(&page));
        match page["next_cursor"].as_str() {
            Some(next) => cursor = next.to_owned(),
            None => break,
        }
    }
    let late: Vec<u8> = b"n9".to_vec();
    assert!(seen.iter().all(|(_, _, n)| *n != late));
    // a: 6 Out + 1 In (from n0); n0: 1 Out (to a) + 1 In (from a)
    assert_eq!(seen.len(), 9);
    let distinct: BTreeSet<_> = seen.iter().cloned().collect();
    assert_eq!(distinct.len(), 9);

    // The final page released the cut; the same cursor now fails explicitly.
    let mut req = base.clone();
    req["after_cursor"] = json!(cursor);
    let (status, body) = post(addr, None, req).await;
    assert_eq!(status, StatusCode::GONE, "{body}");
    assert_eq!(body["error"], "cut_expired");

    // A fresh read sees the late edge; both views of the logical edge are reported.
    let (status, fresh) = post(
        addr,
        None,
        json!({"namespace": NS, "index_id": IDX, "frontier": seed_json(&["a", "n9"])}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let late_edges: Vec<&Value> = fresh["edges"]
        .as_array()
        .expect("edges")
        .iter()
        .filter(|e| bytes_of(&e["owner_key"]) == b"late")
        .collect();
    assert_eq!(late_edges.len(), 1, "one logical edge for both views");
    assert_eq!(late_edges[0]["out_indexed"], true);
    assert_eq!(late_edges[0]["in_indexed"], true);
    assert!(fresh["read_cut"]["index"].as_u64() > cut["index"].as_u64());
}

#[tokio::test]
async fn http_batch_neighbors_enforces_scope_expiry_and_session_floor() {
    let dir = TempDir::new().expect("tempdir");
    let (_handle, addr, storage) = start(&dir, None).await;
    for i in 0..4 {
        put_edges(
            storage.as_ref(),
            &format!("o{i}"),
            vec![edge("a", "r", &format!("n{i}"))],
        );
    }
    let base = json!({"namespace": NS, "index_id": IDX, "frontier": seed_json(&["a"]), "limit": 1});
    let (_, first) = post(addr, None, base.clone()).await;
    let cursor = first["next_cursor"].as_str().expect("cursor").to_owned();
    let generation = first["read_cut"]["generation"]
        .as_u64()
        .expect("generation");
    let index = first["read_cut"]["index"].as_u64().expect("index");

    let mut other = base.clone();
    other["frontier"] = seed_json(&["b"]);
    other["after_cursor"] = json!(cursor);
    let (status, body) = post(addr, None, other).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");

    let mut short = base.clone();
    short["retain_ms"] = json!(1);
    let (_, page) = post(addr, None, short).await;
    tokio::time::sleep(std::time::Duration::from_millis(30)).await;
    let mut resume = base.clone();
    resume["after_cursor"] = page["next_cursor"].clone();
    let (status, body) = post(addr, None, resume).await;
    assert_eq!(status, StatusCode::GONE, "{body}");
    assert_eq!(body["error"], "cut_expired");

    let floor = |generation: u64, index: u64| {
        let mut req = base.clone();
        req["min_position"] = json!({"generation": generation, "index": index});
        req
    };
    let (status, body) = post(addr, None, floor(generation, index)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = post(addr, None, floor(generation, index + 1_000)).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["error"], "read_refused");
    let (status, body) = post(addr, None, floor(generation ^ 1, 0)).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");

    let mut unknown = base.clone();
    unknown["zz_unknown"] = json!(1);
    let (status, _) = post(addr, None, unknown).await;
    assert_eq!(
        status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "new route is strict"
    );
}

#[tokio::test]
async fn http_batch_neighbors_applies_frontier_and_owner_acls() {
    let dir = TempDir::new().expect("tempdir");
    let auth = AuthConfig::enforced(vec![TokenBinding {
        token: "tok-pub".to_owned(),
        principal: Principal {
            id: "pub-reader".to_owned(),
            grants: vec![AclGrant {
                namespace_pattern: NS.to_owned(),
                key_prefix: b"pub/".to_vec(),
                permissions: vec![Permission::Read],
            }],
        },
    }]);
    let (_handle, addr, storage) = start(&dir, Some(auth)).await;
    put_edges(
        storage.as_ref(),
        "pub/o1",
        vec![edge("pub/a", "r", "pub/b")],
    );
    put_edges(
        storage.as_ref(),
        "priv/o2",
        vec![edge("pub/a", "r", "priv/c")],
    );

    let body = json!({
        "namespace": NS,
        "index_id": IDX,
        "frontier": seed_json(&["pub/a", "priv/c"]),
    });
    let (status, _) = post(addr, None, body.clone()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, page) = post(addr, Some("tok-pub"), body).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    let denied: Vec<Vec<u8>> = page["denied_frontier"]
        .as_array()
        .expect("denied")
        .iter()
        .map(bytes_of)
        .collect();
    assert_eq!(denied, vec![b"priv/c".to_vec()]);
    assert_eq!(page["redacted_views"], 1);
    let owners: Vec<Vec<u8>> = page["edges"]
        .as_array()
        .expect("edges")
        .iter()
        .map(|e| bytes_of(&e["owner_key"]))
        .collect();
    assert_eq!(owners, vec![b"pub/o1".to_vec()]);
}

#[test]
fn uneven_view_sizes_never_skip_views_from_a_byte_truncated_group() {
    let cluster = GraphCluster::new();
    // g1/a has large postings and fills its byte budget early; g2/b has tiny postings that would
    // still fit in the merged budget if the merge ignored g1's truncation point.
    for i in 0..6 {
        let mut big = edge("g1/a", "r", &format!("g1/x{i}"));
        big.meta = vec![b'm'; 90];
        put_edges(
            cluster.groups.storage(GroupId(1)).expect("g1").as_ref(),
            &format!("big{i}"),
            vec![big],
        );
        let mut small = edge("g2/b", "r", &format!("g2/y{i}"));
        small.meta = Vec::new();
        put_edges(
            cluster.groups.storage(GroupId(2)).expect("g2").as_ref(),
            &format!("s{i}"),
            vec![small],
        );
    }
    let cut = cluster.cut();
    let request = |after_cursor| FrontierRequest {
        scope: scope(),
        index_id: IDX.to_owned(),
        frontier: ids(&["g1/a", "g2/b"]),
        options: BatchNeighborOptions {
            direction: GraphDirection::Out,
            after_cursor,
            limit: 100,
            max_bytes: 250,
            rel_filter: None,
        },
    };
    let mut seen = Vec::new();
    let mut cursor = None;
    loop {
        let page = expand_frontier(
            &cluster.map,
            &cut,
            &cluster.groups,
            &request(cursor),
            &|_| true,
        )
        .expect("page");
        seen.extend(page.views.iter().map(|v| v.neighbor_id.clone()));
        cursor = page.next_cursor;
        if cursor.is_none() {
            break;
        }
    }
    let expected: Vec<Vec<u8>> = (0..6)
        .map(|i| format!("g1/x{i}").into_bytes())
        .chain((0..6).map(|i| format!("g2/y{i}").into_bytes()))
        .collect();
    assert_eq!(seen, expected);
}

#[tokio::test]
async fn batch_pressure_is_opt_in_and_preserves_page_and_refusal() {
    let dir = TempDir::new().unwrap();
    let config = ServerConfig {
        max_frame_body: 1024,
        ..Default::default()
    };
    let (_handle, addr, storage) = start_with_config(&dir, None, config).await;
    put_edges(storage.as_ref(), "e", vec![edge("a", "r", "b")]);
    let mut body = json!({"namespace": NS, "index_id": IDX, "frontier": seed_json(&["a", "b"])});
    for expected in [StatusCode::OK, StatusCode::BAD_REQUEST] {
        if expected == StatusCode::BAD_REQUEST {
            body["max_bytes"] = json!(32 * 1024 * 1024 + 1);
        }
        let (status, plain) = post(addr, None, body.clone()).await;
        assert_eq!(status, expected, "{plain}");
        if expected == StatusCode::OK {
            assert_eq!(http_views(&plain).len(), 2);
        } else {
            assert_eq!(plain["error"], "invalid_argument");
        }
        for value in ["0", "1"] {
            let (status, mut reply, header) = post_pressure(addr, None, &body, Some(value)).await;
            assert_eq!(status, expected);
            if status == StatusCode::OK {
                assert!(reply["read_cut"]["pin"].as_u64().unwrap() > 0);
                reply["read_cut"]["pin"] = plain["read_cut"]["pin"].clone();
            }
            assert_eq!(reply, plain);
            if value == "0" {
                assert!(header.is_none());
                continue;
            }
            let header = header.expect("opted-in pressure");
            assert_eq!(header["version"], 1);
            assert_eq!(header["operation"], "graph_batch_neighbors");
            assert_eq!(header["class"], "batch");
            assert!(header["service_ns"].is_u64());
            for field in [
                "mode",
                "cost",
                "queue_ns",
                "snapshot_ns",
                "storage_ns",
                "encode_ns",
            ] {
                assert_eq!(header.get(field), Some(&Value::Null), "{field}");
            }
        }
    }

    // Body buffering fails before the pressure meter starts.
    body["frontier"] = seed_json(&[&"a".repeat(1024)]);
    let (status, _, header) = post_pressure(addr, None, &body, Some("1")).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert!(header.is_none());
}

#[test]
fn hidden_only_page_advances_to_visible_views_at_the_original_cut() {
    let dir = TempDir::new().unwrap();
    let store = open(&dir);
    put_edges(store.as_ref(), "hidden", vec![edge("a", "r", "b")]);
    put_edges(store.as_ref(), "visible", vec![edge("a", "r", "b")]);
    let snap = store.open_snapshot().unwrap();
    let frontier = ids(&["b", "a", "a"]);
    let mut opts = BatchNeighborOptions {
        limit: 1,
        ..Default::default()
    };
    let calls = std::cell::Cell::new(0);
    let visible = |owner: &[u8]| {
        calls.set(calls.get() + 1);
        owner == b"visible"
    };
    let mut seen = Vec::new();
    for i in 0..4 {
        let page = store
            .batch_neighbors(&snap, NS, IDX, &frontier, &opts, &visible)
            .unwrap();
        assert_eq!(page.frontier, ids(&["a", "b"]));
        assert_eq!(page.duplicate_frontier, 1);
        assert_eq!(page.snapshot_seq, snap.snapshot_seq());
        assert_eq!(page.truncated, i < 3);
        assert_eq!(page.next_cursor.is_some(), page.truncated);
        assert_ne!(page.next_cursor, opts.after_cursor);
        opts.after_cursor = page.next_cursor.clone();
        if i % 2 == 0 {
            assert_eq!(page.redacted_views, 1);
            assert_eq!(page.posting_bytes, 0);
            assert!(page.views.is_empty() && page.edges.is_empty());
        } else {
            assert_eq!(page.redacted_views, 0);
            assert_eq!(page.edges.len(), 1);
            assert_eq!(page.edges[0].owner_key, b"visible");
            assert!(page.edges[0].out_indexed && page.edges[0].in_indexed);
            assert_eq!(page.views.len(), 1);
            seen.push(page.views[0].direction);
        }
        if i == 1 {
            store
                .remove_indexed(NS, b"visible", Ack::Fast, ExpectedVersion::Any, None)
                .unwrap();
        }
    }
    assert_eq!(seen, [GraphDirection::Out, GraphDirection::In]);
    assert_eq!(calls.get(), 4);
    let fresh = store.open_snapshot().unwrap();
    let next = store
        .batch_neighbors(
            &fresh,
            NS,
            IDX,
            &frontier,
            &BatchNeighborOptions::default(),
            &visible,
        )
        .unwrap();
    assert_eq!(next.redacted_views, 2);
    assert!(next.edges.is_empty() && next.views.is_empty());
}
