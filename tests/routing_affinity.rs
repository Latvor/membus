//! Versioned tenant/namespace/affinity routing, map epochs and the stable prefix cursor.

use std::collections::BTreeSet;
use std::sync::Arc;

use membus::{
    scan_prefix_page, Ack, AffinityRule, CutPins, ExpectedVersion, GroupId, KeyRange, LocalGroups,
    MembusError, NamespaceLayout, NoopPublisher, PartitionMap, PartitionMapHistory, Placement,
    PrefixCursor, PrefixScanRequest, RangeSplit, RocksDbStorage, RoutingScope, StorageConfig,
    StorageEngine, ROUTING_CONTRACT_VERSION,
};
use serde_json::Value;
use tempfile::TempDir;

const TENANT: &str = "tenant-a";
const NS: &str = "docs";

fn scope() -> RoutingScope {
    RoutingScope::new(TENANT, NS)
}

fn split(start: &[u8], group: u32) -> RangeSplit {
    RangeSplit {
        start: start.to_vec(),
        group: GroupId(group),
    }
}

fn ordered(
    scope: RoutingScope,
    affinity: AffinityRule,
    splits: Vec<RangeSplit>,
) -> NamespaceLayout {
    NamespaceLayout {
        scope,
        affinity,
        placement: Placement::Ordered { splits },
    }
}

fn slash(depth: u8) -> AffinityRule {
    AffinityRule::Delimited {
        delimiter: b'/',
        depth,
    }
}

fn groups(plan: &membus::PrefixPlan) -> Vec<u32> {
    plan.targets.iter().map(|t| t.group.0).collect()
}

// ---------------------------------------------------------------------------------------------
// Contract: versioning, validation, epochs
// ---------------------------------------------------------------------------------------------

#[test]
fn partition_map_json_round_trips_and_gates_versions() {
    let map = PartitionMap::new(
        3,
        vec![
            ordered(scope(), slash(1), vec![split(b"", 1), split(b"m/", 2)]),
            NamespaceLayout {
                scope: RoutingScope::new("tenant-b", NS),
                affinity: slash(2),
                placement: Placement::Hashed {
                    buckets: vec![GroupId(4), GroupId(5), GroupId(4)],
                },
            },
        ],
    )
    .expect("map");
    assert_eq!(map.contract_version, ROUTING_CONTRACT_VERSION);
    let json = map.to_json().expect("json");
    assert_eq!(PartitionMap::from_json(&json).expect("decode"), map);

    let mut doc: Value = serde_json::from_slice(&json).expect("value");
    doc["contract_version"] = Value::from(ROUTING_CONTRACT_VERSION + 1);
    let err = PartitionMap::from_json(doc.to_string().as_bytes()).expect_err("future version");
    assert!(
        err.to_string()
            .contains("unsupported routing contract version"),
        "{err}"
    );

    let mut doc: Value = serde_json::from_slice(&json).expect("value");
    doc["surprise"] = Value::from(1);
    assert!(PartitionMap::from_json(doc.to_string().as_bytes()).is_err());

    let mut doc: Value = serde_json::from_slice(&json).expect("value");
    doc["layouts"].as_array_mut().expect("layouts").reverse();
    assert!(
        PartitionMap::from_json(doc.to_string().as_bytes()).is_err(),
        "layouts must be sorted by scope"
    );
}

#[test]
fn partition_map_rejects_invalid_layouts() {
    let bad = |layout: NamespaceLayout| PartitionMap::new(1, vec![layout]).expect_err("invalid");
    bad(ordered(scope(), slash(1), vec![split(b"a/", 1)]));
    bad(ordered(
        scope(),
        slash(1),
        vec![split(b"", 1), split(b"m/", 2), split(b"m/", 3)],
    ));
    bad(ordered(
        scope(),
        slash(1),
        vec![split(b"", 1), split(b"m/x", 2)],
    ));
    bad(ordered(scope(), slash(0), vec![split(b"", 1)]));
    bad(ordered(
        RoutingScope::new("", NS),
        slash(1),
        vec![split(b"", 1)],
    ));
    bad(ordered(
        RoutingScope::new("bad\ntenant", NS),
        slash(1),
        vec![split(b"", 1)],
    ));
    bad(ordered(scope(), slash(1), Vec::new()));
    bad(NamespaceLayout {
        scope: scope(),
        affinity: slash(1),
        placement: Placement::Hashed {
            buckets: Vec::new(),
        },
    });
    let ok = ordered(scope(), slash(1), vec![split(b"", 1)]);
    assert!(PartitionMap::new(0, vec![ok.clone()]).is_err(), "epoch 0");
    assert!(
        PartitionMap::new(1, vec![ok.clone(), ok]).is_err(),
        "duplicate scope"
    );
}

#[test]
fn stale_map_epoch_is_an_explicit_error() {
    let map =
        PartitionMap::new(7, vec![ordered(scope(), slash(1), vec![split(b"", 1)])]).expect("map");
    map.check_epoch(7).expect("current");
    match map.check_epoch(6) {
        Err(MembusError::StaleRoute {
            client_epoch,
            map_epoch,
        }) => assert_eq!((client_epoch, map_epoch), (6, 7)),
        other => panic!("expected StaleRoute, got {other:?}"),
    }
    let mut history = PartitionMapHistory::new(map.clone(), 2).expect("history");
    assert!(matches!(
        history.install(map),
        Err(MembusError::StaleRoute { .. })
    ));
    let err = map_missing(&history);
    assert!(matches!(err, MembusError::CutExpired(_)), "{err}");
}

fn map_missing(history: &PartitionMapHistory) -> MembusError {
    history.at(99).expect_err("unknown epoch")
}

#[test]
fn tenants_are_isolated_and_unmapped_scopes_are_not_found() {
    let map = PartitionMap::new(
        1,
        vec![
            ordered(scope(), slash(1), vec![split(b"", 1)]),
            ordered(
                RoutingScope::new("tenant-b", NS),
                slash(1),
                vec![split(b"", 2)],
            ),
        ],
    )
    .expect("map");
    assert_eq!(map.route(&scope(), b"k/1").expect("a").group, GroupId(1));
    assert_eq!(
        map.route(&RoutingScope::new("tenant-b", NS), b"k/1")
            .expect("b")
            .group,
        GroupId(2)
    );
    assert!(matches!(
        map.route(&RoutingScope::new("tenant-c", NS), b"k/1"),
        Err(MembusError::NotFound(_))
    ));
}

// ---------------------------------------------------------------------------------------------
// Affinity routing and prefix pruning
// ---------------------------------------------------------------------------------------------

#[test]
fn affinity_family_keeps_record_guard_index_and_lease_keys_together() {
    let family_keys: [&[u8]; 5] = [
        b"users/42/",
        b"users/42/body",
        b"users/42/guard",
        b"users/42/idem/req-9",
        b"users/42/lease",
    ];
    let hashed = PartitionMap::new(
        1,
        vec![NamespaceLayout {
            scope: scope(),
            affinity: slash(2),
            placement: Placement::Hashed {
                buckets: (0..16).map(GroupId).collect(),
            },
        }],
    )
    .expect("hashed");
    let ordered_map = PartitionMap::new(
        1,
        vec![ordered(
            scope(),
            slash(2),
            vec![
                split(b"", 1),
                split(b"users/42/", 2),
                split(b"users/43/", 3),
            ],
        )],
    )
    .expect("ordered");
    for map in [&hashed, &ordered_map] {
        let stamps: BTreeSet<_> = family_keys
            .iter()
            .map(|k| map.route(&scope(), k).expect("route"))
            .map(|s| (s.group, s.family))
            .collect();
        assert_eq!(stamps.len(), 1, "{stamps:?}");
        let (_, family) = stamps.into_iter().next().expect("one");
        assert_eq!(family, b"users/42/");
    }
    assert_eq!(
        ordered_map.route(&scope(), b"users/42/x").expect("r").group,
        GroupId(2)
    );
    assert_eq!(
        ordered_map.route(&scope(), b"users/41/x").expect("r").group,
        GroupId(1)
    );
    assert_eq!(
        ordered_map.route(&scope(), b"users/43/x").expect("r").group,
        GroupId(3)
    );

    // Independent families spread across the hash buckets.
    let spread: BTreeSet<_> = (0..200)
        .map(|i| hashed.route(&scope(), format!("users/{i}/body").as_bytes()))
        .map(|s| s.expect("route").group)
        .collect();
    assert!(
        spread.len() > 8,
        "families hashed to {} groups",
        spread.len()
    );
}

#[test]
fn prefix_plans_prune_split_and_unsplit_prefixes() {
    let map = PartitionMap::new(
        1,
        vec![ordered(
            scope(),
            AffinityRule::WholeKey,
            vec![
                split(b"", 1),
                split(b"c", 2),
                split(b"e", 1),
                split(b"k\xff", 3),
                split(b"k\xff\xff", 4),
            ],
        )],
    )
    .expect("map");
    let plan = |prefix: &[u8]| map.plan_prefix(&scope(), prefix).expect("plan");

    // Empty prefix: every group, with non-adjacent ranges of one group kept separate.
    let all = plan(b"");
    assert_eq!(groups(&all), vec![1, 2, 3, 4]);
    assert_eq!(
        all.targets[0].ranges,
        vec![
            KeyRange {
                start: Vec::new(),
                end: Some(b"c".to_vec())
            },
            KeyRange {
                start: b"e".to_vec(),
                end: Some(b"k\xff".to_vec())
            },
        ]
    );
    assert_eq!(
        all.targets[3].ranges[0].end, None,
        "last range is unbounded"
    );

    // Unsplit prefixes stay in one group.
    assert_eq!(groups(&plan(b"a")), vec![1]);
    assert_eq!(
        groups(&plan(b"c")),
        vec![2],
        "prefix equal to a split start"
    );
    assert_eq!(groups(&plan(b"b\xff")), vec![1], "0xff tail before a split");
    assert_eq!(plan(b"b\xff").targets[0].ranges[0].end, Some(b"c".to_vec()));

    // Split prefixes contact exactly the overlapping groups.
    assert_eq!(groups(&plan(b"k")), vec![1, 3, 4]);
    assert_eq!(
        groups(&plan(b"k\xff")),
        vec![3, 4],
        "0xff suffix spanning a split"
    );
    assert_eq!(groups(&plan(b"k\xff\xff")), vec![4]);
    let tail = plan(b"\xff\xff");
    assert_eq!(groups(&tail), vec![4]);
    assert_eq!(
        tail.targets[0].ranges[0].end, None,
        "all-0xff prefix has no successor"
    );
    assert_eq!(groups(&plan(b"d")), vec![2]);
}

#[test]
fn hashed_prefix_plans_pin_complete_families_to_one_group() {
    let map = PartitionMap::new(
        1,
        vec![NamespaceLayout {
            scope: scope(),
            affinity: slash(2),
            placement: Placement::Hashed {
                buckets: vec![GroupId(1), GroupId(2), GroupId(3), GroupId(2)],
            },
        }],
    )
    .expect("map");
    let family = map
        .plan_prefix(&scope(), b"users/42/profile")
        .expect("plan");
    assert_eq!(family.family.as_deref(), Some(&b"users/42/"[..]));
    assert_eq!(family.targets.len(), 1);
    assert_eq!(
        family.targets[0].group,
        map.route(&scope(), b"users/42/").expect("route").group
    );
    let scattered = map.plan_prefix(&scope(), b"users/").expect("plan");
    assert_eq!(scattered.family, None);
    assert_eq!(groups(&scattered), vec![1, 2, 3], "distinct buckets only");
    assert_eq!(
        groups(&map.plan_prefix(&scope(), b"").expect("plan")),
        vec![1, 2, 3]
    );
}

// ---------------------------------------------------------------------------------------------
// Stable cursor over real storage groups
// ---------------------------------------------------------------------------------------------

struct Cluster {
    _dirs: Vec<TempDir>,
    groups: LocalGroups,
}

impl Cluster {
    fn new(ids: &[u32]) -> Self {
        let mut dirs = Vec::new();
        let mut groups = LocalGroups::new(CutPins::new(64, 60_000));
        for &id in ids {
            let dir = TempDir::new().expect("tempdir");
            let storage = RocksDbStorage::open(
                dir.path(),
                StorageConfig::default(),
                Arc::new(NoopPublisher),
            )
            .expect("open");
            groups.insert(GroupId(id), Arc::new(storage) as Arc<dyn StorageEngine>);
            dirs.push(dir);
        }
        Self {
            _dirs: dirs,
            groups,
        }
    }

    fn storage(&self, group: GroupId) -> &Arc<dyn StorageEngine> {
        self.groups.storage(group).expect("group")
    }

    fn put(&self, map: &PartitionMap, key: &[u8], value: &[u8]) {
        let group = map.route(&scope(), key).expect("route").group;
        self.storage(group)
            .put(NS, key, value, Ack::Fast, ExpectedVersion::Any)
            .expect("put");
    }

    fn delete(&self, group: GroupId, key: &[u8]) {
        self.storage(group)
            .remove(NS, key, Ack::Fast, ExpectedVersion::Any)
            .expect("remove");
    }
}

fn request(prefix: &[u8], cursor: Option<String>, limit: usize) -> PrefixScanRequest {
    PrefixScanRequest {
        scope: scope(),
        prefix: prefix.to_vec(),
        cursor,
        limit,
        max_bytes: 1024 * 1024,
        ttl_ms: 60_000,
    }
}

fn map_v1() -> PartitionMap {
    PartitionMap::new(
        1,
        vec![ordered(
            scope(),
            slash(1),
            vec![split(b"", 1), split(b"k/", 2)],
        )],
    )
    .expect("map v1")
}

fn map_v2() -> PartitionMap {
    PartitionMap::new(
        2,
        vec![ordered(
            scope(),
            slash(1),
            vec![
                split(b"", 1),
                split(b"f/", 3),
                split(b"k/", 2),
                split(b"p/", 3),
            ],
        )],
    )
    .expect("map v2")
}

fn seed_keys(cluster: &Cluster, map: &PartitionMap) -> Vec<Vec<u8>> {
    let mut keys = Vec::new();
    for family in b'a'..=b't' {
        for i in 0..5 {
            let key = format!("{}/{i}", family as char).into_bytes();
            cluster.put(map, &key, &key);
            keys.push(key);
        }
    }
    // Keys exercising 0x00 and 0xff bytes at the family edge.
    for key in [
        b"k/\x00".to_vec(),
        b"k/\xff".to_vec(),
        b"k/\xff\xff".to_vec(),
    ] {
        cluster.put(map, &key, b"edge");
        keys.push(key);
    }
    keys.sort();
    keys
}

/// Move every key that map v2 assigns elsewhere, as a rebalancer would after the cut.
fn migrate_to_v2(cluster: &Cluster, v1: &PartitionMap, v2: &PartitionMap, keys: &[Vec<u8>]) {
    for key in keys {
        let from = v1.route(&scope(), key).expect("v1").group;
        let to = v2.route(&scope(), key).expect("v2").group;
        if from != to {
            let rec = cluster
                .storage(from)
                .get(NS, key)
                .expect("get")
                .expect("present");
            cluster
                .storage(to)
                .put(NS, key, &rec.value, Ack::Fast, ExpectedVersion::Any)
                .expect("copy");
            cluster.delete(from, key);
        }
    }
}

#[test]
fn prefix_cursor_pages_across_a_map_split_without_gaps_or_duplicates() {
    let cluster = Cluster::new(&[1, 2, 3]);
    let v1 = map_v1();
    let keys = seed_keys(&cluster, &v1);
    let mut history = PartitionMapHistory::new(v1.clone(), 4).expect("history");

    let first = scan_prefix_page(&history, &cluster.groups, &request(b"", None, 7)).expect("p1");
    assert_eq!(first.contacted_groups, vec![GroupId(1), GroupId(2)]);
    assert_eq!(first.cut.map_epoch, 1);
    assert_eq!(first.entries.len(), 7);
    let mut seen: Vec<Vec<u8>> = first.entries.iter().map(|e| e.key.clone()).collect();

    // The map splits and data moves; unrelated writes and deletes land after the cut.
    let v2 = map_v2();
    migrate_to_v2(&cluster, &v1, &v2, &keys);
    history.install(v2.clone()).expect("install v2");
    cluster.put(&v2, b"b/late", b"late");
    cluster.delete(GroupId(1), b"c/0");
    cluster.delete(GroupId(3), b"q/1");

    let mut cursor = first.next_cursor;
    let mut pages = 1;
    while let Some(token) = cursor {
        let decoded = PrefixCursor::decode(&token).expect("cursor");
        assert_eq!(decoded.map_epoch(), 1, "cursor stays on the planning epoch");
        let page = scan_prefix_page(&history, &cluster.groups, &request(b"", Some(token), 7))
            .expect("page");
        assert!(
            page.contacted_groups.iter().all(|g| [1, 2].contains(&g.0)),
            "old cut is served by its own groups: {:?}",
            page.contacted_groups
        );
        assert!(page.entries.len() <= 7);
        seen.extend(page.entries.iter().map(|e| e.key.clone()));
        cursor = page.next_cursor;
        pages += 1;
    }
    assert!(pages > 10);
    assert_eq!(
        seen, keys,
        "every key exactly once, in order, at the original cut"
    );
    assert_eq!(
        cluster.groups.pins().active(),
        0,
        "final page releases the cut"
    );

    // A fresh scan plans on the new map and sees the new state.
    let mut fresh = Vec::new();
    let mut cursor = None;
    loop {
        let page =
            scan_prefix_page(&history, &cluster.groups, &request(b"", cursor, 50)).expect("fresh");
        assert_eq!(page.cut.map_epoch, 2);
        fresh.extend(page.entries.into_iter().map(|e| e.key));
        cursor = page.next_cursor;
        if cursor.is_none() {
            break;
        }
    }
    assert!(fresh.contains(&b"b/late".to_vec()));
    assert!(!fresh.contains(&b"c/0".to_vec()));
    assert!(!fresh.contains(&b"q/1".to_vec()));
    assert_eq!(fresh.len(), keys.len() - 1);
}

#[test]
fn contacted_groups_match_the_pruned_plan() {
    let cluster = Cluster::new(&[1, 2, 3]);
    let v2 = map_v2();
    seed_keys(&cluster, &v2);
    let history = PartitionMapHistory::new(v2, 2).expect("history");
    cluster.groups.take_calls();

    let cases: [(&[u8], &[u32]); 5] = [
        (b"", &[1, 2, 3]),
        (b"a/", &[1]),
        (b"q/", &[3]),
        (b"k/\xff", &[2]),
        (b"z", &[3]),
    ];
    for (prefix, expected) in cases {
        let page = scan_prefix_page(&history, &cluster.groups, &request(prefix, None, 1_000))
            .expect("scan");
        let contacted: Vec<u32> = page.contacted_groups.iter().map(|g| g.0).collect();
        assert_eq!(contacted, expected, "prefix {prefix:?}");
        let calls: Vec<u32> = cluster.groups.take_calls().iter().map(|g| g.0).collect();
        assert_eq!(calls, expected, "measured calls for {prefix:?}");
        assert!(page.entries.iter().all(|e| e.key.starts_with(prefix)));
        assert!(page.next_cursor.is_none());
    }
    let ff =
        scan_prefix_page(&history, &cluster.groups, &request(b"k/\xff", None, 10)).expect("ff");
    let keys: Vec<&[u8]> = ff.entries.iter().map(|e| e.key.as_slice()).collect();
    assert_eq!(keys, vec![&b"k/\xff"[..], &b"k/\xff\xff"[..]]);
}

#[test]
fn byte_budgets_never_skip_keys_from_slower_groups() {
    let cluster = Cluster::new(&[1, 2]);
    let map = PartitionMap::new(
        1,
        vec![NamespaceLayout {
            scope: scope(),
            affinity: slash(1),
            placement: Placement::Hashed {
                buckets: vec![GroupId(1), GroupId(2)],
            },
        }],
    )
    .expect("map");
    let mut keys = Vec::new();
    for i in 0..40u32 {
        let key = format!("f{i:02}/k").into_bytes();
        // Uneven values make one group hit its byte budget long before the other.
        let size = if i % 3 == 0 { 400 } else { 8 };
        cluster.put(&map, &key, &vec![b'v'; size]);
        keys.push(key);
    }
    keys.sort();
    let history = PartitionMapHistory::new(map, 1).expect("history");
    let mut seen = Vec::new();
    let mut cursor = None;
    loop {
        let mut req = request(b"", cursor, 6);
        req.max_bytes = 900;
        let page = scan_prefix_page(&history, &cluster.groups, &req).expect("page");
        seen.extend(page.entries.into_iter().map(|e| e.key));
        cursor = page.next_cursor;
        if cursor.is_none() {
            break;
        }
    }
    assert_eq!(seen, keys);
}

#[test]
fn prefix_cursor_expires_explicitly() {
    let cluster = Cluster::new(&[1, 2]);
    let v1 = map_v1();
    seed_keys(&cluster, &v1);

    // Released views.
    let history = PartitionMapHistory::new(v1.clone(), 1).expect("history");
    let page = scan_prefix_page(&history, &cluster.groups, &request(b"", None, 5)).expect("p1");
    for member in &page.cut.members {
        assert!(cluster.groups.pins().release(member));
    }
    let err = scan_prefix_page(
        &history,
        &cluster.groups,
        &request(b"", page.next_cursor, 5),
    )
    .expect_err("released");
    assert!(matches!(err, MembusError::CutExpired(_)), "{err}");

    // Retired map epoch releases the cursor's pins immediately.
    let mut history = PartitionMapHistory::new(v1.clone(), 1).expect("history");
    let page = scan_prefix_page(&history, &cluster.groups, &request(b"", None, 5)).expect("p1");
    history.install(map_v2()).expect("v2");
    let err = scan_prefix_page(
        &history,
        &cluster.groups,
        &request(b"", page.next_cursor, 5),
    )
    .expect_err("retired");
    assert!(matches!(err, MembusError::CutExpired(_)), "{err}");
    assert_eq!(cluster.groups.pins().active(), 0);

    // Retention deadline.
    let history = PartitionMapHistory::new(v1, 1).expect("history");
    let mut req = request(b"", None, 5);
    req.ttl_ms = 250;
    let page = scan_prefix_page(&history, &cluster.groups, &req).expect("p1");
    std::thread::sleep(std::time::Duration::from_millis(600));
    let err = scan_prefix_page(
        &history,
        &cluster.groups,
        &request(b"", page.next_cursor, 5),
    )
    .expect_err("deadline");
    assert!(matches!(err, MembusError::CutExpired(_)), "{err}");

    // Scope replay and tampering are rejected outright.
    let page = scan_prefix_page(&history, &cluster.groups, &request(b"a", None, 2)).expect("p1");
    let token = page.next_cursor.expect("more");
    let err = scan_prefix_page(
        &history,
        &cluster.groups,
        &request(b"b", Some(token.clone()), 2),
    )
    .expect_err("other prefix");
    assert!(matches!(err, MembusError::InvalidArgument(_)), "{err}");
    let mut forged = token;
    forged.push('A');
    assert!(scan_prefix_page(&history, &cluster.groups, &request(b"a", Some(forged), 2)).is_err());
}

#[test]
fn prefix_scan_validates_limits() {
    let cluster = Cluster::new(&[1, 2]);
    let history = PartitionMapHistory::new(map_v1(), 1).expect("history");
    assert!(scan_prefix_page(&history, &cluster.groups, &request(b"", None, 0)).is_err());
    let mut req = request(b"", None, 1);
    req.max_bytes = 0;
    assert!(scan_prefix_page(&history, &cluster.groups, &req).is_err());
    let mut req = request(b"", None, 1);
    req.scope = RoutingScope::new("tenant-z", NS);
    assert!(matches!(
        scan_prefix_page(&history, &cluster.groups, &req),
        Err(MembusError::NotFound(_))
    ));
}

#[test]
fn a_forged_cursor_cannot_release_a_neighbouring_scan() {
    let cluster = Cluster::new(&[1, 2]);
    let v1 = map_v1();
    seed_keys(&cluster, &v1);
    let history = PartitionMapHistory::new(v1, 1).expect("history");
    let victim =
        scan_prefix_page(&history, &cluster.groups, &request(b"", None, 5)).expect("victim");
    let probe = scan_prefix_page(&history, &cluster.groups, &request(b"", None, 5)).expect("probe");
    let mut forged =
        PrefixCursor::decode(probe.next_cursor.as_deref().expect("more")).expect("decode");
    for m in &mut forged.cut.members {
        m.pin = m.pin.wrapping_sub(2);
    }
    forged.last_key = Some(vec![0xff; 8]);
    let _ = scan_prefix_page(
        &history,
        &cluster.groups,
        &request(b"", Some(forged.encode().expect("encode")), 5),
    );
    let page = scan_prefix_page(
        &history,
        &cluster.groups,
        &request(b"", victim.next_cursor, 5),
    )
    .expect("the victim's cut survives a forged neighbour");
    assert!(!page.entries.is_empty());
}

#[test]
fn partition_map_rejects_same_namespace_across_tenants_on_one_group() {
    let shared_group = PartitionMap::new(
        1,
        vec![
            ordered(
                RoutingScope::new("tenant-a", NS),
                slash(1),
                vec![split(b"", 1)],
            ),
            ordered(
                RoutingScope::new("tenant-b", NS),
                slash(1),
                vec![split(b"", 1)],
            ),
        ],
    );
    assert!(
        matches!(shared_group, Err(MembusError::InvalidArgument(_))),
        "same namespace on one group across tenants must be rejected: {shared_group:?}"
    );

    // Distinct groups for same namespace, or distinct namespaces on one group, remain allowed.
    assert!(PartitionMap::new(
        1,
        vec![
            ordered(
                RoutingScope::new("tenant-a", NS),
                slash(1),
                vec![split(b"", 1)]
            ),
            ordered(
                RoutingScope::new("tenant-b", NS),
                slash(1),
                vec![split(b"", 2)]
            ),
        ],
    )
    .is_ok());
    assert!(PartitionMap::new(
        1,
        vec![
            ordered(
                RoutingScope::new("tenant-a", "ns1"),
                slash(1),
                vec![split(b"", 1)]
            ),
            ordered(
                RoutingScope::new("tenant-b", "ns2"),
                slash(1),
                vec![split(b"", 1)]
            ),
        ],
    )
    .is_ok());
}
