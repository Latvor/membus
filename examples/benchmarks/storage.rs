use super::{make_bench_dir, LatencyStats};
use membus::{
    Ack, BfsOptions, ExpectedVersion, GraphDirection, GraphEdgeEntry, IndexMutations,
    NoopPublisher, OrderedIndexEntry, OrderedKeyFilter, OrderedQueryOptions, RocksDbStorage,
    SearchConfig, SearchDocument, SearchEngine, SearchMode, SearchQuery, SearchVisibility,
    StorageConfig, StorageEngine,
};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub(super) fn bench_in_process_fast_write_read(root: &std::path::Path) {
    let dir = make_bench_dir(root, "inproc_fast");
    let storage = RocksDbStorage::open(&dir, StorageConfig::default(), Arc::new(NoopPublisher))
        .expect("open");

    let n = 20_000usize;
    let payload = vec![0xABu8; 256];
    let mut write_lat = Vec::with_capacity(n);
    let mut read_lat = Vec::with_capacity(n);
    let mut write_elapsed = Duration::ZERO;
    let mut read_elapsed = Duration::ZERO;

    for i in 0..n {
        let key = format!("k/{i:06}");
        let t0 = Instant::now();
        storage
            .put(
                "bench",
                key.as_bytes(),
                &payload,
                Ack::Fast,
                ExpectedVersion::Any,
            )
            .expect("put");
        let dt_w = t0.elapsed();
        write_elapsed += dt_w;
        write_lat.push(dt_w.as_nanos() as u64);

        let t1 = Instant::now();
        let rec = storage
            .get("bench", key.as_bytes())
            .expect("get")
            .expect("immediate recall");
        let dt_r = t1.elapsed();
        read_elapsed += dt_r;
        read_lat.push(dt_r.as_nanos() as u64);
        assert_eq!(rec.value.len(), payload.len());
    }
    LatencyStats::from_samples_ns(write_lat, write_elapsed)
        .print("1a. In-proc Ack::Fast put (256B, immediate RAM)");
    LatencyStats::from_samples_ns(read_lat, read_elapsed)
        .print("1b. In-proc immediate point get (256B)");

    drop(storage);
    let _ = std::fs::remove_dir_all(&dir);
}

fn point_reads(storage: &RocksDbStorage, num_keys: usize, value_len: usize) {
    let mut cold_lat = Vec::with_capacity(5_000);
    let start_cold = Instant::now();
    for i in 0..5_000usize {
        let idx = (i * 7919) % num_keys;
        let key = format!("r/{idx:06}");
        let t0 = Instant::now();
        let rec = storage
            .get("readset", key.as_bytes())
            .expect("cold get")
            .expect("present");
        cold_lat.push(t0.elapsed().as_nanos() as u64);
        assert_eq!(rec.value.len(), value_len);
    }
    LatencyStats::from_samples_ns(cold_lat, start_cold.elapsed())
        .print("6a. Cold point get (1 KiB, 30k keys, 1 MiB cache)");

    let mut warm_lat = Vec::with_capacity(20_000);
    let start_warm = Instant::now();
    for i in 0..20_000usize {
        let idx = i % 512;
        let key = format!("r/{idx:06}");
        let t0 = Instant::now();
        let rec = storage
            .get("readset", key.as_bytes())
            .expect("warm get")
            .expect("present");
        warm_lat.push(t0.elapsed().as_nanos() as u64);
        assert_eq!(rec.value.len(), value_len);
    }
    LatencyStats::from_samples_ns(warm_lat, start_warm.elapsed())
        .print("6b. Warm point get 1t (1 KiB, hot 512-key subset)");
}

fn parallel_reads(storage: &Arc<RocksDbStorage>) {
    let start_8t = Instant::now();
    let mut reader_handles = Vec::new();
    for tid in 0..8usize {
        let s = Arc::clone(storage);
        reader_handles.push(std::thread::spawn(move || {
            let mut lats = Vec::with_capacity(10_000);
            for i in 0..10_000usize {
                let idx = (tid * 97 + i) % 512;
                let key = format!("r/{idx:06}");
                let t0 = Instant::now();
                let rec = s
                    .get("readset", key.as_bytes())
                    .expect("8t get")
                    .expect("some");
                lats.push(t0.elapsed().as_nanos() as u64);
                assert_eq!(rec.value.len(), 1024);
            }
            lats
        }));
    }
    let mut lat_8t = Vec::with_capacity(80_000);
    for h in reader_handles {
        lat_8t.extend(h.join().expect("reader join"));
    }
    LatencyStats::from_samples_ns(lat_8t, start_8t.elapsed())
        .print("6c. Warm point get 8t (1 KiB, hot 512-key subset)");
}

fn sample_snapshots(storage: &Arc<RocksDbStorage>) {
    let stop = Arc::new(AtomicBool::new(false));
    let mut writer_handles = Vec::new();
    for w in 0..4usize {
        let s = Arc::clone(storage);
        let stop_ref = Arc::clone(&stop);
        writer_handles.push(std::thread::spawn(move || {
            let mut n = 0usize;
            while !stop_ref.load(Ordering::Relaxed) {
                let _ = s.put(
                    "active",
                    format!("w{w}/k{}", n % 1024).as_bytes(),
                    b"active-write",
                    Ack::Fast,
                    ExpectedVersion::Any,
                );
                n += 1;
            }
        }));
    }

    let mut snap_lat = Vec::with_capacity(10_000);
    let start_snap = Instant::now();
    for _ in 0..10_000 {
        let t0 = Instant::now();
        let snap = storage.open_snapshot().expect("open_snapshot");
        snap_lat.push(t0.elapsed().as_nanos() as u64);
        drop(snap);
    }
    LatencyStats::from_samples_ns(snap_lat, start_snap.elapsed())
        .print("6d. O(1) MVCC open_snapshot under 4 active writers");

    stop.store(true, Ordering::Relaxed);
    for h in writer_handles {
        h.join().expect("join writer");
    }
}

pub(super) async fn bench_warm_cold_reads_and_mvcc_snapshots(root: &std::path::Path) {
    let dir = make_bench_dir(root, "reads_mvcc");
    let num_keys = 30_000usize;
    let payload = vec![0x77u8; 1024];

    {
        let storage = RocksDbStorage::open(&dir, StorageConfig::default(), Arc::new(NoopPublisher))
            .expect("open seed");
        for i in 0..num_keys {
            storage
                .put(
                    "readset",
                    format!("r/{i:06}").as_bytes(),
                    &payload,
                    Ack::Fast,
                    ExpectedVersion::Any,
                )
                .expect("seed");
        }
        storage.flush_wal(true).expect("flush");
    }

    let cold_cfg = StorageConfig {
        block_cache_bytes: 1024 * 1024,
        ..StorageConfig::default()
    };
    let storage = Arc::new(
        RocksDbStorage::open(&dir, cold_cfg, Arc::new(NoopPublisher)).expect("reopen cold"),
    );

    point_reads(&storage, num_keys, payload.len());
    parallel_reads(&storage);
    sample_snapshots(&storage);

    drop(storage);
    let _ = std::fs::remove_dir_all(&dir);
}

pub(super) fn bench_partial_ordered_queue_and_graph_bfs(root: &std::path::Path) {
    let dir = make_bench_dir(root, "idx_graph");
    let storage = RocksDbStorage::open(&dir, StorageConfig::default(), Arc::new(NoopPublisher))
        .expect("open");

    // Seed 10,000 tasks where 1,000 are active in the partial "ready_queue" index.
    for i in 0..10_000u32 {
        let idx = if i % 10 == 0 {
            let prio = (i % 4) as u8;
            let mut sort_key = Vec::with_capacity(5);
            sort_key.push(prio);
            sort_key.extend_from_slice(&i.to_be_bytes());
            Some(IndexMutations {
                ordered: vec![OrderedIndexEntry {
                    index_id: "ready_queue".to_owned(),
                    sort_key,
                    summary: format!("task:{i}").into_bytes(),
                }],
                edges: Vec::new(),
            })
        } else {
            None
        };
        storage
            .put_indexed(
                "work",
                format!("task/{i:05}").as_bytes(),
                b"bench-payload",
                Ack::Fast,
                ExpectedVersion::Any,
                idx.as_ref(),
                None,
            )
            .expect("seed task");
    }

    let snap = storage.open_snapshot().expect("snap");
    let q_opts = OrderedQueryOptions {
        filter: OrderedKeyFilter::Prefix(vec![0u8]),
        after_cursor: None,
        limit: 32,
        max_bytes: 256 * 1024,
    };
    let mut q_lats = Vec::with_capacity(5_000);
    let t_start = Instant::now();
    for _ in 0..5_000 {
        let t0 = Instant::now();
        let page = storage
            .query_ordered_index(&snap, "work", "ready_queue", &q_opts)
            .expect("ordered scan");
        q_lats.push(t0.elapsed().as_nanos() as u64);
        assert_eq!(page.entries.len(), 32);
    }
    LatencyStats::from_samples_ns(q_lats, t_start.elapsed())
        .print("7. Partial ordered queue scan (top-32 / 10k tasks)");
    drop(snap);

    // Seed 2,000-node graph with out-degree 4.
    let nodes = 2_000usize;
    for u in 0..nodes {
        let mut edges = Vec::with_capacity(4);
        for d in 1..=4usize {
            let v = (u * 3 + d * 17) % nodes;
            edges.push(GraphEdgeEntry {
                index_id: "deps".to_owned(),
                src_id: format!("n{u:04}").into_bytes(),
                rel_label: b"links".to_vec(),
                dst_id: format!("n{v:04}").into_bytes(),
                meta: b"w1".to_vec(),
            });
        }
        storage
            .put_indexed(
                "graph",
                format!("n{u:04}").as_bytes(),
                b"node",
                Ack::Fast,
                ExpectedVersion::Any,
                Some(&IndexMutations {
                    ordered: Vec::new(),
                    edges,
                }),
                None,
            )
            .expect("seed node");
    }

    let g_snap = storage.open_snapshot().expect("g_snap");
    let bfs_opts = BfsOptions {
        direction: GraphDirection::Out,
        rel_filter: Some(b"links".to_vec()),
        max_hops: 2,
        max_nodes: 256,
        max_bytes: None,
    };
    let mut bfs_lats = Vec::with_capacity(2_000);
    let b_start = Instant::now();
    for i in 0..2_000usize {
        let seed = format!("n{:04}", i % nodes);
        let t0 = Instant::now();
        let res = storage
            .bfs_traverse(&g_snap, "graph", "deps", seed.as_bytes(), &bfs_opts)
            .expect("bfs");
        bfs_lats.push(t0.elapsed().as_nanos() as u64);
        assert!(res.visited_nodes.len() >= 5);
    }
    LatencyStats::from_samples_ns(bfs_lats, b_start.elapsed())
        .print("8. 2-hop graph BFS traversal (deg-4, 2k-node graph)");
    drop(g_snap);

    drop(storage);
    let _ = std::fs::remove_dir_all(&dir);
}

pub(super) fn bench_tantivy_and_tier0_search(root: &std::path::Path) {
    let dir = make_bench_dir(root, "tantivy");
    let storage = Arc::new(
        RocksDbStorage::open(&dir, StorageConfig::default(), Arc::new(NoopPublisher))
            .expect("open"),
    );
    let engine = SearchEngine::open(
        &dir,
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        SearchConfig {
            commit_interval_ms: 60_000,
            max_buffered_docs: 10_000,
            max_overlay_docs: 16_384,
            ..SearchConfig::default()
        },
    )
    .expect("open search");

    let num_docs = 5_000usize;
    for i in 0..num_docs {
        let topic = match i % 5 {
            0 => "consensus storage durability replication",
            1 => "routing pipeline backpressure scheduler",
            2 => "graph adjacency traversal index",
            3 => "security certificate mutual authentication",
            _ => "telemetry latency histogram benchmark",
        };
        engine
            .index_document(
                SearchDocument {
                    namespace: "corpus".to_owned(),
                    doc_id: format!("doc/{i:05}"),
                    kind: "article".to_owned(),
                    title: format!("Membus Technical Note {i} ({topic})"),
                    tags: vec![format!("grp{}", i % 10), "v2".to_owned()],
                    body: format!(
                        "Document {i} discusses {topic} with TokenMarker_{:04} and exact literal RefCode_X{i:04}.",
                        i % 100
                    ),
                    visibility: SearchVisibility::Public,
                },
                Ack::Fast,
            )
            .expect("seed doc");
    }
    engine.flush_sync().expect("flush corpus");

    // 9a. Tantivy BM25 search over disk-persisted segments.
    let bm25_q = SearchQuery {
        namespace: Some("corpus".to_owned()),
        kind: Some("article".to_owned()),
        query: "consensus durability".to_owned(),
        mode: SearchMode::Bm25,
        limit: 20,
    };
    let mut bm25_lats = Vec::with_capacity(1_000);
    let t_bm25 = Instant::now();
    for _ in 0..1_000 {
        let t0 = Instant::now();
        let page = engine.search(&bm25_q).expect("bm25");
        bm25_lats.push(t0.elapsed().as_nanos() as u64);
        assert_eq!(page.hits.len(), 20);
    }
    LatencyStats::from_samples_ns(bm25_lats, t_bm25.elapsed())
        .print("9a. Tantivy BM25 search (5k docs, disk-persisted)");

    // 9b. Tantivy case-sensitive literal trigram substring search.
    let mut lit_lats = Vec::with_capacity(1_000);
    let t_lit = Instant::now();
    for i in 0..1_000usize {
        let q = SearchQuery {
            namespace: Some("corpus".to_owned()),
            kind: None,
            query: format!("RefCode_X{:04}", (i * 3) % num_docs),
            mode: SearchMode::LiteralSubstring,
            limit: 10,
        };
        let t0 = Instant::now();
        let page = engine.search(&q).expect("literal");
        lit_lats.push(t0.elapsed().as_nanos() as u64);
        assert_eq!(page.hits.len(), 1);
    }
    LatencyStats::from_samples_ns(lit_lats, t_lit.elapsed())
        .print("9b. Tantivy LiteralSubstring trigram search (5k docs)");

    // 9c. 0 ms Tier-0 RAM overlay search-your-writes BEFORE Tantivy commit.
    let mut t0_lats = Vec::with_capacity(200);
    let t_overlay = Instant::now();
    for i in 0..200usize {
        let marker = format!("LiveInstantToken_{i:04}");
        let start = Instant::now();
        engine
            .index_document(
                SearchDocument {
                    namespace: "corpus".to_owned(),
                    doc_id: format!("live/{i:04}"),
                    kind: "live".to_owned(),
                    title: format!("Live {marker}"),
                    tags: vec!["tier0".to_owned()],
                    body: format!("immediate overlay payload {marker}"),
                    visibility: SearchVisibility::Public,
                },
                Ack::Fast,
            )
            .expect("live index");
        let page = engine
            .search(&SearchQuery {
                namespace: Some("corpus".to_owned()),
                kind: Some("live".to_owned()),
                query: marker,
                mode: SearchMode::LiteralSubstring,
                limit: 5,
            })
            .expect("live search");
        t0_lats.push(start.elapsed().as_nanos() as u64);
        assert_eq!(page.hits.len(), 1);
    }
    LatencyStats::from_samples_ns(t0_lats, t_overlay.elapsed())
        .print("9c. Tier-0 RAM overlay 0ms index+search (pre-commit)");

    drop(engine);
    drop(storage);
    let _ = std::fs::remove_dir_all(&dir);
}
