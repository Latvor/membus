//! Keys-only prefix enumeration walks a key directory that matches `CF_KV` exactly.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use membus::storage::codec::{encode_kv_key, encode_record};
use membus::storage::{NoopPublisher, RocksDbStorage, StorageConfig, StorageEngine};
use membus::{
    Ack, ExpectedVersion, MutationOp, ReplicatedDelta, ReplicationStamp, ScanOptions, WriteMutation,
};
use rocksdb::perf::{set_perf_stats, PerfContext, PerfStatsLevel};
use rocksdb::{ColumnFamilyDescriptor, Options, DB, DEFAULT_COLUMN_FAMILY_NAME};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

const NS: &str = "graph";
const ROW_OVERHEAD: usize = 16;

fn open(dir: &TempDir) -> RocksDbStorage {
    RocksDbStorage::open(
        dir.path(),
        StorageConfig::default(),
        Arc::new(NoopPublisher),
    )
    .expect("open storage")
}

/// Deterministic, poorly compressible bytes so large values land in blob files.
fn value(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as u8
        })
        .collect()
}

fn scan(after_key: Option<Vec<u8>>, limit: usize, max_bytes: usize) -> ScanOptions {
    ScanOptions {
        after_key,
        limit,
        max_bytes,
    }
}

/// Every key under `prefix` in the same snapshot, from the records scan.
fn record_keys(
    storage: &RocksDbStorage,
    snap: &membus::storage::OwnedSnapshot,
    prefix: &[u8],
) -> Vec<Vec<u8>> {
    let mut keys = Vec::new();
    let mut after = None;
    loop {
        let page = storage
            .scan_prefix(snap, NS, prefix, &scan(after, 4096, 64 << 20))
            .expect("records scan");
        keys.extend(page.records.into_iter().map(|r| r.key));
        match page.next_cursor {
            Some(cursor) => after = Some(cursor),
            None => return keys,
        }
    }
}

/// The keys-only page the contract defines: key bytes plus a fixed row overhead
/// against `max_bytes`, the first row always admitted, the last key as cursor.
fn expected_page(
    keys: &[Vec<u8>],
    after: Option<&[u8]>,
    limit: usize,
    max_bytes: usize,
) -> (Vec<Vec<u8>>, bool) {
    let mut rows = Vec::new();
    let mut used = 0usize;
    for key in keys
        .iter()
        .filter(|k| after.is_none_or(|a| k.as_slice() > a))
    {
        let cost = key.len() + ROW_OVERHEAD;
        if rows.len() >= limit || (!rows.is_empty() && used + cost > max_bytes) {
            return (rows, true);
        }
        used += cost;
        rows.push(key.clone());
    }
    (rows, false)
}

/// Assert page-for-page equality of keys-only enumeration with the contract.
fn assert_keys_only_exact(storage: &RocksDbStorage, prefix: &[u8], limit: usize, max_bytes: usize) {
    let snap = storage.open_snapshot().expect("snapshot");
    let keys = record_keys(storage, &snap, prefix);
    let mut after: Option<Vec<u8>> = None;
    let mut seen = Vec::new();
    loop {
        let page = storage
            .scan_prefix_keys(&snap, NS, prefix, &scan(after.clone(), limit, max_bytes))
            .expect("keys scan");
        let (rows, truncated) = expected_page(&keys, after.as_deref(), limit, max_bytes);
        assert_eq!(page.records, rows, "prefix {prefix:?} after {after:?}");
        assert_eq!(page.truncated, truncated);
        assert_eq!(
            page.next_cursor,
            truncated.then(|| rows.last().cloned()).flatten()
        );
        assert_eq!(page.snapshot_seq, snap.snapshot_seq());
        seen.extend(rows);
        match page.next_cursor {
            Some(cursor) => after = Some(cursor),
            None => break,
        }
    }
    assert_eq!(seen, keys, "prefix {prefix:?}");
}

const PREFIXES: [&[u8]; 6] = [
    b"records/",
    b"records",
    b"",
    b"rec\xff",
    b"\xff",
    b"missing/",
];

fn assert_all_prefixes_exact(storage: &RocksDbStorage) {
    for prefix in PREFIXES {
        for (limit, max_bytes) in [(4096, 262_144), (7, 4096), (3, 70), (1, 1)] {
            assert_keys_only_exact(storage, prefix, limit, max_bytes);
        }
    }
}

fn seed_mixed(storage: &RocksDbStorage) {
    let sizes = [0usize, 120, 7_500, 20_000, 70_000];
    for i in 0..120u64 {
        let key = format!("records/{i:04}");
        let len = sizes[i as usize % sizes.len()];
        storage
            .put(
                NS,
                key.as_bytes(),
                &value(i, len),
                Ack::Fast,
                ExpectedVersion::Any,
            )
            .expect("put");
    }
    for key in [
        &b"records"[..],
        b"records0",
        b"rec\xff",
        b"rec\xff\xff",
        b"rec\xff\x00",
        b"\xff",
        b"\xff\xff\xff",
        b"recorde",
    ] {
        storage
            .put(NS, key, b"edge", Ack::Fast, ExpectedVersion::Any)
            .expect("edge put");
    }
    // Neighbouring namespaces must never leak into the walk.
    for ns in ["graph-", "grap", "graqh"] {
        storage
            .put(
                ns,
                b"records/0001",
                b"other",
                Ack::Fast,
                ExpectedVersion::Any,
            )
            .expect("other namespace");
    }
}

fn mutate_every_path(storage: &RocksDbStorage) {
    for i in (0..120u64).step_by(7) {
        storage
            .remove(
                NS,
                format!("records/{i:04}").as_bytes(),
                Ack::Fast,
                ExpectedVersion::Any,
            )
            .expect("remove");
    }
    let put = |key: &str, len: usize| WriteMutation {
        namespace: NS.to_owned(),
        key: key.as_bytes().to_vec(),
        op: MutationOp::Put {
            value: value(len as u64, len),
        },
    };
    let remove = |key: &str| WriteMutation {
        namespace: NS.to_owned(),
        key: key.as_bytes().to_vec(),
        op: MutationOp::Remove,
    };
    storage
        .commit_tx(
            &[],
            &[
                put("records/tx-a", 30_000),
                put("records/tx-b", 10),
                remove("records/0001"),
                remove("records/0002"),
                remove("records/never-existed"),
            ],
            Ack::Fast,
        )
        .expect("tx");
    storage
        .tier_swap_record(
            NS,
            b"records/0004",
            b"cold-ref",
            true,
            [7; 32],
            Ack::Fast,
            ExpectedVersion::Any,
        )
        .expect("tier swap");
    let replicated = value(9, 40_000);
    for (seq, key, op, value_sha256) in [
        (
            1,
            &b"records/replicated"[..],
            MutationOp::Put {
                value: replicated.clone(),
            },
            Sha256::digest(&replicated).into(),
        ),
        (2, &b"records/0003"[..], MutationOp::Remove, [0u8; 32]),
    ] {
        let applied = storage
            .apply_replicated_delta(
                "local",
                &ReplicatedDelta {
                    stamp: ReplicationStamp {
                        timestamp_ms: u64::MAX / 2,
                        origin_node_id: "peer".to_owned(),
                        origin_seq: seq,
                        value_sha256,
                    },
                    namespace: NS.to_owned(),
                    key: key.to_vec(),
                    op,
                    preserve_indexes: false,
                    indexes: None,
                    search_op: None,
                    idempotency_receipt: None,
                },
                Ack::Fast,
            )
            .expect("replicated delta");
        assert!(applied.applied);
    }
    // A removed key that comes back must reappear exactly once.
    storage
        .put(
            NS,
            b"records/0000",
            b"back",
            Ack::Fast,
            ExpectedVersion::Any,
        )
        .expect("re-put");
}

#[test]
fn keys_only_pages_match_records_after_every_mutation_path() {
    let dir = TempDir::new().expect("tempdir");
    let storage = open(&dir);
    assert!(!storage.key_directory_open().trusted);
    seed_mixed(&storage);
    assert_all_prefixes_exact(&storage);
    mutate_every_path(&storage);
    assert_all_prefixes_exact(&storage);
}

#[test]
fn clean_close_seals_and_reopen_trusts_the_directory() {
    let dir = TempDir::new().expect("tempdir");
    {
        let storage = open(&dir);
        seed_mixed(&storage);
        mutate_every_path(&storage);
    }
    let storage = open(&dir);
    let report = storage.key_directory_open();
    assert!(report.trusted, "{report:?}");
    assert_eq!((report.inserted, report.removed), (0, 0));
    assert_all_prefixes_exact(&storage);
    // Reads alone keep the seal valid.
    drop(storage);
    assert!(open(&dir).key_directory_open().trusted);
}

/// Write `CF_KV` the way a binary without the directory would.
fn write_like_older_binary(dir: &TempDir, edit: impl FnOnce(&DB)) {
    let mut opts = Options::default();
    opts.create_if_missing(false);
    let mut names = vec![DEFAULT_COLUMN_FAMILY_NAME];
    names.extend_from_slice(&membus::storage::ALL_COLUMN_FAMILIES);
    let descriptors = names
        .into_iter()
        .map(|name| ColumnFamilyDescriptor::new(name, Options::default()));
    let db = DB::open_cf_descriptors(&opts, dir.path(), descriptors).expect("raw open");
    edit(&db);
}

#[test]
fn writes_by_an_older_binary_are_reconciled_on_open() {
    let dir = TempDir::new().expect("tempdir");
    {
        let storage = open(&dir);
        seed_mixed(&storage);
    }
    write_like_older_binary(&dir, |db| {
        let kv = db.cf_handle("kv").expect("kv");
        db.put_cf(
            &kv,
            encode_kv_key(NS, b"records/legacy"),
            encode_record(9_999, 0, 1, b"legacy"),
        )
        .expect("raw put");
        db.delete_cf(&kv, encode_kv_key(NS, b"records/0005"))
            .expect("raw delete");
    });
    let storage = open(&dir);
    let report = storage.key_directory_open();
    assert!(!report.trusted, "{report:?}");
    assert_eq!((report.inserted, report.removed), (1, 1));
    assert_all_prefixes_exact(&storage);
}

#[test]
fn a_store_without_any_directory_is_rebuilt_on_open() {
    let dir = TempDir::new().expect("tempdir");
    let total = {
        let storage = open(&dir);
        seed_mixed(&storage);
        mutate_every_path(&storage);
        let snap = storage.open_snapshot().expect("snapshot");
        record_keys(&storage, &snap, b"").len() as u64 + 3
    };
    write_like_older_binary(&dir, |db| {
        let meta = db.cf_handle("meta").expect("meta");
        db.delete_range_cf(&meta, &b"kdir"[..], &b"kdir\xff"[..])
            .expect("drop directory and seal");
    });
    let storage = open(&dir);
    let report = storage.key_directory_open();
    assert!(!report.trusted);
    assert_eq!(report.inserted, total, "every live key in every namespace");
    assert_eq!(report.removed, 0);
    assert_all_prefixes_exact(&storage);
}

/// Parse one counter out of RocksDB's per-thread perf report.
fn perf_counter(report: &str, name: &str) -> u64 {
    report
        .split(',')
        .filter_map(|field| field.split_once('='))
        .find(|(k, _)| k.trim() == name)
        .map_or(0, |(_, v)| v.trim().parse().expect("counter"))
}

#[test]
fn keys_only_enumeration_reads_no_value_bytes() {
    let dir = TempDir::new().expect("tempdir");
    let storage = open(&dir);
    for i in 0..300u64 {
        // Every third value is above the default 16 KiB blob threshold.
        let len = if i % 3 == 0 { 40_000 } else { 7_500 };
        storage
            .put(
                NS,
                format!("records/{i:04}").as_bytes(),
                &value(i, len),
                Ack::Fast,
                ExpectedVersion::Any,
            )
            .expect("put");
    }
    storage.compact_all().expect("flush to SST and blob files");
    let snap = storage.open_snapshot().expect("snapshot");
    let opts = scan(None, 4096, 64 << 20);

    set_perf_stats(PerfStatsLevel::EnableCount);
    let mut perf = PerfContext::default();
    perf.reset();
    let keys = storage
        .scan_prefix_keys(&snap, NS, b"records/", &opts)
        .expect("keys scan");
    let keys_report = perf.report(false);
    perf.reset();
    let records = storage
        .scan_prefix(&snap, NS, b"records/", &opts)
        .expect("records scan");
    let records_report = perf.report(false);
    set_perf_stats(PerfStatsLevel::Disable);

    assert_eq!(keys.records.len(), 300);
    assert_eq!(records.records.len(), 300);
    // A `CF_KV` walk fetches every blob-resident value, whether or not the caller
    // reads it. This is what a keys-only walk over records used to pay.
    assert_eq!(
        perf_counter(&records_report, "blob_read_count"),
        100,
        "{records_report}"
    );
    assert!(perf_counter(&records_report, "blob_read_byte") >= 100 * 40_000);

    // The keys-only walk moves key bytes through the iterator and nothing else.
    let key_bytes: u64 = keys.records.iter().map(|k| k.len() as u64 + 64).sum();
    assert!(
        perf_counter(&keys_report, "iter_read_bytes") <= key_bytes,
        "{keys_report}"
    );
    assert_eq!(
        perf_counter(&keys_report, "blob_read_count"),
        0,
        "{keys_report}"
    );
    assert_eq!(
        perf_counter(&keys_report, "blob_read_byte"),
        0,
        "{keys_report}"
    );
}

/// Live `oulipoly-swarm` `records/` shape on 2026-12-01: 5,163 keys of about 54
/// bytes, 8.3% of values above the blob threshold, about 38 MB of values in total.
const MATCHED_KEYS: usize = 5_163;
const P95_BUDGET: Duration = Duration::from_millis(300);

fn seed_matched_cardinality(storage: &RocksDbStorage) {
    let mut batch = Vec::new();
    for i in 0..MATCHED_KEYS {
        let len = if i % 12 == 0 { 45_000 } else { 3_400 };
        batch.push(WriteMutation {
            namespace: NS.to_owned(),
            key: format!(
                "records/bench-r{:02}-tail-latency-qualification-{i:06}",
                i % 17
            )
            .into_bytes(),
            op: MutationOp::Put {
                value: value(i as u64, len),
            },
        });
        if batch.len() == 256 {
            storage.commit_tx(&[], &batch, Ack::Fast).expect("seed");
            batch.clear();
        }
    }
    storage
        .commit_tx(&[], &batch, Ack::Fast)
        .expect("seed tail");
    storage.compact_all().expect("compact");
}

#[test]
fn matched_cardinality_enumeration_p95_under_concurrent_load() {
    let dir = TempDir::new().expect("tempdir");
    let storage = Arc::new(open(&dir));
    seed_matched_cardinality(&storage);

    let stop = Arc::new(AtomicBool::new(false));
    let mut load = Vec::new();
    // Whole-namespace record scans at 1 MiB pages, the shape of the live misuse.
    for _ in 0..6 {
        let (storage, stop) = (Arc::clone(&storage), Arc::clone(&stop));
        load.push(thread::spawn(move || {
            let mut after = None;
            while !stop.load(Ordering::Relaxed) {
                let snap = storage.open_snapshot().expect("snapshot");
                let page = storage
                    .scan_prefix(&snap, NS, b"", &scan(after.take(), 256, 1 << 20))
                    .expect("load scan");
                after = page.next_cursor;
            }
        }));
    }
    {
        let (storage, stop) = (Arc::clone(&storage), Arc::clone(&stop));
        load.push(thread::spawn(move || {
            let mut i = 0u64;
            while !stop.load(Ordering::Relaxed) {
                let key = format!("records/zz-writer-{:03}", i % 64);
                storage
                    .put(
                        NS,
                        key.as_bytes(),
                        &value(i, 7_500),
                        Ack::Fast,
                        ExpectedVersion::Any,
                    )
                    .expect("writer");
                i += 1;
                thread::sleep(Duration::from_millis(5));
            }
        }));
    }

    let mut samples = Vec::new();
    let mut pages = Vec::new();
    for _ in 0..40 {
        let started = Instant::now();
        let mut after = None;
        let mut count = 0usize;
        let mut page_sizes = Vec::new();
        loop {
            let snap = storage.open_snapshot().expect("snapshot");
            let page = storage
                .scan_prefix_keys(&snap, NS, b"records/", &scan(after, 4096, 262_144))
                .expect("enumerate");
            count += page.records.len();
            page_sizes.push(page.records.len());
            match page.next_cursor {
                Some(cursor) => after = Some(cursor),
                None => break,
            }
        }
        samples.push(started.elapsed());
        assert!(count >= MATCHED_KEYS);
        pages = page_sizes;
    }
    stop.store(true, Ordering::Relaxed);
    for handle in load {
        handle.join().expect("load thread");
    }

    samples.sort();
    let p95 = samples[samples.len() * 95 / 100 - 1];
    assert_eq!(pages.len(), 2, "two pages like the live sweep: {pages:?}");
    assert!(
        p95 <= P95_BUDGET,
        "p95 {p95:?} over {P95_BUDGET:?}; samples {samples:?}"
    );
}

#[test]
fn namespace_listing_names_every_namespace_with_a_key() {
    let dir = TempDir::new().expect("tempdir");
    let storage = open(&dir);
    assert!(storage.list_namespaces().expect("empty").is_empty());
    seed_mixed(&storage);
    let expected = vec![
        "grap".to_owned(),
        "graph".to_owned(),
        "graph-".to_owned(),
        "graqh".to_owned(),
    ];
    assert_eq!(storage.list_namespaces().expect("list"), expected);
    // A namespace disappears when its last key is deleted.
    storage
        .remove("grap", b"records/0001", Ack::Fast, ExpectedVersion::Any)
        .expect("remove");
    let after = storage.list_namespaces().expect("list after delete");
    assert_eq!(after, vec!["graph", "graph-", "graqh"]);
}
