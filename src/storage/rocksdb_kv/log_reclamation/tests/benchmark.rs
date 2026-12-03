use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Barrier;
use std::thread;
use std::time::Duration;

use rocksdb::WaitForCompactOptions;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::storage::codec::encode_kv_key;
use crate::storage::{CF_IDX_EDGE, CF_IDX_ORD, CF_IDX_REV, CF_KV};
use crate::types::{GraphEdgeEntry, IndexMutations, OrderedIndexEntry, ScanOptions};

use super::*;

const FAMILIES: [&str; 5] = [CF_KV, CF_LOG, CF_IDX_ORD, CF_IDX_EDGE, CF_IDX_REV];

fn sst_lengths(storage: &RocksDbStorage) -> BTreeMap<String, u64> {
    let mut totals = BTreeMap::from(FAMILIES.map(|cf| (cf.to_owned(), 0)));
    for file in storage.db.live_files().unwrap() {
        if let Some(total) = totals.get_mut(&file.column_family_name) {
            *total += file.size as u64;
        }
    }
    totals
}

fn settled_sst_length(storage: &RocksDbStorage, path: &Path) -> u64 {
    let mut options = WaitForCompactOptions::default();
    options.set_timeout(30_000_000);
    storage.db.wait_for_compact(&options).unwrap();
    fs::read_dir(path)
        .unwrap()
        .map(|entry| entry.unwrap())
        .filter(|entry| {
            entry
                .path()
                .extension()
                .is_some_and(|extension| extension == "sst")
        })
        .filter_map(|entry| match entry.metadata() {
            Ok(metadata) => Some(metadata.len()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => panic!("could not read SST file length: {error}"),
        })
        .sum()
}

fn kv_index_digests(storage: &RocksDbStorage) -> BTreeMap<&str, String> {
    let mut digests = BTreeMap::new();
    let foreground_key = encode_kv_key("test", &[1]);
    for family in [CF_KV, CF_IDX_ORD, CF_IDX_EDGE, CF_IDX_REV] {
        let cf = storage.cf(family).unwrap();
        let mut hash = Sha256::new();
        for item in storage.db.iterator_cf(&cf, IteratorMode::Start) {
            let (key, value) = item.unwrap();
            if family == CF_KV && key.as_ref() == foreground_key {
                continue;
            }
            for bytes in [key, value] {
                hash.update((bytes.len() as u64).to_be_bytes());
                hash.update(bytes);
            }
        }
        digests.insert(family, format!("{:x}", hash.finalize()));
    }
    digests
}

fn manual_input_bytes(log: &[u8]) -> BTreeMap<String, u64> {
    let mut totals = BTreeMap::from(FAMILIES.map(|cf| (cf.to_owned(), 0)));
    for line in String::from_utf8_lossy(log).lines() {
        let Some((_, data)) = line.split_once("EVENT_LOG_v1 ") else {
            continue;
        };
        let entry: Value = serde_json::from_str(data).expect("RocksDB wrote an invalid event");
        if entry["event"] == "compaction_started"
            && entry["compaction_reason"] == "ManualCompaction"
        {
            let name = entry["cf_name"].as_str().unwrap();
            *totals.entry(name.to_owned()).or_default() +=
                entry["input_data_size"].as_u64().unwrap();
        }
    }
    totals
}

fn tails(mut micros: Vec<f64>) -> Value {
    micros.sort_unstable_by(f64::total_cmp);
    let quantile = |q: f64| -> Option<f64> {
        if micros.is_empty() {
            return None;
        }
        micros
            .get((q * micros.len() as f64).ceil() as usize - 1)
            .copied()
    };
    json!({"n":micros.len(),"p95":quantile(0.95),"p99":quantile(0.99),"p999":quantile(0.999)})
}

fn run(cardinality: u64, scoped: bool) -> Value {
    let dir = tempfile::tempdir().unwrap();
    let storage = open(dir.path());
    for ordinal in 0..cardinality {
        let key = (ordinal << 8).to_be_bytes();
        let mut value = Vec::with_capacity(256);
        for part in 0..8u8 {
            value.extend(Sha256::digest([key.as_slice(), &[part]].concat()));
        }
        let indexes = IndexMutations {
            ordered: vec![OrderedIndexEntry {
                index_id: "ordinal".to_owned(),
                sort_key: key.to_vec(),
                summary: value[..16].to_vec(),
            }],
            edges: vec![GraphEdgeEntry {
                index_id: "link".to_owned(),
                src_id: key.to_vec(),
                rel_label: b"to".to_vec(),
                dst_id: (ordinal + 1).to_be_bytes().to_vec(),
                meta: Vec::new(),
            }],
        };
        storage
            .put_indexed(
                "test",
                &key,
                &value,
                Ack::Fast,
                ExpectedVersion::Any,
                Some(&indexes),
                None,
            )
            .unwrap();
    }
    let mut flush_options = FlushOptions::default();
    flush_options.set_wait(true);
    for family in FAMILIES {
        storage
            .db
            .flush_cf_opt(&storage.cf(family).unwrap(), &flush_options)
            .unwrap();
    }
    let digests = kv_index_digests(&storage);
    let keep_from_seq = cardinality * 9 / 10 + 1;
    let trim = storage
        .trim_log_before_with_receipt(keep_from_seq, false)
        .unwrap();
    let disk_before = settled_sst_length(&storage, dir.path());
    let before = sst_lengths(&storage);
    let log = dir.path().join("LOG");
    let offset = fs::metadata(&log).unwrap().len() as usize;

    let barrier = Barrier::new(3);
    let stop = AtomicBool::new(false);
    let (puts, scans, elapsed, receipt) = thread::scope(|threads| {
        let worker = |scan: bool| {
            let mut samples = Vec::new();
            barrier.wait();
            loop {
                let started = Instant::now();
                if scan {
                    let snapshot = storage.open_snapshot().unwrap();
                    let page = storage
                        .scan_prefix(
                            &snapshot,
                            "test",
                            &[],
                            &ScanOptions {
                                limit: 64,
                                ..Default::default()
                            },
                        )
                        .unwrap();
                    assert_eq!(page.records.len(), 64);
                } else {
                    put(&storage, &[1], &[7; 256]);
                }
                if stop.load(Ordering::Acquire) {
                    break;
                }
                samples.push((started, started.elapsed()));
            }
            samples
        };
        let put_worker = threads.spawn(move || worker(false));
        let scan_worker = threads.spawn(move || worker(true));
        barrier.wait();
        let started = Instant::now();
        let receipt = if scoped {
            let receipt = storage.reclaim_trimmed_log_before(keep_from_seq).unwrap();
            assert_eq!(receipt.horizon_seq, trim.horizon_seq);
            Some(receipt)
        } else {
            storage.compact_all().unwrap();
            None
        };
        let finished = Instant::now();
        stop.store(true, Ordering::Release);
        let overlapping = |samples: Vec<(Instant, Duration)>| {
            tails(
                samples
                    .into_iter()
                    .filter_map(|(at, duration)| {
                        (at >= started && at + duration <= finished)
                            .then_some(duration.as_secs_f64() * 1e6)
                    })
                    .collect(),
            )
        };
        (
            overlapping(put_worker.join().unwrap()),
            overlapping(scan_worker.join().unwrap()),
            finished - started,
            receipt,
        )
    });
    let disk_after = settled_sst_length(&storage, dir.path());
    let after = sst_lengths(&storage);
    let input = manual_input_bytes(&fs::read(&log).unwrap()[offset..]);
    if disk_after < disk_before {
        assert!(
            input[CF_LOG] > 0,
            "SST reclamation without a recorded manual log job"
        );
    }
    let reclaimed = before.values().sum::<u64>() as i64 - after.values().sum::<u64>() as i64;
    assert_eq!(kv_index_digests(&storage), digests);
    assert_eq!(storage.log_horizon_seq(), keep_from_seq - 1);
    assert_gap(&storage, keep_from_seq - 1);
    assert_eq!(
        storage
            .scan_log_after(keep_from_seq - 1, 1)
            .unwrap()
            .scanned_through_seq,
        keep_from_seq
    );
    if scoped {
        for (family, bytes) in &input {
            if family != CF_LOG {
                assert_eq!(*bytes, 0, "manual compaction input in {family}");
            }
        }
    }
    json!({
        "records":cardinality,"method":if scoped {"log_range"} else {"full"},
        "trim_horizon":trim.horizon_seq,"trim_batch_bytes":trim.batch_bytes,
        "trim_us":trim.elapsed.as_secs_f64()*1e6,"maintenance_us":elapsed.as_secs_f64()*1e6,
        "put_us":puts,"scan_us":scans,"live_sst_before":before,"live_sst_after":after,
        "disk_sst_before":disk_before,"disk_sst_after":disk_after,
        "disk_sst_reduction_bytes":disk_before as i64 - disk_after as i64,
        "manual_input_bytes":input,"live_sst_reduction_bytes":reclaimed,"kv_index_digests":digests,
        "scope_receipt":receipt.map(|r| json!({
            "keep_from_seq":r.keep_from_seq,"horizon_seq":r.horizon_seq,
            "flush_us":r.flush.elapsed.as_secs_f64()*1e6,
            "flush_memtable_bytes_before":r.flush.memtable_bytes_before,
            "compaction_us":r.compaction.elapsed.as_secs_f64()*1e6,
            "overlapping_sst_bytes":r.compaction.overlapping_sst_bytes,
            "log_live_sst_before":r.compaction.live_sst_bytes_before,
            "log_live_sst_after":r.compaction.live_sst_bytes_after,
        })),
    })
}

#[test]
#[ignore = "runs the paired 10k, 100k, and 500k storage benchmarks"]
fn compare_scoped_with_existing_full_compaction() {
    for (index, cardinality) in [10_000, 100_000, 500_000].into_iter().enumerate() {
        let first_scoped = index % 2 == 0;
        let first = run(cardinality, first_scoped);
        println!("LOG_COMPACTION_BENCH {first}");
        let second = run(cardinality, !first_scoped);
        println!("LOG_COMPACTION_BENCH {second}");
        let (scoped, full) = if first_scoped {
            (first, second)
        } else {
            (second, first)
        };
        if cardinality == 500_000 {
            let full_bytes = full["disk_sst_reduction_bytes"].as_i64().unwrap();
            let scoped_bytes = scoped["disk_sst_reduction_bytes"].as_i64().unwrap();
            assert!(full_bytes > 0 && scoped_bytes * 100 >= full_bytes * 95);
        }
    }
}
