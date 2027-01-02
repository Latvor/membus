//! Membus v2 profiling library measuring RocksDB `Ack::Fast`/`Ack::Flush` throughput,
//! `CF_IDX_ORD` range query latency, `SignalBroker` push wake latency, `TieringManager`
//! cold archival/hydration latency, and read-only `membus diag inspect` statistics.

use membus::cli::diag::{inspect_data_dir, CfStat};
use membus::{
    Ack, ExpectedVersion, FileColdStore, IndexMutations, OrderedIndexEntry, OrderedKeyFilter,
    OrderedQueryOptions, ReadMode, RocksDbStorage, SignalBroker, SignalConfig, SignalPublisher,
    SignalRing, StorageConfig, StorageEngine, TieringManager, TieringPolicy,
};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

static PROBE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Configurable workload sizes for the Membus v2 profiling suite.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BenchConfig {
    pub fast_kv_ops: usize,
    pub flush_kv_ops: usize,
    pub kv_payload_bytes: usize,
    pub idx_seed_records: usize,
    pub idx_window_size: usize,
    pub idx_queries: usize,
    pub signal_rounds: usize,
    pub tiering_entries: usize,
    pub tiering_payload_bytes: usize,
    pub diag_seed_records: usize,
}

impl Default for BenchConfig {
    fn default() -> Self {
        Self {
            fast_kv_ops: 2_000,
            flush_kv_ops: 200,
            kv_payload_bytes: 256,
            idx_seed_records: 2_000,
            idx_window_size: 64,
            idx_queries: 500,
            signal_rounds: 500,
            tiering_entries: 128,
            tiering_payload_bytes: 4096,
            diag_seed_records: 500,
        }
    }
}

impl BenchConfig {
    /// Lightweight configuration suitable for quick smoke runs and integration tests.
    pub fn quick() -> Self {
        Self {
            fast_kv_ops: 200,
            flush_kv_ops: 40,
            kv_payload_bytes: 256,
            idx_seed_records: 200,
            idx_window_size: 32,
            idx_queries: 100,
            signal_rounds: 100,
            tiering_entries: 32,
            tiering_payload_bytes: 2048,
            diag_seed_records: 100,
        }
    }
}

/// Latency percentiles (in microseconds) and aggregate throughput for a probe.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LatencySummary {
    pub label: String,
    pub ops: usize,
    pub elapsed_ms: f64,
    pub ops_per_sec: f64,
    pub p50_us: f64,
    pub p95_us: f64,
    pub p99_us: f64,
    pub max_us: f64,
}

impl LatencySummary {
    pub fn from_samples_ns(
        label: impl Into<String>,
        mut samples_ns: Vec<u64>,
        elapsed: Duration,
    ) -> Self {
        samples_ns.sort_unstable();
        let ops = samples_ns.len();
        let pct = |p: f64| -> f64 {
            if ops == 0 {
                return 0.0;
            }
            let idx = ((ops as f64 - 1.0) * p).round() as usize;
            samples_ns[idx.min(ops - 1)] as f64 / 1_000.0
        };
        let secs = elapsed.as_secs_f64();
        let ops_per_sec = if secs > 0.0 { ops as f64 / secs } else { 0.0 };
        Self {
            label: label.into(),
            ops,
            elapsed_ms: secs * 1_000.0,
            ops_per_sec,
            p50_us: pct(0.50),
            p95_us: pct(0.95),
            p99_us: pct(0.99),
            max_us: pct(1.00),
        }
    }
}

/// Cold tiering archival, SHA-256-verified hydration, and explicit rehydration metrics.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TieringMetrics {
    pub entries_archived: usize,
    pub bytes_offloaded: u64,
    pub archive_elapsed_ms: f64,
    pub hydrate_cold: LatencySummary,
    pub rehydrate_hot: LatencySummary,
}

/// Read-only secondary RocksDB `membus diag inspect` latency and column-family counts.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DiagSummary {
    pub inspect_elapsed_ms: f64,
    pub db_epoch: u64,
    pub latest_seq: u64,
    pub log_horizon_seq: u64,
    pub cf_stats: Vec<CfStat>,
}

/// Complete profiling report across all Membus v2 subsystems.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BenchReport {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qualification: Option<BenchQualification>,
    pub kv_fast_put: LatencySummary,
    pub kv_fast_get: LatencySummary,
    pub kv_flush_put: LatencySummary,
    pub idx_ord_range: LatencySummary,
    pub signal_live_wake: LatencySummary,
    pub signal_each_change_wake: LatencySummary,
    pub tiering: TieringMetrics,
    pub diag: DiagSummary,
}

/// Source and workload of a measurement using the embedded library and a private store.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BenchQualification {
    pub format: String,
    pub membus_git_id: String,
    pub source_head: Option<String>,
    pub source_tree: Option<String>,
    pub harness_tree: Option<String>,
    pub harness_state: String,
    pub measurement_scope: String,
    pub workload: BenchConfig,
}

impl BenchQualification {
    fn embedded(cfg: &BenchConfig) -> Self {
        let pinned = |id: &str| (!id.is_empty()).then(|| id.to_owned());
        Self {
            format: "membus-v2-bench-qualification/1".into(),
            membus_git_id: option_env!("BENCH_MEMBUS_GIT_ID")
                .unwrap_or(env!("CARGO_PKG_VERSION"))
                .into(),
            source_head: pinned(option_env!("BENCH_SOURCE_COMMIT").unwrap_or("")),
            source_tree: pinned(option_env!("BENCH_SOURCE_TREE").unwrap_or("")),
            harness_tree: pinned(option_env!("BENCH_HARNESS_TREE").unwrap_or("")),
            harness_state: option_env!("BENCH_HARNESS_STATE")
                .unwrap_or("in-repo")
                .into(),
            measurement_scope: "private-store/in-process-library".into(),
            workload: cfg.clone(),
        }
    }
}

struct ProbeDir {
    path: PathBuf,
}

impl ProbeDir {
    fn new(root: &Path, label: &str) -> Result<Self, String> {
        let seq = PROBE_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = root.join(format!("mv2-{label}-{}-{seq}", std::process::id()));
        if path.exists() {
            let _ = std::fs::remove_dir_all(&path);
        }
        std::fs::create_dir_all(&path)
            .map_err(|e| format!("create probe dir {}: {e}", path.display()))?;
        Ok(Self { path })
    }
}

impl Drop for ProbeDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn encode_ts_be(ts: u64) -> [u8; 8] {
    ts.to_be_bytes()
}

/// Measure in-process RocksDB `put` and `get` throughput and latency for the given [`Ack`] mode.
pub fn bench_kv_throughput(
    root: &Path,
    ops: usize,
    payload_bytes: usize,
    ack: Ack,
) -> Result<(LatencySummary, LatencySummary), String> {
    let tag = match ack {
        Ack::Fast => "fast",
        Ack::Flush => "flush",
    };
    let dir = ProbeDir::new(root, &format!("kv-{tag}"))?;
    let storage = RocksDbStorage::open(
        &dir.path,
        StorageConfig::default(),
        Arc::new(membus::NoopPublisher),
    )
    .map_err(|e| format!("open RocksDbStorage: {e}"))?;

    let payload = vec![0xA5u8; payload_bytes];
    let mut put_samples = Vec::with_capacity(ops);
    let mut get_samples = Vec::with_capacity(ops);

    let put_start = Instant::now();
    for i in 0..ops {
        let key = format!("k/{i:08}");
        let t0 = Instant::now();
        storage
            .put("bench", key.as_bytes(), &payload, ack, ExpectedVersion::Any)
            .map_err(|e| format!("kv put ({tag}): {e}"))?;
        put_samples.push(t0.elapsed().as_nanos() as u64);
    }
    let put_elapsed = put_start.elapsed();

    let get_start = Instant::now();
    for i in 0..ops {
        let key = format!("k/{i:08}");
        let t0 = Instant::now();
        let rec = storage
            .get("bench", key.as_bytes())
            .map_err(|e| format!("kv get ({tag}): {e}"))?
            .ok_or_else(|| format!("missing key {key}"))?;
        get_samples.push(t0.elapsed().as_nanos() as u64);
        if rec.value.len() != payload_bytes {
            return Err("unexpected payload length on get".into());
        }
    }
    let get_elapsed = get_start.elapsed();

    drop(storage);
    Ok((
        LatencySummary::from_samples_ns(
            format!("KV Ack::{ack:?} put ({payload_bytes}B)"),
            put_samples,
            put_elapsed,
        ),
        LatencySummary::from_samples_ns(
            format!("KV Ack::{ack:?} point get ({payload_bytes}B)"),
            get_samples,
            get_elapsed,
        ),
    ))
}

/// Seed `seed_records` big-endian timestamped rows in `CF_IDX_ORD` and profile
/// O(log N + K) `query_ordered_index` range scan latency.
pub fn bench_ordered_index_range(
    root: &Path,
    seed_records: usize,
    window_size: usize,
    queries: usize,
) -> Result<LatencySummary, String> {
    let dir = ProbeDir::new(root, "idx-ord")?;
    let storage = RocksDbStorage::open(
        &dir.path,
        StorageConfig::default(),
        Arc::new(membus::NoopPublisher),
    )
    .map_err(|e| format!("open RocksDbStorage: {e}"))?;

    let base_ts = 1_791_504_000u64;
    for i in 0..seed_records {
        let ts = base_ts + (i as u64) * 60;
        let idx = IndexMutations {
            ordered: vec![OrderedIndexEntry {
                index_id: "ts:raw".to_owned(),
                sort_key: encode_ts_be(ts).to_vec(),
                summary: Vec::new(),
            }],
            edges: Vec::new(),
        };
        storage
            .put_indexed(
                "ts",
                format!("pt/{i:08}").as_bytes(),
                b"{\"v\":1}",
                Ack::Fast,
                ExpectedVersion::Any,
                Some(&idx),
                None,
            )
            .map_err(|e| format!("seed ordered index: {e}"))?;
    }

    let snap = storage
        .open_snapshot()
        .map_err(|e| format!("open snapshot: {e}"))?;
    let window = window_size.min(seed_records).max(1);
    let max_offset = seed_records.saturating_sub(window).max(1);
    let mut samples = Vec::with_capacity(queries);
    let start = Instant::now();

    for q in 0..queries {
        let offset = (q * 37) % max_offset;
        let from_ts = base_ts + (offset as u64) * 60;
        let to_ts = from_ts + (window as u64) * 60;
        let opts = OrderedQueryOptions {
            filter: OrderedKeyFilter::Range {
                start: encode_ts_be(from_ts).to_vec(),
                end: encode_ts_be(to_ts).to_vec(),
            },
            after_cursor: None,
            limit: window + 16,
            max_bytes: 1024 * 1024,
        };
        let t0 = Instant::now();
        let page = storage
            .query_ordered_index(&snap, "ts", "ts:raw", &opts)
            .map_err(|e| format!("query_ordered_index: {e}"))?;
        samples.push(t0.elapsed().as_nanos() as u64);
        if page.entries.len() != window {
            return Err(format!(
                "expected {window} hits in idx_ord range, got {}",
                page.entries.len()
            ));
        }
    }
    let elapsed = start.elapsed();

    drop(snap);
    drop(storage);
    Ok(LatencySummary::from_samples_ns(
        format!("CF_IDX_ORD range scan ({window} / {seed_records} rows)"),
        samples,
        elapsed,
    ))
}

/// Measure in-process `SignalBroker` push wake latency for both `LiveCoalesced` and `EachChange`.
pub async fn bench_signal_wake(
    root: &Path,
    rounds: usize,
) -> Result<(LatencySummary, LatencySummary), String> {
    let dir = ProbeDir::new(root, "signals")?;
    let sig_cfg = SignalConfig::default();
    let ring = Arc::new(SignalRing::new(sig_cfg));
    let storage = Arc::new(
        RocksDbStorage::open(
            &dir.path,
            StorageConfig::default(),
            Arc::clone(&ring) as Arc<dyn SignalPublisher>,
        )
        .map_err(|e| format!("open RocksDbStorage: {e}"))?,
    );
    let broker = SignalBroker::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        ring,
        sig_cfg,
    );

    // 1. LiveCoalesced wake latency
    let mut live_sub = broker
        .subscribe_live("sig_live", b"ev/".to_vec(), Some(64))
        .map_err(|e| format!("subscribe_live: {e}"))?;
    let mut live_samples = Vec::with_capacity(rounds);
    let live_start = Instant::now();
    for i in 0..rounds {
        let key = format!("ev/{i:06}");
        let t0 = Instant::now();
        storage
            .put(
                "sig_live",
                key.as_bytes(),
                b"wake",
                Ack::Fast,
                ExpectedVersion::Any,
            )
            .map_err(|e| format!("signal put: {e}"))?;
        let ev = tokio::time::timeout(Duration::from_secs(2), live_sub.next_event())
            .await
            .map_err(|_| "LiveCoalesced wake timed out".to_string())?
            .map_err(|e| format!("LiveCoalesced error: {e}"))?
            .ok_or_else(|| "LiveCoalesced stream closed".to_string())?;
        if ev.key != key.as_bytes() {
            return Err("LiveCoalesced key mismatch".into());
        }
        live_samples.push(t0.elapsed().as_nanos() as u64);
    }
    let live_elapsed = live_start.elapsed();
    drop(live_sub);

    // 2. EachChange wake latency
    let mut each_sub = broker
        .subscribe_each_change("sig_each", b"ev/".to_vec(), 0, storage.latest_seq())
        .map_err(|e| format!("subscribe_each_change: {e}"))?;
    let mut each_samples = Vec::with_capacity(rounds);
    let each_start = Instant::now();
    for i in 0..rounds {
        let key = format!("ev/{i:06}");
        let t0 = Instant::now();
        storage
            .put(
                "sig_each",
                key.as_bytes(),
                b"wake",
                Ack::Fast,
                ExpectedVersion::Any,
            )
            .map_err(|e| format!("signal put: {e}"))?;
        let ev = tokio::time::timeout(Duration::from_secs(2), each_sub.next_event())
            .await
            .map_err(|_| "EachChange wake timed out".to_string())?
            .map_err(|e| format!("EachChange error: {e}"))?
            .ok_or_else(|| "EachChange stream closed".to_string())?;
        if ev.key != key.as_bytes() {
            return Err("EachChange key mismatch".into());
        }
        each_samples.push(t0.elapsed().as_nanos() as u64);
    }
    let each_elapsed = each_start.elapsed();
    drop(each_sub);
    drop(broker);
    drop(storage);

    Ok((
        LatencySummary::from_samples_ns(
            "SignalBroker LiveCoalesced wake (put -> recv)",
            live_samples,
            live_elapsed,
        ),
        LatencySummary::from_samples_ns(
            "SignalBroker EachChange wake (put -> recv)",
            each_samples,
            each_elapsed,
        ),
    ))
}

/// Measure `TieringManager` cold archival (`FileColdStore`), transparent SHA-256-verified
/// `ReadMode::HydrateCold` reads, and explicit `rehydrate_cold` promotion latency.
pub fn bench_tiering_archive_and_hydrate(
    root: &Path,
    entries: usize,
    payload_bytes: usize,
) -> Result<TieringMetrics, String> {
    let dir = ProbeDir::new(root, "tiering")?;
    let db_dir = dir.path.join("db");
    let cold_dir = dir.path.join("cold");
    let storage = Arc::new(
        RocksDbStorage::open(
            &db_dir,
            StorageConfig::default(),
            Arc::new(membus::NoopPublisher),
        )
        .map_err(|e| format!("open RocksDbStorage: {e}"))?,
    );
    let cold = Arc::new(
        FileColdStore::open(&cold_dir).map_err(|e| format!("open FileColdStore: {e}"))?,
    );
    let tiering = TieringManager::new(Arc::clone(&storage) as Arc<dyn StorageEngine>, cold);

    for i in 0..entries {
        let mut payload = vec![(i % 251) as u8; payload_bytes];
        let tag = (i as u64).to_be_bytes();
        if payload.len() >= 8 {
            payload[..8].copy_from_slice(&tag);
        }
        storage
            .put(
                "tiered",
                format!("cold/{i:06}").as_bytes(),
                &payload,
                Ack::Fast,
                ExpectedVersion::Any,
            )
            .map_err(|e| format!("seed tiering entry: {e}"))?;
    }

    let future_ms = storage.hlc_now_ms().saturating_add(60_000);
    let policy = TieringPolicy {
        namespace: "tiered".to_owned(),
        key_prefix: b"cold/".to_vec(),
        min_age_ms: 1_000,
        min_value_bytes: 64,
        max_entries_per_run: entries + 16,
    };

    let arch_t0 = Instant::now();
    let report = tiering
        .archive_cold_entries(&policy, future_ms, Ack::Fast)
        .map_err(|e| format!("archive_cold_entries: {e}"))?;
    let archive_elapsed_ms = arch_t0.elapsed().as_secs_f64() * 1_000.0;
    if report.archived != entries {
        return Err(format!(
            "expected {entries} archived entries, got {}",
            report.archived
        ));
    }

    // Measure transparent HydrateCold reads (SHA-256 verified on every read).
    let mut hydrate_samples = Vec::with_capacity(entries);
    let hyd_start = Instant::now();
    for i in 0..entries {
        let key = format!("cold/{i:06}");
        let t0 = Instant::now();
        let rec = tiering
            .get("tiered", key.as_bytes(), ReadMode::HydrateCold)
            .map_err(|e| format!("hydrate get: {e}"))?
            .ok_or_else(|| format!("missing cold key {key}"))?;
        hydrate_samples.push(t0.elapsed().as_nanos() as u64);
        if rec.value.len() != payload_bytes {
            return Err("hydrated payload length mismatch".into());
        }
    }
    let hyd_elapsed = hyd_start.elapsed();

    // Measure explicit rehydrate_cold promotion back to hot CF_KV.
    let mut rehyd_samples = Vec::with_capacity(entries);
    let rehyd_start = Instant::now();
    for i in 0..entries {
        let key = format!("cold/{i:06}");
        let t0 = Instant::now();
        let commit = tiering
            .rehydrate_cold("tiered", key.as_bytes(), Ack::Fast)
            .map_err(|e| format!("rehydrate_cold: {e}"))?;
        rehyd_samples.push(t0.elapsed().as_nanos() as u64);
        if commit.is_none() {
            return Err(format!("expected cold record to rehydrate for {key}"));
        }
    }
    let rehyd_elapsed = rehyd_start.elapsed();

    drop(tiering);
    drop(storage);
    Ok(TieringMetrics {
        entries_archived: report.archived,
        bytes_offloaded: report.bytes_offloaded,
        archive_elapsed_ms,
        hydrate_cold: LatencySummary::from_samples_ns(
            format!("TieringManager HydrateCold get ({payload_bytes}B)"),
            hydrate_samples,
            hyd_elapsed,
        ),
        rehydrate_hot: LatencySummary::from_samples_ns(
            format!("TieringManager rehydrate_cold ({payload_bytes}B)"),
            rehyd_samples,
            rehyd_elapsed,
        ),
    })
}

/// Measure read-only secondary `membus diag inspect` against an active open primary DB.
pub fn bench_diag_inspect(root: &Path, seed_records: usize) -> Result<DiagSummary, String> {
    let dir = ProbeDir::new(root, "diag")?;
    let storage = RocksDbStorage::open(
        &dir.path,
        StorageConfig::default(),
        Arc::new(membus::NoopPublisher),
    )
    .map_err(|e| format!("open RocksDbStorage: {e}"))?;

    for i in 0..seed_records {
        let idx = IndexMutations {
            ordered: vec![OrderedIndexEntry {
                index_id: "ts:raw".to_owned(),
                sort_key: encode_ts_be(i as u64).to_vec(),
                summary: Vec::new(),
            }],
            edges: Vec::new(),
        };
        storage
            .put_indexed(
                "diag",
                format!("row/{i:06}").as_bytes(),
                b"diag-sample-payload",
                Ack::Fast,
                ExpectedVersion::Any,
                Some(&idx),
                None,
            )
            .map_err(|e| format!("seed diag row: {e}"))?;
    }
    storage
        .flush_wal(true)
        .map_err(|e| format!("flush_wal: {e}"))?;

    let t0 = Instant::now();
    let report = inspect_data_dir(&dir.path).map_err(|e| format!("inspect_data_dir: {e}"))?;
    let inspect_elapsed_ms = t0.elapsed().as_secs_f64() * 1_000.0;

    drop(storage);
    Ok(DiagSummary {
        inspect_elapsed_ms,
        db_epoch: report.db_epoch,
        latest_seq: report.latest_seq,
        log_horizon_seq: report.log_horizon_seq,
        cf_stats: report.cf_stats,
    })
}

/// Execute the full Membus v2 profiling suite under `root` and return a structured [`BenchReport`].
pub async fn run_suite(root: &Path, cfg: &BenchConfig) -> Result<BenchReport, String> {
    std::fs::create_dir_all(root)
        .map_err(|e| format!("create bench scratch root {}: {e}", root.display()))?;

    let (kv_fast_put, kv_fast_get) =
        bench_kv_throughput(root, cfg.fast_kv_ops, cfg.kv_payload_bytes, Ack::Fast)?;
    let (kv_flush_put, _kv_flush_get) =
        bench_kv_throughput(root, cfg.flush_kv_ops, cfg.kv_payload_bytes, Ack::Flush)?;
    let idx_ord_range = bench_ordered_index_range(
        root,
        cfg.idx_seed_records,
        cfg.idx_window_size,
        cfg.idx_queries,
    )?;
    let (signal_live_wake, signal_each_change_wake) =
        bench_signal_wake(root, cfg.signal_rounds).await?;
    let tiering =
        bench_tiering_archive_and_hydrate(root, cfg.tiering_entries, cfg.tiering_payload_bytes)?;
    let diag = bench_diag_inspect(root, cfg.diag_seed_records)?;

    Ok(BenchReport {
        qualification: Some(BenchQualification::embedded(cfg)),
        kv_fast_put,
        kv_fast_get,
        kv_flush_put,
        idx_ord_range,
        signal_live_wake,
        signal_each_change_wake,
        tiering,
        diag,
    })
}

use std::process::ExitCode;

fn print_row(s: &LatencySummary) {
    println!(
        "{:<50} | {:>10.0} ops/s | p50 {:>8.1} us | p95 {:>8.1} us | p99 {:>8.1} us | max {:>9.1} us",
        s.label, s.ops_per_sec, s.p50_us, s.p95_us, s.p99_us, s.max_us
    );
}

#[tokio::main]
async fn main() -> ExitCode {
    let mut json_out = false;
    let mut cfg = BenchConfig::default();
    let mut scratch_dir: Option<PathBuf> = None;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--bench" => {}
            "--json" => json_out = true,
            "--quick" => cfg = BenchConfig::quick(),
            "--scratch-dir" => match args.next() {
                Some(v) => scratch_dir = Some(PathBuf::from(v)),
                None => {
                    eprintln!("membus-v2-bench: --scratch-dir requires a path");
                    return ExitCode::from(2);
                }
            },
            other => {
                eprintln!("membus-v2-bench: unknown argument {other}");
                return ExitCode::from(2);
            }
        }
    }

    let base_dir = scratch_dir.unwrap_or_else(std::env::temp_dir);
    let run_nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let run_dir = base_dir.join(format!(
        "membus-v2-bench-run-{}-{run_nonce}",
        std::process::id()
    ));

    let exit = match run_suite(&run_dir, &cfg).await {
        Ok(report) => {
            if json_out {
                match serde_json::to_string_pretty(&report) {
                    Ok(text) => {
                        println!("{text}");
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        eprintln!("membus-v2-bench: serialize report: {e}");
                        ExitCode::from(1)
                    }
                }
            } else {
                println!("=== Membus v2 Profiling Suite ===");
                print_row(&report.kv_fast_put);
                print_row(&report.kv_fast_get);
                print_row(&report.kv_flush_put);
                print_row(&report.idx_ord_range);
                print_row(&report.signal_live_wake);
                print_row(&report.signal_each_change_wake);
                println!(
                    "{:<50} | archived={} offloaded={}B elapsed={:.2}ms",
                    "TieringManager archive_cold_entries",
                    report.tiering.entries_archived,
                    report.tiering.bytes_offloaded,
                    report.tiering.archive_elapsed_ms
                );
                print_row(&report.tiering.hydrate_cold);
                print_row(&report.tiering.rehydrate_hot);
                let total_entries: u64 = report.diag.cf_stats.iter().map(|c| c.entry_count).sum();
                println!(
                    "{:<50} | epoch={} seq={} cfs={} entries={} elapsed={:.2}ms",
                    "membus diag inspect (secondary read-only)",
                    report.diag.db_epoch,
                    report.diag.latest_seq,
                    report.diag.cf_stats.len(),
                    total_entries,
                    report.diag.inspect_elapsed_ms
                );
                ExitCode::SUCCESS
            }
        }
        Err(err) => {
            eprintln!("membus-v2-bench: {err}");
            ExitCode::from(1)
        }
    };
    // Remove ONLY the run-private child directory; NEVER remove caller's --scratch-dir!
    let _ = std::fs::remove_dir_all(&run_dir);
    exit
}
