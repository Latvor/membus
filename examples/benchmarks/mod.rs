//! Shared sampling and server setup for the benchmark suite.
mod http;
mod ipc;
mod storage;

use super::make_bench_dir;
use membus::{
    MembusServer, RocksDbStorage, ServerConfig, SignalBroker, SignalConfig, SignalPublisher,
    SignalRing, StorageConfig, StorageEngine,
};
use std::{sync::Arc, time::Duration};

struct LatencyStats {
    ops: usize,
    elapsed: Duration,
    p50_us: f64,
    p95_us: f64,
    p99_us: f64,
    max_us: f64,
}

impl LatencyStats {
    fn from_samples_ns(mut samples_ns: Vec<u64>, elapsed: Duration) -> Self {
        samples_ns.sort_unstable();
        let ops = samples_ns.len();
        let pct = |p: f64| -> f64 {
            if ops == 0 {
                return 0.0;
            }
            let idx = ((ops as f64 - 1.0) * p).round() as usize;
            samples_ns[idx.min(ops - 1)] as f64 / 1000.0
        };
        Self {
            ops,
            elapsed,
            p50_us: pct(0.50),
            p95_us: pct(0.95),
            p99_us: pct(0.99),
            max_us: pct(1.00),
        }
    }

    fn ops_per_sec(&self) -> f64 {
        let secs = self.elapsed.as_secs_f64();
        if secs <= 0.0 {
            0.0
        } else {
            self.ops as f64 / secs
        }
    }

    fn print(&self, label: &str) {
        println!(
            "{label:<58} | {:>10.0} ops/s | p50 {:>8.1} us | p95 {:>8.1} us | p99 {:>8.1} us | max {:>9.1} us",
            self.ops_per_sec(),
            self.p50_us,
            self.p95_us,
            self.p99_us,
            self.max_us,
        );
    }
}

fn open_server(
    dir: &std::path::Path,
    storage_cfg: StorageConfig,
    server_cfg: ServerConfig,
) -> (Arc<RocksDbStorage>, MembusServer) {
    let signal_cfg = SignalConfig::default();
    let ring = Arc::new(SignalRing::new(signal_cfg));
    let storage = Arc::new(
        RocksDbStorage::open(
            dir,
            storage_cfg,
            Arc::clone(&ring) as Arc<dyn SignalPublisher>,
        )
        .expect("open"),
    );
    let broker = Arc::new(SignalBroker::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        ring,
        signal_cfg,
    ));
    let server = MembusServer::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        broker,
        server_cfg,
    );
    (storage, server)
}

pub(super) async fn run(root: &std::path::Path) {
    storage::bench_in_process_fast_write_read(root);
    ipc::bench_ipc_fast_write_read_and_signal_wake(root).await;
    ipc::bench_cross_process_signal_wake(root).await;
    ipc::bench_group_commit_flush(root, 1_000, 16, 4).await;
    ipc::bench_group_commit_flush(root, 10_000, 32, 2).await;
    ipc::bench_backpressure_saturation(root).await;
    storage::bench_warm_cold_reads_and_mvcc_snapshots(root).await;
    storage::bench_partial_ordered_queue_and_graph_bfs(root);
    storage::bench_tantivy_and_tier0_search(root);
    http::bench_http2_and_websocket(root).await;
}
