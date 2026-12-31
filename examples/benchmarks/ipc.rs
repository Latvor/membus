use super::{make_bench_dir, open_server, LatencyStats};
use membus::{Ack, AdmissionConfig, Client, MembusError, ServerConfig, StorageConfig};
use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Instant;

pub(super) async fn bench_ipc_fast_write_read_and_signal_wake(root: &std::path::Path) {
    let dir = make_bench_dir(root, "ipc_fast");
    let (storage, server) = open_server(&dir, StorageConfig::default(), ServerConfig::default());

    let tcp_handle = server
        .bind_tcp("127.0.0.1:0".parse::<SocketAddr>().unwrap())
        .await
        .expect("bind tcp");
    let tcp_client = Client::connect(tcp_handle.endpoint())
        .await
        .expect("tcp client");
    run_ipc_latency_probe("2a. TCP IPC Ack::Fast put+get (256B)", &tcp_client, 5_000).await;

    let tcp_sub_client = Client::connect(tcp_handle.endpoint())
        .await
        .expect("tcp sub client");
    run_signal_wake_probe(
        "3a. TCP Signal Wake (pub -> sub)",
        &tcp_client,
        &tcp_sub_client,
        "sig_tcp",
        2_000,
    )
    .await;

    #[cfg(windows)]
    {
        let pipe_name = format!(r"\\.\pipe\membus-bench-{}", std::process::id());
        let pipe_handle = server.bind_named_pipe(&pipe_name).await.expect("bind pipe");
        let pipe_client = Client::connect_named_pipe(&pipe_name)
            .await
            .expect("pipe client");
        run_ipc_latency_probe(
            "2b. NamedPipe IOCP Ack::Fast put+get (256B)",
            &pipe_client,
            5_000,
        )
        .await;

        let pipe_sub_client = Client::connect_named_pipe(&pipe_name)
            .await
            .expect("pipe sub client");
        run_signal_wake_probe(
            "3b. NamedPipe IOCP Signal Wake (pub -> sub)",
            &pipe_client,
            &pipe_sub_client,
            "sig_pipe",
            2_000,
        )
        .await;
        pipe_handle.shutdown().await;
    }

    tcp_handle.shutdown().await;
    drop(server);
    drop(storage);
    let _ = std::fs::remove_dir_all(&dir);
}

async fn run_ipc_latency_probe(label: &str, client: &Client, n: usize) {
    let payload = vec![0xCDu8; 256];
    let mut samples = Vec::with_capacity(n);
    let start = Instant::now();
    for i in 0..n {
        let key = format!("ipc/{i:06}");
        let t0 = Instant::now();
        client
            .put("ipc", key.as_bytes(), &payload, Ack::Fast)
            .await
            .expect("ipc put");
        let rec = client
            .get("ipc", key.as_bytes())
            .await
            .expect("ipc get")
            .expect("present");
        assert_eq!(rec.value.len(), payload.len());
        samples.push(t0.elapsed().as_nanos() as u64);
    }
    LatencyStats::from_samples_ns(samples, start.elapsed()).print(label);
}

async fn run_signal_wake_probe(
    label: &str,
    pub_client: &Client,
    sub_client: &Client,
    ns: &str,
    n: usize,
) {
    let mut sub = sub_client
        .subscribe_each_change(ns, b"", 0, 0)
        .await
        .expect("subscribe");
    let mut samples = Vec::with_capacity(n);
    let start = Instant::now();
    for i in 0..n {
        let key = format!("ev/{i:06}");
        let t0 = Instant::now();
        pub_client
            .put(ns, key.as_bytes(), b"wake", Ack::Fast)
            .await
            .expect("pub");
        let ev = sub.next_event().await.expect("sub ok").expect("event");
        assert_eq!(ev.key, key.as_bytes());
        samples.push(t0.elapsed().as_nanos() as u64);
    }
    LatencyStats::from_samples_ns(samples, start.elapsed()).print(label);
    let _ = sub.cancel().await;
}

fn start_signal_server(mut cmd: Command) -> (std::process::Child, SocketAddr) {
    let mut child = cmd
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn membus resident");

    let stdout = child.stdout.take().expect("stdout");
    let mut reader = BufReader::new(stdout);
    let mut tcp_line = String::new();
    reader.read_line(&mut tcp_line).expect("read tcp line");
    let tcp_addr: SocketAddr = tcp_line
        .trim()
        .strip_prefix("listening tcp=")
        .expect("tcp listening line")
        .parse()
        .expect("parse tcp addr");

    #[cfg(windows)]
    {
        let mut pipe_line = String::new();
        reader.read_line(&mut pipe_line).expect("read pipe line");
    }

    (child, tcp_addr)
}

pub(super) async fn bench_cross_process_signal_wake(root: &std::path::Path) {
    let exe = std::env::current_exe().expect("current_exe");
    let bin_name = if cfg!(windows) {
        "membus.exe"
    } else {
        "membus"
    };
    let Some(server_bin) = exe
        .parent()
        .and_then(|p| p.parent())
        .map(|p| p.join(bin_name))
        .filter(|p| p.exists())
    else {
        println!(
            "3c. Cross-process Signal Wake                              | skipped (build `membus` binary first)"
        );
        return;
    };

    let dir = make_bench_dir(root, "xproc_sig");
    #[cfg(windows)]
    let pipe_name = format!(r"\\.\pipe\membus-xproc-bench-{}", std::process::id());
    let mut cmd = Command::new(&server_bin);
    #[cfg(windows)]
    std::os::windows::process::CommandExt::creation_flags(&mut cmd, 0x0800_0000);
    cmd.args([
        "serve",
        "--data-dir",
        dir.to_str().expect("utf8 path"),
        "--tcp",
        "127.0.0.1:0",
    ]);
    #[cfg(windows)]
    cmd.args(["--pipe", &pipe_name]);

    let (mut child, tcp_addr) = start_signal_server(cmd);
    let pub_tcp = Client::connect_tcp(tcp_addr).await.expect("pub tcp");
    let sub_tcp = Client::connect_tcp(tcp_addr).await.expect("sub tcp");
    run_signal_wake_probe(
        "3c. Cross-process TCP Signal Wake (pub -> child -> sub)",
        &pub_tcp,
        &sub_tcp,
        "xproc_tcp",
        2_000,
    )
    .await;

    #[cfg(windows)]
    {
        let pub_pipe = Client::connect_named_pipe(&pipe_name)
            .await
            .expect("pub pipe");
        let sub_pipe = Client::connect_named_pipe(&pipe_name)
            .await
            .expect("sub pipe");
        run_signal_wake_probe(
            "3d. Cross-process NamedPipe Signal Wake (pub->child->sub)",
            &pub_pipe,
            &sub_pipe,
            "xproc_pipe",
            2_000,
        )
        .await;
    }

    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&dir);
}

async fn measure_flush(clients: &[Client], logical_writers: usize, rounds_per_writer: usize) {
    let connections = clients.len();
    let payload = Arc::new(vec![0x5Au8; 128]);
    let start = Instant::now();
    let mut tasks = Vec::with_capacity(logical_writers);
    for writer_id in 0..logical_writers {
        let client = clients[writer_id % connections].clone();
        let data = Arc::clone(&payload);
        tasks.push(tokio::spawn(async move {
            let mut lats = Vec::with_capacity(rounds_per_writer);
            for r in 0..rounds_per_writer {
                let key = format!("w/{writer_id:05}/{r}");
                let t0 = Instant::now();
                client
                    .put("gc", key.as_bytes(), &data, Ack::Flush)
                    .await
                    .expect("flush put");
                lats.push(t0.elapsed().as_nanos() as u64);
            }
            lats
        }));
    }

    let mut all_samples = Vec::with_capacity(logical_writers * rounds_per_writer);
    for task in tasks {
        all_samples.extend(task.await.expect("writer join"));
    }
    let elapsed = start.elapsed();

    LatencyStats::from_samples_ns(all_samples, elapsed).print(&format!(
        "4. Ack::Flush group-commit ({logical_writers} writers / {connections} conns)"
    ));
}

pub(super) async fn bench_group_commit_flush(
    root: &std::path::Path,
    logical_writers: usize,
    connections: usize,
    rounds_per_writer: usize,
) {
    let dir = make_bench_dir(root, &format!("flush_{logical_writers}"));
    let storage_cfg = StorageConfig {
        admission: AdmissionConfig {
            max_in_flight_ops: logical_writers * 2,
            max_in_flight_bytes: 256 * 1024 * 1024,
            retry_after_ms: 5,
        },
        ..StorageConfig::default()
    };
    let server_cfg = ServerConfig {
        max_in_flight_per_conn: (logical_writers / connections + 128).max(2048),
        outbound_queue_capacity: 8192,
        ..ServerConfig::default()
    };
    let (storage, server) = open_server(&dir, storage_cfg, server_cfg);
    let handle = server
        .bind_tcp("127.0.0.1:0".parse::<SocketAddr>().unwrap())
        .await
        .expect("bind");

    let mut clients = Vec::with_capacity(connections);
    for _ in 0..connections {
        clients.push(Client::connect(handle.endpoint()).await.expect("connect"));
    }

    measure_flush(&clients, logical_writers, rounds_per_writer).await;

    drop(clients);
    handle.shutdown().await;
    drop(server);
    drop(storage);
    let _ = std::fs::remove_dir_all(&dir);
}

pub(super) async fn bench_backpressure_saturation(root: &std::path::Path) {
    let dir = make_bench_dir(root, "backpressure");
    let storage_cfg = StorageConfig {
        admission: AdmissionConfig {
            max_in_flight_ops: 16,
            max_in_flight_bytes: 512 * 1024,
            retry_after_ms: 2,
        },
        ..StorageConfig::default()
    };
    let server_cfg = ServerConfig {
        max_in_flight_per_conn: 16,
        ..ServerConfig::default()
    };
    let (storage, server) = open_server(&dir, storage_cfg, server_cfg);
    let handle = server
        .bind_tcp("127.0.0.1:0".parse::<SocketAddr>().unwrap())
        .await
        .expect("bind");

    let mut clients = Vec::new();
    for _ in 0..8 {
        clients.push(Client::connect(handle.endpoint()).await.expect("connect"));
    }

    let ok_ops = Arc::new(AtomicUsize::new(0));
    let busy_ops = Arc::new(AtomicUsize::new(0));
    let err_ops = Arc::new(AtomicUsize::new(0));

    let mut tasks = Vec::new();
    for t in 0..512usize {
        let c = clients[t % clients.len()].clone();
        let ok_ref = Arc::clone(&ok_ops);
        let busy_ref = Arc::clone(&busy_ops);
        let err_ref = Arc::clone(&err_ops);
        tasks.push(tokio::spawn(async move {
            let payload = vec![0x33u8; 4096];
            for r in 0..4usize {
                match c
                    .put("bp", format!("k/{t}/{r}").as_bytes(), &payload, Ack::Flush)
                    .await
                {
                    Ok(_) => {
                        ok_ref.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(MembusError::Busy { .. }) => {
                        busy_ref.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(_) => {
                        err_ref.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        }));
    }
    for task in tasks {
        task.await.expect("bp join");
    }

    let dropped_conns = clients.iter().filter(|c| c.is_closed()).count();
    for c in &clients {
        c.ping().await.expect("post-saturation ping must succeed");
    }
    println!(
        "5. Backpressure saturation (512 writers)                   | ok={} busy={} unexpected_err={} dropped_conns={}",
        ok_ops.load(Ordering::Relaxed),
        busy_ops.load(Ordering::Relaxed),
        err_ops.load(Ordering::Relaxed),
        dropped_conns
    );
    assert_eq!(err_ops.load(Ordering::Relaxed), 0);
    assert_eq!(dropped_conns, 0);
    assert!(busy_ops.load(Ordering::Relaxed) > 0);

    drop(clients);
    handle.shutdown().await;
    drop(server);
    drop(storage);
    let _ = std::fs::remove_dir_all(&dir);
}
