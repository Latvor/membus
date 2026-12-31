//! Integration witness: `membus diag verify` refuses a live primary LOCK and verifies once closed.

use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

use tempfile::TempDir;

#[test]
fn verify_refuses_live_primary_then_verifies_closed_store() {
    let bin = env!("CARGO_BIN_EXE_membus");
    let data_dir = TempDir::new().unwrap();

    let mut cmd = Command::new(bin);
    cmd.args([
        "serve",
        "--data-dir",
        data_dir.path().to_str().unwrap(),
        "--http-listen",
        "127.0.0.1:0",
    ])
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }

    let mut child = cmd.spawn().expect("spawn membus serve");
    let stdout = child.stdout.take().expect("child stdout");
    let (tx, rx) = mpsc::channel::<String>();
    let reader_handle = std::thread::spawn(move || {
        let reader = BufReader::new(stdout);
        for line in reader.lines().map_while(Result::ok) {
            let ready = line.contains("listening") || line.contains("http=");
            let _ = tx.send(line);
            if ready {
                break;
            }
        }
    });

    // Wait until the live primary reports listening (and holds RocksDB LOCK).
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    let mut ready = false;
    while std::time::Instant::now() < deadline {
        let rem = deadline.saturating_duration_since(std::time::Instant::now());
        match rx.recv_timeout(rem) {
            Ok(line) if line.contains("listening") || line.contains("http=") => {
                ready = true;
                break;
            }
            Ok(_) => continue,
            Err(_) => break,
        }
    }
    assert!(ready, "membus serve did not become ready in time");

    // 1. Live primary LOCK held -> `diag verify` MUST refuse with non-zero exit and 'offline-only'.
    let mut live_verify = Command::new(bin);
    live_verify.args([
        "diag",
        "verify",
        "--data-dir",
        data_dir.path().to_str().unwrap(),
    ]);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        live_verify.creation_flags(0x0800_0000);
    }
    let out = live_verify.output().expect("run diag verify while live");
    assert!(
        !out.status.success(),
        "diag verify must refuse live primary; stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        combined.contains("offline-only"),
        "expected offline-only refusal message, got: {combined}"
    );

    // 2. Stop live primary and confirm `diag verify` now succeeds with ok:true.
    let _ = child.kill();
    let _ = child.wait();
    let _ = reader_handle.join();

    let mut closed_verify = Command::new(bin);
    closed_verify.args([
        "diag",
        "verify",
        "--data-dir",
        data_dir.path().to_str().unwrap(),
    ]);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        closed_verify.creation_flags(0x0800_0000);
    }
    let out = closed_verify.output().expect("run diag verify after stop");
    assert!(
        out.status.success(),
        "diag verify must succeed on closed store; stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let report: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("valid JSON verify report");
    assert_eq!(report["ok"], true, "{report}");
}
