//! Windows resident stop-channel witness: `CTRL_BREAK_EVENT` reaches `shutdown_resident`.

#![cfg(windows)]

use std::io::{BufRead, BufReader};
use std::os::windows::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use tempfile::TempDir;

const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
const CTRL_BREAK_EVENT: u32 = 1;

#[link(name = "kernel32")]
extern "system" {
    fn GenerateConsoleCtrlEvent(dw_ctrl_event: u32, dw_process_group_id: u32) -> i32;
    fn GetConsoleWindow() -> *mut core::ffi::c_void;
}

#[test]
fn serve_drains_on_ctrl_break() {
    // SAFETY: GetConsoleWindow takes no arguments and returns a handle or null if console-less.
    let has_console = unsafe { !GetConsoleWindow().is_null() };
    if !has_console {
        eprintln!(
            "SKIPPED serve_drains_on_ctrl_break: test runner process has no attached Windows console"
        );
        return;
    }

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
    .creation_flags(CREATE_NEW_PROCESS_GROUP)
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());

    let mut child = cmd.spawn().expect("spawn membus serve");
    let pid = child.id();
    let stdout = child.stdout.take().expect("child stdout");
    let stderr = child.stderr.take().expect("child stderr");

    let (ready_tx, ready_rx) = mpsc::channel::<String>();
    let out_thread = std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            let is_ready = line.contains("listening") || line.contains("http=");
            let _ = ready_tx.send(line);
            if is_ready {
                break;
            }
        }
    });
    let err_thread = std::thread::spawn(move || {
        let mut lines = Vec::new();
        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
            lines.push(line);
        }
        lines.join("\n")
    });

    let ready_deadline = Instant::now() + Duration::from_secs(15);
    let mut ready = false;
    while Instant::now() < ready_deadline {
        let rem = ready_deadline.saturating_duration_since(Instant::now());
        match ready_rx.recv_timeout(rem) {
            Ok(line) if line.contains("listening") || line.contains("http=") => {
                ready = true;
                break;
            }
            Ok(_) => continue,
            Err(_) => break,
        }
    }
    assert!(ready, "membus serve did not become ready in time");

    // SAFETY: `pid` is the leader of a child process group created with CREATE_NEW_PROCESS_GROUP
    // sharing our attached console.
    let sent = unsafe { GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, pid) };
    if sent == 0 {
        let err = std::io::Error::last_os_error();
        let _ = child.kill();
        let _ = child.wait();
        let _ = out_thread.join();
        let _ = err_thread.join();
        panic!("GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, {pid}) failed: {err}");
    }

    let exit_deadline = Instant::now() + Duration::from_secs(30);
    let status = loop {
        if let Some(st) = child.try_wait().expect("try_wait") {
            break st;
        }
        if Instant::now() >= exit_deadline {
            let _ = child.kill();
            let _ = child.wait();
            let _ = out_thread.join();
            let err_txt = err_thread.join().unwrap_or_default();
            panic!("membus serve did not exit within 30s after CTRL_BREAK; stderr:\n{err_txt}");
        }
        std::thread::sleep(Duration::from_millis(25));
    };

    let _ = out_thread.join();
    let err_txt = err_thread.join().unwrap_or_default();
    assert!(
        status.success(),
        "expected clean exit after CTRL_BREAK, got {status:?}; stderr:\n{err_txt}"
    );
    assert!(
        err_txt.contains("membus received CTRL_BREAK; draining"),
        "expected drain log line in stderr, got:\n{err_txt}"
    );
}
