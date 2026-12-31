mod benchmarks;

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

static RUN_DIR_COUNTER: AtomicUsize = AtomicUsize::new(1);

struct BenchScratch {
    parent: PathBuf,
    run_dir: PathBuf,
    owns_parent: bool,
}

impl BenchScratch {
    fn prepare(supplied_parent: Option<PathBuf>) -> Self {
        let (parent, owns_parent) = match supplied_parent {
            Some(dir) => (dir, false),
            None => (std::env::temp_dir().join("membus_v2_bench"), true),
        };
        std::fs::create_dir_all(&parent).expect("create bench parent dir");
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let run_dir = loop {
            let seq = RUN_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
            let candidate = parent.join(format!(
                "membus_v2_run_{}_{}_{}",
                std::process::id(),
                nanos,
                seq
            ));
            match std::fs::create_dir(&candidate) {
                Ok(()) => break candidate,
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(err) => panic!("create bench run dir '{}': {err}", candidate.display()),
            }
        };
        Self {
            parent,
            run_dir,
            owns_parent,
        }
    }

    fn path(&self) -> &std::path::Path {
        &self.run_dir
    }

    fn cleanup(&self) {
        let _ = std::fs::remove_dir_all(&self.run_dir);
        if self.owns_parent {
            // Only remove the default temp parent if no other run still occupies it.
            let _ = std::fs::remove_dir(&self.parent);
        }
    }
}

fn make_bench_dir(root: &std::path::Path, name: &str) -> PathBuf {
    let dir = root.join(format!("membus_bench_{name}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create bench dir");
    dir
}

#[tokio::main]
async fn main() {
    let mut supplied_parent: Option<PathBuf> = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--bench-dir" {
            if let Some(dir) = args.next() {
                supplied_parent = Some(PathBuf::from(dir));
            }
        }
    }
    let scratch = BenchScratch::prepare(supplied_parent);
    let root = scratch.path();

    println!("=== Membus v2 Release Benchmark Suite ===");
    println!("Benchmark scratch run dir: {}", root.display());

    benchmarks::run(root).await;

    scratch.cleanup();
    println!("=== Benchmarks Complete (owned run scratch cleaned) ===");
}

#[cfg(test)]
mod scratch_ownership_tests {
    use super::*;

    #[test]
    fn supplied_bench_dir_and_sentinels_are_preserved_across_cleanup() {
        let caller_root = tempfile::tempdir().expect("caller root");
        let sentinel_file = caller_root.path().join("keep-me.txt");
        std::fs::write(&sentinel_file, b"caller-owned").expect("write sentinel");
        let existing_named_child = caller_root
            .path()
            .join(format!("membus_bench_inproc_fast_{}", std::process::id()));
        std::fs::create_dir_all(&existing_named_child).expect("existing named child");
        let child_sentinel = existing_named_child.join("do-not-delete.txt");
        std::fs::write(&child_sentinel, b"existing-child").expect("write child sentinel");

        let scratch = BenchScratch::prepare(Some(caller_root.path().to_path_buf()));
        assert_eq!(scratch.path().parent(), Some(caller_root.path()));
        let case_dir = make_bench_dir(scratch.path(), "inproc_fast");
        std::fs::write(case_dir.join("case.tmp"), b"bench-data").expect("case data");
        assert!(case_dir.exists());

        let _ = std::fs::remove_dir_all(&case_dir);
        scratch.cleanup();

        assert!(
            !scratch.path().exists(),
            "owned run directory must be cleaned"
        );
        assert!(
            caller_root.path().exists(),
            "caller root must not be removed"
        );
        assert_eq!(std::fs::read(&sentinel_file).unwrap(), b"caller-owned");
        assert_eq!(std::fs::read(&child_sentinel).unwrap(), b"existing-child");
    }

    #[test]
    fn default_scratch_root_cleans_owned_run_dir() {
        let scratch = BenchScratch::prepare(None);
        let run_dir = scratch.path().to_path_buf();
        assert!(run_dir.exists());
        let case_dir = make_bench_dir(&run_dir, "default_case");
        std::fs::write(case_dir.join("tmp"), b"x").expect("write");
        scratch.cleanup();
        assert!(!run_dir.exists(), "default owned run dir must be cleaned");
    }
}
