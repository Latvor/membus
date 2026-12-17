"""Stage a private Windows probe build from a full Membus source commit."""

import argparse
import hashlib
from io import BytesIO
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tomllib


HERE = Path(__file__).resolve().parent
REPOSITORY = HERE.parents[1]
PROBE_FILES = ("native.h", "prepare.py", "server.rs", "windows.h")

RUST_ANCHORS = (
    (
        "src/storage/mod.rs",
        "pub mod wal_sync;",
        "pub mod wal_sync;\npub(crate) mod counter_qualification;",
        None,
    ),
    (
        "src/storage/rocksdb_kv/tx.rs",
        "use std::collections::HashSet;",
        "use std::collections::HashSet;\nuse crate::storage::counter_qualification as probe;",
        None,
    ),
    (
        "src/storage/rocksdb_kv/tx.rs",
        "        let key_guard = self.lock_kv(&enc_key);\n        // Non-single-key",
        "        let stripe = self.kv_stripe_index(&enc_key);\n"
        "        let key_guard = self.lock_kv(&enc_key);\n"
        "        let hold_start = probe::now();\n        // Non-single-key",
        None,
    ),
    (
        "src/storage/rocksdb_kv/tx.rs",
        "            match tx.commit().map_err(map_tx_err) {\n                Ok(()) => {\n"
        "                    drop(key_guard);",
        "            match probe::native(1, seq, || tx.commit()).map_err(map_tx_err) {\n"
        "                Ok(()) => {\n                    let hold_end = probe::now();\n"
        "                    drop(key_guard);\n"
        "                    probe::hold(seq, stripe, hold_start, hold_end);",
        "    pub(super) fn atomic_kv_impl(",
    ),
    (
        "src/storage/rocksdb_kv/tx.rs",
        "            self.db.flush_wal(true).map_err(map_rocksdb_err)?;",
        "            probe::native(3, commit.committed_seq, || self.db.flush_wal(true))\n"
        "                .map_err(map_rocksdb_err)?;",
        "    fn check_idempotency_in_tx(",
    ),
    (
        "src/storage/wal_sync.rs",
        "if let Err(err) = db.flush_wal(true) {",
        "if let Err(err) = super::counter_qualification::native(2, 0, || db.flush_wal(true)) {",
        None,
    ),
    (
        "src/cli/mod.rs",
        "    let mut storage_cfg = StorageConfig::default();",
        "    let mut storage_cfg = StorageConfig::default();\n"
        "    if std::env::var_os(\"MEMBUS_COUNTER_TRACE\").is_some() {\n"
        "        storage_cfg.max_idempotency_entries = crate::storage::counter_qualification::RECEIPT_LIMIT;\n"
        "    }",
        None,
    ),
)

NATIVE_ANCHORS = (
    (
        "db/db_impl/db_impl_write.cc",
        "#include \"db/db_impl/db_impl.h\"",
        "#include \"db/db_impl/db_impl.h\"\n#include \"membus_counter_native.h\"\n\n"
        "extern \"C\" void membus_counter_trace_origin(uint32_t kind, uint64_t id) {\n"
        "  membus_counter_probe::origin = kind;\n  membus_counter_probe::owner = id;\n}",
        None,
    ),
    (
        "db/db_impl/db_impl_write.cc",
        "  write_thread_.JoinBatchGroup(&w);\n  if (w.state == WriteThread::STATE_PARALLEL_MEMTABLE_CALLER)",
        "  membus_counter_probe::Writer traced_writer(&w);\n"
        "  write_thread_.JoinBatchGroup(&w);\n  if (w.state == WriteThread::STATE_PARALLEL_MEMTABLE_CALLER)",
        None,
    ),
    (
        "db/db_impl/db_impl_write.cc",
        "  IOStatus io_s;\n  assert(!two_write_queues_);",
        "  membus_counter_probe::Group traced_group(write_group, need_wal_sync);\n"
        "  IOStatus io_s;\n  assert(!two_write_queues_);",
        "IOStatus DBImpl::WriteGroupToWAL(",
    ),
    (
        "port/win/io_win.cc",
        "#include \"port/win/io_win.h\"",
        "#include \"port/win/io_win.h\"\n#include \"membus_counter_windows.h\"",
        None,
    ),
    (
        "port/win/io_win.cc",
        "::FlushFileBuffers(hFile_)",
        "membus_counter_flush(hFile_, filename_)",
        None,
    ),
    (
        "port/win/io_win.cc",
        "::FlushFileBuffers(hFile)",
        "membus_counter_flush(hFile, file_data_->GetName())",
        None,
    ),
    (
        "port/win/io_win.cc",
        "::FlushFileBuffers(file_data_->GetFileHandle())",
        "membus_counter_flush(file_data_->GetFileHandle(), file_data_->GetName())",
        None,
    ),
)

STRIPE_LOCK_CHECKS = (
    (
        "src/storage/rocksdb_kv/state.rs",
        "self.kv_stripes[self.kv_stripe_index(encoded)].lock()",
        "    pub(super) fn lock_kv(",
    ),
    (
        "src/storage/rocksdb_kv/state.rs",
        "self.kv_hash.hash_one(encoded) as usize % self.kv_stripes.len()",
        "    pub(super) fn kv_stripe_index(",
    ),
)


def apply_once(text, source, replacement, *, after=None, label="<text>"):
    if after is None:
        head, tail = "", text
    else:
        head, marker, tail = text.partition(after)
        if not marker:
            raise ValueError(f"missing probe scope in {label}: {after}")
        head += marker
    if tail.count(source) != 1:
        raise ValueError(f"missing or ambiguous probe anchor in {label}: {source!r}")
    return head + tail.replace(source, replacement)


def replace_once(path, source, replacement, *, after=None):
    text = path.read_text(encoding="utf-8")
    updated = apply_once(text, source, replacement, after=after, label=path.name)
    path.write_text(updated, encoding="utf-8", newline="\n")


def instrumentation_digest(blobs):
    missing = [name for name in PROBE_FILES if name not in blobs]
    if missing:
        raise ValueError(f"missing probe instrumentation files: {missing}")
    manifest = "\n".join(
        f"{name} {hashlib.sha256(blobs[name]).hexdigest()}"
        for name in PROBE_FILES
    )
    return hashlib.sha256(manifest.encode("utf-8")).hexdigest()


def archived_instrumentation_digest(revision, *, repo=REPOSITORY):
    blobs = {}
    for name in PROBE_FILES:
        res = subprocess.run(
            ["git", "cat-file", "-p", f"{revision}:examples/counter_batch_probe/{name}"],
            cwd=repo,
            capture_output=True,
            check=False,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        if res.returncode != 0:
            raise ValueError(
                f"missing archived probe file {revision}:examples/counter_batch_probe/{name}"
            )
        blobs[name] = res.stdout
    return instrumentation_digest(blobs)


def check_stripe_binding(state_text):
    for relpath, source, after in STRIPE_LOCK_CHECKS:
        apply_once(state_text, source, source, after=after, label=Path(relpath).name)


def locked_rocksdb_package(lock_text):
    packages = tomllib.loads(lock_text)["package"]
    locked = next((pkg for pkg in packages if pkg["name"] == "librocksdb-sys"), None)
    if locked is None:
        raise ValueError("Cargo.lock is missing librocksdb-sys")
    return locked


def rewrite_lock_text(lock_text, locked):
    identity = f'name = "librocksdb-sys"\nversion = "{locked["version"]}"\n'
    source_block = identity + f'source = "{locked["source"]}"\nchecksum = "{locked["checksum"]}"\n'
    return apply_once(lock_text, source_block, identity, label="Cargo.lock")


def apply_anchor_rows_in_memory(files, rows):
    updated = dict(files)
    for relpath, source, replacement, after in rows:
        if relpath not in updated:
            raise ValueError(f"missing probe target file: {relpath}")
        updated[relpath] = apply_once(
            updated[relpath],
            source,
            replacement,
            after=after,
            label=Path(relpath).name,
        )
    return updated


def check_rust_files(files):
    apply_anchor_rows_in_memory(files, RUST_ANCHORS)
    if "src/storage/rocksdb_kv/state.rs" not in files:
        raise ValueError("missing probe target file: src/storage/rocksdb_kv/state.rs")
    check_stripe_binding(files["src/storage/rocksdb_kv/state.rs"])
    if "Cargo.lock" not in files:
        raise ValueError("missing probe target file: Cargo.lock")
    locked = locked_rocksdb_package(files["Cargo.lock"])
    rewrite_lock_text(files["Cargo.lock"], locked)
    return locked


def check_native_files(files):
    return apply_anchor_rows_in_memory(files, NATIVE_ANCHORS)


def check_archive(revision, crate=None, *, repo=REPOSITORY):
    archive = subprocess.run(
        ["git", "archive", "--format=tar", revision],
        cwd=repo,
        capture_output=True,
        check=True,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    ).stdout
    wanted_rust = (
        {relpath for relpath, _, _, _ in RUST_ANCHORS}
        | {relpath for relpath, _, _ in STRIPE_LOCK_CHECKS}
        | {"Cargo.lock"}
    )
    probe_prefix = "examples/counter_batch_probe/"
    rust_files = {}
    probe_blobs = {}
    with tarfile.open(fileobj=BytesIO(archive)) as source:
        for member in source.getmembers():
            if not member.isfile():
                continue
            name = member.name.lstrip("./")
            if name in wanted_rust:
                extracted = source.extractfile(member)
                if extracted is not None:
                    rust_files[name] = extracted.read().decode("utf-8")
            elif name.startswith(probe_prefix):
                short = name[len(probe_prefix):]
                if short in PROBE_FILES:
                    extracted = source.extractfile(member)
                    if extracted is not None:
                        probe_blobs[short] = extracted.read()
    locked = check_rust_files(rust_files)
    inst_digest = instrumentation_digest(probe_blobs)
    native_checked = False
    if crate is not None:
        raw_bytes = Path(crate).read_bytes()
        if hashlib.sha256(raw_bytes).hexdigest() != locked["checksum"]:
            raise ValueError("native crate checksum differs from the archived lockfile")
        prefix = f'librocksdb-sys-{locked["version"]}/rocksdb/'
        wanted_native = {relpath for relpath, _, _, _ in NATIVE_ANCHORS}
        native_files = {}
        with tarfile.open(fileobj=BytesIO(raw_bytes)) as native:
            for member in native.getmembers():
                if not member.isfile():
                    continue
                name = member.name.lstrip("./")
                if name.startswith(prefix):
                    rel = name[len(prefix):]
                    if rel in wanted_native:
                        extracted = native.extractfile(member)
                        if extracted is not None:
                            native_files[rel] = extracted.read().decode("utf-8")
        check_native_files(native_files)
        native_checked = True
    return {
        "revision": revision,
        "instrumentation_sha256": inst_digest,
        "rust_anchors": len(RUST_ANCHORS),
        "stripe_checks": len(STRIPE_LOCK_CHECKS),
        "native_checked": native_checked,
        "native_anchors": len(NATIVE_ANCHORS) if native_checked else 0,
    }


def stage_rust(directory, probe):
    storage = directory / "src" / "storage"
    shutil.copyfile(probe / "server.rs", storage / "counter_qualification.rs")
    check_stripe_binding((storage / "rocksdb_kv" / "state.rs").read_text(encoding="utf-8"))
    for relpath, source, replacement, after in RUST_ANCHORS:
        replace_once(directory / relpath, source, replacement, after=after)


def stage_native(rocksdb, probe):
    shutil.copyfile(probe / "native.h", rocksdb / "membus_counter_native.h")
    shutil.copyfile(probe / "windows.h", rocksdb / "membus_counter_windows.h")
    for relpath, source, replacement, after in NATIVE_ANCHORS:
        replace_once(rocksdb / relpath, source, replacement, after=after)


def prepare(directory, revision, crate, *, repo=REPOSITORY, here=HERE):
    archive = subprocess.run(
        ["git", "archive", "--format=tar", revision],
        cwd=repo,
        capture_output=True,
        check=True,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    ).stdout
    directory.mkdir()
    with tarfile.open(fileobj=BytesIO(archive)) as source:
        source.extractall(directory, filter="data")
    probe = directory / "examples" / "counter_batch_probe"
    archived_prepare = probe / "prepare.py"
    if not archived_prepare.is_file():
        raise ValueError("archived revision is missing examples/counter_batch_probe/prepare.py")
    if (here / "prepare.py").read_bytes() != archived_prepare.read_bytes():
        raise ValueError("prepare.py differs from the audited revision; run the archived copy")
    probe_blobs = {}
    for name in PROBE_FILES:
        item = probe / name
        if not item.is_file():
            raise ValueError(f"archived revision is missing examples/counter_batch_probe/{name}")
        probe_blobs[name] = item.read_bytes()
    inst_digest = instrumentation_digest(probe_blobs)
    lock = directory / "Cargo.lock"
    locked = locked_rocksdb_package(lock.read_text(encoding="utf-8"))
    with crate.open("rb") as raw:
        if hashlib.file_digest(raw, "sha256").hexdigest() != locked["checksum"]:
            raise ValueError("native crate checksum differs from the archived lockfile")
        raw.seek(0)
        with tarfile.open(fileobj=raw) as native:
            native.extractall(directory, filter="data")
    package = directory / f'librocksdb-sys-{locked["version"]}'
    local = package.rename(directory / ".rocksdb")
    stage_native(local / "rocksdb", probe)
    stage_rust(directory, probe)
    config = directory / ".cargo" / "config.toml"
    with config.open("a", encoding="utf-8") as out:
        out.write(
            f'\n[env]\nMEMBUS_COUNTER_REVISION = "{revision}"\n'
            f'MEMBUS_COUNTER_INSTRUMENTATION = "{inst_digest}"\n'
            '\n[patch.crates-io]\nlibrocksdb-sys = { path = ".rocksdb" }\n'
        )
    lock.write_text(rewrite_lock_text(lock.read_text(encoding="utf-8"), locked), encoding="utf-8", newline="\n")
    return inst_digest


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check",
        action="store_true",
        help="verify staging anchors in memory against git archive <revision> without writing to disk",
    )
    parser.add_argument("revision", help="full audited source commit")
    parser.add_argument("directory", nargs="?", type=Path, help="new build staging directory")
    parser.add_argument("--rocksdb-crate", type=Path, help="locked Cargo librocksdb-sys archive")
    args = parser.parse_args(argv)
    if not re.fullmatch("[0-9a-f]{40}", args.revision):
        parser.error("expected a full commit SHA")
    if args.check:
        if args.directory is not None:
            parser.error("--check does not accept a staging directory")
        report = check_archive(args.revision, args.rocksdb_crate)
        print(
            f"rust anchors: ok ({report['rust_anchors']} anchors, "
            f"{report['stripe_checks']} stripe checks, "
            f"instrumentation={report['instrumentation_sha256'][:12]})"
        )
        if report["native_checked"]:
            print(f"native anchors: ok ({report['native_anchors']} anchors)")
        else:
            print("native anchors: skipped (no crate)")
        return 0
    if args.directory is None or args.rocksdb_crate is None:
        parser.error("staging mode requires <directory> and --rocksdb-crate")
    prepare(args.directory, args.revision, args.rocksdb_crate)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
