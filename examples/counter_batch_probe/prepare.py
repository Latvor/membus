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


def replace_once(path, source, replacement, *, after=None):
    text = path.read_text(encoding="utf-8")
    if after is None:
        head, tail = "", text
    else:
        head, marker, tail = text.partition(after)
        if not marker:
            raise ValueError(f"missing probe scope in {path.name}: {after}")
        head += marker
    if tail.count(source) != 1:
        raise ValueError(f"missing or ambiguous probe anchor in {path.name}: {source!r}")
    path.write_text(head + tail.replace(source, replacement), encoding="utf-8", newline="\n")


def stage_rust(directory):
    storage = directory / "src" / "storage"
    shutil.copyfile(HERE / "server.rs", storage / "counter_qualification.rs")
    replace_once(storage / "mod.rs", "pub mod wal_sync;",
                 "pub mod wal_sync;\npub(crate) mod counter_qualification;")
    tx = storage / "rocksdb_kv" / "tx.rs"
    replace_once(tx, "use std::collections::HashSet;",
                 "use std::collections::HashSet;\nuse crate::storage::counter_qualification as probe;")
    replace_once(tx, "        let key_guard = self.lock_kv(&enc_key);\n        // Non-single-key",
                 "        let stripe = std::hash::BuildHasher::hash_one(&self.kv_hash, enc_key.as_slice())\n"
                 "            as usize % self.kv_stripes.len();\n"
                 "        let key_guard = self.lock_kv(&enc_key);\n"
                 "        let hold_start = probe::now();\n        // Non-single-key")
    replace_once(tx, "            match tx.commit().map_err(map_tx_err) {\n                Ok(()) => {\n"
                 "                    drop(key_guard);", "            match probe::native(1, seq, || tx.commit()).map_err(map_tx_err) {\n"
                 "                Ok(()) => {\n                    let hold_end = probe::now();\n"
                 "                    drop(key_guard);\n                    probe::hold(seq, stripe, hold_start, hold_end);",
                 after="    pub(super) fn atomic_kv_impl(")
    replace_once(tx, "            self.db.flush_wal(true).map_err(map_rocksdb_err)?;",
                 "            probe::native(3, commit.committed_seq, || self.db.flush_wal(true))\n"
                 "                .map_err(map_rocksdb_err)?;", after="    fn check_idempotency_in_tx(")
    replace_once(storage / "wal_sync.rs", "if let Err(err) = db.flush_wal(true) {",
                 "if let Err(err) = super::counter_qualification::native(2, 0, || db.flush_wal(true)) {")
    stage_receipt_limit(directory)


def stage_receipt_limit(directory):
    replace_once(directory / "src" / "cli" / "mod.rs", "    let mut storage_cfg = StorageConfig::default();",
                 "    let mut storage_cfg = StorageConfig::default();\n"
                 "    if std::env::var_os(\"MEMBUS_COUNTER_TRACE\").is_some() {\n"
                 "        storage_cfg.max_idempotency_entries = crate::storage::counter_qualification::RECEIPT_LIMIT;\n"
                 "    }")


def stage_native(rocksdb):
    shutil.copyfile(HERE / "native.h", rocksdb / "membus_counter_native.h")
    shutil.copyfile(HERE / "windows.h", rocksdb / "membus_counter_windows.h")
    write = rocksdb / "db" / "db_impl" / "db_impl_write.cc"
    replace_once(write, "#include \"db/db_impl/db_impl.h\"",
                 "#include \"db/db_impl/db_impl.h\"\n#include \"membus_counter_native.h\"\n\n"
                 "extern \"C\" void membus_counter_trace_origin(uint32_t kind, uint64_t id) {\n"
                 "  membus_counter_probe::origin = kind;\n  membus_counter_probe::owner = id;\n}")
    replace_once(write, "  write_thread_.JoinBatchGroup(&w);\n  if (w.state == WriteThread::STATE_PARALLEL_MEMTABLE_CALLER)",
                 "  membus_counter_probe::Writer traced_writer(&w);\n"
                 "  write_thread_.JoinBatchGroup(&w);\n  if (w.state == WriteThread::STATE_PARALLEL_MEMTABLE_CALLER)")
    replace_once(write, "  IOStatus io_s;\n  assert(!two_write_queues_);",
                 "  membus_counter_probe::Group traced_group(write_group, need_wal_sync);\n"
                 "  IOStatus io_s;\n  assert(!two_write_queues_);", after="IOStatus DBImpl::WriteGroupToWAL(")
    io = rocksdb / "port" / "win" / "io_win.cc"
    replace_once(io, "#include \"port/win/io_win.h\"",
                 "#include \"port/win/io_win.h\"\n#include \"membus_counter_windows.h\"")
    for handle, name in (("hFile_", "filename_"), ("hFile", "file_data_->GetName()"),
                         ("file_data_->GetFileHandle()", "file_data_->GetName()")):
        replace_once(io, f"::FlushFileBuffers({handle})", f"membus_counter_flush({handle}, {name})")


def prepare(directory, revision, crate):
    archive = subprocess.run(["git", "archive", "--format=tar", revision], cwd=REPOSITORY,
                             capture_output=True, check=True,
                             creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)).stdout
    directory.mkdir()
    with tarfile.open(fileobj=BytesIO(archive)) as source:
        source.extractall(directory, filter="data")
    lock = directory / "Cargo.lock"
    locked = next(package for package in tomllib.loads(lock.read_text())["package"]
                  if package["name"] == "librocksdb-sys")
    with crate.open("rb") as raw:
        if hashlib.file_digest(raw, "sha256").hexdigest() != locked["checksum"]:
            raise ValueError("native crate checksum differs from the archived lockfile")
        raw.seek(0)
        with tarfile.open(fileobj=raw) as native:
            native.extractall(directory, filter="data")
    package = directory / f'librocksdb-sys-{locked["version"]}'
    local = package.rename(directory / ".rocksdb")
    stage_native(local / "rocksdb")
    stage_rust(directory)
    config = directory / ".cargo" / "config.toml"
    with config.open("a", encoding="utf-8") as out:
        out.write(f'\n[env]\nMEMBUS_COUNTER_REVISION = "{revision}"\n'
                  '\n[patch.crates-io]\nlibrocksdb-sys = { path = ".rocksdb" }\n')
    identity = (f'name = "librocksdb-sys"\nversion = "{locked["version"]}"\n')
    replace_once(lock, identity + f'source = "{locked["source"]}"\nchecksum = "{locked["checksum"]}"\n', identity)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("revision", help="full audited source commit")
    parser.add_argument("directory", type=Path, help="new build staging directory")
    parser.add_argument("--rocksdb-crate", required=True, type=Path, help="locked Cargo librocksdb-sys archive")
    args = parser.parse_args()
    if not re.fullmatch("[0-9a-f]{40}", args.revision):
        parser.error("expected a full commit SHA")
    prepare(args.directory, args.revision, args.rocksdb_crate)


if __name__ == "__main__":
    main()
