"""Regression cases for qualification arithmetic, provenance, anchors, and verdict classes."""

import base64
from contextlib import redirect_stdout
import hashlib
from io import BytesIO, StringIO
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "examples"))

import counter_batch_bench
from counter_batch_bench import PAIRS, schedule, validate_receipts, verify_after_burst
from counter_batch_probe import prepare as probe_prepare
from counter_batch_trace import SystemViolation, WalTrace, score


REVISION = "0" * 40
INSTRUMENTATION = "a" * 64


def fixture(events, *, fmt="membus-counter-wal/2", revision=REVISION, instrumentation=INSTRUMENTATION):
    return {
        "format": fmt,
        "revision": revision,
        "instrumentation_sha256": instrumentation,
        "events": events,
    }


def one_commit(version, group, start):
    return [
        ["stripe", version, 3, start, start + 10],
        ["member", group, version, 0, 0],
        ["foreground", group, start + 1, start + 9, 1],
    ]


def receipt(actual, version, old_version):
    row = {"swapped": True, "version": version, "actual_version": old_version, "commit_ts_ms": 1}
    for field, value in (("actual_b64", actual), ("value_b64", actual + 25)):
        row[field] = base64.b64encode(str(value).encode()).decode()
    return "hot", str(version), (200, False, row, 1)


def _tar_bytes(entries):
    buf = BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as archive:
        for name, data in entries.items():
            raw = data.encode("utf-8") if isinstance(data, str) else data
            info = tarfile.TarInfo(name=name)
            info.size = len(raw)
            archive.addfile(info, BytesIO(raw))
    return buf.getvalue()


def _synthetic_native_crate(version="0.17.3+10.4.2", *, omit_flush=False):
    db_write = (
        '#include "db/db_impl/db_impl.h"\n'
        'void f() {\n'
        '  write_thread_.JoinBatchGroup(&w);\n'
        '  if (w.state == WriteThread::STATE_PARALLEL_MEMTABLE_CALLER) {}\n'
        '}\n'
        'IOStatus DBImpl::WriteGroupToWAL(WriteGroup& write_group, bool need_wal_sync) {\n'
        '  IOStatus io_s;\n'
        '  assert(!two_write_queues_);\n'
        '}\n'
    )
    io_win = (
        '#include "port/win/io_win.h"\n'
        'void g() {\n'
        '  ::FlushFileBuffers(hFile_);\n'
        '  ::FlushFileBuffers(hFile);\n'
        + ("" if omit_flush else "  ::FlushFileBuffers(file_data_->GetFileHandle());\n")
        + "}\n"
    )
    prefix = f"librocksdb-sys-{version}/rocksdb"
    raw = _tar_bytes({
        f"{prefix}/db/db_impl/db_impl_write.cc": db_write,
        f"{prefix}/port/win/io_win.cc": io_win,
    })
    return raw, hashlib.sha256(raw).hexdigest()


class CounterQualificationTest(unittest.TestCase):
    def test_probe_rejects_a_changed_staged_input(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "source.rs"
            path.write_bytes(b"before\r\n")
            apply = probe_prepare.apply_once

            def concurrent_change(*args, **kwargs):
                path.write_bytes(b"another edit\n")
                return apply(*args, **kwargs)

            with mock.patch.object(probe_prepare, "apply_once", side_effect=concurrent_change):
                with self.assertRaisesRegex(ValueError, "staged input changed"):
                    probe_prepare.replace_once(path, "before", "after")
            self.assertEqual(path.read_bytes(), b"another edit\n")
            probe_prepare.replace_once(path, "another edit", "ok")
            self.assertEqual(path.read_bytes(), b"ok\n")

    def test_schedule_contains_randomized_matched_width_pairs(self):
        plan = list(schedule(3))
        self.assertEqual(plan, list(schedule(3)))
        self.assertEqual(len(plan), PAIRS * 4)
        self.assertEqual({plan[i][2] for i in range(0, len(plan), 2)}, {1, 25})
        for left, right in zip(plan[::2], plan[1::2], strict=True):
            self.assertEqual(left[:2], right[:2])
            self.assertEqual({left[2], right[2]}, {1, 25})

    def test_receipt_chain_is_ordered_by_commit_version_and_raises_violation(self):
        self.assertEqual(
            validate_receipts([receipt(25, 10, 7), receipt(0, 7, 4)], {"hot": 4}, 25),
            ([7, 10], {"hot": (50, 10)}),
        )
        with self.assertRaisesRegex(SystemViolation, "non-contiguous") as bad:
            validate_receipts([receipt(25, 10, 4), receipt(0, 7, 4)], {"hot": 4}, 25)
        self.assertNotIsInstance(bad.exception, ValueError)
        self.assertEqual(bad.exception.evidence["key"], "hot")
        with self.assertRaisesRegex(SystemViolation, "missing") as missing:
            validate_receipts([], {"hot": 4}, 25)
        self.assertNotIsInstance(missing.exception, ValueError)

    def test_actual_group_and_origin_counts_are_independent(self):
        trace = WalTrace(
            fixture([
                ["stripe", 1, 7, 10, 30], ["stripe", 2, 8, 11, 29],
                ["member", 1, 1, 0, 0], ["member", 1, 2, 0, 0],
                ["foreground", 1, 12, 14, 1], ["foreground", 1, 17, 22, 1],
                ["background", 0, 15, 19, 1], ["replay", 1, 31, 33, 1],
            ]),
            REVISION,
            INSTRUMENTATION,
        )
        arm = trace.burst([1, 2], {1}, "disjoint")
        self.assertEqual(arm["group_width_histogram"], {2: 1})
        self.assertEqual(arm["foreground_os_wal_sync_calls"], 2)
        self.assertEqual(arm["foreground_os_wal_sync_ns"], 7)
        self.assertEqual(arm["background_os_wal_sync_calls_overlapping_holds"], 1)
        self.assertEqual(arm["replay_os_wal_sync_calls"], 1)
        self.assertEqual(arm["stripe_holds_ns"], {7: [20], 8: [18]})
        self.assertEqual(trace.finish(), {"background": 1, "replay": 1, "other": 0})

    def test_trace_rejects_instrument_faults_as_value_error(self):
        events = one_commit(1, 1, 10)
        for invalid in (
            events[:2],
            [*events, ["member", 1, 2, 0, 0]],
            [*events, ["other", 0, 12, 18, 1]],
            [*events, ["replay", 1, 12, 18, 1]],
        ):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                WalTrace(fixture(invalid), REVISION, INSTRUMENTATION).burst([1], {1}, "hot")
        for invalid in (
            [*events, events[1]],
            [*events[:2], ["foreground", 1, 12, 18, 0]],
            [*events, ["member", 1, 0, 0, 0]],
            [*events, ["member", 2, True, 0, 0]],
        ):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                WalTrace(fixture(invalid), REVISION, INSTRUMENTATION)
        with self.assertRaisesRegex(ValueError, "revision"):
            WalTrace(fixture(events), "1" * 40, INSTRUMENTATION)
        with self.assertRaisesRegex(ValueError, "instrumentation"):
            WalTrace(fixture(events, instrumentation="b" * 64), REVISION, INSTRUMENTATION)
        with self.assertRaisesRegex(ValueError, "format"):
            WalTrace(fixture(events, fmt="membus-counter-wal/1"), REVISION, INSTRUMENTATION)

    def test_hot_two_member_group_and_unsynced_hold_raise_system_violation(self):
        # Overlapping same-stripe holds -> SystemViolation (not ValueError) with evidence.
        trace = WalTrace(fixture(one_commit(1, 1, 10) + one_commit(2, 2, 11)), REVISION, INSTRUMENTATION)
        with self.assertRaisesRegex(SystemViolation, "overlapping stripe") as overlap:
            trace.burst([1, 2], set(), "hot")
        self.assertNotIsInstance(overlap.exception, ValueError)
        self.assertEqual(overlap.exception.evidence["stripe"], 3)

        # Two same-key requests in one native group whose holds don't overlap -> WAL sync outside holds -> SystemViolation.
        two_member_hot = [
            ["stripe", 1, 3, 10, 20],
            ["stripe", 2, 3, 25, 35],
            ["member", 9, 1, 0, 0],
            ["member", 9, 2, 0, 0],
            ["foreground", 9, 26, 30, 1],
        ]
        trace_hot = WalTrace(fixture(two_member_hot), REVISION, INSTRUMENTATION)
        with self.assertRaisesRegex(SystemViolation, "WAL sync outside") as outside:
            trace_hot.burst([1, 2], set(), "hot")
        self.assertNotIsInstance(outside.exception, ValueError)
        self.assertEqual(outside.exception.evidence["group"], 9)
        self.assertEqual(outside.exception.evidence["members"], [1, 2])

        # Orphaned events remain ValueError (instrument fault).
        trace.burst([1], set(), "hot")
        with self.assertRaisesRegex(ValueError, "orphaned"):
            trace.finish()

    def test_verify_after_burst_raises_system_violation_on_replay_or_cap_failure(self):
        saved = receipt(0, 7, 4)
        with mock.patch.object(
            counter_batch_bench,
            "add",
            return_value=(200, True, {**saved[2][2], "version": 99}, 1),
        ):
            with self.assertRaisesRegex(SystemViolation, "receipt replay") as err:
                verify_after_burst(None, [saved], {"hot": (25, 7)}, 25, "hot")
            self.assertNotIsInstance(err.exception, ValueError)
            self.assertEqual(err.exception.evidence["key"], "hot")

    def test_main_distinguishes_rejected_exit_3_from_invalid_input_exit_2(self):
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "fake-membus.exe"
            binary.write_bytes(b"binary-bytes")
            argv = ["--binary", str(binary), "--state-dir", str(Path(tmp) / "state"), "--revision", REVISION]

            # SystemViolation -> verdict "rejected", exit 3, evidence attached.
            buf = StringIO()
            with (
                mock.patch.object(counter_batch_bench, "archived_instrumentation_digest", return_value=INSTRUMENTATION),
                mock.patch.object(
                    counter_batch_bench,
                    "collect",
                    side_effect=SystemViolation("overlapping stripe holds", stripe=3, holds=[[10, 20], [11, 21]]),
                ),
                redirect_stdout(buf),
            ):
                rc = counter_batch_bench.main(argv)
            self.assertEqual(rc, 3)
            out = json.loads(buf.getvalue())
            self.assertEqual(out["verdict"], "rejected")
            self.assertEqual(out["instrumentation_sha256"], INSTRUMENTATION)
            self.assertEqual(out["evidence"], {"stripe": 3, "holds": [[10, 20], [11, 21]]})

            # ValueError -> verdict "invalid_input", exit 2.
            buf2 = StringIO()
            with (
                mock.patch.object(counter_batch_bench, "archived_instrumentation_digest", return_value=INSTRUMENTATION),
                mock.patch.object(counter_batch_bench, "collect", side_effect=ValueError("orphaned commit trace")),
                redirect_stdout(buf2),
            ):
                rc2 = counter_batch_bench.main(argv)
            self.assertEqual(rc2, 2)
            out2 = json.loads(buf2.getvalue())
            self.assertEqual(out2["verdict"], "invalid_input")
            self.assertEqual(out2["instrumentation_sha256"], INSTRUMENTATION)

    def test_score_keeps_pairs_and_uses_median_of_differences(self):
        plan = [(i, "hot", w) for i in range(1, 4) for w in (25, 1)]
        rows, events = [], []
        for (pair, mode, width), ns in zip(plan, [10, 200, 400, 420, 360, 100], strict=True):
            first = len(events) // 3 + 1
            versions = list(range(first, first + 25 // width))
            for version in versions:
                events.extend(one_commit(version, version, version * 10))
            rows.append({"pair": pair, "mode": mode, "width": width, "versions": versions,
                         "replay_versions": [], "makespan_ns": ns})
        result = score(rows, fixture(events), REVISION, plan, 25, INSTRUMENTATION)
        self.assertEqual(result["median_paired_difference_ns"], {"hot": -20})
        self.assertEqual([p["difference_ns"] for p in result["pairs"]["hot"]], [-190, -20, 260])
        with self.assertRaisesRegex(ValueError, "missing scheduled burst"):
            score(rows[:-1], fixture(events), REVISION, plan, 25, INSTRUMENTATION)
        with self.assertRaisesRegex(ValueError, "incomplete pair"):
            score(rows[:-1], fixture(events[:-75]), REVISION, plan[:-1], 25, INSTRUMENTATION)

    def test_prepare_anchors_and_stripe_binding_fail_closed_on_drift(self):
        rust_files = {
            relpath: (REPO_ROOT / relpath).read_text(encoding="utf-8")
            for relpath in (
                {r[0] for r in probe_prepare.RUST_ANCHORS}
                | {s[0] for s in probe_prepare.STRIPE_LOCK_CHECKS}
                | {"Cargo.lock"}
            )
        }
        locked = probe_prepare.check_rust_files(rust_files)
        self.assertEqual(locked["name"], "librocksdb-sys")

        # Mutate lock_kv so it stops delegating to kv_stripe_index -> check fails.
        broken_stripe = dict(rust_files)
        broken_stripe["src/storage/rocksdb_kv/state.rs"] = broken_stripe["src/storage/rocksdb_kv/state.rs"].replace(
            "self.kv_stripes[self.kv_stripe_index(encoded)].lock()",
            "self.kv_stripes[0].lock()",
        )
        with self.assertRaisesRegex(ValueError, "missing or ambiguous probe anchor"):
            probe_prepare.check_rust_files(broken_stripe)

        # Mutate tx.rs commit anchor -> check fails.
        broken_tx = dict(rust_files)
        broken_tx["src/storage/rocksdb_kv/tx.rs"] = broken_tx["src/storage/rocksdb_kv/tx.rs"].replace(
            "drop(key_guard);",
            "std::mem::drop(key_guard);",
        )
        with self.assertRaisesRegex(ValueError, "missing or ambiguous probe anchor"):
            probe_prepare.check_rust_files(broken_tx)

        # Synthetic native crate check passes cleanly and fails if one FlushFileBuffers site is removed.
        crate_ok, _ = _synthetic_native_crate()
        crate_bad, _ = _synthetic_native_crate(omit_flush=True)
        for raw, should_pass in ((crate_ok, True), (crate_bad, False)):
            files = {}
            with tarfile.open(fileobj=BytesIO(raw)) as tf:
                for m in tf.getmembers():
                    if m.isfile():
                        files[m.name.split("/rocksdb/", 1)[1]] = tf.extractfile(m).read().decode("utf-8")
            if should_pass:
                probe_prepare.check_native_files(files)
            else:
                with self.assertRaisesRegex(ValueError, "missing or ambiguous probe anchor"):
                    probe_prepare.check_native_files(files)

    def test_prepare_stages_archived_instrumentation_and_refuses_prepare_drift(self):
        version = "0.17.3+10.4.2"
        crate_bytes, crate_sha = _synthetic_native_crate(version=version)
        archived_prepare_bytes = (REPO_ROOT / "examples/counter_batch_probe/prepare.py").read_bytes()
        archived_server_bytes = b"// ARCHIVED-SERVER-RS\n"
        archived_native_bytes = b"// ARCHIVED-NATIVE-H\n"
        archived_windows_bytes = b"// ARCHIVED-WINDOWS-H\n"
        lock_text = (
            '[[package]]\n'
            'name = "librocksdb-sys"\n'
            f'version = "{version}"\n'
            'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
            f'checksum = "{crate_sha}"\n'
        )
        entries = {
            relpath: (REPO_ROOT / relpath).read_bytes()
            for relpath in (
                {r[0] for r in probe_prepare.RUST_ANCHORS}
                | {s[0] for s in probe_prepare.STRIPE_LOCK_CHECKS}
            )
        }
        entries["Cargo.lock"] = lock_text.encode("utf-8")
        entries[".cargo/config.toml"] = b"[build]\n"
        entries["examples/counter_batch_probe/prepare.py"] = archived_prepare_bytes
        entries["examples/counter_batch_probe/server.rs"] = archived_server_bytes
        entries["examples/counter_batch_probe/native.h"] = archived_native_bytes
        entries["examples/counter_batch_probe/windows.h"] = archived_windows_bytes
        fake_archive = _tar_bytes(entries)
        expected_digest = probe_prepare.instrumentation_digest({
            "prepare.py": archived_prepare_bytes,
            "server.rs": archived_server_bytes,
            "native.h": archived_native_bytes,
            "windows.h": archived_windows_bytes,
        })

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            crate_path = root / "librocksdb-sys.crate"
            crate_path.write_bytes(crate_bytes)
            fake_here = root / "here"
            fake_here.mkdir()
            # Working-tree server.rs differs from archived server.rs; prepare() must copy the archived one!
            (fake_here / "prepare.py").write_bytes(archived_prepare_bytes)
            (fake_here / "server.rs").write_bytes(b"// TAMPERED-WORKING-TREE-SERVER\n")
            (fake_here / "native.h").write_bytes(b"// TAMPERED-NATIVE\n")
            (fake_here / "windows.h").write_bytes(b"// TAMPERED-WINDOWS\n")

            with mock.patch.object(
                probe_prepare.subprocess,
                "run",
                return_value=subprocess.CompletedProcess(["git"], 0, stdout=fake_archive, stderr=b""),
            ):
                staged = root / "staged"
                got_digest = probe_prepare.prepare(staged, REVISION, crate_path, repo=REPO_ROOT, here=fake_here)
                self.assertEqual(got_digest, expected_digest)
                self.assertEqual((staged / "src/storage/counter_qualification.rs").read_bytes(), archived_server_bytes)
                self.assertEqual((staged / ".rocksdb/rocksdb/membus_counter_native.h").read_bytes(), archived_native_bytes)
                self.assertEqual((staged / ".rocksdb/rocksdb/membus_counter_windows.h").read_bytes(), archived_windows_bytes)
                cfg = (staged / ".cargo/config.toml").read_text(encoding="utf-8")
                self.assertIn(f'MEMBUS_COUNTER_REVISION = "{REVISION}"', cfg)
                self.assertIn(f'MEMBUS_COUNTER_INSTRUMENTATION = "{expected_digest}"', cfg)

                # Tampered invoking prepare.py must be refused.
                (fake_here / "prepare.py").write_bytes(archived_prepare_bytes + b"\n# drift\n")
                with self.assertRaisesRegex(ValueError, "prepare.py differs"):
                    probe_prepare.prepare(root / "staged2", REVISION, crate_path, repo=REPO_ROOT, here=fake_here)


if __name__ == "__main__":
    unittest.main()
