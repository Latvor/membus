"""Offline unit tests for examples/prefix_scan_bench.py qualification invariants."""

from __future__ import annotations

from contextlib import contextmanager, redirect_stdout
import io
import pathlib
import subprocess
import sys
import types
import unittest
from unittest import mock

EXAMPLES_DIR = pathlib.Path(__file__).resolve().parent
if str(EXAMPLES_DIR) not in sys.path:
    sys.path.insert(0, str(EXAMPLES_DIR))

import prefix_scan_bench as bench  # noqa: E402


class _FakeValue:
    def __init__(self, initial: int = 0) -> None:
        self.value = initial


class _FakeWorker:
    def __init__(self, *, alive_before: bool = True, alive_after: bool = True, exitcode: int = 0) -> None:
        self._alive = [alive_before, alive_after]
        self.exitcode = exitcode
        self.joined = False

    def is_alive(self) -> bool:
        return self._alive.pop(0) if self._alive else False

    def join(self, timeout: float | None = None) -> None:
        del timeout
        self.joined = True


class _FakeStop:
    def __init__(self) -> None:
        self.stopped = False

    def set(self) -> None:
        self.stopped = True


class PrefixScanBenchTests(unittest.TestCase):
    def _run_enumeration_with_keys(self, returned_keys: list[bytes]) -> dict:
        class _FakeClient:
            def __init__(self, conn, sample, *, pressure=False) -> None:
                del conn, sample, pressure

            def scan_prefix_keys(self, ns, prefix, *, limit=4096, max_bytes=262_144, after=None):
                del ns, prefix, limit
                start = 0 if after is None else returned_keys.index(after) + 1
                if max_bytes >= 1_048_576:
                    chunk = returned_keys[start : start + 4096]
                else:
                    chunk = returned_keys[start : start + 2500]
                nxt = chunk[-1] if start + len(chunk) < len(returned_keys) else None
                return types.SimpleNamespace(records=tuple(chunk), next_cursor=nxt)

        args = types.SimpleNamespace(pairs=1)
        with mock.patch.object(bench, "put", return_value={"versions": [1]}), mock.patch.object(
            bench, "ScanClient", _FakeClient
        ):
            return bench.benchmark_enumeration(args, object())

    def test_enumeration_accepts_complete_4500_keys_and_refuses_truncated_4499_keys(self) -> None:
        full_keys = [(bench.PREFIX + f"{i:025}").encode() for i in range(4_500)]
        res = self._run_enumeration_with_keys(full_keys)
        self.assertEqual(res["p50_enumeration"]["keys"], 4_500)
        self.assertEqual(res["p50_enumeration"]["pages"], 2)

        with self.assertRaises(RuntimeError):
            self._run_enumeration_with_keys(full_keys[:-1])

    def test_python_optimized_mode_still_refuses_truncated_enumeration(self) -> None:
        probe = "\n".join([
            "import sys, types",
            "from unittest import mock",
            f"sys.path.insert(0, {str(EXAMPLES_DIR)!r})",
            "import prefix_scan_bench as bench",
            "if __debug__:",
            "    raise SystemExit(3)",
            "full = [(bench.PREFIX + f'{i:025}').encode() for i in range(4500)]",
            "short = full[:-1]",
            "class _ShortClient:",
            "    def __init__(self, conn, sample, *, pressure=False): pass",
            "    def scan_prefix_keys(self, ns, prefix, *, limit=4096, max_bytes=262144, after=None):",
            "        s = 0 if after is None else short.index(after) + 1",
            "        ch = short[s:s + (4096 if max_bytes >= 1048576 else 2500)]",
            "        nxt = ch[-1] if s + len(ch) < len(short) else None",
            "        return types.SimpleNamespace(records=tuple(ch), next_cursor=nxt)",
            "args = types.SimpleNamespace(pairs=1)",
            "p1 = mock.patch.object(bench, 'put', return_value={'versions': [1]})",
            "p2 = mock.patch.object(bench, 'ScanClient', _ShortClient)",
            "with p1, p2:",
            "    try:",
            "        bench.benchmark_enumeration(args, object())",
            "    except RuntimeError:",
            "        raise SystemExit(0)",
            "raise SystemExit(2)",
        ])
        proc = subprocess.run([sys.executable, "-O", "-c", probe], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, f"python -O failed to refuse truncated scan: {proc.stderr}")

    def _run_tail_scenario(
        self,
        *,
        warmup_pages: int,
        window_pages: int,
        warmup_writes: int,
        window_writes: int,
        scanner_exit: int = 0,
        writer_exit: int = 0,
        scanner_alive_end: bool = True,
    ) -> dict:
        expected = sorted(key for key, _ in bench.tail_fixture())
        pages = _FakeValue(warmup_pages)
        writes = _FakeValue(warmup_writes)
        scanner = _FakeWorker(alive_before=True, alive_after=scanner_alive_end, exitcode=scanner_exit)
        writer = _FakeWorker(alive_before=True, alive_after=True, exitcode=writer_exit)
        stop = _FakeStop()
        call_count = {"n": 0}

        @contextmanager
        def _fake_resident(binary, state_dir, reopen=False, *, env=None):
            del binary, state_dir, reopen, env
            yield 19999

        @contextmanager
        def _fake_connect(port, timeout=15):
            del port, timeout
            yield object()

        def _fake_tail_page(conn, sample, after):
            del conn, sample
            call_count["n"] += 1
            # Advance counters only during the measured window (iterations >= 2 -> calls >= 5).
            if call_count["n"] == 5:
                pages.value += window_pages
                writes.value += window_writes
            clocks = dict(queue_ns=10, snapshot_ns=10, storage_ns=10, encode_ns=10, service_ns=40, transport_ns=5)
            if after is None:
                return tuple(expected[:2600]), expected[2599], clocks
            return tuple(expected[2600:]), None, clocks

        args = types.SimpleNamespace(
            binary=pathlib.Path("membus"),
            state_dir=pathlib.Path("state"),
            pairs=1,
            load_threads=1,
        )
        with (
            mock.patch.object(bench, "isolated_resident", _fake_resident),
            mock.patch.object(bench, "connect", _fake_connect),
            mock.patch.object(bench, "put", return_value={"versions": [1]}),
            mock.patch.object(bench, "sleep", return_value=None),
            mock.patch.object(bench, "background_load", return_value=(stop, [scanner, writer], pages, writes)),
            mock.patch.object(bench, "tail_page", _fake_tail_page),
        ):
            return bench.benchmark_tail(args)

    def test_tail_load_witness_distinguishes_active_window_from_warmup_only_and_failed_worker(self) -> None:
        good = self._run_tail_scenario(warmup_pages=5, window_pages=12, warmup_writes=3, window_writes=7)
        self.assertTrue(good["load"]["qualified"])
        self.assertEqual(good["load"]["measured_window"], {"scan_pages": 12, "writes": 7})
        self.assertEqual(good["load"]["worker_exits"], {"scanners": [0], "writer": 0})

        # Warm-up had non-zero totals, but measured window achieved zero scanner pages -> unqualified.
        zero_window = self._run_tail_scenario(warmup_pages=20, window_pages=0, warmup_writes=10, window_writes=5)
        self.assertFalse(zero_window["load"]["qualified"])
        self.assertEqual(zero_window["load"]["measured_window"], {"scan_pages": 0, "writes": 5})

        # Non-zero worker exit -> unqualified.
        failed = self._run_tail_scenario(
            warmup_pages=5, window_pages=12, warmup_writes=3, window_writes=7, scanner_exit=1, scanner_alive_end=False
        )
        self.assertFalse(failed["load"]["qualified"])
        self.assertEqual(failed["load"]["worker_exits"], {"scanners": [1], "writer": 0})

        # CLI --check accepts qualified result and refuses unqualified result.
        argv = ["--binary", "membus", "--state-dir", "state", "--case", "tail", "--pairs", "1", "--check"]
        with mock.patch.object(sys, "argv", ["prefix_scan_bench.py", *argv]):
            with mock.patch.object(bench, "benchmark_tail", return_value=good), redirect_stdout(io.StringIO()):
                bench.main()
            with mock.patch.object(bench, "benchmark_tail", return_value=zero_window), redirect_stdout(io.StringIO()):
                with self.assertRaises(SystemExit) as ctx:
                    bench.main()
                self.assertIn("achieved mixed load", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
