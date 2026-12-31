"""End-to-end integration tests for the pure-stdlib Membus v2 Python client
against a live spawned `membus serve --http-listen 127.0.0.1:0` resident."""

from __future__ import annotations

import base64
import copy
import hashlib
import io
import json
import os
import pathlib
import queue
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from contextlib import ExitStack, closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from unittest.mock import patch

_CLIENT_DIR = str(pathlib.Path(__file__).resolve().parent)
_ADDED_SYS_PATH = _CLIENT_DIR not in sys.path
if _ADDED_SYS_PATH:
    sys.path.insert(0, _CLIENT_DIR)
try:
    from membus_handoff_retry import HandoffRetryClient
    from membus_v2_client import (
        CAS_READ_SOURCE_HEADER,
        CasBlobInventoryPage,
        CasBlobRead,
        LeaseGrant,
        LeaseInfo,
        MembusClient,
        MembusConflictError,
        MembusError,
        MembusSnapshotExpiredError,
        MembusUnavailableError,
        PrefixScanPage,
        SearchDocument,
        _parse_http_error,
    )
finally:
    if _ADDED_SYS_PATH and _CLIENT_DIR in sys.path:
        sys.path.remove(_CLIENT_DIR)


def _find_membus_binary() -> pathlib.Path:
    env_bin = os.environ.get("MEMBUS_BIN")
    if env_bin:
        p = pathlib.Path(env_bin)
        if p.is_file():
            return p
    repo_root = pathlib.Path(__file__).resolve().parents[2]
    exe = "membus.exe" if os.name == "nt" else "membus"
    for profile in ("debug", "release"):
        candidate = repo_root / "target" / profile / exe
        if candidate.is_file():
            return candidate
    raise FileNotFoundError(
        "membus binary not found; build it first with `cargo build --bin membus` "
        "or set MEMBUS_BIN"
    )


class MembusPythonCommitReceiptTest(unittest.TestCase):
    def test_search_projection_is_preserved_on_write_and_idempotent_replay(self) -> None:
        client = MembusClient("http://127.0.0.1:0")
        replies = (
            (False, "deferred", 6),
            (True, "deferred", 6),
            (True, "synced", 7),
        )
        operations = (
            lambda: client.put("orders", "a", "value", idempotency_key="write"),
            lambda: client.delete("orders", "a", idempotency_key="write"),
            lambda: client.commit_tx(mutations=[], idempotency_key="write"),
        )
        for write in operations:
            for replayed, status, watermark in replies:
                with self.subTest(replayed=replayed, status=status, write=write):
                    with patch.object(client, "_request_json", return_value={
                        "seq": 7,
                        "epoch": 1,
                        "versions": [7],
                        "search_sync": status,
                        "search_committed_seq": watermark,
                        "idempotent_replay": replayed,
                    }):
                        result = write()
                    self.assertEqual((result.seq, result.epoch, result.versions), (7, 1, (7,)))
                    self.assertEqual(result.search_sync, status)
                    self.assertEqual(result.search_committed_seq, watermark)
                    self.assertEqual(result.idempotent_replay, replayed)

    def test_legacy_commit_receipt_can_omit_projection_metadata(self) -> None:
        client = MembusClient("http://127.0.0.1:0")
        with patch.object(client, "_request_json", return_value={
            "seq": 7, "epoch": 1, "versions": [7],
        }):
            result = client.put("orders", "a", "value")
        self.assertEqual((result.seq, result.epoch, result.versions), (7, 1, (7,)))
        self.assertIsNone(result.search_sync)
        self.assertIsNone(result.search_committed_seq)
        self.assertIsNone(result.idempotent_replay)

    def test_flush_rejects_incomplete_or_invalid_receipts(self) -> None:
        client = MembusClient("http://127.0.0.1:0")
        for reply in (
            None, {"seq": 7, "epoch": 1}, {"seq": 7, "epoch": 1, "versions": []},
            {"seq": 7, "epoch": 1, "versions": [True]},
            {"seq": 7, "epoch": 1, "versions": [8]},
        ):
            with self.subTest(reply=reply), patch.object(client, "_request_json", return_value=reply):
                with self.assertRaises(MembusError) as error:
                    client.put("orders", "a", "value", ack="Flush")
                self.assertEqual(error.exception.code, "protocol")


_BUSY_BODY = b'{"error":"busy","message":"try later","detail":{"retry_after_ms":1500,"gate":"admission"}}'
_BUSY_HINTS: dict[str, dict[str, Any]] = {
    "/v2/kv/allowed/busy-hint": {
        "body": _BUSY_BODY,
        "headers": (("Retry-After", "2"), ("X-Membus-Retry-After-Ms", "1500")),
    },
    "/v2/signals/hint/stream": {
        "body": _BUSY_BODY,
        "headers": (("Retry-After", "2"), ("X-Membus-Retry-After-Ms", "1500")),
    },
    "/v2/kv/allowed/busy-10ms": {
        "body": b'{"error":"busy","message":"try later","detail":{"retry_after_ms":10}}',
        "headers": (("Retry-After", "1"), ("X-Membus-Retry-After-Ms", "10")),
    },
}


class MembusPythonErrorHintTest(unittest.TestCase):
    """MembusError carries response headers, the body detail and the server retry hint."""

    BUSY = b'{"error":"busy","message":"m","detail":{"retry_after_ms":250}}'

    def test_hint_precedence_is_ms_header_then_detail_then_retry_after(self) -> None:
        both = {"X-Membus-Retry-After-Ms": "1500", "Retry-After": "2"}
        cases = (
            (both, self.BUSY, 1500),
            ({"Retry-After": "2"}, self.BUSY, 250),
            ({"Retry-After": "2"}, b'{"error":"busy","message":"m"}', 2000),
            ({}, self.BUSY, 250),
            ({}, b'{"error":"busy","message":"m"}', None),
        )
        for headers, body, expected in cases:
            with self.subTest(headers=headers, body=body):
                err = _parse_http_error(503, body, headers=headers)
                self.assertIsInstance(err, MembusUnavailableError)
                self.assertEqual(err.retry_after_ms, expected)
                self.assertEqual(err.retry_after_s, None if expected is None else expected / 1000)

    def test_invalid_hints_are_not_hints(self) -> None:
        plain = b'{"error":"busy","message":"m"}'
        header_cases = (
            {"X-Membus-Retry-After-Ms": "-5"},
            {"X-Membus-Retry-After-Ms": "1.5"},
            {"X-Membus-Retry-After-Ms": "inf"},
            {"X-Membus-Retry-After-Ms": "nan"},
            {"Retry-After": "-1"},
            {"Retry-After": "1.5"},
            {"Retry-After": "Wed, 21 Oct 2026 07:28:00 GMT"},
        )
        for headers in header_cases:
            with self.subTest(headers=headers):
                self.assertIsNone(_parse_http_error(503, plain, headers=headers).retry_after_ms)
        for detail in ("-5", "1.5", "true", '"15"', "1e3", "null", "[1]"):
            body = b'{"error":"busy","message":"m","detail":{"retry_after_ms":%s}}' % detail.encode()
            with self.subTest(detail=detail):
                err = _parse_http_error(503, body)
                self.assertIsNone(err.retry_after_ms)
                self.assertIsNone(err.retry_after_s)
        invalid_ms = {"X-Membus-Retry-After-Ms": "soon", "Retry-After": "3"}
        self.assertEqual(_parse_http_error(503, plain, headers=invalid_ms).retry_after_ms, 3000)

    def test_headers_are_lower_cased_and_detail_is_kept(self) -> None:
        err = _parse_http_error(
            409,
            b'{"error":"conflict","message":"m","detail":{"actual":4}}',
            headers=[("X-Trace", "a"), ("x-trace", "b"), ("Content-Type", "application/json")],
        )
        self.assertIsInstance(err, MembusConflictError)
        self.assertEqual(err.headers, {"x-trace": "a, b", "content-type": "application/json"})
        self.assertEqual(err.detail, {"actual": 4})
        self.assertIsNone(err.retry_after_ms)

    def test_positional_signature_and_status_code_readers_are_unchanged(self) -> None:
        for cls in (MembusError, MembusUnavailableError, MembusConflictError, MembusSnapshotExpiredError):
            with self.subTest(cls=cls.__name__):
                err = cls(503, "busy", "try later")
                self.assertEqual((err.status, err.code, err.message), (503, "busy", "try later"))
                self.assertEqual(str(err), "[503 busy] try later")
                self.assertEqual((err.headers, err.detail), ({}, None))
                self.assertIsNone(err.retry_after_ms)
                self.assertIsNone(err.retry_after_s)
        legacy = _parse_http_error(503, b'{"error":"busy","message":"try later"}')
        self.assertEqual((legacy.status, legacy.code, legacy.message), (503, "busy", "try later"))
        self.assertEqual(legacy.headers, {})


class MembusPythonTransportTest(unittest.TestCase):
    def setUp(self) -> None:
        requests = self.requests = []

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args) -> None:
                pass

            def do_GET(self) -> None:
                requests.append(self.path)
                if self.path == "/v2/kv/allowed/redirect":
                    self.send_response(302)
                    self.send_header("Location", "/redirect-target")
                    self.end_headers()
                    return
                status, body = (200, b"x" * 4096)
                if self.path == "/v2/kv/allowed/busy":
                    status, body = (503, b'{"error":"busy","message":"try later"}')
                hint = _BUSY_HINTS.get(self.path.split("?", 1)[0])
                if hint is not None:
                    status, body = (503, hint["body"])
                self.send_response(status)
                for name, value in (hint or {}).get("headers", ()):
                    self.send_header(name, value)
                # No Content-Length. The byte ceiling must apply while reading.
                self.end_headers()
                self.wfile.write(body)

            do_POST = do_GET

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, args=(0.01,), daemon=True)
        self.thread.start()
        self.addCleanup(self.stop_server)
        self.endpoint = f"http://127.0.0.1:{self.server.server_port}"

    def stop_server(self) -> None:
        if self.thread.is_alive():
            self.server.shutdown()
            self.thread.join(timeout=3)
        self.server.server_close()

    def test_redirect_is_refused_before_another_request(self) -> None:
        client = MembusClient(self.endpoint, token="local-test-credential")
        with self.assertRaises(MembusError) as error:
            client.get("allowed", "redirect")
        self.assertEqual((error.exception.status, error.exception.code), (302, "redirect"))
        self.assertEqual(self.requests, ["/v2/kv/allowed/redirect"])

    def test_oversized_wire_response_is_rejected_before_decoding(self) -> None:
        client = MembusClient(self.endpoint, max_response_bytes=32)
        with self.assertRaises(MembusError) as error:
            client.get("allowed", "large")
        self.assertEqual(error.exception.code, "response_too_large")

    def test_prefix_scan_honors_the_wire_budget(self) -> None:
        client = MembusClient(self.endpoint, max_response_bytes=32)
        with self.assertRaises(MembusError) as error:
            client.scan_prefix("allowed", "records/")
        self.assertEqual(error.exception.code, "response_too_large")

    def test_unavailable_is_distinct_from_conflict_and_absence(self) -> None:
        client = MembusClient(self.endpoint, timeout=0.5)
        with self.assertRaises(MembusUnavailableError) as busy:
            client.get("allowed", "busy")
        self.assertEqual((busy.exception.status, busy.exception.code), (503, "busy"))
        self.stop_server()
        with self.assertRaises(MembusUnavailableError) as offline:
            client.get("allowed", "busy")
        self.assertEqual((offline.exception.status, offline.exception.code), (0, "transport"))

    def test_busy_hint_and_headers_reach_the_error_on_every_transport(self) -> None:
        def check(err: MembusError) -> None:
            self.assertIsInstance(err, MembusUnavailableError)
            self.assertEqual((err.status, err.code), (503, "busy"))
            self.assertEqual(err.retry_after_ms, 1500)
            self.assertEqual(err.retry_after_s, 1.5)
            self.assertEqual(err.headers["retry-after"], "2")
            self.assertEqual(err.headers["x-membus-retry-after-ms"], "1500")
            self.assertEqual(err.detail, {"retry_after_ms": 1500, "gate": "admission"})

        for keep_alive in (False, True):
            with self.subTest(keep_alive=keep_alive):
                client = MembusClient(self.endpoint, timeout=2.0, keep_alive=keep_alive)
                with self.assertRaises(MembusUnavailableError) as busy:
                    client.get("allowed", "busy-hint")
                client.close()
                check(busy.exception)
        with self.subTest(path="sse"):
            client = MembusClient(self.endpoint, timeout=2.0)
            with self.assertRaises(MembusUnavailableError) as busy:
                next(client.stream_signals("hint"))
            check(busy.exception)

    def test_millisecond_busy_hint_is_not_rounded_up_to_retry_after_seconds(self) -> None:
        client = MembusClient(self.endpoint, timeout=2.0)
        with self.assertRaises(MembusUnavailableError) as busy:
            client.get("allowed", "busy-10ms")
        self.assertEqual(busy.exception.headers["retry-after"], "1")
        self.assertEqual(busy.exception.retry_after_ms, 10)
        self.assertEqual(busy.exception.retry_after_s, 0.01)

    def test_busy_without_a_hint_keeps_empty_hint_fields(self) -> None:
        client = MembusClient(self.endpoint, timeout=2.0)
        with self.assertRaises(MembusUnavailableError) as busy:
            client.get("allowed", "busy")
        self.assertIsNone(busy.exception.retry_after_ms)
        self.assertIsNone(busy.exception.retry_after_s)
        self.assertIsNone(busy.exception.detail)
        self.assertIsInstance(busy.exception.headers, dict)

    def test_namespace_scope_checks_all_transaction_operands(self) -> None:
        for options in ({}, {"keep_alive": True}, {"keep_alive": False}):
            with self.subTest(options=options), MembusClient(
                self.endpoint, allowed_namespaces=("allowed",), **options
            ) as client:
                self.check_namespace_refusals(client)

    def check_namespace_refusals(self, client: MembusClient) -> None:
        mutation = {"namespace": "allowed", "key": "a", "value": "new"}
        cases = (
            lambda: client.get("outside", "a"),
            lambda: client.scan_prefix("outside", "a"),
            lambda: client.inspect_lease("outside", "lock"),
            lambda: client.commit_tx(
                guards=[{"namespace": "outside", "key": "a", "expected": "Absent"}],
                mutations=[mutation],
            ),
            lambda: client.commit_tx(
                lease_guards=[LeaseGrant("outside", "lock", "h", 1, "test", 1)],
                mutations=[mutation],
            ),
            lambda: client.commit_tx(mutations=[{**mutation, "namespace": "outside"}]),
            lambda: client.put("allowed", "a", "new",
                               search_op={"Delete": {"namespace": "outside", "doc_id": "a"}}),
            lambda: client.search("a"),
        )
        with (
            patch.object(client._opener, "open") as send,
            patch.object(client, "_pooled_connection") as connect,
        ):
            for call in cases:
                with self.subTest(call=call), self.assertRaises(MembusError) as error:
                    call()
                self.assertEqual(error.exception.code, "namespace_scope")
            send.assert_not_called()
            connect.assert_not_called()

    def test_prefix_scan_rejects_a_truncated_page_without_a_cursor(self) -> None:
        client = MembusClient(self.endpoint)
        response = {"records": [], "next_cursor": None, "truncated": True, "snapshot_seq": 7}
        with patch.object(client, "_request_json", return_value=response):
            with self.assertRaises(MembusError) as error:
                client.scan_prefix("allowed", "records/")
        self.assertEqual(error.exception.code, "protocol")

    def test_prefix_scan_rejects_a_replayed_first_page(self) -> None:
        client = MembusClient(self.endpoint)
        key = b"records/a"
        for compact in (False, True):
            with self.subTest(compact=compact):
                if compact:
                    wire_key, wire_value = base64.b64encode(key).decode(), "dg=="
                    envelope = {"projection": "records-base64/1"}
                else:
                    wire_key, wire_value = list(key), [118]
                    envelope = {}
                response = dict(
                    envelope, next_cursor=wire_key, truncated=True, snapshot_seq=7,
                    records=[{"key": wire_key, "value": wire_value,
                              "meta": {"version": 7, "flags": 0, "ts_ms": 0, "crc32": 0}}],
                )
                with patch.object(client, "_request_json", return_value=response) as send:
                    first = client.scan_prefix("allowed", "records/", compact=compact)
                    with self.assertRaises(MembusError) as error:
                        client.scan_prefix("allowed", "records/", after=first.next_cursor, compact=compact)
                self.assertEqual(error.exception.code, "protocol")
                self.assertEqual(send.call_count, 2)
                self.assertEqual(send.call_args.args[2]["after_key_b64"], base64.b64encode(key).decode())

    def test_pinned_prefix_scan_threads_the_snapshot_and_fails_closed(self) -> None:
        client = MembusClient(self.endpoint)

        def page(key: bytes, *, seq: int = 7, pin: int | None = 3, truncated: bool = True):
            body = {"projection": "keys-base64/1", "records": [{"key": base64.b64encode(key).decode()}],
                    "next_cursor": base64.b64encode(key).decode() if truncated else None,
                    "truncated": truncated, "snapshot_seq": seq}
            if pin is not None:
                body["snapshot_pin"] = pin
            return body

        replies = [page(b"records/a"), page(b"records/b"), page(b"records/c", pin=None, truncated=False)]
        with patch.object(client, "_request_json", side_effect=replies) as send:
            pages = list(client.iter_prefix_pages("allowed", "records/", keys_only=True, limit=1))
        self.assertEqual([p.records for p in pages], [(b"records/a",), (b"records/b",), (b"records/c",)])
        self.assertEqual([p.snapshot_pin for p in pages], [3, 3, None])
        requests = [call.args[2] for call in send.call_args_list]
        self.assertTrue(requests[0]["pin"])
        self.assertNotIn("snapshot_seq", requests[0])
        for request in requests[1:]:
            self.assertEqual((request["snapshot_seq"], request["snapshot_pin"]), (7, 3))
            self.assertNotIn("pin", request)

        # Without pinning arguments the request and page keep their earlier shape.
        with patch.object(client, "_request_json", return_value=page(b"records/a", pin=None)) as send:
            plain = client.scan_prefix_keys("allowed", "records/", limit=1)
        self.assertIsNone(plain.snapshot_pin)
        self.assertFalse({"pin", "snapshot_seq", "snapshot_pin", "retain_ms"} & set(send.call_args.args[2]))

        refused = (
            # A resident without pinned scans ignores the request fields.
            ({"pin": True}, page(b"records/a", pin=None)),
            # A continuation answered from another snapshot.
            ({"snapshot_seq": 7, "snapshot_pin": 3}, page(b"records/b", seq=8)),
            ({"snapshot_seq": 7, "snapshot_pin": 3}, page(b"records/b", pin=4)),
            # A pin on a final page.
            ({}, page(b"records/a", truncated=False)),
        )
        for options, reply in refused:
            with self.subTest(options=options), patch.object(client, "_request_json", return_value=reply):
                with self.assertRaises(MembusError) as error:
                    client.scan_prefix_keys("allowed", "records/", limit=1, **options)
                self.assertEqual(error.exception.code, "protocol")

        for options in ({"snapshot_seq": 7}, {"snapshot_pin": 3}, {"snapshot_seq": 7, "snapshot_pin": 0},
                        {"pin": 1}, {"retain_ms": 0, "pin": True}):
            with self.subTest(options=options), self.assertRaises(ValueError):
                client.scan_prefix("allowed", "records/", **options)

        expired = json.dumps({"error": "cut_expired", "message": "gone"}).encode()
        self.assertIsInstance(_parse_http_error(410, expired), MembusSnapshotExpiredError)
        self.assertNotIsInstance(_parse_http_error(410, b'{"error": "gap"}'), MembusSnapshotExpiredError)

    def test_same_sequence_cannot_substitute_a_different_snapshot_pin(self) -> None:
        client = MembusClient(self.endpoint)
        self.addCleanup(client.close)

        def page(key, pin, projection):
            encoded = base64.b64encode(key).decode() if projection else list(key)
            record = dict(key=encoded, value="" if projection else [],
                          meta=dict(version=1, flags=0, ts_ms=1, crc32=0))
            return dict(projection=projection, records=[record], next_cursor=encoded,
                        truncated=True, snapshot_seq=7, snapshot_pin=pin)

        for reader in (client, HandoffRetryClient(client)):
            for projection in (None, "records-base64/1", "keys-base64/1"):
                replies = [page(b"a", 3, projection), page(b"b", 4, projection)]
                with self.subTest(reader=type(reader).__name__, projection=projection), patch.object(
                    client, "_request_json", side_effect=replies
                ) as send:
                    pages = reader.iter_prefix_pages("allowed", b"", limit=1,
                                                     keys_only=projection == "keys-base64/1",
                                                     compact=projection == "records-base64/1")
                    self.assertEqual(next(pages).snapshot_pin, 3)
                    with self.assertRaises(MembusError) as error:
                        next(pages)
                    self.assertEqual(error.exception.code, "protocol")
                    self.assertEqual(send.call_count, 2)
                    self.assertEqual(send.call_args.args[2]["snapshot_pin"], 3)


class MembusPythonClientEndToEndTest(unittest.TestCase):
    proc: subprocess.Popen[str]
    temp_dir: pathlib.Path
    client: MembusClient
    _drain_threads: list[threading.Thread]

    @classmethod
    def setUpClass(cls) -> None:
        cls.temp_dir = pathlib.Path(tempfile.mkdtemp(
            prefix="membus_py_e2e_", dir=os.environ.get("EVAL_LAUNCHER_SCRATCH"),
        ))
        cls.addClassCleanup(shutil.rmtree, cls.temp_dir)
        cls._start_resident()

    @classmethod
    def _extra_serve_args(cls) -> list[str]:
        return []

    @classmethod
    def _start_resident(cls, auth_config: pathlib.Path | None = None) -> None:
        bin_path = _find_membus_binary()
        data_dir = cls.temp_dir / "data"
        ckpt_root = cls.temp_dir / "checkpoints"
        ckpt_root.mkdir(parents=True, exist_ok=True)
        cls._drain_threads = []

        auth_args = [] if auth_config is None else ["--auth-config", str(auth_config)]
        cls.proc = subprocess.Popen(
            [
                str(bin_path),
                "serve",
                "--data-dir",
                str(data_dir),
                "--http-listen",
                "127.0.0.1:0",
                "--checkpoint-root",
                str(ckpt_root),
                *cls._extra_serve_args(),
                *auth_args,
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
        )

        ready_q: queue.Queue[str | None] = queue.Queue()

        def drain_stdout() -> None:
            assert cls.proc.stdout is not None
            found = False
            for line in cls.proc.stdout:
                stripped = line.strip()
                if not found and stripped.startswith("listening http="):
                    found = True
                    ready_q.put(stripped.split("=", 1)[1].strip())
            if not found:
                ready_q.put(None)

        def drain_stderr() -> None:
            assert cls.proc.stderr is not None
            for _ in cls.proc.stderr:
                pass

        t_out = threading.Thread(target=drain_stdout, daemon=True)
        t_err = threading.Thread(target=drain_stderr, daemon=True)
        t_out.start()
        t_err.start()
        cls._drain_threads = [t_out, t_err]

        try:
            http_addr = ready_q.get(timeout=15.0)
        except queue.Empty:
            cls._stop_resident()
            raise RuntimeError("timed out waiting for membus serve HTTP startup") from None

        if http_addr is None:
            cls._stop_resident()
            raise RuntimeError("membus serve exited before reporting listening http address")

        cls.client = MembusClient(f"http://{http_addr}", timeout=10.0)

    @classmethod
    def tearDownClass(cls) -> None:
        cls._stop_resident()

    @classmethod
    def _stop_resident(cls) -> None:
        if hasattr(cls, "client"):
            cls.client.close()
        proc = getattr(cls, "proc", None)
        if proc is not None:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)
            for t in getattr(cls, "_drain_threads", []):
                t.join(timeout=2.0)
            if proc.stdout is not None:
                proc.stdout.close()
            if proc.stderr is not None:
                proc.stderr.close()
            del cls.proc

    def test_01_health_and_kv_tx_lifecycle(self) -> None:
        health = self.client.health()
        self.assertGreater(health["epoch"], 0)

        c1 = self.client.put("py_kv", "alpha", "hello-v2", ack="Flush", expected="Absent")
        self.assertGreater(c1.seq, 0)

        rec = self.client.get("py_kv", "alpha")
        self.assertIsNotNone(rec)
        assert rec is not None
        self.assertEqual(rec.value_text, "hello-v2")
        self.assertEqual(rec.meta.version, c1.seq)

        # CAS conflict check
        with self.assertRaises(MembusError) as ctx:
            self.client.put("py_kv", "alpha", "stale", expected=c1.seq + 99)
        self.assertEqual(ctx.exception.status, 409)

        # Scoped multi-key transaction
        tx_res = self.client.commit_tx(
            guards=[{"namespace": "py_kv", "key": "alpha", "expected": c1.seq}],
            mutations=[
                {"namespace": "py_kv", "key": "alpha", "value": "updated-via-tx"},
                {"namespace": "py_kv", "key": "beta", "value": b"\x01\x02\x03\x04"},
            ],
            ack="Flush",
        )
        self.assertGreater(tx_res.seq, c1.seq)
        beta = self.client.get("py_kv", "beta")
        self.assertIsNotNone(beta)
        assert beta is not None
        self.assertEqual(beta.value, b"\x01\x02\x03\x04")

        self.client.delete("py_kv", "beta")
        self.assertIsNone(self.client.get("py_kv", "beta"))

    def test_graph_owner_pin_and_alias_lookup_across_write_paths(self) -> None:
        ns, index = "owner-pin", "links"
        raw, raw_hash, canonical = "records/item", "raw-key-hash", "record-node"
        aliases = {raw: canonical, raw_hash: canonical}

        def edge(source: str, target: str) -> dict:
            return {"index_id": index, "src_id": source, "rel_label": "uses", "dst_id": target}

        self.client.put(ns, "historical", b"legacy", graph_edges=[edge(raw_hash, "legacy")])
        ack = self.client.put(
            ns, "owner", b"one", ack="Flush", expected="Absent",
            graph_edges=[edge(raw, "kept"), edge(raw_hash, "old"), edge(canonical, "kept")],
            graph_owner_pin=b"pin-one", graph_node_aliases=aliases,
        )
        result = self.client.query_neighbors(ns, index, canonical)
        self.assertEqual({(e["dst_id"], e["meta"]) for e in result["edges"]}, {
            (b"kept", b"pin-one"), (b"old", b"pin-one"),
        })
        first = self.client.query_graph_aliases(ns, index, canonical, aliases=[raw, raw_hash], limit=1)
        self.assertTrue(first["truncated"])
        edits = [{"namespace": ns, "key": "owner", "value": b"two",
                  "graph_edges": [edge(raw, "kept"), edge(raw_hash, "new")],
                  "graph_owner_pin": b"pin-two", "graph_node_aliases": aliases}]
        self.client.commit_tx(
            guards=[{"namespace": ns, "key": "owner", "expected": ack.versions[0]}],
            mutations=edits, ack="Flush",
        )
        with self.assertRaises(MembusError):
            self.client.commit_tx(
                guards=[{"namespace": ns, "key": "owner", "expected": ack.versions[0]}],
                mutations=edits, ack="Flush",
            )
        rest = self.client.query_graph_aliases(
            ns, index, canonical, aliases=[raw, raw_hash], after_cursor=first["next_cursor"],
        )
        self.assertEqual(rest["read_cut"], first["read_cut"])
        old_edges = first["edges"] + rest["edges"]
        self.assertEqual({(e["owner_key"], e["dst_id"], e["meta"]) for e in old_edges}, {
            (b"historical", b"legacy", b""), (b"owner", b"kept", b"pin-one"),
            (b"owner", b"old", b"pin-one"),
        })
        result = self.client.query_neighbors(ns, index, "new", direction="In")
        self.assertEqual([(e["src_id"], e["meta"]) for e in result["edges"]], [(b"record-node", b"pin-two")])
        self.assertEqual(self.client.query_neighbors(ns, index, "old", direction="In")["edges"], [])
        bfs = self.client.bfs_traverse(ns, index, canonical)
        self.assertEqual({e["meta"] for e in bfs["traversed_edges"]}, {b"pin-two"})
        with self.assertRaises(MembusError):
            self.client.put(ns, "owner", b"bad", graph_edges=[edge(raw, "bad")],
                            graph_node_aliases={raw: raw_hash, raw_hash: raw})
        self.assertEqual(self.client.get(ns, "owner").value, b"two")
        self.client.put(ns, "owner", b"cleared")
        self.assertEqual(self.client.query_neighbors(ns, index, canonical)["edges"], [])
        self.assertEqual(len(self.client.query_neighbors(ns, index, raw_hash)["edges"]), 1)

    def test_owner_pages_preserve_inventory_and_foreign_lease_cut(self):
        ns = "py_owner_pages"
        history = _write_owners(self.client, ns)
        expected = {key: {"version": version} for key, (version, _) in history.items()}
        for size, names in ((1, ["A", "B", "A"]), (2, ["A", "B", "A"]), (3, ["A", "B"])):
            with self.subTest(size=size):
                got = self.client.read_graph_owners(
                    ns, posting=_OWNER_POSTING, fields=_OWNER_FIELDS, limit=size, cut="fresh",
                    expected=expected, **_OWNER_BUDGET)
                self.assertIsNone(got["gap"], got)
                self.assertEqual(got["pages"], (3 + size - 1) // size)
                self.assertEqual([r["key"] for r in got["records"]], names)
                for row in got["records"]:
                    version, raw = history[row["key"]]
                    self.assertEqual((row["version"], row["value"]), (version, raw))
                    self.assertEqual(row["value_sha256"], hashlib.sha256(raw).hexdigest())
                self.assertIn("/n", got["records"][0]["fields"])
                self.assertNotIn("/absent", got["records"][0]["fields"])
                incoming = self.client.read_graph_owners(
                    ns, posting=dict(_OWNER_POSTING, direction="In", node_id="2"),
                    cut=got["cut"], fields=["/id"], **_OWNER_BUDGET)
                self.assertEqual([row["value"] for row in incoming["records"]], [history["B"][1]])
                self.assertEqual(incoming["cut"], got["cut"])
        request = self.client._request_full
        lease = None

        def with_lease(method, path, **kwargs):
            nonlocal lease
            response = request(method, path, **kwargs)
            if path == _SELECT and lease is None:
                lease = self.client.acquire_lease("py_foreign", "resource", "reader", 30000)
            return response

        try:
            with patch.object(self.client, "_request_full", with_lease):
                continued = self.client.read_graph_owners(
                    ns, posting=_OWNER_POSTING, cut="fresh", fields=["/id"], limit=1, **_OWNER_BUDGET)
            self.assertIsNone(continued["gap"], continued)
            self.assertEqual(continued["cut"], got["cut"])
            self.assertEqual(continued["pages"], 3)
            stale = self.client.read_graph_owners(
                ns, key="A", fields=["/id"], cut=got["cut"], **_OWNER_BUDGET)
            self.assertEqual(stale["gap"], "cut_mismatch")
        finally:
            if lease is not None:
                self.client.release_lease(lease)
        for option in ("max_stored_bytes", "max_proof_bytes"):
            tiny = self.client.read_graph_owners(
                ns, posting=_OWNER_POSTING, cut="fresh", fields=["/id"],
                **_OWNER_BUDGET, **{option: 1})
            self.assertEqual(tiny["gap"], "byte_limit", tiny)

    def test_owner_compact_point_parity_and_budgets(self):
        ns, key = "py_owner_compact", "owners/A"
        raw = '{"a/b": {"~":1}, "n":null, "name":"caf\u00e9"}\n'.encode()
        version = self.client.put(ns, key, raw, ack="Flush").versions[0]
        guard = f"/v2/kv/{ns}/owners%2FA?version={version}"
        expected = {"/a~1b/~0": 1, "/a~1b": {"~": 1}, "/n": None}
        fields = [*expected, "/absent"]
        digest = hashlib.sha256(raw).hexdigest()
        stored = len(key.encode()) + len(raw)
        for pooled in (False, True):
            with MembusClient(self.client.base_url, keep_alive=pooled) as client:
                legacy = client._request_json("GET", guard)
                projected = client._request_json("GET", guard + "&projection=records-base64%2F1")
                self.assertEqual(legacy["key"], list(key.encode()))
                self.assertEqual(legacy["value"], list(raw))
                self.assertEqual(projected, dict(projection="records-base64/1", meta=legacy["meta"],
                                                 key=base64.b64encode(key.encode()).decode(),
                                                 value=base64.b64encode(raw).decode()))
                args = dict(key=key, fields=fields, cut="fresh", max_reads=3, max_pages=1,
                            expected={key: dict(version=version, value_sha256=digest)})
                request = client._request_full
                calls = []

                def capture(method, path, **kwargs):
                    calls.append(path)
                    response = request(method, path, **kwargs)
                    bodies.append(response[1])
                    return response

                for compact in (False, True):
                    calls.clear()
                    bodies = []
                    with patch.object(client, "_request_full", capture):
                        got = client.read_graph_owners(ns, compact=compact, max_bytes=65536, **args)
                    self.assertIsNone(got["gap"], got)
                    self.assertEqual(calls, [_CAPS, _SELECT, guard + ("&projection=records-base64%2F1" if compact else "")])
                    self.assertEqual(got["records"], [dict(key=key, version=version, value=raw,
                                                           value_sha256=digest, fields=expected)])
                    total = sum(map(len, bodies))
                    self.assertEqual(got["response_bytes"], total)
                    args["cut"] = got["cut"]
                    row = json.loads(bodies[1])["records"][0]
                    witness = json.dumps(row, separators=(",", ":")).encode()
                    self.assertIn(witness, bodies[1])
                    exact = dict(args, compact=compact, max_bytes=total, max_proof_bytes=len(witness),
                                 max_stored_bytes=stored)
                    self.assertEqual(client.read_graph_owners(ns, **exact), got)
                    for bound in ("max_bytes", "max_proof_bytes", "max_stored_bytes"):
                        calls.clear()
                        with patch.object(client, "_request_full", capture):
                            short = client.read_graph_owners(ns, **{**exact, bound: exact[bound] - 1})
                        self.assertEqual((short["gap"], short["records"]), ("byte_limit", []))
                        self.assertNotIn("cut", short)
                        if bound != "max_bytes":
                            self.assertEqual(calls, [_CAPS, _SELECT])

    def test_owner_compact_posting_repagination(self):
        ns = "py_owner_pagination"
        history = _write_owners(self.client, ns)
        expected = {k: {"version": v} for k, (v, _) in history.items()}
        sizes = [len(json.dumps(dict(key_b64=base64.b64encode(k.encode()).decode(), version=v,
                                     value_sha256=hashlib.sha256(raw).hexdigest(), fields={"/id": k}),
                                separators=(",", ":")).encode()) for k, (v, raw) in history.items()]
        for pooled in (False, True):
            with MembusClient(self.client.base_url, keep_alive=pooled) as client:
                for compact in (False, True):
                    for cap, order in ((sum(sizes), "AB"), (max(sizes), "ABA")):
                        args = dict(_OWNER_BUDGET, posting=_OWNER_POSTING, fields=["/id"], compact=compact,
                                    expected=expected, max_proof_bytes=cap, cut="fresh")
                        got = client.read_graph_owners(ns, **args)
                        self.assertIsNone(got["gap"], got)
                        self.assertEqual([r["key"] for r in got["records"]], list(order))
                        self.assertEqual([r["value"] for r in got["records"]], [history[k][1] for k in order])
                        self.assertEqual(got["reads"], got["pages"] + 3)
                        args.update(cut=got["cut"], max_bytes=got["response_bytes"])
                        self.assertEqual(client.read_graph_owners(ns, **args), got)
                        args["max_bytes"] -= 1
                        short = client.read_graph_owners(ns, **args)
                        self.assertEqual((short["gap"], short["records"]), ("byte_limit", []))
                        self.assertNotIn("cut", short)

    def test_owner_proof_boundaries_against_resident_wire(self):
        ns, key = "py_owner_numbers", "owners/A"
        request = self.client._request_full
        calls = []

        def capture(method, path, **kwargs):
            try:
                status, raw, headers = request(method, path, **kwargs)
            except MembusError as err:
                calls.append((path, err.status, err.detail))
                raise
            calls.append((path, status, raw))
            return status, raw, headers

        for token in (b"1e-6", b"0.00001", b"0.125"):
            raw = b'{"n":' + token + b"}"
            version = self.client.put(ns, key, raw, ack="Flush").versions[0]
            witness = _numeric_witness(key, version, raw, token)
            size = len(witness)
            guard = f"/v2/kv/{ns}/owners%2FA?version={version}"
            cut = "fresh"
            for cap in (size, size - 1, size + 1):
                with self.subTest(token=token, cap=cap), patch.object(self.client, "_request_full", capture):
                    calls.clear()
                    got = self.client.read_graph_owners(
                        ns, key=key, fields=["/n"], cut=cut, max_proof_bytes=cap, **_OWNER_BUDGET)
                    if cap < size:
                        self.assertEqual((got["gap"], got["records"]), ("byte_limit", []))
                        self.assertNotIn("cut", got)
                        self.assertEqual([(p, s) for p, s, _ in calls], [(_CAPS, 200), (_SELECT, 422)])
                        self.assertEqual(calls[1][2], dict(budget="max_proof_bytes",
                                                          required_bytes=size, max_bytes=cap))
                        continue
                    self.assertIsNone(got["gap"], got)
                    self.assertEqual([(p, s) for p, s, _ in calls], [(_CAPS, 200), (_SELECT, 200), (guard, 200)])
                    self.assertIn(b'"records":[' + witness + b']', calls[1][2])
                    self.assertEqual(got["response_bytes"], sum(len(body) for _, _, body in calls))
                    self.assertEqual(got["cut"].wire(), json.loads(calls[1][2])["cut"])
                    self.assertEqual(bytes(json.loads(calls[2][2])["value"]), raw)
                    self.assertEqual((got["records"][0]["value"], got["records"][0]["version"]), (raw, version))
                    if cut != "fresh":
                        self.assertEqual(got["cut"], cut)
                    cut = got["cut"]

    def test_owner_changes_between_pages_hops_and_guarded_get(self):
        client = self.client
        for phase in ("between_pages", "before_get", "between_hops"):
            with self.subTest(phase=phase):
                ns = "py_owner_" + phase
                old = _write_owners(client, ns)
                request = client._request_full
                calls = []
                new = {}

                def read(name, cut):
                    return client.read_graph_owners(ns, key=name, cut=cut, fields=["/id"], **_OWNER_BUDGET)

                def interleave(method, path, **kwargs):
                    calls.append(path)
                    if phase == "before_get" and path.startswith("/v2/kv/") and not new:
                        new.update(_write_owners(client, ns, changed=True))
                    if phase == "between_pages" and path == _SELECT and calls.count(_SELECT) == 2:
                        new.update(_write_owners(client, ns, changed=True))
                    return request(method, path, **kwargs)

                if phase == "between_hops":
                    first = read("A", "fresh")
                    second = read("B", first["cut"])
                    self.assertEqual([first["records"][0]["value"], second["records"][0]["value"]],
                                     [old["A"][1], old["B"][1]])
                    new = _write_owners(client, ns, changed=True)
                    failed = read("B", first["cut"])
                else:
                    with patch.object(client, "_request_full", interleave):
                        failed = client.read_graph_owners(
                            ns, posting=_OWNER_POSTING, limit=1, cut="fresh",
                            fields=["/id"], **_OWNER_BUDGET)
                    self.assertEqual(calls.count(_SELECT), 2 if phase == "between_pages" else 1)
                self.assertEqual(failed["records"], [])
                self.assertEqual(failed["gap"], "stale_head" if phase == "before_get" else "cut_mismatch")
                self.assertEqual(set(new), {"A", "B"})
                self.assertTrue(all(old[k][0] != new[k][0] for k in new))
                fresh = read("A", "fresh")
                next_hop = read("B", fresh["cut"])
                self.assertEqual([(x["records"][0]["version"], x["records"][0]["value"])
                                  for x in (fresh, next_hop)], [new["A"], new["B"]])

    def test_owner_deleted_or_recreated_after_selection(self):
        ns, key = "py_owner_delete", "owners/A"
        client = self.client
        request = client._request_full
        for recreate in (False, True):
            original = client.put(ns, key, _OWNER_A, ack="Flush").versions[0]

            def replace(method, path, **kwargs):
                if path.startswith("/v2/kv/") and method == "GET":
                    client.delete(ns, key, expected=original, ack="Flush")
                    if recreate:
                        client.put(ns, key, _OWNER_A, ack="Flush")
                return request(method, path, **kwargs)

            with patch.object(client, "_request_full", replace):
                result = client.read_graph_owners(
                    ns, key=key, fields=_OWNER_FIELDS, cut="fresh", **_OWNER_BUDGET)
            self.assertEqual(result["gap"], "stale_head" if recreate else "missing_source")
            self.assertEqual(result["records"], [])

    def test_owner_resident_authorization_and_json_pointer_escapes(self):
        ns = "py_owner_acl"
        auth = self.temp_dir / "owner-auth.json"
        auth.write_text(json.dumps({"mode": "Enforced", "tokens": [
            {"token": "test-owner", "principal": {"id": "owner", "grants": [
                {"namespace_pattern": ns, "key_prefix": list(b"public/"), "permissions": ["Read", "Write"]}
            ]}}
        ]}), encoding="utf-8")
        type(self)._stop_resident()
        try:
            type(self)._start_resident(auth)
            with MembusClient(self.client.base_url, token="test-owner", keep_alive=True) as client:
                args = dict(_OWNER_BUDGET, fields=["/a~1b/~0/0", "/a~1b/~0/00"], cut="fresh")
                denied = client.read_graph_owners(ns, key="private/key", **args)
                self.assertEqual(denied["gap"], "scope_restricted")
                self.assertEqual(denied["records"], [])
                missing = client.read_graph_owners(ns, key="public/missing", **args)
                self.assertEqual(missing["gap"], "missing_source")
                key = "public/space ?#%/\u03b1"
                raw = b'{"a/b":{"~":[null]}}'
                client.put(ns, key, raw, ack="Flush")
                allowed = client.read_graph_owners(ns, key=key, **args)
                self.assertIsNone(allowed["gap"], allowed)
                self.assertEqual(allowed["records"][0]["value"], raw)
                self.assertEqual(allowed["records"][0]["fields"], {"/a~1b/~0/0": None})
        finally:
            type(self)._stop_resident()
            type(self)._start_resident()

    def test_graph_locator_refusal_and_both_direction_completeness(self) -> None:
        ns, index = "py_graph_completeness", "deps"
        self.client.put(
            ns,
            "seed",
            b"ok",
            graph_edges=[
                {"index_id": index, "src_id": "hub", "rel_label": "calls", "dst_id": "out_1"},
                {"index_id": index, "src_id": "hub", "rel_label": "calls", "dst_id": "out_2"},
                {"index_id": index, "src_id": "in_1", "rel_label": "uses", "dst_id": "hub"},
                {"index_id": index, "src_id": "in_2", "rel_label": "uses", "dst_id": "hub"},
                {"index_id": index, "src_id": b"graph:ns:raw", "rel_label": "uses", "dst_id": "dst"},
            ],
        )
        with self.assertRaises(MembusError) as ctx:
            self.client.query_neighbors(ns, index, "graph:ns:raw", direction="Both")
        self.assertEqual(ctx.exception.status, 400)
        self.assertEqual(ctx.exception.code, "invalid_argument")

        raw_res = self.client.query_neighbors(ns, index, b"graph:ns:raw", direction="Out")
        self.assertEqual(len(raw_res["edges"]), 1)
        self.assertEqual(raw_res["completed_directions"], ["Out"])
        self.assertEqual(raw_res["incomplete_directions"], [])

        p1 = self.client.query_neighbors(ns, index, "hub", direction="Both", limit=1)
        self.assertTrue(p1["truncated"])
        self.assertEqual(p1["direction"], "Both")
        self.assertEqual(p1["completed_directions"], [])
        self.assertEqual(p1["incomplete_directions"], ["Out", "In"])
        self.assertIsNotNone(p1["next_cursor"])
        self.assertIsNotNone(p1["next_cursor_b64"])

        p2 = self.client.query_neighbors(
            ns, index, "hub", direction="Both", after_cursor=p1["next_cursor"], limit=2
        )
        self.assertTrue(p2["truncated"])
        self.assertEqual(p2["completed_directions"], ["Out"])
        self.assertEqual(p2["incomplete_directions"], ["In"])

        p3 = self.client.query_neighbors(
            ns, index, "hub", direction="Both", after_cursor=p2["next_cursor"], limit=10
        )
        self.assertFalse(p3["truncated"])
        self.assertEqual(p3["completed_directions"], ["Out", "In"])
        self.assertEqual(p3["incomplete_directions"], [])
        self.assertIsNone(p3["next_cursor"])
        self.assertIsNone(p3["next_cursor_b64"])
        all_edges = p1["edges"] + p2["edges"] + p3["edges"]
        self.assertEqual(len(all_edges), 4)

    def test_02_ordered_queue_and_graph_bfs(self) -> None:
        self.client.put(
            "py_work",
            "task/1",
            "payload-1",
            ordered_indexes=[
                {"index_id": "priority", "sort_key": "0010", "summary": "high"},
            ],
            graph_edges=[
                {
                    "index_id": "deps",
                    "src_id": "nA",
                    "rel_label": "calls",
                    "dst_id": "nB",
                    "meta": "w=1",
                }
            ],
        )
        self.client.put(
            "py_work",
            "task/2",
            "payload-2",
            ordered_indexes=[
                {"index_id": "priority", "sort_key": "0005", "summary": "urgent"},
            ],
            graph_edges=[
                {
                    "index_id": "deps",
                    "src_id": "nB",
                    "rel_label": "calls",
                    "dst_id": "nC",
                    "meta": "w=2",
                }
            ],
        )

        page = self.client.query_ordered_index("py_work", "priority", limit=10)
        self.assertEqual(
            [e["primary_key"] for e in page["entries"]],
            [b"task/2", b"task/1"],
        )

        bfs = self.client.bfs_traverse(
            "py_work",
            "deps",
            "nA",
            direction="Out",
            rel_filter="calls",
            max_hops=3,
            max_nodes=10,
        )
        self.assertEqual(bfs["visited_nodes"], [b"nA", b"nB", b"nC"])
        self.assertEqual(len(bfs["traversed_edges"]), 2)

    def test_03_leases_split_grant_and_info(self) -> None:
        grant = self.client.acquire_lease("py_locks", "leader", "worker-a", 30_000)
        self.assertIsInstance(grant, LeaseGrant)
        self.assertTrue(len(grant.token) >= 32)
        self.assertTrue(self.client.validate_lease(grant))

        # Inspect returns LeaseInfo WITHOUT secret token.
        info = self.client.inspect_lease("py_locks", "leader")
        self.assertIsInstance(info, LeaseInfo)
        assert info is not None
        self.assertEqual(info.holder, "worker-a")
        self.assertEqual(info.generation, grant.generation)
        self.assertFalse(hasattr(info, "token"))

        renewed = self.client.renew_lease(grant, 60_000)
        self.assertEqual(renewed.generation, grant.generation)
        self.assertGreaterEqual(renewed.expires_at_ms, grant.expires_at_ms)

        self.assertTrue(self.client.release_lease(renewed))
        self.assertIsNone(self.client.inspect_lease("py_locks", "leader"))

    def test_04_search_bm25_and_literal_substring(self) -> None:
        self.client.index_search_document(
            namespace="py_docs",
            doc_id="d1",
            kind="note",
            title="Zenoh Replication Mesh",
            tags=["mesh", "rocksdb"],
            body="Exact token AlphaBeta_9942 appears inside body.",
            visibility="Public",
        )
        bm25 = self.client.search("Zenoh Replication", mode="Bm25", namespace="py_docs")
        self.assertGreaterEqual(len(bm25["hits"]), 1)
        self.assertEqual(bm25["hits"][0]["doc_id"], "d1")

        lit = self.client.search(
            "AlphaBeta_9942",
            mode="LiteralSubstring",
            namespace="py_docs",
        )
        self.assertEqual([h["doc_id"] for h in lit["hits"]], ["d1"])

    def test_05_live_sse_signal_stream(self) -> None:
        received: queue.Queue[object] = queue.Queue()
        subscribed_evt = threading.Event()

        def reader() -> None:
            try:
                for msg in self.client.stream_signals(
                    "py_sig",
                    mode="each",
                    since_seq=self.client.health()["latest_seq"],
                    timeout=8.0,
                ):
                    if msg.event == "subscribed":
                        subscribed_evt.set()
                    elif msg.event == "signal":
                        received.put(MembusClient.parse_signal_event(msg.data))
                        break
            except Exception as exc:
                received.put(exc)

        thread = threading.Thread(target=reader, daemon=True)
        thread.start()
        self.assertTrue(subscribed_evt.wait(timeout=5.0), "SSE subscribed event timed out")

        commit = self.client.put("py_sig", "evt/1", "wake-now")
        item = received.get(timeout=5.0)
        if isinstance(item, Exception):
            raise item
        self.assertEqual(item.namespace, "py_sig")
        self.assertEqual(item.key, b"evt/1")
        self.assertEqual(item.seq, commit.seq)
        self.assertEqual(item.value_hint, b"wake-now")
        thread.join(timeout=3.0)

    def test_06_url_special_keys_cas_blobs_and_sse_spec(self) -> None:
        # Strict path-segment encoding: /, .., ?, #, %, spaces, and UTF-8.
        special_keys = [
            "dir/sub/key with spaces",
            "weird?query=1#frag%25pct",
            "a/../b/caf\u00e9-\u65e5\u672c\u8a9e",
        ]
        for idx, key in enumerate(special_keys):
            val = f"val-{idx}-{key}"
            self.client.put("py_special", key, val, ack="Flush")
            rec = self.client.get("py_special", key)
            self.assertIsNotNone(rec, f"missing special key {key!r}")
            assert rec is not None
            self.assertEqual(rec.key_text, key)
            self.assertEqual(rec.value_text, val)
            self.client.delete("py_special", key)
            self.assertIsNone(self.client.get("py_special", key))

        # CAS blobs roundtrip + percent-encoded invalid digest rejection (no path traversal).
        blob_bytes = b"\x00\xffmembus-cas-blob-payload"
        sha_hex = self.client.put_cas_blob("py_blobs", blob_bytes, ack="flush")
        self.assertEqual(len(sha_hex), 64)
        self.assertEqual(self.client.get_cas_blob("py_blobs", sha_hex), blob_bytes)
        with self.assertRaises(MembusError) as bad_blob:
            self.client.get_cas_blob("py_blobs", "../health")
        self.assertEqual(bad_blob.exception.status, 400)

        # Non-200 SSE response parses structured JSON {"error", "message"} cleanly.
        with self.assertRaises(MembusError) as sse_err:
            next(self.client.stream_signals("py_sig", mode="invalid_mode"))
        self.assertEqual(sse_err.exception.status, 400)
        self.assertEqual(sse_err.exception.code, "invalid_argument")

        # WHATWG SSE data: strips at most ONE leading U+0020 space (preserving indentation).
        raw_sse = io.BytesIO(
            b"event: custom\n"
            b"id: 42\n"
            b"data:   indented line\n"
            b"data:no-space\n"
            b"\n"
        )
        msgs = list(MembusClient._parse_sse_lines(raw_sse))
        self.assertEqual(len(msgs), 1)
        self.assertEqual(msgs[0].event, "custom")
        self.assertEqual(msgs[0].event_id, "42")
        self.assertEqual(msgs[0].data["raw"], "  indented line\nno-space")

    def test_07_catalog_blob_head_search_revoke_and_ab_primitives(self) -> None:
        import base64
        import hashlib

        # 1. HEAD /v2/blobs/{ns}/{sha256}
        blob = b"head-probe-blob-bytes"
        sha_hex = self.client.put_cas_blob("py_blobs_head", blob, ack="flush")
        self.assertTrue(self.client.has_cas_blob("py_blobs_head", sha_hex))
        self.assertFalse(self.client.has_cas_blob("py_blobs_head", "0" * 64))
        with self.assertRaises(MembusError) as bad_head:
            self.client.has_cas_blob("py_blobs_head", "not-hex")
        self.assertEqual(bad_head.exception.status, 400)

        # 2. Collection catalog & expand-contract lifecycle
        s1 = b'{"version":1}'
        s2 = b'{"version":2}'
        s1_sha = list(hashlib.sha256(s1).digest())
        s2_sha = list(hashlib.sha256(s2).digest())
        reg = self.client.register_collection(
            {
                "namespace": "py_cat",
                "store_profile": "Kv",
                "schema_version": 1,
                "schema_sha256": s1_sha,
                "schema_bytes": base64.b64encode(s1).decode("ascii"),
                "declared_indexes": [],
                "retention_policy": {
                    "max_age_secs": None,
                    "max_entries": None,
                },
                "migration_state": "Active",
            }
        )
        self.assertEqual(reg["namespace"], "py_cat")
        self.assertEqual(reg["schema_version"], 1)
        self.assertIsNotNone(self.client.get_collection("py_cat"))
        self.assertIsNone(self.client.get_collection("py_cat_missing"))
        self.assertTrue(any(c["namespace"] == "py_cat" for c in self.client.list_collections()))
        v1 = self.client.get_collection_version("py_cat", 1)
        self.assertIsNotNone(v1)
        self.assertIsNone(self.client.get_collection_version("py_cat", 99))

        begun = self.client.begin_migration(
            "py_cat",
            expected_version=1,
            target_version=2,
            target_sha256=s2_sha,
            target_schema_bytes=s2,
        )
        self.assertEqual(begun["compatibility_mode"], "ExpandDual")
        adv = self.client.advance_migration("py_cat", target_version=2, verified_through=10)
        self.assertEqual(adv["migration_state"]["Migrating"]["verified_through"], 10)
        rev = self.client.enter_reverse_shadow("py_cat", target_version=2, verified_through=10)
        self.assertEqual(rev["compatibility_mode"], "ReverseShadow")
        rolled = self.client.rollback_migration("py_cat", rollback_version=1)
        self.assertEqual(rolled["schema_version"], 1)
        self.client.begin_migration(
            "py_cat",
            expected_version=1,
            target_version=2,
            target_sha256=s2_sha,
            target_schema_bytes=s2,
        )
        self.client.enter_reverse_shadow("py_cat", target_version=2, verified_through=12)
        contracted = self.client.contract_migration("py_cat", expected_version=2)
        self.assertEqual(contracted["compatibility_mode"], "Strict")
        self.assertEqual(contracted["schema_version"], 2)

        # 3. POST /v2/search/revoke-prefix
        self.client.index_search_document(
            namespace="py_rev",
            doc_id="drop/1",
            kind="note",
            title="Revocable Entry",
            body="RevokeToken_7711",
        )
        self.client.index_search_document(
            namespace="py_rev",
            doc_id="keep/1",
            kind="note",
            title="Kept Entry",
            body="RevokeToken_7711",
        )
        self.client.revoke_search_prefix("py_rev", "drop/", ack="Flush")
        hits = self.client.search(
            "RevokeToken_7711",
            mode="LiteralSubstring",
            namespace="py_rev",
        )["hits"]
        self.assertEqual([h["doc_id"] for h in hits], ["keep/1"])

        # 4. Idempotent PUT + Parity Digest + Slot Role Transition + Replicated Apply
        h = self.client.health()
        cur_epoch = int(h["role_epoch"])
        search_op = {"Delete": {"namespace": "py_ab", "doc_id": "item/1"}}
        c_a = self.client.put(
            "py_ab",
            "item/1",
            "v1",
            ack="Flush",
            idempotency_key="py-idem-1",
            role_epoch=cur_epoch,
            search_op=search_op,
        )
        c_b = self.client.put(
            "py_ab",
            "item/1",
            "v1",
            ack="Flush",
            idempotency_key="py-idem-1",
            role_epoch=cur_epoch,
            search_op=search_op,
        )
        self.assertEqual(c_a.seq, c_b.seq)
        self.assertIs(c_a.idempotent_replay, False)
        self.assertIs(c_b.idempotent_replay, True)
        self.assertEqual(c_a.search_sync, "synced")
        self.assertEqual(c_b.search_sync, "synced")
        self.assertIsNotNone(c_a.search_committed_seq)
        self.assertIsNotNone(c_b.search_committed_seq)

        dig_full = self.client.namespace_digest("py_ab", mode="full", prefix="item/")
        dig_keys = self.client.namespace_digest("py_ab", mode="keys_only", prefix="item/")
        self.assertEqual(dig_full["entry_count"], 1)
        self.assertEqual(dig_keys["entry_count"], 1)
        self.assertNotEqual(dig_full["xor_digest_hex"], dig_keys["xor_digest_hex"])

        shadow_state = self.client.transition_slot_role(
            expected_role="active",
            expected_role_epoch=cur_epoch,
            new_role="shadow",
        )
        self.assertEqual(shadow_state["role"], "shadow")
        shadow_epoch = int(shadow_state["role_epoch"])
        try:
            repl = self.client.apply_replicated_delta(
                {
                    "namespace": "py_ab",
                    "key": list(b"item/2"),
                    "op": {"Put": {"value": list(b"from-peer")}},
                    "stamp": {
                        "timestamp_ms": 1_700_000_000_001,
                        "origin_node_id": "remote-peer-slot",
                        "origin_seq": 1,
                        "value_sha256": list(hashlib.sha256(b"from-peer").digest()),
                    },
                    "indexes": None,
                    "search_op": None,
                },
                ack="Flush",
                route_origin="remote-peer-slot",
                role_epoch=shadow_epoch,
            )
            self.assertTrue(repl["applied"])
            self.assertFalse(repl["echo_rejected"])
            rec = self.client.get("py_ab", "item/2")
            self.assertIsNotNone(rec)
            assert rec is not None
            self.assertEqual(rec.value_text, "from-peer")
        finally:
            self.client.transition_slot_role(
                expected_role="shadow",
                expected_role_epoch=shadow_epoch,
                new_role="active",
            )

    def test_08_direct_spec_from_file_location_without_sys_path(self) -> None:
        """Loading membus_v2_client.py directly via spec_from_file_location works with clients/python off sys.path."""
        import importlib.util

        client_file = pathlib.Path(__file__).resolve().parent / "membus_v2_client.py"
        client_dir = str(client_file.parent)
        saved_path = list(sys.path)
        saved_mods = {
            k: sys.modules.pop(k)
            for k in list(sys.modules)
            if k in ("membus_v2_client", "membus_control", "membus_protocol")
            or k.startswith("_membus_v2_sibling_")
        }
        try:
            sys.path[:] = [p for p in sys.path if os.path.abspath(p or ".") != os.path.abspath(client_dir)]
            spec = importlib.util.spec_from_file_location("standalone_membus_client", client_file)
            assert spec is not None and spec.loader is not None
            mod = importlib.util.module_from_spec(spec)
            # dataclasses resolves string annotations through sys.modules[cls.__module__].
            sys.modules[spec.name] = mod
            spec.loader.exec_module(mod)
            # Confirm sys.path was NOT mutated.
            self.assertNotIn(client_dir, sys.path)
            standalone_client = mod.MembusClient(self.client.base_url)
            self.addCleanup(standalone_client.close)
            health = standalone_client.health()
            self.assertGreaterEqual(int(health["epoch"]), 1)
            # Verify shared MembusError class identity across client and control mixin.
            with self.assertRaises(mod.MembusError) as ctx:
                standalone_client.release_lease(
                    mod.LeaseGrant("ns_missing", "res_missing", "h", 1, "tok", 0)
                )
            self.assertEqual(ctx.exception.status, 404)
            self.assertEqual(ctx.exception.code, "not_found")
        finally:
            sys.path[:] = saved_path
            for k in list(sys.modules):
                if k.startswith("_membus_v2_sibling_") or k == "standalone_membus_client":
                    sys.modules.pop(k, None)
            sys.modules.update(saved_mods)

    def test_09_bounded_reads_and_cross_namespace_version_guards(self) -> None:
        domain, policy = "py_parity_data", "py_parity_policy"
        writer = MembusClient(
            self.client.base_url, allowed_namespaces=(domain, policy), max_response_bytes=4096
        )
        self.addCleanup(writer.close)
        reader = MembusClient(self.client.base_url)
        self.addCleanup(reader.close)
        self.assertIsNone(reader.get(domain, "target"))
        current = writer.put(policy, "permit", b"yes", expected="Absent", ack="Flush")
        with self.assertRaises(MembusConflictError):
            writer.put(policy, "permit", b"no", expected="Absent")

        mutation = {"namespace": domain, "key": "target", "value": b"\x00\xffdata"}
        guard = {"namespace": policy, "key": "permit", "expected": current.versions[0]}
        result = writer.commit_tx(guards=[guard], mutations=[mutation], ack="Flush")
        value = reader.get(domain, "target", max_value_bytes=6)
        assert value is not None
        self.assertEqual((value.value, value.meta.version), (mutation["value"], result.versions[0]))
        self.assertEqual(reader.get(policy, "permit").meta.version, current.versions[0])
        with self.assertRaises(MembusError) as capped:
            reader.get(domain, "target", max_value_bytes=5)
        self.assertEqual(capped.exception.code, "response_too_large")

        writer.put(policy, "permit", "revised", expected=current.versions[0], ack="Flush")
        with self.assertRaises(MembusConflictError):
            writer.commit_tx(
                guards=[guard],
                mutations=[{**mutation, "value": b"wrong"}, {**mutation, "key": "side-effect"}],
                ack="Flush",
            )
        self.assertEqual(reader.get(domain, "target"), value)
        self.assertIsNone(reader.get(domain, "side-effect"))

    def test_10_native_lease_guard_refuses_the_superseded_generation(self) -> None:
        namespace, locks = "py_parity_data", "py_parity_locks"
        writer = MembusClient(self.client.base_url, allowed_namespaces=(namespace, locks))
        self.addCleanup(writer.close)
        self.assertIsNone(writer.inspect_lease(locks, "owner/leader"))
        first = writer.acquire_lease(locks, "owner/leader", "worker-a", 30_000)
        current = first
        try:
            self.assertNotIn(first.token, repr(first))
            with self.assertRaises(MembusConflictError):
                writer.acquire_lease(locks, "owner/leader", "worker-b", 30_000)
            info = self.client.inspect_lease(locks, "owner/leader")
            assert info is not None
            self.assertEqual(info.generation, first.generation)
            self.assertFalse(hasattr(info, "token"))
            write = {"namespace": namespace, "key": "fenced", "value": "committed"}
            result = writer.commit_tx(lease_guards=[first], mutations=[write], ack="Flush")
            original = self.client.get(namespace, "fenced")
            self.assertEqual(original.meta.version, result.versions[0])
            self.assertTrue(writer.release_lease(first))
            current = writer.acquire_lease(locks, "owner/leader", "worker-b", 30_000)
            self.assertGreater(current.generation, first.generation)
            with self.assertRaises(MembusConflictError):
                writer.commit_tx(
                    lease_guards=[first], mutations=[{**write, "value": "stale"}], ack="Flush"
                )
            self.assertEqual(self.client.get(namespace, "fenced"), original)
        finally:
            if writer.validate_lease(current):
                self.assertTrue(writer.release_lease(current))

    def test_11_search_visibility_and_tombstones_follow_the_kv_commit(self) -> None:
        namespace = "py_parity_search"
        writer = MembusClient(self.client.base_url, allowed_namespaces=(namespace,))
        self.addCleanup(writer.close)
        term = "ParityBodyUnique"
        doc = SearchDocument("note", "ParityTitleUnique", body=term)

        def hits(query: str) -> list[str]:
            result = self.client.search(query, mode="LiteralSubstring", namespace=namespace)
            return [hit["doc_id"] for hit in result["hits"]]

        first = writer.put(namespace, "record", b"a", search_document=doc, ack="Flush")
        self.assertEqual(first.search_sync, "synced")
        self.assertEqual(hits(term), ["record"])
        metadata = writer.put(
            namespace, "record", b"b", expected=first.versions[0], ack="Flush",
            search_document=SearchDocument("note", doc.title, term, visibility="MetadataOnly"),
        )
        self.assertEqual(metadata.search_sync, "synced")
        self.assertEqual(hits(term), [])
        self.assertEqual(hits(doc.title), ["record"])
        sealed = writer.commit_tx(
            guards=[{"namespace": namespace, "key": "record", "expected": metadata.versions[0]}],
            mutations=[{
                "namespace": namespace, "key": "record", "value": b"c",
                "search_document": SearchDocument("note", doc.title, term, visibility="Sealed"),
            }],
            ack="Flush",
        )
        self.assertEqual(sealed.search_sync, "synced")
        self.assertEqual(hits(doc.title), [])
        self.assertEqual(self.client.get(namespace, "record").value, b"c")
        replacement = writer.put(namespace, "record", b"d", search_document=doc, ack="Flush")
        self.assertEqual(hits(term), ["record"])
        writer.delete(namespace, "record", expected=replacement.versions[0], ack="Flush",
                      tombstone_search=True)
        self.assertEqual(hits(term), [])
        self.assertIsNone(self.client.get(namespace, "record"))

        writer.put(namespace, "tx-record", b"e", search_document=doc, ack="Flush")
        self.assertEqual(hits(term), ["tx-record"])
        writer.commit_tx(mutations=[{
            "namespace": namespace, "key": "tx-record", "tombstone_search": True,
        }], ack="Flush")
        self.assertEqual(hits(term), [])
        self.assertIsNone(self.client.get(namespace, "tx-record"))

    def test_12_flush_and_digest_are_recoverable_after_resident_restart(self) -> None:
        namespace = "py_parity_restart"
        value = b"acknowledged immutable bytes"
        commit = self.client.commit_tx(
            mutations=[{"namespace": namespace, "key": "record", "value": value}], ack="Flush",
        )
        digest = self.client.put_cas_blob(namespace, value, ack="flush")
        self.assertEqual(digest, hashlib.sha256(value).hexdigest())
        before = self.client.namespace_digest(namespace)
        self.assertEqual(before["entry_count"], 1)
        type(self)._stop_resident()
        type(self)._start_resident()
        fresh = MembusClient(self.client.base_url)
        self.addCleanup(fresh.close)
        stored = fresh.get(namespace, "record")
        assert stored is not None
        self.assertEqual((stored.value, stored.meta.version), (value, commit.versions[0]))
        self.assertEqual(fresh.get_cas_blob(namespace, digest), value)
        after = fresh.namespace_digest(namespace)
        self.assertEqual(after["xor_digest_hex"], before["xor_digest_hex"])

    def test_prefix_scan_continues_in_key_order(self) -> None:
        namespace = "py_scan"
        keys = (b"records/a", b"records/a\x00", b"records/\xff")
        writes = [{"namespace": namespace, "key": key, "value": key[::-1]} for key in keys]
        writes.append({"namespace": namespace, "key": b"other/a", "value": b"outside"})
        commit = self.client.commit_tx(mutations=writes, ack="Flush")
        page = self.client.scan_prefix(namespace, "records/", limit=1)
        self.assertIsInstance(page, PrefixScanPage)
        for index, key in enumerate(keys):
            with self.subTest(key=key):
                self.assertEqual(len(page.records), 1)
                row, = page.records
                self.assertEqual((row.key, row.value, row.meta.version),
                                 (key, key[::-1], commit.versions[index]))
                self.assertGreaterEqual(page.snapshot_seq, commit.seq)
                more = index < len(keys) - 1
                self.assertEqual((page.truncated, page.next_cursor), (more, key if more else None))
                if more:
                    page = self.client.scan_prefix(namespace, b"records/", after=page.next_cursor,
                                                   max_bytes=1)
        empty = self.client.scan_prefix(namespace, "records/", after=keys[-1])
        self.assertEqual((empty.records, empty.truncated, empty.next_cursor), ((), False, None))

    def test_pinned_prefix_scan_reads_one_snapshot_under_concurrent_writes(self) -> None:
        namespace, prefix, base = "py_scan_pinned", b"gen/", 40

        def generation(gen: int) -> list[dict[str, object]]:
            # One atomic write per generation: every key carries it, and the
            # boundary extras present depend on it.
            writes: list[dict[str, object]] = [
                {"namespace": namespace, "key": prefix + b"k%03d" % i, "value": b"%d" % gen}
                for i in range(base)
            ]
            for slot in range(4):
                key = prefix + b"k%03d-x%d" % ((slot * 11) % base, slot)
                value = b"%d" % gen if (gen + slot) % 2 == 0 else None
                writes.append({"namespace": namespace, "key": key, "value": value})
            return writes

        def expected_keys(gen: int) -> list[bytes]:
            keys = [prefix + b"k%03d" % i for i in range(base)]
            keys += [prefix + b"k%03d-x%d" % ((slot * 11) % base, slot)
                     for slot in range(4) if (gen + slot) % 2 == 0]
            return sorted(keys)

        self.client.commit_tx(mutations=generation(0), ack="Flush")
        stop = threading.Event()
        committed: list[int] = []
        failures: list[BaseException] = []

        def writer(first: int) -> None:
            gen = first
            try:
                while not stop.is_set():
                    try:
                        committed.append(self.client.commit_tx(mutations=generation(gen)).seq)
                    except (MembusConflictError, MembusUnavailableError):
                        continue  # writers race on the same keys; retry the generation
                    gen += 2
            except BaseException as err:  # surfaced below
                failures.append(err)

        threads = [threading.Thread(target=writer, args=(start,), daemon=True) for start in (1, 2)]
        for thread in threads:
            thread.start()
        generations = set()
        try:
            for scan in range(25):
                with self.subTest(scan=scan):
                    rows, seqs = [], []
                    for page in self.client.iter_prefix_pages(
                        namespace, prefix, compact=bool(scan % 2), limit=4,
                    ):
                        rows.extend(page.records)
                        seqs.append(page.snapshot_seq)
                        # Interleave a write to the scanned prefix between pages.
                        if page.truncated:
                            self.client.put(namespace, page.next_cursor.decode() + "-late", "late")
                    self.assertGreaterEqual(len(seqs), 10)
                    self.assertEqual(set(seqs), {seqs[0]}, "changed across pages")
                    keys = [row.key for row in rows]
                    self.assertEqual(keys, sorted(set(keys)), "duplicate or unordered keys")
                    values = {row.value for row in rows}
                    self.assertEqual(len(values), 1, "one generation per scan")
                    gen = int(values.pop())
                    self.assertEqual(keys, expected_keys(gen), "skipped or extra keys")
                    generations.add(gen)
                    # The late keys are visible afresh, never inside the pinned scan.
                    for key in keys:
                        self.assertFalse(key.endswith(b"-late"))
                    for row in self.client.scan_prefix_keys(namespace, prefix + b"k", limit=1000).records:
                        if row.endswith(b"-late"):
                            self.client.delete(namespace, row.decode())
        finally:
            stop.set()
            for thread in threads:
                thread.join(timeout=10)
        self.assertEqual(failures, [])
        self.assertGreater(len(committed), 5)
        self.assertGreater(len(generations), 1)

    def test_prefix_scan_without_pin_and_stale_snapshots(self) -> None:
        namespace = "py_scan_pin_errors"
        self.client.commit_tx(
            mutations=[{"namespace": namespace, "key": f"r/{i:02}", "value": b"v"} for i in range(12)],
            ack="Flush",
        )
        # Omitting pinning keeps the fresh snapshot per page.
        first = self.client.scan_prefix(namespace, "r/", limit=4)
        self.assertIsNone(first.snapshot_pin)
        self.client.put(namespace, "r/03-new", "new")
        fresh = self.client.scan_prefix(namespace, "r/", after=first.next_cursor, limit=4)
        self.assertGreater(fresh.snapshot_seq, first.snapshot_seq)
        self.assertEqual(fresh.records[0].key, b"r/03-new")

        pinned = self.client.scan_prefix(namespace, "r/", limit=4, pin=True, retain_ms=60_000)
        self.assertIsNotNone(pinned.snapshot_pin)
        future = self.client.health()["latest_seq"] + 1_000_000
        with self.assertRaises(MembusError) as error:
            self.client.scan_prefix(namespace, "r/", after=pinned.next_cursor, limit=4,
                                    snapshot_seq=future, snapshot_pin=pinned.snapshot_pin)
        self.assertEqual((error.exception.status, error.exception.code), (400, "invalid_argument"))
        self.assertNotIsInstance(error.exception, MembusSnapshotExpiredError)
        with self.assertRaises(MembusSnapshotExpiredError):
            self.client.scan_prefix(namespace, "r/", after=pinned.next_cursor, limit=4,
                                    snapshot_seq=pinned.snapshot_seq,
                                    snapshot_pin=pinned.snapshot_pin + 1000)

        short = self.client.scan_prefix_keys(namespace, "r/", limit=4, pin=True, retain_ms=1)
        time.sleep(0.05)
        with self.assertRaises(MembusSnapshotExpiredError):
            self.client.scan_prefix_keys(namespace, "r/", after=short.next_cursor, limit=4,
                                         snapshot_seq=short.snapshot_seq,
                                         snapshot_pin=short.snapshot_pin)

    def test_prefix_scan_sealed_fixture_in_three_requests(self) -> None:
        namespace, prefix = "py_scan_sealed", b"records/"
        expected = hashlib.sha256()
        expected_keys = []
        for start in range(0, 1001, 250):
            writes = []
            for i in range(start, min(start + 250, 1001)):
                key = prefix + f"{i:04}".encode()
                value = hashlib.sha256(key).digest()
                expected.update(key + value)
                expected_keys.append(key)
                writes.append({"namespace": namespace, "key": key, "value": value})
            self.client.commit_tx(mutations=writes, ack="Flush")
        self.client.put(namespace, "records-neighbor", "outside prefix", ack="Flush")

        for compact in (False, True):
            with self.subTest(compact=compact), patch.object(
                self.client, "_request_json", wraps=self.client._request_json,
            ) as send:
                after, snapshot = None, None
                received = hashlib.sha256()
                # A fourth request is impossible even if the resident keeps returning a cursor.
                for count in (500, 500, 1):
                    page = self.client.scan_prefix(
                        namespace, prefix, after=after, limit=500, max_bytes=128 * 1024,
                        compact=compact,
                    )
                    self.assertEqual(len(page.records), count)
                    if snapshot is None:
                        snapshot = page.snapshot_seq
                    self.assertEqual(page.snapshot_seq, snapshot)
                    for row in page.records:
                        received.update(row.key + row.value)
                    self.assertEqual(page.truncated, count == 500)
                    after = page.next_cursor
                    del page
                self.assertIsNone(after)
                self.assertEqual(send.call_count, 3)
                self.assertEqual(received.digest(), expected.digest())

        with patch.object(self.client, "_request_json", wraps=self.client._request_json) as send:
            after = None
            received_keys = []
            snapshot = None
            for count in (500, 500, 1):
                page = self.client.scan_prefix_keys(
                    namespace, prefix, after=after, limit=500, max_bytes=128 * 1024,
                )
                request = send.call_args.args[2]
                self.assertNotIn("cursor", request)
                if after is None:
                    self.assertNotIn("after_key_b64", request)
                    snapshot = page.snapshot_seq
                else:
                    self.assertEqual(request["after_key_b64"], base64.b64encode(after).decode())
                self.assertEqual(page.snapshot_seq, snapshot)
                self.assertEqual(len(page.records), count)
                self.assertEqual(page.truncated, count == 500)
                received_keys.extend(page.records)
                after = page.next_cursor
            self.assertEqual(send.call_count, 3)
            self.assertIsNone(after)
            self.assertEqual(received_keys, expected_keys)

    def test_indexed_tx_is_atomic_under_native_acl_and_cas(self) -> None:
        namespace, policy = "py_acl_data", "py_acl_policy"
        writer_token, reader_token = "test-prefix-writer", "test-read-only"
        auth = self.temp_dir / "auth.json"
        auth.write_text(json.dumps({"mode": "Enforced", "tokens": [
            {"token": writer_token, "principal": {"id": "writer", "grants": [
                {"namespace_pattern": namespace, "key_prefix": [], "permissions": ["Read", "Write"]},
                {"namespace_pattern": policy, "key_prefix": list(b"permit/"),
                 "permissions": ["Read", "Write"]},
            ]}},
            {"token": reader_token, "principal": {"id": "reader", "grants": [
                {"namespace_pattern": namespace, "key_prefix": [], "permissions": ["Read"]},
                {"namespace_pattern": policy, "key_prefix": list(b"permit/"), "permissions": ["Read"]},
            ]}},
        ]}), encoding="utf-8")
        type(self)._stop_resident()
        clients = ExitStack()
        try:
            type(self)._start_resident(auth)
            writer = clients.enter_context(MembusClient(self.client.base_url, token=writer_token))
            reader = clients.enter_context(MembusClient(self.client.base_url, token=reader_token))
            permit = writer.put(policy, "permit/one", "yes", expected="Absent", ack="Flush")
            guard = {"namespace": policy, "key": "permit/one", "expected": permit.versions[0]}
            record_key = "records/atomic"
            mutation = {
                "namespace": namespace, "key": record_key, "value": b"accepted",
                "ordered_indexes": [{"index_id": "rank", "sort_key": "010"}],
                "graph_edges": [{"index_id": "deps", "src_id": "a", "rel_label": "uses", "dst_id": "b"}],
                "search_document": SearchDocument("note", "AtomicTitle", "NativeAtomicBody"),
            }
            with self.assertRaises(MembusError) as unauthorized:
                self.client.scan_prefix(namespace, "records/")
            self.assertEqual((unauthorized.exception.status, unauthorized.exception.code), (401, "unauthorized"))
            with self.assertRaises(MembusError) as prefix_denied:
                reader.scan_prefix(policy, "")
            self.assertEqual(prefix_denied.exception.code, "unauthorized")
            with self.assertRaises(MembusError) as denied:
                reader.commit_tx(guards=[guard], mutations=[mutation], ack="Flush")
            self.assertEqual(denied.exception.code, "unauthorized")
            self.assertIsNone(reader.get(namespace, record_key))
            result = writer.commit_tx(guards=[guard], mutations=[mutation], ack="Flush")
            self.assertEqual(result.search_sync, "synced")
            snapshot = reader.get(namespace, record_key)
            self.assertEqual((snapshot.value, snapshot.meta.version), (b"accepted", result.versions[0]))

            writer.put(policy, "permit/one", "no", expected=permit.versions[0], ack="Flush")
            with self.assertRaises(MembusConflictError):
                writer.commit_tx(guards=[guard], mutations=[{
                    **mutation, "value": b"rejected", "ordered_indexes": [], "graph_edges": [],
                    "search_document": SearchDocument("note", "RejectedTitle", "RejectedAtomicBody"),
                }, {"namespace": namespace, "key": "records/side-effect", "value": b"no"}], ack="Flush")
            self.assertEqual(reader.get(namespace, record_key), snapshot)
            self.assertIsNone(reader.get(namespace, "records/side-effect"))
            self.assertEqual(reader.scan_prefix(namespace, "records/").records, (snapshot,))
            ordered = reader.query_ordered_index(namespace, "rank")["entries"]
            self.assertEqual([(row["primary_key"], row["sort_key"]) for row in ordered],
                             [(record_key.encode(), b"010")])
            edges = reader.query_neighbors(namespace, "deps", "a")["edges"]
            self.assertEqual([(edge["rel_label"], edge["dst_id"]) for edge in edges], [(b"uses", b"b")])
            hits = reader.search("NativeAtomicBody", mode="LiteralSubstring", namespace=namespace)["hits"]
            self.assertEqual([hit["doc_id"] for hit in hits], [record_key])
            self.assertEqual(reader.search("RejectedAtomicBody", mode="LiteralSubstring",
                                           namespace=namespace)["hits"], [])
        finally:
            clients.close()
            type(self)._stop_resident()
            type(self)._start_resident()

    def test_acquire_recovery_is_bound_to_secret_and_principal(self) -> None:
        namespace = "py_recovery"
        auth = self.temp_dir / "lease-auth.json"
        auth.write_text(json.dumps({"mode": "Enforced", "tokens": [
            {"token": token, "principal": {"id": token, "grants": [
                {"namespace_pattern": namespace, "key_prefix": [], "permissions": ["Read", "Write"]},
            ]}} for token in ("first-writer", "other-writer")
        ]}), encoding="utf-8")
        type(self)._stop_resident()
        clients = ExitStack()
        try:
            type(self)._start_resident(auth)
            first = clients.enter_context(MembusClient(self.client.base_url, token="first-writer"))
            other = clients.enter_context(MembusClient(self.client.base_url, token="other-writer"))
            args = (namespace, "leader", "worker", 30_000)
            secret = "ab" * 32
            for invalid in ("", "a" * 63, "a" * 65, "A" * 64, "g" * 64):
                with self.assertRaises(ValueError):
                    first.acquire_lease(*args, recovery_secret=invalid)
            # Only the request survives a lost response. Compare every grant field on replay.
            original = first.acquire_lease(*args, recovery_secret=secret)
            try:
                with self.assertRaises(MembusConflictError):
                    first.acquire_lease(*args, recovery_secret="cd" * 32)
                with self.assertRaises(MembusConflictError):
                    other.acquire_lease(*args, recovery_secret=secret)
                recovered = first.acquire_lease(*args, recovery_secret=secret)
                self.assertEqual(recovered, original)
                self.assertEqual(recovered.token, original.token)
            finally:
                first.release_lease(original)
        finally:
            clients.close()
            type(self)._stop_resident()
            type(self)._start_resident()

    def test_each_change_resume_and_gap(self) -> None:
        namespace = "py_resume"
        first = self.client.put(namespace, "events/1", b"first", ack="Flush")
        second = self.client.put(namespace, "events/2", b"second", ack="Flush")
        third = self.client.put(namespace, "events/3", b"third", ack="Flush")
        with closing(self.client.stream_signals(namespace, mode="each", prefix="events/",
                                                epoch=first.epoch, since_seq=first.seq, timeout=5)) as stream:
            self.assertEqual(next(stream).event, "subscribed")
            resumed = [self.client.parse_signal_event(next(stream).data) for _ in range(2)]
        self.assertEqual([(event.seq, event.value_hint) for event in resumed],
                         [(second.seq, b"second"), (third.seq, b"third")])
        with closing(self.client.stream_signals(namespace, mode="each", prefix="events/",
                                                epoch=first.epoch ^ 2, since_seq=first.seq, timeout=5)) as stream:
            with self.assertRaises(MembusError) as gap:
                next(stream)
        self.assertEqual((gap.exception.status, gap.exception.code), (410, "gap"))

    def test_wrong_base_path_absence_helpers_raise(self) -> None:
        ns = "py_route_miss_e2e"
        self.client.put(ns, "present", b"val", ack="Flush")
        sha = self.client.put_cas_blob(ns, b"blob-val", ack="Flush")
        wrong = MembusClient(f"{self.client.base_url}/not-a-membus-prefix", timeout=5.0)
        self.addCleanup(wrong.close)
        for invoke in (
            lambda: wrong.get(ns, "present"),
            lambda: wrong.get_cas_blob_with_meta(ns, sha),
            lambda: wrong.has_cas_blob(ns, sha),
            lambda: wrong.place_cas_blob_cold(ns, sha),
            lambda: wrong.get_collection(ns),
            lambda: wrong.get_collection_version(ns, 1),
            lambda: wrong.inspect_lease(ns, "r"),
        ):
            with self.assertRaises(MembusError) as err:
                invoke()
            self.assertEqual((err.exception.status, err.exception.code), (404, "http_error"))


_SHA_A = "a" * 64
_SHA_B = "b" * 64
_SHA_C = "c" * 64


class _RecordingMembusServer:
    """HTTP/1.1 keep-alive capable fake Membus that records every request.

    ``routes`` maps ``(method, path)`` to ``(status, headers, body)`` or to a
    callable returning that tuple. Each record holds the method, path,
    lower-cased headers, body and the client's TCP port.
    """

    def __init__(self) -> None:
        self.routes: dict[tuple[str, str], Any] = {}
        self.records: list[dict[str, Any]] = []
        self.drop_after_next_response = threading.Event()
        owner = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *_args: Any) -> None:
                pass

            def _serve(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length else b""
                # Decide before answering, so a flag set after this response
                # arrives applies to the next request only.
                drop = owner.drop_after_next_response.is_set()
                owner.drop_after_next_response.clear()
                owner.records.append({
                    "method": self.command,
                    "path": self.path,
                    "headers": {k.lower(): v for k, v in self.headers.items()},
                    "body": body,
                    "port": self.client_address[1],
                })
                route = owner.routes.get((self.command, self.path))
                if callable(route):
                    route = route()
                # Resident route miss: 404 with empty body (no JSON not_found payload).
                status, headers, payload = route or (404, {}, b"")
                self.send_response(status)
                for name, value in headers.items():
                    self.send_header(name, value)
                if "Content-Length" not in headers:
                    self.send_header("Content-Length", str(0 if self.command == "HEAD" else len(payload)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(payload)
                if drop:
                    # Close the idle connection without announcing it, as a
                    # server reaping idle keep-alive sockets does.
                    self.close_connection = True

            do_GET = do_POST = do_PUT = do_HEAD = do_DELETE = _serve

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.thread = threading.Thread(target=self.server.serve_forever, args=(0.01,), daemon=True)
        self.thread.start()
        self.endpoint = f"http://127.0.0.1:{self.server.server_port}"

    def json_route(self, method: str, path: str, payload: Any, status: int = 200,
                   headers: dict[str, str] | None = None) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.routes[(method, path)] = (status, {"Content-Type": "application/json", **(headers or {})}, body)

    def stop(self) -> None:
        if self.thread.is_alive():
            self.server.shutdown()
            self.thread.join(timeout=3)
        self.server.server_close()

    def ports(self) -> list[int]:
        return [record["port"] for record in self.records]


# Synthetic storage evidence. These bytes deliberately include whitespace and
# two independent occurrences of the same target; they are not a native seal.
_OWNER_A = b'{"id":"A", "uses":[{"to":"B","role":"left"},{"to":"B","role":"right"}],"n":null}'
_OWNER_SHA = "a646f15856b606dc8186258f2407488a77db1445f5b344e5301df5ab1a175b6b"
_OWNER_FIELDS = ["/uses/1/role", "/n", "/absent", "/uses/0/role"]
_OWNER_POSTING = dict(index_id="links", node_id=b"hub", direction="Out", relation="uses")
_OWNER_BUDGET = dict(max_reads=12, max_pages=4, max_bytes=65536)
_CAPS = "/v2/graph/capabilities"
_SELECT = "/v2/graph/select"
_GUARDED = "/v2/kv/books/owners%2FA?version=7"
_COMPACT = _GUARDED + "&projection=records-base64%2F1"


def _numeric_witness(key, version, raw, token):
    # Freeze the resident's compact row independently of Python float formatting.
    return (b'{"key_b64":"' + base64.b64encode(key.encode()) + b'","version":' + str(version).encode()
            + b',"value_sha256":"' + hashlib.sha256(raw).hexdigest().encode()
            + b'","fields":{"/n":' + token + b'}}')


class GraphOwnerWireTest(unittest.TestCase):
    def setUp(self) -> None:
        self.server = _RecordingMembusServer()
        self.addCleanup(self.server.stop)
        self.cap = dict(capability="graph-plan/1", projection="json-pointers/1",
                        sources=["keys", "postings"], max_heads=16, max_fields=8,
                        max_stored_bytes=16384, max_proof_bytes=4096)
        self.server.json_route("GET", _CAPS, self.cap)
        self.cut = dict(storage_epoch=13, rocksdb_seq=29, snapshot_seq=11)
        self.source = {"kind": "keys", "keys_b64": ["b3duZXJzL0E="]}
        self.proof = dict(key_b64="b3duZXJzL0E=", version=7, value_sha256=_OWNER_SHA,
                          fields={"/n": None, "/uses/0/role": "left", "/uses/1/role": "right"})
        self.page = dict(capability="graph-plan/1", projection="json-pointers/1",
                         fields=_OWNER_FIELDS, scope_sha256=self.scope(self.source),
                         cut=self.cut, complete=True, continuation=None, records=[self.proof])
        self.point = dict(key=list(b"owners/A"), value=list(_OWNER_A),
                          meta=dict(version=7, flags=0, ts_ms=1, crc32=0))
        self.server.json_route("POST", _SELECT, self.page)
        self.server.json_route("GET", _GUARDED, self.point)
        self.client = MembusClient(self.server.endpoint, allowed_namespaces=["books"])
        self.addCleanup(self.client.close)

    @staticmethod
    def scope(source, fields=_OWNER_FIELDS):
        wire = ["books", source, {"fields": fields, "filter": None}]
        return hashlib.sha256(json.dumps(wire, separators=(",", ":")).encode()).hexdigest()

    def read(self, client=None, **options):
        args = dict(_OWNER_BUDGET, fields=_OWNER_FIELDS, key="owners/A", cut="fresh")
        args.update(options)
        return (client or self.client).read_graph_owners("books", **args)

    def gap(self, result, reason):
        self.assertEqual(result["gap"], reason, result)
        self.assertEqual(result["records"], [])
        self.assertNotIn("cut", result)
        self.assertNotIn("private", repr(result))

    def compact_point(self, raw=_OWNER_A):
        return dict(projection="records-base64/1", key="b3duZXJzL0E=",
                    value=base64.b64encode(raw).decode("ascii"), meta=self.point["meta"])

    def test_compact_requires_explicit_boolean_and_exact_point_echo(self):
        for invalid in (None, 0, 1, 1.0, "true", [], {}):
            self.gap(self.read(compact=invalid), "invalid_request")
        self.assertEqual(self.server.records, [])
        for pooled in (False, True):
            with MembusClient(self.server.endpoint, keep_alive=pooled) as client:
                with patch.dict(self.server.routes):
                    self.server.json_route("GET", _COMPACT, self.compact_point())
                    for options, route in (({}, _GUARDED), (dict(compact=False), _GUARDED),
                                           (dict(compact=True), _COMPACT)):
                        self.server.records.clear()
                        got = self.read(client, **options)
                        self.assertIsNone(got["gap"], got)
                        self.assertEqual(got["records"][0]["value"], _OWNER_A)
                        self.assertEqual([(r["method"], r["path"]) for r in self.server.records],
                                         [("GET", _CAPS), ("POST", _SELECT), ("GET", route)])
                    del self.server.routes["GET", _GUARDED]
                    self.server.json_route("GET", _COMPACT, self.point)
                    for cap, reason in ((950, "byte_limit"), (1188, "unsupported_adapter")):
                        self.server.records.clear()
                        self.gap(self.read(client, compact=True, max_bytes=cap), reason)
                        self.assertEqual([r["path"] for r in self.server.records], [_CAPS, _SELECT, _COMPACT])
                    self.server.json_route("GET", _COMPACT, dict(self.compact_point(), projection="other"))
                    self.gap(self.read(client, compact=True), "unsupported_adapter")
                    for marker in (None, False, "", [], "records-base64/1"):
                        self.server.json_route("GET", _COMPACT, dict(self.point, projection=marker))
                        self.gap(self.read(client, compact=True), "incomplete_page")
                        self.server.json_route("GET", _GUARDED, dict(self.point, projection=marker))
                        self.gap(self.read(client), "incomplete_page")

    def test_compact_strict_bytes_metadata_and_guard(self):
        point = self.compact_point()
        for member in ("key", "value"):
            text = point[member]
            # Both strings have one padding character. Flip only an unused bit.
            alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
            alternate = text[:-2] + alphabet[alphabet.index(text[-2]) + 1] + "="
            self.assertEqual(base64.b64decode(alternate), base64.b64decode(text))
            for bad in (alternate, text[:-1], text + "=", "-" + text[1:], text + "\n",
                        self.point[member], {"base64": text}, None):
                self.server.json_route("GET", _COMPACT, {**point, member: bad})
                self.gap(self.read(compact=True), "incomplete_page")
        for key, bits in (("flags", 8), ("ts_ms", 64), ("crc32", 32), ("version", 64)):
            for bad in (True, "1", 1.0, -1, 1 << bits):
                meta = {**point["meta"], key: bad}
                self.server.json_route("GET", _COMPACT, dict(point, meta=meta))
                self.gap(self.read(compact=True), "incomplete_page")
        for reply, reason in (
            (dict(point, key="Qg=="), "scope_restricted"),
            (dict(point, meta=dict(point["meta"], version=8)), "stale_head"),
            (dict(point, redacted=True), "scope_restricted"),
            (dict(point, record=self.point), "incomplete_page"),
            (self.compact_point(_OWNER_A + b" "), "digest_mismatch"),
        ):
            self.server.json_route("GET", _COMPACT, reply)
            self.gap(self.read(compact=True), reason)
        body = json.dumps(point).encode()
        for status, raw in ((206, body), (200, b'{"key":"private",' + body[1:])):
            self.server.routes["GET", _COMPACT] = (status, {}, raw)
            self.gap(self.read(compact=True), "incomplete_page")
        for status, error, gap in ((404, "not_found", "missing_source"), (409, "conflict", "stale_head"),
                                   (403, "unauthorized", "scope_restricted"), (503, "busy", "incomplete_page")):
            self.server.json_route("GET", _COMPACT, dict(error=error), status=status)
            self.gap(self.read(compact=True), gap)
        self.server.json_route("GET", _COMPACT, point)
        fetch = self.client._request_full

        def short_body(method, path, **kwargs):
            status, raw, headers = fetch(method, path, **kwargs)
            if path == _COMPACT:
                headers["content-length"] = str(len(raw) + 1)
            return status, raw, headers

        with patch.object(self.client, "_request_full", short_body):
            self.gap(self.read(compact=True), "incomplete_page")

    def test_compact_continuations_stay_with_the_issuer(self):
        posting = dict(kind="postings", index_id="links", node_b64="aHVi",
                       direction="Out", relation_b64="dXNlcw==")
        self.server.json_route("GET", _COMPACT, self.compact_point())
        for source, options in ((self.source, {}), (posting, dict(key=None, posting=_OWNER_POSTING))):
            self.server.json_route("POST", _SELECT, dict(self.page, scope_sha256=self.scope(source)))
            for pooled in (False, True):
                for initial in (False, True):
                    for resume in (False, True):
                        with self.subTest(source=source, pooled=pooled, initial=initial, resume=resume):
                            self.check_owner_modes(source, options, pooled, initial, resume)

    def check_owner_modes(self, source, options, pooled, initial, resume):
        def verified(client, compact, cut="fresh"):
            got = self.read(client, compact=compact, cut=cut, **options)
            self.assertIsNone(got["gap"], got)
            self.assertEqual(got["response_bytes"], 950 if compact else 1188)
            self.assertEqual(got["cut"].wire(), self.cut)
            self.assertEqual(got["scope_sha256"], self.scope(source))
            self.assertEqual(got["records"], [dict(key="owners/A", value=_OWNER_A, version=7,
                                                   value_sha256=_OWNER_SHA, fields=self.proof["fields"])])
            selection = json.loads(self.server.records[-2]["body"])
            self.assertEqual(selection["source"], source)
            self.assertEqual(selection["projection"], dict(fields=_OWNER_FIELDS, filter=None))
            if cut == "fresh":
                self.assertNotIn("cut", selection)
            else:
                self.assertEqual(selection["cut"], self.cut)
            self.assertEqual(self.server.records[-1]["path"], _COMPACT if compact else _GUARDED)
            return got["cut"]

        self.server.records.clear()
        with ExitStack() as stack:
            original = stack.enter_context(MembusClient(self.server.endpoint, keep_alive=pooled))
            early = stack.enter_context(copy.copy(original))
            self.gap(self.read(original, fields=[], compact=initial), "invalid_request")
            failed = stack.enter_context(copy.copy(original))
            first = verified(original, initial)
            late = stack.enter_context(copy.copy(original))
            other = stack.enter_context(MembusClient(self.server.endpoint, keep_alive=pooled))
            issued = {original: first}
            for client in (early, failed, late, other):
                issued[client] = verified(client, initial)
            for client, cut in issued.items():
                verified(client, resume, cut)
            for issuer, cut in issued.items():
                for client in issued:
                    if issuer is not client:
                        self.assert_cut_refused_locally(client, cut, compact=resume, **options)
            for client, cut in issued.items():
                verified(client, resume, cut)
            self.assertEqual(len(self.server.records), 45)
            original.close()
            verified(original, resume, first)
            with copy.copy(late) as child:
                self.assert_cut_refused_locally(child, first, compact=resume, **options)
                self.assert_cut_refused_locally(child, issued[late], compact=resume, **options)
            with patch.object(original, "token", "changed"):
                self.assert_cut_refused_locally(original, first, compact=resume, **options)
            self.assert_cut_refused_locally(original, first, compact=resume, **options)

    def test_compact_numeric_proof_and_point_limits(self):
        raw = b'{"n":1e-6}'
        row = _numeric_witness("owners/A", 7, raw, b"1e-6")
        self.numeric_page(self.source, [row])
        self.server.json_route("GET", _COMPACT, self.compact_point(raw))
        for pooled in (False, True):
            with MembusClient(self.server.endpoint, keep_alive=pooled) as client:
                self.server.records.clear()
                args = dict(compact=True, fields=["/n"])
                self.gap(self.read(client, max_proof_bytes=len(row) - 1, **args), "byte_limit")
                self.assertEqual([r["path"] for r in self.server.records], [_CAPS, _SELECT])
                got = self.read(client, max_proof_bytes=len(row), **args)
                self.assertEqual(got["records"][0]["fields"], {"/n": 1e-6})
                with patch.dict(self.server.routes):
                    for compact, route in ((True, _COMPACT), (False, _GUARDED)):
                        reply = self.compact_point(raw) if compact else dict(self.point, value=list(raw))
                        body = json.dumps(reply).encode().ljust(2 << 20)
                        opts = dict(fields=["/n"], compact=compact, max_bytes=3 << 20)
                        self.server.routes["GET", route] = (200, {}, body)
                        self.assertIsNone(self.read(client, **opts)["gap"])
                        self.server.routes["GET", route] = (200, {}, body + b" ")
                        self.gap(self.read(client, **opts), "byte_limit")

    def test_refusal_clipped_at_the_read_limit_is_distinct_from_early_eof(self):
        discovery = len(self.server.routes["GET", _CAPS][2])
        body = b'{"error":"size_budget_too_small"}'
        headers = {"Content-Length": str(len(body)), "Connection": "close"}
        for pooled in (False, True):
            with self.subTest(pooled=pooled), MembusClient(self.server.endpoint, keep_alive=pooled) as client:
                for payload, extra, reason in ((body, 0, "byte_limit"), (body, -1, "byte_limit"),
                                               (body[:-2], -1, "incomplete_page")):
                    self.server.records.clear()
                    self.server.routes["POST", _SELECT] = (422, headers, payload)
                    self.gap(self.read(client, max_bytes=discovery + len(body) + extra), reason)
                    self.assertEqual([r["path"] for r in self.server.records], [_CAPS, _SELECT])

    def test_exact_wire_scope_limits_and_parallel_occurrences(self):
        self.assertEqual(len(_OWNER_A), 80)
        self.assertEqual(hashlib.sha256(_OWNER_A).hexdigest(), _OWNER_SHA)
        lengths = [len(reply[2]) for reply in self.server.routes.values()]
        total = sum(lengths)
        for pooled in (False, True):
            with self.subTest(pooled=pooled), MembusClient(
                self.server.endpoint, token="test-read", keep_alive=pooled,
                max_response_bytes=max(lengths),
            ) as client:
                self.server.records.clear()
                got = self.read(client, max_bytes=total, max_reads=3, max_pages=1,
                                expected={"owners/A": {"version": 7, "value_sha256": _OWNER_SHA}})
                self.assertIsNone(got["gap"], got)
                self.assertEqual((got["reads"], got["pages"], got["response_bytes"]), (3, 1, total))
                self.assertEqual(got["cut"].wire(), self.cut)
                self.assertEqual(got["scope_sha256"], self.scope(self.source))
                self.assertEqual(got["records"], [dict(key="owners/A", version=7, value=_OWNER_A,
                                                       value_sha256=_OWNER_SHA, fields=self.proof["fields"])])
                uses = json.loads(got["records"][0]["value"])["uses"]
                self.assertEqual([(i, x["to"], x["role"]) for i, x in enumerate(uses)],
                                 [(0, "B", "left"), (1, "B", "right")])
                reqs = self.server.records
                self.assertEqual([(r["method"], r["path"]) for r in reqs],
                                 [("GET", _CAPS), ("POST", _SELECT), ("GET", _GUARDED)])
                self.assertTrue(all(r["headers"]["authorization"] == "Bearer test-read" for r in reqs))
                self.assertEqual(json.loads(reqs[1]["body"]), dict(
                    capability="graph-plan/1", namespace="books", source=self.source,
                    projection=dict(fields=_OWNER_FIELDS, filter=None),
                    limit=16, max_proof_bytes=4096, max_stored_bytes=16384))
                self.gap(self.read(client, max_bytes=total - 1), "byte_limit")
                self.gap(self.read(client, max_reads=2), "read_limit")
            with MembusClient(self.server.endpoint, max_response_bytes=max(lengths) - 1,
                              keep_alive=pooled) as client:
                self.gap(self.read(client), "byte_limit")

    def test_peer_cannot_bypass_the_per_page_or_wire_ceilings(self):
        size = len(_OWNER_A) + len(b"owners/A")
        proof_size = len(json.dumps(self.proof, separators=(",", ":")).encode())
        result = self.read(max_stored_bytes=size, max_proof_bytes=proof_size)
        self.assertIsNone(result["gap"], result)
        self.gap(self.read(max_stored_bytes=size - 1), "byte_limit")
        self.gap(self.read(max_proof_bytes=proof_size - 1), "byte_limit")
        self.server.routes["GET", _GUARDED] = (200, {}, b"x" * ((2 << 20) + 1))
        self.gap(self.read(max_bytes=3 << 20), "byte_limit")

    def numeric_page(self, source, rows):
        # A peer that returns 200 even if the entire page exceeds the requested cap.
        page = dict(self.page, fields=["/n"], scope_sha256=self.scope(source, ["/n"]),
                    records=None, extra={"records": ["ignored"]})
        body = json.dumps(page).encode().replace(
            b'"records": null', b'"records": [\n  ' + b',\n  '.join(rows) + b'\n]')
        self.server.routes["POST", _SELECT] = (200, {}, body)

    def test_numeric_proof_uses_received_spelling_before_guarded_get(self):
        for pooled in (False, True):
            with MembusClient(self.server.endpoint, keep_alive=pooled) as client:
                for token, size in ((b"1e-6", 141), (b"0.00001", 144), (b"0.125", 142)):
                    with self.subTest(pooled=pooled, token=token):
                        raw = b'{"n":' + token + b"}"
                        row = _numeric_witness("owners/A", 7, raw, token)
                        self.assertEqual(len(row), size)
                        self.numeric_page(self.source, [row])
                        self.server.json_route("GET", _GUARDED, dict(self.point, value=list(raw)))
                        self.server.records.clear()
                        got = self.read(client, fields=["/n"], max_proof_bytes=size)
                        self.assertIsNone(got["gap"], got)
                        self.assertEqual(got["cut"].wire(), self.cut)
                        self.assertEqual(got["records"], [dict(
                            key="owners/A", version=7, value=raw, value_sha256=hashlib.sha256(raw).hexdigest(),
                            fields={"/n": json.loads(token)})])
                        self.assertEqual([r["path"] for r in self.server.records], [_CAPS, _SELECT, _GUARDED])
                        self.server.records.clear()
                        self.gap(self.read(client, fields=["/n"], max_proof_bytes=size - 1), "byte_limit")
                        self.assertEqual([r["path"] for r in self.server.records], [_CAPS, _SELECT])
                        self.server.json_route("GET", _GUARDED, dict(self.point, value=list(raw + b" ")))
                        self.gap(self.read(client, fields=["/n"], max_proof_bytes=size), "digest_mismatch")

    def test_posting_proof_sum_ignores_only_formatting_whitespace(self):
        source = dict(kind="postings", index_id="links", node_b64="aHVi",
                      direction="Out", relation_b64="dXNlcw==")
        nested = r'["α  \t\" ] } \\ \u0020",{"n":0.00001,"s":null}]'.encode()
        rows = []
        for key, token in (("owners/A", nested), ("owners/B", b"1e-6")):
            raw = b'{"n":' + token + b"}"
            rows.append(_numeric_witness(key, 7, raw, token))
            self.server.json_route("GET", _GUARDED.replace("2FA", "2F" + key[-1]),
                                   dict(self.point, key=list(key.encode()), value=list(raw)))
        size = sum(map(len, rows))
        formatted = [r.replace(b'":', b'" : \t').replace(b',"', b',\n"') for r in rows]
        self.numeric_page(source, formatted)
        opts = dict(fields=["/n"], key=None, posting=_OWNER_POSTING)
        for pooled in (False, True):
            with self.subTest(pooled=pooled), MembusClient(self.server.endpoint, keep_alive=pooled) as client:
                self.server.records.clear()
                self.gap(self.read(client, max_proof_bytes=size - 1, **opts), "byte_limit")
                self.assertEqual([r["path"] for r in self.server.records], [_CAPS, _SELECT])
                got = self.read(client, max_proof_bytes=size, **opts)
                self.assertIsNone(got["gap"], got)
                self.assertEqual([r["fields"]["/n"] for r in got["records"]], [json.loads(nested), 1e-6])
                self.assertEqual(got["response_bytes"], sum(len(v[2]) for v in self.server.routes.values()))
        for bad in (b'{"n":1,"n":2}', b'1e999', br'"\ud800"'):
            self.numeric_page(source, [rows[0].replace(nested, bad)])
            self.gap(self.read(**opts), "incomplete_page")
            self.assertEqual(self.server.records[-1]["path"], _SELECT)

    def test_local_refusals_send_nothing(self):
        self.gap(self.client.read_graph_owners("other", key="owners/A", fields=_OWNER_FIELDS,
                                              cut="fresh", **_OWNER_BUDGET), "scope_restricted")
        for invalid in (dict(fields=[]), dict(fields=["/a"] * 2), dict(fields=["/~3"]),
                        dict(fields=[f"/{i}" for i in range(17)]), dict(max_pages=True),
                        dict(max_reads=0), dict(max_bytes=None), dict(max_proof_bytes=-1),
                        dict(posting=_OWNER_POSTING), dict(key=None), dict(key=""),
                        dict(expected={"owners/B": {"version": 7}}),
                        dict(expected={"owners/A": {"version": True}}),
                        dict(key=None, posting=dict(_OWNER_POSTING, filter={"x": 1}))):
            with self.subTest(invalid=invalid):
                self.gap(self.read(**invalid), "invalid_request")
        self.gap(self.read(cut="latest"), "unsupported_policy")
        # At t=10 only the first of these groups has closed the write.
        # Equal scalar positions on different lineages still cannot join.
        vector = [dict(group=1, index=8, closed_time_ms=12),
                  dict(group=2, index=8, closed_time_ms=8)]
        for unsupported in (8, None, {"snapshot_pin": 7}, vector, dict(members=vector, cut_ts_ms=10)):
            self.gap(self.read(cut=unsupported), "unverified_cut")
        self.assertEqual(self.server.records, [])

    def test_failures_are_sanitized_and_never_rebased(self):
        for route, code, error, reason in (
            (("GET", _CAPS), 404, "not_found", "unsupported_adapter"),
            (("POST", _SELECT), 403, "unauthorized", "scope_restricted"),
            (("POST", _SELECT), 409, "tx_conflict", "cut_mismatch"),
            (("POST", _SELECT), 410, "cut_expired", "cut_expired"),
            (("POST", _SELECT), 422, "size_budget_too_small", "byte_limit"),
            (("POST", _SELECT), 503, "busy", "incomplete_page"),
            (("GET", _GUARDED), 409, "conflict", "stale_head"),
            (("GET", _GUARDED), 404, "not_found", "missing_source"),
            (("GET", _GUARDED), 404, "http_error", "unsupported_adapter"),
            (("GET", _GUARDED), 401, "unauthorized", "scope_restricted"),
        ):
            with self.subTest(route=route, code=code), patch.dict(self.server.routes):
                self.server.records.clear()
                self.server.json_route(*route, dict(error=error, message="private"), status=code)
                result = self.read()
                self.gap(result, reason)
                self.assertIsNone(result["response_bytes"])
                paths = [_CAPS, _SELECT, _GUARDED]
                self.assertEqual([r["path"] for r in self.server.records], paths[:paths.index(route[1]) + 1])
        self.server.stop()
        self.gap(self.read(), "incomplete_page")

    def assert_cut_refused_locally(self, client, cut, **options):
        before = len(self.server.records)
        with patch.object(client, "_request_full", wraps=client._request_full) as transport:
            result = self.read(client, cut=cut, **options)
            transport.assert_not_called()
        self.assertEqual(len(self.server.records), before)
        self.assertEqual(result, dict(gap="scope_restricted", records=[], reads=0,
                                      pages=0, response_bytes=0))

    def test_owner_cuts_belong_to_the_issuing_client(self):
        posting = dict(kind="postings", index_id="links", node_b64="aHVi",
                       direction="Out", relation_b64="dXNlcw==")
        for source, options in ((self.source, {}), (posting, dict(key=None, posting=_OWNER_POSTING))):
            self.server.json_route("POST", _SELECT, dict(self.page, scope_sha256=self.scope(source)))
            for pooled in (False, True):
                config = dict(keep_alive=pooled, allowed_namespaces=["books"])
                with self.subTest(source=source, pooled=pooled), ExitStack() as stack:
                    self.server.records.clear()
                    original = stack.enter_context(MembusClient(self.server.endpoint, **config))
                    early = stack.enter_context(copy.copy(original))
                    self.gap(self.read(original, fields=[]), "invalid_request")
                    self.assertEqual(self.server.records, [])
                    after_error = stack.enter_context(copy.copy(original))
                    first = self.read(original, **options)
                    late = stack.enter_context(copy.copy(original))
                    independent = stack.enter_context(MembusClient(self.server.endpoint, **config))
                    clients = [original, early, after_error, late, independent]
                    issued = [first] + [self.read(x, **options) for x in clients[1:]]
                    for result in issued:
                        self.assertEqual(result["records"], first["records"])
                        self.assertEqual(result["response_bytes"], 1188)
                        self.assertEqual(result["cut"].wire(), self.cut)

                    def check_issuers():
                        for client, result in zip(clients, issued):
                            got = self.read(client, cut=result["cut"], **options)
                            self.assertIsNone(got["gap"], got)

                    check_issuers()
                    for client in clients:
                        for issuer, result in zip(clients, issued):
                            if issuer is not client:
                                self.assert_cut_refused_locally(client, result["cut"], **options)
                    check_issuers()
                    self.assertEqual(len(self.server.records), 45)

    def test_copy_lineage_close_and_authority_changes(self):
        with MembusClient(self.server.endpoint, keep_alive=True) as original:
            first = self.read(original)["cut"]
            original.close()
            with copy.copy(original) as child:
                second = self.read(child)["cut"]
                with copy.copy(child) as grandchild:
                    third = self.read(grandchild)["cut"]
                    for source, cut in ((original, first), (child, second)):
                        self.assert_cut_refused_locally(grandchild, cut)
                        self.assert_cut_refused_locally(source, third)
                    self.assert_cut_refused_locally(original, second)
                    self.assert_cut_refused_locally(child, first)
                    self.assertIsNone(self.read(original, cut=first)["gap"])
                    self.assertEqual(len(set(self.server.ports()[-9:])), 3)
                    self.assertEqual(original.transport_stats()["connections_opened"], 2)
                    self.assertEqual(child.transport_stats()["connections_opened"], 1)
                    for name, changed in (("token", "changed"), ("base_url", self.server.endpoint + "/alt"),
                                          ("_allowed_namespaces", frozenset({"books"}))):
                        with patch.object(child, name, changed):
                            self.assert_cut_refused_locally(child, second)
                        self.assert_cut_refused_locally(child, second)
                        second = self.read(child)["cut"]
                    child.close()
                    self.assertIsNone(self.read(grandchild, cut=third)["gap"])
                    self.assertIsNone(self.read(original, cut=first)["gap"])

    def test_required_cut_and_changed_authority(self):
        first = self.read()["cut"]
        for name in self.cut:
            with self.subTest(coordinate=name):
                changed = dict(self.cut)
                changed[name] += 1
                self.server.json_route("POST", _SELECT, dict(self.page, cut=changed))
                self.gap(self.read(cut=first), "cut_mismatch")
                self.assertEqual(json.loads(self.server.records[-1]["body"])["cut"], self.cut)
        self.server.json_route("POST", _SELECT, self.page)
        reply = self.server.routes["POST", _SELECT]

        def change_scope():
            self.client.token = "private"
            return reply

        self.server.routes["POST", _SELECT] = change_scope
        self.gap(self.read(), "scope_restricted")
        self.assertEqual(self.server.records[-1]["path"], _SELECT)
        self.server.records.clear()
        self.gap(self.read(cut=first), "scope_restricted")
        self.assertEqual(self.server.records, [])

    def test_bad_selection_or_byte_echo_cannot_supply_evidence(self):
        for key, value, reason in (
            ("capability", "graph-plan/2", "unsupported_adapter"),
            ("projection", "other", "unsupported_adapter"),
            ("fields", list(reversed(_OWNER_FIELDS)), "unsupported_adapter"),
            ("scope_sha256", "0" * 64, "scope_restricted"),
            ("redacted_views", 1, "scope_restricted"),
            ("denied_frontier", ["private"], "scope_restricted"),
            ("cut", dict(self.cut, snapshot_seq=True), "unverified_cut"),
            ("records", [], "incomplete_page"),
            ("records", [dict(self.proof, key_b64="Qg==")], "scope_restricted"),
            ("records", [dict(self.proof, fields={})], "digest_mismatch"),
            ("records", [dict(self.proof, redacted=True)], "scope_restricted"),
            ("records", [dict(self.proof, version=None, value_sha256=None, fields={})], "missing_source"),
            ("records", [dict(self.proof, version=True)], "incomplete_page"),
            ("records", [dict(self.proof, value_sha256="a" * 64)], "digest_mismatch"),
            ("complete", False, "incomplete_page"),
            ("continuation", "bogus", "incomplete_page"),
        ):
            with self.subTest(key=key, value=value), patch.dict(self.server.routes):
                self.server.json_route("POST", _SELECT, {**self.page, key: value})
                self.gap(self.read(), reason)
        for change, reason in (
            (dict(key=[65]), "scope_restricted"),
            (dict(value=list(_OWNER_A.replace(b", ", b","))), "digest_mismatch"),
            (dict(meta={"version": 8}), "stale_head"),
            (dict(value=[True]), "incomplete_page"),
            (dict(meta=dict(self.point["meta"], flags=False)), "incomplete_page"),
        ):
            with self.subTest(change=change), patch.dict(self.server.routes):
                self.server.json_route("GET", _GUARDED, dict(self.point, **change))
                self.gap(self.read(), reason)
        self.gap(self.read(expected={"owners/A": {"version": 6}}), "stale_head")
        self.gap(self.read(expected={"owners/A": {"value_sha256": "b" * 64}}), "digest_mismatch")
        self.server.json_route("GET", _CAPS, dict(self.cap, sources=["postings"]))
        self.gap(self.read(), "unsupported_adapter")
        self.assertEqual(self.server.records[-1]["path"], _CAPS)

    def test_posting_cursor_progress_and_required_coverage(self):
        source = dict(kind="postings", index_id="links", node_b64="aHVi",
                      direction="Out", relation_b64="dXNlcw==")
        scope = self.scope(source)
        last = dict(self.page, scope_sha256=scope)

        def partial(position):
            cursor = dict(cut=self.cut, scope_sha256=scope, after=[position])
            token = base64.b64encode(json.dumps(cursor).encode()).decode()
            return dict(last, complete=False, continuation=token)

        def read(pages, **args):
            self.server.records.clear()
            replies = iter(pages)
            self.server.routes["POST", _SELECT] = lambda: (
                200, {}, json.dumps(next(replies, {})).encode())
            return self.read(key=None, posting=_OWNER_POSTING, limit=1, **args)

        result = read([partial(3), last], max_pages=2, max_reads=4)
        self.assertEqual([x["value"] for x in result["records"]], [_OWNER_A, _OWNER_A])
        self.assertEqual([r["path"] for r in self.server.records], [_CAPS, _SELECT, _GUARDED, _SELECT])
        resume = json.loads(self.server.records[-1]["body"])
        self.assertEqual((resume["source"], resume["cut"], resume["continuation"]),
                         (source, self.cut, partial(3)["continuation"]))
        for bad in (partial(3), partial(2), dict(last, complete=False), dict(last, truncated=True)):
            self.gap(read([partial(3), bad]), "incomplete_page")
        self.gap(read([partial(3)], max_pages=1), "page_limit")
        self.gap(read([partial(3), dict(last, cut=dict(self.cut, storage_epoch=14))]), "cut_mismatch")
        for change in (dict(index_id="other"), dict(direction="In"), dict(relation_b64="YQ==")):
            self.gap(read([dict(last, scope_sha256=self.scope(dict(source, **change)))]), "scope_restricted")
        self.gap(read([dict(last, records=[])]), "index_unavailable")
        # Finding the caller alone does not supply the omitted HeadReader dependency.
        self.gap(read([last], expected={"graph_proof.rs": {"version": 3}}), "missing_role")
        for bad, reason in (
            (dict(last, cut=dict(self.cut, snapshot_seq=10)), "cut_mismatch"),
            (dict(last, redacted=True), "scope_restricted"),
            (dict(last, denied_frontier=["private"]), "scope_restricted"),
            (dict(last, records=[dict(self.proof, version=8)]), "cut_mismatch"),
            (dict(last, records=[dict(self.proof, value_sha256="0" * 64)]), "cut_mismatch"),
            (dict(last, records=[dict(self.proof, fields={"/n": 1})]), "digest_mismatch"),
        ):
            self.gap(read([partial(3), bad]), reason)
            self.assertEqual([r["path"] for r in self.server.records], [_CAPS, _SELECT, _GUARDED, _SELECT])
        self.gap(read([partial(3), last], expected={"owners/B": {"version": 8}}), "missing_role")
        self.gap(read([partial(3), last], max_reads=3), "read_limit")
        for code, reason in ((403, "scope_restricted"), (410, "cut_expired"), (503, "incomplete_page")):
            replies = iter([(200, {}, json.dumps(partial(3)).encode()), (code, {}, b"{}")])
            self.server.routes["POST", _SELECT] = lambda: next(replies)
            self.gap(self.read(key=None, posting=_OWNER_POSTING), reason)
        self.server.records.clear()
        self.gap(self.client.read_graph_owners("other", cut=result["cut"], key="owners/A",
                                               fields=_OWNER_FIELDS, **_OWNER_BUDGET), "scope_restricted")
        self.assertEqual(self.server.records, [])
        fetch = self.client._request_full
        for interrupt in (True, False):
            def late_failure(method, path, **kwargs):
                if path == _SELECT and "continuation" in json.loads(kwargs["body"]):
                    if interrupt:
                        raise MembusError(0, "transport", "interrupted")
                    self.client.token = "private"
                return fetch(method, path, **kwargs)

            with patch.object(self.client, "_request_full", late_failure):
                self.gap(read([partial(3), last]), "incomplete_page" if interrupt else "scope_restricted")
        self.server.records.clear()
        with MembusClient(self.server.endpoint) as other:
            self.gap(self.read(other, cut=result["cut"]), "scope_restricted")
        self.gap(self.read(cut=result["cut"]), "scope_restricted")
        self.assertEqual(self.server.records, [])


def _write_owners(client, namespace, *, changed=False):
    # The posting inventory sorted by destination is A, B, A. Reverse
    # mutation order so neither receipt order nor key order is the oracle.
    values = {"B": b'{"id":"B1"}' if changed else b'{"id":"B"}',
              "A": b'{"id":"A1"}' if changed else _OWNER_A}
    destinations = {"A": ["1", "3"], "B": ["2"]}
    mutations = [
        dict(namespace=namespace, key=key, value=value, graph_edges=[
            dict(index_id="links", src_id="hub", rel_label="uses", dst_id=dst)
            for dst in destinations[key]
        ]) for key, value in values.items()
    ]
    receipt = client.commit_tx(mutations=mutations, ack="Flush")
    return {key: (version, values[key]) for key, version in zip(values, receipt.versions, strict=True)}


class MembusPythonCasTypedRoutesWireTest(unittest.TestCase):
    """Wire contract of the typed CAS inventory, cold placement and cold checkpoint calls."""

    def setUp(self) -> None:
        self.fake = _RecordingMembusServer()
        self.addCleanup(self.fake.stop)

    def clients(self) -> list[MembusClient]:
        made = [
            MembusClient(self.fake.endpoint, token="wire-token", timeout=5.0, keep_alive=False),
            MembusClient(self.fake.endpoint, token="wire-token", timeout=5.0, keep_alive=True),
        ]
        for client in made:
            self.addCleanup(client.close)
        return made

    def test_inventory_page_wire_and_parse(self) -> None:
        self.fake.json_route("GET", "/v2/blobs/vcs-ns?limit=2",
                             {"sha256_hex": [_SHA_A, _SHA_B], "next_after": _SHA_B})
        self.fake.json_route("GET", f"/v2/blobs/vcs-ns?limit=2&after={_SHA_B}",
                             {"sha256_hex": [_SHA_C], "next_after": None})
        for client in self.clients():
            with self.subTest(keep_alive=client.keep_alive):
                self.fake.records.clear()
                first = client.list_cas_blobs("vcs-ns", limit=2)
                self.assertIsInstance(first, CasBlobInventoryPage)
                self.assertEqual(first.sha256_hex, (_SHA_A, _SHA_B))
                self.assertEqual(first.next_after, _SHA_B)
                self.assertTrue(first.truncated)
                last = client.list_cas_blobs("vcs-ns", after=first.next_after, limit=2)
                self.assertEqual((last.sha256_hex, last.next_after, last.truncated), ((_SHA_C,), None, False))
                self.assertEqual(
                    [(r["method"], r["path"]) for r in self.fake.records],
                    [("GET", "/v2/blobs/vcs-ns?limit=2"), ("GET", f"/v2/blobs/vcs-ns?limit=2&after={_SHA_B}")],
                )
                self.assertTrue(all(r["headers"]["authorization"] == "Bearer wire-token"
                                    for r in self.fake.records))

    def test_inventory_default_limit_matches_the_vcs_route(self) -> None:
        self.fake.json_route("GET", "/v2/blobs/vcs-ns?limit=1024", {"sha256_hex": [], "next_after": None})
        for client in self.clients():
            self.fake.records.clear()
            self.assertEqual(client.list_cas_blobs("vcs-ns").sha256_hex, ())
            self.assertEqual(self.fake.records[0]["path"], "/v2/blobs/vcs-ns?limit=1024")

    def test_iter_cas_blob_digests_follows_every_page(self) -> None:
        self.fake.json_route("GET", "/v2/blobs/ns?limit=1", {"sha256_hex": [_SHA_A], "next_after": _SHA_A})
        self.fake.json_route("GET", f"/v2/blobs/ns?limit=1&after={_SHA_A}",
                             {"sha256_hex": [_SHA_B], "next_after": _SHA_B})
        self.fake.json_route("GET", f"/v2/blobs/ns?limit=1&after={_SHA_B}", {"sha256_hex": [], "next_after": None})
        for client in self.clients():
            self.assertEqual(list(client.iter_cas_blob_digests("ns", page_limit=1)), [_SHA_A, _SHA_B])

    def test_iter_cas_blob_digests_refuses_a_cursor_that_does_not_advance(self) -> None:
        self.fake.json_route("GET", "/v2/blobs/ns?limit=1", {"sha256_hex": [_SHA_A], "next_after": _SHA_A})
        self.fake.json_route("GET", f"/v2/blobs/ns?limit=1&after={_SHA_A}",
                             {"sha256_hex": [_SHA_A], "next_after": _SHA_A})
        for client in self.clients():
            with self.assertRaises(MembusError) as error:
                list(client.iter_cas_blob_digests("ns", page_limit=1))
            self.assertEqual(error.exception.code, "protocol")

    def test_inventory_rejects_malformed_pages_and_arguments(self) -> None:
        bad_pages = (
            {"next_after": None},
            {"sha256_hex": "not-a-list"},
            {"sha256_hex": [1, 2]},
            {"sha256_hex": [], "next_after": 7},
            ["not", "an", "object"],
        )
        for client in self.clients():
            for page in bad_pages:
                with self.subTest(keep_alive=client.keep_alive, page=page):
                    self.fake.json_route("GET", "/v2/blobs/ns?limit=8", page)
                    with self.assertRaises(MembusError) as error:
                        client.list_cas_blobs("ns", limit=8)
                    self.assertEqual(error.exception.code, "protocol")
            for kwargs in ({"limit": 0}, {"limit": True}, {"after": ""}):
                with self.assertRaises(ValueError):
                    client.list_cas_blobs("ns", **kwargs)

    def test_place_cold_maps_accept_absent_and_errors(self) -> None:
        path = f"/v2/blobs/vcs-ns/{_SHA_A}/place-cold"
        for client in self.clients():
            with self.subTest(keep_alive=client.keep_alive):
                self.fake.records.clear()
                self.fake.routes[("POST", path)] = (204, {}, b"")
                self.assertTrue(client.place_cas_blob_cold("vcs-ns", _SHA_A))
                self.fake.routes[("POST", path)] = (200, {}, b"{}")
                self.assertTrue(client.place_cas_blob_cold("vcs-ns", _SHA_A))
                self.fake.json_route(
                    "POST", path, {"error": "not_found", "message": "blob not found"}, status=404
                )
                self.assertFalse(client.place_cas_blob_cold("vcs-ns", _SHA_A))
                self.fake.routes.pop(("POST", path))
                with self.assertRaises(MembusError) as route_miss:
                    client.place_cas_blob_cold("vcs-ns", _SHA_A)
                self.assertEqual((route_miss.exception.status, route_miss.exception.code), (404, "http_error"))
                self.fake.routes[("POST", path)] = (
                    400, {}, b'{"error":"invalid_argument","message":"storage tiers are disabled"}'
                )
                with self.assertRaises(MembusError) as error:
                    client.place_cas_blob_cold("vcs-ns", _SHA_A)
                self.assertEqual((error.exception.status, error.exception.code), (400, "invalid_argument"))
                self.assertEqual({(r["method"], r["path"]) for r in self.fake.records}, {("POST", path)})
                self.assertEqual({r["body"] for r in self.fake.records}, {b""})

    def test_checkpoint_cold_sends_the_name_and_returns_the_sequence(self) -> None:
        self.fake.json_route("POST", "/v2/checkpoint/cold", {"seq": 42})
        for client in self.clients():
            with self.subTest(keep_alive=client.keep_alive):
                self.fake.records.clear()
                self.assertEqual(client.checkpoint_cold("nightly-01"), 42)
                record = self.fake.records[0]
                self.assertEqual((record["method"], record["path"]), ("POST", "/v2/checkpoint/cold"))
                self.assertEqual(json.loads(record["body"]), {"name": "nightly-01"})
                self.assertEqual(record["headers"]["content-type"], "application/json")
                self.assertEqual(record["headers"]["authorization"], "Bearer wire-token")

    def test_checkpoint_cold_rejects_bad_receipts_names_and_scoped_clients(self) -> None:
        for receipt in ({}, {"seq": "42"}, {"seq": -1}, {"seq": True}):
            self.fake.json_route("POST", "/v2/checkpoint/cold", receipt)
            with MembusClient(self.fake.endpoint) as client, self.assertRaises(MembusError) as error:
                client.checkpoint_cold("x")
            self.assertEqual(error.exception.code, "protocol")
        with self.assertRaises(ValueError):
            MembusClient(self.fake.endpoint).checkpoint_cold("")
        scoped = MembusClient(self.fake.endpoint, allowed_namespaces=("ns",), keep_alive=True)
        self.fake.records.clear()
        for call in (
            lambda: scoped.checkpoint_cold("x"),
            lambda: scoped.list_cas_blobs("outside"),
            lambda: scoped.place_cas_blob_cold("outside", _SHA_A),
            lambda: scoped.get_cas_blob_with_meta("outside", _SHA_A),
        ):
            with self.assertRaises(MembusError) as error:
                call()
            self.assertEqual(error.exception.code, "namespace_scope")
        self.assertEqual(self.fake.records, [])

    def test_blob_read_exposes_response_headers_and_read_source(self) -> None:
        path = f"/v2/blobs/vcs-ns/{_SHA_A}"
        for client in self.clients():
            with self.subTest(keep_alive=client.keep_alive):
                self.fake.routes[("GET", path)] = (
                    200, {"Content-Type": "application/octet-stream", "X-Membus-CAS-Read-Source": "cold"}, b"payload"
                )
                read = client.get_cas_blob_with_meta("vcs-ns", _SHA_A)
                self.assertIsInstance(read, CasBlobRead)
                self.assertEqual((read.data, read.status, read.read_source), (b"payload", 200, "cold"))
                self.assertEqual(read.headers[CAS_READ_SOURCE_HEADER], "cold")
                self.assertEqual(read.headers["content-type"], "application/octet-stream")
                self.assertEqual(client.get_cas_blob("vcs-ns", _SHA_A), b"payload")
                self.fake.routes[("GET", path)] = (200, {}, b"payload")
                self.assertIsNone(client.get_cas_blob_with_meta("vcs-ns", _SHA_A).read_source)
                self.fake.json_route(
                    "GET", path, {"error": "not_found", "message": "blob not found"}, status=404
                )
                self.assertIsNone(client.get_cas_blob_with_meta("vcs-ns", _SHA_A))
                self.assertIsNone(client.get_cas_blob("vcs-ns", _SHA_A))
                self.fake.routes.pop(("GET", path))
                with self.assertRaises(MembusError) as route_miss:
                    client.get_cas_blob_with_meta("vcs-ns", _SHA_A)
                self.assertEqual((route_miss.exception.status, route_miss.exception.code), (404, "http_error"))

    def test_request_raw_keeps_its_two_tuple_contract(self) -> None:
        self.fake.json_route("GET", "/v2/blobs/vcs-ns?limit=1024", {"sha256_hex": [], "next_after": None})
        for client in self.clients():
            status, raw = client._request_raw("GET", "/v2/blobs/vcs-ns?limit=1024")
            self.assertEqual((status, json.loads(raw)), (200, {"sha256_hex": [], "next_after": None}))

    def test_route_miss_empty_404_raises_for_absence_helpers(self) -> None:
        cases = (
            ("get", ("GET", "/v2/kv/ns/missing"), lambda c: c.get("ns", "missing"), None),
            ("get_cas_blob_with_meta", ("GET", f"/v2/blobs/ns/{_SHA_A}"), lambda c: c.get_cas_blob_with_meta("ns", _SHA_A), None),
            ("has_cas_blob", ("HEAD", f"/v2/blobs/ns/{_SHA_A}"), lambda c: c.has_cas_blob("ns", _SHA_A), False),
            ("place_cas_blob_cold", ("POST", f"/v2/blobs/ns/{_SHA_A}/place-cold"), lambda c: c.place_cas_blob_cold("ns", _SHA_A), False),
            ("get_collection", ("GET", "/v2/catalog/collections/ns"), lambda c: c.get_collection("ns"), None),
            ("get_collection_version", ("GET", "/v2/catalog/collections/ns/versions/1"), lambda c: c.get_collection_version("ns", 1), None),
            ("inspect_lease", ("GET", "/v2/leases/ns/res"), lambda c: c.inspect_lease("ns", "res"), None),
        )
        for client in self.clients():
            for label, route_key, invoke, absent_val in cases:
                with self.subTest(keep_alive=client.keep_alive, helper=label):
                    self.fake.routes.pop(route_key, None)
                    # Unregistered route -> empty 404 (http_error) must raise, never return absent.
                    with self.assertRaises(MembusError) as err:
                        invoke(client)
                    self.assertEqual((err.exception.status, err.exception.code), (404, "http_error"))
                    # Explicit JSON not_found 404 -> returns absent value.
                    self.fake.json_route(
                        route_key[0], route_key[1], {"error": "not_found", "message": "absent"}, status=404
                    )
                    self.assertEqual(invoke(client), absent_val)
                    self.fake.routes.pop(route_key, None)


class MembusPythonKeepAliveTransportTest(unittest.TestCase):
    """Default HTTP/1.1 pooling, opt-out, reset, resend rules and closing."""

    def setUp(self) -> None:
        self.fake = _RecordingMembusServer()
        self.addCleanup(self.fake.stop)
        self.fake.json_route("GET", "/v2/health", {"status": "ok"})
        self.fake.json_route("POST", "/v2/checkpoint/cold", {"seq": 3})

    def test_keep_alive_must_be_a_bool(self) -> None:
        with self.assertRaises(ValueError):
            MembusClient(self.fake.endpoint, keep_alive=1)  # type: ignore[arg-type]

    def test_opt_out_opens_a_connection_per_request(self) -> None:
        client = MembusClient(self.fake.endpoint, keep_alive=False)
        self.assertFalse(client.keep_alive)
        for _ in range(3):
            self.assertEqual(client.health(), {"status": "ok"})
        self.assertEqual(len(set(self.fake.ports())), 3)
        self.assertEqual(client.transport_stats(), {
            "connections_opened": 0, "requests": 0, "reused_requests": 0, "resends": 0,
        })
        client.close()  # a no-op without keep-alive

    def test_default_and_explicit_pool_reuse_the_same_socket(self) -> None:
        for options in ({}, {"keep_alive": True}):
            with self.subTest(options=options), MembusClient(self.fake.endpoint, **options) as client:
                self.fake.records.clear()
                self.assertIs(client.keep_alive, True)
                for _ in range(3):
                    self.assertEqual(client.health(), {"status": "ok"})
                self.assertEqual(len(self.fake.records), 3)
                self.assertEqual(len(set(self.fake.ports())), 1)
                self.assertEqual(client.transport_stats(), {
                    "connections_opened": 1, "requests": 3, "reused_requests": 2, "resends": 0,
                })
                conn = client._pool_local.conn
            self.assertIsNone(conn.sock)

    def test_default_retries_only_eligible_stale_requests(self) -> None:
        blob = f"/v2/blobs/ns/{_SHA_A}"
        self.fake.routes["HEAD", blob] = (200, {}, b"")
        self.fake.routes["POST", blob + "/place-cold"] = (204, {}, b"")
        self.fake.json_route("PUT", "/v2/blobs/ns?ack=fast", {"sha256_hex": _SHA_A})
        self.fake.json_route("PUT", "/v2/kv/ns/k", {"seq": 9, "epoch": 1, "versions": [9]})
        with MembusClient(self.fake.endpoint) as client:
            client.health()
            cases = (
                ("GET", "/v2/health", client.health),
                ("HEAD", blob, lambda: client.has_cas_blob("ns", _SHA_A)),
                ("PUT", "/v2/kv/ns/k", lambda: client.put("ns", "k", b"v", idempotency_key="k1")),
                ("PUT", "/v2/blobs/ns?ack=fast", lambda: client.put_cas_blob("ns", b"v")),
                ("POST", blob + "/place-cold", lambda: client.place_cas_blob_cold("ns", _SHA_A)),
            )
            for count, (method, path, invoke) in enumerate(cases, 1):
                with self.subTest(path=path):
                    stale = client._pool_local.conn
                    with (
                        patch.object(stale, "request") as send,
                        patch.object(stale, "getresponse", side_effect=ConnectionResetError),
                    ):
                        invoke()
                    send.assert_called_once()
                    self.assertEqual(send.call_args.args, (method, path))
                    self.assertIsNone(stale.sock)
                    self.assertEqual(client.transport_stats()["resends"], count)
                    self.assertEqual(len(self.fake.records), count + 1)
                    last = self.fake.records[-1]
                    self.assertEqual((last["method"], last["path"]), (method, path))
                    self.assertNotEqual(last["port"], self.fake.ports()[-2])

    def test_default_does_not_replay_unkeyed_posts_or_failed_body_reads(self) -> None:
        with MembusClient(self.fake.endpoint) as client:
            for path, invoke in (
                ("/v2/index/graph/batch-neighbors", lambda: client.query_graph_aliases("ns", "i", "a")),
                ("/v2/checkpoint/cold", lambda: client.checkpoint_cold("once")),
            ):
                client.health()
                conn = client._pool_local.conn
                before = len(self.fake.records)
                with (
                    patch.object(conn, "request", side_effect=ConnectionResetError) as send,
                    self.assertRaises(MembusUnavailableError) as error,
                ):
                    invoke()
                self.assertEqual(error.exception.code, "transport")
                send.assert_called_once()
                self.assertEqual(send.call_args.args, ("POST", path))
                self.assertEqual(len(self.fake.records), before)
                self.assertIsNone(conn.sock)

            def fail_body_read(_conn, response, _budget):
                # Consume the fixture payload before injecting the reset so the
                # peer does not race a socket close while writing the body.
                self.assertTrue(response.read())
                raise ConnectionResetError

            client.health()
            conn = client._pool_local.conn
            with (
                patch.object(client, "_read_pooled_response", side_effect=fail_body_read) as read,
                self.assertRaises(MembusUnavailableError) as error,
            ):
                client.health()
            read.assert_called_once()
            self.assertEqual(error.exception.code, "transport")
            self.assertIsNone(conn.sock)
            self.assertEqual(client.transport_stats()["resends"], 0)
            self.assertEqual(client._pool_conns, [])
            self.assertEqual([r["path"] for r in self.fake.records], ["/v2/health"] * 4)

    def test_default_reset_on_fresh_socket_or_resend_is_final(self) -> None:
        for reused in (False, True):
            with self.subTest(reused=reused), MembusClient(self.fake.endpoint) as client:
                if reused:
                    client.health()
                with (
                    patch("http.client.HTTPConnection.request", side_effect=ConnectionResetError) as send,
                    self.assertRaises(MembusUnavailableError),
                ):
                    client.health()
                self.assertEqual(send.call_count, 2 if reused else 1)
                self.assertEqual(client.transport_stats()["resends"], int(reused))
                self.assertEqual(client._pool_conns, [])

    def test_default_drops_failed_connections_without_retrying_other_errors(self) -> None:
        with MembusClient(self.fake.endpoint, max_response_bytes=32) as client:
            client.health()
            conn = client._pool_local.conn
            with patch.object(conn, "request"), patch.object(conn, "getresponse", side_effect=TimeoutError):
                with self.assertRaises(MembusUnavailableError):
                    client.health()
            self.assertIsNone(conn.sock)
            for status, headers, body, code in (
                (302, {"Location": "/elsewhere"}, b"", "redirect"),
                (200, {}, b"x" * 64, "response_too_large"),
            ):
                self.fake.routes["GET", "/v2/health"] = (status, headers, body)
                with self.assertRaises(MembusError) as error:
                    client.health()
                self.assertEqual(error.exception.code, code)
                self.assertEqual(client._pool_conns, [])
            self.assertEqual(client.transport_stats()["resends"], 0)
            self.assertNotIn("/elsewhere", [r["path"] for r in self.fake.records])

    def test_point_reads_require_complete_http_responses(self) -> None:
        route = ("GET", "/v2/kv/ns/k")
        body = b'{"key":[107],"value":[0,255,128],"meta":{"version":7,"flags":0,"ts_ms":9,"crc32":17}}'
        short = (200, {"Content-Length": str(len(body) + 1), "Connection": "close"}, body)
        for pooled in (False, True):
            for wire, value in ((None, None), (None, 3), (len(body), None)):
                with self.subTest(pooled=pooled, wire=wire, value=value), MembusClient(
                    self.fake.endpoint, keep_alive=pooled, max_response_bytes=wire
                ) as client:
                    self.fake.routes[route] = short
                    with self.assertRaises(MembusUnavailableError) as failure:
                        client.get("ns", "k", max_value_bytes=value)
                    self.assertEqual(failure.exception.code, "transport")
                    self.assertEqual(client._pool_conns, [])
                    self.fake.routes[route] = (206, {}, body)
                    with self.assertRaises(MembusError) as partial:
                        client.get("ns", "k", max_value_bytes=value)
                    self.assertEqual(partial.exception.code, "protocol")
                    self.fake.routes[route] = (200, {}, body)
                    self.assertEqual(client.get("ns", "k", max_value_bytes=value).meta.version, 7)

            replies = iter([short, (200, {}, body.replace(b'"version":7', b'"version":8'))])
            self.fake.routes[route] = lambda: next(replies)
            with MembusClient(self.fake.endpoint, keep_alive=pooled, max_response_bytes=len(body)) as client:
                retry = HandoffRetryClient(client, sleep=lambda _: None)
                self.assertEqual(retry.get("ns", "k").meta.version, 8)

    def test_default_copy_and_close_have_independent_lifetimes(self) -> None:
        with MembusClient(self.fake.endpoint) as client:
            client.health()
            parent = client._pool_local.conn
            with copy.copy(client) as child:
                child.health()
                separate = child._pool_local.conn
                self.assertIsNot(parent, separate)
            self.assertIsNone(separate.sock)
            client.health()
            client.close()
            self.assertIsNone(parent.sock)
            client.health()
            a, b, again, fresh = self.fake.ports()
            self.assertEqual(a, again)
            self.assertEqual(len({a, b, fresh}), 3)

    def test_sequential_requests_reuse_one_connection(self) -> None:
        self.fake.routes[("GET", f"/v2/blobs/ns/{_SHA_A}")] = (200, {"X-Membus-CAS-Read-Source": "hot"}, b"blob")
        self.fake.routes[("HEAD", f"/v2/blobs/ns/{_SHA_A}")] = (200, {}, b"blob")
        self.fake.routes[("POST", f"/v2/blobs/ns/{_SHA_A}/place-cold")] = (204, {}, b"")
        self.fake.json_route("GET", "/v2/blobs/ns?limit=1024", {"sha256_hex": [_SHA_A], "next_after": None})
        with MembusClient(self.fake.endpoint, keep_alive=True) as client:
            client.health()
            self.assertEqual(client.get_cas_blob_with_meta("ns", _SHA_A).read_source, "hot")
            self.assertEqual(client.list_cas_blobs("ns").sha256_hex, (_SHA_A,))
            self.assertTrue(client.place_cas_blob_cold("ns", _SHA_A))
            self.assertEqual(client.checkpoint_cold("c"), 3)
            self.assertTrue(client.has_cas_blob("ns", _SHA_A))
            self.assertEqual(client.health(), {"status": "ok"})
            stats = client.transport_stats()
        self.assertEqual(len(self.fake.records), 7)
        self.assertEqual(len(set(self.fake.ports())), 1)
        self.assertEqual(stats, {"connections_opened": 1, "requests": 7, "reused_requests": 6, "resends": 0})
        self.assertTrue(all(r["headers"].get("connection", "").lower() != "close" for r in self.fake.records))

    def test_close_and_context_manager_release_the_connection(self) -> None:
        client = MembusClient(self.fake.endpoint, keep_alive=True)
        client.health()
        client.health()
        conn = client._pool_local.conn
        self.assertIsNotNone(conn.sock)
        client.close()
        self.assertIsNone(conn.sock)
        client.close()  # idempotent
        client.health()  # a later request opens a fresh connection
        self.assertEqual(client.transport_stats()["connections_opened"], 2)
        self.assertEqual(len(set(self.fake.ports())), 2)
        with client as same:
            self.assertIs(same, client)
            same.health()
        self.assertEqual(client._pool_conns, [])

    def test_error_responses_reset_the_connection_and_keep_error_mapping(self) -> None:
        self.fake.routes[("GET", "/v2/kv/ns/busy")] = (503, {}, b'{"error":"busy","message":"try later"}')
        self.fake.routes[("GET", "/v2/kv/ns/moved")] = (302, {"Location": "/elsewhere"}, b"")
        self.fake.json_route("GET", "/v2/kv/ns/missing", {"error": "not_found", "message": "key not found"}, status=404)
        with MembusClient(self.fake.endpoint, keep_alive=True) as client:
            client.health()
            with self.assertRaises(MembusUnavailableError) as busy:
                client.get("ns", "busy")
            self.assertEqual((busy.exception.status, busy.exception.code), (503, "busy"))
            client.health()
            with self.assertRaises(MembusError) as moved:
                client.get("ns", "moved")
            self.assertEqual((moved.exception.status, moved.exception.code), (302, "redirect"))
            client.health()
            self.assertIsNone(client.get("ns", "missing"))
            client.health()
        self.assertNotIn("/elsewhere", [r["path"] for r in self.fake.records])
        # Each error response closes its connection: 4 connections for 7 requests.
        self.assertEqual(len(set(self.fake.ports())), 4)

    def test_byte_budget_overflow_drops_the_connection(self) -> None:
        self.fake.routes[("GET", "/v2/health")] = (200, {}, b"x" * 4096)
        with MembusClient(self.fake.endpoint, keep_alive=True, max_response_bytes=32) as client:
            for _ in range(2):
                with self.assertRaises(MembusError) as error:
                    client.health()
                self.assertEqual(error.exception.code, "response_too_large")
            self.assertEqual(client.transport_stats()["connections_opened"], 2)

    def test_idle_connection_closed_by_server_is_resent_only_when_safe(self) -> None:
        with MembusClient(self.fake.endpoint, keep_alive=True, timeout=5.0) as client:
            client.health()
            self.fake.drop_after_next_response.set()
            client.health()  # the server closes this socket after answering
            time.sleep(0.05)
            self.assertEqual(client.health(), {"status": "ok"})  # GET: resent on a fresh connection
            stats = client.transport_stats()
            self.assertEqual(stats["resends"], 1)
            self.assertEqual(stats["connections_opened"], 2)

            self.fake.drop_after_next_response.set()
            client.health()
            time.sleep(0.05)
            sent_before = len(self.fake.records)
            with self.assertRaises(MembusUnavailableError) as lost:
                client.checkpoint_cold("not-replayable")  # POST without idempotency key
            self.assertEqual((lost.exception.status, lost.exception.code), (0, "transport"))
            self.assertEqual(len(self.fake.records), sent_before)
            self.assertEqual(client.checkpoint_cold("next-call-reconnects"), 3)

    def test_idempotent_write_is_resent_after_a_stale_connection(self) -> None:
        self.fake.json_route("PUT", "/v2/kv/ns/k", {"seq": 9, "epoch": 1, "versions": [9]})
        with MembusClient(self.fake.endpoint, keep_alive=True, timeout=5.0) as client:
            client.health()
            self.fake.drop_after_next_response.set()
            client.health()
            time.sleep(0.05)
            client.put("ns", "k", b"v", idempotency_key="idem-1")
            self.assertEqual(client.transport_stats()["resends"], 1)
        puts = [r for r in self.fake.records if r["method"] == "PUT"]
        self.assertEqual(len(puts), 1)
        self.assertEqual(puts[0]["headers"]["x-membus-idempotency-key"], "idem-1")

    def test_offline_server_maps_to_transport_unavailable(self) -> None:
        client = MembusClient(self.fake.endpoint, keep_alive=True, timeout=0.5)
        client.health()
        self.fake.stop()
        # The pooled socket's handler outlives the listener; once it is closed,
        # a new connection cannot be made.
        client.close()
        with self.assertRaises(MembusUnavailableError) as offline:
            client.health()
        self.assertEqual((offline.exception.status, offline.exception.code), (0, "transport"))
        self.assertEqual(client._pool_conns, [])  # the failed connection is not kept

    def test_base_url_path_prefix_is_kept(self) -> None:
        self.fake.json_route("GET", "/prefix/v2/health", {"status": "prefixed"})
        with MembusClient(f"{self.fake.endpoint}/prefix/", keep_alive=True) as client:
            self.assertEqual(client.health(), {"status": "prefixed"})
        self.assertEqual(self.fake.records[-1]["path"], "/prefix/v2/health")

    def test_threads_each_get_their_own_reused_connection(self) -> None:
        workers, per_worker = 4, 12
        failures: list[BaseException] = []
        barrier = threading.Barrier(workers)
        with MembusClient(self.fake.endpoint, keep_alive=True, timeout=5.0) as client:
            def run() -> None:
                try:
                    barrier.wait(timeout=5)
                    for _ in range(per_worker):
                        self.assertEqual(client.health(), {"status": "ok"})
                except BaseException as err:  # pragma: no cover - surfaced below
                    failures.append(err)

            threads = [threading.Thread(target=run) for _ in range(workers)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(timeout=30)
            stats = client.transport_stats()
            self.assertEqual(len(client._pool_conns), workers)
        self.assertEqual(failures, [])
        self.assertEqual(stats["requests"], workers * per_worker)
        self.assertEqual(stats["connections_opened"], workers)
        self.assertEqual(stats["reused_requests"], workers * (per_worker - 1))
        self.assertEqual(len(set(self.fake.ports())), workers)
        self.assertEqual(client._pool_conns, [])

    def test_copy_isolates_keep_alive_pool_generation_and_reconnect(self) -> None:
        client = MembusClient(self.fake.endpoint, keep_alive=True, timeout=10.0)
        self.addCleanup(client.close)
        self.assertEqual(client.health(), {"status": "ok"})
        orig_conn = client._pool_local.conn
        self.assertIsNotNone(orig_conn)
        self.assertEqual(orig_conn.sock.gettimeout(), 10.0)

        clone = copy.copy(client)
        self.addCleanup(clone.close)
        clone.timeout = 0.25

        self.assertIsNot(clone._pool_lock, client._pool_lock)
        self.assertIsNot(clone._pool_local, client._pool_local)
        self.assertIsNot(clone._pool_conns, client._pool_conns)
        self.assertIsNot(clone._pool_stats, client._pool_stats)
        self.assertEqual(clone._pool_generation, 0)
        self.assertEqual(clone._pool_conns, [])

        self.assertEqual(clone.health(), {"status": "ok"})
        clone_conn = clone._pool_local.conn
        self.assertIsNotNone(clone_conn)
        self.assertIsNot(clone_conn, orig_conn)
        self.assertEqual(clone_conn.sock.gettimeout(), 0.25)
        self.assertEqual(client._pool_local.conn.sock.gettimeout(), 10.0)
        self.assertEqual(len(client._pool_conns), 1)
        self.assertEqual(len(clone._pool_conns), 1)

        # Closing the original bumps only its generation and closes only its socket.
        client.close()
        self.assertIsNone(orig_conn.sock)
        self.assertIsNotNone(clone_conn.sock)
        self.assertEqual(client._pool_generation, 1)
        self.assertEqual(clone._pool_generation, 0)

        # Clone continues reusing its own socket; original reconnects cleanly.
        self.assertEqual(clone.health(), {"status": "ok"})
        self.assertEqual(clone.transport_stats()["reused_requests"], 1)
        self.assertEqual(client.health(), {"status": "ok"})
        reconnected_client = client._pool_local.conn
        self.assertIsNot(reconnected_client, orig_conn)
        self.assertEqual(reconnected_client.sock.gettimeout(), 10.0)
        self.assertEqual(client.transport_stats()["connections_opened"], 2)

        # Closing the clone bumps only the clone's generation and never closes the original.
        clone.close()
        self.assertIsNone(clone_conn.sock)
        self.assertIsNotNone(reconnected_client.sock)
        self.assertEqual(clone._pool_generation, 1)
        self.assertEqual(client._pool_generation, 1)
        self.assertEqual(client.health(), {"status": "ok"})
        self.assertEqual(client.transport_stats()["reused_requests"], 1)
        self.assertEqual(clone.health(), {"status": "ok"})
        self.assertEqual(clone.transport_stats()["connections_opened"], 2)

        # Copying after close() starts with an empty pool rather than inheriting stale state.
        client.close()
        after_close = copy.copy(client)
        self.addCleanup(after_close.close)
        self.assertEqual(after_close._pool_generation, 0)
        self.assertEqual(after_close._pool_conns, [])
        self.assertEqual(after_close.health(), {"status": "ok"})
        self.assertEqual(client.health(), {"status": "ok"})
        self.assertIsNot(after_close._pool_local.conn, client._pool_local.conn)


class MembusPythonColdTierEndToEndTest(unittest.TestCase):
    """Typed CAS inventory, cold placement, cold checkpoints and read-source headers on a live resident."""

    proc: subprocess.Popen[str]
    temp_dir: pathlib.Path
    client: MembusClient
    _drain_threads: list[threading.Thread]

    _start_resident = MembusPythonClientEndToEndTest.__dict__["_start_resident"]
    _stop_resident = MembusPythonClientEndToEndTest.__dict__["_stop_resident"]

    @classmethod
    def _extra_serve_args(cls) -> list[str]:
        cold_root = cls.temp_dir / "cold"
        cold_root.mkdir(parents=True, exist_ok=True)
        return ["--cold-blob-root", str(cold_root)]

    @classmethod
    def setUpClass(cls) -> None:
        cls.temp_dir = pathlib.Path(tempfile.mkdtemp(
            prefix="membus_py_cold_e2e_", dir=os.environ.get("EVAL_LAUNCHER_SCRATCH"),
        ))
        cls.addClassCleanup(shutil.rmtree, cls.temp_dir)
        cls._start_resident()

    @classmethod
    def tearDownClass(cls) -> None:
        cls._stop_resident()

    def _exercise(self, client: MembusClient, ns: str) -> None:
        blobs = [f"{ns}-blob-{i}".encode() for i in range(3)]
        digests = [client.put_cas_blob(ns, blob, ack="Flush") for blob in blobs]
        self.assertEqual(digests, [hashlib.sha256(blob).hexdigest() for blob in blobs])

        hot = client.get_cas_blob_with_meta(ns, digests[0])
        self.assertEqual((hot.data, hot.status, hot.read_source), (blobs[0], 200, "hot"))

        first = client.list_cas_blobs(ns, limit=2)
        self.assertEqual(len(first.sha256_hex), 2)
        self.assertTrue(first.truncated)
        self.assertEqual(sorted(client.iter_cas_blob_digests(ns, page_limit=1)), sorted(digests))
        self.assertEqual(sorted(client.list_cas_blobs(ns).sha256_hex), sorted(digests))

        self.assertTrue(client.place_cas_blob_cold(ns, digests[0]))
        self.assertTrue(client.place_cas_blob_cold(ns, digests[0]))  # idempotent
        self.assertFalse(client.place_cas_blob_cold(ns, hashlib.sha256(b"absent").hexdigest()))
        cold = client.get_cas_blob_with_meta(ns, digests[0])
        self.assertEqual((cold.data, cold.read_source), (blobs[0], "cold"))
        self.assertEqual(client.get_cas_blob(ns, digests[0]), blobs[0])
        self.assertTrue(client.has_cas_blob(ns, digests[0]))
        self.assertEqual(client.get_cas_blob_with_meta(ns, digests[1]).read_source, "hot")
        self.assertIsNone(client.get_cas_blob_with_meta(ns, hashlib.sha256(b"absent").hexdigest()))

        seq = client.checkpoint_cold(f"{ns}-checkpoint")
        self.assertIsInstance(seq, int)
        self.assertGreaterEqual(seq, 0)

    def test_typed_cas_routes_per_request_connections(self) -> None:
        with MembusClient(self.client.base_url, timeout=10.0, keep_alive=False) as client:
            self._exercise(client, "cold-default")
            self.assertEqual(client.transport_stats()["connections_opened"], 0)

    def test_typed_cas_routes_over_keep_alive(self) -> None:
        with MembusClient(self.client.base_url, timeout=10.0, keep_alive=True) as client:
            self._exercise(client, "cold-keepalive")
            client.put("cold-keepalive", "k", "v", ack="Flush", idempotency_key="cold-ka-1")
            self.assertEqual(client.get("cold-keepalive", "k").value, b"v")
            stats = client.transport_stats()
        self.assertGreater(stats["reused_requests"], 0)
        self.assertLess(stats["connections_opened"], stats["requests"])


    def test_renew_lease_retries_pre_dispatch_busy_and_role_fenced_within_ttl(self):
        import time as _time
        from membus_v2_client import LeaseGrant, MembusError

        grant = LeaseGrant(
            namespace="leases",
            resource="r1",
            holder="h1",
            generation=1,
            token="fixture-lease-tok",
            expires_at_ms=int(_time.time() * 1000) + 20_000,
        )
        calls = {"n": 0}
        orig = self.client._request_json

        def fake_req(method, path, payload=None, **kwargs):
            calls["n"] += 1
            if calls["n"] == 1:
                raise MembusError(503, "busy", "lease renewal request limit reached", detail={"retry_after_ms": 5, "gate": "lease_renewals"})
            if calls["n"] == 2:
                raise MembusError(503, "role_fenced", "draining")
            return {
                "namespace": "leases",
                "resource": "r1",
                "holder": "h1",
                "generation": 1,
                "token": "fixture-lease-tok",
                "expires_at_ms": grant.expires_at_ms + 5000,
            }

        self.client._request_json = fake_req
        try:
            renewed = self.client.renew_lease(grant, 20_000)
            self.assertEqual(calls["n"], 3)
            self.assertGreater(renewed.expires_at_ms, grant.expires_at_ms)
        finally:
            self.client._request_json = orig


    def test_ordered_index_version_guard_end_to_end(self) -> None:
        ns = "py_ordver_guard"
        idx = "by_member"
        empty = self.client.query_ordered_index(ns, idx)
        self.assertEqual(empty["entries"], [])
        self.assertEqual(empty["index_version"], 0)

        # Guarded tx against untouched index_version=0 succeeds and bumps to 1.
        self.client.commit_tx(
            ordered_index_guards=[{"namespace": ns, "index_id": idx, "expected_version": 0}],
            mutations=[{
                "namespace": ns,
                "key": "m1",
                "value": b"one",
                "ordered_indexes": [{"index_id": idx, "sort_key": "001", "summary": "m1"}],
            }],
            ack="Flush",
        )
        after_first = self.client.query_ordered_index(ns, idx)
        self.assertEqual(after_first["index_version"], 1)
        self.assertEqual(len(after_first["entries"]), 1)

        # Independent native PUT mutating the ordered index advances index_version to 2.
        self.client.put(
            ns,
            "m2",
            b"two",
            ack="Flush",
            ordered_indexes=[{"index_id": idx, "sort_key": "002", "summary": "m2"}],
        )
        after_native = self.client.query_ordered_index(ns, idx)
        self.assertEqual(after_native["index_version"], 2)

        # Stale transaction carrying expected_version=1 MUST be rejected with Conflict!
        with self.assertRaises(MembusConflictError):
            self.client.commit_tx(
                ordered_index_guards=[{"namespace": ns, "index_id": idx, "expected_version": 1}],
                mutations=[{"namespace": ns, "key": "stale_tx_out", "value": b"nope"}],
                ack="Flush",
            )
        self.assertIsNone(self.client.get(ns, "stale_tx_out"))

        # Fresh transaction carrying expected_version=2 commits cleanly.
        self.client.commit_tx(
            ordered_index_guards=[{"namespace": ns, "index_id": idx, "expected_version": 2}],
            mutations=[{"namespace": ns, "key": "fresh_tx_out", "value": b"ok"}],
            ack="Flush",
        )
        self.assertEqual(self.client.get(ns, "fresh_tx_out").value, b"ok")


if __name__ == "__main__":
    unittest.main()
