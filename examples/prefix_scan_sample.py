"""Timed scan requests, isolated resident lifetime and wire-format validation."""

import base64
from contextlib import closing, contextmanager
from dataclasses import asdict
import hashlib
import http.client
import json
from pathlib import Path
import subprocess
import sys
from time import perf_counter_ns
from urllib.parse import quote_from_bytes

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "clients" / "python"))
from membus_v2_client import MembusClient, MembusError


NAMESPACE = "prefix-bench"
PREFIX = "records/"
KEYS = "keys-base64/1"
RECORDS = "records-base64/1"
PRESSURE = "x-membus-rpc-pressure"


def _require(condition, message):
    """Enforce a benchmark invariant even under python -O / PYTHONOPTIMIZE."""
    if not condition:
        raise RuntimeError(message)


def encode(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


def encode_native(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def native_pin(raw):
    record = json.loads(raw)
    digest = record.pop("sha256")
    if record["format"] != "g60-agent-system/0.1" or sha(encode_native(record)) != digest:
        raise ValueError("invalid native record digest or format")
    return record["id"], digest


def fixture(path):
    if path:
        rows = json.loads(path.read_bytes())["records"]
        return [(bytes(row["key"]), bytes(row["value"])) for row in rows]
    rows = []
    for i in range(32):
        ident = f"head-{i:02}"
        record = {"id": ident, "format": "g60-agent-system/0.1", "content": {"text": ""}}
        width = 215_000 // 32 + (i < 215_000 % 32)
        available = width - len(encode_native(dict(record, sha256="0" * 64)))
        record["content"]["text"] = ("Pinned coordination evidence. " * available)[:available]
        raw = encode_native(dict(record, sha256=sha(encode_native(record))))
        rows.append(((PREFIX + ident).encode(), raw))
    return rows


@contextmanager
def isolated_resident(binary, state_dir, reopen=False, *, env=None):
    """Start a resident on an OS-assigned loopback port and yield that port."""
    if not reopen:
        state_dir.mkdir()
    with subprocess.Popen(
        [binary.resolve(), "serve", "--data-dir", state_dir.resolve(), "--http-listen", "127.0.0.1:0"],
        stdout=subprocess.PIPE,
        env=env,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    ) as process:
        try:
            bound = process.stdout.readline().decode().strip()
            if not bound.startswith("listening http=127.0.0.1:"):
                raise RuntimeError(f"isolated resident failed to bind: {bound!r}")
            yield int(bound.rsplit(":", 1)[1])
        finally:
            process.terminate()
            process.wait(timeout=15)


def connect(port, timeout=15):
    return closing(http.client.HTTPConnection("127.0.0.1", port, timeout=timeout))


class Sample:
    def __init__(self):
        self.started = perf_counter_ns()
        self.last = self.started
        self.stages = {}
        self.wire_bytes = 0

    def mark(self, name):
        end = perf_counter_ns()
        self.stages[name] = self.stages.get(name, 0) + end - self.last
        self.last = end

    def request(self, conn, method, path, body=None, *, extra_headers=None, max_response_bytes=None):
        headers = dict(extra_headers or {})
        if body is not None:
            headers["Content-Type"] = "application/json"
        conn.request(method, path, body, headers)
        response = conn.getresponse()
        self.mark("http_headers_ns")
        self.response_headers = response.headers
        raw = response.read(None if max_response_bytes is None else max_response_bytes + 1)
        self.mark("http_payload_ns")
        if max_response_bytes is not None and len(raw) > max_response_bytes:
            raise MembusError(response.status, "response_too_large", "scan exceeds wire budget")
        if response.status != 200:
            raise RuntimeError(f"{method} {path}: HTTP {response.status}")
        self.wire_bytes += len(raw)
        result = json.loads(raw)
        self.mark("outer_decode_ns")
        return result


class ScanClient(MembusClient):
    """Use the typed scan API with the benchmark's timed keep-alive transport."""

    def __init__(self, conn, sample, *, pressure=False):
        super().__init__(f"http://{conn.host}:{conn.port}")
        self.conn = conn
        self.sample = sample
        self.pressure = {PRESSURE: "1"} if pressure else None

    def _request_json(self, method, path, payload=None, *, extra_headers=None, max_response_bytes=None):
        return self.sample.request(
            self.conn, method, path, encode(payload), extra_headers=self.pressure or extra_headers,
            max_response_bytes=max_response_bytes,
        )


def kv_path(key):
    return f"/v2/kv/{NAMESPACE}/{quote_from_bytes(key, safe='/')}"


def put(conn, key, raw):
    return Sample().request(conn, "PUT", kv_path(key), encode({"value_b64": base64.b64encode(raw).decode()}))


def scan(conn, sample, projection):
    client = ScanClient(conn, sample)
    if projection == KEYS:
        page = client.scan_prefix_keys(NAMESPACE, PREFIX, limit=32, max_bytes=4_000_000)
        keys, records = list(page.records), []
    else:
        page = client.scan_prefix(NAMESPACE, PREFIX, limit=32, max_bytes=4_000_000,
                                  compact=projection == RECORDS)
        keys = [row.key for row in page.records]
        records = [(row.key, row.value, asdict(row.meta)) for row in page.records]
    sample.mark("byte_conversion_ns")
    return (keys, page.next_cursor, page.truncated, page.snapshot_seq), records


def prove(conn, sample, keys, records, pin, budget):
    key = keys[0]
    sample.mark("proof_selection_ns")
    if records:
        actual_key, raw, meta = records[0]
    else:
        row = sample.request(conn, "GET", kv_path(key))
        actual_key, raw, meta = bytes(row["key"]), bytes(row["value"]), row["meta"]
        sample.mark("byte_conversion_ns")
    if len(raw) > budget:
        raise ValueError("proof exceeds budget")
    sample.mark("proof_selection_ns")
    actual = (actual_key, meta["version"], native_pin(raw), sha(raw))
    if key != actual_key or actual != pin:
        raise ValueError("stale proof pin")
    sample.mark("native_validation_ns")
    return actual


def run(conn, projection, pin, budget):
    sample = Sample()
    page, records = scan(conn, sample, projection)
    scan_bytes = sample.wire_bytes
    result = prove(conn, sample, page[0], records, pin, budget) if pin else records
    return dict(total_ns=sample.last - sample.started, wire_bytes=sample.wire_bytes,
                scan_wire_bytes=scan_bytes, **sample.stages), (page, result)
