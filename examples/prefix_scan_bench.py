"""Measure prefix-scan wire formats and key enumeration on an isolated resident."""

import argparse
import base64
from contextlib import closing, contextmanager
import hashlib
import http.client
import json
import math
from pathlib import Path
import subprocess
from time import perf_counter_ns
from urllib.parse import quote_from_bytes


NAMESPACE = "prefix-bench"
PREFIX = "records/"
KEYS = "keys-base64/1"
RECORDS = "records-base64/1"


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
def isolated_connection(binary, state_dir):
    state_dir.mkdir()
    with subprocess.Popen(
        [binary.resolve(), "serve", "--data-dir", state_dir.resolve(), "--http-listen", "127.0.0.1:0"],
        stdout=subprocess.PIPE,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    ) as process:
        try:
            bound = process.stdout.readline().decode().strip()
            if not bound.startswith("listening http=127.0.0.1:"):
                raise RuntimeError(f"isolated resident failed to bind: {bound!r}")
            with closing(http.client.HTTPConnection("127.0.0.1", int(bound.rsplit(":", 1)[1]), timeout=15)) as conn:
                yield conn
        finally:
            process.terminate()
            process.wait(timeout=15)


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

    def request(self, conn, method, path, body=None):
        headers = {"Content-Type": "application/json"} if body is not None else {}
        conn.request(method, path, body, headers)
        response = conn.getresponse()
        self.mark("http_headers_ns")
        raw = response.read()
        self.mark("http_payload_ns")
        if response.status != 200:
            raise RuntimeError(f"{method} {path}: HTTP {response.status}")
        self.wire_bytes += len(raw)
        result = json.loads(raw)
        self.mark("outer_decode_ns")
        return result


def kv_path(key):
    return f"/v2/kv/{NAMESPACE}/{quote_from_bytes(key, safe='/')}"


def put(conn, key, raw):
    return Sample().request(conn, "PUT", kv_path(key), encode({"value_b64": base64.b64encode(raw).decode()}))


def scan(conn, sample, projection):
    query = dict(namespace=NAMESPACE, prefix_utf8=PREFIX, limit=32, max_bytes=4_000_000)
    if projection:
        query["projection"] = projection
    page = sample.request(conn, "POST", "/v2/scan/prefix", encode(query))
    assert page.get("projection") == projection

    def compact(value):
        return base64.b64decode(value, validate=True)

    decode = compact if projection else bytes
    keys = [decode(row["key"]) for row in page["records"]]
    cursor = decode(page["next_cursor"]) if page["next_cursor"] is not None else None
    records = []
    if projection != KEYS:
        records = [(key, decode(row["value"]), row["meta"]) for key, row in zip(keys, page["records"], strict=True)]
    sample.mark("byte_conversion_ns")
    return (keys, cursor, page["truncated"], page["snapshot_seq"]), records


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


def nearest_rank(samples, field, quantile):
    return sorted(samples, key=lambda sample: sample[field])[math.ceil(len(samples) * quantile) - 1]


def compare(conn, pairs, projection, pin=None, budget=None):
    baseline, treatment = [], []
    for i in range(pairs + 4):
        order = (None, projection) if i % 2 == 0 else (projection, None)
        first, second = [run(conn, arm, pin, budget) for arm in order]
        assert first[1] == second[1], "wire format changed the page or proof"
        if i >= 4:
            old, new = (first[0], second[0]) if i % 2 == 0 else (second[0], first[0])
            baseline.append(old)
            treatment.append(new)

    def summary(samples):
        return dict(p50_request=nearest_rank(samples, "total_ns", 0.5),
                    p95_request=nearest_rank(samples, "total_ns", 0.95),
                    p95_outer_decode_ns=nearest_rank(samples, "outer_decode_ns", 0.95)["outer_decode_ns"])

    old, new = summary(baseline), summary(treatment)
    return dict(legacy=old, candidate=new,
                wire_ratio=new["p95_request"]["wire_bytes"] / old["p95_request"]["wire_bytes"],
                outer_decode_p95_ratio=new["p95_outer_decode_ns"] / old["p95_outer_decode_ns"],
                total_p95_ratio=new["p95_request"]["total_ns"] / old["p95_request"]["total_ns"])


def expect_refusal(conn, pin, budget, error):
    for projection in (None, KEYS):
        try:
            run(conn, projection, pin, budget)
        except ValueError as exc:
            if str(exc) != error:
                raise
        else:
            raise AssertionError(f"accepted {error}")


def benchmark(args, conn):
    rows = fixture(args.fixture)
    keys = [key for key, _ in rows]
    pins = [native_pin(raw) for _, raw in rows]
    cut = sha(encode(pins))
    assert keys == [(PREFIX + ident).encode() for ident, _ in pins] == sorted(set(keys))
    assert len(rows) == 32 and (args.expected_cut is None or cut == args.expected_cut)
    versions = [put(conn, key, raw)["versions"][0] for key, raw in rows]
    put(conn, keys[-1] + b"~", b"next page")
    page, records = scan(conn, Sample(), None)
    assert page[:3] == (keys, keys[-1], True)
    assert [(key, raw) for key, raw, _ in records] == rows

    key, raw = rows[0]
    pin = (key, versions[0], pins[0], sha(raw))
    budget = len(raw)
    compact = compare(conn, args.pairs, RECORDS)
    projected = compare(conn, args.pairs, KEYS, pin, budget)
    expect_refusal(conn, pin, budget - 1, "proof exceeds budget")
    put(conn, key, raw)
    expect_refusal(conn, pin, budget, "stale proof pin")
    return dict(cut_sha256=cut, pairs=args.pairs, stored_value_bytes=sum(len(raw) for _, raw in rows),
                proof_digest=pins[0][1], proof_budget_bytes=budget, compact=compact,
                projected_with_hydration=projected, stale_and_over_budget_refused=True)


def benchmark_enumeration(args, conn):
    keys = [(PREFIX + f"{i:025}").encode() for i in range(4_500)]
    for key in keys:
        put(conn, key, hashlib.shake_256(key).digest(7_500))

    def page(sample, max_bytes, after=None):
        query = dict(namespace=NAMESPACE, prefix_utf8=PREFIX, limit=4096,
                     max_bytes=max_bytes, projection=KEYS, after_key_b64=after)
        result = sample.request(conn, "POST", "/v2/scan/prefix", encode(query))
        projection = result.get("projection")
        if projection == KEYS:
            decoded = [base64.b64decode(row["key"], validate=True) for row in result["records"]]
        else:
            assert projection is None
            decoded = [bytes(row["key"]) for row in result["records"]]
        if result["truncated"]:
            cursor = result["next_cursor"]
            assert cursor is not None and decoded
            if projection is None:
                cursor = base64.b64encode(bytes(cursor)).decode()
            assert base64.b64decode(cursor, validate=True) == decoded[-1]
        else:
            assert result["next_cursor"] is None
            cursor = None
        sample.mark("page_decode_ns")
        return decoded, cursor, projection

    def summarize(sample, rows, sizes, projection):
        return dict(total_ns=sample.last - sample.started, wire_bytes=sample.wire_bytes,
                    keys=rows, pages=len(sizes), first_page_keys=sizes[0],
                    projection=projection, **sample.stages)

    single_page = []
    for _ in range(min(10, args.pairs)):
        sample = Sample()
        try:
            decoded, _, projection = page(sample, 1_048_576)
        except TimeoutError:
            single_page.append(dict(timeout_ms=(perf_counter_ns() - sample.started) / 1e6))
            conn.close()
            break
        assert decoded and decoded == keys[:len(decoded)]
        single_page.append(summarize(sample, len(decoded), [len(decoded)], projection))

    enumerations = []
    for i in range(args.pairs + 2):
        sample = Sample()
        decoded, after, projection = page(sample, 262_144)
        sizes = [len(decoded)]
        while after is not None:
            batch, after, mode = page(sample, 262_144, after)
            assert batch and mode == projection and len(decoded) < len(keys)
            sizes.append(len(batch))
            decoded.extend(batch)
        assert decoded == keys
        if i >= 2:
            enumerations.append(summarize(sample, len(decoded), sizes, projection))
    return dict(stored_value_bytes=4_500 * 7_500, samples=args.pairs,
                p50_enumeration=nearest_rank(enumerations, "total_ns", 0.50),
                p95_enumeration=nearest_rank(enumerations, "total_ns", 0.95),
                single_page_1_mib=single_page)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True, type=Path)
    parser.add_argument("--state-dir", required=True, type=Path, help="new directory for the isolated resident")
    parser.add_argument("--fixture", type=Path, help="optional saved legacy scan page with 32 native heads")
    parser.add_argument("--expected-cut", help="SHA-256 of the ordered native (ID, digest) pairs")
    parser.add_argument("--pairs", type=int, default=100)
    parser.add_argument("--case", choices=("pinned", "enumeration"), default="pinned")
    parser.add_argument("--check", action="store_true", help="enforce wire and latency thresholds")
    args = parser.parse_args()
    if args.pairs < 1:
        parser.error("--pairs must be positive")
    with isolated_connection(args.binary, args.state_dir) as conn:
        result = (benchmark_enumeration if args.case == "enumeration" else benchmark)(args, conn)
    print(json.dumps(result, indent=2))
    if args.case == "enumeration":
        p50 = result["p50_enumeration"]
        if args.check and not (
            p50["projection"] == KEYS and p50["first_page_keys"] == 4096
            and p50["pages"] == 2 and p50["total_ns"] <= 300_000_000
            and all(sample.get("projection") == KEYS and sample["keys"] == 4096
                    for sample in result["single_page_1_mib"])
        ):
            raise SystemExit("key enumeration thresholds missed")
        return
    compact = result["compact"]
    projected = result["projected_with_hydration"]
    if args.check and not (compact["wire_ratio"] <= 0.5 and compact["outer_decode_p95_ratio"] <= 0.25
                           and projected["wire_ratio"] <= 0.5 and projected["total_p95_ratio"] <= 0.75):
        raise SystemExit("prefix scan reduction thresholds missed")


if __name__ == "__main__":
    main()
