"""Measure prefix-scan wire formats and key enumeration on an isolated resident."""

import argparse
import base64
from contextlib import closing, contextmanager
import hashlib
import http.client
import json
import math
import multiprocessing
from pathlib import Path
import subprocess
import threading
from time import perf_counter_ns, sleep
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
def isolated_resident(binary, state_dir, reopen=False):
    """Start a resident on an OS-assigned loopback port and yield that port."""
    if not reopen:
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


# Live oulipoly-swarm records/ on 2026-12-01: 5,163 keys of about 54 bytes, 8.3% of
# values above the 16 KiB blob threshold, about 38 MB of values in total.
TAIL_KEYS = 5_163
PRESSURE = "x-membus-rpc-pressure"


def tail_fixture():
    for i in range(TAIL_KEYS):
        key = f"{PREFIX}ws-agy-r{i % 17:02}-tail-latency-qualification-{i:06}".encode()
        yield key, hashlib.shake_256(key).digest(45_000 if i % 12 == 0 else 3_400)


def cursor_after(raw):
    """Read `next_cursor` from a default-format page without decoding its records."""
    tail = raw[raw.rindex(b'"next_cursor":'):]
    cursor = json.loads(b"{" + tail)["next_cursor"]
    return base64.b64encode(bytes(cursor)).decode() if cursor else None


def load_scanner(port, stop, pages):
    """Whole-namespace default-format scans at 1 MiB pages, the live misuse shape."""
    with connect(port, timeout=120) as conn:
        after = None
        while not stop.is_set():
            query = dict(namespace=NAMESPACE, limit=256, max_bytes=1_048_576)
            if after:
                query["after_key_b64"] = after
            conn.request("POST", "/v2/scan/prefix", encode(query), {"Content-Type": "application/json"})
            response = conn.getresponse()
            raw = response.read()
            if response.status != 200:
                raise RuntimeError(f"load scan: HTTP {response.status}")
            after = cursor_after(raw)
            with pages.get_lock():
                pages.value += 1


def load_writer(port, stop, writes):
    with connect(port, timeout=120) as conn:
        i = 0
        while not stop.is_set():
            key = f"{PREFIX}zz-writer-{i % 64:03}".encode()
            value = hashlib.shake_256(key + bytes([i % 251])).digest(7_500)
            put(conn, key, value)
            i += 1
            with writes.get_lock():
                writes.value += 1
            sleep(0.005)


def background_load(port, scanners):
    """Load runs in separate processes so it cannot starve the measuring client."""
    stop = multiprocessing.Event()
    pages, writes = multiprocessing.Value("q", 0), multiprocessing.Value("q", 0)
    workers = [multiprocessing.Process(target=load_scanner, args=(port, stop, pages), daemon=True)
               for _ in range(scanners)]
    workers.append(multiprocessing.Process(target=load_writer, args=(port, stop, writes), daemon=True))
    for worker in workers:
        worker.start()
    return stop, workers, pages, writes


def tail_page(conn, sample, after):
    """One keys-only page with client clocks and the resident's pressure clocks."""
    query = dict(namespace=NAMESPACE, prefix_utf8=PREFIX, limit=4096, max_bytes=262_144,
                 projection=KEYS, after_key_b64=after)
    conn.request("POST", "/v2/scan/prefix", encode(query), {"Content-Type": "application/json", PRESSURE: "1"})
    response = conn.getresponse()
    sample.mark("http_headers_ns")
    raw = response.read()
    sample.mark("http_payload_ns")
    if response.status != 200:
        raise RuntimeError(f"keys page: HTTP {response.status}")
    result = json.loads(raw)
    assert result["projection"] == KEYS
    keys = [base64.b64decode(row["key"], validate=True) for row in result["records"]]
    meter = json.loads(response.getheader(PRESSURE))
    clocks = {name: meter.get(name) for name in ("queue_ns", "snapshot_ns", "storage_ns", "encode_ns", "service_ns")}
    server_ns = (meter["queue_ns"] or 0) + (meter["service_ns"] or 0)
    clocks["transport_ns"] = max(0, sample.stages["http_headers_ns"] - server_ns) + sample.stages["http_payload_ns"]
    sample.stages.clear()
    return keys, result["next_cursor"], len(raw), clocks


def benchmark_tail(args):
    with isolated_resident(args.binary, args.state_dir) as port, connect(port) as conn:
        for key, raw in tail_fixture():
            put(conn, key, raw)
    expected = sorted(key for key, _ in tail_fixture())
    writer_prefix = f"{PREFIX}zz-writer-".encode()

    # Reopening flushes the recovered memtables, so large values sit in blob files
    # and records in SST files, as on a long-running resident.
    enumerations = []
    with isolated_resident(args.binary, args.state_dir, reopen=True) as port:
        stop, workers, pages, writes = background_load(port, args.load_threads)
        try:
            sleep(1.0)
            with connect(port, timeout=120) as conn:
                for i in range(args.pairs + 2):
                    sample = Sample()
                    keys, after, wire, page_clocks = [], None, 0, []
                    while True:
                        batch, after, size, clocks = tail_page(conn, sample, after)
                        keys += batch
                        wire += size
                        page_clocks.append(dict(keys=len(batch), **clocks))
                        if after is None:
                            break
                    total_ns = perf_counter_ns() - sample.started
                    listed = [key for key in keys if not key.startswith(writer_prefix)]
                    assert listed == expected and keys == sorted(set(keys)), "enumeration changed"
                    if i >= 2:
                        enumerations.append(dict(total_ns=total_ns, wire_bytes=wire, pages=page_clocks))
        finally:
            stop.set()
            for worker in workers:
                worker.join(timeout=120)
        counts = dict(scan_pages=pages.value, writes=writes.value)

    def phase(name, quantile):
        values = sorted(p[name] for e in enumerations for p in e["pages"] if p[name] is not None)
        return values[math.ceil(len(values) * quantile) - 1] if values else None

    phases = ("queue_ns", "snapshot_ns", "storage_ns", "encode_ns", "service_ns", "transport_ns")
    return dict(keys=TAIL_KEYS, samples=len(enumerations), load_threads=args.load_threads, load=counts,
                p50_enumeration=nearest_rank(enumerations, "total_ns", 0.50),
                p95_enumeration=nearest_rank(enumerations, "total_ns", 0.95),
                page_p50={name: phase(name, 0.50) for name in phases},
                page_p95={name: phase(name, 0.95) for name in phases})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True, type=Path)
    parser.add_argument("--state-dir", required=True, type=Path, help="new directory for the isolated resident")
    parser.add_argument("--fixture", type=Path, help="optional saved legacy scan page with 32 native heads")
    parser.add_argument("--expected-cut", help="SHA-256 of the ordered native (ID, digest) pairs")
    parser.add_argument("--pairs", type=int, default=100)
    parser.add_argument("--case", choices=("pinned", "enumeration", "tail"), default="pinned")
    parser.add_argument("--load-threads", type=int, default=8,
                        help="concurrent whole-namespace scanners for --case tail")
    parser.add_argument("--check", action="store_true", help="enforce wire and latency thresholds")
    args = parser.parse_args()
    if args.pairs < 1:
        parser.error("--pairs must be positive")
    if args.case == "tail":
        result = benchmark_tail(args)
    else:
        with isolated_resident(args.binary, args.state_dir) as port, connect(port) as conn:
            result = (benchmark_enumeration if args.case == "enumeration" else benchmark)(args, conn)
    print(json.dumps(result, indent=2))
    if args.case == "tail":
        p95 = result["p95_enumeration"]
        if args.check and not (len(p95["pages"]) == 2 and p95["total_ns"] <= 300_000_000):
            raise SystemExit("matched-cardinality enumeration p95 over 300 ms under load")
        return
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
