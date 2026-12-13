"""Measure bounded counter bursts on a private resident with native WAL tracing."""

import argparse
import base64
from collections import defaultdict, deque
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, ExitStack
import hashlib
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import random
import re
import sys
from threading import Barrier
from time import monotonic, perf_counter_ns, sleep

from counter_batch_probe.prepare import archived_instrumentation_digest
from counter_batch_trace import SystemViolation, histogram, need, number, score, violate
from prefix_scan_bench import isolated_resident


PAIRS = 21
UNITS = 500
WIDTHS = (1, 25)
NAMESPACE = "counter-bench"
HOT_KEY = "key-hot"
TIMEOUT = 30
REPLAY_HEADER = "x-membus-idempotent-replay"


def schedule(seed):
    rng = random.Random(seed)
    for pair in range(1, PAIRS + 1):
        for mode in rng.sample(("hot", "disjoint"), 2):
            for width in rng.sample(WIDTHS, 2):
                yield pair, mode, width


def request(conn, method, path, payload=None, token=None):
    headers = {"Content-Type": "application/json"}
    if token is not None:
        headers["X-Membus-Idempotency-Key"] = token
    conn.request(method, path, json.dumps(payload) if payload is not None else None, headers)
    response = conn.getresponse()
    raw = response.read(8193)
    acknowledged = perf_counter_ns()
    need(not response.will_close and len(raw) <= 8192, f"invalid HTTP response for {path}")
    replay = response.getheader(REPLAY_HEADER)
    need(replay in (None, "true"), "invalid replay header")
    return response.status, replay == "true", json.loads(raw), acknowledged


def kv(key):
    return f"/v2/kv/{NAMESPACE}/{key}"


def add(conn, key, width, token):
    return request(conn, "POST", kv(key), {"op": "fetch_add", "amount": width, "max_cap": UNITS,
                                           "ack": "Flush"}, token)


def readback(conn, key):
    status, replay, row, _ = request(conn, "GET", kv(key))
    need(status == 200 and not replay and bytes(row["key"]) == key.encode(), f"readback failed for {key}")
    raw = bytes(row["value"])
    version = row["meta"]["version"]
    need(re.fullmatch(rb"0|[1-9][0-9]*", raw) and type(version) is int and version > 0,
         f"invalid counter readback for {key}")
    return int(raw), version


def reset(conn, keys):
    versions = {}
    for key in keys:
        status, replay, _, _ = request(conn, "PUT", kv(key), {"value_utf8": "0", "ack": "Flush"})
        need(status == 200 and not replay, f"reset failed for {key}")
        count, version = readback(conn, key)
        need(count == 0, f"reset did not start {key} at zero")
        versions[key] = version
    return versions


def concurrent_adds(pool, connections, jobs, width):
    queue = deque(jobs)
    started = []

    def worker(conn):
        gate.wait()
        replies = []
        while True:
            try:
                key, token = queue.popleft()
            except IndexError:
                return replies
            replies.append((key, token, add(conn, key, width, token)))

    # The barrier action records the client origin before any worker can send.
    gate = Barrier(len(connections) + 1, action=lambda: started.append(perf_counter_ns()), timeout=TIMEOUT)
    futures = [pool.submit(worker, connection) for connection in connections]
    gate.wait()
    return started[0], [reply for pending in futures for reply in pending.result()]


def validate_receipts(replies, reset_versions, width):
    by_key = defaultdict(list)
    for key, token, (status, replay, row, _) in replies:
        violate(
            status == 200 and not replay and row.get("swapped") is True,
            f"mutation failed for {token}: HTTP {status}, replay={replay}, body={row}",
            key=key,
            token=token,
            status=status,
            replay=replay,
            row=row,
        )
        need(type(row["version"]) is int and row["version"] > 0 and type(row["commit_ts_ms"]) is int,
             "missing successful commit metadata")
        by_key[key].append(row)
    violate(
        by_key.keys() == reset_versions.keys(),
        "missing counter receipts",
        expected_keys=sorted(reset_versions.keys()),
        observed_keys=sorted(by_key.keys()),
    )
    versions = set()
    expected = {}
    for key, rows in by_key.items():
        previous = reset_versions[key]
        for i, row in enumerate(sorted(rows, key=lambda row: row["version"])):
            actual, value = (base64.b64decode(row[f], validate=True) for f in ("actual_b64", "value_b64"))
            violate(
                actual == str(i * width).encode()
                and value == str((i + 1) * width).encode()
                and row["actual_version"] == previous
                and row["version"] > previous
                and row["version"] not in versions,
                "non-contiguous or duplicate counter receipt",
                key=key,
                step=i,
                previous_version=previous,
                receipt=row,
            )
            previous = row["version"]
            versions.add(previous)
        expected[key] = (len(rows) * width, previous)
    return sorted(versions), expected


def verify_after_burst(conn, replies, expected, width, mode):
    ordered = sorted(replies, key=lambda reply: reply[2][2]["version"])
    probes = []
    for key, token, (_, _, saved, _) in (ordered[0], ordered[-1]):
        status, replay, row, _ = add(conn, key, width, token)
        violate(
            status == 200 and replay and row == saved,
            "receipt replay changed its original result",
            key=key,
            token=token,
            status=status,
            replay=replay,
            original=saved,
            replayed=row,
        )
        probes.append((status, replay, row["version"]))
    if mode == "hot":
        status, replay, row, _ = add(conn, HOT_KEY, 1, None)
        violate(
            status == 200
            and not replay
            and row.get("swapped") is False
            and row["value_b64"] is None
            and row["commit_ts_ms"] is None
            and row["actual_version"] == expected[HOT_KEY][1]
            and base64.b64decode(row["actual_b64"], validate=True) == str(UNITS).encode(),
            "counter cap did not refuse the extra unit",
            key=HOT_KEY,
            status=status,
            replay=replay,
            row=row,
            expected_version=expected[HOT_KEY][1],
            max_cap=UNITS,
        )
    observed = {key: readback(conn, key) for key in expected}
    violate(
        expected == observed and sum(count for count, _ in observed.values()) == UNITS,
        "final readback disagrees with receipt chain",
        expected={k: list(v) for k, v in expected.items()},
        observed={k: list(v) for k, v in observed.items()},
        expected_total=UNITS,
        observed_total=sum(count for count, _ in observed.values()),
    )
    return probes, {key: count for key, (count, _) in observed.items()}


def trial(pool, connections, pair, mode, width):
    keys = [HOT_KEY] * (UNITS // width) if mode == "hot" else [f"key-{i:03}" for i in range(UNITS // width)]
    jobs = [(key, f"{pair:02}-{mode[0]}-{width:02}-{i:03}") for i, key in enumerate(keys)]
    initial = reset(connections[0], dict.fromkeys(keys))
    started, replies = concurrent_adds(pool, connections, jobs, width)
    need(len(replies) == len(jobs) and {(key, token) for key, token, _ in replies} == set(jobs),
         "missing or duplicate requests")
    versions, expected = validate_receipts(replies, initial, width)
    probes, counts = verify_after_burst(connections[0], replies, expected, width, mode)
    acknowledgements = [reply[3] - started for _, _, reply in replies]
    makespan = max(acknowledgements)
    need(min(acknowledgements) > 0, "invalid client timing")
    return {
        "pair": pair, "mode": mode, "width": width, "versions": versions,
        "replay_versions": [version for _, _, version in probes], "makespan_ns": makespan,
        "first_ack_ns": min(acknowledgements), "useful_units_per_second": UNITS * 1e9 / makespan,
        "status_histogram": histogram(reply[0] for _, _, reply in replies),
        "replay_histogram": histogram(str(reply[1]).lower() for _, _, reply in replies),
        "replay_probe_status_histogram": histogram(status for status, _, _ in probes),
        "replay_probe_histogram": histogram(str(replayed).lower() for _, replayed, _ in probes),
        "final_counts": counts, "final_total": sum(counts.values()),
    }


def collect(args, plan, instrumentation_sha256):
    trace = args.state_dir.resolve() / "wal-events.json"
    env = {**os.environ, "MEMBUS_COUNTER_TRACE": str(trace)}
    with isolated_resident(args.binary, args.state_dir, env=env) as port, ExitStack() as stack:
        pool = stack.enter_context(ThreadPoolExecutor(max_workers=args.pool_width))
        connections = [stack.enter_context(closing(HTTPConnection("127.0.0.1", port, timeout=TIMEOUT)))
                       for _ in range(args.pool_width)]
        for connection in connections:
            status, _, _, _ = request(connection, "GET", "/v2/health")
            need(status == 200, "isolated resident health check failed")
        bursts = []
        for pair, mode, width in plan:
            bursts.append(trial(pool, connections, pair, mode, width))
            print(f"Collected pair {pair}/{PAIRS}, {mode}, width {width}", file=sys.stderr, flush=True)
        trace.with_suffix(".request").touch(exist_ok=False)
        deadline = monotonic() + TIMEOUT
        while not trace.exists() and monotonic() < deadline:
            sleep(0.05)
        need(trace.is_file(), "resident did not return the native WAL trace")
        native = json.loads(trace.read_bytes())
        receipt_limit = native["receipt_limit"]
        need(number(receipt_limit) and receipt_limit >= sum(UNITS // width for _, _, width in plan),
             "resident receipt limit did not cover the complete run")
        return {
            "receipt_limit": receipt_limit,
            **score(bursts, native, args.revision, plan, UNITS, instrumentation_sha256),
        }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--state-dir", type=Path, required=True, help="new private resident directory")
    parser.add_argument("--revision", required=True, help="full audited source commit")
    parser.add_argument("--pool-width", type=int, default=4)
    parser.add_argument("--seed", type=int, default=88918)
    args = parser.parse_args(argv)
    if not re.fullmatch("[0-9a-f]{40}", args.revision) or args.pool_width < 2:
        parser.error("expected a full source commit and a pool width of at least two")
    plan = list(schedule(args.seed))
    with args.binary.open("rb") as binary:
        digest = hashlib.file_digest(binary, "sha256").hexdigest()
    metadata = {
        "revision": args.revision,
        "instrumentation_sha256": None,
        "binary_sha256": digest,
        "ack": "Flush",
        "units": UNITS,
        "seed": args.seed,
        "pool_width": args.pool_width,
        "pairs_per_mode": PAIRS,
    }
    try:
        expected_instrumentation = archived_instrumentation_digest(args.revision)
        metadata["instrumentation_sha256"] = expected_instrumentation
        metrics = collect(args, plan, expected_instrumentation)
    except SystemViolation as error:
        print(json.dumps({**metadata, "verdict": "rejected", "reason": str(error), "evidence": error.evidence}))
        return 3
    except (OSError, ValueError, TypeError, KeyError, RuntimeError) as error:
        print(json.dumps({**metadata, "verdict": "invalid_input", "reason": str(error)}))
        return 2
    print(json.dumps({**metadata, "verdict": "scored", **metrics}, indent=2, allow_nan=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
