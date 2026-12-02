"""Compare burst and evenly phased HTTP renewals using an isolated Membus resident.

Run with --binary pointing to a built Membus executable and --state-dir pointing
to a fresh directory. JSON output includes one row per trial and the binary digest.
"""

import argparse
import asyncio
import hashlib
import json
import math
import random
from collections import Counter
from pathlib import Path
from time import time_ns

from prefix_scan_bench import isolated_resident


WORKER_COUNTS = (50, 200, 500, 1000)
TTL_MS = 8000
STAGGER_SECONDS = 2.5
START_LEAD_SECONDS = 0.1
MIN_HEADROOM_MS = 1000
SETUP_CONCURRENCY = 24
REQUEST_TIMEOUT_SECONDS = 10


def wall_ms():
    return time_ns() // 1_000_000


async def request(connection, port, method, path, payload=None):
    # The resident sends fixed-length JSON replies. Each connection has one caller.
    reader, writer = connection
    body = json.dumps(payload, separators=(",", ":")).encode() if payload is not None else b""
    headers = (
        f"{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
        f"Content-Type: application/json\r\nContent-Length: {len(body)}\r\n\r\n"
    ).encode()
    async with asyncio.timeout(REQUEST_TIMEOUT_SECONDS):
        writer.write(headers + body)
        await writer.drain()
        head = await reader.readuntil(b"\r\n\r\n")
        status_line, *lines = head.rstrip(b"\r\n").split(b"\r\n")
        response_headers = dict(line.lower().split(b":", 1) for line in lines)
        raw = await reader.readexactly(int(response_headers[b"content-length"]))
    return int(status_line.split()[1]), json.loads(raw)


def p99_ms(durations):
    return round(sorted(durations)[math.ceil(len(durations) * 0.99) - 1] * 1000, 3) if durations else None


def peak_overlap(attempts):
    events = [(start, 1) for start, _, _ in attempts] + [(end, -1) for _, end, _ in attempts]
    active = peak = 0
    for _, delta in sorted(events):
        active += delta
        peak = max(peak, active)
    return peak


async def renew(port, worker, connection, grant, scheduled):
    loop = asyncio.get_running_loop()
    data = {key: grant[key] for key in ("namespace", "resource", "holder", "generation", "token")}
    data["ttl_ms"] = TTL_MS
    expiry = grant["expires_at_ms"]
    rng = random.Random(worker)
    attempts = []
    await asyncio.sleep(max(0, scheduled - loop.time()))
    while True:
        start = loop.time()
        status, reply = await request(connection, port, "POST", "/v2/leases/renew", data)
        end = loop.time()
        if status == 200:
            if any(reply[key] != grant[key] for key in data if key != "ttl_ms") or reply["expires_at_ms"] <= expiry:
                raise RuntimeError(f"worker {worker}: renewal changed lease identity or failed to extend TTL")
            attempts.append((start, end, "ok"))
            return attempts, reply["expires_at_ms"]
        if status == 404 and reply.get("error") == "not_found" and wall_ms() >= expiry:
            attempts.append((start, end, "expired"))
            return attempts, None
        if status != 503 or reply.get("error") != "busy":
            raise RuntimeError(f"worker {worker}: HTTP {status}, {reply.get('error')}")
        attempts.append((start, end, "busy"))
        if wall_ms() >= expiry:
            return attempts, None
        # Spread retries too, while bounding the wait by the last known deadline.
        backoff = min(0.25, 0.01 * 2 ** min(5, len(attempts) - 1))
        await asyncio.sleep(min(rng.uniform(backoff, 2 * backoff), max(0, expiry - wall_ms()) / 1000))


async def trial(port, workers, staggered, repetition):
    mode = "staggered" if staggered else "synchronized"
    namespace = f"renewal-bench-{repetition}-{workers}-{mode}"
    span = STAGGER_SECONDS if staggered else 0
    loop = asyncio.get_running_loop()
    connections = []
    gate = asyncio.Semaphore(SETUP_CONCURRENCY)

    async def acquire(worker):
        async with gate:
            connection = await asyncio.wait_for(asyncio.open_connection("127.0.0.1", port), REQUEST_TIMEOUT_SECONDS)
            connections.append(connection)
            data = {
                "namespace": namespace,
                "resource": f"worker-{worker}",
                "holder": f"logical-{worker}",
                "ttl_ms": TTL_MS,
            }
            status, result = await request(connection, port, "POST", "/v2/leases/acquire", data)
            if status != 200:
                raise RuntimeError(f"setup for worker {worker}: HTTP {status}, {result.get('error')}")
            return connection, result

    async def verify(connection, grant, renewed_expiry):
        if renewed_expiry is None:
            await asyncio.sleep(max(0, grant["expires_at_ms"] + 25 - wall_ms()) / 1000)
        async with gate:
            path = f"/v2/leases/{grant['namespace']}/{grant['resource']}"
            status, reply = await request(connection, port, "GET", path)
        if renewed_expiry is None:
            if status != 404 or reply.get("error") != "not_found":
                raise RuntimeError(f"{path}: expected expired lease, got HTTP {status}")
            return
        if (status != 200 or reply.get("generation") != grant["generation"]
                or reply.get("holder") != grant["holder"] or reply.get("expires_at_ms") != renewed_expiry):
            raise RuntimeError(f"{path}: renewed lease readback mismatch, HTTP {status}")

    try:
        async with asyncio.TaskGroup() as setup:
            grants = [setup.create_task(acquire(worker)) for worker in range(workers)]
        grants = [task.result() for task in grants]
        headroom = min(grant["expires_at_ms"] for _, grant in grants) - wall_ms()
        if headroom < (START_LEAD_SECONDS + span) * 1000 + MIN_HEADROOM_MS:
            raise RuntimeError(f"{namespace}: inadequate TTL remaining after acquiring leases ({headroom} ms)")
        start = loop.time() + START_LEAD_SECONDS
        async with asyncio.TaskGroup() as requests:
            runs = [
                requests.create_task(renew(port, worker, connection, grant, start + span * worker / workers))
                for worker, (connection, grant) in enumerate(grants)
            ]
        results = [task.result() for task in runs]
        async with asyncio.TaskGroup() as checks:
            for (connection, grant), (_, expiry) in zip(grants, results, strict=True):
                checks.create_task(verify(connection, grant, expiry))
    finally:
        for _, writer in connections:
            writer.close()
        await asyncio.gather(*(writer.wait_closed() for _, writer in connections), return_exceptions=True)

    first = [attempts[0] for attempts, _ in results]
    attempts = [attempt for worker_attempts, _ in results for attempt in worker_attempts]
    outcome = Counter(status for _, _, status in attempts)
    first_start = min(begin for begin, _, _ in first)
    return {
        "workers": workers,
        "mode": mode,
        "repetition": repetition,
        "remaining_ttl_at_start_ms": headroom,
        "first_send_spread_ms": round((max(begin for begin, _, _ in first) - first_start) * 1000, 3),
        "peak_first_attempt_overlap": peak_overlap(first),
        "peak_attempt_overlap": peak_overlap(attempts),
        "attempts": len(attempts),
        "busy_replies": outcome["busy"],
        "p99_attempt_ms": p99_ms([end - begin for begin, end, _ in attempts]),
        "p99_successful_attempt_ms": p99_ms([end - begin for begin, end, status in attempts if status == "ok"]),
        "p99_successful_worker_ms": p99_ms([
            worker_attempts[-1][1] - worker_attempts[0][0]
            for worker_attempts, expiry in results if expiry is not None
        ]),
        "renewed": outcome["ok"],
        "expired_leases": sum(expiry is None for _, expiry in results),
    }


async def run(port, worker_counts, repetitions, binary_sha256):
    health = await asyncio.open_connection("127.0.0.1", port)
    try:
        status, resident = await request(health, port, "GET", "/v2/health")
        if status != 200:
            raise RuntimeError(f"isolated resident health: HTTP {status}")
    finally:
        health[1].close()
        await health[1].wait_closed()
    print(json.dumps({
        "format": "membus-lease-renewal-bench/1",
        "binary_sha256": binary_sha256,
        "resident_epoch": resident["epoch"],
        "ttl_ms": TTL_MS,
        "stagger_window_ms": STAGGER_SECONDS * 1000,
        "setup_concurrency": SETUP_CONCURRENCY,
        "worker_counts": worker_counts,
        "repetitions": repetitions,
    }), flush=True)
    for repetition in range(1, repetitions + 1):
        for index, workers in enumerate(worker_counts):
            staggered_first = (index + repetition) % 2 == 0
            for staggered in (staggered_first, not staggered_first):
                result = await trial(port, workers, staggered, repetition)
                print(json.dumps(result), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True, type=Path)
    parser.add_argument("--state-dir", required=True, type=Path)
    parser.add_argument("--workers", nargs="+", type=int, default=WORKER_COUNTS)
    parser.add_argument("--repetitions", type=int, default=2)
    args = parser.parse_args()
    if args.repetitions < 1 or min(args.workers) < 1 or len(set(args.workers)) != len(args.workers):
        parser.error("repetitions and workers must be positive, and worker counts must be distinct")
    with args.binary.open("rb") as binary:
        digest = hashlib.file_digest(binary, "sha256").hexdigest()
    with isolated_resident(args.binary, args.state_dir) as port:
        asyncio.run(run(port, args.workers, args.repetitions, digest))


if __name__ == "__main__":
    main()
