"""Ten-scenario chaos suite for the v727902 handoff-proxy reference.

Every scenario drives real HTTP/1.1 traffic through the reference frontend on an
ephemeral loopback port (never the live Membus port) and checks the observer
oracle: zero dropped valid requests, zero lost acknowledged writes, zero
duplicate mutations.  Run directly:  PYTHONUTF8=1 python -m unittest test_handoff_proxy_chaos
"""

from __future__ import annotations

import ast
import http.client
import json
import os
import shutil
import socket
import tempfile
import threading
import time
import unittest
import uuid
from typing import Any

import handoff_proxy_reference as hp
from handoff_proxy_reference import (
    DEADLINE_HEADER,
    FRONTEND_GENERATION_HEADER,
    IDEMPOTENCY_HEADER,
    PRINCIPAL_HEADER,
    STRICT_FIELDS_HEADER,
    AdmissionProfile,
    AmbiguousReply,
    Request,
    build_fixture,
    verify_zero_loss,
)

NS = "chaos"


class Ledger:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.rows: list[dict[str, Any]] = []

    def add(self, row: dict[str, Any]) -> None:
        with self._lock:
            self.rows.append(row)

    def snapshot(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self.rows)


class Client:
    """Retry-disabled raw HTTP/1.1 keep-alive client."""

    def __init__(self, port: int, ledger: Ledger, principal: str = "p1") -> None:
        self.conn = http.client.HTTPConnection("127.0.0.1", port, timeout=60)
        self.ledger = ledger
        self.principal = principal

    def close(self) -> None:
        self.conn.close()

    def local_port(self) -> int:
        assert self.conn.sock is not None
        return self.conn.sock.getsockname()[1]

    def call(self, method: str, path: str, body: Any = None, *, op_id: str | None = None,
             kind: str = "get", deadline_ms: int = 20000, headers: dict[str, str] | None = None,
             expected: tuple[int, ...] = (200,)) -> tuple[int, dict[str, Any], dict[str, str]]:
        h = {PRINCIPAL_HEADER: self.principal, DEADLINE_HEADER: str(deadline_ms)}
        if op_id:
            h[IDEMPOTENCY_HEADER] = op_id
        h.update(headers or {})
        data = None
        if isinstance(body, str):
            data = body.encode("utf-8")
        elif body is not None:
            data = json.dumps(body).encode("utf-8")
            h["Content-Type"] = "application/json"
        t0 = time.monotonic()
        self.conn.request(method, path, body=data, headers=h)
        resp = self.conn.getresponse()
        raw = resp.read()
        latency = time.monotonic() - t0
        doc = json.loads(raw)
        hdrs = {k.lower(): v for k, v in resp.getheaders()}
        self.ledger.add({"op_id": op_id, "kind": kind, "status": resp.status, "body": doc,
                         "principal": self.principal, "expected_statuses": expected,
                         "latency": latency, "deadline": deadline_ms / 1000.0})
        return resp.status, doc, hdrs

    def put(self, key: str, value: str, op_id: str | None = None, **kw: Any):
        op_id = op_id or f"put-{uuid.uuid4().hex}"
        return self.call("PUT", f"/v2/kv/{NS}/{key}", value, op_id=op_id, kind="put", **kw)

    def get(self, key: str, **kw: Any):
        return self.call("GET", f"/v2/kv/{NS}/{key}", kind="get", **kw)

    def op(self, doc: dict[str, Any], op_id: str | None = None, **kw: Any):
        kind = doc["kind"]
        if kind in hp.MUTATING_KINDS and op_id is None:
            op_id = f"{kind}-{uuid.uuid4().hex}"
        return self.call("POST", "/v2/op", doc, op_id=op_id, kind=kind, **kw)


class ChaosBase(unittest.TestCase):
    def setUp(self) -> None:
        self.root = tempfile.mkdtemp(prefix="membus-handoff-")
        self.f = build_fixture(self.root)
        self.ledger = Ledger()
        self.clients: list[Client] = []
        self.hook_threads: list[threading.Thread] = []

    def tearDown(self) -> None:
        for c in self.clients:
            c.close()
        self.f.proxy.stop()
        shutil.rmtree(self.root, ignore_errors=True)

    def client(self, principal: str = "p1") -> Client:
        c = Client(self.f.proxy.port, self.ledger, principal)
        self.clients.append(c)
        return c

    def authority(self) -> hp.SimBackend:
        return self.f.proxy.backends[self.f.proxy.pointer]

    def assert_zero_loss(self, authority: hp.SimBackend | None = None) -> dict[str, int]:
        report = verify_zero_loss(self.ledger.snapshot(), authority or self.authority())
        self.assertEqual(report["dropped"], 0, report)
        self.assertEqual(report["lost_acked"], 0, report)
        self.assertEqual(report["receipt_mismatch"], 0, report)
        self.assertEqual(report["duplicate_mutations"], 0, report)
        for row in self.ledger.snapshot():
            self.assertLess(row["latency"], row["deadline"], row)
        self.assertEqual(self.f.proxy.stats["deadline_missed"], 0)
        self.assertEqual(self.f.proxy.stats["refused_busy"], 0)
        self.assertEqual(self.f.proxy.stats["role_fenced"], 0)
        self.assertEqual(self.f.proxy.stats["unknown_outcome"], 0)
        return report

    def queue_writes_during(self, phase: str, n: int, results: list, prefix: str):
        """Hook: at ``phase`` start ``n`` writers on fresh connections; wait until all are queued."""
        def hook(ctx: dict[str, Any]) -> None:
            def run(i: int) -> None:
                c = self.client()
                results.append(c.put(f"{prefix}-{i}", f"v{i}", op_id=f"{prefix}-{i}"))
            threads = [threading.Thread(target=run, args=(i,)) for i in range(n)]
            for t in threads:
                t.start()
            self.hook_threads.extend(threads)
            self.assertTrue(self.f.proxy.wait_queue_len(n, 15.0), "writers were not queued")
        return hook

    def join_hook_threads(self) -> None:
        while self.hook_threads:
            t = self.hook_threads.pop()
            t.join(30)
            self.assertFalse(t.is_alive(), "hook client thread did not finish")

    def assert_restored_to_a(self, term: int = 1) -> None:
        rec = self.f.control.read_durable()
        self.assertEqual((rec["phase"], rec["holder"], rec["term"]), ("ACTIVE", "A", term))
        self.assertEqual(self.f.guard.holder, "A")
        self.assertEqual(self.f.proxy.pointer, "A")
        self.assertFalse(self.f.proxy.holding)
        self.assertEqual(self.f.a.mode, "active")
        self.assertNotEqual(self.f.b.mode, "active")


class TestChaosScenarios(ChaosBase):

    # S01 / Q1 ------------------------------------------------------------------
    def test_s01_concurrent_reads_writes_across_swap(self) -> None:
        stop = threading.Event()
        problems: list[str] = []
        tx_records: list[tuple[str, str, int]] = []
        incr_acks: list[int] = []
        lock = threading.Lock()

        def worker(w: int) -> None:
            c = self.client(principal=f"w{w}")
            i = 0
            while not stop.is_set():
                key = f"w{w}-k{i}"
                st, body, _ = c.put(key, f"val-{w}-{i}")
                if st != 200:
                    problems.append(f"put {key} {st} {body}")
                    return
                ver = body["version"]
                st, got, _ = c.get(key)
                if st != 200 or got["value"] != f"val-{w}-{i}" or got["version"] != ver:
                    problems.append(f"read-after-ack {key}: {st} {got} expected v{ver}")
                st, inc, _ = c.op({"kind": "incr", "ns": NS, "key": "counter", "delta": 1})
                if st != 200:
                    problems.append(f"incr {st}")
                else:
                    with lock:
                        incr_acks.append(inc["value"])
                if i % 3 == 0:
                    ta, tb = f"w{w}-tx{i}-a", f"w{w}-tx{i}-b"
                    st, txr, _ = c.op({"kind": "tx", "guards": [{"ns": NS, "key": key, "version": ver}],
                                       "ops": [{"op": "put", "ns": NS, "key": ta, "value": "1"},
                                               {"op": "put", "ns": NS, "key": tb, "value": "2"}]})
                    if st != 200 or not txr["committed"]:
                        problems.append(f"tx {st} {txr}")
                    else:
                        with lock:
                            tx_records.append((ta, tb, txr["version"]))
                i += 1

        def await_queue(ctx: dict[str, Any]) -> None:
            self.assertTrue(self.f.proxy.wait_queue_len(4, 15.0))

        workers = [threading.Thread(target=worker, args=(w,)) for w in range(4)]
        for t in workers:
            t.start()
        time.sleep(0.15)
        cuts = []
        for src, dst in (("A", "B"), ("B", "A")):
            res = self.f.owner.handoff(src, dst, hooks={"HOLD": await_queue})
            self.assertEqual(res.outcome, "COMMITTED", res)
            cuts.append(res)
            time.sleep(0.15)
        stop.set()
        for t in workers:
            t.join(60)
        self.assertEqual(problems, [])
        auth = self.authority()
        self.assertEqual(auth.name, "A")
        self.assert_zero_loss(auth)
        # Exactly-once increments: the counter equals the number of acknowledged increments.
        self.assertEqual(int(auth.kv[hp._kv_key(NS, "counter")][0]), len(incr_acks))
        self.assertEqual(sorted(incr_acks), list(range(1, len(incr_acks) + 1)))
        # Atomic two-key transactions: both keys at the tx version.
        for ta, tb, ver in tx_records:
            self.assertEqual(auth.kv[hp._kv_key(NS, ta)][1], ver)
            self.assertEqual(auth.kv[hp._kv_key(NS, tb)][1], ver)
        # One visible authority interval per term; first allocation strictly above F.
        f1, f2 = cuts[0].cut["last_seq"], cuts[1].cut["last_seq"]
        for batch in auth.wal:
            expected = 1 if batch["seq"] <= f1 else (2 if batch["seq"] <= f2 else 3)
            self.assertEqual(batch["term"], expected, batch["seq"])
        self.assertTrue(any(b["term"] == 2 for b in auth.wal), "B never served writes")
        self.assertGreaterEqual(self.f.proxy.queue_peak, 4)
        self.assertEqual([r["term"] for r in self.f.control.history if r["phase"] == "COMMITTED"], [2, 3])

    # S02 / Q2 ------------------------------------------------------------------
    def test_s02_keepalive_partial_upload_and_fresh_connects_survive(self) -> None:
        c1 = self.client()
        st, body, h1 = c1.put("x1", "one", op_id="x1")
        self.assertEqual((st, body["served_by"], h1["x-membus-conn-requests"]), (200, "A", "1"))
        port1 = c1.local_port()
        gen = h1[FRONTEND_GENERATION_HEADER.lower()]

        raw = socket.create_connection(("127.0.0.1", self.f.proxy.port), timeout=60)
        payload = b"half-body!"
        raw.sendall((f"PUT /v2/kv/{NS}/half HTTP/1.1\r\nHost: x\r\n{IDEMPOTENCY_HEADER}: half\r\n"
                     f"{PRINCIPAL_HEADER}: p1\r\n{DEADLINE_HEADER}: 20000\r\n"
                     f"Content-Length: {len(payload)}\r\n\r\n").encode() + payload[:5])
        results: dict[str, Any] = {}

        def hold_hook(ctx: dict[str, Any]) -> None:
            def same_conn() -> None:
                results["x2"] = c1.put("x2", "two", op_id="x2",
                                       headers={"X-Membus-Internal-Term": "99", "X-Membus-Internal-Grant": "A"})
            def fresh_conn() -> None:
                c2 = self.client()
                results["x3"] = c2.put("x3", "three", op_id="x3")
            ts = [threading.Thread(target=same_conn), threading.Thread(target=fresh_conn)]
            for t in ts:
                t.start()
            raw.sendall(payload[5:])
            self.hook_threads.extend(ts)
            self.assertTrue(self.f.proxy.wait_queue_len(3, 15.0))

        res = self.f.owner.handoff("A", "B", hooks={"HOLD": hold_hook})
        self.assertEqual(res.outcome, "COMMITTED", res)
        self.join_hook_threads()
        raw_resp = b""
        while b"\r\n\r\n" not in raw_resp:
            raw_resp += raw.recv(4096)
        head, _, rest = raw_resp.partition(b"\r\n\r\n")
        clen = int([ln.split(b":")[1] for ln in head.split(b"\r\n") if ln.lower().startswith(b"content-length")][0])
        while len(rest) < clen:
            rest += raw.recv(4096)
        raw.close()
        self.assertIn(b" 200 ", head.split(b"\r\n")[0])
        self.assertIn(gen.encode(), head)
        half = json.loads(rest)
        self.ledger.add({"op_id": "half", "kind": "put", "status": 200, "body": half, "principal": "p1",
                         "latency": 0.0, "deadline": 20.0})
        self.assertEqual(half["served_by"], "B")

        st, body, h4 = c1.put("x4", "four", op_id="x4")
        self.assertEqual((st, body["served_by"]), (200, "B"))
        self.assertEqual(h4["x-membus-conn-requests"], "3", "the same accepted connection served 3 requests")
        self.assertEqual(c1.local_port(), port1)
        for key in ("x2", "x3"):
            st, body, hdr = results[key]
            self.assertEqual((st, body["served_by"]), (200, "B"))
            self.assertEqual(hdr[FRONTEND_GENERATION_HEADER.lower()], gen)
        self.assertEqual(h4[FRONTEND_GENERATION_HEADER.lower()], gen)
        self.assertEqual(self.f.proxy.stats["stripped_internal_headers"], 2)
        self.assertEqual(self.f.b.kv[hp._kv_key(NS, "half")][0], "half-body!")
        self.assert_zero_loss()

    # S03 / Q3 ------------------------------------------------------------------
    def test_s03_pinned_scan_continues_on_original_cut(self) -> None:
        c = self.client()
        for k in ("a1", "a2", "a3"):
            self.assertEqual(c.put(k, k.upper())[0], 200)
        st, page, _ = c.op({"kind": "scan", "ns": NS, "prefix": "a", "limit": 1, "pin": True})
        self.assertEqual([it[0] for it in page["items"]], ["a1"])
        pin, seq, cursor = page["snapshot_pin"], page["snapshot_seq"], page["next_cursor"]
        self.assertEqual(c.put("a4", "A4")[0], 200)
        during_hold: dict[str, Any] = {}

        def hold_hook(ctx: dict[str, Any]) -> None:
            # Safe pinned reads continue during HOLD without queueing.
            req = Request("scan", ns=NS, after=cursor, limit=1, pin_id=pin, snapshot_seq=seq,
                          principal="p1", deadline=time.monotonic() + 5)
            during_hold["resp"] = self.f.proxy.submit(req)
            during_hold["queued"] = self.f.proxy.queue_len()

        res = self.f.owner.handoff("A", "B", hooks={"HOLD": hold_hook})
        self.assertEqual(res.outcome, "COMMITTED", res)
        self.assertEqual(during_hold["resp"][0], 200)
        self.assertEqual(during_hold["resp"][1]["items"][0][0], "a2")
        self.assertEqual(during_hold["queued"], 0)
        seen = ["a1"]
        while cursor is not None:
            st, page, _ = c.op({"kind": "scan", "ns": NS, "prefix": "a", "limit": 1, "pin_id": pin,
                                "snapshot_seq": seq, "after": cursor})
            self.assertEqual((st, page["served_by"]), (200, "A"))
            seen += [it[0] for it in page["items"]]
            cursor = page["next_cursor"]
        self.assertEqual(seen, ["a1", "a2", "a3"])
        st, fresh, _ = c.op({"kind": "scan", "ns": NS, "prefix": "a", "limit": 10})
        self.assertEqual([it[0] for it in fresh["items"]], ["a1", "a2", "a3", "a4"])
        self.assertEqual(fresh["served_by"], "B")
        # Only actual expiry yields cut_expired.
        self.f.a.expire_pin(pin)
        st, _, _ = c.op({"kind": "scan", "ns": NS, "prefix": "a", "limit": 1, "pin_id": pin,
                         "snapshot_seq": seq, "after": "a1"}, expected=(410,))
        self.assertEqual(st, 410)
        # Strict fields: a harmless extra field is a recorded 400 with attribution.
        st, err, _ = c.op({"kind": "get", "ns": NS, "key": "a1", "bogus": 1},
                          headers={STRICT_FIELDS_HEADER: "1"}, expected=(400,))
        self.assertEqual((st, err["error"], err["route"], err["field"]), (400, "strict_fields", "/v2/op", "bogus"))
        st, ok, _ = c.op({"kind": "get", "ns": NS, "key": "a1"}, headers={STRICT_FIELDS_HEADER: "1"})
        self.assertEqual((st, ok["value"]), (200, "A1"))
        self.assert_zero_loss()

    # S04 / Q4 ------------------------------------------------------------------
    def test_s04_wal_tail_faults_refuse_promotion_and_healthy_tail_is_exact(self) -> None:
        c = self.client()
        c.op({"kind": "tx", "guards": [], "ops": [{"op": "put", "ns": NS, "key": "t1", "value": "x"},
                                                   {"op": "put", "ns": NS, "key": "t2", "value": "y"}]})
        c.op({"kind": "tx", "guards": [{"ns": NS, "key": "t1", "version": 999}],
              "ops": [{"op": "delete", "ns": NS, "key": "t1"}]})  # guard abort: a logical hole
        c.op({"kind": "incr", "ns": NS, "key": "ctr", "delta": 5})
        c.op({"kind": "incr", "ns": NS, "key": "ctr", "delta": 5})
        c.call("DELETE", f"/v2/kv/{NS}/t2", op_id="del-t2", kind="delete")

        def corrupt(tail):
            tail[1]["ops"] = [{"op": "put", "ns": NS, "key": "evil", "value": "1"}]
            return tail

        def alter_repeat(tail):
            dup = json.loads(json.dumps(tail[0]))
            dup["result"] = {"version": -1}
            dup["sha"] = hp.batch_digest(dup)
            return tail + [dup]

        faults = {
            "drop_batch": (lambda t: t[:1] + t[2:], "tail_gap"),
            "reorder": (lambda t: [t[1], t[0]] + t[2:], "tail_gap"),
            "corrupt_same_seq": (corrupt, "tail_batch_corrupt"),
            "altered_repeat": (alter_repeat, "tail_overlap_mismatch"),
            "trim_last_segment": (lambda t: t[:-1], "standby_not_at_F"),
        }
        tail_lengths = []

        def warm_writes(tag: str):
            def hook(ctx: dict[str, Any]) -> None:
                w = self.client()
                for i in range(3):
                    self.assertEqual(w.put(f"{tag}-post-P-{i}", str(i))[0], 200)
                w.op({"kind": "incr", "ns": NS, "key": "ctr", "delta": 5})
            return hook

        for name, (fn, code) in faults.items():
            queued: list = []

            def filt(tail, fn=fn):
                tail_lengths.append(len(tail))
                return fn(tail)

            res = self.f.owner.handoff("A", "B", faults={"tail_filter": filt}, hooks={
                "WARMED": warm_writes(name), "HOLD": self.queue_writes_during("HOLD", 2, queued, f"q-{name}")})
            self.join_hook_threads()
            self.assertEqual((res.outcome, res.reason), ("ABORTED", code), name)
            self.assert_restored_to_a()
            for st, body, _ in queued:
                self.assertEqual((st, body["served_by"]), (200, "A"))
        self.assertTrue(all(n >= 4 for n in tail_lengths), tail_lengths)

        # A byte-identical whole repeated batch is allowed and the healthy run promotes.
        res = self.f.owner.handoff("A", "B", faults={"tail_filter": lambda t: t + [t[-1]]},
                                   hooks={"WARMED": warm_writes("healthy")})
        self.assertEqual(res.outcome, "COMMITTED", res)
        a, b = self.f.a, self.f.b
        self.assertEqual(b.state_digest(), res.cut["digest"])
        self.assertEqual(b.kv, a.kv)
        self.assertEqual(b.receipts, a.receipts)
        self.assertEqual([x["sha"] for x in b.wal], [x["sha"] for x in a.wal])
        self.assertEqual(b.native_next, a.native_next)
        self.assertTrue(any(x["aborted"] for x in b.wal), "aborted reservation hole preserved")
        self.assertEqual(b.kv[hp._kv_key(NS, "ctr")][0], str(5 * (2 + len(faults) + 1)))
        self.assertEqual(self.f.control.read()["term"], 2)
        self.assert_zero_loss(b)

    # S05 / Q5 ------------------------------------------------------------------
    def test_s05_ambiguous_reply_idempotent_recovery(self) -> None:
        c = self.client()
        lost_once = {"amb-1"}

        def lose_reply(backend, req):
            if req.op_id in lost_once:
                lost_once.discard(req.op_id)
                raise AmbiguousReply("lost_reply", req.op_id)

        self.f.a.hooks["after_commit_before_reply"] = lose_reply
        st, body, _ = c.op({"kind": "incr", "ns": NS, "key": "n", "delta": 1}, op_id="amb-1")
        self.assertEqual((st, body["value"], body["replayed"]), (200, 1, True))

        # Worker loses its reply after commit while the handoff holds ingress.
        entered, hold_started = threading.Event(), threading.Event()

        def blocked_then_lost(backend, req):
            if req.op_id == "amb-2":
                entered.set()
                hold_started.wait(15)
                raise AmbiguousReply("worker_crash_after_commit", req.op_id)

        self.f.a.hooks["after_commit_before_reply"] = blocked_then_lost
        out: dict[str, Any] = {}
        t = threading.Thread(target=lambda: out.setdefault("amb-2", self.client().op(
            {"kind": "incr", "ns": NS, "key": "n", "delta": 10}, op_id="amb-2")))
        t.start()
        self.assertTrue(entered.wait(10))
        res = self.f.owner.handoff("A", "B", hooks={"HOLD": lambda ctx: hold_started.set()})
        t.join(30)
        self.assertEqual(res.outcome, "COMMITTED", res)
        st, amb2, _ = out["amb-2"]
        self.assertEqual((st, amb2["value"], amb2["replayed"], amb2["served_by"]), (200, 11, True, "B"))
        self.assertGreaterEqual(self.f.proxy.stats["ambiguous_reconciled"], 2)

        # Client-level resend of the same ID through B after the swap: identical result.
        st, again, _ = self.client().op({"kind": "incr", "ns": NS, "key": "n", "delta": 10}, op_id="amb-2")
        self.assertEqual((st, again["value"], again["version"]), (200, 11, amb2["version"]))
        # Concurrent duplicates share one result.
        dup: list = []
        ts = [threading.Thread(target=lambda: dup.append(self.client().op(
            {"kind": "incr", "ns": NS, "key": "n", "delta": 100}, op_id="dup-1"))) for _ in range(2)]
        for x in ts:
            x.start()
        for x in ts:
            x.join(30)
        self.assertEqual({d[1]["value"] for d in dup}, {111})
        self.assertEqual(sorted(d[1]["replayed"] for d in dup), [False, True])
        # Altered body under the same ID is a terminal idempotency conflict.
        st, conflict, _ = c.op({"kind": "incr", "ns": NS, "key": "n", "delta": 7}, op_id="amb-2", expected=(409,))
        self.assertEqual((st, conflict["error"]), (409, "idempotency_conflict"))
        # Two intentional identical increments with distinct IDs execute twice.
        c.op({"kind": "incr", "ns": NS, "key": "n", "delta": 1}, op_id="same-a")
        st, last, _ = c.op({"kind": "incr", "ns": NS, "key": "n", "delta": 1}, op_id="same-b")
        self.assertEqual(last["value"], 113)
        # Legacy unkeyed write gets one frontend-assigned key.
        st, legacy, _ = c.call("PUT", f"/v2/kv/{NS}/legacy", "v", kind="put", expected=(200,))
        self.assertTrue(legacy["op_id"].startswith("fe-"))
        self.ledger.rows[-1]["op_id"] = legacy["op_id"]

        # Reverse handoff: the receipt replays identically on A.
        res = self.f.owner.handoff("B", "A")
        self.assertEqual(res.outcome, "COMMITTED", res)
        self.assertEqual(res.phases.count("WARMED"), 1)
        st, rev, _ = self.client().op({"kind": "incr", "ns": NS, "key": "n", "delta": 10}, op_id="amb-2")
        self.assertEqual((st, rev["value"], rev["version"], rev["served_by"]), (200, 11, amb2["version"], "A"))

        # Drive past the 16,384-entry default during the retry window; the oldest receipt survives.
        for i in range(16_500):
            r = self.f.proxy.submit(Request("put", ns=NS, key=f"bulk-{i % 50}", value=str(i), op_id=f"bulk-{i}",
                                            principal="p1", deadline=time.monotonic() + 30))
            self.assertEqual(r[0], 200)
        st, old, _ = self.client().op({"kind": "incr", "ns": NS, "key": "n", "delta": 1}, op_id="amb-1")
        self.assertEqual((st, old["value"], old["replayed"]), (200, 1, True))
        report = self.assert_zero_loss(self.f.a)
        self.assertEqual(int(self.f.a.kv[hp._kv_key(NS, "n")][0]), 113)
        self.assertGreaterEqual(report["offered"], 10)

    # S06 / Q6 ------------------------------------------------------------------
    def test_s06_preimage_mismatch_aborts_and_rolls_back(self) -> None:
        c = self.client()
        for i in range(5):
            c.put(f"pre-{i}", str(i))
        holds_before = self.f.proxy.stats["holds"]
        res = self.f.owner.handoff("A", "B", faults={"corrupt_custody": "P"})
        self.assertEqual((res.outcome, res.reason), ("ABORTED", "custody_digest_mismatch"))
        self.assertEqual(self.f.proxy.stats["holds"], holds_before, "a bad baseline never pauses A")
        self.assert_restored_to_a()

        variants = [
            ({"corrupt_custody": "F"}, "custody_digest_mismatch"),
            ({"untracked_change_after_seal": True}, "preimage_mismatch"),
            ({"dst_extra_state": True}, "standby_digest_mismatch"),
        ]
        for faults, code in variants:
            queued: list = []
            res = self.f.owner.handoff("A", "B", faults=faults,
                                       hooks={"HOLD": self.queue_writes_during("HOLD", 3, queued, f"q-{code}-{len(faults)}")})
            self.join_hook_threads()
            self.assertEqual((res.outcome, res.reason), ("ABORTED", code), faults)
            self.assert_restored_to_a()
            self.assertEqual(sorted(st for st, _, _ in queued), [200, 200, 200])
            self.assertTrue(all(b["served_by"] == "A" for _, b, _ in queued))
            self.assertFalse(self.f.b.reusable)
        # Failed custody is retained, never reused.
        self.assertGreaterEqual(len(self.f.custody.names()), 7)
        phases = [r["phase"] for r in self.f.control.history]
        self.assertNotIn("COMMITTED", phases)
        res = self.f.owner.handoff("A", "B")
        self.assertEqual(res.outcome, "COMMITTED", res)
        self.assertEqual(self.f.b.kv, self.f.a.kv)
        self.assert_zero_loss(self.f.b)

    # S07 / Q7 ------------------------------------------------------------------
    def test_s07_standby_crash_and_lost_control_reply(self) -> None:
        c = self.client()
        for i in range(5):
            c.put(f"s7-{i}", str(i))
        # (a) standby crashes mid-verify; (b) after PREPARED, before the CAS.
        for phase, code in (("QUIESCED", "backend_crashed"), ("PREPARED", "standby_crashed")):
            queued: list = []
            res = self.f.owner.handoff("A", "B", faults={"crash_dst_at": phase},
                                       hooks={"HOLD": self.queue_writes_during("HOLD", 2, queued, f"q7-{phase}")})
            self.join_hook_threads()
            self.assertEqual((res.outcome, res.reason), ("ABORTED", code), phase)
            self.assert_restored_to_a()
            self.assertTrue(all(st == 200 and b["served_by"] == "A" for st, b, _ in queued))
            self.f.replace_backend("B")
        hist = self.f.control.history
        self.assertIn(("PREPARED", 1), [(r["phase"], r["term"]) for r in hist])
        self.assertEqual(hist[-1]["phase"], "ACTIVE")

        # (c) B crashes after COMMITTED, before activation -> forward-numbered reverse.
        queued = []
        res = self.f.owner.handoff("A", "B", faults={"crash_dst_at": "DECIDED"},
                                   hooks={"HOLD": self.queue_writes_during("HOLD", 2, queued, "q7-decided")})
        self.join_hook_threads()
        self.assertEqual((res.outcome, res.term), ("REVERSED", 3), res)
        self.assertTrue(all(st == 200 and b["served_by"] == "A" for st, b, _ in queued))
        self.assertTrue(all(b["term"] in (1, 3) for b in self.f.a.wal), "B never wrote under term 2")
        self.assertGreater(min(b["seq"] for b in self.f.a.wal if b["term"] == 3), res.cut["last_seq"])
        self.f.replace_backend("B")

        # (d) The COMMITTED CAS is durable but its reply is lost: read back, then complete B.
        res = self.f.owner.handoff("A", "B", faults={"lose_commit_reply": True})
        self.assertEqual((res.outcome, res.term), ("COMMITTED", 4), res)
        self.assertEqual(c.put("after-d", "1")[1]["served_by"], "B")

        # (e) A stale A process cannot write; a second grant and a term regression are refused.
        self.f.a.mode, self.f.a.term = "active", 3
        self.f.a.gate.open()  # a stale process with an open local gate: commit admission must refuse
        with self.assertRaises(hp.RoleFenced):
            self.f.a.execute(Request("put", ns=NS, key="stale", value="x", op_id="stale-1", principal="p1"))
        with self.assertRaises(hp.GateFailed):
            self.f.guard.acquire("A")
        rec = self.f.control.read()
        with self.assertRaises(hp.GateFailed):
            self.f.control.cas(rec["version"], {"term": 1, "holder": "A"})
        self.f.a.fence()
        terms = [r["term"] for r in self.f.control.history]
        self.assertEqual(terms, sorted(terms), "term never regresses")
        writers = {(b["term"], b["source"]) for b in self.f.b.wal}
        self.assertEqual(len({t for t, _ in writers}), len(writers), "one writer per term")
        self.assert_zero_loss(self.f.b)

    # S08 / Q8 ------------------------------------------------------------------
    def _promote_and_ack(self, n: int) -> tuple[hp.HandoffResult, str]:
        c = self.client()
        for i in range(10):
            c.put(f"base-{i}", str(i))
        res = self.f.owner.handoff("A", "B")
        self.assertEqual(res.outcome, "COMMITTED")
        for i in range(n):
            kind = ("put", "incr", "tx", "delete")[i % 4]
            if kind == "put":
                st, body, _ = c.put(f"g-{i % 37}", str(i), op_id=f"g-{i}")
            elif kind == "incr":
                st, body, _ = c.op({"kind": "incr", "ns": NS, "key": "gctr", "delta": 1}, op_id=f"g-{i}")
            elif kind == "tx":
                st, body, _ = c.op({"kind": "tx", "guards": [], "ops": [
                    {"op": "put", "ns": NS, "key": f"gx-{i % 11}", "value": str(i)},
                    {"op": "delete", "ns": NS, "key": f"g-{(i + 1) % 37}"}]}, op_id=f"g-{i}")
            else:
                st, body, _ = c.call("DELETE", f"/v2/kv/{NS}/g-{i % 37}", op_id=f"g-{i}", kind="delete")
            self.assertEqual(st, 200)
        lost = "g-lost-reply"
        self.f.b.hooks["after_commit_before_reply"] = (
            lambda be, req: (_ for _ in ()).throw(AmbiguousReply("lost", req.op_id)) if req.op_id == lost else None)
        st, body, _ = c.op({"kind": "incr", "ns": NS, "key": "gctr", "delta": 1}, op_id=lost)
        self.assertEqual((st, body["replayed"]), (200, True))
        self.f.b.hooks.clear()
        return res, lost

    def test_s08_rollback_after_new_successes(self) -> None:
        res, lost = self._promote_and_ack(1000)
        f_cut = res.cut
        b = self.f.b
        g_last = b.next_seq - 1
        self.assertGreaterEqual(g_last - f_cut["last_seq"], 1001)
        # Replaying F alone must fail the oracle.
        f_only = self.f.owner.backend_factory("f-only")
        f_only.restore(self.f.custody.load(f"{res.op_id}/F"))
        self.assertNotEqual(f_only.state_digest(), b.state_digest())
        self.assertNotIn(hp._receipt_key("p1", lost), f_only.receipts)
        g_digest, g_receipts = b.state_digest(), dict(b.receipts)

        back = self.f.owner.handoff("B", "A")
        self.assertEqual(back.outcome, "COMMITTED", back)
        warm = [j for j in self.f.owner.journal if j["op_id"] == back.op_id and j["phase"] == "WARMED"][0]
        self.assertEqual(warm["mode"], "incremental", "A recovered from F plus the (F,G] tail")
        a = self.f.a
        self.assertEqual(back.cut["last_seq"], g_last)
        self.assertEqual(a.receipts, g_receipts)
        self.assertEqual(back.cut["digest"], g_digest)
        st, body, _ = self.client().op({"kind": "incr", "ns": NS, "key": "gctr", "delta": 1}, op_id=lost)
        self.assertEqual((st, body["replayed"], body["served_by"]), (200, True, "A"))
        st, nxt, _ = self.client().put("after-rollback", "1")
        self.assertGreater(nxt["version"], g_last)
        self.assertEqual(int(a.kv[hp._kv_key(NS, "gctr")][0]), 250 + 1)
        self.assert_zero_loss(a)

    def test_s08b_rollback_refused_on_missing_or_incompatible_tail(self) -> None:
        res, _ = self._promote_and_ack(200)
        b_receipts = set(self.f.b.receipts)

        def post_warm(ctx: dict[str, Any]) -> None:
            w = self.client()
            for i in range(3):
                self.assertEqual(w.put(f"post-warm-{uuid.uuid4().hex}", str(i))[0], 200)

        for name, fn, code in (
            ("missing_last_batch", lambda t: t[:-1], "standby_not_at_F"),
            ("incompatible_encoding", lambda t: [dict(t[0], ops="\x00binary-v3")] + t[1:], "tail_batch_corrupt"),
        ):
            back = self.f.owner.handoff("B", "A", faults={"tail_filter": fn}, hooks={"WARMED": post_warm})
            self.assertEqual((back.outcome, back.reason), ("ABORTED", code), name)
            self.assertEqual(self.f.proxy.pointer, "B")
            self.assertEqual(self.f.b.mode, "active")
            self.assertTrue(b_receipts <= set(self.f.b.receipts), "B root preserved")
            self.assertEqual(self.f.control.read()["holder"], "B")
            self.assertIn(f"{res.op_id}/F", self.f.custody.names(), "immutable F preserved")
        self.assertEqual(self.client().put("still-b", "1")[1]["served_by"], "B")
        self.assert_zero_loss(self.f.b)

    # S09 / Q9 ------------------------------------------------------------------
    def test_s09_deadline_expiry_during_pause_and_preflight_refusal(self) -> None:
        c = self.client()
        c.put("d0", "0")
        holds = self.f.proxy.stats["holds"]
        for profile, code in (
            (AdmissionProfile(burst=10_000), "queue_capacity"),
            (AdmissionProfile(min_client_deadline_s=1.0, hold_interval_s=1.0), "deadline_budget"),
            (AdmissionProfile(hold_interval_s=0.0), "missing_bounds"),
            (AdmissionProfile(measured_release_rate_rps=100.0), "release_rate_not_above_offered_rate"),
        ):
            res = self.f.owner.handoff("A", "B", profile=profile)
            self.assertEqual(res.outcome, "REFUSED")
            self.assertTrue(res.reason.startswith(code), res.reason)
        self.assertEqual(self.f.proxy.stats["holds"], holds, "refused before freezing")
        self.assert_restored_to_a()

        # A slow verification would outlive queued callers: abort at the safe-abort point.
        queued: list = []

        def hook(ctx: dict[str, Any]) -> None:
            def run(i: int) -> None:
                queued.append(self.client().put(f"dl-{i}", str(i), op_id=f"dl-{i}", deadline_ms=2500))
            ts = [threading.Thread(target=run, args=(i,)) for i in range(3)]
            for t in ts:
                t.start()
            self.hook_threads.extend(ts)
            self.assertTrue(self.f.proxy.wait_queue_len(3, 10))

        profile = AdmissionProfile(min_client_deadline_s=2.5, resume_reserve_s=1.0, hold_interval_s=0.5)
        t0 = time.monotonic()
        res = self.f.owner.handoff("A", "B", profile=profile, faults={"slow_verify_s": 30.0},
                                   hooks={"QUIESCED": hook})
        elapsed = time.monotonic() - t0
        self.join_hook_threads()
        self.assertEqual((res.outcome, res.reason), ("ABORTED", "safe_abort_deadline"))
        self.assertLess(elapsed, 10.0)
        self.assert_restored_to_a()
        self.assertEqual(sorted(st for st, _, _ in queued), [200, 200, 200])
        self.assertTrue(all(b["served_by"] == "A" for _, b, _ in queued))
        self.assert_zero_loss(self.f.a)

        # A real deadline miss outside the owner's protection is recorded, never hidden.
        self.f.proxy.begin_hold()
        miss = self.f.proxy.submit(Request("put", ns=NS, key="late", value="x", op_id="late-1",
                                           principal="p1", deadline=time.monotonic() + 0.05))
        self.f.proxy.release("A")
        self.assertEqual(miss[0], 504)
        self.assertEqual(self.f.proxy.stats["deadline_missed"], 1)
        self.assertNotIn(hp._receipt_key("p1", "late-1"), self.f.a.receipts)

    # S10 / Q10 -----------------------------------------------------------------
    def test_s10_bootstrap_hold_and_etl_cursor_monotone(self) -> None:
        boot = build_fixture(os.path.join(self.root, "bootstrap"), owns_public_ingress=False)
        try:
            res = boot.owner.handoff("A", "B")
            self.assertEqual((res.outcome, res.reason), ("HOLD", "bootstrap_ingress_not_owned"))
            self.assertEqual(boot.proxy.stats["holds"], 0)
            self.assertEqual(len(boot.control.history), 1)
            self.assertEqual(boot.a.mode, "active")
        finally:
            boot.proxy.stop()

        stop = threading.Event()
        stop_consumer = threading.Event()
        events: list[tuple[int, int]] = []
        etl_errors: list[str] = []

        def writer() -> None:
            w = self.client("etl-writer")
            i = 0
            while not stop.is_set():
                if i % 4 == 0:
                    w.op({"kind": "tx", "guards": [], "ops": [
                        {"op": "put", "ns": NS, "key": f"e{i}a", "value": "1"},
                        {"op": "put", "ns": NS, "key": f"e{i}b", "value": "2"}]})
                else:
                    w.put(f"e{i}", str(i))
                i += 1

        def consumer() -> None:
            r = self.client("etl")
            cursor = [0, -1]
            while True:
                done = stop_consumer.is_set()
                st, page, _ = r.op({"kind": "events", "cursor": cursor, "limit": 64})
                if st != 200:
                    etl_errors.append(str(page))
                    return
                for ev in page["events"]:
                    events.append((ev["seq"], ev["ord"]))
                cursor = page["cursor"]
                if done and not page["events"]:
                    return

        threads = [threading.Thread(target=writer), threading.Thread(target=consumer)]
        for t in threads:
            t.start()
        time.sleep(0.1)
        outcomes = []
        for src, dst in (("A", "B"), ("B", "A"), ("A", "B")):
            res = self.f.owner.handoff(src, dst, hooks={"HOLD": lambda ctx: self.f.proxy.wait_queue_len(1, 10)})
            outcomes.append(res.outcome)
            time.sleep(0.1)
        stop.set()
        threads[0].join(60)
        stop_consumer.set()
        threads[1].join(60)
        self.assertEqual(outcomes, ["COMMITTED"] * 3)
        self.assertEqual(etl_errors, [])
        self.assertEqual(events, sorted(events))
        self.assertEqual(len(events), len(set(events)), "no duplicate events")
        expected = [(b["seq"], i) for b in self.f.b.wal if not b["aborted"] for i in range(len(b["ops"]))]
        self.assertEqual(events, expected, "no missing events across fence, switch, rollback and next trigger")
        self.assertTrue(any(o == 1 for _, o in events), "two changes at one seq delivered")
        self.assert_zero_loss(self.f.b)


class TestReferenceUnits(unittest.TestCase):
    def setUp(self) -> None:
        self.root = tempfile.mkdtemp(prefix="membus-handoff-unit-")

    def tearDown(self) -> None:
        shutil.rmtree(self.root, ignore_errors=True)

    def test_scenario_catalog_matches_suite(self) -> None:
        self.assertEqual([s[1] for s in hp.CHAOS_SCENARIOS], [f"Q{i}" for i in range(1, 11)])
        names = [n for n in dir(TestChaosScenarios) if n.startswith("test_s")]
        for sid, _, _ in hp.CHAOS_SCENARIOS:
            self.assertTrue(any(n.startswith(f"test_{sid.lower()}_") for n in names), sid)
        self.assertEqual(hp.DESIGN_VERSION, 727902)

    def test_control_cas_conflict_term_regression_and_durability(self) -> None:
        cs = hp.ControlStore(os.path.join(self.root, "ctl.json"), "svc", "A")
        rec = cs.cas(1, {"phase": "PREPARED", "candidate": "B"})
        with self.assertRaises(hp.GateFailed) as cm:
            cs.cas(1, {"phase": "COMMITTED"})
        self.assertEqual(cm.exception.code, "control_cas_conflict")
        with self.assertRaises(hp.GateFailed) as cm:
            cs.cas(rec["version"], {"term": 0})
        self.assertEqual(cm.exception.code, "control_term_regression")
        cs.lose_next_reply = True
        with self.assertRaises(hp.ControlReplyLost):
            cs.cas(rec["version"], {"phase": "COMMITTED", "holder": "B", "term": 2})
        self.assertEqual(cs.read_durable()["holder"], "B")

    def test_writer_guard_is_exclusive(self) -> None:
        g = hp.WriterGuard("A")
        with self.assertRaises(hp.GateFailed):
            g.acquire("B")
        with self.assertRaises(hp.GateFailed):
            g.release("B")
        g.release("A")
        g.acquire("B")
        self.assertEqual(g.holder, "B")

    def test_tail_import_rejects_gaps_and_accepts_identical_repeats(self) -> None:
        f = build_fixture(self.root, start_listener=False)
        for i in range(4):
            f.proxy.submit(Request("put", ns=NS, key=f"k{i}", value=str(i), op_id=f"u{i}",
                                   deadline=time.monotonic() + 5))
        tail = f.archive.since(1)
        f.b.enter_importer()
        self.assertEqual(f.b.import_batches(tail[:2] + tail[:2]), 2)
        with self.assertRaises(hp.GateFailed) as cm:
            f.b.import_batches(tail[3:])
        self.assertEqual(cm.exception.code, "tail_gap")
        bad = json.loads(json.dumps(tail[2]))
        bad["native_start"] += 1
        bad["sha"] = hp.batch_digest(bad)
        with self.assertRaises(hp.GateFailed) as cm:
            f.b.import_batches([bad])
        self.assertEqual(cm.exception.code, "tail_native_gap")
        self.assertEqual(f.b.import_batches(tail[2:]), 2)
        self.assertEqual(f.b.state_digest(), f.a.state_digest())

    def test_frontend_refuses_live_port_and_non_loopback(self) -> None:
        f = build_fixture(self.root, start_listener=False)
        with self.assertRaises(ValueError):
            f.proxy.start(port=hp.LIVE_MEMBUS_PORT)
        with self.assertRaises(ValueError):
            f.proxy.start(host="0.0.0.0")

    def test_reference_is_disjoint_from_client_modules(self) -> None:
        with open(hp.__file__, encoding="utf-8") as fh:
            src = fh.read()
        tree = ast.parse(src)
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported |= {a.name.split(".")[0] for a in node.names}
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        self.assertFalse(imported & {"membus_v2_client", "membus_handoff_retry", "membus_control",
                                     "membus_protocol"}, imported)


if __name__ == "__main__":
    unittest.main()
