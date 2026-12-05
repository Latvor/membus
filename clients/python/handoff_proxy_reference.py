"""Reference model of the Membus v2 zero-downtime local handoff proxy.

This module encodes design ``study/zero-downtime-membus-v2-live-handoff-20261204/design``
(version 727902) as a self-contained, deterministic, pure-stdlib Python reference:

* ``HandoffProxy`` - the stable frontend.  It alone owns a loopback HTTP/1.1 listener,
  keeps client keep-alive connections across backend changes, holds/queues newly
  admitted reads and writes behind the cut, keeps pinned scans bound to their
  original backend, and swaps one dispatch pointer at release.
* ``SimBackend`` - a swappable backend slot (A or B) with a hash-chained native WAL,
  logical sequence, durable idempotency receipts stored atomically with effects,
  writer gate, pinned snapshots and importer/fenced/active modes.
* ``ControlStore`` / ``WriterGuard`` - the independent durable Flush/CAS ownership
  record and the exclusive writer-guard handle.  Authority = record + handle.
* ``IndependentArchive`` / ``CustodyStore`` - independently retained WAL tail and
  sealed immutable images (P baseline, F final cut).
* ``HandoffOwner`` - the BIND -> ARM -> CAPTURE -> WARM -> QUIESCE -> VERIFY ->
  TRANSFER protocol with rollback on every failed gate before the CAS and a
  forward-numbered reverse transfer after it.

Backends are in-process objects reached only through the proxy ("private
endpoints"); the proxy never binds the live Membus port.  The module is fully
disjoint from ``membus_v2_client.py``: it does not import or modify it.
"""

from __future__ import annotations

import copy
import hashlib
import json
import math
import os
import threading
import time
import uuid
from collections import Counter, deque
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable
from urllib.parse import unquote

DESIGN_KEY = "study/zero-downtime-membus-v2-live-handoff-20261204/design"
DESIGN_VERSION = 727902
LIVE_MEMBUS_PORT = 18421

FRONTEND_GENERATION_HEADER = "X-Membus-Frontend-Generation"
IDEMPOTENCY_HEADER = "X-Membus-Idempotency-Key"
DEADLINE_HEADER = "X-Membus-Deadline-Ms"
PRINCIPAL_HEADER = "X-Membus-Principal"
STRICT_FIELDS_HEADER = "X-Membus-Strict-Fields"
INTERNAL_HEADER_PREFIX = "x-membus-internal-"

MUTATING_KINDS = frozenset({"put", "delete", "incr", "tx"})
READ_KINDS = frozenset({"get", "scan", "events", "receipt"})
OP_FIELDS: dict[str, frozenset[str]] = {
    "get": frozenset({"kind", "ns", "key"}),
    "put": frozenset({"kind", "ns", "key", "value"}),
    "delete": frozenset({"kind", "ns", "key"}),
    "incr": frozenset({"kind", "ns", "key", "delta"}),
    "tx": frozenset({"kind", "ops", "guards"}),
    "scan": frozenset({"kind", "ns", "prefix", "after", "limit", "pin", "pin_id", "snapshot_seq"}),
    "events": frozenset({"kind", "cursor", "limit"}),
    "receipt": frozenset({"kind", "op_id"}),
}

# The ten chaos scenarios of v727902 (qualification cases Q1..Q10).
CHAOS_SCENARIOS: tuple[tuple[str, str, str], ...] = (
    ("S01", "Q1", "Concurrent reads/writes and guarded tx across every fence latch"),
    ("S02", "Q2", "Keep-alive, half-read upload and fresh connects survive the swap"),
    ("S03", "Q3", "Pinned paged scan continues on its original cut after promotion"),
    ("S04", "Q4", "WAL tail drop/reorder/corrupt/alter refuses promotion; healthy tail is exact"),
    ("S05", "Q5", "Ambiguous reply idempotent recovery: one effect, identical receipt"),
    ("S06", "Q6", "Preimage/custody mismatch aborts and rolls back to A"),
    ("S07", "Q7", "Standby crash and lost control reply around the authority CAS"),
    ("S08", "Q8", "Rollback after 1,000 B acknowledgements via exact (F,G] tail"),
    ("S09", "Q9", "Deadline expiry during pause triggers safe abort; preflight refusal"),
    ("S10", "Q10", "Bootstrap HOLD without owned ingress; ETL cursor monotone across swaps"),
)


# --------------------------------------------------------------------------- errors


class HandoffError(Exception):
    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = detail


class GateFailed(HandoffError):
    """A verification gate failed; the handoff must not promote."""


class SafeAbort(HandoffError):
    """The safe-abort point (earliest deadline minus resume reserve) was reached."""


class RoleFenced(HandoffError):
    """Commit admission refused: the caller holds no current term + guard handle."""


class BackendCrashed(HandoffError):
    pass


class AmbiguousReply(HandoffError):
    """The backend may or may not have committed; the reply was lost."""


class IdempotencyConflict(HandoffError):
    pass


class NotFound(HandoffError):
    pass


class CutExpired(HandoffError):
    pass


class ControlReplyLost(HandoffError):
    """The control CAS was durably applied but its reply was lost."""


# --------------------------------------------------------------------------- helpers


def canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def batch_digest(batch: dict[str, Any]) -> str:
    body = {k: v for k, v in batch.items() if k != "sha"}
    return sha256_hex(canonical(body))


def _kv_key(ns: str, key: str) -> str:
    return f"{ns}\x00{key}"


def _split_kv_key(k: str) -> tuple[str, str]:
    ns, key = k.split("\x00", 1)
    return ns, key


def _receipt_key(scope: str, op_id: str) -> str:
    return f"{scope}\x00{op_id}"


GENESIS_SHA = "0" * 64


@dataclass
class Request:
    kind: str
    ns: str = ""
    key: str = ""
    value: str | None = None
    delta: int = 0
    ops: list[dict[str, Any]] = field(default_factory=list)
    guards: list[dict[str, Any]] = field(default_factory=list)
    prefix: str = ""
    after: str | None = None
    limit: int = 100
    pin: bool = False
    pin_id: str | None = None
    snapshot_seq: int | None = None
    cursor: list[int] | None = None
    op_id: str | None = None
    principal: str = "anonymous"
    deadline: float = 0.0

    @property
    def is_mutation(self) -> bool:
        return self.kind in MUTATING_KINDS

    def fingerprint(self) -> str:
        return sha256_hex(canonical({
            "kind": self.kind, "ns": self.ns, "key": self.key, "value": self.value,
            "delta": self.delta, "ops": self.ops, "guards": self.guards,
            "principal": self.principal,
        }))


# --------------------------------------------------------------------------- authority


class ControlStore:
    """Independent durable Flush/CAS ownership record (outside either swappable root)."""

    def __init__(self, path: str, service_uuid: str, initial_holder: str) -> None:
        self.path = path
        self._lock = threading.Lock()
        self.lose_next_reply = False
        self.history: list[dict[str, Any]] = []
        self._record = {
            "service_uuid": service_uuid, "version": 1, "term": 1, "phase": "ACTIVE",
            "holder": initial_holder, "candidate": None, "op_id": None, "cut": None,
            "manifest_digest": None,
        }
        self._persist(self._record)

    def _persist(self, record: dict[str, Any]) -> None:
        tmp = self.path + ".tmp"
        with open(tmp, "wb") as fh:
            fh.write(canonical(record))
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, self.path)
        self.history.append(copy.deepcopy(record))

    def read(self) -> dict[str, Any]:
        with self._lock:
            return copy.deepcopy(self._record)

    def read_durable(self) -> dict[str, Any]:
        with open(self.path, "rb") as fh:
            return json.loads(fh.read())

    def cas(self, expected_version: int, updates: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            cur = self._record
            if cur["version"] != expected_version:
                raise GateFailed("control_cas_conflict", f"expected v{expected_version} found v{cur['version']}")
            new = dict(cur)
            new.update(updates)
            if new["term"] < cur["term"]:
                raise GateFailed("control_term_regression", f"{new['term']} < {cur['term']}")
            new["version"] = cur["version"] + 1
            self._persist(new)
            self._record = new
            if self.lose_next_reply:
                self.lose_next_reply = False
                raise ControlReplyLost("control_reply_lost", f"v{new['version']}")
            return copy.deepcopy(new)


class WriterGuard:
    """Exclusive, non-shareable writer handle.  A stale holder blocks any second grant."""

    def __init__(self, holder: str) -> None:
        self._lock = threading.Lock()
        self.holder: str | None = holder

    def acquire(self, name: str) -> None:
        with self._lock:
            if self.holder not in (None, name):
                raise GateFailed("writer_guard_held", f"held by {self.holder}")
            self.holder = name

    def release(self, name: str) -> None:
        with self._lock:
            if self.holder != name:
                raise GateFailed("writer_guard_not_owner", f"{name} does not hold the guard")
            self.holder = None


class WriterGate:
    def __init__(self) -> None:
        self._cond = threading.Condition()
        self.permits = 0
        self.closed = False

    def enter(self) -> None:
        with self._cond:
            if self.closed:
                raise RoleFenced("writer_gate_closed")
            self.permits += 1

    def exit(self) -> None:
        with self._cond:
            self.permits -= 1
            self._cond.notify_all()

    def close_and_join(self, timeout: float) -> bool:
        end = time.monotonic() + timeout
        with self._cond:
            self.closed = True
            while self.permits:
                left = end - time.monotonic()
                if left <= 0:
                    return False
                self._cond.wait(left)
            return True

    def open(self) -> None:
        with self._cond:
            self.closed = False


class IndependentArchive:
    """Independently retained, hash-chained WAL tail.  Appended before any ACK."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.batches: list[dict[str, Any]] = []
        self.fail_appends = False

    def append(self, batch: dict[str, Any]) -> None:
        with self._lock:
            if self.fail_appends:
                raise GateFailed("archive_unavailable")
            if self.batches:
                last = self.batches[-1]
                if batch["seq"] != last["seq"] + 1 or batch["prev"] != last["sha"]:
                    raise GateFailed("archive_chain_break", f"seq {batch['seq']}")
            self.batches.append(copy.deepcopy(batch))

    def since(self, seq: int) -> list[dict[str, Any]]:
        with self._lock:
            return [copy.deepcopy(b) for b in self.batches if b["seq"] >= seq]

    def batch_at(self, seq: int) -> dict[str, Any] | None:
        with self._lock:
            for b in self.batches:
                if b["seq"] == seq:
                    return copy.deepcopy(b)
        return None

    @property
    def last_seq(self) -> int:
        with self._lock:
            return self.batches[-1]["seq"] if self.batches else 0


class CustodyStore:
    """Sealed immutable images with their SHA-256; partial/failed custody is retained."""

    def __init__(self) -> None:
        self._images: dict[str, tuple[bytes, str]] = {}

    def seal(self, name: str, image: bytes) -> str:
        if name in self._images:
            raise GateFailed("custody_reuse", name)
        digest = sha256_hex(image)
        self._images[name] = (bytes(image), digest)
        return digest

    def load(self, name: str) -> bytes:
        image, digest = self._images[name]
        if sha256_hex(image) != digest:
            raise GateFailed("custody_digest_mismatch", name)
        return image

    def corrupt(self, name: str, offset: int = 10) -> None:
        image, digest = self._images[name]
        buf = bytearray(image)
        buf[offset % len(buf)] ^= 0x01
        self._images[name] = (bytes(buf), digest)

    def names(self) -> list[str]:
        return list(self._images)


# --------------------------------------------------------------------------- backend


class SimBackend:
    """One swappable backend slot with its own isolated root (in memory)."""

    def __init__(self, name: str, binary_version: str, control: ControlStore, guard: WriterGuard,
                 archive: IndependentArchive, *, service_uuid: str, epoch: int = 1) -> None:
        self.name = name
        self.binary_sha = sha256_hex(f"membus-v2:{binary_version}".encode())
        self.control = control
        self.guard = guard
        self.archive = archive
        self.service_uuid = service_uuid
        self.epoch = epoch
        self.mode = "fenced"
        self.term = 0
        self.gate = WriterGate()
        self.gate.closed = True
        self._lock = threading.RLock()
        self.kv: dict[str, list[Any]] = {}
        self.receipts: dict[str, dict[str, Any]] = {}
        self.wal: list[dict[str, Any]] = []
        self.next_seq = 1
        self.native_next = 1
        self.last_sha = GENESIS_SHA
        self.pins: dict[str, dict[str, Any]] = {}
        self.hooks: dict[str, Callable[["SimBackend", Request], None]] = {}
        self.execute_count: Counter[str] = Counter()
        # A failed/partial destination stays owned and is never reused incrementally.
        self.reusable = True

    # -- lifecycle -----------------------------------------------------------

    def _check_alive(self) -> None:
        if self.mode == "crashed":
            raise BackendCrashed("backend_crashed", self.name)

    def crash(self) -> None:
        self.mode = "crashed"

    def activate(self, term: int) -> None:
        """Install the local active grant after re-reading the exact durable decision."""
        self._check_alive()
        rec = self.control.read_durable()
        if rec["holder"] != self.name or rec["term"] != term or rec["phase"] not in ("ACTIVE", "COMMITTED"):
            raise RoleFenced("activation_refused", f"{self.name} term {term} vs record {rec}")
        if self.guard.holder != self.name:
            raise RoleFenced("activation_without_guard", self.name)
        with self._lock:
            self.term = term
            self.mode = "active"
            self.gate.open()

    def fence(self) -> None:
        with self._lock:
            if self.mode != "crashed":
                self.mode = "fenced"
        self.gate.closed = True

    def enter_importer(self) -> None:
        self._check_alive()
        if self.mode == "active":
            raise GateFailed("importer_on_active", self.name)
        self.mode = "importer"

    # -- state images ----------------------------------------------------------

    def state_digest(self) -> str:
        with self._lock:
            return sha256_hex(canonical({
                "kv": self.kv, "receipts": self.receipts, "next_seq": self.next_seq,
                "native_next": self.native_next, "last_sha": self.last_sha,
                "service_uuid": self.service_uuid, "epoch": self.epoch,
            }))

    def image(self) -> bytes:
        with self._lock:
            return canonical({
                "kv": self.kv, "receipts": self.receipts, "wal": self.wal,
                "next_seq": self.next_seq, "native_next": self.native_next,
                "last_sha": self.last_sha, "service_uuid": self.service_uuid, "epoch": self.epoch,
            })

    def restore(self, image: bytes) -> None:
        """Restore a disposable follower root; never inherits writable authority."""
        self._check_alive()
        if self.mode == "active":
            raise GateFailed("restore_on_active", self.name)
        data = json.loads(image)
        with self._lock:
            if data["service_uuid"] != self.service_uuid or data["epoch"] != self.epoch:
                raise GateFailed("db_identity_mismatch")
            self.kv = data["kv"]
            self.receipts = data["receipts"]
            self.wal = data["wal"]
            self.next_seq = data["next_seq"]
            self.native_next = data["native_next"]
            self.last_sha = data["last_sha"]
            self.pins = {}
            self.mode = "importer"
            self.term = 0
            self.reusable = True

    def cut(self) -> dict[str, Any]:
        with self._lock:
            return {
                "service_uuid": self.service_uuid, "epoch": self.epoch, "source": self.name,
                "term": self.term, "last_seq": self.next_seq - 1, "next_seq": self.next_seq,
                "native_next": self.native_next, "last_batch_sha": self.last_sha,
                "digest": self.state_digest_unlocked(),
            }

    def state_digest_unlocked(self) -> str:
        return sha256_hex(canonical({
            "kv": self.kv, "receipts": self.receipts, "next_seq": self.next_seq,
            "native_next": self.native_next, "last_sha": self.last_sha,
            "service_uuid": self.service_uuid, "epoch": self.epoch,
        }))

    # -- WAL -----------------------------------------------------------------

    def _apply(self, batch: dict[str, Any]) -> None:
        seq = batch["seq"]
        for op in batch["ops"]:
            k = _kv_key(op["ns"], op["key"])
            if op["op"] == "put":
                self.kv[k] = [op["value"], seq]
            elif op["op"] == "delete":
                self.kv.pop(k, None)
        if batch["op_id"] is not None:
            self.receipts[_receipt_key(batch["scope"], batch["op_id"])] = {
                "fp": batch["fp"], "result": batch["result"], "seq": seq,
            }
        self.wal.append(batch)
        self.next_seq = seq + 1
        self.native_next = batch["native_end"]
        self.last_sha = batch["sha"]

    def import_batches(self, batches: list[dict[str, Any]]) -> int:
        """Replay raw batches in source order; verify continuity, bytes and chain."""
        self._check_alive()
        if self.mode not in ("importer", "fenced"):
            raise GateFailed("import_on_writer", self.name)
        applied = 0
        with self._lock:
            for b in batches:
                if batch_digest(b) != b.get("sha"):
                    raise GateFailed("tail_batch_corrupt", f"seq {b.get('seq')}")
                if b["seq"] < self.next_seq:
                    # Only a byte-identical, whole, already-applied batch may repeat.
                    have = next((w for w in self.wal if w["seq"] == b["seq"]), None)
                    if have is None or canonical(have) != canonical(b):
                        raise GateFailed("tail_overlap_mismatch", f"seq {b['seq']}")
                    continue
                if b["seq"] != self.next_seq:
                    raise GateFailed("tail_gap", f"expected {self.next_seq} got {b['seq']}")
                if b["native_start"] != self.native_next:
                    raise GateFailed("tail_native_gap", f"expected {self.native_next} got {b['native_start']}")
                if b["prev"] != self.last_sha:
                    raise GateFailed("tail_chain_break", f"seq {b['seq']}")
                self._apply(copy.deepcopy(b))
                applied += 1
        return applied

    def export_since(self, seq: int) -> list[dict[str, Any]]:
        with self._lock:
            return [copy.deepcopy(b) for b in self.wal if b["seq"] >= seq]

    # -- request execution ------------------------------------------------------

    def _admit_commit(self) -> None:
        rec = self.control.read()
        if (self.mode != "active" or rec["holder"] != self.name or rec["term"] != self.term
                or rec["phase"] not in ("ACTIVE", "COMMITTED") or self.guard.holder != self.name):
            raise RoleFenced("role_fenced", f"{self.name} mode={self.mode} term={self.term} record={rec['holder']}/{rec['term']}")

    def _hook(self, name: str, req: Request) -> None:
        fn = self.hooks.get(name)
        if fn is not None:
            fn(self, req)

    def execute(self, req: Request) -> dict[str, Any]:
        self._check_alive()
        self.execute_count[req.kind] += 1
        if req.is_mutation:
            return self._mutate(req)
        return self._read(req)

    def _mutate(self, req: Request) -> dict[str, Any]:
        if not req.op_id:
            raise GateFailed("unkeyed_mutation")
        self.gate.enter()
        try:
            self._hook("before_commit", req)
            with self._lock:
                self._admit_commit()
                rk = _receipt_key(req.principal, req.op_id)
                fp = req.fingerprint()
                prior = self.receipts.get(rk)
                if prior is not None:
                    if prior["fp"] != fp:
                        raise IdempotencyConflict("idempotency_conflict", req.op_id)
                    return {**prior["result"], "op_id": req.op_id, "replayed": True}
                seq = self.next_seq
                ops, result, aborted = self._plan(req, seq)
                batch = {
                    "seq": seq, "native_start": self.native_next,
                    "native_end": self.native_next + max(1, len(ops)), "term": self.term,
                    "source": self.name, "scope": req.principal, "op_id": req.op_id, "fp": fp,
                    "ops": ops, "result": result, "aborted": aborted, "prev": self.last_sha,
                }
                batch["sha"] = batch_digest(batch)
                # Independent durable append precedes the local commit and any success.
                self.archive.append(batch)
                self._apply(batch)
            self._hook("after_commit_before_reply", req)
            return {**result, "op_id": req.op_id, "replayed": False}
        finally:
            self.gate.exit()

    def _plan(self, req: Request, seq: int) -> tuple[list[dict[str, Any]], dict[str, Any], bool]:
        if req.kind == "put":
            return [{"op": "put", "ns": req.ns, "key": req.key, "value": req.value}], {"version": seq}, False
        if req.kind == "delete":
            existed = _kv_key(req.ns, req.key) in self.kv
            return [{"op": "delete", "ns": req.ns, "key": req.key}], {"deleted": existed, "version": seq}, False
        if req.kind == "incr":
            cur = self.kv.get(_kv_key(req.ns, req.key))
            new = int(cur[0] if cur else "0") + int(req.delta)
            return [{"op": "put", "ns": req.ns, "key": req.key, "value": str(new)}], {"value": new, "version": seq}, False
        if req.kind == "tx":
            for g in req.guards:
                cur = self.kv.get(_kv_key(g["ns"], g["key"]))
                have = cur[1] if cur else None
                if have != g.get("version"):
                    # Terminal guard outcome: an aborted reservation (logical hole) with its receipt.
                    return [], {"committed": False, "reason": "guard_mismatch",
                                "key": g["key"], "expected": g.get("version"), "found": have}, True
            ops = [{"op": o["op"], "ns": o["ns"], "key": o["key"], "value": o.get("value")} for o in req.ops]
            return ops, {"committed": True, "version": seq}, False
        raise GateFailed("unknown_kind", req.kind)

    def _read(self, req: Request) -> dict[str, Any]:
        if req.kind == "scan" and req.pin_id:
            if self.mode not in ("active", "fenced"):
                raise BackendCrashed("pin_owner_unavailable", self.name)
            return self._scan_pinned(req)
        if self.mode != "active":
            raise RoleFenced("not_serving", self.name)
        with self._lock:
            if req.kind == "get":
                cur = self.kv.get(_kv_key(req.ns, req.key))
                if cur is None:
                    raise NotFound("not_found", req.key)
                return {"value": cur[0], "version": cur[1], "served_by": self.name}
            if req.kind == "receipt":
                rec = self.receipts.get(_receipt_key(req.principal, req.op_id or ""))
                if rec is None:
                    raise NotFound("receipt_absent", req.op_id or "")
                return {"op_id": req.op_id, "result": rec["result"], "seq": rec["seq"]}
            if req.kind == "events":
                return self._events(req)
            if req.kind == "scan":
                items = self._view(req.ns, req.prefix)
                seq = self.next_seq - 1
                pin_id = None
                if req.pin:
                    pin_id = uuid.uuid4().hex
                    self.pins[pin_id] = {"seq": seq, "items": items, "ns": req.ns,
                                         "principal": req.principal, "expires": time.monotonic() + 300.0}
                return self._page(items, req.after, req.limit, seq, pin_id)
        raise GateFailed("unknown_kind", req.kind)

    def _view(self, ns: str, prefix: str) -> list[list[Any]]:
        out = []
        for k in sorted(self.kv):
            kns, key = _split_kv_key(k)
            if kns == ns and key.startswith(prefix):
                out.append([key, self.kv[k][0], self.kv[k][1]])
        return out

    @staticmethod
    def _page(items: list[list[Any]], after: str | None, limit: int, seq: int, pin_id: str | None) -> dict[str, Any]:
        rest = [it for it in items if after is None or it[0] > after]
        page = rest[: max(1, limit)]
        more = len(rest) > len(page)
        return {"items": page, "next_cursor": page[-1][0] if (page and more) else None,
                "snapshot_seq": seq, "snapshot_pin": pin_id}

    def _scan_pinned(self, req: Request) -> dict[str, Any]:
        with self._lock:
            pin = self.pins.get(req.pin_id or "")
            if (pin is None or pin["expires"] <= time.monotonic() or pin["seq"] != req.snapshot_seq
                    or pin["principal"] != req.principal or pin["ns"] != req.ns):
                raise CutExpired("cut_expired", req.pin_id or "")
            res = self._page(pin["items"], req.after, req.limit, pin["seq"], req.pin_id)
            res["served_by"] = self.name
            return res

    def expire_pin(self, pin_id: str) -> None:
        with self._lock:
            if pin_id in self.pins:
                self.pins[pin_id]["expires"] = 0.0

    def _events(self, req: Request) -> dict[str, Any]:
        after_seq, after_ord = (req.cursor or [0, -1])
        out = []
        for b in self.wal:
            if b["seq"] < after_seq or b["aborted"]:
                continue
            for i, op in enumerate(b["ops"]):
                if (b["seq"], i) <= (after_seq, after_ord):
                    continue
                out.append({"seq": b["seq"], "ord": i, "op": op["op"], "ns": op["ns"],
                            "key": op["key"], "value": op.get("value")})
                if len(out) >= req.limit:
                    break
            if len(out) >= req.limit:
                break
        cursor = [out[-1]["seq"], out[-1]["ord"]] if out else [after_seq, after_ord]
        return {"events": out, "cursor": cursor}

    def untracked_write(self, ns: str, key: str, value: str) -> None:
        """Simulate a background mutator that bypasses the writer gate (must be caught)."""
        with self._lock:
            self.kv[_kv_key(ns, key)] = [value, self.next_seq]


# --------------------------------------------------------------------------- frontend


class _Pending:
    __slots__ = ("req", "event", "resp", "claimed", "reconcile")

    def __init__(self, req: Request, reconcile: bool = False) -> None:
        self.req = req
        self.event = threading.Event()
        self.resp: tuple[int, dict[str, Any]] | None = None
        self.claimed = False
        self.reconcile = reconcile


class HandoffProxy:
    """The stable frontend: one listener, one dispatch pointer, hold queues."""

    def __init__(self, backends: dict[str, SimBackend], active: str, *,
                 owns_public_ingress: bool = True, queue_capacity: int = 4096,
                 max_ambiguous_attempts: int = 4) -> None:
        self.backends = dict(backends)
        self.pointer = active
        self.owns_public_ingress = owns_public_ingress
        self.queue_capacity = queue_capacity
        self.max_ambiguous_attempts = max_ambiguous_attempts
        self.frontend_generation = uuid.uuid4().hex
        self._cond = threading.Condition()
        self._holding = False
        self._queue: deque[_Pending] = deque()
        self._inflight: Counter[str] = Counter()
        self._pins: dict[str, str] = {}
        self.stats: Counter[str] = Counter()
        self.queue_peak = 0
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    # -- listener --------------------------------------------------------------

    def start(self, host: str = "127.0.0.1", port: int = 0) -> tuple[str, int]:
        if host not in ("127.0.0.1", "::1", "localhost"):
            raise ValueError("the reference frontend binds loopback only")
        if port == LIVE_MEMBUS_PORT:
            raise ValueError("refusing to bind the live Membus port")
        server = ThreadingHTTPServer((host, port), _make_handler(self))
        server.daemon_threads = True
        if server.server_address[1] == LIVE_MEMBUS_PORT:
            server.server_close()
            raise ValueError("refusing to bind the live Membus port")
        self._server = server
        self._thread = threading.Thread(target=server.serve_forever, name="handoff-proxy", daemon=True)
        self._thread.start()
        return server.server_address[0], server.server_address[1]

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None

    @property
    def port(self) -> int:
        assert self._server is not None
        return self._server.server_address[1]

    # -- admission ---------------------------------------------------------------

    @property
    def holding(self) -> bool:
        with self._cond:
            return self._holding

    def queue_len(self) -> int:
        with self._cond:
            return len(self._queue)

    def wait_queue_len(self, n: int, timeout: float = 10.0) -> bool:
        end = time.monotonic() + timeout
        with self._cond:
            while len(self._queue) < n:
                left = end - time.monotonic()
                if left <= 0:
                    return False
                self._cond.wait(left)
            return True

    def earliest_queued_deadline(self) -> float | None:
        with self._cond:
            return min((p.req.deadline for p in self._queue), default=None)

    def begin_hold(self) -> None:
        with self._cond:
            self._holding = True
            self.stats["holds"] += 1

    def wait_drained(self, name: str, check: Callable[[], None], timeout: float) -> None:
        end = time.monotonic() + timeout
        with self._cond:
            while self._inflight[name]:
                check()
                if time.monotonic() >= end:
                    raise GateFailed("drain_timeout", name)
                self._cond.wait(0.005)

    def submit(self, req: Request) -> tuple[int, dict[str, Any]]:
        if req.is_mutation and not req.op_id:
            # Assign once for a legacy unkeyed request while its connection survives.
            req.op_id = f"fe-{uuid.uuid4().hex}"
        with self._cond:
            self.stats["offered"] += 1
            if time.monotonic() >= req.deadline:
                self.stats["deadline_missed"] += 1
                return 504, {"error": "deadline_exceeded"}
            pin_owner = self._pins.get(req.pin_id) if (req.kind == "scan" and req.pin_id) else None
            if pin_owner is None and (self._holding or self._queue):
                if len(self._queue) >= self.queue_capacity:
                    self.stats["refused_busy"] += 1
                    return 503, {"error": "busy"}
                pending = _Pending(req)
                self._queue.append(pending)
                self.stats["queued"] += 1
                self.queue_peak = max(self.queue_peak, len(self._queue))
                self._cond.notify_all()
                target = None
            else:
                target = pin_owner or self.pointer
                if pin_owner is None:
                    self._inflight[target] += 1
        if target is None:
            return self._await(pending)
        if pin_owner is not None:
            # Safe pinned reads continue during HOLD and stay bound to their original backend.
            return self._call(pin_owner, req)
        return self._run_dispatched(target, req, allow_requeue=True)

    def _await(self, pending: _Pending) -> tuple[int, dict[str, Any]]:
        left = pending.req.deadline - time.monotonic()
        if pending.event.wait(max(0.0, left)):
            assert pending.resp is not None
            return pending.resp
        with self._cond:
            if not pending.claimed:
                self._queue.remove(pending)
                self.stats["deadline_missed"] += 1
                self._cond.notify_all()
                return 504, {"error": "deadline_exceeded"}
        pending.event.wait()
        assert pending.resp is not None
        return pending.resp

    def _run_dispatched(self, target: str, req: Request, *, allow_requeue: bool) -> tuple[int, dict[str, Any]]:
        """Dispatch while counted in-flight on ``target``; reconcile ambiguity by op ID."""
        attempts = 0
        while True:
            try:
                resp = self._call(target, req)
            except (AmbiguousReply, BackendCrashed) as err:
                attempts += 1
                with self._cond:
                    self._inflight[target] -= 1
                    self._cond.notify_all()
                    self.stats["ambiguous_reconciled"] += 1
                    if attempts >= self.max_ambiguous_attempts or time.monotonic() >= req.deadline:
                        self.stats["unknown_outcome"] += 1
                        return 503, {"error": "unknown_outcome", "op_id": req.op_id, "detail": err.code}
                    if allow_requeue and (self._holding or self._queue):
                        # Already dispatched work stays owned until reconciled: resend the
                        # same op ID first in line to whichever backend the cut promotes.
                        pending = _Pending(req, reconcile=True)
                        self._queue.appendleft(pending)
                        self._cond.notify_all()
                        requeued = True
                    else:
                        requeued = False
                        target = self.pointer
                        self._inflight[target] += 1
                if requeued:
                    return self._await(pending)
                continue
            with self._cond:
                self._inflight[target] -= 1
                self._cond.notify_all()
            return resp

    def _call(self, target: str, req: Request) -> tuple[int, dict[str, Any]]:
        backend = self.backends[target]
        try:
            body = backend.execute(req)
        except IdempotencyConflict as err:
            return 409, {"error": err.code, "op_id": req.op_id}
        except NotFound as err:
            return 404, {"error": err.code}
        except CutExpired as err:
            return 410, {"error": err.code}
        except RoleFenced as err:
            self.stats["role_fenced"] += 1
            return 503, {"error": "role_fenced", "detail": err.detail}
        except (AmbiguousReply, BackendCrashed):
            raise
        except GateFailed as err:
            return 400, {"error": err.code}
        if req.kind == "scan" and body.get("snapshot_pin") and not req.pin_id:
            with self._cond:
                self._pins[body["snapshot_pin"]] = target
        body = dict(body)
        body.setdefault("served_by", target)
        return 200, body

    def release(self, target: str) -> int:
        """Atomically replace the dispatch pointer and drain FIFO queues to ``target``."""
        released = 0
        with self._cond:
            self.pointer = target
        while True:
            with self._cond:
                if not self._queue:
                    self._holding = False
                    self._cond.notify_all()
                    return released
                pending = self._queue.popleft()
                pending.claimed = True
                if time.monotonic() >= pending.req.deadline:
                    self.stats["deadline_missed"] += 1
                    pending.resp = (504, {"error": "deadline_exceeded"})
                    pending.event.set()
                    continue
                self._inflight[target] += 1
            pending.resp = self._run_dispatched(target, pending.req, allow_requeue=False)
            released += 1
            pending.event.set()


def _make_handler(proxy: HandoffProxy) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "MembusHandoffProxy/727902"

        def setup(self) -> None:
            super().setup()
            self.conn_requests = 0

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002 - stdlib signature
            return

        def _send(self, status: int, body: dict[str, Any]) -> None:
            data = json.dumps(body).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.send_header(FRONTEND_GENERATION_HEADER, proxy.frontend_generation)
            self.send_header("X-Membus-Conn-Requests", str(self.conn_requests))
            self.end_headers()
            self.wfile.write(data)
            self.wfile.flush()

        def _base(self) -> tuple[str | None, str, float]:
            self.conn_requests += 1
            # Strip caller-supplied internal authority headers.
            for name in list(self.headers.keys()):
                if name.lower().startswith(INTERNAL_HEADER_PREFIX):
                    del self.headers[name]
                    proxy.stats["stripped_internal_headers"] += 1
            op_id = self.headers.get(IDEMPOTENCY_HEADER)
            principal = self.headers.get(PRINCIPAL_HEADER, "anonymous")
            deadline_ms = float(self.headers.get(DEADLINE_HEADER, "15000"))
            return op_id, principal, time.monotonic() + deadline_ms / 1000.0

        def _body(self) -> bytes:
            n = int(self.headers.get("Content-Length", "0"))
            return self.rfile.read(n) if n else b""

        def _kv_path(self) -> tuple[str, str] | None:
            parts = self.path.split("/")
            if len(parts) == 5 and parts[1] == "v2" and parts[2] == "kv":
                return unquote(parts[3]), unquote(parts[4])
            return None

        def do_GET(self) -> None:
            op_id, principal, deadline = self._base()
            nk = self._kv_path()
            if nk is None:
                self._send(404, {"error": "route"})
                return
            req = Request("get", ns=nk[0], key=nk[1], principal=principal, deadline=deadline)
            self._send(*proxy.submit(req))

        def do_PUT(self) -> None:
            op_id, principal, deadline = self._base()
            body = self._body()
            nk = self._kv_path()
            if nk is None:
                self._send(404, {"error": "route"})
                return
            req = Request("put", ns=nk[0], key=nk[1], value=body.decode("utf-8"), op_id=op_id,
                          principal=principal, deadline=deadline)
            self._send(*proxy.submit(req))

        def do_DELETE(self) -> None:
            op_id, principal, deadline = self._base()
            nk = self._kv_path()
            if nk is None:
                self._send(404, {"error": "route"})
                return
            req = Request("delete", ns=nk[0], key=nk[1], op_id=op_id, principal=principal, deadline=deadline)
            self._send(*proxy.submit(req))

        def do_POST(self) -> None:
            op_id, principal, deadline = self._base()
            raw = self._body()
            if self.path != "/v2/op":
                self._send(404, {"error": "route"})
                return
            try:
                doc = json.loads(raw or b"{}")
                kind = doc["kind"]
                allowed = OP_FIELDS[kind]
            except (ValueError, KeyError, TypeError):
                self._send(400, {"error": "bad_request", "route": "/v2/op"})
                return
            extra = sorted(set(doc) - allowed)
            if extra and self.headers.get(STRICT_FIELDS_HEADER) == "1":
                self._send(400, {"error": "strict_fields", "route": "/v2/op", "kind": kind, "field": extra[0]})
                return
            fields = {k: doc[k] for k in allowed if k in doc and k != "kind"}
            req = Request(kind, principal=principal, deadline=deadline, **fields)
            if req.is_mutation:
                req.op_id = op_id
            self._send(*proxy.submit(req))

    return Handler


# --------------------------------------------------------------------------- owner


@dataclass
class AdmissionProfile:
    """Pre-freeze admission calculation inputs (design 'contract', third bullet)."""

    min_client_deadline_s: float = 5.0      # D
    worst_service_s: float = 0.05           # L
    burst: int = 64                         # b
    peak_rate_rps: float = 500.0            # r
    hold_interval_s: float = 1.0            # H (measured freeze/settle/promote-or-resume)
    queue_drain_s: float = 0.2
    margin_s: float = 0.2
    resume_reserve_s: float = 0.5
    measured_release_rate_rps: float = 2000.0


@dataclass
class HandoffResult:
    outcome: str                        # COMMITTED | ABORTED | REFUSED | HOLD | REVERSED
    reason: str | None = None
    op_id: str | None = None
    cut: dict[str, Any] | None = None
    term: int | None = None
    phases: list[str] = field(default_factory=list)
    hold_s: float = 0.0
    released: int = 0


class HandoffOwner:
    """Runs one live operation: BIND, ARM, CAPTURE, WARM, QUIESCE, VERIFY, TRANSFER."""

    def __init__(self, proxy: HandoffProxy, control: ControlStore, guard: WriterGuard,
                 archive: IndependentArchive, custody: CustodyStore,
                 backend_factory: Callable[[str], SimBackend] | None = None) -> None:
        self.proxy = proxy
        self.control = control
        self.guard = guard
        self.archive = archive
        self.custody = custody
        self.backend_factory = backend_factory
        self.journal: list[dict[str, Any]] = []

    # -- helpers ------------------------------------------------------------------

    def _journal(self, op_id: str, phase: str, **info: Any) -> None:
        self.journal.append({"op_id": op_id, "phase": phase, **info})

    def admission_refusal(self, profile: AdmissionProfile | None) -> str | None:
        if profile is None:
            return "missing_bounds"
        p = profile
        if min(p.min_client_deadline_s, p.worst_service_s, p.hold_interval_s, p.peak_rate_rps) <= 0:
            return "missing_bounds"
        need_queue = p.burst + math.ceil(p.peak_rate_rps * p.hold_interval_s)
        if self.proxy.queue_capacity < need_queue:
            return f"queue_capacity:{self.proxy.queue_capacity}<{need_queue}"
        if p.measured_release_rate_rps <= p.peak_rate_rps:
            return "release_rate_not_above_offered_rate"
        if p.hold_interval_s + p.queue_drain_s + p.worst_service_s + p.margin_s >= p.min_client_deadline_s:
            return "deadline_budget"
        if p.resume_reserve_s >= p.min_client_deadline_s:
            return "resume_reserve"
        return None

    def _budget_check(self, reserve: float) -> Callable[[], None]:
        def check() -> None:
            ed = self.proxy.earliest_queued_deadline()
            if ed is not None and time.monotonic() >= ed - reserve:
                raise SafeAbort("safe_abort_deadline", f"{ed - time.monotonic():.3f}s left")
        return check

    # -- protocol ------------------------------------------------------------------

    def handoff(self, src_name: str, dst_name: str, *, profile: AdmissionProfile | None = None,
                faults: dict[str, Any] | None = None,
                hooks: dict[str, Callable[[dict[str, Any]], None]] | None = None) -> HandoffResult:
        faults = dict(faults or {})
        hooks = dict(hooks or {})
        profile = profile if profile is not None else AdmissionProfile()
        op_id = f"handoff-{uuid.uuid4().hex}"
        res = HandoffResult(outcome="RUNNING", op_id=op_id)
        src = self.proxy.backends[src_name]
        dst = self.proxy.backends[dst_name]
        ctx: dict[str, Any] = {"op_id": op_id, "src": src, "dst": dst, "result": res}

        def phase(name: str) -> None:
            res.phases.append(name)
            self._journal(op_id, name)
            if name in hooks:
                hooks[name](ctx)
            crash = faults.get("crash_dst_at")
            if crash == name:
                dst.crash()

        # Bootstrap: only an already-owning ingress may run a same-address handoff.
        if not self.proxy.owns_public_ingress:
            res.outcome, res.reason = "HOLD", "bootstrap_ingress_not_owned"
            self._journal(op_id, "HOLD", reason=res.reason)
            return res
        refusal = self.admission_refusal(profile)
        if refusal is not None:
            res.outcome, res.reason = "REFUSED", refusal
            self._journal(op_id, "REFUSED", reason=refusal)
            return res

        check = self._budget_check(profile.resume_reserve_s)

        # BIND
        rec = self.control.read()
        if rec["holder"] != src_name or self.guard.holder != src_name or src.mode != "active":
            res.outcome, res.reason = "REFUSED", "source_not_sole_grant_holder"
            return res
        if dst.mode == "active" or self.proxy.pointer != src_name:
            res.outcome, res.reason = "REFUSED", "candidate_or_pointer_unexpected"
            return res
        old_term = rec["term"]
        self._journal(op_id, "BIND", src_sha=src.binary_sha, dst_sha=dst.binary_sha,
                      frontend=self.proxy.frontend_generation, term=old_term, record_version=rec["version"])
        phase("BIND")

        held = False
        prepared_version: int | None = None
        try:
            # ARM: the archive must already cover the whole acknowledged prefix of A.
            if self.archive.last_seq != src.next_seq - 1:
                raise GateFailed("archive_does_not_cover_acked_prefix")
            base_seq = src.next_seq
            p_image = src.image()
            self.custody.seal(f"{op_id}/P", p_image)
            if faults.get("corrupt_custody") == "P":
                self.custody.corrupt(f"{op_id}/P")
            phase("ARMED")

            # WARM B: incremental if B holds an exact prefix of the chain, else restore P.
            dst.enter_importer()
            anchor = self.archive.batch_at(dst.next_seq - 1) if dst.next_seq > 1 else None
            if dst.reusable and anchor is not None and anchor["sha"] == dst.last_sha:
                warm_mode = "incremental"
            else:
                dst.restore(self.custody.load(f"{op_id}/P"))
                warm_mode = "restore_P"
            dst.import_batches(self.archive.since(dst.next_seq))
            self._journal(op_id, "WARMED", mode=warm_mode, base_seq=base_seq)
            phase("WARMED")

            # QUIESCE: one admission lock over the interface; queue new work; drain A.
            t_hold = time.monotonic()
            self.proxy.begin_hold()
            held = True
            phase("HOLD")
            self.proxy.wait_drained(src_name, check, timeout=profile.min_client_deadline_s)
            if not src.gate.close_and_join(timeout=profile.min_client_deadline_s):
                raise GateFailed("writer_join_timeout")
            src.fence()
            check()
            cut = src.cut()
            cut["term"] = old_term
            self.custody.seal(f"{op_id}/F", src.image())
            res.cut = cut
            self._journal(op_id, "SEALED_F", cut=cut)
            phase("QUIESCED")
            if faults.get("corrupt_custody") == "F":
                self.custody.corrupt(f"{op_id}/F")
            if faults.get("untracked_change_after_seal"):
                src.untracked_write("sys", "untracked", "x")

            # VERIFY final preimage at F and B at F.
            slow = float(faults.get("slow_verify_s", 0.0))
            end_slow = time.monotonic() + slow
            while time.monotonic() < end_slow:
                check()
                time.sleep(0.005)
            check()
            f_image = self.custody.load(f"{op_id}/F")
            if src.state_digest() != cut["digest"]:
                raise GateFailed("preimage_mismatch", "source changed after the sealed cut")
            if self.backend_factory is not None:
                rehearsal = self.backend_factory("old-reader-rehearsal")
                rehearsal.restore(f_image)
                if rehearsal.state_digest() != cut["digest"]:
                    raise GateFailed("preimage_mismatch", "old-reader rehearsal digest differs")
            tail = self.archive.since(dst.next_seq)
            if "tail_filter" in faults:
                tail = faults["tail_filter"](tail)
            dst.import_batches(tail)
            if faults.get("dst_extra_state"):
                dst.untracked_write("ns", "extra", "x")
            if dst.next_seq != cut["next_seq"] or dst.last_sha != cut["last_batch_sha"]:
                raise GateFailed("standby_not_at_F", f"{dst.next_seq} vs {cut['next_seq']}")
            if dst.state_digest() != cut["digest"]:
                raise GateFailed("standby_digest_mismatch")
            check()
            phase("VERIFIED")

            # TRANSFER: PREPARED, release A's handle, one flushed CAS to COMMITTED.
            rec = self.control.read()
            rec = self.control.cas(rec["version"], {"phase": "PREPARED", "candidate": dst_name,
                                                   "op_id": op_id, "cut": cut, "manifest_digest": cut["digest"]})
            prepared_version = rec["version"]
            if src.gate.permits != 0 or src.mode == "active":
                raise GateFailed("source_not_fenced")
            self.guard.release(src_name)
            if dst.mode == "crashed":
                raise GateFailed("standby_crashed")
            self.guard.acquire(dst_name)
            phase("PREPARED")
            if dst.mode == "crashed":
                raise GateFailed("standby_crashed")
            check()
            if faults.get("lose_commit_reply"):
                self.control.lose_next_reply = True
            new_term = old_term + 1
            try:
                self.control.cas(prepared_version, {"phase": "COMMITTED", "holder": dst_name,
                                                    "candidate": None, "term": new_term})
            except ControlReplyLost:
                pass
            except GateFailed:
                raise
            decided = self.control.read_durable()
            if not (decided["phase"] == "COMMITTED" and decided["op_id"] == op_id
                    and decided["holder"] == dst_name and decided["term"] == new_term):
                raise GateFailed("commit_not_observed")
            self._journal(op_id, "COMMITTED", term=new_term)
        except HandoffError as err:
            res.reason = err.code
            res.outcome = "ABORTED"
            self._rollback(op_id, src, dst, prepared_version, held, res)
            return res

        # After the decision: complete B or reverse with a fresh, forward-numbered term.
        res.term = new_term
        phase("DECIDED")
        try:
            dst.activate(new_term)
        except (HandoffError,) as err:
            res.reason = f"post_commit:{err.code}"
            return self._reverse_after_commit(op_id, src, dst, new_term, cut, res, t_hold)
        res.released = self.proxy.release(dst_name)
        res.hold_s = time.monotonic() - t_hold
        res.outcome = "COMMITTED"
        phase("RELEASED")
        return res

    def _rollback(self, op_id: str, src: SimBackend, dst: SimBackend, prepared_version: int | None,
                  held: bool, res: HandoffResult) -> None:
        """Before the decision the only permitted abort restores A under proof."""
        dst.fence()
        dst.reusable = False
        if self.guard.holder == dst.name:
            self.guard.release(dst.name)
        rec = self.control.read_durable()
        if prepared_version is not None and rec["phase"] == "PREPARED" and rec["op_id"] == op_id:
            self.control.cas(rec["version"], {"phase": "ACTIVE", "candidate": None})
        rec = self.control.read_durable()
        if rec["phase"] == "COMMITTED" and rec["holder"] == dst.name:
            raise RuntimeError("rollback after decision is not permitted")  # pragma: no cover
        if self.guard.holder is None:
            self.guard.acquire(src.name)
        src.activate(rec["term"])
        self._journal(op_id, "ABORTED", reason=res.reason)
        if held:
            res.released = self.proxy.release(src.name)

    def _reverse_after_commit(self, op_id: str, src: SimBackend, dst: SimBackend, committed_term: int,
                              cut: dict[str, Any], res: HandoffResult, t_hold: float) -> HandoffResult:
        """B unusable after COMMITTED: fence B, prove G, reverse with term+1 (never blind)."""
        dst.fence()
        g_last = self.archive.last_seq
        if g_last != cut["last_seq"]:
            # B acknowledged work beyond F; replay (F,G] into A before reversing.
            src.enter_importer()
            src.import_batches(self.archive.since(src.next_seq))
        if src.last_sha != (self.archive.batch_at(g_last) or {"sha": GENESIS_SHA})["sha"]:
            res.outcome = "HOLD"
            res.reason = "reverse_prefix_unproven"
            return res
        if self.guard.holder == dst.name:
            self.guard.release(dst.name)
        self.guard.acquire(src.name)
        rec = self.control.read_durable()
        reverse_term = committed_term + 1
        self.control.cas(rec["version"], {"phase": "COMMITTED", "holder": src.name, "term": reverse_term,
                                          "op_id": f"{op_id}/reverse", "cut": cut})
        src.activate(reverse_term)
        self._journal(op_id, "REVERSED", term=reverse_term)
        res.released = self.proxy.release(src.name)
        res.hold_s = time.monotonic() - t_hold
        res.term = reverse_term
        res.outcome = "REVERSED"
        return res


# --------------------------------------------------------------------------- fixture


@dataclass
class Fixture:
    root: str
    control: ControlStore
    guard: WriterGuard
    archive: IndependentArchive
    custody: CustodyStore
    a: SimBackend
    b: SimBackend
    proxy: HandoffProxy
    owner: HandoffOwner
    service_uuid: str

    def replace_backend(self, name: str, binary_version: str = "new") -> SimBackend:
        """Provision a fresh, empty standby slot (e.g. after a crashed candidate)."""
        if self.proxy.pointer == name:
            raise ValueError("cannot replace the selected backend")
        fresh = SimBackend(name, binary_version, self.control, self.guard, self.archive,
                           service_uuid=self.service_uuid)
        self.proxy.backends[name] = fresh
        if name == "A":
            self.a = fresh
        else:
            self.b = fresh
        return fresh


def build_fixture(root: str, *, start_listener: bool = True, owns_public_ingress: bool = True,
                  queue_capacity: int = 4096) -> Fixture:
    """A, B, independent archive/control/custody and the stable frontend, all isolated."""
    os.makedirs(root, exist_ok=True)
    service_uuid = str(uuid.uuid4())
    control = ControlStore(os.path.join(root, "control-record.json"), service_uuid, "A")
    guard = WriterGuard("A")
    archive = IndependentArchive()
    custody = CustodyStore()
    a = SimBackend("A", "old", control, guard, archive, service_uuid=service_uuid)
    b = SimBackend("B", "new", control, guard, archive, service_uuid=service_uuid)
    a.activate(1)

    def factory(name: str) -> SimBackend:
        return SimBackend(name, "old", control, WriterGuard(None), IndependentArchive(), service_uuid=service_uuid)  # type: ignore[arg-type]

    proxy = HandoffProxy({"A": a, "B": b}, "A", owns_public_ingress=owns_public_ingress,
                         queue_capacity=queue_capacity)
    if start_listener:
        proxy.start()
    owner = HandoffOwner(proxy, control, guard, archive, custody, backend_factory=factory)
    return Fixture(root, control, guard, archive, custody, a, b, proxy, owner, service_uuid)


def verify_zero_loss(ledger: list[dict[str, Any]], authority: SimBackend) -> dict[str, int]:
    """Observer oracle: dropped valid requests, lost acknowledged writes, duplicate mutations.

    ``ledger`` rows: {op_id, kind, status, body, expected_statuses (optional), principal}.
    """
    dropped = lost = mismatched = 0
    for row in ledger:
        ok = row.get("expected_statuses", (200,))
        if row["status"] not in ok:
            dropped += 1
            continue
        if row["kind"] in MUTATING_KINDS and row["status"] == 200:
            rec = authority.receipts.get(_receipt_key(row.get("principal", "anonymous"), row["op_id"]))
            if rec is None:
                lost += 1
                continue
            body = {k: v for k, v in row["body"].items() if k not in ("op_id", "replayed", "served_by")}
            if body != rec["result"]:
                mismatched += 1
    per_op = Counter((b["scope"], b["op_id"]) for b in authority.wal if b["op_id"] is not None)
    duplicates = sum(n - 1 for n in per_op.values() if n > 1)
    return {"offered": len(ledger), "dropped": dropped, "lost_acked": lost,
            "receipt_mismatch": mismatched, "duplicate_mutations": duplicates}
