"""Private backend with a replayable log, pinned reads and atomic receipts."""

from __future__ import annotations

import copy
import json
import threading
import time
import uuid
from collections import Counter
from typing import Any, Callable

from .protocol import (
    GateFailed, RoleFenced, BackendCrashed, IdempotencyConflict, NotFound, CutExpired,
    canonical, sha256_hex, batch_digest, _kv_key, _split_kv_key, _receipt_key, GENESIS_SHA,
    Request,
)
from .authority import ControlStore, WriterGuard, WriterGate, IndependentArchive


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
