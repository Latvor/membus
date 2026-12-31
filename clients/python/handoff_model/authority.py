"""Durable decisions, exclusive writer admission and independent recovery images."""

from __future__ import annotations

import copy
import json
import os
import threading
import time
from typing import Any

from .protocol import GateFailed, RoleFenced, ControlReplyLost, canonical, sha256_hex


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
