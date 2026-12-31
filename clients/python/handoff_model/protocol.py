"""Requests, wire constants, identities and failure types for the handoff model."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any



DESIGN_KEY = "the zero-downtime live-handoff design"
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
