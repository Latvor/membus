"""Reference model of the Membus v2 zero-downtime local handoff proxy.

This module encodes design ``the zero-downtime live-handoff design``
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

import math
import os
import time
import uuid
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Callable

if __package__:
    from .handoff_model.protocol import (
        DESIGN_KEY, DESIGN_VERSION, LIVE_MEMBUS_PORT, FRONTEND_GENERATION_HEADER,
        IDEMPOTENCY_HEADER, DEADLINE_HEADER, PRINCIPAL_HEADER, STRICT_FIELDS_HEADER,
        INTERNAL_HEADER_PREFIX, MUTATING_KINDS, READ_KINDS, OP_FIELDS, CHAOS_SCENARIOS,
        HandoffError, GateFailed, SafeAbort, RoleFenced, BackendCrashed, AmbiguousReply,
        IdempotencyConflict, NotFound, CutExpired, ControlReplyLost, canonical, sha256_hex,
        batch_digest, _kv_key, _split_kv_key, _receipt_key, GENESIS_SHA, Request,
    )
    from .handoff_model.authority import (
        ControlStore, WriterGuard, WriterGate, IndependentArchive, CustodyStore,
    )
    from .handoff_model.backend import SimBackend
    from .handoff_model.frontend import _Pending, HandoffProxy, _make_handler
else:
    from handoff_model.protocol import (
        DESIGN_KEY, DESIGN_VERSION, LIVE_MEMBUS_PORT, FRONTEND_GENERATION_HEADER,
        IDEMPOTENCY_HEADER, DEADLINE_HEADER, PRINCIPAL_HEADER, STRICT_FIELDS_HEADER,
        INTERNAL_HEADER_PREFIX, MUTATING_KINDS, READ_KINDS, OP_FIELDS, CHAOS_SCENARIOS,
        HandoffError, GateFailed, SafeAbort, RoleFenced, BackendCrashed, AmbiguousReply,
        IdempotencyConflict, NotFound, CutExpired, ControlReplyLost, canonical, sha256_hex,
        batch_digest, _kv_key, _split_kv_key, _receipt_key, GENESIS_SHA, Request,
    )
    from handoff_model.authority import (
        ControlStore, WriterGuard, WriterGate, IndependentArchive, CustodyStore,
    )
    from handoff_model.backend import SimBackend
    from handoff_model.frontend import _Pending, HandoffProxy, _make_handler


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


@dataclass(frozen=True)
class _PreparedTransfer:
    op_id: str
    version: int
    new_term: int
    source_name: str
    destination_name: str
    source: SimBackend
    destination: SimBackend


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

    def _warm(self, op_id: str, src: SimBackend, dst: SimBackend,
              faults: dict[str, Any], phase: Callable[[str], None]) -> None:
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

    def _verify_cut(self, op_id: str, src: SimBackend, dst: SimBackend,
                    cut: dict[str, Any], faults: dict[str, Any], check: Callable[[], None]) -> None:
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

    def _commit_prepared(self, transfer: _PreparedTransfer, faults: dict[str, Any],
                         phase: Callable[[str], None], check: Callable[[], None]) -> None:
        op_id = transfer.op_id
        if transfer.source.gate.permits != 0 or transfer.source.mode == "active":
            raise GateFailed("source_not_fenced")
        self.guard.release(transfer.source_name)
        if transfer.destination.mode == "crashed":
            raise GateFailed("standby_crashed")
        self.guard.acquire(transfer.destination_name)
        phase("PREPARED")
        if transfer.destination.mode == "crashed":
            raise GateFailed("standby_crashed")
        check()
        if faults.get("lose_commit_reply"):
            self.control.lose_next_reply = True
        try:
            self.control.cas(transfer.version, {
                "phase": "COMMITTED", "holder": transfer.destination_name,
                "candidate": None, "term": transfer.new_term,
            })
        except ControlReplyLost:
            pass
        decided = self.control.read_durable()
        if not (decided["phase"] == "COMMITTED" and decided["op_id"] == op_id
                and decided["holder"] == transfer.destination_name
                and decided["term"] == transfer.new_term):
            raise GateFailed("commit_not_observed")
        self._journal(op_id, "COMMITTED", term=transfer.new_term)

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
            self._warm(op_id, src, dst, faults, phase)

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

            self._verify_cut(op_id, src, dst, cut, faults, check)
            phase("VERIFIED")

            # TRANSFER: PREPARED, release A's handle, one flushed CAS to COMMITTED.
            rec = self.control.read()
            rec = self.control.cas(rec["version"], {"phase": "PREPARED", "candidate": dst_name,
                                                   "op_id": op_id, "cut": cut, "manifest_digest": cut["digest"]})
            prepared_version = rec["version"]
            new_term = old_term + 1
            transfer = _PreparedTransfer(op_id, prepared_version, new_term, src_name, dst_name, src, dst)
            self._commit_prepared(transfer, faults, phase, check)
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
