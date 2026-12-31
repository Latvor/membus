"""Stable listener and queued admission across a backend transfer."""

from __future__ import annotations

import json
import threading
import time
import uuid
from collections import Counter, deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable
from urllib.parse import unquote

from .protocol import (
    LIVE_MEMBUS_PORT, FRONTEND_GENERATION_HEADER, IDEMPOTENCY_HEADER, DEADLINE_HEADER,
    PRINCIPAL_HEADER, STRICT_FIELDS_HEADER, INTERNAL_HEADER_PREFIX, OP_FIELDS, GateFailed,
    RoleFenced, BackendCrashed, AmbiguousReply, IdempotencyConflict, NotFound, CutExpired,
    Request,
)
from .backend import SimBackend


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
