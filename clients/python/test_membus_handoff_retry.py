"""Unit and fake-HTTP-proxy chaos tests for membus_handoff_retry.

Nothing here needs a Membus binary. The chaos tests drive the real
``MembusClient`` through a fault-injecting HTTP proxy in front of an in-process
fake resident that deduplicates writes by ``X-Membus-Idempotency-Key``.
"""

from __future__ import annotations

import base64
import hashlib
import json
import pathlib
import socket
import struct
import sys
import threading
import time
import unittest
import urllib.parse
from collections import deque
from contextlib import closing
from http.client import HTTPConnection, RemoteDisconnected
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable

_CLIENT_DIR = str(pathlib.Path(__file__).resolve().parent)
_ADDED_SYS_PATH = _CLIENT_DIR not in sys.path
if _ADDED_SYS_PATH:
    sys.path.insert(0, _CLIENT_DIR)
try:
    from membus_handoff_retry import (
        RECEIPT_PENDING,
        HandoffOutcomeUnknownError,
        HandoffRetryClient,
        HandoffRetryExhaustedError,
        HandoffRetryPolicy,
        RetryEvent,
        new_idempotency_key,
        with_handoff_retry,
    )
    from membus_v2_client import (
        CommitResult,
        LeaseGrant,
        MembusClient,
        MembusConflictError,
        MembusError,
        MembusSnapshotExpiredError,
        MembusUnavailableError,
        PrefixScanPage,
        _parse_http_error,
    )
finally:
    if _ADDED_SYS_PATH and _CLIENT_DIR in sys.path:
        sys.path.remove(_CLIENT_DIR)


def _receipt(seq: int = 7, replay: bool | None = False) -> CommitResult:
    return CommitResult(seq=seq, epoch=1, versions=(seq,), idempotent_replay=replay)


def _transport() -> MembusUnavailableError:
    return MembusUnavailableError(0, "transport", "ConnectionResetError")


def _busy() -> MembusUnavailableError:
    return _parse_http_error(503, b'{"error":"busy","message":"handoff freeze"}')  # type: ignore[return-value]


class FakeClock:
    def __init__(self) -> None:
        self.now = 100.0
        self.sleeps: list[float] = []

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        assert seconds >= 0
        self.sleeps.append(seconds)
        self.now += seconds


class ScriptedClient:
    """Stands in for MembusClient. Each call consumes the next scripted outcome."""

    def __init__(self, *outcomes: Any, timeout: float | None = None) -> None:
        self.outcomes = deque(outcomes)
        self.calls: list[tuple[str, tuple[Any, ...], dict[str, Any], float | None]] = []
        if timeout is not None:
            self.timeout = timeout

    def _next(self, name: str, args: tuple[Any, ...], kwargs: dict[str, Any]) -> Any:
        self.calls.append((name, args, dict(kwargs), getattr(self, "timeout", None)))
        outcome = self.outcomes.popleft() if self.outcomes else _receipt()
        if isinstance(outcome, BaseException):
            raise outcome
        if callable(outcome):
            return outcome(*args, **kwargs)
        return outcome

    def __getattr__(self, name: str) -> Callable[..., Any]:
        if name.startswith("_"):
            raise AttributeError(name)
        return lambda *args, **kwargs: self._next(name, args, kwargs)


def _wrap(client: Any, clock: FakeClock, **policy: Any) -> HandoffRetryClient:
    opts: dict[str, Any] = {"base_delay_s": 0.1, "max_delay_s": 0.8, "jitter": 0.0, "deadline_s": 5.0}
    opts.update(policy)
    keys = iter(f"gen-{i}" for i in range(1, 1000))
    return with_handoff_retry(
        client,
        HandoffRetryPolicy(**opts),
        clock=clock,
        sleep=clock.sleep,
        unit_random=lambda: 0.0,
        key_factory=lambda: next(keys),
    )


# --------------------------------------------------------------------------- unit


class PolicyTests(unittest.TestCase):
    def test_defaults_are_bounded(self) -> None:
        p = HandoffRetryPolicy()
        self.assertEqual(p.retry_statuses, frozenset({502, 503, 504}))
        self.assertTrue(p.generate_idempotency_keys)
        self.assertGreater(p.max_attempts, 1)
        self.assertLessEqual(p.max_delay_s, p.deadline_s)

    def test_invalid_values_are_rejected(self) -> None:
        bad = [
            {"deadline_s": 0}, {"deadline_s": -1}, {"deadline_s": float("inf")},
            {"deadline_s": float("nan")}, {"deadline_s": True},
            {"max_attempts": 0}, {"max_attempts": 1.5}, {"max_attempts": True},
            {"base_delay_s": -0.1}, {"base_delay_s": 2.0, "max_delay_s": 1.0},
            {"multiplier": 0.5}, {"jitter": 1.5}, {"jitter": -0.1},
            {"max_retry_after_s": -1}, {"min_attempt_timeout_s": 0},
            {"retry_statuses": frozenset({409})}, {"retry_statuses": frozenset({412})},
            {"retry_statuses": frozenset({400})}, {"retry_statuses": frozenset({500})},
            {"generate_idempotency_keys": 1},
        ]
        for kwargs in bad:
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                HandoffRetryPolicy(**kwargs)

    def test_backoff_is_exponential_capped_and_jittered_downward(self) -> None:
        p = HandoffRetryPolicy(base_delay_s=0.1, max_delay_s=0.5, multiplier=2.0, jitter=0.5)
        self.assertEqual([p.backoff_s(n, 0.0) for n in range(1, 6)], [0.1, 0.2, 0.4, 0.5, 0.5])
        self.assertAlmostEqual(p.backoff_s(3, 0.999999), 0.2, places=5)
        for r in (0.0, 0.25, 0.5, 0.99):
            self.assertTrue(0.2 <= p.backoff_s(3, r) <= 0.4)
        self.assertEqual(p.backoff_s(10_000, 0.0), 0.5)

    def test_generated_keys_are_unique_and_header_safe(self) -> None:
        keys = {new_idempotency_key() for _ in range(2000)}
        self.assertEqual(len(keys), 2000)
        for key in list(keys)[:50]:
            self.assertTrue(key.startswith("mbh-"))
            self.assertTrue(all(0x20 <= ord(c) < 0x7F for c in key))
            self.assertLessEqual(len(key), 256)


class KeyedWriteTests(unittest.TestCase):
    def setUp(self) -> None:
        self.clock = FakeClock()

    def test_generated_key_is_allocated_once_and_reused_on_every_retry(self) -> None:
        client = ScriptedClient(_busy(), _transport(), _receipt(replay=True))
        result = _wrap(client, self.clock).put("ns", "k", b"v", expected=3, ack="Flush")
        self.assertTrue(result.idempotent_replay)
        self.assertEqual(len(client.calls), 3)
        for name, args, kwargs, _t in client.calls:
            self.assertEqual(name, "put")
            self.assertEqual(args, ("ns", "k", b"v"))
            self.assertEqual(kwargs, {"idempotency_key": "gen-1", "expected": 3, "ack": "Flush"})
        self.assertEqual(self.clock.sleeps, [0.1, 0.2])

    def test_two_logical_writes_get_two_keys(self) -> None:
        client = ScriptedClient(_receipt(), _receipt())
        wrapped = _wrap(client, self.clock)
        wrapped.put("ns", "counter", b"+1")
        wrapped.put("ns", "counter", b"+1")
        self.assertEqual([c[2]["idempotency_key"] for c in client.calls], ["gen-1", "gen-2"])

    def test_caller_durable_key_is_used_verbatim(self) -> None:
        client = ScriptedClient(_transport(), _receipt(replay=True))
        _wrap(client, self.clock).delete("ns", "k", idempotency_key="outbox/42", expected=9)
        self.assertEqual([c[2]["idempotency_key"] for c in client.calls], ["outbox/42"] * 2)
        self.assertEqual(client.calls[0][0], "delete")
        self.assertEqual(client.calls[0][2]["expected"], 9)

    def test_invalid_caller_keys_are_rejected_before_sending(self) -> None:
        for key in ("", "x" * 257, "a\nb", "tab\there", "\x7f", "café", 5, b"bytes"):
            client = ScriptedClient()
            with self.subTest(key=key), self.assertRaises(ValueError):
                _wrap(client, self.clock).put("ns", "k", b"v", idempotency_key=key)
            self.assertEqual(client.calls, [])
        client = ScriptedClient()
        _wrap(client, self.clock).put("ns", "k", b"v", idempotency_key="x" * 256)
        self.assertEqual(len(client.calls), 1)

    def test_commit_tx_reuses_identical_guards_mutations_and_key(self) -> None:
        guards = [{"namespace": "ns", "key": "g", "expected": 4}]
        mutations = [{"namespace": "ns", "key": "a", "value": b"1"}]
        client = ScriptedClient(_transport(), _busy(), _receipt(replay=True))
        _wrap(client, self.clock).commit_tx(guards=guards, mutations=mutations, ack="Flush")
        self.assertEqual(len(client.calls), 3)
        for name, _args, kwargs, _t in client.calls:
            self.assertEqual(name, "commit_tx")
            self.assertIs(kwargs["guards"], guards)
            self.assertIs(kwargs["mutations"], mutations)
            self.assertEqual(kwargs["idempotency_key"], "gen-1")

    def test_generic_write_passes_key_to_operation(self) -> None:
        seen: list[str] = []

        def op(a: int, *, idempotency_key: str, flag: bool) -> str:
            seen.append(idempotency_key)
            if len(seen) < 3:
                raise ConnectionResetError(10054, "reset")
            return f"ok:{a}:{flag}"

        out = _wrap(ScriptedClient(), self.clock).write(op, 1, flag=True, idempotency_key="op-1")
        self.assertEqual(out, "ok:1:True")
        self.assertEqual(seen, ["op-1"] * 3)

    def test_unkeyed_writes_are_never_retried(self) -> None:
        for err in (_busy(), _transport(), ConnectionResetError(), _parse_http_error(504, b"")):
            client = ScriptedClient(err, _receipt())
            wrapped = _wrap(client, self.clock, generate_idempotency_keys=False)
            with self.subTest(err=err), self.assertRaises(type(err)):
                wrapped.put("ns", "k", b"v")
            self.assertEqual(len(client.calls), 1)
            self.assertIsNone(client.calls[0][2]["idempotency_key"])

    def test_unkeyed_generic_write_is_sent_once(self) -> None:
        calls: list[Any] = []

        def op(*, idempotency_key: str | None) -> None:
            calls.append(idempotency_key)
            raise _transport()

        wrapped = _wrap(ScriptedClient(), self.clock, generate_idempotency_keys=False)
        with self.assertRaises(MembusUnavailableError):
            wrapped.write(op)
        self.assertEqual(calls, [None])

    def test_content_addressed_blob_write_is_retried_without_key(self) -> None:
        client = ScriptedClient(_transport(), _busy(), "ab" * 32)
        self.assertEqual(_wrap(client, self.clock).put_cas_blob("ns", b"data", ack="flush"), "ab" * 32)
        self.assertEqual(len(client.calls), 3)
        self.assertNotIn("idempotency_key", client.calls[0][2])

    def test_semantic_errors_fail_fast_with_one_attempt(self) -> None:
        errors = [
            _parse_http_error(400, b'{"error":"invalid_argument","message":"bad"}'),
            _parse_http_error(401, b'{"error":"unauthorized","message":"no"}'),
            _parse_http_error(403, b'{"error":"forbidden","message":"no"}'),
            _parse_http_error(404, b'{"error":"not_found","message":"no"}'),
            _parse_http_error(409, b'{"error":"conflict","message":"version"}'),
            _parse_http_error(409, b'{"error":"tx_conflict","message":"guard"}'),
            _parse_http_error(409, b'{"error":"lease_held","message":"held"}'),
            _parse_http_error(409, b'{"error":"idempotency_conflict","message":"payload"}'),
            _parse_http_error(412, b'{"error":"precondition_failed","message":"cas"}'),
            _parse_http_error(410, b'{"error":"cut_expired","message":"pin"}'),
            _parse_http_error(413, b'{"error":"frame_too_large","message":"big"}'),
            _parse_http_error(500, b'{"error":"storage","message":"disk"}'),
            _parse_http_error(429, b'{"error":"rate_limited","message":"slow"}'),
            MembusError(500, "protocol", "invalid commit receipt"),
            MembusError(0, "namespace_scope", "outside scope"),
            ValueError("bad request shape"),
        ]
        for err in errors:
            for method in ("put", "commit_tx", "get"):
                client = ScriptedClient(err, _receipt())
                wrapped = _wrap(client, self.clock)
                call = {
                    "put": lambda: wrapped.put("ns", "k", b"v"),
                    "commit_tx": lambda: wrapped.commit_tx(mutations=[]),
                    "get": lambda: wrapped.get("ns", "k"),
                }[method]
                with self.subTest(err=err, method=method):
                    with self.assertRaises(type(err)) as ctx:
                        call()
                    self.assertIs(ctx.exception, err)
                    self.assertEqual(len(client.calls), 1)
        self.assertEqual(self.clock.sleeps, [])

    def test_409_and_412_are_conflict_errors_and_never_retried(self) -> None:
        for status in (409, 412):
            err = _parse_http_error(status, b'{"error":"conflict","message":"cas"}')
            self.assertIsInstance(err, MembusConflictError)
            client = ScriptedClient(err)
            with self.assertRaises(MembusConflictError):
                _wrap(client, self.clock).put("ns", "k", b"v", expected=1)
            self.assertEqual(len(client.calls), 1)

    def test_idempotency_conflict_after_ambiguity_is_terminal_as_is(self) -> None:
        conflict = _parse_http_error(409, b'{"error":"idempotency_conflict","message":"x"}')
        client = ScriptedClient(_transport(), conflict)
        with self.assertRaises(MembusConflictError) as ctx:
            _wrap(client, self.clock).put("ns", "k", b"v")
        self.assertIs(ctx.exception, conflict)
        self.assertEqual(len(client.calls), 2)

    def test_guard_conflict_after_ambiguous_send_reports_unknown_outcome(self) -> None:
        for status in (409, 412):
            conflict = _parse_http_error(status, b'{"error":"conflict","message":"version moved"}')
            client = ScriptedClient(_transport(), conflict)
            with self.subTest(status=status):
                with self.assertRaises(HandoffOutcomeUnknownError) as ctx:
                    _wrap(client, self.clock).put("ns", "k", b"v", expected=1, idempotency_key="k-9")
                err = ctx.exception
                self.assertIs(err.__cause__, conflict)
                self.assertIs(err.last_error, conflict)
                self.assertEqual(err.idempotency_key, "k-9")
                self.assertEqual(err.attempts, 2)
                self.assertEqual(len(client.calls), 2)

    def test_guard_conflict_after_only_refusals_is_raised_as_is(self) -> None:
        conflict = _parse_http_error(412, b'{"error":"conflict","message":"cas"}')
        client = ScriptedClient(_busy(), _busy(), conflict)
        with self.assertRaises(MembusConflictError) as ctx:
            _wrap(client, self.clock).put("ns", "k", b"v", expected=1)
        self.assertIs(ctx.exception, conflict)

    def test_role_fenced_is_retried_unless_the_caller_owns_the_epoch_guard(self) -> None:
        for status in (409, 503):
            fenced = _parse_http_error(status, b'{"error":"role_fenced","message":"draining"}')
            client = ScriptedClient(fenced, _receipt())
            _wrap(client, self.clock).put("ns", "k", b"v")
            self.assertEqual(len(client.calls), 2)
            client = ScriptedClient(fenced, _receipt())
            with self.assertRaises(MembusUnavailableError) as ctx:
                _wrap(client, self.clock).put("ns", "k", b"v", role_epoch=4)
            self.assertIs(ctx.exception, fenced)
            self.assertEqual(len(client.calls), 1)

    def test_429_is_retried_only_when_opted_in(self) -> None:
        limited = _parse_http_error(429, b'{"error":"busy","message":"admission"}')
        client = ScriptedClient(limited, _receipt())
        with self.assertRaises(MembusUnavailableError):
            _wrap(client, self.clock).put("ns", "k", b"v")
        client = ScriptedClient(limited, _receipt())
        _wrap(client, self.clock, retry_statuses=frozenset({429, 503})).put("ns", "k", b"v")
        self.assertEqual(len(client.calls), 2)

    def test_status_subset_excludes_gateway_errors(self) -> None:
        client = ScriptedClient(_parse_http_error(502, b""), _receipt())
        with self.assertRaises(MembusUnavailableError):
            _wrap(client, self.clock, retry_statuses=frozenset({503})).put("ns", "k", b"v")
        self.assertEqual(len(client.calls), 1)


class DeadlineAndExhaustionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.clock = FakeClock()

    def test_refusals_until_deadline_raise_exhausted_without_sleeping_past_it(self) -> None:
        client = ScriptedClient(*[_busy()] * 100)
        start = self.clock.now
        with self.assertRaises(HandoffRetryExhaustedError) as ctx:
            _wrap(client, self.clock, deadline_s=1.0, max_attempts=100).put("ns", "k", b"v")
        err = ctx.exception
        self.assertLess(self.clock.now - start, 1.0)
        self.assertAlmostEqual(sum(self.clock.sleeps), self.clock.now - start)
        self.assertEqual(err.attempts, len(client.calls))
        self.assertEqual(err.status, 503)
        self.assertEqual(err.code, "handoff_retry_exhausted")
        self.assertEqual(err.idempotency_key, "gen-1")
        self.assertIsInstance(err, MembusUnavailableError)
        self.assertNotIsInstance(err, HandoffOutcomeUnknownError)
        # 0.1 + 0.2 + 0.4 = 0.7 slept; the next 0.8 would cross the deadline.
        self.assertEqual(self.clock.sleeps, [0.1, 0.2, 0.4])

    def test_ambiguous_send_then_refusals_report_unknown_outcome(self) -> None:
        client = ScriptedClient(_transport(), *[_busy()] * 50)
        with self.assertRaises(HandoffOutcomeUnknownError) as ctx:
            _wrap(client, self.clock, deadline_s=1.0, max_attempts=50).put(
                "ns", "k", b"v", idempotency_key="durable-7"
            )
        err = ctx.exception
        self.assertEqual(err.idempotency_key, "durable-7")
        self.assertEqual(err.code, "outcome_unknown")
        self.assertIn("durable-7", str(err))
        self.assertIsInstance(err, MembusUnavailableError)

    def test_gateway_timeouts_are_ambiguous(self) -> None:
        for status in (502, 504):
            client = ScriptedClient(*[_parse_http_error(status, b"")] * 3)
            with self.subTest(status=status), self.assertRaises(HandoffOutcomeUnknownError):
                _wrap(client, self.clock, max_attempts=3).put("ns", "k", b"v")
            self.assertEqual(len(client.calls), 3)

    def test_max_attempts_bounds_wire_sends(self) -> None:
        client = ScriptedClient(*[_busy()] * 10)
        with self.assertRaises(HandoffRetryExhaustedError) as ctx:
            _wrap(client, self.clock, max_attempts=3, deadline_s=100).put("ns", "k", b"v")
        self.assertEqual(len(client.calls), 3)
        self.assertEqual(ctx.exception.attempts, 3)
        self.assertEqual(len(self.clock.sleeps), 2)

    def test_single_attempt_policy_never_sleeps(self) -> None:
        client = ScriptedClient(_busy())
        with self.assertRaises(HandoffRetryExhaustedError):
            _wrap(client, self.clock, max_attempts=1).put("ns", "k", b"v")
        self.assertEqual(self.clock.sleeps, [])

    def test_per_call_deadline_overrides_policy(self) -> None:
        client = ScriptedClient(*[_busy()] * 20)
        with self.assertRaises(HandoffRetryExhaustedError):
            _wrap(client, self.clock, deadline_s=100, max_attempts=20).put(
                "ns", "k", b"v", deadline_s=0.25
            )
        self.assertEqual(self.clock.sleeps, [0.1])
        for bad in (0, -1, float("nan"), float("inf"), True):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                _wrap(ScriptedClient(), self.clock).get("ns", "k", deadline_s=bad)

    def test_retry_after_hint_is_honored_and_capped(self) -> None:
        hinted = _busy()
        hinted.retry_after_ms = 600  # type: ignore[attr-defined]
        huge = _busy()
        huge.retry_after_s = 60  # type: ignore[attr-defined]
        client = ScriptedClient(hinted, huge, _receipt())
        _wrap(client, self.clock, max_retry_after_s=1.5).put("ns", "k", b"v")
        self.assertEqual(self.clock.sleeps, [0.6, 1.5])

    def test_retry_after_hint_longer_than_deadline_stops_early(self) -> None:
        hinted = _busy()
        hinted.retry_after_s = 2.0  # type: ignore[attr-defined]
        client = ScriptedClient(hinted, _receipt())
        with self.assertRaises(HandoffRetryExhaustedError):
            _wrap(client, self.clock, deadline_s=1.0).put("ns", "k", b"v")
        self.assertEqual(self.clock.sleeps, [])

    def test_attempt_timeout_is_clamped_to_remaining_deadline(self) -> None:
        client = ScriptedClient(_busy(), _busy(), _receipt(), timeout=15.0)
        _wrap(client, self.clock, deadline_s=0.5, min_attempt_timeout_s=0.05).put("ns", "k", b"v")
        timeouts = [c[3] for c in client.calls]
        self.assertAlmostEqual(timeouts[0], 0.5)
        self.assertAlmostEqual(timeouts[1], 0.4)
        self.assertAlmostEqual(timeouts[2], 0.2)
        self.assertEqual(client.timeout, 15.0)

    def test_short_client_timeout_is_not_raised(self) -> None:
        client = ScriptedClient(_receipt(), timeout=0.2)
        _wrap(client, self.clock, deadline_s=5.0).put("ns", "k", b"v")
        self.assertEqual(client.calls[0][3], 0.2)

    def test_on_retry_reports_each_public_wire_error(self) -> None:
        events: list[RetryEvent] = []
        client = ScriptedClient(_busy(), _transport(), _receipt(replay=True))
        wrapped = with_handoff_retry(
            client, HandoffRetryPolicy(base_delay_s=0.1, jitter=0.0),
            clock=self.clock, sleep=self.clock.sleep, on_retry=events.append,
            key_factory=lambda: "fixed",
        )
        wrapped.put("ns", "k", b"v")
        self.assertEqual([(e.operation, e.attempt, e.ambiguous, e.idempotency_key) for e in events],
                         [("put", 1, False, "fixed"), ("put", 2, True, "fixed")])
        self.assertEqual([e.delay_s for e in events], [0.1, 0.2])
        self.assertIs(events[1].error.code, "transport")

    def test_wrapping_twice_is_rejected(self) -> None:
        wrapped = with_handoff_retry(ScriptedClient())
        with self.assertRaises(TypeError):
            with_handoff_retry(wrapped)

    def test_handoff_errors_from_nested_operations_are_not_retried(self) -> None:
        inner = HandoffOutcomeUnknownError(
            "outcome_unknown", "x", operation="put", attempts=3,
            idempotency_key="k", last_error=_transport(),
        )
        client = ScriptedClient(inner)
        with self.assertRaises(HandoffOutcomeUnknownError) as ctx:
            _wrap(client, self.clock).read(lambda: client.get())
        self.assertIs(ctx.exception, inner)
        self.assertEqual(len(client.calls), 1)


class ReceiptLookupTests(unittest.TestCase):
    def setUp(self) -> None:
        self.clock = FakeClock()

    def _wrapped(self, client: ScriptedClient, lookup: Callable[[str], Any], **policy: Any) -> HandoffRetryClient:
        opts = {"base_delay_s": 0.1, "max_delay_s": 0.8, "jitter": 0.0}
        opts.update(policy)
        return with_handoff_retry(
            client, HandoffRetryPolicy(**opts), receipt_lookup=lookup,
            clock=self.clock, sleep=self.clock.sleep, key_factory=lambda: "op-1",
        )

    def test_recovered_receipt_is_returned_without_resending(self) -> None:
        receipt = _receipt(seq=11, replay=True)
        asked: list[str] = []
        client = ScriptedClient(_transport())
        result = self._wrapped(client, lambda k: asked.append(k) or receipt).put("ns", "k", b"v")
        self.assertIs(result, receipt)
        self.assertEqual(len(client.calls), 1)
        self.assertEqual(asked, ["op-1"])

    def test_pending_receipt_waits_without_resending(self) -> None:
        answers = deque([RECEIPT_PENDING, RECEIPT_PENDING, _receipt(seq=12)])
        client = ScriptedClient(_transport())
        result = self._wrapped(client, lambda _k: answers.popleft()).put("ns", "k", b"v")
        self.assertEqual(result.seq, 12)
        self.assertEqual(len(client.calls), 1)
        self.assertEqual(self.clock.sleeps, [0.1, 0.2, 0.4])

    def test_pending_until_deadline_is_unknown(self) -> None:
        client = ScriptedClient(_transport())
        with self.assertRaises(HandoffOutcomeUnknownError) as ctx:
            self._wrapped(client, lambda _k: RECEIPT_PENDING, deadline_s=1.0).put("ns", "k", b"v")
        self.assertEqual(ctx.exception.idempotency_key, "op-1")
        self.assertEqual(len(client.calls), 1)

    def test_pending_is_not_bounded_by_send_attempts(self) -> None:
        answers = deque([RECEIPT_PENDING] * 4 + [_receipt(seq=13)])
        client = ScriptedClient(_transport())
        result = self._wrapped(client, lambda _k: answers.popleft(), max_attempts=2,
                               max_delay_s=0.1).put("ns", "k", b"v")
        self.assertEqual(result.seq, 13)

    def test_absent_receipt_resends_the_same_key(self) -> None:
        client = ScriptedClient(_transport(), _receipt(seq=14))
        result = self._wrapped(client, lambda _k: None).put("ns", "k", b"v")
        self.assertEqual(result.seq, 14)
        self.assertEqual([c[2]["idempotency_key"] for c in client.calls], ["op-1", "op-1"])

    def test_transient_lookup_failure_falls_back_to_keyed_resend(self) -> None:
        def lookup(_k: str) -> Any:
            raise _busy()

        client = ScriptedClient(_transport(), _receipt(seq=15, replay=True))
        self.assertEqual(self._wrapped(client, lookup).put("ns", "k", b"v").seq, 15)

    def test_fatal_lookup_failure_is_raised(self) -> None:
        denied = _parse_http_error(403, b'{"error":"forbidden","message":"scope"}')

        def lookup(_k: str) -> Any:
            raise denied

        client = ScriptedClient(_transport(), _receipt())
        with self.assertRaises(MembusError) as ctx:
            self._wrapped(client, lookup).put("ns", "k", b"v")
        self.assertIs(ctx.exception, denied)

    def test_lookup_is_skipped_for_definite_refusals_and_reads(self) -> None:
        asked: list[str] = []
        client = ScriptedClient(_busy(), _receipt(), _transport(), "read-ok")
        wrapped = self._wrapped(client, lambda k: asked.append(k))
        wrapped.put("ns", "k", b"v")
        self.assertEqual(wrapped.get("ns", "k"), "read-ok")
        self.assertEqual(asked, [])


class ReadTests(unittest.TestCase):
    def setUp(self) -> None:
        self.clock = FakeClock()

    def test_replay_safe_reads_retry_transient_failures(self) -> None:
        for name in ("get", "health", "scan_prefix", "query_neighbors", "get_cas_blob", "search"):
            client = ScriptedClient(_transport(), _busy(), _parse_http_error(504, b""), "ok")
            with self.subTest(name=name):
                self.assertEqual(getattr(_wrap(client, self.clock), name)("a", x=1), "ok")
                self.assertEqual([c[:3] for c in client.calls], [(name, ("a",), {"x": 1})] * 4)

    def test_read_exhaustion_is_never_reported_as_unknown_outcome(self) -> None:
        client = ScriptedClient(*[_transport()] * 3)
        with self.assertRaises(HandoffRetryExhaustedError):
            _wrap(client, self.clock, max_attempts=3).get("ns", "k")

    def test_expired_snapshot_is_not_retried(self) -> None:
        expired = _parse_http_error(410, b'{"error":"cut_expired","message":"gone"}')
        self.assertIsInstance(expired, MembusSnapshotExpiredError)
        client = ScriptedClient(expired)
        with self.assertRaises(MembusSnapshotExpiredError):
            _wrap(client, self.clock).scan_prefix("ns", "p", snapshot_seq=4, snapshot_pin=9)
        self.assertEqual(len(client.calls), 1)

    def test_iter_prefix_pages_threads_pin_through_retried_pages(self) -> None:
        page1 = PrefixScanPage((b"p1",), b"p1", True, 40, 7)
        page2 = PrefixScanPage((b"p2",), None, False, 40, None)
        client = ScriptedClient(page1, _transport(), _busy(), page2)
        pages = list(_wrap(client, self.clock).iter_prefix_pages("ns", "p", keys_only=True, limit=1))
        self.assertEqual(pages, [page1, page2])
        names = [c[0] for c in client.calls]
        self.assertEqual(names, ["scan_prefix_keys"] * 4)
        self.assertTrue(client.calls[0][2]["pin"])
        for call in client.calls[1:]:
            self.assertEqual(
                {k: call[2][k] for k in ("after", "snapshot_seq", "snapshot_pin")},
                {"after": b"p1", "snapshot_seq": 40, "snapshot_pin": 7},
            )
            self.assertNotIn("pin", call[2])
        with self.assertRaises(ValueError):
            list(_wrap(client, self.clock).iter_prefix_pages("ns", "p", keys_only=True, compact=True))

    def test_generic_read(self) -> None:
        outcomes = deque([ConnectionResetError(), RemoteDisconnected("gone"), TimeoutError(), 5])

        def op(x: int) -> int:
            item = outcomes.popleft()
            if isinstance(item, BaseException):
                raise item
            return item + x

        self.assertEqual(_wrap(ScriptedClient(), self.clock).read(op, 1), 6)

    def test_acquire_reuses_secret_after_lost_grant(self) -> None:
        args = ("ns", "r", "me", 1000)
        grant = LeaseGrant("ns", "r", "me", 1, "token", 1000)
        client = ScriptedClient(ConnectionResetError(), _busy(), grant, grant)
        wrapped = _wrap(client, self.clock)
        self.assertIs(wrapped.acquire_lease(*args), grant)
        self.assertEqual(len(client.calls), 3)
        secret = client.calls[0][2]["recovery_secret"]
        self.assertRegex(secret, r"^[a-f0-9]{64}$")
        for name, sent, kwargs, _ in client.calls:
            self.assertEqual((name, sent, kwargs), ("acquire_lease", args, {"recovery_secret": secret}))
        wrapped.acquire_lease(*args)
        self.assertNotEqual(client.calls[-1][2]["recovery_secret"], secret)

    def test_ambiguous_acquire_stops_before_expiry(self) -> None:
        for ttl_ms in (1, 100, 101):
            with self.subTest(ttl_ms=ttl_ms):
                clock = FakeClock()
                client = ScriptedClient(TimeoutError(), LeaseGrant("ns", "r", "me", 2, "new", 200))
                with self.assertRaises(HandoffOutcomeUnknownError) as caught:
                    _wrap(client, clock).acquire_lease("ns", "r", "me", ttl_ms)
                self.assertEqual(caught.exception.attempts, 1)
                self.assertEqual(len(client.calls), 1)
                self.assertEqual(clock.sleeps, [])

    def test_acquire_counts_time_in_first_send_and_never_resets_window(self) -> None:
        def lost(*args: Any, **kwargs: Any) -> None:
            self.clock.now += 0.15
            raise TimeoutError()

        client = ScriptedClient(lost, _busy(), TimeoutError())
        with self.assertRaises(HandoffOutcomeUnknownError):
            _wrap(client, self.clock).acquire_lease("ns", "r", "me", 400)
        self.assertEqual(len(client.calls), 2)
        self.assertEqual(self.clock.sleeps, [0.1])

    def test_acquire_checks_window_after_oversleep(self) -> None:
        client = ScriptedClient(TimeoutError())
        wrapped = with_handoff_retry(
            client, clock=self.clock, sleep=lambda delay: self.clock.sleep(delay + 1),
        )
        with self.assertRaises(HandoffOutcomeUnknownError):
            wrapped.acquire_lease("ns", "r", "me", 500)
        self.assertEqual(len(client.calls), 1)

    def test_acquire_never_returns_late_replay_as_original_grant(self) -> None:
        def late(*args: Any, **kwargs: Any) -> LeaseGrant:
            self.clock.now += 0.1
            return LeaseGrant("ns", "r", "me", 2, "new", 300)

        client = ScriptedClient(TimeoutError(), late, timeout=10.0)
        with self.assertRaises(HandoffOutcomeUnknownError) as caught:
            _wrap(client, self.clock).acquire_lease("ns", "r", "me", 120)
        self.assertEqual(caught.exception.attempts, 2)
        self.assertLess(client.calls[1][3], 0.02)

    def test_acquire_refusal_does_not_start_recovery_window(self) -> None:
        grant = LeaseGrant("ns", "r", "me", 1, "token", 1)
        client = ScriptedClient(_busy(), grant)
        self.assertIs(_wrap(client, self.clock).acquire_lease("ns", "r", "me", 1), grant)
        self.assertEqual(len(client.calls), 2)

    def test_acquire_retains_caller_secret_without_exposing_it_as_a_key(self) -> None:
        secret = "ab" * 32
        client = ScriptedClient(TimeoutError(), TimeoutError())
        wrapped = _wrap(client, self.clock, max_attempts=2)
        with self.assertRaises(HandoffOutcomeUnknownError) as caught:
            wrapped.acquire_lease("ns", "r", "me", 1000, recovery_secret=secret)
        self.assertEqual([call[2]["recovery_secret"] for call in client.calls], [secret, secret])
        self.assertIsNone(caught.exception.idempotency_key)
        self.assertNotIn(secret, str(caught.exception))

    def test_unwrapped_methods_pass_through_without_retry(self) -> None:
        client = ScriptedClient(_busy())
        wrapped = _wrap(client, self.clock)
        with self.assertRaises(MembusUnavailableError):
            wrapped.renew_lease(LeaseGrant("ns", "r", "me", 1, "token", 1000), 1000)
        self.assertEqual(len(client.calls), 1)
        self.assertIs(wrapped.client, client)
        with self.assertRaises(AttributeError):
            wrapped._private_thing  # noqa: B018

    def test_wraps_a_real_client_without_network(self) -> None:
        real = MembusClient("http://127.0.0.1:9", timeout=3.0)
        wrapped = with_handoff_retry(real)
        self.assertIs(wrapped.client, real)
        self.assertEqual(wrapped.base_url, "http://127.0.0.1:9")
        self.assertEqual(wrapped.get.__name__, "get")


# ---------------------------------------------------------------- fake HTTP chaos


class FakeResidentState:
    """Shared durable state: two fake slots that share it model an exact handoff."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.records: dict[tuple[str, bytes], tuple[bytes, int]] = {}
        self.receipts: dict[str, tuple[str, dict[str, Any]]] = {}
        self.seq = 0
        self.effects = 0

    def _expect_ok(self, ns: str, key: bytes, expected: Any) -> bool:
        current = self.records.get((ns, key))
        if expected == "Any":
            return True
        if expected == "Absent":
            return current is None
        if isinstance(expected, dict) and "Version" in expected:
            return current is not None and current[1] == expected["Version"]
        raise ValueError("unsupported expectation")

    def commit(
        self, idem: str | None, fingerprint: str, guards: list[tuple[str, bytes, Any]],
        ops: list[tuple[str, bytes, bytes | None]],
    ) -> tuple[int, dict[str, Any]]:
        with self.lock:
            if idem is not None and idem in self.receipts:
                stored_fp, receipt = self.receipts[idem]
                if stored_fp != fingerprint:
                    return 409, {"error": "idempotency_conflict", "message": "payload differs"}
                return 200, dict(receipt, idempotent_replay=True)
            for ns, key, expected in guards:
                if not self._expect_ok(ns, key, expected):
                    return 409, {"error": "conflict", "message": "version mismatch"}
            self.seq += 1
            commit_seq = self.seq
            versions = []
            for ns, key, value in ops:
                self.effects += 1
                if value is None:
                    self.records.pop((ns, key), None)
                else:
                    self.records[(ns, key)] = (value, commit_seq)
                versions.append(commit_seq)
            receipt = {"seq": commit_seq, "epoch": 1, "versions": versions}
            if idem is not None:
                self.receipts[idem] = (fingerprint, receipt)
            return 200, dict(receipt, idempotent_replay=False)


class _QuietServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False

    def handle_error(self, request: Any, client_address: Any) -> None:
        pass


def _start(handler: type[BaseHTTPRequestHandler], **attrs: Any) -> _QuietServer:
    server = _QuietServer(("127.0.0.1", 0), handler)
    for name, value in attrs.items():
        setattr(server, name, value)
    threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
    return server


class FakeResidentHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: Any

    def log_message(self, *args: Any) -> None:
        pass

    def _reply(self, status: int, payload: Any) -> None:
        raw = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _body(self) -> bytes:
        return self.rfile.read(int(self.headers.get("Content-Length") or 0))

    def _kv_path(self) -> tuple[str, bytes]:
        _, _v2, _kv, ns, key = self.path.split("/", 4)
        return urllib.parse.unquote(ns), urllib.parse.unquote(key).encode()

    def _fingerprint(self, body: bytes) -> str:
        return hashlib.sha256(f"{self.command} {self.path}\n".encode() + body).hexdigest()

    def do_GET(self) -> None:
        state: FakeResidentState = self.server.state
        if self.path == "/v2/health":
            return self._reply(200, {"status": "ok", "slot": self.server.slot})
        ns, key = self._kv_path()
        with state.lock:
            found = state.records.get((ns, key))
        if found is None:
            return self._reply(404, {"error": "not_found", "message": "missing"})
        value, version = found
        self._reply(200, {"key": list(key), "value": list(value),
                          "meta": {"version": version, "flags": 0, "ts_ms": 1, "crc32": 0}})

    def _write(self, ops_from_body: Callable[[dict[str, Any]], tuple[list[Any], list[Any]]]) -> None:
        body = self._body()
        payload = json.loads(body or b"{}")
        guards, ops = ops_from_body(payload)
        idem = self.headers.get("X-Membus-Idempotency-Key")
        status, reply = self.server.state.commit(idem, self._fingerprint(body), guards, ops)
        self._reply(status, reply)

    def do_PUT(self) -> None:
        ns, key = self._kv_path()

        def ops(p: dict[str, Any]) -> tuple[list[Any], list[Any]]:
            value = p["value_utf8"].encode() if "value_utf8" in p else base64.b64decode(p["value_b64"])
            return [(ns, key, p["expected"])], [(ns, key, value)]

        self._write(ops)

    def do_DELETE(self) -> None:
        ns, key = self._kv_path()
        self._write(lambda p: ([(ns, key, p["expected"])], [(ns, key, None)]))

    def do_POST(self) -> None:
        if self.path != "/v2/tx":
            return self._reply(404, {"error": "not_found", "message": self.path})

        def ops(p: dict[str, Any]) -> tuple[list[Any], list[Any]]:
            guards = [(g["namespace"], bytes(g["key"]), g["expected"]) for g in p["guards"]]
            muts = []
            for m in p["mutations"]:
                mut = m["mutation"]
                op = mut["op"]
                value = bytes(op["Put"]["value"]) if isinstance(op, dict) else None
                muts.append((mut["namespace"], bytes(mut["key"]), value))
            return guards, muts

        self._write(ops)


class ChaosProxyHandler(BaseHTTPRequestHandler):
    """Applies the next scripted fault to each request, then forwards it upstream."""

    protocol_version = "HTTP/1.1"
    server: Any

    def log_message(self, *args: Any) -> None:
        pass

    def _reset(self) -> None:
        # SO_LINGER(0) makes close() send RST: the client sees a connection reset.
        self.connection.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        self.connection.close()
        self.close_connection = True

    def _send(self, status: int, payload: bytes, headers: dict[str, str]) -> None:
        self.send_response(status)
        for name, value in headers.items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(payload)
        self.close_connection = True

    def _forward(self, body: bytes) -> tuple[int, bytes, dict[str, str]]:
        host, port = self.server.upstream()
        with closing(HTTPConnection(host, port, timeout=5)) as conn:
            headers = {k: v for k, v in self.headers.items()
                       if k.lower() in ("content-type", "x-membus-idempotency-key", "authorization")}
            conn.request(self.command, self.path, body=body or None, headers=headers)
            resp = conn.getresponse()
            data = resp.read()
            ctype = resp.getheader("Content-Type") or "application/json"
            return resp.status, data, {"Content-Type": ctype}

    def _handle(self) -> None:
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        with self.server.lock:
            action = self.server.script.popleft() if self.server.script else ("forward",)
            self.server.seen.append((self.command, self.path,
                                     self.headers.get("X-Membus-Idempotency-Key"), body, action[0]))
        kind = action[0]
        if kind == "delay":
            time.sleep(action[1])
            kind, action = "forward", ("forward",)
        if kind == "reset_before":
            return self._reset()
        if kind == "status":
            _, status, code, extra = action
            payload = json.dumps({"error": code, "message": f"chaos {code}"}).encode()
            return self._send(status, payload, dict({"Content-Type": "application/json"}, **extra))
        status, data, headers = self._forward(body)
        if kind == "reset_after":
            return self._reset()
        if kind == "status_after":
            return self._send(action[1], b"", {})
        self._send(status, data, headers)

    do_GET = do_PUT = do_POST = do_DELETE = do_HEAD = _handle


class BusyHintResidentHandler(BaseHTTPRequestHandler):
    """Answers the first ``busy_left`` GETs with the server's 503 busy hint, then a record."""

    protocol_version = "HTTP/1.1"
    server: Any

    def log_message(self, *args: Any) -> None:
        pass

    def do_GET(self) -> None:
        with self.server.lock:
            busy = self.server.busy_left > 0
            self.server.busy_left -= int(busy)
            self.server.gets += 1
        if busy:
            ms = self.server.hint_ms
            raw = json.dumps(
                {"error": "busy", "message": "handoff freeze",
                 "detail": {"retry_after_ms": ms, "gate": "admission"}}
            ).encode()
            status, headers = 503, (("Retry-After", str(-(-ms // 1000))), ("X-Membus-Retry-After-Ms", str(ms)))
        else:
            raw = json.dumps({"key": list(b"k"), "value": list(b"v"),
                              "meta": {"version": 3, "flags": 0, "ts_ms": 1, "crc32": 0}}).encode()
            status, headers = 200, ()
        self.send_response(status)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class LeaseReplayTransportTests(unittest.TestCase):
    def test_bounded_acquire_isolates_keep_alive_timeout(self) -> None:
        class Handler(FakeResidentHandler):
            def do_POST(self) -> None:
                self.server.secrets.append(json.loads(self._body())["recovery_secret"])
                if len(self.server.secrets) == 1:
                    self.close_connection = True  # lost grant reply
                    return
                self._reply(200, {"namespace": "ns", "resource": "r", "holder": "me",
                                  "generation": 1, "token": "token", "expires_at_ms": 500})

            def do_GET(self) -> None:
                if self.server.secrets:
                    time.sleep(0.2)  # longer than the replay budget, well within the client timeout
                key_bytes = list(self.path.rsplit("/", 1)[-1].encode())
                self._reply(200, {"key": key_bytes, "value": [118],
                                  "meta": {"version": 1, "flags": 0, "ts_ms": 1, "crc32": 0}})

        for warm in (False, True):
            with self.subTest(warm=warm):
                server = _start(Handler, secrets=[])
                self.addCleanup(server.server_close)
                self.addCleanup(server.shutdown)
                host, port = server.server_address[:2]
                with MembusClient(f"http://{host}:{port}", timeout=10.0, keep_alive=True) as client:
                    if warm:
                        client.get("ns", "k")
                        original = client._pooled_connection()
                    wrapped = _wrap(client, FakeClock())
                    grant = wrapped.acquire_lease("ns", "r", "me", 220)
                    self.assertEqual(grant.generation, 1)
                    self.assertEqual(len(server.secrets), 2)
                    self.assertEqual(server.secrets[0], server.secrets[1])
                    self.assertEqual(client.get("ns", "k").value, b"v")
                    self.assertEqual(client._pooled_connection().sock.gettimeout(), 10.0)
                    if warm:
                        self.assertIs(client._pooled_connection(), original)
                    self.assertEqual(len(client._pool_conns), 1)
                    self.assertEqual(client.transport_stats()["reused_requests"], int(warm))

    def test_bounded_non_lease_rpcs_isolate_keep_alive_pool_and_close_sockets(self) -> None:
        class Handler(FakeResidentHandler):
            def do_GET(self) -> None:
                if self.path.endswith("/slow"):
                    time.sleep(0.2)  # exceeds bounded attempt timeout, well within caller timeout
                elif self.path.endswith("/retried"):
                    with self.server.lock:
                        busy = self.server.busy_left > 0
                        self.server.busy_left -= int(busy)
                    if busy:
                        self._reply(503, {"error": "busy", "message": "handoff freeze"})
                        return
                key_bytes = list(self.path.rsplit("/", 1)[-1].encode())
                self._reply(200, {"key": key_bytes, "value": [118],
                                  "meta": {"version": 1, "flags": 0, "ts_ms": 1, "crc32": 0}})

            def do_PUT(self) -> None:
                with self.server.lock:
                    busy = self.server.busy_left > 0
                    self.server.busy_left -= int(busy)
                if busy:
                    self._reply(503, {"error": "busy", "message": "handoff freeze"})
                    return
                self._reply(200, {"seq": 1, "epoch": 1, "versions": [1], "idempotent_replay": False})

        for op in ("get", "put"):
            for warm in (False, True):
                with self.subTest(op=op, warm=warm):
                    server = _start(Handler, lock=threading.Lock(), busy_left=1)
                    self.addCleanup(server.server_close)
                    self.addCleanup(server.shutdown)
                    host, port = server.server_address[:2]
                    with MembusClient(f"http://{host}:{port}", timeout=10.0, keep_alive=True) as client:
                        if warm:
                            client.get("ns", "warm")
                            original = client._pooled_connection()
                        clock = FakeClock()
                        wrapped = _wrap(
                            client,
                            clock,
                            base_delay_s=0.1,
                            deadline_s=0.12,
                            min_attempt_timeout_s=0.05,
                        )
                        if op == "get":
                            self.assertEqual(wrapped.get("ns", "retried").value, b"v")
                        else:
                            self.assertEqual(wrapped.put("ns", "retried", b"v").seq, 1)
                        # Caller's pool must neither contain bounded sockets nor lose its 10s timeout.
                        self.assertEqual(len(client._pool_conns), int(warm))
                        self.assertEqual(client.get("ns", "slow").value, b"v")
                        self.assertEqual(client._pooled_connection().sock.gettimeout(), 10.0)
                        if warm:
                            self.assertIs(client._pooled_connection(), original)
                        self.assertEqual(len(client._pool_conns), 1)
                        self.assertEqual(client.transport_stats()["reused_requests"], int(warm))

    def test_bounded_non_lease_rpc_enforces_deadline_on_warm_keep_alive_pool(self) -> None:
        release = threading.Event()
        self.addCleanup(release.set)

        class Handler(FakeResidentHandler):
            def do_GET(self) -> None:
                if self.path.endswith("/stall"):
                    release.wait(timeout=2.0)
                key_bytes = list(self.path.rsplit("/", 1)[-1].encode())
                self._reply(200, {"key": key_bytes, "value": [118],
                                  "meta": {"version": 1, "flags": 0, "ts_ms": 1, "crc32": 0}})

        server = _start(Handler)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        host, port = server.server_address[:2]
        with MembusClient(f"http://{host}:{port}", timeout=10.0, keep_alive=True) as client:
            self.assertEqual(client.get("ns", "warm").value, b"v")
            original = client._pooled_connection()
            wrapped = with_handoff_retry(
                client,
                HandoffRetryPolicy(base_delay_s=0.01, deadline_s=0.15, max_attempts=3),
            )
            started = time.monotonic()
            with self.assertRaises(HandoffRetryExhaustedError):
                wrapped.get("ns", "stall")
            self.assertLess(time.monotonic() - started, 1.0)
            # Warm caller connection stays intact with its full 10.0s timeout.
            self.assertIs(client._pooled_connection(), original)
            self.assertEqual(original.sock.gettimeout(), 10.0)
            self.assertEqual(client.get("ns", "after").value, b"v")
            self.assertEqual(client.transport_stats()["reused_requests"], 1)

    def test_bounded_non_lease_rpc_survives_caller_close_and_reconnect(self) -> None:
        class Handler(FakeResidentHandler):
            def do_GET(self) -> None:
                key_bytes = list(self.path.rsplit("/", 1)[-1].encode())
                self._reply(200, {"key": key_bytes, "value": [118],
                                  "meta": {"version": 1, "flags": 0, "ts_ms": 1, "crc32": 0}})

            def do_PUT(self) -> None:
                self._reply(200, {"seq": 2, "epoch": 1, "versions": [2], "idempotent_replay": False})

        server = _start(Handler)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        host, port = server.server_address[:2]
        with MembusClient(f"http://{host}:{port}", timeout=10.0, keep_alive=True) as client:
            self.assertEqual(client.get("ns", "warm").value, b"v")
            closed_conn = client._pool_local.conn
            client.close()
            self.assertIsNone(closed_conn.sock)
            self.assertEqual(client._pool_generation, 1)

            wrapped = _wrap(client, FakeClock(), deadline_s=0.5)
            self.assertEqual(wrapped.get("ns", "k").value, b"v")
            self.assertEqual(wrapped.put("ns", "k", b"v").seq, 2)
            self.assertEqual(client._pool_conns, [])

            # Caller reconnects cleanly on its own 10.0s connection afterwards.
            self.assertEqual(client.get("ns", "after").value, b"v")
            self.assertEqual(len(client._pool_conns), 1)
            self.assertIsNot(client._pool_local.conn, closed_conn)
            self.assertEqual(client._pool_local.conn.sock.gettimeout(), 10.0)


class ServerRetryHintEndToEndTests(unittest.TestCase):
    """The hint travels from real 503 response headers to the retry delay, with no hand-set attributes."""

    def setUp(self) -> None:
        self.clock = FakeClock()

    def _serve(self, busy: int, hint_ms: int, keep_alive: bool = False) -> MembusClient:
        server = _start(BusyHintResidentHandler, lock=threading.Lock(), busy_left=busy, gets=0, hint_ms=hint_ms)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.server = server
        host, port = server.server_address[:2]
        client = MembusClient(f"http://{host}:{port}", timeout=5.0, keep_alive=keep_alive)
        self.addCleanup(client.close)
        return client

    def test_server_hint_sets_the_retry_delay(self) -> None:
        for keep_alive in (False, True):
            with self.subTest(keep_alive=keep_alive):
                self.clock = FakeClock()
                client = self._serve(busy=1, hint_ms=1500, keep_alive=keep_alive)
                found = _wrap(client, self.clock).get("ns", "k")
                self.assertEqual(found.value, b"v")
                self.assertEqual(self.server.gets, 2)
                self.assertEqual(len(self.clock.sleeps), 1)
                self.assertGreaterEqual(self.clock.sleeps[0], min(1.5, HandoffRetryPolicy().max_retry_after_s))
                self.assertEqual(self.clock.sleeps, [1.5])

    def test_server_hint_is_capped_by_max_retry_after_s(self) -> None:
        client = self._serve(busy=2, hint_ms=1500)
        self.assertEqual(_wrap(client, self.clock, max_retry_after_s=0.5).get("ns", "k").value, b"v")
        self.assertEqual(self.clock.sleeps, [0.5, 0.5])

    def test_millisecond_hint_is_not_rounded_up_to_whole_seconds(self) -> None:
        client = self._serve(busy=1, hint_ms=10)
        _wrap(client, self.clock, base_delay_s=0.001).get("ns", "k")
        self.assertEqual(self.clock.sleeps, [0.01])


class ChaosProxyTests(unittest.TestCase):
    NS = "orders"

    def setUp(self) -> None:
        self.state = FakeResidentState()
        self.slot_a = _start(FakeResidentHandler, state=self.state, slot="A")
        self.slot_b = _start(FakeResidentHandler, state=self.state, slot="B")
        self.active = self.slot_a
        self.proxy = _start(
            ChaosProxyHandler,
            script=deque(),
            seen=[],
            lock=threading.Lock(),
            upstream=lambda: self.active.server_address[:2],
        )
        host, port = self.proxy.server_address[:2]
        self.client = MembusClient(f"http://{host}:{port}", timeout=5.0)
        self.events: list[RetryEvent] = []
        self.wrapped = with_handoff_retry(
            self.client,
            HandoffRetryPolicy(base_delay_s=0.005, max_delay_s=0.05, deadline_s=5.0, max_attempts=10),
            on_retry=self.events.append,
        )

    def tearDown(self) -> None:
        for server in (self.proxy, self.slot_a, self.slot_b):
            server.shutdown()
            server.server_close()

    def script(self, *actions: tuple[Any, ...]) -> None:
        self.proxy.script.extend(actions)

    @property
    def seen(self) -> list[tuple[Any, ...]]:
        return self.proxy.seen

    def test_raw_client_sees_each_fault_kind(self) -> None:
        self.script(("reset_before",), ("reset_after",), ("status", 503, "busy", {}),
                    ("status_after", 504), ("status", 412, "precondition_failed", {}))
        for expected in (MembusUnavailableError, MembusUnavailableError, MembusUnavailableError,
                         MembusUnavailableError, MembusConflictError):
            with self.assertRaises(expected) as ctx:
                self.client.put(self.NS, "raw", b"v", idempotency_key="raw-1")
            if ctx.exception.status == 0:
                self.assertEqual(ctx.exception.code, "transport")
        # reset_after committed once; status_after reached the slot with the same key and replayed.
        self.assertEqual(self.state.effects, 1)
        self.assertEqual(len(self.seen), 5)

    def test_mid_write_drop_recovers_the_exact_original_receipt(self) -> None:
        self.script(("reset_after",))
        result = self.wrapped.put(self.NS, "a", b"one", ack="Flush")
        self.assertTrue(result.idempotent_replay)
        self.assertEqual(self.state.effects, 1)
        self.assertEqual(result.versions, (1,))
        keys = {s[2] for s in self.seen}
        bodies = {s[3] for s in self.seen}
        self.assertEqual(len(self.seen), 2)
        self.assertEqual(self.client.get(self.NS, "a").value, b"one")
        self.assertEqual(len(keys), 1)
        self.assertEqual(len(bodies), 1)
        self.assertTrue(next(iter(keys)).startswith("mbh-"))
        self.assertTrue(self.events[0].ambiguous)

    def test_503_handoff_pause_then_switch_to_new_slot(self) -> None:
        pauses = [("status", 503, "busy", {"Retry-After": "0"})] * 3
        self.script(("reset_after",), *pauses)
        before = len(self.seen)

        def switch_after_pause(event: RetryEvent) -> None:
            if len(self.seen) - before == 3:
                self.active = self.slot_b

        self.wrapped = with_handoff_retry(
            self.client,
            HandoffRetryPolicy(base_delay_s=0.005, max_delay_s=0.05, deadline_s=5.0),
            on_retry=switch_after_pause,
        )
        result = self.wrapped.put(self.NS, "b", "two", idempotency_key="order-77")
        self.assertTrue(result.idempotent_replay)
        self.assertEqual(self.state.effects, 1)
        self.assertIs(self.active, self.slot_b)
        self.assertEqual([s[2] for s in self.seen], ["order-77"] * 5)
        self.assertEqual(self.wrapped.health()["slot"], "B")

    def test_transaction_replay_is_deduplicated(self) -> None:
        self.client.put(self.NS, "guard", b"g")
        self.script(("reset_after",), ("status_after", 502), ("reset_before",))
        result = self.wrapped.commit_tx(
            guards=[{"namespace": self.NS, "key": "guard", "expected": 1}],
            mutations=[
                {"namespace": self.NS, "key": "x", "value": b"1"},
                {"namespace": self.NS, "key": "y", "value": b"2"},
            ],
            ack="Flush",
        )
        self.assertTrue(result.idempotent_replay)
        self.assertEqual(result.seq, 2)
        self.assertEqual(result.versions, (2, 2))
        self.assertEqual(self.state.effects, 3)  # 1 setup put + 2 mutations exactly once
        self.assertEqual(len(self.seen), 5)
        self.assertEqual(self.client.get(self.NS, "x").meta.version, 2)
        self.assertEqual(self.client.get(self.NS, "y").meta.version, 2)

    def test_delete_drop_is_applied_once(self) -> None:
        self.client.put(self.NS, "d", b"x")
        self.script(("reset_after",))
        self.assertTrue(self.wrapped.delete(self.NS, "d", expected=1).idempotent_replay)
        self.assertIsNone(self.client.get(self.NS, "d"))
        self.assertEqual(self.state.effects, 2)

    def test_distinct_logical_writes_with_equal_operands_apply_twice(self) -> None:
        self.script(("reset_after",), ("forward",), ("reset_after",))
        first = self.wrapped.put(self.NS, "counter", b"+1")
        second = self.wrapped.put(self.NS, "counter", b"+1")
        self.assertEqual(self.state.effects, 2)
        self.assertNotEqual(self.seen[0][2], self.seen[2][2])
        self.assertLess(first.seq, second.seq)

    def test_changed_payload_under_same_key_is_terminal_conflict(self) -> None:
        self.wrapped.put(self.NS, "c", b"one", idempotency_key="same")
        with self.assertRaises(MembusConflictError) as ctx:
            self.wrapped.put(self.NS, "c", b"two", idempotency_key="same")
        self.assertEqual(ctx.exception.code, "idempotency_conflict")
        self.assertEqual(self.state.effects, 1)
        self.assertEqual(len(self.seen), 2)

    def test_non_retryable_409_and_412_fail_fast(self) -> None:
        self.client.put(self.NS, "cas", b"v1")
        with self.assertRaises(MembusConflictError) as ctx:
            self.wrapped.put(self.NS, "cas", b"v2", expected=99)
        self.assertEqual(ctx.exception.status, 409)
        self.script(("status", 412, "precondition_failed", {}))
        with self.assertRaises(MembusConflictError) as ctx:
            self.wrapped.put(self.NS, "cas", b"v2", expected=1)
        self.assertEqual(ctx.exception.status, 412)
        self.script(("status", 400, "invalid_argument", {}))
        with self.assertRaises(MembusError) as ctx:
            self.wrapped.put(self.NS, "cas", b"v2")
        self.assertEqual(ctx.exception.status, 400)
        self.assertEqual(len(self.seen), 4)
        self.assertEqual(self.events, [])
        self.assertEqual(self.state.effects, 1)

    def test_deadline_exhaustion_during_endless_pause(self) -> None:
        self.script(*[("status", 503, "busy", {})] * 500)
        wrapped = with_handoff_retry(
            self.client, HandoffRetryPolicy(base_delay_s=0.01, max_delay_s=0.05,
                                            deadline_s=0.4, max_attempts=500),
        )
        start = time.monotonic()
        with self.assertRaises(HandoffRetryExhaustedError) as ctx:
            wrapped.put(self.NS, "late", b"v")
        elapsed = time.monotonic() - start
        self.assertLess(elapsed, 0.4 + 0.5)
        self.assertGreater(ctx.exception.attempts, 2)
        self.assertEqual(self.state.effects, 0)

    def test_unknown_outcome_is_settled_by_resubmitting_its_key(self) -> None:
        self.script(("reset_after",), *[("status", 503, "busy", {})] * 500)
        wrapped = with_handoff_retry(
            self.client, HandoffRetryPolicy(base_delay_s=0.01, max_delay_s=0.05,
                                            deadline_s=0.3, max_attempts=500),
        )
        with self.assertRaises(HandoffOutcomeUnknownError) as ctx:
            wrapped.put(self.NS, "u", b"v")
        key = ctx.exception.idempotency_key
        self.assertEqual(self.state.effects, 1)
        self.proxy.script.clear()
        result = self.wrapped.put(self.NS, "u", b"v", idempotency_key=key)
        self.assertTrue(result.idempotent_replay)
        self.assertEqual(self.state.effects, 1)

    def test_attempt_timeout_respects_deadline_on_stalled_proxy(self) -> None:
        self.script(("delay", 2.0))
        wrapped = with_handoff_retry(
            MembusClient(self.client.base_url, timeout=15.0),
            HandoffRetryPolicy(base_delay_s=0.01, deadline_s=0.4, max_attempts=5),
        )
        start = time.monotonic()
        with self.assertRaises(HandoffOutcomeUnknownError):
            wrapped.put(self.NS, "slow", b"v")
        self.assertLess(time.monotonic() - start, 1.5)

    def test_unkeyed_write_is_not_retried_through_a_drop(self) -> None:
        wrapped = with_handoff_retry(self.client, HandoffRetryPolicy(generate_idempotency_keys=False))
        self.script(("reset_after",))
        with self.assertRaises(MembusUnavailableError):
            wrapped.put(self.NS, "nokey", b"v")
        self.assertEqual(len(self.seen), 1)
        self.assertIsNone(self.seen[0][2])
        self.assertEqual(self.state.effects, 1)

    def test_reads_ride_through_resets_and_pauses(self) -> None:
        self.client.put(self.NS, "r", b"read-me")
        self.script(("reset_before",), ("status", 503, "busy", {}), ("reset_after",))
        self.assertEqual(self.wrapped.get(self.NS, "r").value, b"read-me")
        self.assertEqual(len(self.seen), 5)

    def test_concurrent_writers_each_apply_exactly_once(self) -> None:
        faults = [("reset_after",), ("status", 503, "busy", {}), ("reset_before",)] * 4
        self.script(*faults)
        results: list[CommitResult] = []
        errors: list[BaseException] = []

        def worker(i: int) -> None:
            try:
                results.append(self.wrapped.put(self.NS, f"w{i}", f"v{i}"))
            except BaseException as err:  # noqa: BLE001
                errors.append(err)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(10)
        self.assertEqual(errors, [])
        self.assertEqual(len(results), 8)
        self.assertEqual(self.state.effects, 8)
        for i in range(8):
            self.assertEqual(self.client.get(self.NS, f"w{i}").value, f"v{i}".encode())


class _SessionReadHandler(ChaosProxyHandler):
    def _read(self) -> None:
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        with self.server.lock:
            self.server.requests.append((self.command, self.path, body))
            action = self.server.script.popleft()
        if action == "stall":
            self.server.release_stalls.wait()
            return
        if action == "reset":
            return self._reset()
        status, payload = action
        self._send(status, json.dumps(payload).encode(), {"Content-Type": "application/json"})

    do_GET = do_POST = _read


class SessionReadTests(unittest.TestCase):
    def _start_reader(self, *script: Any) -> tuple[str, list[tuple[str, str, bytes]]]:
        server = _QuietServer(("127.0.0.1", 0), _SessionReadHandler)
        server.daemon_threads = False
        server.lock = threading.Lock()
        server.requests = []
        server.script = deque(script)
        server.release_stalls = threading.Event()
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02})
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(thread.join)
        self.addCleanup(server.shutdown)
        self.addCleanup(server.release_stalls.set)
        host, port = server.server_address[:2]
        return f"http://{host}:{port}", server.requests

    def test_stalled_get_retries_until_exhausted(self) -> None:
        url, requests = self._start_reader("stall", "stall", "stall")
        socket_timeout = 0.1
        client = MembusClient(url, timeout=socket_timeout)
        policy = HandoffRetryPolicy(deadline_s=1.0, max_attempts=3)
        events: list[RetryEvent] = []
        reader = with_handoff_retry(client, policy, on_retry=events.append)

        start = time.monotonic()
        with self.assertRaises(HandoffRetryExhaustedError) as caught:
            reader.get("items", "slow")
        elapsed = time.monotonic() - start

        self.assertEqual(requests, [("GET", "/v2/kv/items/slow", b"")] * 3)
        self.assertEqual(caught.exception.operation, "get")
        self.assertEqual(caught.exception.attempts, len(requests))
        self.assertEqual([event.attempt for event in events], [1, 2])
        for error in [*(event.error for event in events), caught.exception.last_error]:
            self.assertIsInstance(error, MembusUnavailableError)
            self.assertEqual(error.code, "transport")
            self.assertEqual(error.message, "TimeoutError")
        self.assertLessEqual(elapsed, policy.deadline_s + socket_timeout)
        self.assertEqual(client.timeout, socket_timeout)

    def test_unpinned_scans_retry_the_same_page(self) -> None:
        key = b"item/2"
        key_b64 = base64.b64encode(key).decode()
        meta = {"version": 6, "flags": 0, "ts_ms": 1, "crc32": 0}
        for keys_only in (True, False):
            with self.subTest(keys_only=keys_only):
                if keys_only:
                    row = {"key": key_b64}
                    cursor = key_b64
                else:
                    row = {"key": list(key), "value": [42], "meta": meta}
                    cursor = list(key)
                page_data = {
                    "records": [row], "next_cursor": cursor,
                    "truncated": True, "snapshot_seq": 7,
                }
                if keys_only:
                    page_data["projection"] = "keys-base64/1"
                url, requests = self._start_reader(
                    "reset", (503, {"error": "busy"}), (200, page_data)
                )
                events: list[RetryEvent] = []
                reader = with_handoff_retry(
                    MembusClient(url),
                    HandoffRetryPolicy(max_attempts=3),
                    on_retry=events.append,
                )
                scan = reader.scan_prefix_keys if keys_only else reader.scan_prefix
                page = scan("items", b"item/", after=b"item/1", limit=1)

                self.assertTrue(page.truncated)
                self.assertEqual(page.next_cursor, key)
                self.assertEqual(page.snapshot_seq, 7)
                self.assertIsNone(page.snapshot_pin)
                if keys_only:
                    self.assertEqual(page.records, (key,))
                else:
                    record, = page.records
                    self.assertEqual((record.key, record.value), (key, b"*"))
                    self.assertEqual(record.meta.version, 6)
                self.assertEqual([event.error.code for event in events], ["transport", "busy"])
                payload = {
                    "namespace": "items", "prefix_b64": "aXRlbS8=",
                    "after_key_b64": "aXRlbS8x", "limit": 1, "max_bytes": 256 * 1024,
                }
                if keys_only:
                    payload["projection"] = "keys-base64/1"
                self.assertEqual(
                    [(method, path, json.loads(body)) for method, path, body in requests],
                    [("POST", "/v2/scan/prefix", payload)] * 3,
                )

    def test_byte_budget_refusal_is_never_retried(self) -> None:
        for method, path, operation in (
            ("GET", "/v2/kv/items/large", "get"),
            ("POST", "/v2/scan/prefix", "scan_prefix"),
        ):
            with self.subTest(operation=operation):
                url, requests = self._start_reader((200, {"data": "x" * 128}))
                events: list[RetryEvent] = []
                reader = with_handoff_retry(
                    MembusClient(url, max_response_bytes=64),
                    on_retry=events.append,
                )

                with self.assertRaises(MembusError) as caught:
                    getattr(reader, operation)("items", "large")
                self.assertEqual(caught.exception.code, "response_too_large")
                self.assertEqual([(m, p) for m, p, _ in requests], [(method, path)])
                self.assertEqual(events, [])


if __name__ == "__main__":
    unittest.main()
