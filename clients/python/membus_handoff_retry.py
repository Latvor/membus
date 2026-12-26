"""Bounded, idempotent retry across a Membus v2 live handoff.

Wrap a ``MembusClient`` with :func:`with_handoff_retry` to ride out the brief
503 pauses, connection resets and lost replies that can occur while a stable
ingress moves traffic from one backend generation to the next.

Every keyed write gets one stable ``X-Membus-Idempotency-Key`` before its
first transmission, either from the caller (a durable outbox or operation ID
that survives process restarts) or generated here. A retry resends the exact
same request with the same key, so the resident replays the original receipt
(``CommitResult.idempotent_replay``) instead of applying the write twice.

Rules:

* Retry only within one monotonic deadline and a limited attempt count, using
  capped exponential backoff with jitter and a bounded ``Retry-After`` hint.
  No sleep runs past the deadline; each attempt's client timeout is clamped to
  the time that remains.
* Retry replay-safe reads, keyed writes and content-addressed blob writes.
  Lease acquisition uses a private recovery secret. Other unkeyed writes are sent once.
* Retry transport failures, lost replies (status 0, 502, 504), resident
  refusals (503 ``busy``) and ``role_fenced`` replies. A ``role_fenced`` reply
  is terminal when the caller passed its own ``role_epoch``: that is an
  application guard, not a routing hint.
* Never retry 400/401/403/404, 409/412 CAS, lease and idempotency conflicts,
  expired snapshots, protocol errors or other semantic failures.
* If any write attempt may have reached the resident and the outcome cannot
  be settled before the deadline, raise :class:`HandoffOutcomeUnknownError`
  carrying the key. Resubmit with that key later; never with a new one.
* A CAS/guard conflict that follows an ambiguous attempt may be this write's
  own earlier effect, so it is also reported as an unknown outcome.

Methods that are not wrapped pass through to the client without retry.

The client's errors carry the server's retry hint as ``retry_after_ms`` and
``retry_after_s`` (from ``X-Membus-Retry-After-Ms``, the body's
``detail.retry_after_ms`` or ``Retry-After``). A hint is honored, up to
``HandoffRetryPolicy.max_retry_after_s``.
"""

from __future__ import annotations

import copy
import http.client
import importlib.util
import math
import pathlib
import random
import secrets
import sys
import threading
import time
import uuid
from dataclasses import dataclass
from types import ModuleType
from typing import Any, Callable, Iterator, TypeVar

try:
    if __package__:
        from . import membus_v2_client as _client_mod
    else:
        import membus_v2_client as _client_mod
except ImportError:  # loaded by path without its directory on sys.path
    _cache_key = "_membus_handoff_sibling_membus_v2_client"
    _client_mod = sys.modules.get(_cache_key)  # type: ignore[assignment]
    if _client_mod is None:
        _path = pathlib.Path(__file__).resolve().parent / "membus_v2_client.py"
        _spec = importlib.util.spec_from_file_location(_cache_key, _path)
        if _spec is None or _spec.loader is None:
            raise
        _client_mod = importlib.util.module_from_spec(_spec)
        sys.modules[_cache_key] = _client_mod
        try:
            _spec.loader.exec_module(_client_mod)
        except Exception:
            sys.modules.pop(_cache_key, None)
            raise

MembusConflictError = _client_mod.MembusConflictError
MembusError = _client_mod.MembusError
MembusUnavailableError = _client_mod.MembusUnavailableError

__all__ = [
    "DEFAULT_RETRY_STATUSES",
    "RECEIPT_PENDING",
    "HandoffOutcomeUnknownError",
    "HandoffRetryClient",
    "HandoffRetryExhaustedError",
    "HandoffRetryPolicy",
    "RetryEvent",
    "new_idempotency_key",
    "with_handoff_retry",
]

T = TypeVar("T")

MAX_IDEMPOTENCY_KEY_BYTES = 256
DEFAULT_RETRY_STATUSES = frozenset({502, 503, 504})
# 503 codes safe to retry: role_fenced and pre-dispatch busy refusals, plus read query_timeout busy (server settles cut pins on delivery).
_REFUSAL_CODES = frozenset({"busy", "role_fenced"})
_REPLAY_SAFE_READS = frozenset({
    "bfs_traverse",
    "get",
    "get_cas_blob",
    "get_collection",
    "get_collection_version",
    "has_cas_blob",
    "health",
    "inspect_lease",
    "list_collections",
    "query_graph_aliases",
    "query_neighbors",
    "query_ordered_index",
    "scan_prefix",
    "scan_prefix_keys",
    "search",
})

_FATAL, _REFUSED, _AMBIGUOUS = "fatal", "refused", "ambiguous"


class _Pending:
    __slots__ = ()

    def __repr__(self) -> str:
        return "RECEIPT_PENDING"


RECEIPT_PENDING: Any = _Pending()
"""Return this from a receipt lookup while the operation has not settled."""


class _HandoffError(MembusUnavailableError):
    def __init__(
        self,
        code: str,
        message: str,
        *,
        operation: str,
        attempts: int,
        idempotency_key: str | None,
        last_error: BaseException,
    ) -> None:
        super().__init__(getattr(last_error, "status", 0), code, message)
        self.operation = operation
        self.attempts = attempts
        self.idempotency_key = idempotency_key
        self.last_error = last_error


class HandoffRetryExhaustedError(_HandoffError):
    """Every attempt failed transiently and none could have applied a write."""


class HandoffOutcomeUnknownError(_HandoffError):
    """A write attempt may have committed, and its receipt was not recovered.

    For keyed writes, resubmit with the same ``idempotency_key``. For lease
    acquisition, even the original secret can create a new grant after expiry.
    """


@dataclass(frozen=True)
class RetryEvent:
    """One failed attempt that will be retried after ``delay_s``."""

    operation: str
    attempt: int
    idempotency_key: str | None
    error: BaseException
    ambiguous: bool
    delay_s: float


@dataclass(frozen=True)
class HandoffRetryPolicy:
    """Retry budget for one logical operation.

    ``deadline_s`` bounds the whole operation, including every attempt and
    sleep. ``max_attempts`` bounds wire sends. The delay before retry ``n``
    (1-based) is ``min(max_delay_s, base_delay_s * multiplier ** (n - 1))``,
    reduced by up to ``jitter`` of itself, and raised to a server
    ``Retry-After`` hint capped at ``max_retry_after_s``.
    """

    deadline_s: float = 10.0
    max_attempts: int = 8
    base_delay_s: float = 0.05
    max_delay_s: float = 1.0
    multiplier: float = 2.0
    jitter: float = 0.5
    max_retry_after_s: float = 2.0
    min_attempt_timeout_s: float = 0.05
    retry_statuses: frozenset[int] = DEFAULT_RETRY_STATUSES
    generate_idempotency_keys: bool = True

    def __post_init__(self) -> None:
        def positive(name: str, value: Any, *, zero: bool = False) -> None:
            if (
                isinstance(value, bool)
                or not isinstance(value, (int, float))
                or not math.isfinite(value)
                or value < 0
                or (value == 0 and not zero)
            ):
                raise ValueError(f"{name} must be a finite {'non-negative' if zero else 'positive'} number")

        positive("deadline_s", self.deadline_s)
        positive("base_delay_s", self.base_delay_s, zero=True)
        positive("max_delay_s", self.max_delay_s, zero=True)
        positive("max_retry_after_s", self.max_retry_after_s, zero=True)
        positive("min_attempt_timeout_s", self.min_attempt_timeout_s)
        positive("multiplier", self.multiplier)
        if self.multiplier < 1:
            raise ValueError("multiplier must be at least 1")
        positive("jitter", self.jitter, zero=True)
        if self.jitter > 1:
            raise ValueError("jitter must be between 0 and 1")
        if self.base_delay_s > self.max_delay_s:
            raise ValueError("base_delay_s must not exceed max_delay_s")
        if type(self.max_attempts) is not int or self.max_attempts < 1:
            raise ValueError("max_attempts must be a positive integer")
        statuses = frozenset(self.retry_statuses)
        if any(type(s) is not int for s in statuses) or not statuses <= {429, 502, 503, 504}:
            raise ValueError("retry_statuses may only contain 429, 502, 503 and 504")
        object.__setattr__(self, "retry_statuses", statuses)
        if type(self.generate_idempotency_keys) is not bool:
            raise ValueError("generate_idempotency_keys must be a bool")

    def backoff_s(self, retry: int, unit_random: float) -> float:
        """Delay before retry ``retry`` (1-based) for ``unit_random`` in [0, 1)."""
        exp = min(retry - 1, 64)
        delay = min(self.max_delay_s, self.base_delay_s * self.multiplier ** exp)
        return delay * (1.0 - self.jitter * unit_random)


def new_idempotency_key() -> str:
    """Return an opaque, collision-resistant operation ID for one logical write."""
    return f"mbh-{uuid.uuid4().hex}"


def _check_idempotency_key(key: Any) -> str:
    if not isinstance(key, str) or not key:
        raise ValueError("idempotency_key must be a non-empty string")
    if len(key) > MAX_IDEMPOTENCY_KEY_BYTES or any(not 0x20 <= ord(c) < 0x7F for c in key):
        raise ValueError(
            f"idempotency_key must be 1..={MAX_IDEMPOTENCY_KEY_BYTES} printable ASCII characters"
        )
    return key


def _retry_after_s(err: BaseException) -> float | None:
    for attr, scale in (("retry_after_s", 1.0), ("retry_after_ms", 0.001)):
        value = getattr(err, attr, None)
        if (
            isinstance(value, (int, float))
            and not isinstance(value, bool)
            and math.isfinite(value)
            and value >= 0
        ):
            return value * scale
    return None


def _has_keep_alive_pool(client: Any) -> bool:
    return (
        getattr(client, "keep_alive", False) is True
        and isinstance(getattr(client, "_pool_local", None), threading.local)
        and callable(getattr(client, "close", None))
    )


class HandoffRetryClient:
    """A ``MembusClient`` view that retries handoff-transient failures safely.

    Build one with :func:`with_handoff_retry`.
    """

    def __init__(
        self,
        client: Any,
        policy: HandoffRetryPolicy | None = None,
        *,
        receipt_lookup: Callable[[str], Any] | None = None,
        on_retry: Callable[[RetryEvent], None] | None = None,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
        unit_random: Callable[[], float] = random.random,
        key_factory: Callable[[], str] = new_idempotency_key,
    ) -> None:
        if isinstance(client, HandoffRetryClient):
            raise TypeError("client is already wrapped")
        self._client = client
        self.policy = policy if policy is not None else HandoffRetryPolicy()
        self._receipt_lookup = receipt_lookup
        self._on_retry = on_retry
        self._clock = clock
        self._sleep = sleep
        self._unit_random = unit_random
        self._key_factory = key_factory

    @property
    def client(self) -> Any:
        """The wrapped client. Calls made on it directly are never retried."""
        return self._client

    def acquire_lease(
        self,
        namespace: str,
        resource: str,
        holder: str,
        ttl_ms: int,
        *,
        recovery_secret: str | None = None,
        deadline_s: float | None = None,
    ) -> _client_mod.LeaseGrant:
        """Retry a lost reply only within the possible lifetime of the first grant.

        After expiry even the same recovery secret can acquire a new generation.
        A late replay response is therefore reported as an unknown outcome.
        """
        secret = secrets.token_hex(32) if recovery_secret is None else recovery_secret

        def send(client: Any) -> _client_mod.LeaseGrant:
            return client.acquire_lease(namespace, resource, holder, ttl_ms, recovery_secret=secret)

        # Keep the secret out of receipt lookups, retry events and exception messages.
        return self._run(
            "acquire_lease",
            send,
            write=True,
            key=None,
            replay_safe=True,
            explicit_epoch=False,
            deadline_s=deadline_s,
            lease_ttl_ms=ttl_ms,
        )

    # --- Keyed writes ---

    def put(
        self,
        namespace: str,
        key: str,
        value: bytes | str,
        *,
        idempotency_key: str | None = None,
        deadline_s: float | None = None,
        **kwargs: Any,
    ) -> Any:
        return self._keyed_write(
            "put", (namespace, key, value), kwargs, idempotency_key, deadline_s
        )

    def delete(
        self,
        namespace: str,
        key: str,
        *,
        idempotency_key: str | None = None,
        deadline_s: float | None = None,
        **kwargs: Any,
    ) -> Any:
        return self._keyed_write("delete", (namespace, key), kwargs, idempotency_key, deadline_s)

    def commit_tx(
        self,
        *,
        idempotency_key: str | None = None,
        deadline_s: float | None = None,
        **kwargs: Any,
    ) -> Any:
        return self._keyed_write("commit_tx", (), kwargs, idempotency_key, deadline_s)

    def put_cas_blob(
        self, namespace: str, data: bytes, *, deadline_s: float | None = None, **kwargs: Any
    ) -> str:
        """Store a content-addressed blob. Resending the same bytes is idempotent."""
        return self._run(
            "put_cas_blob",
            lambda c: c.put_cas_blob(namespace, data, **kwargs),
            write=True,
            key=None,
            replay_safe=True,
            explicit_epoch=False,
            deadline_s=deadline_s,
        )

    def write(
        self,
        operation: Callable[..., T],
        *args: Any,
        idempotency_key: str | None = None,
        deadline_s: float | None = None,
        name: str | None = None,
        **kwargs: Any,
    ) -> T:
        """Retry ``operation(*args, idempotency_key=key, **kwargs)`` as one keyed write."""
        key = self._resolve_key(idempotency_key)
        return self._run(
            name or getattr(operation, "__name__", "write"),
            lambda _c: operation(*args, idempotency_key=key, **kwargs),
            write=True,
            key=key,
            replay_safe=key is not None,
            explicit_epoch=kwargs.get("role_epoch") is not None,
            deadline_s=deadline_s,
        )

    # --- Replay-safe reads ---

    def read(
        self,
        operation: Callable[..., T],
        *args: Any,
        deadline_s: float | None = None,
        name: str | None = None,
        **kwargs: Any,
    ) -> T:
        """Retry a caller-supplied replay-safe read."""
        return self._run(
            name or getattr(operation, "__name__", "read"),
            lambda _c: operation(*args, **kwargs),
            write=False,
            key=None,
            replay_safe=True,
            explicit_epoch=False,
            deadline_s=deadline_s,
        )

    def iter_prefix_pages(
        self,
        namespace: str,
        prefix: bytes | str,
        *,
        keys_only: bool = False,
        compact: bool = False,
        limit: int = 256,
        max_bytes: int = 256 * 1024,
        retain_ms: int | None = None,
        deadline_s: float | None = None,
    ) -> Iterator[Any]:
        """Yield every page of one pinned prefix scan, retrying each page read.

        A retried page reuses its original pin, snapshot sequence and cursor,
        so pages still come from one snapshot. Each page has its own deadline.
        """
        if keys_only and compact:
            raise ValueError("keys_only pages are always compact; omit compact")
        after: bytes | None = None
        seq: int | None = None
        handle: int | None = None
        while True:
            options: dict[str, Any] = {
                "after": after, "limit": limit, "max_bytes": max_bytes,
                "retain_ms": retain_ms, "deadline_s": deadline_s,
            }
            if seq is None:
                options["pin"] = True
            else:
                options["snapshot_seq"] = seq
                options["snapshot_pin"] = handle
            if keys_only:
                page = self.scan_prefix_keys(namespace, prefix, **options)
            else:
                page = self.scan_prefix(namespace, prefix, compact=compact, **options)
            yield page
            if not page.truncated:
                return
            seq, handle, after = page.snapshot_seq, page.snapshot_pin, page.next_cursor

    def __getattr__(self, name: str) -> Any:
        if name.startswith("_"):
            raise AttributeError(name)
        target = getattr(self._client, name)
        if name not in _REPLAY_SAFE_READS:
            return target

        def retried_read(*args: Any, deadline_s: float | None = None, **kwargs: Any) -> Any:
            return self._run(
                name,
                lambda c: getattr(c, name)(*args, **kwargs),
                write=False,
                key=None,
                replay_safe=True,
                explicit_epoch=False,
                deadline_s=deadline_s,
            )

        retried_read.__name__ = name
        retried_read.__doc__ = getattr(target, "__doc__", None)
        return retried_read

    # --- Engine ---

    def _resolve_key(self, idempotency_key: str | None) -> str | None:
        if idempotency_key is not None:
            return _check_idempotency_key(idempotency_key)
        if self.policy.generate_idempotency_keys:
            return _check_idempotency_key(self._key_factory())
        return None

    def _keyed_write(
        self,
        name: str,
        args: tuple[Any, ...],
        kwargs: dict[str, Any],
        idempotency_key: str | None,
        deadline_s: float | None,
    ) -> Any:
        key = self._resolve_key(idempotency_key)
        return self._run(
            name,
            lambda c: getattr(c, name)(*args, idempotency_key=key, **kwargs),
            write=True,
            key=key,
            replay_safe=key is not None,
            explicit_epoch=kwargs.get("role_epoch") is not None,
            deadline_s=deadline_s,
        )

    def _classify(self, err: BaseException, explicit_epoch: bool) -> str:
        if isinstance(err, _HandoffError):
            return _FATAL
        if isinstance(err, (ConnectionError, TimeoutError, http.client.HTTPException)):
            return _AMBIGUOUS
        if not isinstance(err, MembusUnavailableError):
            return _FATAL
        if err.code == "role_fenced":
            return _FATAL if explicit_epoch else _REFUSED
        if err.status == 0:
            return _AMBIGUOUS
        if err.status not in self.policy.retry_statuses:
            return _FATAL
        if err.status == 429 or (err.status == 503 and err.code in _REFUSAL_CODES):
            return _REFUSED
        return _AMBIGUOUS

    def _attempt_client(self, deadline: float, *, lease_replay: bool = False) -> Any:
        timeout = getattr(self._client, "timeout", None)
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
            return self._client
        floor = 0.0 if lease_replay else self.policy.min_attempt_timeout_s
        remaining = max(deadline - self._clock(), floor)
        if remaining >= timeout:
            return self._client
        bounded = copy.copy(self._client)
        bounded.timeout = remaining
        # Defense-in-depth for duck-typed keep-alive clients without __copy__:
        # never let a bounded attempt alias the wrapped client's pool state.
        if _has_keep_alive_pool(bounded):
            if hasattr(self._client, "_pool_lock") and bounded._pool_lock is self._client._pool_lock:
                bounded._pool_lock = threading.Lock()
            if bounded._pool_local is self._client._pool_local:
                bounded._pool_local = threading.local()
            if hasattr(self._client, "_pool_conns") and bounded._pool_conns is self._client._pool_conns:
                bounded._pool_conns = []
            if hasattr(self._client, "_pool_stats") and bounded._pool_stats is self._client._pool_stats:
                bounded._pool_stats = {
                    "connections_opened": 0,
                    "requests": 0,
                    "reused_requests": 0,
                    "resends": 0,
                }
            if hasattr(bounded, "_pool_generation"):
                bounded._pool_generation = 0
        return bounded

    def _run(
        self,
        name: str,
        send: Callable[[Any], T],
        *,
        write: bool,
        key: str | None,
        replay_safe: bool,
        explicit_epoch: bool,
        deadline_s: float | None,
        lease_ttl_ms: int | None = None,
    ) -> T:
        policy = self.policy
        if deadline_s is None:
            deadline_s = policy.deadline_s
        elif (
            isinstance(deadline_s, bool)
            or not isinstance(deadline_s, (int, float))
            or not math.isfinite(deadline_s)
            or deadline_s <= 0
        ):
            raise ValueError("deadline_s must be a finite positive number")
        deadline = self._clock() + deadline_s
        lookup = self._receipt_lookup if write and key is not None else None
        sends = 0
        retries = 0
        ambiguous = False
        last_error: BaseException | None = None
        while True:
            pending = False
            if lookup is not None and ambiguous:
                try:
                    found = lookup(key)  # type: ignore[arg-type]
                except Exception as err:  # noqa: BLE001 - classified below
                    if self._classify(err, False) == _FATAL:
                        raise
                    found = None  # unknown: resending the same key is safe
                if found is RECEIPT_PENDING:
                    pending = True
                elif found is not None:
                    return found
            if not pending:
                lease_replay = ambiguous and lease_ttl_ms is not None
                started = self._clock() if lease_ttl_ms is not None else 0.0
                sends += 1
                client = self._client
                try:
                    client = self._attempt_client(deadline, lease_replay=lease_replay)
                    if lease_replay and self._clock() >= deadline:
                        assert last_error is not None
                        raise self._failure(name, key, sends - 1, True, last_error) from last_error
                    result = send(client)
                except Exception as err:  # noqa: BLE001 - classified below
                    kind = self._classify(err, explicit_epoch)
                    if kind == _FATAL:
                        if (
                            write
                            and ambiguous
                            and isinstance(err, MembusConflictError)
                            and err.code != "idempotency_conflict"
                        ):
                            raise self._failure(name, key, sends, True, err) from err
                        raise
                    if not replay_safe:
                        raise
                    if not ambiguous and kind == _AMBIGUOUS and lease_ttl_ms is not None:
                        # The grant may date from the start of this send. Reserve one
                        # millisecond for the resident's integer clock granularity.
                        deadline = min(deadline, started + (lease_ttl_ms - 1) / 1000)
                    ambiguous = ambiguous or (write and kind == _AMBIGUOUS)
                    last_error = err
                else:
                    if lease_replay and self._clock() >= deadline:
                        late = TimeoutError("lease replay returned outside the recovery window")
                        raise self._failure(name, key, sends, True, late) from late
                    return result
                finally:
                    if client is not self._client and _has_keep_alive_pool(client):
                        client.close()
            assert last_error is not None
            retries += 1
            delay = policy.backoff_s(retries, self._unit_random())
            hint = _retry_after_s(last_error)
            if hint is not None:
                delay = max(delay, min(hint, policy.max_retry_after_s))
            if sends >= policy.max_attempts and not pending:
                raise self._failure(name, key, sends, ambiguous, last_error) from last_error
            if self._clock() + delay >= deadline:
                raise self._failure(name, key, sends, ambiguous, last_error) from last_error
            if self._on_retry is not None:
                self._on_retry(RetryEvent(name, sends, key, last_error, ambiguous, delay))
            self._sleep(delay)

    @staticmethod
    def _failure(
        name: str, key: str | None, sends: int, ambiguous: bool, last_error: BaseException
    ) -> _HandoffError:
        if ambiguous:
            return HandoffOutcomeUnknownError(
                "outcome_unknown",
                ("acquire_lease may have committed; replay after expiry can create a new grant"
                 if name == "acquire_lease"
                 else f"{name} may have committed; resubmit with idempotency key {key!r}"),
                operation=name, attempts=sends, idempotency_key=key, last_error=last_error,
            )
        return HandoffRetryExhaustedError(
            "handoff_retry_exhausted",
            f"{name} failed after {sends} attempt(s): {last_error}",
            operation=name, attempts=sends, idempotency_key=key, last_error=last_error,
        )


def with_handoff_retry(
    client: Any,
    policy: HandoffRetryPolicy | None = None,
    **options: Any,
) -> HandoffRetryClient:
    """Return a view of ``client`` that retries handoff-transient failures.

    ``options`` are passed to :class:`HandoffRetryClient`: ``receipt_lookup``
    (``key -> receipt | None | RECEIPT_PENDING``, consulted after an ambiguous
    send), ``on_retry``, ``clock``, ``sleep``, ``unit_random`` and
    ``key_factory``.
    """
    return HandoffRetryClient(client, policy, **options)
