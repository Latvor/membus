"""Pure-stdlib Python 3.11+ client for the Membus v2 HTTP/REST + SSE surface.

Zero third-party dependencies: built strictly on `urllib`, `http.client`,
`json`, `base64`, and `dataclasses`.

By default, RPCs reuse a direct HTTP/1.1 connection per thread and ignore
proxy environment variables. Use a context manager or call ``close()``
to release connections. Pass ``keep_alive=False`` for a fresh connection
per request through `urllib` with its usual proxy handling.
"""

from __future__ import annotations

import base64
import hashlib
import http.client
import importlib.util
import json
import pathlib
import re
import sys
import threading
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from types import ModuleType
from typing import Any, Iterable, Iterator, Mapping, Sequence


def _load_sibling_module(mod_name: str) -> ModuleType:
    cache_key = f"_membus_v2_sibling_{mod_name}"
    existing = sys.modules.get(cache_key)
    if existing is not None:
        return existing
    path = pathlib.Path(__file__).resolve().parent / f"{mod_name}.py"
    spec = importlib.util.spec_from_file_location(cache_key, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"unable to load sibling module {mod_name} from {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[cache_key] = module
    try:
        spec.loader.exec_module(module)
    except Exception:
        sys.modules.pop(cache_key, None)
        raise
    return module


try:
    if __package__:
        from . import membus_control as _control
        from . import membus_protocol as _proto
    else:
        import membus_control as _control
        import membus_protocol as _proto
except ImportError:
    _proto = _load_sibling_module("membus_protocol")
    _control = _load_sibling_module("membus_control")

MembusControlPlaneMixin = _control.MembusControlPlaneMixin
CommitResult = _proto.CommitResult
LeaseGrant = _proto.LeaseGrant
LeaseInfo = _proto.LeaseInfo
MembusConflictError = _proto.MembusConflictError
MembusError = _proto.MembusError
MembusSnapshotExpiredError = _proto.MembusSnapshotExpiredError
MembusUnavailableError = _proto.MembusUnavailableError
PrefixScanPage = _proto.PrefixScanPage
RecordMeta = _proto.RecordMeta
SearchDocument = _proto.SearchDocument
SignalEvent = _proto.SignalEvent
SseMessage = _proto.SseMessage
StoredRecord = _proto.StoredRecord
_encode_expected = _proto._encode_expected
_from_byte_list = _proto._from_byte_list
_parse_http_error = _proto._parse_http_error
is_head_key_miss = _proto.is_head_key_miss
is_key_miss = _proto.is_key_miss
_quote_segment = _proto._quote_segment
_strip_sse_field_value = _proto._strip_sse_field_value
_to_byte_list = _proto._to_byte_list
_to_bytes = _proto._to_bytes

__all__ = [
    "CAS_READ_SOURCE_HEADER",
    "CasBlobInventoryPage",
    "CasBlobRead",
    "CommitResult",
    "LeaseGrant",
    "LeaseInfo",
    "MembusClient",
    "MembusConflictError",
    "MembusError",
    "MembusSnapshotExpiredError",
    "MembusUnavailableError",
    "PrefixScanPage",
    "RecordMeta",
    "SearchDocument",
    "SignalEvent",
    "SseMessage",
    "StoredRecord",
    "_encode_expected",
    "_from_byte_list",
    "_parse_http_error",
    "is_head_key_miss",
    "is_key_miss",
    "_quote_segment",
    "_strip_sse_field_value",
    "_to_byte_list",
    "_to_bytes",
]


def _encode_indexes(
    ordered: Sequence[Mapping[str, Any]] | None,
    edges: Sequence[Mapping[str, Any]] | None,
    pin: bytes | str | None,
    aliases: Mapping[bytes | str, bytes | str] | None,
) -> dict[str, Any] | None:
    if ordered is None and edges is None and pin is None and aliases is None:
        return None
    indexes = {
        "ordered": [
            {
                "index_id": item["index_id"],
                "sort_key": _to_byte_list(item["sort_key"]),
                "summary": _to_byte_list(item.get("summary", b"")),
            }
            for item in (ordered or ())
        ],
        "edges": [
            {
                "index_id": edge["index_id"],
                "src_id": _to_byte_list(edge["src_id"]),
                "rel_label": _to_byte_list(edge["rel_label"]),
                "dst_id": _to_byte_list(edge["dst_id"]),
                "meta": _to_byte_list(edge.get("meta", b"")),
            }
            for edge in (edges or ())
        ],
    }
    if pin is not None:
        if not indexes["edges"] or any(edge["meta"] for edge in indexes["edges"]):
            raise ValueError("graph_owner_pin requires graph edges without individual metadata")
        indexes["owner_pin"] = _to_byte_list(pin)
    if aliases is not None:
        indexes["node_aliases"] = [
            {"alias": _to_byte_list(alias), "canonical": _to_byte_list(canonical)}
            for alias, canonical in aliases.items()
        ]
    return indexes


class _RefuseRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


CAS_READ_SOURCE_HEADER = "x-membus-cas-read-source"
"""Response header naming the storage tier that served a CAS blob read."""

_ERROR_BODY_LIMIT = 65_536
_IDEMPOTENCY_HEADER = "X-Membus-Idempotency-Key"
# Errors that mean a reused idle keep-alive socket was already closed by the
# server. RemoteDisconnected is a ConnectionResetError subclass.
_STALE_CONNECTION_ERRORS = (ConnectionResetError, ConnectionAbortedError, BrokenPipeError)


def _header_map(items: Iterable[tuple[str, str]]) -> dict[str, str]:
    """Lower-case header names; repeated headers are joined with ``", "``."""
    headers: dict[str, str] = {}
    for name, value in items:
        key = name.lower()
        headers[key] = f"{headers[key]}, {value}" if key in headers else value
    return headers


def _read_success(response: http.client.HTTPResponse, budget: int | None) -> bytes:
    if budget is None:
        return response.read()
    raw = response.read(budget + 1)
    if len(raw) > budget:
        raise MembusError(response.status, "response_too_large", "Membus response exceeds the byte budget")
    # Unlike read(), read(n) can return early at EOF with Content-Length
    # still outstanding. Preserve the transport failure for safe read retries.
    if response.length:
        raise http.client.IncompleteRead(raw, response.length)
    return raw


def _read_error(
    status: int, response: http.client.HTTPResponse, headers: Mapping[str, str] | None, budget: int | None,
) -> MembusError:
    if status < 400:
        return _parse_http_error(status, b"", headers=headers)
    limit = _ERROR_BODY_LIMIT if budget is None else min(budget, _ERROR_BODY_LIMIT)
    raw = response.read(limit)
    # A selection refusal can itself exceed the remaining proof read budget.
    # Only attribute clipping to the caller when we reached that limit and
    # the HTTP framing still promises bytes.
    if status == 422 and len(raw) == budget and response.length:
        return MembusError(status, "response_too_large", "Membus refusal exceeds the byte budget",
                           headers=headers)
    return _parse_http_error(status, raw, headers=headers)


@dataclass(frozen=True)
class CasBlobRead:
    """A CAS blob read together with its response metadata.

    ``headers`` holds every response header with a lower-case name.
    ``read_source`` is the ``X-Membus-CAS-Read-Source`` value (the storage
    tier that served the read, such as ``hot`` or ``cold``), or ``None`` when
    the server did not report one.
    """

    data: bytes
    status: int
    headers: Mapping[str, str] = field(default_factory=dict)

    @property
    def read_source(self) -> str | None:
        return self.headers.get(CAS_READ_SOURCE_HEADER)


@dataclass(frozen=True)
class CasBlobInventoryPage:
    """One page of a namespace's CAS blob digests (``GET /v2/blobs/{ns}``).

    Pass ``next_after`` as ``after`` to read the next page; it is ``None`` on
    the last page.
    """

    sha256_hex: tuple[str, ...]
    next_after: str | None

    @property
    def truncated(self) -> bool:
        return self.next_after is not None


class MembusClient(MembusControlPlaneMixin):
    """Synchronous pure-stdlib client targeting the unified Membus v2 HTTP/REST + SSE API."""

    def __init__(
        self,
        base_url: str,
        *,
        token: str | None = None,
        timeout: float = 15.0,
        max_response_bytes: int | None = None,
        allowed_namespaces: Sequence[str] | None = None,
        keep_alive: bool = True,
    ) -> None:
        """Create a client for ``base_url``.

        With the default ``keep_alive=True`` each thread reuses one direct
        HTTP/1.1 connection (``http.client``). Pass ``keep_alive=False``
        to use a per-request ``urllib`` connection with proxy support.

        A connection is dropped after any transport error, any error or
        redirect response, a ``Connection: close`` answer, or a response read
        that stops at the byte budget. A stale socket error while sending
        a request or getting response headers on a reused connection triggers
        one resend on a fresh connection only when the request is a
        ``GET``/``HEAD``, carries an idempotency key, or is replay-safe (CAS
        uploads and cold placement). Keep-alive connections do not consult
        proxy environment variables. Release them with ``close()`` or a
        ``with`` block.
        """
        self._validate_budget(max_response_bytes)
        if type(keep_alive) is not bool:
            raise ValueError("keep_alive must be a bool")
        if isinstance(allowed_namespaces, str) or (
            allowed_namespaces is not None
            and any(not isinstance(ns, str) or not ns for ns in allowed_namespaces)
        ):
            raise ValueError("allowed_namespaces must contain namespace names")
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.timeout = timeout
        self._max_response_bytes = max_response_bytes
        self._allowed_namespaces = (
            frozenset(allowed_namespaces) if allowed_namespaces is not None else None
        )
        self._opener = urllib.request.build_opener(_RefuseRedirects())
        self.keep_alive = keep_alive
        self._reset_pool_state()

    def _reset_pool_state(self) -> None:
        self._pool_lock = threading.Lock()
        self._pool_local = threading.local()
        self._pool_generation = 0
        self._pool_conns: list[http.client.HTTPConnection] = []
        self._pool_stats = {"connections_opened": 0, "requests": 0, "reused_requests": 0, "resends": 0}

    def __copy__(self) -> "MembusClient":
        """Return a shallow copy with its own connection pool and owner cut identity."""
        cls = self.__class__
        clone = cls.__new__(cls)
        clone.__dict__.update(self.__dict__)
        clone.__dict__.pop("_owner_binding", None)
        clone._reset_pool_state()
        return clone

    # --- Connection lifecycle ---

    def __enter__(self) -> "MembusClient":
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.close()

    def close(self) -> None:
        """Close every pooled keep-alive connection.

        Safe to call more than once, and a no-op without ``keep_alive``. Call
        it when no request is in flight; a later request opens a new
        connection.
        """
        with self._pool_lock:
            conns, self._pool_conns = self._pool_conns, []
            self._pool_generation += 1
        for conn in conns:
            try:
                conn.close()
            except OSError:
                pass

    def transport_stats(self) -> dict[str, int]:
        """Return keep-alive counters: connections opened, requests, reused requests, resends."""
        with self._pool_lock:
            return dict(self._pool_stats)

    def _pooled_connection(self) -> http.client.HTTPConnection:
        local = self._pool_local
        with self._pool_lock:
            generation = self._pool_generation
            conn = getattr(local, "conn", None)
            if conn is not None and getattr(local, "generation", None) == generation:
                return conn
            parsed = urllib.parse.urlsplit(self.base_url)
            if parsed.scheme not in ("http", "https") or not parsed.hostname:
                raise MembusError(0, "transport", "keep_alive requires an http(s) base_url")
            conn_cls = (
                http.client.HTTPSConnection if parsed.scheme == "https" else http.client.HTTPConnection
            )
            conn = conn_cls(parsed.hostname, parsed.port, timeout=self.timeout)
            local.conn, local.generation = conn, generation
            self._pool_conns.append(conn)
            self._pool_stats["connections_opened"] += 1
            return conn

    def _drop_pooled_connection(self, conn: http.client.HTTPConnection) -> None:
        with self._pool_lock:
            if getattr(self._pool_local, "conn", None) is conn:
                self._pool_local.conn = None
            try:
                self._pool_conns.remove(conn)
            except ValueError:
                pass
        try:
            conn.close()
        except OSError:
            pass

    @staticmethod
    def _validate_budget(limit: int | None) -> None:
        if limit is not None and (type(limit) is not int or not 1 <= limit < sys.maxsize):
            raise ValueError("read budget is outside the supported byte range")

    def _check_namespace(self, namespace: str | None) -> None:
        if self._allowed_namespaces is not None and namespace not in self._allowed_namespaces:
            raise MembusError(0, "namespace_scope", "namespace is outside the client's scope")

    def _namespace_segment(self, namespace: str) -> str:
        self._check_namespace(namespace)
        return _quote_segment(namespace)

    def _check_search_op(self, op: Mapping[str, Any] | None) -> None:
        if self._allowed_namespaces is not None and op is not None:
            if len(op) != 1:
                raise ValueError("search_op must name one Membus search operation")
            self._check_namespace(next(iter(op.values()))["namespace"])

    def _headers(self, extra: Mapping[str, str] | None = None) -> dict[str, str]:
        headers: dict[str, str] = {}
        if self.token is not None:
            headers["Authorization"] = f"Bearer {self.token}"
        if extra:
            headers.update(extra)
        return headers

    def _request_raw(
        self,
        method: str,
        path: str,
        *,
        body: bytes | None = None,
        content_type: str | None = None,
        extra_headers: Mapping[str, str] | None = None,
        max_response_bytes: int | None = None,
    ) -> tuple[int, bytes]:
        status, raw, _headers = self._request_full(
            method,
            path,
            body=body,
            content_type=content_type,
            extra_headers=extra_headers,
            max_response_bytes=max_response_bytes,
        )
        return status, raw

    def _request_full(
        self,
        method: str,
        path: str,
        *,
        body: bytes | None = None,
        content_type: str | None = None,
        extra_headers: Mapping[str, str] | None = None,
        max_response_bytes: int | None = None,
        replay_safe: bool = False,
    ) -> tuple[int, bytes, dict[str, str]]:
        """Send one request; return its status, body and lower-cased response headers."""
        budget = self._max_response_bytes
        if max_response_bytes is not None:
            budget = max_response_bytes if budget is None else min(budget, max_response_bytes)
        extra: dict[str, str] = dict(extra_headers) if extra_headers else {}
        if content_type is not None:
            extra["Content-Type"] = content_type
        if self.keep_alive:
            replayable = replay_safe or method in ("GET", "HEAD") or _IDEMPOTENCY_HEADER in extra
            return self._request_pooled(method, path, body, self._headers(extra), budget, replayable)
        req = urllib.request.Request(
            f"{self.base_url}{path}",
            data=body,
            headers=self._headers(extra),
            method=method,
        )
        try:
            try:
                response = self._opener.open(req, timeout=self.timeout)
            except urllib.error.HTTPError as err:
                with err:
                    err_headers = _header_map(err.headers.items()) if err.headers is not None else None
                    raise _read_error(err.code, err.fp, err_headers, budget) from None
            with response:
                raw = _read_success(response, budget)
                return response.status, raw, _header_map(response.headers.items())
        except (urllib.error.URLError, http.client.HTTPException, OSError) as err:
            raise MembusUnavailableError(0, "transport", type(err).__name__) from None

    def _request_pooled(
        self,
        method: str,
        path: str,
        body: bytes | None,
        headers: dict[str, str],
        budget: int | None,
        replayable: bool,
    ) -> tuple[int, bytes, dict[str, str]]:
        target = f"{urllib.parse.urlsplit(self.base_url).path}{path}"
        headers = {"Connection": "keep-alive", **headers}
        for attempt in (0, 1):
            conn = self._pooled_connection()
            reused = conn.sock is not None
            try:
                conn.request(method, target, body=body, headers=headers)
                response = conn.getresponse()
            except (http.client.HTTPException, OSError) as err:
                self._drop_pooled_connection(conn)
                if attempt == 0 and reused and replayable and isinstance(err, _STALE_CONNECTION_ERRORS):
                    with self._pool_lock:
                        self._pool_stats["resends"] += 1
                    continue
                raise MembusUnavailableError(0, "transport", type(err).__name__) from None
            with self._pool_lock:
                self._pool_stats["requests"] += 1
                if reused:
                    self._pool_stats["reused_requests"] += 1
            try:
                return self._read_pooled_response(conn, response, budget)
            except MembusError:
                # A bounded body may still have unread bytes.
                self._drop_pooled_connection(conn)
                raise
            except (http.client.HTTPException, OSError) as err:
                self._drop_pooled_connection(conn)
                raise MembusUnavailableError(0, "transport", type(err).__name__) from None
        raise AssertionError("unreachable")  # pragma: no cover

    def _read_pooled_response(
        self,
        conn: http.client.HTTPConnection,
        response: http.client.HTTPResponse,
        budget: int | None,
    ) -> tuple[int, bytes, dict[str, str]]:
        status = response.status
        headers = _header_map(response.getheaders())
        if status >= 300:
            raise _read_error(status, response, headers, budget)
        raw = _read_success(response, budget)
        # Reuse only a connection whose response was read to its end and that
        # the server keeps open (HTTP/1.1 without "Connection: close").
        if response.will_close or not response.isclosed():
            self._drop_pooled_connection(conn)
        return status, raw, headers

    def _request_json(
        self,
        method: str,
        path: str,
        payload: Any | None = None,
        *,
        extra_headers: Mapping[str, str] | None = None,
        max_response_bytes: int | None = None,
    ) -> Any:
        body: bytes | None = None
        content_type: str | None = None
        if payload is not None:
            body = json.dumps(payload).encode("utf-8")
            content_type = "application/json"
        status, raw = self._request_raw(
            method,
            path,
            body=body,
            content_type=content_type,
            extra_headers=extra_headers,
            max_response_bytes=max_response_bytes,
        )
        if method == "GET" and status != 200:
            raise MembusError(status, "protocol", "expected a complete JSON response")
        if not raw:
            return None
        try:
            return json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as err:
            raise MembusError(500, "protocol", f"invalid JSON response: {err}") from None

    @staticmethod
    def _ab_headers(
        *,
        role_epoch: int | None = None,
        idempotency_key: str | None = None,
        route_origin: str | None = None,
    ) -> dict[str, str] | None:
        hdrs: dict[str, str] = {}
        if role_epoch is not None:
            hdrs["X-Membus-Role-Epoch"] = str(role_epoch)
        if idempotency_key is not None:
            hdrs["X-Membus-Idempotency-Key"] = idempotency_key
        if route_origin is not None:
            hdrs["X-Membus-Route-Origin"] = route_origin
        return hdrs or None

    # --- Health & Checkpoint ---

    def health(self) -> dict[str, Any]:
        return self._request_json("GET", "/v2/health")

    def checkpoint(self, dest_dir: str) -> int:
        self._check_namespace(None)
        res = self._request_json("POST", "/v2/checkpoint", {"dest_dir": dest_dir})
        return int(res["seq"])

    # --- KV & Transactions ---

    def put(
        self,
        namespace: str,
        key: str,
        value: bytes | str,
        *,
        ack: str = "Fast",
        expected: str | int | Mapping[str, Any] = "Any",
        ordered_indexes: Sequence[Mapping[str, Any]] | None = None,
        graph_edges: Sequence[Mapping[str, Any]] | None = None,
        graph_owner_pin: bytes | str | None = None,
        graph_node_aliases: Mapping[bytes | str, bytes | str] | None = None,
        search_op: Mapping[str, Any] | None = None,
        search_document: SearchDocument | None = None,
        idempotency_key: str | None = None,
        role_epoch: int | None = None,
    ) -> CommitResult:
        ns_enc = self._namespace_segment(namespace)
        key_enc = _quote_segment(key)
        body: dict[str, Any] = {
            "ack": ack,
            "expected": _encode_expected(expected),
        }
        if isinstance(value, str):
            body["value_utf8"] = value
        else:
            body["value_b64"] = base64.b64encode(value).decode("ascii")
        indexes = _encode_indexes(ordered_indexes, graph_edges, graph_owner_pin, graph_node_aliases)
        if indexes is not None:
            body["indexes"] = indexes
        enhanced = graph_owner_pin is not None or graph_node_aliases is not None
        route = "/v2/index/graph/owner" if enhanced else "/v2/kv"
        if search_document is not None:
            if search_op is not None:
                raise ValueError("supply only one search operation")
            search_op = search_document.to_wire(namespace, key)
        if search_op is not None:
            self._check_search_op(search_op)
            body["search_op"] = dict(search_op)
        res = self._request_json(
            "PUT",
            f"{route}/{ns_enc}/{key_enc}",
            body,
            extra_headers=self._ab_headers(
                role_epoch=role_epoch,
                idempotency_key=idempotency_key,
            ),
        )
        return CommitResult.from_json(res, expected_versions=1 if ack == "Flush" else None)

    def get(
        self, namespace: str, key: str, *, max_value_bytes: int | None = None
    ) -> StoredRecord | None:
        self._validate_budget(max_value_bytes)
        ns_enc = self._namespace_segment(namespace)
        key_enc = _quote_segment(key)
        key_bytes = key.encode("utf-8")
        # Each native JSON byte can use up to three digits and a comma.
        options = {}
        if max_value_bytes is not None:
            options["max_response_bytes"] = min(
                4 * (max_value_bytes + len(key_bytes)) + 1024, sys.maxsize - 1
            )
        try:
            res = self._request_json("GET", f"/v2/kv/{ns_enc}/{key_enc}", **options)
        except MembusError as err:
            if is_key_miss(err):
                return None
            raise
        try:
            wire_key = _from_byte_list(res["key"])
            value = res["value"]
            meta_raw = res["meta"]
            meta = RecordMeta(
                version=int(meta_raw["version"]),
                flags=int(meta_raw["flags"]),
                ts_ms=int(meta_raw["ts_ms"]),
                crc32=int(meta_raw["crc32"]),
            )
        except (KeyError, TypeError, ValueError):
            raise MembusError(500, "protocol", "invalid KV record") from None
        if wire_key != key_bytes or not isinstance(value, list):
            raise MembusError(500, "protocol", "KV response differs from the requested record")
        if max_value_bytes is not None and len(value) > max_value_bytes:
            raise MembusError(200, "response_too_large", "Membus value exceeds the byte budget")
        try:
            return StoredRecord(key=wire_key, value=_from_byte_list(value), meta=meta)
        except (TypeError, ValueError):
            raise MembusError(500, "protocol", "invalid KV value") from None

    def scan_prefix(
        self,
        namespace: str,
        prefix: bytes | str,
        *,
        after: bytes | None = None,
        limit: int = 256,
        max_bytes: int = 256 * 1024,
        compact: bool = False,
        pin: bool = False,
        snapshot_seq: int | None = None,
        snapshot_pin: int | None = None,
        retain_ms: int | None = None,
    ) -> PrefixScanPage[StoredRecord]:
        """Read a prefix page. Pass its next_cursor as after to continue.

        Set compact to request the base64 wire representation. The returned
        records and cursor use bytes in either representation.

        Set pin on the first page to retain its snapshot while pages remain,
        then pass the page's snapshot_seq and snapshot_pin with each later page
        to read it from that same snapshot. A continuation whose snapshot is no
        longer retained raises MembusSnapshotExpiredError. iter_prefix_pages
        does this threading for you.
        """
        prefix_bytes = _to_bytes(prefix)
        projection = "records-base64/1" if compact else None
        pinning = self._scan_pinning(pin, snapshot_seq, snapshot_pin, retain_ms)
        data = self._scan_prefix_json(
            namespace, prefix_bytes, after, limit, max_bytes, projection, pinning
        )
        page = PrefixScanPage.from_json(data, prefix=prefix_bytes, after=after, limit=limit,
                                        compact=compact)
        return self._check_pinned_page(page, pinning)

    def scan_prefix_keys(
        self,
        namespace: str,
        prefix: bytes | str,
        *,
        after: bytes | None = None,
        limit: int = 256,
        max_bytes: int = 256 * 1024,
        pin: bool = False,
        snapshot_seq: int | None = None,
        snapshot_pin: int | None = None,
        retain_ms: int | None = None,
    ) -> PrefixScanPage[bytes]:
        """Read a keys-only prefix page. Pass its next_cursor as after to continue.

        Pinning works as in scan_prefix.
        """
        prefix_bytes = _to_bytes(prefix)
        pinning = self._scan_pinning(pin, snapshot_seq, snapshot_pin, retain_ms)
        data = self._scan_prefix_json(
            namespace, prefix_bytes, after, limit, max_bytes, "keys-base64/1", pinning
        )
        page = PrefixScanPage.keys_from_json(data, prefix=prefix_bytes, after=after, limit=limit)
        return self._check_pinned_page(page, pinning)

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
    ) -> Iterator[PrefixScanPage[Any]]:
        """Yield every page of a prefix scan, all read from one retained snapshot.

        Every page reports the same snapshot_seq. Writes committed while the
        scan runs are not visible, and no key is repeated or skipped. If the
        snapshot expires before the last page, MembusSnapshotExpiredError is
        raised; restart the scan rather than combining pages from different
        snapshots.
        """
        if keys_only and compact:
            raise ValueError("keys_only pages are always compact; omit compact")
        after: bytes | None = None
        seq: int | None = None
        handle: int | None = None
        while True:
            options: dict[str, Any] = {
                "after": after, "limit": limit, "max_bytes": max_bytes, "retain_ms": retain_ms,
            }
            if seq is None:
                options["pin"] = True
            else:
                options["snapshot_seq"] = seq
                options["snapshot_pin"] = handle
            if keys_only:
                page: PrefixScanPage[Any] = self.scan_prefix_keys(namespace, prefix, **options)
            else:
                page = self.scan_prefix(namespace, prefix, compact=compact, **options)
            yield page
            if not page.truncated:
                return
            seq, handle, after = page.snapshot_seq, page.snapshot_pin, page.next_cursor

    @staticmethod
    def _scan_pinning(
        pin: bool, snapshot_seq: int | None, snapshot_pin: int | None, retain_ms: int | None,
    ) -> dict[str, Any]:
        if type(pin) is not bool:
            raise ValueError("pin must be a bool")
        if (snapshot_seq is None) != (snapshot_pin is None):
            raise ValueError("snapshot_seq and snapshot_pin must be passed together")
        if snapshot_seq is not None and (type(snapshot_seq) is not int or snapshot_seq < 0):
            raise ValueError("snapshot_seq must be a non-negative integer")
        if snapshot_pin is not None and (type(snapshot_pin) is not int or snapshot_pin < 1):
            raise ValueError("snapshot_pin must be a positive integer")
        if retain_ms is not None and (type(retain_ms) is not int or retain_ms < 1):
            raise ValueError("retain_ms must be a positive integer")
        pinning: dict[str, Any] = {}
        if pin:
            pinning["pin"] = True
        if snapshot_seq is not None:
            pinning["snapshot_seq"] = snapshot_seq
            pinning["snapshot_pin"] = snapshot_pin
        if retain_ms is not None and pinning:
            pinning["retain_ms"] = retain_ms
        return pinning

    @staticmethod
    def _check_pinned_page(page: PrefixScanPage[Any], pinning: Mapping[str, Any]) -> PrefixScanPage[Any]:
        # A resident without pinned scans ignores these fields. Refuse its pages
        # rather than continue a scan across different snapshots.
        expected_seq = pinning.get("snapshot_seq")
        if expected_seq is not None and page.snapshot_seq != expected_seq:
            raise MembusError(
                500, "protocol", "pinned prefix page was read from a different snapshot"
            )
        if pinning and page.truncated:
            expected_pin = pinning.get("snapshot_pin")
            if page.snapshot_pin is None or (expected_pin is not None and page.snapshot_pin != expected_pin):
                raise MembusError(
                    500, "protocol", "Membus did not retain the prefix scan snapshot"
                )
        return page

    def _scan_prefix_json(
        self, namespace: str, prefix: bytes, after: bytes | None, limit: int,
        max_bytes: int, projection: str | None, pinning: Mapping[str, Any] | None = None,
    ) -> Any:
        self._check_namespace(namespace)
        if type(limit) is not int or limit < 1:
            raise ValueError("scan limit must be a positive integer")
        if type(max_bytes) is not int or not 1 <= max_bytes < sys.maxsize:
            raise ValueError("scan byte budget must be a positive integer")
        payload: dict[str, Any] = {
            "namespace": namespace,
            "prefix_b64": base64.b64encode(prefix).decode("ascii"),
            "limit": limit,
            "max_bytes": max_bytes,
        }
        if after is not None:
            payload["after_key_b64"] = base64.b64encode(after).decode("ascii")
        if projection is not None:
            payload["projection"] = projection
        if pinning:
            payload.update(pinning)
        # The server can return one oversized row. Allow its default maximum
        # value and key, the repeated cursor key, and JSON metadata per row.
        wire_budget = self._max_response_bytes
        if wire_budget is None:
            max_key_bytes = 64 * 1024
            max_value_bytes = 0 if projection == "keys-base64/1" else 16 * 1024 * 1024
            row_bytes = max(max_bytes, max_key_bytes + max_value_bytes)
            wire_budget = min(4 * (row_bytes + max_key_bytes) + 128 * limit + 512, sys.maxsize - 1)
        return self._request_json("POST", "/v2/scan/prefix", payload, max_response_bytes=wire_budget)

    def delete(
        self,
        namespace: str,
        key: str,
        *,
        ack: str = "Fast",
        expected: str | int | Mapping[str, Any] = "Any",
        search_op: Mapping[str, Any] | None = None,
        tombstone_search: bool = False,
        idempotency_key: str | None = None,
        role_epoch: int | None = None,
    ) -> CommitResult:
        ns_enc = self._namespace_segment(namespace)
        key_enc = _quote_segment(key)
        body: dict[str, Any] = {
            "ack": ack,
            "expected": _encode_expected(expected),
        }
        if tombstone_search:
            if search_op is not None:
                raise ValueError("supply only one search operation")
            search_op = {"Delete": {"namespace": namespace, "doc_id": key}}
        if search_op is not None:
            self._check_search_op(search_op)
            body["search_op"] = dict(search_op)
        res = self._request_json(
            "DELETE",
            f"/v2/kv/{ns_enc}/{key_enc}",
            body,
            extra_headers=self._ab_headers(
                role_epoch=role_epoch,
                idempotency_key=idempotency_key,
            ),
        )
        return CommitResult.from_json(res, expected_versions=1 if ack == "Flush" else None)

    def commit_tx(
        self,
        *,
        guards: Sequence[Mapping[str, Any]] = (),
        mutations: Sequence[Mapping[str, Any]],
        lease_guards: Sequence[LeaseGrant] = (),
        ordered_index_guards: Sequence[Mapping[str, Any]] = (),
        ack: str = "Fast",
        idempotency_key: str | None = None,
        role_epoch: int | None = None,
    ) -> CommitResult:
        """Atomically apply guarded mutations, with optional graph pins and aliases per owner."""
        for guard in guards:
            self._check_namespace(guard["namespace"])
        for grant in lease_guards:
            self._check_namespace(grant.namespace)
        for og in ordered_index_guards:
            self._check_namespace(og["namespace"])
        enc_guards = [
            {
                "namespace": g["namespace"],
                "key": _to_byte_list(g["key"]),
                "expected": _encode_expected(g["expected"]),
            }
            for g in guards
        ]
        enc_mutations = []
        enhanced = False
        for m in mutations:
            namespace, key = m["namespace"], m["key"]
            self._check_namespace(namespace)
            if "value" in m and m["value"] is not None:
                op: Any = {"Put": {"value": _to_byte_list(m["value"])}}
            else:
                op = "Remove"
            search_op = m.get("search_op")
            search_document = m.get("search_document")
            tombstone = m.get("tombstone_search", False)
            if search_document is not None or tombstone:
                if search_op is not None or (search_document is not None and tombstone):
                    raise ValueError("supply only one search operation")
                key_text = _to_bytes(key).decode("utf-8")
                search_op = (
                    {"Delete": {"namespace": namespace, "doc_id": key_text}}
                    if tombstone else search_document.to_wire(namespace, key_text)
                )
            self._check_search_op(search_op)
            pin, aliases = m.get("graph_owner_pin"), m.get("graph_node_aliases")
            indexes = _encode_indexes(m.get("ordered_indexes"), m.get("graph_edges"), pin, aliases)
            enhanced = enhanced or pin is not None or aliases is not None
            enc_mutations.append(
                {
                    "mutation": {
                        "namespace": namespace,
                        "key": _to_byte_list(key),
                        "op": op,
                    },
                    "indexes": indexes,
                    "search_op": search_op,
                }
            )
        payload = {"ack": ack, "guards": enc_guards, "mutations": enc_mutations}
        if lease_guards:
            payload["lease_guards"] = [grant.to_payload() for grant in lease_guards]
        if ordered_index_guards:
            payload["ordered_index_guards"] = [
                {
                    "namespace": str(og["namespace"]),
                    "index_id": str(og["index_id"]),
                    "expected_version": int(og["expected_version"]),
                }
                for og in ordered_index_guards
            ]
        res = self._request_json(
            "POST",
            "/v2/index/graph/owners" if enhanced else "/v2/tx",
            payload,
            extra_headers=self._ab_headers(
                role_epoch=role_epoch,
                idempotency_key=idempotency_key,
            ),
        )
        return CommitResult.from_json(res, expected_versions=len(mutations) if ack == "Flush" else None)

    # --- Ordered Secondary Indexes & Graph Traversal ---

    def query_ordered_index(
        self,
        namespace: str,
        index_id: str,
        *,
        prefix: str | None = None,
        start: str | None = None,
        end: str | None = None,
        after_cursor: bytes | None = None,
        limit: int = 256,
    ) -> dict[str, Any]:
        self._check_namespace(namespace)
        flt: dict[str, Any]
        if prefix is not None:
            flt = {"kind": "prefix", "prefix_utf8": prefix}
        elif start is not None or end is not None:
            flt = {
                "kind": "range",
                "start_utf8": start or "",
                "end_utf8": end or "",
            }
        else:
            flt = {"kind": "all"}
        req: dict[str, Any] = {
            "namespace": namespace,
            "index_id": index_id,
            "filter": flt,
            "limit": limit,
        }
        if after_cursor is not None:
            req["after_cursor_b64"] = base64.b64encode(after_cursor).decode("ascii")
        res = self._request_json("POST", "/v2/index/ordered/query", req)
        return {
            "entries": [
                {
                    "sort_key": _from_byte_list(e["sort_key"]),
                    "primary_key": _from_byte_list(e["primary_key"]),
                    "summary": _from_byte_list(e["summary"]),
                }
                for e in res["entries"]
            ],
            "next_cursor": (
                _from_byte_list(res["next_cursor"])
                if res.get("next_cursor") is not None
                else None
            ),
            "truncated": bool(res["truncated"]),
            "snapshot_seq": int(res["snapshot_seq"]),
            "index_version": int(res.get("index_version", 0)),
        }

    def query_neighbors(
        self,
        namespace: str,
        index_id: str,
        node_id: bytes | str,
        *,
        direction: str = "Out",
        rel_filter: str | None = None,
        after_cursor: bytes | str | None = None,
        limit: int = 256,
        max_bytes: int | None = None,
    ) -> dict[str, Any]:
        self._check_namespace(namespace)
        req: dict[str, Any] = {
            "namespace": namespace,
            "index_id": index_id,
            "direction": direction,
            "limit": limit,
        }
        if isinstance(node_id, bytes):
            req["node_id_b64"] = base64.b64encode(node_id).decode("ascii")
        else:
            req["node_id_utf8"] = node_id
        if rel_filter is not None:
            req["rel_filter_utf8"] = rel_filter
        if after_cursor is not None:
            cursor_bytes = (
                after_cursor.encode("utf-8")
                if isinstance(after_cursor, str)
                else bytes(after_cursor)
            )
            req["after_cursor_b64"] = base64.b64encode(cursor_bytes).decode("ascii")
        if max_bytes is not None:
            req["max_bytes"] = int(max_bytes)
        res = self._request_json("POST", "/v2/index/graph/neighbors", req)
        next_cursor = (
            _from_byte_list(res["next_cursor"])
            if res.get("next_cursor") is not None
            else None
        )
        next_cursor_b64 = res.get("next_cursor_b64")
        if next_cursor_b64 is None and next_cursor is not None:
            next_cursor_b64 = base64.b64encode(next_cursor).decode("ascii")
        page: dict[str, Any] = {
            "edges": [
                {
                    "src_id": _from_byte_list(e["src_id"]),
                    "rel_label": _from_byte_list(e["rel_label"]),
                    "dst_id": _from_byte_list(e["dst_id"]),
                    "direction": e["direction"],
                    "meta": _from_byte_list(e["meta"]),
                }
                for e in res["edges"]
            ],
            "next_cursor": next_cursor,
            "next_cursor_b64": next_cursor_b64,
            "truncated": bool(res["truncated"]),
            "snapshot_seq": int(res["snapshot_seq"]),
        }
        if "direction" in res:
            page["direction"] = res["direction"]
        if "completed_directions" in res:
            page["completed_directions"] = list(res["completed_directions"])
        if "incomplete_directions" in res:
            page["incomplete_directions"] = list(res["incomplete_directions"])
        return page

    def _owner_partition(self) -> object:
        # Cuts retain an opaque identity, never a bearer token. A different
        # endpoint or authority invalidates earlier cuts on this client.
        scope = (self.base_url, self.token, self._allowed_namespaces)
        with self._pool_lock:
            current = getattr(self, "_owner_binding", None)
            if current is None or current[0] != scope:
                current = self._owner_binding = (scope, object())
            return current[1]

    def read_graph_owners(
        self,
        namespace: str,
        *,
        fields: Sequence[str],
        cut: str | _OwnerCut,
        max_reads: int,
        max_pages: int,
        max_bytes: int,
        key: str | None = None,
        posting: Mapping[str, str | bytes] | None = None,
        expected: Mapping[str, Mapping[str, Any]] | None = None,
        limit: int = 64,
        max_stored_bytes: int = 4 << 20,
        max_proof_bytes: int = 1 << 20,
        compact: bool = False,
    ) -> dict[str, Any]:
        """Verify exact JSON owner bytes at one graph-plan/1 snapshot.

        Supply one UTF-8 key or a posting with index_id, node_id, direction
        (In, Out or Both) and relation. Fields are ordered JSON pointers.
        Every key in expected is required, with a version and/or value_sha256.
        Start with cut="fresh". For a dependent hop pass the returned cut
        unchanged on this client in the same namespace. A gap invalidates the
        assembly. Only a new, independent attempt may start fresh.

        compact=True requests records-base64/1 on the versioned owner GET.
        The peer must echo the projection. There is no fallback. This option
        may change between hops without changing the graph selection or cut.

        Reads count HTTP operations (including capability discovery), pages
        count selections, and max_bytes bounds their combined response bodies.
        Transport-level retries follow the usual client policy. Each selection
        also respects the resident's head, stored-byte and proof-byte limits.

        Success has gap=None and records in proof order, including repeated
        owners across pages. Each has key, version, value_sha256, raw value
        bytes and verified fields. An omitted pointer differs from JSON null.
        A gap carries a reason and no records. Unknown byte counts are None.
        This is storage evidence only. The caller checks index coverage, native
        seals and required occurrences before using an assembly.
        """
        attempt = _OwnerRead(self, namespace, compact)
        try:
            return attempt.read(
                key, posting, fields, cut, expected, limit, max_stored_bytes,
                max_proof_bytes, max_reads, max_pages, max_bytes,
            )
        except _OwnerGap as gap:
            return attempt.result(gap.args[0])
        except (KeyError, TypeError, ValueError, OverflowError, RecursionError):
            # Malformed caller input or an undecodable peer reply. Neither
            # exception details nor partial owner bytes cross this boundary.
            return attempt.result("incomplete_page" if attempt.reads else "invalid_request")

    def query_graph_aliases(
        self,
        namespace: str,
        index_id: str,
        canonical_id: bytes | str,
        *,
        aliases: Sequence[bytes | str] = (),
        direction: str = "Both",
        rel_filter: bytes | str | None = None,
        limit: int = 256,
        max_bytes: int | None = None,
        after_cursor: str | None = None,
    ) -> dict[str, Any]:
        """Read a canonical ID and its historical aliases at one cut.

        Edges and views retain their stored IDs. Continue with the same IDs, direction,
        and relation filter plus the returned ``next_cursor``.
        """
        self._check_namespace(namespace)
        req: dict[str, Any] = {
            "namespace": namespace,
            "index_id": index_id,
            "frontier": [
                {"b64": base64.b64encode(node).decode("ascii")}
                for node in dict.fromkeys(_to_bytes(node) for node in (canonical_id, *aliases))
            ],
            "direction": direction,
            "limit": limit,
        }
        if rel_filter is not None:
            req["rel_filter_b64"] = base64.b64encode(_to_bytes(rel_filter)).decode("ascii")
        if after_cursor is not None:
            req["after_cursor"] = after_cursor
        if max_bytes is not None:
            req["max_bytes"] = max_bytes
        page = self._request_json("POST", "/v2/index/graph/batch-neighbors", req)
        for field in ("frontier", "denied_frontier"):
            page[field] = [_from_byte_list(node) for node in page[field]]
        for edge in page["edges"]:
            for field in ("src_id", "rel_label", "dst_id", "owner_key", "meta"):
                edge[field] = _from_byte_list(edge[field])
        for view in page["views"]:
            for field in ("frontier_id", "neighbor_id"):
                view[field] = _from_byte_list(view[field])
        return page

    def bfs_traverse(
        self,
        namespace: str,
        index_id: str,
        seed_node: str,
        *,
        direction: str = "Out",
        rel_filter: str | None = None,
        max_hops: int = 2,
        max_nodes: int = 1000,
    ) -> dict[str, Any]:
        self._check_namespace(namespace)
        req: dict[str, Any] = {
            "namespace": namespace,
            "index_id": index_id,
            "seed_node_utf8": seed_node,
            "direction": direction,
            "max_hops": max_hops,
            "max_nodes": max_nodes,
        }
        if rel_filter is not None:
            req["rel_filter_utf8"] = rel_filter
        res = self._request_json("POST", "/v2/index/graph/bfs", req)
        return {
            "visited_nodes": [_from_byte_list(n) for n in res["visited_nodes"]],
            "traversed_edges": [
                {
                    "src_id": _from_byte_list(e["src_id"]),
                    "rel_label": _from_byte_list(e["rel_label"]),
                    "dst_id": _from_byte_list(e["dst_id"]),
                    "direction": e["direction"],
                    "meta": _from_byte_list(e["meta"]),
                }
                for e in res["traversed_edges"]
            ],
            "frontier_nodes": [_from_byte_list(n) for n in res["frontier_nodes"]],
            "truncated": bool(res["truncated"]),
            "snapshot_seq": int(res["snapshot_seq"]),
        }

    # --- Content-Addressed Blobs ---

    def put_cas_blob(self, namespace: str, data: bytes, *, ack: str = "fast") -> str:
        ns_enc = self._namespace_segment(namespace)
        qs = urllib.parse.urlencode({"ack": ack})
        # Content-addressed: resending the same bytes stores the same blob.
        _status, raw, _headers = self._request_full(
            "PUT",
            f"/v2/blobs/{ns_enc}?{qs}",
            body=data,
            content_type="application/octet-stream",
            replay_safe=True,
        )
        try:
            return str(json.loads(raw.decode("utf-8"))["sha256_hex"])
        except (UnicodeDecodeError, json.JSONDecodeError, KeyError) as err:
            raise MembusError(500, "protocol", f"invalid blob response: {err}") from None

    def get_cas_blob(self, namespace: str, sha256_hex: str) -> bytes | None:
        read = self.get_cas_blob_with_meta(namespace, sha256_hex)
        return None if read is None else read.data

    def get_cas_blob_with_meta(self, namespace: str, sha256_hex: str) -> CasBlobRead | None:
        """Read a CAS blob with its response headers, or ``None`` when absent.

        ``CasBlobRead.read_source`` reports the storage tier that served it
        (``X-Membus-CAS-Read-Source``) when the server sends one.
        """
        ns_enc = self._namespace_segment(namespace)
        sha_enc = _quote_segment(sha256_hex)
        try:
            status, raw, headers = self._request_full("GET", f"/v2/blobs/{ns_enc}/{sha_enc}")
        except MembusError as err:
            if is_key_miss(err):
                return None
            raise
        return CasBlobRead(data=raw, status=status, headers=headers)

    def has_cas_blob(self, namespace: str, sha256_hex: str) -> bool:
        ns_enc = self._namespace_segment(namespace)
        sha_enc = _quote_segment(sha256_hex)
        try:
            status, _raw, _headers = self._request_full("HEAD", f"/v2/blobs/{ns_enc}/{sha_enc}")
            return status == 200
        except MembusError as err:
            if is_head_key_miss(err):
                return False
            raise

    def list_cas_blobs(
        self, namespace: str, *, after: str | None = None, limit: int = 1024
    ) -> CasBlobInventoryPage:
        """Read one page of a namespace's CAS inventory (``GET /v2/blobs/{ns}``).

        Digests come back in server order. Pass the page's ``next_after`` as
        ``after`` to continue, or use ``iter_cas_blob_digests``.
        """
        ns_enc = self._namespace_segment(namespace)
        if type(limit) is not int or limit < 1:
            raise ValueError("inventory limit must be a positive integer")
        if after is not None and (not isinstance(after, str) or not after):
            raise ValueError("after must be a non-empty digest string")
        params = {"limit": str(limit)}
        if after is not None:
            params["after"] = after
        res = self._request_json("GET", f"/v2/blobs/{ns_enc}?{urllib.parse.urlencode(params)}")
        try:
            digests = res["sha256_hex"]
            next_after = res.get("next_after")
            if not isinstance(digests, list) or not all(isinstance(d, str) for d in digests):
                raise TypeError("sha256_hex")
            if next_after is not None and (not isinstance(next_after, str) or not next_after):
                raise TypeError("next_after")
        except (KeyError, TypeError, AttributeError):
            raise MembusError(500, "protocol", "invalid CAS inventory page") from None
        return CasBlobInventoryPage(sha256_hex=tuple(digests), next_after=next_after or None)

    def iter_cas_blob_digests(self, namespace: str, *, page_limit: int = 1024) -> Iterator[str]:
        """Yield every CAS digest in a namespace, following inventory pages."""
        after: str | None = None
        while True:
            page = self.list_cas_blobs(namespace, after=after, limit=page_limit)
            yield from page.sha256_hex
            if page.next_after is None:
                return
            if page.next_after == after:
                raise MembusError(500, "protocol", "CAS inventory cursor did not advance")
            after = page.next_after

    def place_cas_blob_cold(self, namespace: str, sha256_hex: str) -> bool:
        """Ask Membus to place a CAS blob on the cold tier.

        Sends ``POST /v2/blobs/{ns}/{sha256}/place-cold``. Returns ``True``
        when Membus accepts the placement and ``False`` when the blob is
        absent (404). Placement is idempotent, so a keep-alive resend is safe.
        """
        ns_enc = self._namespace_segment(namespace)
        sha_enc = _quote_segment(sha256_hex)
        try:
            status, _raw, _headers = self._request_full(
                "POST", f"/v2/blobs/{ns_enc}/{sha_enc}/place-cold", replay_safe=True
            )
        except MembusError as err:
            if is_key_miss(err):
                return False
            raise
        return 200 <= status < 300

    # --- Cold Checkpoints ---

    def checkpoint_cold(self, name: str) -> int:
        """Create a named cold checkpoint (``POST /v2/checkpoint/cold``); return its sequence.

        Like ``checkpoint``, this is a resident-wide operation and is refused
        by a client limited to ``allowed_namespaces``.
        """
        self._check_namespace(None)
        if not isinstance(name, str) or not name:
            raise ValueError("cold checkpoint name must be a non-empty string")
        res = self._request_json("POST", "/v2/checkpoint/cold", {"name": name})
        try:
            seq = res["seq"]
            if type(seq) is not int or seq < 0:
                raise TypeError("seq")
        except (KeyError, TypeError):
            raise MembusError(500, "protocol", "invalid cold checkpoint receipt") from None
        return seq


class _OwnerGap(Exception):
    """A closed failure of one owner assembly, carrying only a public reason."""


@dataclass(frozen=True)
class _OwnerCut:
    storage_epoch: int
    rocksdb_seq: int
    snapshot_seq: int
    namespace: str
    _partition: object = field(repr=False)

    def wire(self) -> dict[str, int]:
        return {
            "storage_epoch": self.storage_epoch,
            "rocksdb_seq": self.rocksdb_seq,
            "snapshot_seq": self.snapshot_seq,
        }


def _owner_json(value: Any) -> bytes:
    # The selection scope is a serde tuple. Its struct field order is significant.
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode()


def _owner_decode(raw: bytes) -> Any:
    def unique(pairs):
        obj = dict(pairs)
        if len(obj) != len(pairs):
            raise ValueError("duplicate JSON member")
        return obj

    def invalid_number(_text):
        raise ValueError("invalid JSON number")

    def finite_float(token):
        value = float(token)
        if abs(value) == float("inf"):
            invalid_number(token)
        return value

    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique, parse_constant=invalid_number,
                      parse_float=finite_float)


def _owner_proof_bytes(raw: bytes, count: int) -> int:
    """Count compact row bytes in an already validated, duplicate-free page."""
    if not count:
        return 0
    # Re-encoding a decoded float can grow or shrink its spelling. Locate the
    # top-level records array and skip strings intact, including their escapes.
    text = raw.decode("utf-8")
    decoder = json.JSONDecoder()
    token = re.compile(r'["{}\[\]]|[ \t\r\n]+')
    array = re.compile(r'[ \t\r\n]*:[ \t\r\n]*\[')
    pos = depth = spaces = 0
    start = None
    while match := token.search(text, pos):
        pos = match.end()
        char = text[match.start()]
        if char == '"':
            string, pos = decoder.raw_decode(text, match.start())
            if start is not None and not string.isascii():
                string.encode("utf-8")  # Reject unpaired surrogate escapes.
            if depth == 1 and string == "records" and (opening := array.match(text, pos)):
                start = pos = opening.end()
                depth += 1
        elif char in "[{":
            depth += 1
        elif char in "]}":
            depth -= 1
            if start is not None and depth == 1:
                # The array brackets and commas between rows are page overhead.
                return len(text[start:match.start()].encode()) - spaces - (count - 1)
        elif start is not None:
            spaces += pos - match.start()
    raise _OwnerGap("incomplete_page")


def _owner_bytes(value: Any) -> bytes:
    if not isinstance(value, list) or any(type(v) is not int for v in value):
        raise _OwnerGap("incomplete_page")
    return bytes(value)


def _owner_uint(value: Any, minimum: int = 0) -> bool:
    return type(value) is int and minimum <= value < 1 << 64


def _owner_key(key: str) -> bytes:
    if not isinstance(key, str) or key in (".", "..") or not 0 < len(key.encode()) <= 65536:
        raise ValueError("invalid owner key")
    return key.encode()


def _owner_source(key: str | None, posting: Mapping[str, Any] | None) -> dict[str, Any]:
    def encode(value):
        if not isinstance(value, (str, bytes)) or not 0 < len(_to_bytes(value)) <= 65536:
            raise ValueError("invalid graph locator")
        return base64.b64encode(_to_bytes(value)).decode("ascii")

    if key is not None and posting is None:
        return {"kind": "keys", "keys_b64": [encode(_owner_key(key))]}
    if key is not None or not isinstance(posting, Mapping) or set(posting) != {
        "index_id", "node_id", "direction", "relation"
    }:
        raise ValueError("expected one key or posting")
    index, direction = posting["index_id"], posting["direction"]
    if (not isinstance(index, str) or not 0 < len(index.encode()) <= 128 or "\0" in index
            or direction not in ("In", "Out", "Both")):
        raise ValueError("invalid posting scope")
    return {
        "kind": "postings", "index_id": index, "node_b64": encode(posting["node_id"]),
        "direction": direction, "relation_b64": encode(posting["relation"]),
    }


def _owner_fields(raw: bytes, pointers: list[str]) -> dict[str, Any]:
    root = _owner_decode(raw)
    fields = {}
    for pointer in pointers:
        value = root
        for part in pointer[1:].split("/"):
            name = part.replace("~1", "/").replace("~0", "~")
            if isinstance(value, dict) and name in value:
                value = value[name]
            elif (isinstance(value, list) and re.fullmatch(r"0|[1-9][0-9]*", name)
                  and int(name) < len(value)):
                value = value[int(name)]
            else:
                break
        else:
            fields[pointer] = value
    return fields


def _owner_error(err: MembusError, point: bool) -> str:
    if err.status in (401, 403) or err.code in ("namespace_scope", "unauthorized"):
        return "scope_restricted"
    if err.code in ("response_too_large", "size_budget_too_small") or err.status == 413:
        return "byte_limit"
    if err.status == 410:
        return "cut_expired"
    if err.status in (409, 412):
        return "stale_head" if point else "cut_mismatch"
    if point and is_key_miss(err):
        return "missing_source"
    if err.code in ("index_unavailable", "index_not_found"):
        return "index_unavailable"
    if err.status in (404, 405, 501):
        return "unsupported_adapter"
    if err.status == 400:
        return "invalid_request"
    return "incomplete_page"


class _OwnerRead:
    """Single-use selection and corroboration. Never retry a failed cut."""

    def __init__(self, client: MembusClient, namespace: str, compact: bool) -> None:
        self.compact = compact
        self.client = client
        self.namespace = namespace
        self.reads = self.pages = 0
        self.response_bytes = 0
        self.wire_limit = min(client._max_response_bytes or (2 << 20), 2 << 20)

    def result(self, gap: str | None, records: list | None = None, **evidence: Any) -> dict[str, Any]:
        return dict(gap=gap, reads=self.reads, pages=self.pages,
                    response_bytes=self.response_bytes, records=records or [], **evidence)

    def _check_scope(self) -> None:
        if self.client._owner_partition() is not self.partition:
            raise _OwnerGap("scope_restricted")

    def _fetch(self, path: str, payload: dict | None = None, *, point: bool = False) -> tuple[dict, bytes]:
        self._check_scope()
        if self.reads == self.max_reads:
            raise _OwnerGap("read_limit")
        remaining = self.max_bytes - self.response_bytes
        if remaining <= 0:
            raise _OwnerGap("byte_limit")
        self.reads += 1
        if payload is not None:
            self.pages += 1
        try:
            status, raw, headers = self.client._request_full(
                "GET" if payload is None else "POST", path,
                body=None if payload is None else _owner_json(payload),
                content_type=None if payload is None else "application/json",
                max_response_bytes=min(remaining, self.wire_limit),
            )
        except MembusError as err:
            # The transport can stop partway through a bounded error body.
            self.response_bytes = None
            raise _OwnerGap(_owner_error(err, point)) from None
        self.response_bytes += len(raw)
        self._check_scope()
        if status != 200 or int(headers.get("content-length", len(raw))) != len(raw):
            raise _OwnerGap("incomplete_page")
        data = _owner_decode(raw)
        if not isinstance(data, dict):
            raise _OwnerGap("incomplete_page")
        if data.get("namespace", self.namespace) != self.namespace:
            raise _OwnerGap("scope_restricted")
        if data.get("denied_frontier") or data.get("redacted_views") or data.get("redacted"):
            raise _OwnerGap("scope_restricted")
        if data.get("truncated") or data.get("incomplete_directions"):
            raise _OwnerGap("incomplete_page")
        return data, raw

    def _cut(self, wire: Any) -> _OwnerCut:
        if (not isinstance(wire, dict) or set(wire) != {"storage_epoch", "rocksdb_seq", "snapshot_seq"}
                or not all(_owner_uint(x) for x in wire.values())):
            raise _OwnerGap("unverified_cut")
        return _OwnerCut(**wire, namespace=self.namespace, _partition=self.partition)

    def _cursor(self, page: dict, cut: _OwnerCut, previous: bytes) -> bytes:
        token = page["continuation"]
        if page["complete"] is True and token is None:
            return b""
        if page["complete"] is not False or not isinstance(token, str) or not page["records"]:
            raise _OwnerGap("incomplete_page")
        # The resident encodes a scoped, exclusive posting position. Check
        # progress on the position, so re-encoding a cursor cannot hide a loop.
        cursor = _owner_decode(base64.b64decode(token, validate=True))
        if not isinstance(cursor, dict) or cursor["scope_sha256"] != page["scope_sha256"]:
            raise _OwnerGap("incomplete_page")
        if self._cut(cursor["cut"]) != cut:
            raise _OwnerGap("cut_mismatch")
        after = _owner_bytes(cursor["after"])
        if after <= previous:
            raise _OwnerGap("incomplete_page")
        return after

    @staticmethod
    def _base64_bytes(value: Any) -> bytes:
        if not isinstance(value, str):
            raise _OwnerGap("incomplete_page")
        raw = base64.b64decode(value, validate=True)
        # Strict decoding alone can accept nonzero unused bits or extra padding.
        if base64.b64encode(raw).decode("ascii") != value:
            raise _OwnerGap("incomplete_page")
        return raw

    def _point(self, key: str, version: int, digest: str, fields: list[str]) -> dict:
        path = f"/v2/kv/{_quote_segment(self.namespace)}/{_quote_segment(key)}?version={version}"
        if self.compact:
            path += "&projection=records-base64%2F1"
        row, _ = self._fetch(path, point=True)
        if self.compact:
            marker = row.get("projection", "")
            if "projection" in row and (not isinstance(marker, str) or not marker.strip()):
                raise _OwnerGap("incomplete_page")
            if marker != "records-base64/1":
                raise _OwnerGap("unsupported_adapter")
            if set(row) != {"projection", "key", "value", "meta"}:
                raise _OwnerGap("incomplete_page")
            decode = self._base64_bytes
        else:
            if "projection" in row:
                raise _OwnerGap("incomplete_page")
            decode = _owner_bytes
        if decode(row["key"]) != key.encode():
            raise _OwnerGap("scope_restricted")
        actual = row["meta"]["version"]
        if not _owner_uint(actual, 1):
            raise _OwnerGap("incomplete_page")
        if actual != version:
            raise _OwnerGap("stale_head")
        for name, bits in (("flags", 8), ("ts_ms", 64), ("crc32", 32)):
            value = row["meta"][name]
            if not _owner_uint(value) or value >= 1 << bits:
                raise _OwnerGap("incomplete_page")
        raw = decode(row["value"])
        if hashlib.sha256(raw).hexdigest() != digest:
            raise _OwnerGap("digest_mismatch")
        return dict(key=key, version=version, value_sha256=digest, value=raw,
                    fields=_owner_fields(raw, fields))

    def _verify(self, proof: dict, requested: str | None, fields: list[str]) -> dict:
        raw_key = base64.b64decode(proof["key_b64"], validate=True)
        key = raw_key.decode("utf-8")
        if base64.b64encode(_owner_key(key)).decode("ascii") != proof["key_b64"]:
            raise _OwnerGap("incomplete_page")
        if requested is not None and key != requested:
            raise _OwnerGap("scope_restricted")
        if proof.get("redacted") or proof.get("namespace", self.namespace) != self.namespace:
            raise _OwnerGap("scope_restricted")
        version, digest = proof["version"], proof["value_sha256"]
        if version is None and digest is None and proof["fields"] == {}:
            raise _OwnerGap("missing_source")
        if not _owner_uint(version, 1) or not re.fullmatch("[0-9a-f]{64}", digest):
            raise _OwnerGap("incomplete_page")
        pin = self.expected.get(key, {})
        if pin.get("version", version) != version:
            raise _OwnerGap("stale_head")
        if pin.get("value_sha256", digest) != digest:
            raise _OwnerGap("digest_mismatch")
        # A posting page can repeat a previously verified owner. Keep each
        # occurrence but never accept a second edition at the same cut.
        if key not in self.owners:
            self.owners[key] = self._point(key, version, digest, fields)
        owner = self.owners[key]
        if owner["version"] != version or owner["value_sha256"] != digest:
            raise _OwnerGap("cut_mismatch")
        # JSON equality must distinguish true from 1 and absence from null.
        if json.dumps(owner["fields"], sort_keys=True) != json.dumps(proof["fields"], sort_keys=True):
            raise _OwnerGap("digest_mismatch")
        return owner

    def read(self, key, posting, fields, cut, expected, limit, stored, proof_bytes,
             max_reads, max_pages, max_bytes) -> dict[str, Any]:
        if type(self.compact) is not bool:
            raise _OwnerGap("invalid_request")
        ns = self.namespace
        if not isinstance(ns, str) or not 0 < len(ns.encode()) <= 256 or "\0" in ns or ns in (".", ".."):
            raise _OwnerGap("invalid_request")
        try:
            self.client._check_namespace(ns)
        except MembusError:
            raise _OwnerGap("scope_restricted") from None
        self.partition = self.client._owner_partition()
        if cut == "fresh":
            required = None
        elif isinstance(cut, _OwnerCut):
            if cut.namespace != ns or cut._partition is not self.partition:
                raise _OwnerGap("scope_restricted")
            required = self._cut(cut.wire())
        else:
            raise _OwnerGap("unsupported_policy" if isinstance(cut, str) else "unverified_cut")

        for size in (max_reads, max_pages, max_bytes, limit, stored, proof_bytes):
            if not _owner_uint(size, 1):
                raise _OwnerGap("invalid_request")
        self.max_reads, self.max_bytes = max_reads, max_bytes
        if isinstance(fields, (str, bytes)) or not isinstance(fields, Sequence) or not 1 <= len(fields) <= 16:
            raise _OwnerGap("invalid_request")
        fields = list(fields)
        if len(set(fields)) != len(fields) or any(
            not isinstance(f, str) or not f.startswith("/") or len(f.encode()) > 256
            or re.search(r"~(?![01])", f) for f in fields
        ):
            raise _OwnerGap("invalid_request")
        source = _owner_source(key, posting)
        projection = {"fields": fields, "filter": None}
        scope = hashlib.sha256(_owner_json([ns, source, projection])).hexdigest()
        self.expected = self._pins(key, expected)
        payload = self._selection(source, projection, limit, stored, proof_bytes)
        return self._collect(payload, scope, required, key, max_pages)

    @staticmethod
    def _pins(key, expected) -> dict[str, dict]:
        pins = {}
        if expected is not None:
            if not isinstance(expected, Mapping):
                raise _OwnerGap("invalid_request")
            for name, pin in expected.items():
                _owner_key(name)
                if (key is not None and name != key or not isinstance(pin, Mapping) or not pin
                        or set(pin) - {"version", "value_sha256"}
                        or not _owner_uint(pin.get("version", 1), 1)
                        or "value_sha256" in pin and not re.fullmatch("[0-9a-f]{64}", pin["value_sha256"])):
                    raise _OwnerGap("invalid_request")
                pins[name] = dict(pin)
        return pins

    def _selection(self, source, projection, limit, stored, proof_bytes) -> dict:
        cap, _ = self._fetch("/v2/graph/capabilities")
        if (cap.get("capability") != "graph-plan/1" or cap.get("projection") != "json-pointers/1"
                or not isinstance(cap.get("sources"), list) or source["kind"] not in cap["sources"]
                or any(not _owner_uint(cap.get(k), 1) for k in
                       ("max_heads", "max_fields", "max_stored_bytes", "max_proof_bytes"))
                or len(projection["fields"]) > cap["max_fields"]):
            raise _OwnerGap("unsupported_adapter")
        return dict(
            capability="graph-plan/1", namespace=self.namespace, source=source, projection=projection,
            limit=min(limit, cap["max_heads"], 64),
            max_stored_bytes=min(stored, cap["max_stored_bytes"], 4 << 20),
            max_proof_bytes=min(proof_bytes, cap["max_proof_bytes"], 1 << 20),
        )

    def _collect(self, payload, scope, required, key, max_pages) -> dict:
        fields = payload["projection"]["fields"]
        self.owners: dict[str, dict] = {}
        records = []
        after = b""
        while True:
            if required is not None:
                payload["cut"] = required.wire()
            page, raw = self._fetch("/v2/graph/select", payload)
            if (page.get("capability") != "graph-plan/1" or page.get("projection") != "json-pointers/1"
                    or page.get("fields") != fields):
                raise _OwnerGap("unsupported_adapter")
            if (page.get("scope_sha256") != scope
                    or page.get("source", payload["source"]) != payload["source"]):
                raise _OwnerGap("scope_restricted")
            current = self._cut(page.get("cut"))
            if required is not None and required != current:
                raise _OwnerGap("cut_mismatch")
            required = current
            rows = page["records"]
            if not isinstance(rows, list) or len(rows) > payload["limit"]:
                raise _OwnerGap("incomplete_page")
            if after and not rows:
                raise _OwnerGap("incomplete_page")
            after = self._cursor(page, current, after)
            if key is not None and (after or len(rows) != 1):
                raise _OwnerGap("incomplete_page")
            if after and self.pages == max_pages:
                raise _OwnerGap("page_limit")
            if _owner_proof_bytes(raw, len(rows)) > payload["max_proof_bytes"]:
                raise _OwnerGap("byte_limit")
            stored = 0
            seen = set()
            for proof in rows:
                if not isinstance(proof, dict) or proof["key_b64"] in seen:
                    raise _OwnerGap("incomplete_page")
                seen.add(proof["key_b64"])
                owner = self._verify(proof, key, fields)
                # Posting bytes are accounted for by the resident. Check the
                # independently measurable part of the same limit here.
                stored += len(owner["key"].encode()) + len(owner["value"])
                if stored > payload["max_stored_bytes"]:
                    raise _OwnerGap("byte_limit")
                records.append(owner)
            if not after:
                break
            payload["continuation"] = page["continuation"]

        if self.expected.keys() - self.owners.keys():
            raise _OwnerGap("missing_role")
        if not records:
            # An empty posting scan alone cannot establish index coverage.
            raise _OwnerGap("index_unavailable")
        self._check_scope()
        return self.result(None, records, namespace=self.namespace, scope_sha256=scope, cut=required)
