"""Pure-stdlib Python 3.11+ client for the Membus v2 HTTP/REST + SSE surface.

Zero third-party dependencies: built strictly on `urllib`, `http.client`,
`json`, `base64`, and `dataclasses`.
"""

from __future__ import annotations

import base64
import http.client
import importlib.util
import json
import pathlib
import sys
import urllib.error
import urllib.parse
import urllib.request
from types import ModuleType
from typing import Any, Iterator, Mapping, Sequence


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
_quote_segment = _proto._quote_segment
_strip_sse_field_value = _proto._strip_sse_field_value
_to_byte_list = _proto._to_byte_list
_to_bytes = _proto._to_bytes

__all__ = [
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
    ) -> None:
        self._validate_budget(max_response_bytes)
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
        budget = self._max_response_bytes
        if max_response_bytes is not None:
            budget = max_response_bytes if budget is None else min(budget, max_response_bytes)
        url = f"{self.base_url}{path}"
        extra: dict[str, str] = dict(extra_headers) if extra_headers else {}
        if content_type is not None:
            extra["Content-Type"] = content_type
        req = urllib.request.Request(
            url,
            data=body,
            headers=self._headers(extra),
            method=method,
        )
        try:
            try:
                response = self._opener.open(req, timeout=self.timeout)
            except urllib.error.HTTPError as err:
                with err:
                    error_budget = 65_536 if budget is None else min(budget, 65_536)
                    raw = b"" if 300 <= err.code < 400 else err.read(error_budget)
                    raise _parse_http_error(err.code, raw) from None
            with response:
                raw = response.read() if budget is None else response.read(budget + 1)
                if budget is not None and len(raw) > budget:
                    raise MembusError(
                        response.status, "response_too_large", "Membus response exceeds the byte budget"
                    )
                return response.status, raw
        except (urllib.error.URLError, http.client.HTTPException, OSError) as err:
            raise MembusUnavailableError(0, "transport", type(err).__name__) from None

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
        _status, raw = self._request_raw(
            method,
            path,
            body=body,
            content_type=content_type,
            extra_headers=extra_headers,
            max_response_bytes=max_response_bytes,
        )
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
            if err.status == 404:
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
        for name, value in (("snapshot_seq", snapshot_seq), ("snapshot_pin", snapshot_pin)):
            if value is not None and (type(value) is not int or value < 0):
                raise ValueError(f"{name} must be a non-negative integer")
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
        if pinning and page.truncated and page.snapshot_pin is None:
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
        ack: str = "Fast",
        idempotency_key: str | None = None,
        role_epoch: int | None = None,
    ) -> CommitResult:
        """Atomically apply guarded mutations, with optional graph pins and aliases per owner."""
        for guard in guards:
            self._check_namespace(guard["namespace"])
        for grant in lease_guards:
            self._check_namespace(grant.namespace)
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
        }

    def query_neighbors(
        self,
        namespace: str,
        index_id: str,
        node_id: str,
        *,
        direction: str = "Out",
        rel_filter: str | None = None,
        limit: int = 256,
    ) -> dict[str, Any]:
        self._check_namespace(namespace)
        req: dict[str, Any] = {
            "namespace": namespace,
            "index_id": index_id,
            "node_id_utf8": node_id,
            "direction": direction,
            "limit": limit,
        }
        if rel_filter is not None:
            req["rel_filter_utf8"] = rel_filter
        res = self._request_json("POST", "/v2/index/graph/neighbors", req)
        return {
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
            "truncated": bool(res["truncated"]),
            "snapshot_seq": int(res["snapshot_seq"]),
        }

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
        _status, raw = self._request_raw(
            "PUT",
            f"/v2/blobs/{ns_enc}?{qs}",
            body=data,
            content_type="application/octet-stream",
        )
        try:
            return str(json.loads(raw.decode("utf-8"))["sha256_hex"])
        except (UnicodeDecodeError, json.JSONDecodeError, KeyError) as err:
            raise MembusError(500, "protocol", f"invalid blob response: {err}") from None

    def get_cas_blob(self, namespace: str, sha256_hex: str) -> bytes | None:
        ns_enc = self._namespace_segment(namespace)
        sha_enc = _quote_segment(sha256_hex)
        try:
            _status, raw = self._request_raw("GET", f"/v2/blobs/{ns_enc}/{sha_enc}")
            return raw
        except MembusError as err:
            if err.status == 404:
                return None
            raise

    def has_cas_blob(self, namespace: str, sha256_hex: str) -> bool:
        ns_enc = self._namespace_segment(namespace)
        sha_enc = _quote_segment(sha256_hex)
        try:
            status, _raw = self._request_raw("HEAD", f"/v2/blobs/{ns_enc}/{sha_enc}")
            return status == 200
        except MembusError as err:
            if err.status == 404:
                return False
            raise
