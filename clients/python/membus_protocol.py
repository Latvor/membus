"""Shared dataclasses, JSON/URL codecs, and SSE framing helpers for Membus v2 Python client."""

from __future__ import annotations

import base64
import json
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Callable, Generic, Iterable, Iterator, Literal, Mapping, Sequence, TypeVar


RETRY_AFTER_MS_HEADER = "x-membus-retry-after-ms"


class MembusError(RuntimeError):
    """Structured error returned by a Membus v2 HTTP endpoint or transport.

    ``headers`` holds the response headers with lower-case names (empty when the
    error did not come from an HTTP response) and ``detail`` the body's
    ``detail`` value, if any. ``retry_after_ms`` and ``retry_after_s`` carry the
    server's retry hint, or ``None``; see :func:`retry_after_hint_ms`.
    """

    def __init__(
        self,
        status: int,
        code: str,
        message: str,
        *,
        headers: Mapping[str, str] | Iterable[tuple[str, str]] | None = None,
        detail: Any = None,
    ) -> None:
        super().__init__(f"[{status} {code}] {message}")
        self.status = status
        self.code = code
        self.message = message
        self.headers: dict[str, str] = _lower_headers(headers)
        self.detail: Any = detail
        self.retry_after_ms: int | None = retry_after_hint_ms(self.headers, detail)
        self.retry_after_s: float | None = (
            None if self.retry_after_ms is None else self.retry_after_ms / 1000
        )


class MembusConflictError(MembusError):
    """The resident refused a write or lease precondition."""


class MembusUnavailableError(MembusError):
    """The endpoint could not serve or acknowledge the request."""


class MembusSnapshotExpiredError(MembusError):
    """A pinned scan snapshot is no longer retained; restart the scan from its first page."""


@dataclass(frozen=True)
class RecordMeta:
    version: int
    flags: int
    ts_ms: int
    crc32: int


@dataclass(frozen=True)
class StoredRecord:
    key: bytes
    value: bytes
    meta: RecordMeta

    @property
    def key_text(self) -> str:
        return self.key.decode("utf-8")

    @property
    def value_text(self) -> str:
        return self.value.decode("utf-8")


_ScanRow = TypeVar("_ScanRow")


@dataclass(frozen=True)
class PrefixScanPage(Generic[_ScanRow]):
    """One keyset page and the resident's sequence for this page's snapshot.

    snapshot_pin is set while a pinned scan has pages left. Pass it with snapshot_seq to read
    the next page from the same retained snapshot.
    """

    records: tuple[_ScanRow, ...]
    next_cursor: bytes | None
    truncated: bool
    snapshot_seq: int
    snapshot_pin: int | None = None

    @classmethod
    def from_json(
        cls, data: Mapping[str, Any], *, prefix: bytes, after: bytes | None, limit: int,
        compact: bool = False,
    ) -> PrefixScanPage[StoredRecord]:
        projection = "records-base64/1" if compact else None
        return _decode_prefix_page(data, prefix, after, limit, projection, _prefix_record)

    @classmethod
    def keys_from_json(
        cls, data: Mapping[str, Any], *, prefix: bytes, after: bytes | None, limit: int,
    ) -> PrefixScanPage[bytes]:
        return _decode_prefix_page(data, prefix, after, limit, "keys-base64/1", _prefix_key)


def _prefix_bytes(value: Any, compact: bool) -> bytes:
    if compact and isinstance(value, str):
        return base64.b64decode(value, validate=True)
    if not compact and isinstance(value, list):
        return bytes(value)
    raise ValueError


def _prefix_key(key: bytes, _row: Mapping[str, Any], _compact: bool) -> bytes:
    return key


def _prefix_record(key: bytes, row: Mapping[str, Any], compact: bool) -> StoredRecord:
    fields = [row["meta"][name] for name in ("version", "flags", "ts_ms", "crc32")]
    if any(type(field) is not int or field < 0 for field in fields):
        raise ValueError
    return StoredRecord(key, _prefix_bytes(row["value"], compact), RecordMeta(*fields))


def _decode_prefix_page(
    data: Mapping[str, Any], prefix: bytes, after: bytes | None, limit: int,
    projection: str | None, decode: Callable[[bytes, Mapping[str, Any], bool], _ScanRow],
) -> PrefixScanPage[_ScanRow]:
    try:
        if data.get("projection") != projection:
            raise ValueError
        wire_records = data["records"]
        if not isinstance(wire_records, list) or len(wire_records) > limit:
            raise ValueError
        records = []
        previous = after
        compact = projection is not None
        for item in wire_records:
            key = _prefix_bytes(item["key"], compact)
            if not key.startswith(prefix) or (previous is not None and key <= previous):
                raise ValueError
            records.append(decode(key, item, compact))
            previous = key
        cursor, truncated, seq = data["next_cursor"], data["truncated"], data["snapshot_seq"]
        pin = data.get("snapshot_pin")
        if type(truncated) is not bool or type(seq) is not int or seq < 0:
            raise ValueError
        if pin is not None and (type(pin) is not int or pin < 1 or not truncated):
            raise ValueError
        if truncated:
            if not records or _prefix_bytes(cursor, compact) != previous:
                raise ValueError
        elif cursor is not None:
            raise ValueError
    except (AttributeError, KeyError, TypeError, ValueError):
        raise MembusError(500, "protocol", "invalid prefix scan page or continuation") from None
    return PrefixScanPage(tuple(records), previous if truncated else None, truncated, seq, pin)


@dataclass(frozen=True)
class CommitResult:
    """Authoritative storage commit with optional search projection metadata."""

    seq: int
    epoch: int
    versions: tuple[int, ...]
    search_sync: str | None = None
    search_committed_seq: int | None = None
    idempotent_replay: bool | None = None

    @classmethod
    def from_json(
        cls, data: Mapping[str, Any], *, expected_versions: int | None = None
    ) -> CommitResult:
        try:
            seq, epoch, versions = data["seq"], data["epoch"], data["versions"]
            watermark = data.get("search_committed_seq")
            search_sync = data.get("search_sync")
            replay = data.get("idempotent_replay")
        except (KeyError, TypeError, AttributeError):
            raise MembusError(500, "protocol", "invalid commit receipt") from None
        if (
            type(seq) is not int or seq < 1
            or type(epoch) is not int or epoch < 1
            or not isinstance(versions, (list, tuple))
            or (expected_versions is not None and len(versions) != expected_versions)
            or any(type(v) is not int or not 1 <= v <= seq for v in versions)
            or (watermark is not None and (type(watermark) is not int or watermark < 0))
            or (search_sync is not None and not isinstance(search_sync, str))
            or (replay is not None and type(replay) is not bool)
        ):
            raise MembusError(500, "protocol", "invalid commit receipt")
        return cls(
            seq=seq,
            epoch=epoch,
            versions=tuple(versions),
            search_sync=search_sync,
            search_committed_seq=watermark,
            idempotent_replay=replay,
        )


@dataclass(frozen=True)
class SearchDocument:
    """Search projection for the same namespace and UTF-8 key as a KV write."""

    kind: str
    title: str
    body: str = ""
    tags: Sequence[str] = ()
    visibility: Literal["Public", "MetadataOnly", "Sealed"] = "Public"

    def to_wire(self, namespace: str, key: str) -> dict[str, Any]:
        if self.visibility == "Sealed":
            return {"Delete": {"namespace": namespace, "doc_id": key}}
        if self.visibility not in ("Public", "MetadataOnly"):
            raise ValueError("unknown search visibility")
        return {"Index": {
            "namespace": namespace,
            "doc_id": key,
            "kind": self.kind,
            "title": self.title,
            "body": self.body if self.visibility == "Public" else "",
            "tags": list(self.tags),
            "visibility": self.visibility,
        }}


@dataclass(frozen=True)
class LeaseGrant:
    namespace: str
    resource: str
    holder: str
    generation: int
    token: str = field(repr=False)
    expires_at_ms: int

    def to_payload(self) -> dict[str, Any]:
        """Encode the v2 lease identity and fencing credential."""
        return {
            "namespace": self.namespace,
            "resource": self.resource,
            "holder": self.holder,
            "generation": self.generation,
            "token": self.token,
        }


@dataclass(frozen=True)
class LeaseInfo:
    """Public inspection view of an active lease (deliberately omits `token`)."""

    namespace: str
    resource: str
    holder: str
    generation: int
    expires_at_ms: int


@dataclass(frozen=True)
class SignalEvent:
    seq: int
    epoch: int
    namespace: str
    key: bytes
    version: int
    kind: str
    value_hint: bytes | None


@dataclass(frozen=True)
class SseMessage:
    event: str
    data: dict[str, Any]
    event_id: str | None = None


def _to_bytes(val: bytes | str) -> bytes:
    if isinstance(val, bytes):
        return val
    return val.encode("utf-8")


def _to_byte_list(val: bytes | str) -> list[int]:
    return list(_to_bytes(val))


def _from_byte_list(raw: Sequence[int]) -> bytes:
    return bytes(raw)


def _encode_expected(expected: str | int | Mapping[str, Any]) -> Any:
    if isinstance(expected, int):
        return {"Version": expected}
    return expected


def _quote_segment(seg: str) -> str:
    """Percent-encode a single path segment strictly (`safe=""`) to prevent injection/normalization."""
    return urllib.parse.quote(seg, safe="")


def _lower_headers(headers: Mapping[str, str] | Iterable[tuple[str, str]] | None) -> dict[str, str]:
    """Lower-case header names; repeated headers are joined with ``", "``."""
    if headers is None:
        return {}
    items = headers.items() if hasattr(headers, "items") else headers
    lowered: dict[str, str] = {}
    for name, value in items:
        key = str(name).lower()
        lowered[key] = f"{lowered[key]}, {value}" if key in lowered else str(value)
    return lowered


def _header_int(value: str | None) -> int | None:
    """A non-negative decimal integer header value, else ``None``."""
    if value is None:
        return None
    text = value.strip()
    return int(text) if text.isascii() and text.isdigit() else None


def _json_int(value: Any) -> int | None:
    """A non-negative JSON integer, else ``None`` (booleans, floats and strings are not)."""
    if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
        return value
    return None


def retry_after_hint_ms(headers: Mapping[str, str], detail: Any) -> int | None:
    """The server's retry hint in milliseconds, or ``None``.

    Sources in order of precedence, the first valid one winning:
    ``X-Membus-Retry-After-Ms``, the body's ``detail.retry_after_ms``, then
    ``Retry-After`` in delta-seconds. Negative, non-finite or non-integer
    values and the HTTP-date form of ``Retry-After`` are not hints.
    ``headers`` must have lower-case names.
    """
    hint = _header_int(headers.get(RETRY_AFTER_MS_HEADER))
    if hint is not None:
        return hint
    if isinstance(detail, Mapping):
        hint = _json_int(detail.get("retry_after_ms"))
        if hint is not None:
            return hint
    seconds = _header_int(headers.get("retry-after"))
    return None if seconds is None else seconds * 1000


def _parse_http_error(
    status: int,
    raw: bytes,
    default_code: str = "http_error",
    *,
    headers: Mapping[str, str] | Iterable[tuple[str, str]] | None = None,
) -> MembusError:
    if 300 <= status < 400:
        return MembusError(status, "redirect", "Membus endpoint redirect refused", headers=headers)
    message = raw.decode("utf-8", errors="replace")
    code = default_code
    detail: Any = None
    try:
        parsed = json.loads(message)
        if isinstance(parsed, dict):
            code = str(parsed.get("error", code))
            message = str(parsed.get("message", message))
            detail = parsed.get("detail")
    except (ValueError, RecursionError):
        pass
    extra = {"headers": headers, "detail": detail}
    if status in (429, 502, 503, 504) or code == "role_fenced":
        return MembusUnavailableError(status, code, message, **extra)
    if status in (409, 412):
        return MembusConflictError(status, code, message, **extra)
    if status == 410 and code == "cut_expired":
        return MembusSnapshotExpiredError(status, code, message, **extra)
    return MembusError(status, code, message, **extra)


def is_key_miss(err: MembusError) -> bool:
    """Return True iff *err* is a resident 404 ``not_found`` resource miss (not an empty-body route miss)."""
    return err.status == 404 and err.code == "not_found"


def is_head_key_miss(err: MembusError) -> bool:
    """Return True iff a HEAD 404 came from a matched resource route (JSON content-type, body stripped by HTTP HEAD)."""
    if is_key_miss(err):
        return True
    if err.status != 404:
        return False
    content_type = err.headers.get("content-type", "")
    return content_type.split(";", 1)[0].strip().lower() == "application/json"


def _strip_sse_field_value(line: str, prefix: str) -> str:
    """Strip field prefix and at most ONE leading U+0020 space per the WHATWG SSE spec."""
    rest = line[len(prefix) :]
    if rest.startswith(" "):
        return rest[1:]
    return rest


def parse_sse_lines(stream: Any) -> Iterator[SseMessage]:
    event_name = "message"
    event_id: str | None = None
    data_lines: list[str] = []

    while True:
        line_bytes = stream.readline()
        if not line_bytes:
            break
        line = line_bytes.decode("utf-8").rstrip("\r\n")
        if line == "":
            if data_lines:
                raw_data = "\n".join(data_lines)
                try:
                    data_obj = json.loads(raw_data)
                    if not isinstance(data_obj, dict):
                        data_obj = {"value": data_obj}
                except json.JSONDecodeError:
                    data_obj = {"raw": raw_data}
                yield SseMessage(
                    event=event_name,
                    data=data_obj,
                    event_id=event_id,
                )
            event_name = "message"
            event_id = None
            data_lines = []
        elif line.startswith(":"):
            continue
        elif line.startswith("event:"):
            event_name = _strip_sse_field_value(line, "event:")
        elif line.startswith("id:"):
            event_id = _strip_sse_field_value(line, "id:")
        elif line.startswith("data:"):
            data_lines.append(_strip_sse_field_value(line, "data:"))


def parse_signal_event(data: Mapping[str, Any]) -> SignalEvent:
    hint_raw = data.get("value_hint")
    return SignalEvent(
        seq=int(data["seq"]),
        epoch=int(data["epoch"]),
        namespace=str(data["namespace"]),
        key=_from_byte_list(data["key"]),
        version=int(data["version"]),
        kind=str(data["kind"]),
        value_hint=_from_byte_list(hint_raw) if hint_raw is not None else None,
    )
