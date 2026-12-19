# membus-client

Pure-stdlib Python 3.11+ client package for the Membus v2 HTTP/REST and SSE API.

## Installation and Pinning

Pin by full 40-hex commit SHA from the repository subdirectory:

```text
membus-client @ git+https://github.com/Latvor/membus.git@<40-hex-commit>#subdirectory=clients/python
```

The 40-hex commit SHA is the authoritative version pin; the PEP 440 package `version` field is informational.

In-tree root-relative imports from a repository checkout remain supported:

```python
from clients.python.membus_v2_client import MembusClient
```

## Bounded reads for sessions and scripts

Wrap a client on the default per-request transport with `with_handoff_retry`.
Leave `keep_alive` at its default of `False`.

For a pinned install as shown above, import both modules at the top level:

```python
from membus_handoff_retry import HandoffRetryPolicy, with_handoff_retry
from membus_v2_client import MembusClient
```

From the root of a repository checkout, use these imports instead:

```python
from clients.python.membus_handoff_retry import HandoffRetryPolicy, with_handoff_retry
from clients.python.membus_v2_client import MembusClient
```

Use the same import route for both modules. The wrapper recognizes transport
errors from the client module it imported. A client transport error from the
other route is raised immediately without a retry.

```python
client = MembusClient("http://127.0.0.1:18421", timeout=4.0)
reader = with_handoff_retry(
    client, HandoffRetryPolicy(deadline_s=6.0, max_attempts=3)
)
record = reader.get("example", "items/one", deadline_s=2.0)

records = reader.scan_prefix("example", b"items/", limit=20)
if records.next_cursor is not None:
    records = reader.scan_prefix(
        "example", b"items/", after=records.next_cursor, limit=20
    )

keys = reader.scan_prefix_keys("example", b"items/", limit=20)
if keys.next_cursor is not None:
    keys = reader.scan_prefix_keys(
        "example", b"items/", after=keys.next_cursor, limit=20
    )
```

Those scan calls are unpinned. When every page must come from one pinned
snapshot, use `reader.iter_prefix_pages("example", b"items/", limit=20)`.

The default client `timeout=15.0` seconds applies to each blocking socket
operation. Each wrapped operation defaults to `deadline_s=10.0` seconds and
`max_attempts=8`. Set `timeout=` on the client, pass a `HandoffRetryPolicy`
to the wrapper, or override the deadline with `deadline_s=` on a read call.
For each attempt, the wrapper takes the greater of the remaining deadline
and `min_attempt_timeout_s` (default `0.05` seconds), then caps that value at
the client timeout. The floor can exceed the remaining time. A client timeout
of `None` passes through unchanged and provides no per-attempt socket bound.
These settings bound socket waits and retries. A reply that keeps arriving
in small chunks can take longer in wall-clock time.

By default, reads retry transport failures, HTTP 502, 503 and 504 (including
router replies such as `busy`, `primary_upstream_error`,
`cutover_hold_saturated` and `cutover_hold_expired`), and any 4xx or 5xx
reply whose parsed error code is `role_fenced`. To retry other HTTP 429 replies,
include 429 in the policy's `retry_statuses`.

Other failures are raised immediately without invoking `on_retry`. These
include 3xx redirects, which the client refuses before reading the body,
HTTP 400, 401, 403, other 404, 409 and 412 errors, HTTP 410 `cut_expired`,
`response_too_large`, namespace scope refusals and protocol errors.
A key miss from `get` returns `None`.

Pass `on_retry=` to `with_handoff_retry` to observe a `RetryEvent` before
each retry delay. It carries the failed attempt's number, error and delay.
When `max_attempts` sends are used or the next delay would reach the
deadline, the wrapper raises `HandoffRetryExhaustedError`. This
`MembusUnavailableError` carries `operation`, `attempts` and `last_error`.
The final failure is available there and does not trigger `on_retry`.
Reads never report an unknown outcome. These diagnostics let a caller
distinguish Membus retries and failures from other waits, such as waiting
for a child process.

## Supported Modules and Public Names

Distributed top-level modules (`py-modules`):

- `membus_v2_client`
- `membus_protocol`
- `membus_control`
- `membus_handoff_retry`

Supported public names in `membus_v2_client`:

- `CAS_READ_SOURCE_HEADER`
- `CasBlobInventoryPage`
- `CasBlobRead`
- `CommitResult`
- `LeaseGrant`
- `LeaseInfo`
- `MembusClient`
- `MembusConflictError`
- `MembusError`
- `MembusSnapshotExpiredError`
- `MembusUnavailableError`
- `PrefixScanPage`
- `RecordMeta`
- `SearchDocument`
- `SignalEvent`
- `SseMessage`
- `StoredRecord`

Supported public names in `membus_handoff_retry`:

- `DEFAULT_RETRY_STATUSES`
- `RECEIPT_PENDING`
- `HandoffOutcomeUnknownError`
- `HandoffRetryClient`
- `HandoffRetryExhaustedError`
- `HandoffRetryPolicy`
- `RetryEvent`
- `new_idempotency_key`
- `with_handoff_retry`

## Unsupported Surface

- Any `_`-prefixed name (even where present in `membus_v2_client.__all__`)
- `handoff_proxy_reference` (design reference model; not distributed in the wheel)
- `test_*` modules (not distributed in the wheel)
