# membus-client

Pure-stdlib Python 3.11+ client package for the Membus v2 HTTP/REST and SSE API.

## Installation and Pinning

Pin by full 40-hex commit SHA from the repository subdirectory:

```text
membus-client @ git+https://github.com/Latvor/membus-public.git@<40-hex-commit>#subdirectory=clients/python
```

The 40-hex commit SHA is the authoritative version pin; the PEP 440 package `version` field is informational.

In-tree root-relative imports from a repository checkout remain supported:

```python
from clients.python.membus_v2_client import MembusClient
```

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
