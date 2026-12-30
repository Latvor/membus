# Membus v2

Membus v2 is a low-latency embedded and resident key/value, secondary-index,
graph-adjacency, full-text search, multi-node replication, and signal-streaming
engine built on multi-threaded RocksDB (`OptimisticTransactionDB`), embedded
`Tantivy`, embedded `Zenoh`, a sharded in-memory signal ring with durable
commit-log catch-up, and an Axum HTTP/2 + REST + WebSocket + SSE service plane
(with optional TLS/mTLS).

Single-node transactions and leases use local storage. Mesh peers replicate
with hybrid logical clocks and last-writer-wins conflict resolution.

## Prerequisites

- **Rust `1.89+`** (`cargo`, `rustc`)
- **C/C++ & Clang toolchain** (`clang`, `libclang`, `cmake`, `g++` or MSVC Build Tools)
  for RocksDB `bindgen-runtime` compilation
- **Python `3.11+`** (pure stdlib; zero third-party packages) if using the Python client

## Build / Install

```bash
cargo build --release --locked --bin membus
```

The compiled binary is written to `target/release/membus` (or `target/release/membus.exe` on Windows).
Verify CLI usage at any time with:

```bash
./target/release/membus --help
```

## Headless installation

The MIT-licensed image contains `membus`, `membus-ab-router` and `membus-cli`.
Build on the host that will run the resident. Use Docker Compose v2.20 or later
and Python 3.11+ for the invitation helper. Keep credentials outside the checkout.

```sh
docker build -f Containerfile -t membus:local .
python3 scripts/membus_invite.py bootstrap "$HOME/.membus-demo" demo
export MEMBUS_AUTH_FILE="$HOME/.membus-demo/auth.json"
export MEMBUS_PORT=8080
docker compose -f deploy/local/compose.yaml up -d --no-build --pull never --wait
```

Bootstrap creates a new directory and refuses to overwrite an existing one.
The resident reads `auth.json`. Deliver only `invite.json` through a secure channel.
It contains a reusable bearer grant for read and write access to the literal
namespace `demo`. Protect it like a password. To revoke it, replace the matching
server binding with a new one or remove it and restart the resident. For an
existing installation, keep the other bindings in its enforced configuration.
The host directory must be private and the mounted auth file readable by UID 10001.

### macOS client and invite

Install Apple's command line tools with `xcode-select --install` if needed.
Use a current stable Rust toolchain and Python 3.11+. From this source checkout,
build just the client without compiling RocksDB, search or mesh dependencies.

```sh
cargo install --locked --path . --no-default-features --features client --bin membus-cli
export PATH="$HOME/.cargo/bin:$PATH"
membus-cli --help
```

The CLI speaks HTTP. For a remote host, use an authenticated tunnel, for example
`ssh -N -L 127.0.0.1:8080:127.0.0.1:8080 user@host` in a separate terminal.
Choose the local port yourself. The invite cannot select a host. Keep the following
commands on the client, using the port and namespace supplied by the operator.

```sh
invite="$HOME/.membus-demo/invite.json"
chmod 600 "$invite"
guest() { python3 scripts/membus_invite.py use "$invite" 8080 "$@"; }
guest
guest health
echo '{"value_utf8":"hello","expected":"Absent","ack":"Flush"}' | guest put demo greeting
echo '{"point":{"namespace":"demo","key":"greeting"}}' | guest get
echo '{"namespace":"demo","index_id":"links","node_id_utf8":"A"}' | guest neighbors
```

The first command checks an authorized point read, including a valid missing key.
Health alone is public. The example creates `greeting` once and reads back
`aGVsbG8=` in the base64 projection. A second create conflicts. Check the
key before retrying an uncertain write. For a disposable test that also creates
a graph edge, checks rejected requests and exercises a restart, run
`sh scripts/smoke_headless.sh membus:local` with the CLI on PATH.

### Single-node restart

The [local stack](deploy/local/compose.yaml) publishes only the facade's loopback
data port. Its admin listener is private to the facade container. One resident
owns the Compose project's data volume. Keep the same Compose project, directory
and environment for upgrades. Preload the replacement image before pausing.

```sh
export MEMBUS_IMAGE=membus:next  # already built or pulled
sh deploy/local/restart.sh
```

The script pauses admission, drains dispatches, stops the old resident and
recreates only that service on the same volume. Resume requires active health,
the same node and storage epoch, and no sequence regression. A failed replacement
leaves the facade paused. Restore a compatible image and the original volume,
then run the following after identifying the cause.

```sh
docker compose -f deploy/local/compose.yaml up -d --no-deps --no-build --wait membus
docker compose -f deploy/local/compose.yaml exec -T facade curl -fsS -X POST http://127.0.0.1:8081/admin/resume
```

Set `MEMBUS_FACADE_IMAGE` separately at startup. Keep the facade running through
a resident restart. Its hold is in memory. New requests wait up to the caller's
deadline or `MEMBUS_HOLD_MS` (60000), subject to `MEMBUS_HOLD_OPS` (256) and
`MEMBUS_HOLD_BYTES` (16777216). Excess or expired requests fail. Existing
event streams must reconnect. Stop the stack with
`docker compose -f deploy/local/compose.yaml down` to keep the volume.

### Rolling upgrades on Kubernetes

Use [gitops/cluster](gitops/cluster) in a dedicated namespace on a cluster
with encrypted pod networking, enforced NetworkPolicy and a default storage
class. The mesh uses plaintext TCP inside that protected network. Restrict who
can create or label pods in the namespace. Only peers can enter port 7447.
Label client pods `membus-client=true` for HTTPS on port 8443. Provide Secrets
`membus-tls` (keys `tls.crt`, `tls.key` valid for the service) and
`membus-auth` (key `auth.json` with enforced grants).

Set the registry and immutable image digest, replica count and cluster prefix
in the Kustomization or a site overlay. Replace the example registry and tag
before applying. Set claim size and storage class before creating the StatefulSet.
Each ordinal has a stable node name and its own claim. The mesh uses eventual
last-writer-wins replication. Check replication convergence separately from
HTTP readiness, especially before directing writes to a returning node.

```sh
kubectl kustomize gitops/cluster
kubectl -n "$NAMESPACE" apply -k gitops/cluster
kubectl -n "$NAMESPACE" rollout status statefulset/membus
```

Change the image digest to roll from the highest ordinal down, one ready pod
at a time. For a canary, set `rollingUpdate.partition` to the highest ordinal
and lower it after checking data. Restore the previous compatible digest to
roll back. The cluster runs directly behind its Service and uses no slot swap.

## 2-Minute Verified Quickstart

1. **Start a local resident** (loopback binds require zero TLS/auth ceremony for local dev):

```bash
./target/release/membus serve \
  --data-dir ./membus-quickstart-data \
  --http-listen 127.0.0.1:7480 \
  --tcp 127.0.0.1:7420
```

2. **Verify health** via HTTP or the binary CLI:

```bash
curl -s http://127.0.0.1:7480/v2/health
./target/release/membus health --tcp 127.0.0.1:7420
```

3. **Write and read via the pure-stdlib Python client** (from the repository root):

```bash
PYTHONPATH=clients/python python3 -c '
from membus_v2_client import MembusClient
c = MembusClient("http://127.0.0.1:7480")
commit = c.put("demo", "hello", "world", ack="Flush")
rec = c.get("demo", "hello")
print("seq:", commit.seq, "value:", rec.value_text)
'
```

Press `Ctrl+C` (or send `SIGTERM` on Unix) to drain listeners, flush Tantivy search + RocksDB WAL,
and shut down cleanly. Non-loopback binds (`0.0.0.0`, LAN IPs) fail closed unless both
`--auth-config` and TLS (`--http-tls-cert`/`--http-tls-key` or `--tls-cert`/`--tls-key`) are
configured, or `--allow-insecure-non-loopback` is explicitly supplied.

## Unified Transport Boundary

- **Primary Client / Service Plane:** Axum HTTP/2 + HTTP/1.1 REST, Server-Sent
  Events (`/v2/signals/{ns}/stream`), and bidirectional WebSocket (`/v2/ws`)
  for local, remote, and polyglot (including pure-stdlib Python) clients.
- **Node-to-Node Mesh Plane:** Embedded `Zenoh` (`src/mesh/`) over TCP and QUIC
  (with optional `mesh-shm` Cargo feature for same-host shared memory) carrying
  off-path live delta Pub/Sub, bounded gap catch-up queryables, and XOR
  support-digest anti-entropy reconciliation.
- **Transitional / Optional Binary Framing Plane:** The multiplexed `membus/2`
  binary protocol over TCP (plaintext or TLS/mTLS) and Windows IOCP Named Pipes
  remains available for direct Rust IPC callers and legacy tooling.

## Modules

- `src/types/` — Core domain types (`Ack`, `ExpectedVersion`, `StoredRecord`,
  `ReadMode`, `ColdRef`, `WriteMutation`, `VersionGuard`, `IndexMutations`,
  `SearchDocument`, `SearchQuery`, `LeaseGrant`, `LeaseInfo`,
  `CollectionDescriptor`, `SignalEvent`, `ReplicatedDelta`, `ReplicationStamp`,
  `MembusError`).
- `src/storage/` — `StorageEngine` trait and `RocksDbStorage` over
  `OptimisticTransactionDB` with 8 dedicated column families (`kv`, `log`,
  `blob`, `idx_ord`, `idx_edge`, `idx_rev`, `lease`, `meta`), `BlobDB`
  (>= 16 KiB with Zstd compression), atomic reverse-posting index maintenance,
  namespace-scoped SHA-256 CAS blobs, O(1) MVCC snapshots, stateless keyset
  pagination, deterministic LWW replicated apply, watermark-coordinated safe
  log trimming, zero-downtime `Checkpoint` backups, WAL tailing, and bounded
  atomic admission backpressure.
- `src/index/` — Schema-agnostic order-preserving composite key codecs and
  validation for declarative ordered secondary indexes (`idx_ord`),
  bidirectional labeled graph edges (`idx_edge`, forward + reverse + bounded
  multi-hop BFS up to 8 hops), atomic reverse-posting retraction (`idx_rev`),
  and namespace-scoped CAS blobs (`blob`).
- `src/anchor/` — Coarse-chunk artifact manifests with open modality identifiers
  and domain-neutral geometric selectors (`text_span`, `timeline_roi`,
  `graph_node`, `layer_region`), deterministic `Exact` / `Reanchored` / `Stale`
  resolution across revisions, and `AnchorStore` persistence over CAS blobs and
  KV records.
- `src/auth/` — `AuthConfig` (`Disabled` | `Enforced`) with constant-time
  bearer token verification, per-namespace and key-prefix ACL grants
  (`Read`/`Write`/`Admin`) enforced across transports, plus atomic per-resource
  fenced leases (`LeaseManager` over `lease` CF with CSPRNG tokens, monotonic
  clock anchoring, and split `LeaseGrant` vs token-free `LeaseInfo` views).
- `src/catalog/` — CAS-fenced versioned collection, store-profile, schema &
  migration catalog (`CollectionCatalog` over `meta` CF) with SHA-256 schema
  integrity verification, immutable version history, and explicit
  `begin_migration` / `advance_migration_verification` / `commit_migration` /
  `abort_migration` transitions.
- `src/search/` — Embedded disk-persisted `Tantivy` (`MmapDirectory`) with
  persisted `(epoch, last_indexed_seq)` checkpoint and deterministic `log` CF
  replay on restart, strict `SearchVisibility` isolation (`Public`,
  `MetadataOnly`, `Sealed`), field-weighted BM25 (`title` > `tags` > `body`),
  case-sensitive Unicode trigram literal substring search with exact
  verification, 0 ms Tier-0 RAM live delta overlay merged over committed
  segments, and epoch-fenced prefix revocation.
- `src/signals/` — Sharded per-namespace in-memory signal ring (`SignalRing`)
  and `SignalBroker` supporting lossless `EachChange` (RAM-ring fast path with
  seamless `log` CF catch-up and explicit `Gap` signaling on trimmed horizons)
  and anti-starvation `LiveCoalesced` (per-key coalescing preserving the oldest
  FIFO arrival ticket).
- `src/mesh/` — Embedded `Zenoh` multi-node mesh (`MeshNode`) providing
  off-path live delta Pub/Sub, bounded gap catch-up `Queryable`, deterministic
  XOR support-digest anti-entropy `Queryable`, deterministic LWW tie-breaking
  `(timestamp_ms, origin_node_id, origin_seq, value_sha256)`, strict loop
  prevention, persisted peer watermarks in `meta` CF, and `SearchVisibility`
  isolation (never transmitting `Sealed` plaintext).
- `src/backup/` — Off-path zero-downtime RocksDB `Checkpoint` full backups with
  canonical `manifest.json` per-file SHA-256 checksums, SHA-256-sealed
  incremental delta archives exported from `log` CF, and clean-room restore
  with full checksum verification, ordered delta replay, and deterministic
  `Tantivy` search recovery.
- `src/tiering/` — Hot/warm/cold archival (`TieringManager`, `ColdStore`,
  `FileColdStore`) replacing eligible cold `kv` payloads with compact
  `ColdRef` lineage tombstones (`RECORD_FLAG_COLD_REF`), transparent SHA-256-
  verified hydration (`ReadMode::HotOnly` vs `ReadMode::HydrateCold`), explicit
  `rehydrate_cold`, and watermark-safe log trimming (`safe_trim_log_before`).
- `src/transport/` — Axum HTTP/2 + HTTP/1.1 REST, SSE, and WebSocket server
  plus optional multiplexed binary TCP (plaintext & TLS/mTLS via `tokio-rustls`)
  and Windows IOCP Named Pipe listeners sharing a single `ServerContext`.
- `src/protocol/` & `src/client/` — Optional multiplexed `membus/2` binary
  codec and pipelined async Rust client.
- `src/cli/` — Resident and break-glass diagnostic CLI (`membus serve`,
  `membus health`, `membus checkpoint`, `membus diag inspect`,
  `membus diag verify`, `membus diag restore`).
- `clients/python/` — Zero-dependency pure-stdlib Python 3.11+ client
  (`membus_v2_client.py`) and end-to-end test suite targeting the HTTP/REST +
  SSE surface.

## Storage accounting and clean-room reclamation

Run `membus diag accounting --data-dir <PATH> [--head-prefix <PREFIX>] [--edition-prefix <PREFIX>] [--edition-format <FORMAT>]` against a closed RocksDB
database, checkpoint, or clean-room restore. It opens RocksDB read-only and
inventories the same directory. Keep the directory quiescent while the command
runs so the file and logical samples describe the same cut.

The file inventory charges each file identity once and separates SST, BlobDB,
current and archived WAL, search, metadata, and unclassified allocation. The
unclassified allocation is reported as the file inventory residual. Named
file length and filesystem allocation use different denominators. The signed
SST/BlobDB comparison uses file lengths and RocksDB's live-file size estimates.
Per-column-family obsolete estimates are differences of RocksDB properties.
Live data and garbage properties are estimates. Shared SST, BlobDB, log, WAL,
and index bytes are charged at the store level.

The logical report gives the RocksDB sequence, Membus commit-log sequence,
per-namespace KV totals, and namespace-scoped CAS payloads. By default it is
consumer- and schema-neutral; callers may optionally pass `--head-prefix`,
`--edition-prefix`, and `--edition-format` (or `AccountingProfile`) to account
head records, edition manifests, and referenced CAS body digests under their
own key conventions. Opaque values and unresolved digests are reported
separately. The commit log is a column family and WAL is a file family.
Watermarks cover search, backup and mesh progress where present.

`membus::reclamation::ReclamationRestore` exposes the mark, grace, re-mark and
sweep sequence for a verified clean-room restore. The caller supplies a bounded
candidate set, a decoder for references in current KV, the frozen inventories
of external roots, and all required consumer watermark names. The decoder
must cover every namespace that can refer into the selected CAS namespace.
The restore has one exclusive RocksDB writer. Any write after re-mark, an open
snapshot, or changed external roots invalidates the plan. Lagging or missing
required watermarks block re-mark. A successful sweep atomically persists
tombstones for candidates absent from both marks. Compaction is a separate
RocksDB operation. Re-measure allocation after compaction to establish physical
space returned. Plans expire on process exit and are scoped to the restored
database for their entire lifetime.


## Bounded graph postings

`POST /v2/index/graph/postings` reads one adjacency page and includes the primary
key that emitted each posting. Use `direction: "In"` to find candidate records
for a bucket node and `direction: "Out"` to read outgoing links. A caller can
use an edition-specific `index_id` and emit its bucket keys and priority
postings in the same guarded `/v2/tx` as the primary record. Verify a candidate
against the owning record before relying on its relation.

The request accepts the same node, direction, relation filter and row limit
as `/v2/index/graph/neighbors`, plus `max_bytes` (default 1 MiB, maximum 32
MiB). This budget counts the raw endpoint keys, relation label, owner key and
metadata. The response reports the query scope, both requested limits and
the actual `posting_bytes`. A wide bucket returns `truncated` and a
`next_cursor_b64`. Send that cursor as `after_cursor_b64` with the same
query scope. A truncated page always carries at least one posting, so its
cursor strictly advances. If the next posting alone exceeds the budget, the
request returns `422 size_budget_too_small` with
`detail: {"budget": "max_bytes", "required_bytes": N, "max_bytes": M}`
instead of an empty page. Retry with `max_bytes` of at least `required_bytes`.

The storage epoch and RocksDB sequence identify the page's read cut. A
continuation from a different scope returns HTTP 400. Any intervening
storage write can expire the cursor with HTTP 409. Start a new traversal
after a conflict. A first page is not affected by concurrent writes to other
keys: the server retries until it brackets an exact cut, and only reports
`503 busy` if writes never pause. Rust callers can hold an `OwnedSnapshot` and use
`StorageEngine::query_graph_postings` to read and corroborate across
multiple pages at the same cut.

## Batch neighbors at a retained cut

`POST /v2/index/graph/batch-neighbors` expands a whole frontier in one call.
Every directed edge is indexed twice: an `Out` view keyed at its source and an
`In` view keyed at its destination. The response lists each logical edge once
in `edges` (`src_id`, `rel_label`, `dst_id`, `owner_key`, `meta`) with
`out_indexed` and `in_indexed` confirming both views exist at the read cut.
`views` holds one entry per traversal (`frontier_id`, `direction`,
`neighbor_id`, and `edge`, an index into `edges`). An edge reached from both
endpoints appears in `views` twice and in `edges` once. Deleting or rewriting
the owning record retracts both views.

```json
{"namespace": "graph", "index_id": "links",
 "frontier": [{"utf8": "a"}, {"b64": "Yg=="}],
 "direction": "Both", "limit": 256, "max_bytes": 1048576,
 "retain_ms": 30000, "min_position": {"generation": 123, "index": 456}}
```

- **Frontier.** IDs are deduplicated (`duplicate_frontier`) and visited in
  byte order, at most 4096 per request. `direction` defaults to `Both`. Per node,
  `Out` views precede `In` views. `rel_filter_utf8` / `rel_filter_b64` narrow
  the relation.
- **Authorization.** Frontier IDs the caller may not read are returned in
  `denied_frontier` and never expanded. Postings whose owning record the caller
  may not read are counted in `redacted_views` and omitted.
- **Budgets.** `limit` caps the postings examined, including redacted ones.
  `max_bytes` (maximum 32 MiB) caps returned endpoint, relation, owner and
  metadata bytes. A truncated page always carries at least one view, so
  `next_cursor` strictly advances. If the next posting alone is larger than
  `max_bytes`, the request returns `422 size_budget_too_small` with
  `detail.required_bytes`, never an empty page with a repeated cursor.
- **Cut and cursor.** The first page pins an MVCC view for `retain_ms`
  (default 30 s, maximum 300 s, at most 64 pinned views per resident) and reports it as
  `read_cut` (`group`, `generation`, `term`, `index`, `pin`). Each `next_cursor`
  is bound to the request scope and that view, so later pages read the same
  cut even while writes continue. The final page releases the view. A
  continuation with a different scope returns 400. A cursor whose view was
  released or expired returns `410 cut_expired`. Start again without a cursor.
- **Session minimum.** `min_position` refuses the read with
  `503 read_refused` when the serving lineage (`generation`) differs or the cut
  `index` is below the session's last observed index.
- **Strict body.** Unknown fields return 422.

Rust callers use `StorageEngine::batch_neighbors` with their own
`OwnedSnapshot` and an owner-visibility predicate.

## Partition routing, read cuts and stable cursors

These library contracts in `membus::types` and `membus::storage::cluster` are
tenant-agnostic: a tenant is an opaque string chosen by the embedder.

- **Routing contract** (`PartitionMap`, `ROUTING_CONTRACT_VERSION`). An
  immutable, versioned map stamped with a `map_epoch` assigns each
  `(tenant, namespace)` scope a `NamespaceLayout`. `AffinityRule::Delimited`
  routes a key by its affinity family (the prefix through the N-th delimiter),
  so a record body, guard keys, index postings, idempotency entries and lease
  subject stay in one group. `Placement::Ordered` splits a scope into
  contiguous ranges whose starts must be family boundaries. `Placement::Hashed`
  spreads independent families of a very large scope. `plan_prefix` prunes a
  prefix to the groups and key ranges that can hold it, including the empty
  prefix and `0xff` tails. `check_epoch` returns `StaleRoute` for a mismatched
  epoch. Maps round-trip through JSON and reject unknown versions and fields.
- **Stable prefix cursor** (`scan_prefix_page`, `PrefixCursor`). One page pins
  a view per relevant group, issues one call per group, and k-way merges keys in
  lexical order. The merge never emits a key past a group that still has unread
  keys. The cursor binds the scope, prefix, `ReadCut` (map epoch plus one
  position per group), last emitted key and retention deadline. After a split
  or merge, a resume still reads from the groups that owned the range at the
  cursor's epoch, so no key is missed or repeated. A retired epoch or released
  view returns `CutExpired`. `contacted_groups` reports the groups called for
  each page.
- **Read cuts** (`ReplicaState`, `ReadBarrier`, `StalenessToken`). A position
  carries group, generation, term and index, because a scalar sequence cannot
  order independent shards. Linearizable reads need a leader that has
  committed in its current term and a majority ReadIndex round
  (`ReadIndexRound::confirm`). An ack from a newer term deposes the leader.
  Any replica serves the barrier once `applied_index >= read_index`. The lease
  fast path runs only while clock uncertainty and drift stay inside a
  `LeaseContract`. Otherwise it falls back to ReadIndex. A `StalenessToken` is a
  separate type carrying lineage, minimum index, staleness bound and issuer
  uncertainty. A follower refuses it if the lineage differs, if it is behind
  the session minimum, or if its closed time is too old. `read_cut_at_timestamp`
  takes a cross-shard cut only after every shard has closed the timestamp, which
  prevents fractured reads.
- **Frontier expansion** (`expand_frontier`, `expand_two_hops`). Frontier IDs
  are deduplicated, filtered by the caller's predicate, and grouped by owning
  group. Each distinct group gets one `batch_neighbors` call at the cut, and the
  results merge with one deterministic budget and cursor. Expanding 64
  neighbors spread over eight groups takes 9 group calls, including the first
  hop, instead of 65.

`LocalGroups` implements the group traits over in-process `StorageEngine`
instances, so these executors can run against real storage.

## Durability Semantics

- `Ack::Fast` commits with `WriteOptions::set_sync(false)`: updates land
  immediately in the RocksDB MemTable and OS WAL buffer, are immediately visible
  to readers and Tier-0 search, and immediately wake signal subscribers. An
  optional periodic background WAL sync reduces exposure, but `Ack::Fast` does
  not guarantee survival across sudden power loss.
- `Ack::Flush` commits with `WriteOptions::set_sync(true)`, participating in
  RocksDB's native lock-free `WriteThread` leader-follower group commit across
  concurrent writers.

## CLI Usage

Start a resident with the unified HTTP/2 + REST + WebSocket + SSE listener and
optional embedded Zenoh mesh peering:

```text
membus serve --data-dir <STATE_DIR> --http-listen 127.0.0.1:7480 --checkpoint-root <CHECKPOINT_ROOT>
membus serve --data-dir <STATE_DIR> --http-listen 127.0.0.1:7480 --mesh-node-id node-a --mesh-listen tcp/127.0.0.1:7447 --mesh-connect tcp/127.0.0.1:7448
```

Guarded single-key writes (`expected != Any`, including `Absent` create-only and versioned CAS) require both `Read` and `Write` permissions on HTTP, WebSocket, and binary transports so Write-only principals cannot probe key existence or versions.

Optional transitional binary TCP (plaintext or TLS/mTLS) and Named Pipe listeners (supports `WriteOptions` for idempotency keys & role-epoch fencing, `Client::call_outcome` distinguishing `NotSent` vs `InDoubt`, and `Client::acquire_lease_with_recovery` for ambiguous-reply lease recovery):

```text
membus serve --data-dir <STATE_DIR> --tcp 127.0.0.1:7420 --tls-cert <CERT_PEM> --tls-key <KEY_PEM> --tls-client-ca <CA_PEM> --auth-config <AUTH_JSON>
membus serve --data-dir <STATE_DIR> --pipe \\.\pipe\membus-resident
```

Break-glass diagnostics (never expose secret lease tokens):

- **Live-safe secondary inspection** (`diag inspect` uses a RocksDB secondary instance and is safe against BOTH closed and live-open primary databases without taking the primary write lock):
```text
membus diag inspect --data-dir <STATE_DIR>
```
- **Offline-only deep verification and restore** (`diag verify` refuses a directory whose primary `LOCK` is held by a live writer—take a checkpoint first with `membus checkpoint`—and `diag restore` targets a fresh offline directory):
```text
membus diag verify --data-dir <STATE_DIR>
membus diag restore --backup-dir <BACKUP_DIR> --target-dir <TARGET_DIR> [--delta <DELTA_BUNDLE_JSON>...]
```

The Unix guard queries record locks with `fcntl(F_GETLK)`. The lock guard passed the live-writer test on Linux. Windows tests do not exercise this Unix code path, and other Unix platforms remain unverified. Run `cargo test --locked --test cli_diag_live_guard` on the target platform to check refusal while a writer is active and verification after it stops.

## Pure-Stdlib Python Client

```python
from clients.python.membus_v2_client import MembusClient

client = MembusClient("http://127.0.0.1:7480")
client.put("app", "greeting", "hello")
rec = client.get("app", "greeting")
for msg in client.stream_signals("app", mode="each"):
    print(msg.event, msg.data)
```

Use `allowed_namespaces=("app", "policy")` to constrain a client's namespace
operands, including the guards and search operations in a transaction. The
resident still applies its authorization rules. HTTP redirects are refused.
`max_response_bytes` caps finite HTTP responses. On point reads,
`get(..., max_value_bytes=N)` also bounds the decoded value.

Missing KV values, blobs and inspected leases return `None`.
`MembusConflictError` and `MembusUnavailableError` distinguish conflicts from
transport and service failures. Both extend `MembusError`. Use the acquired
`LeaseGrant` in `commit_tx(lease_guards=[grant], ...)` to fence a write by its
generation. Other `guards` can protect keys the transaction only reads.

Use `ack="Flush"` for a durable commit. `CommitResult` includes the storage
sequence, epoch and mutation versions. Every mutation in a committed transaction
shares `CommitResult.seq` as its KV version (`CommitResult.versions` has one
entry per mutation, each equal to `seq`, and subsequent `get` reads report
`meta.version == seq`). Backup restore preserves this grouping: replayed
transactions may be renumbered to a new sequence, but all mutations of a
transaction still share one commit version. Check its search status separately.
`SearchDocument` opts a KV write into the search projection with an explicit
visibility. `visibility="Sealed"` removes the search projection. Use
`tombstone_search=True` to remove it alongside a KV delete. Transaction
mutation mappings accept the same `search_document` and `tombstone_search`
options.

Use `scan_prefix(namespace, prefix, limit=..., max_bytes=...)` to read a
`PrefixScanPage`. Pass the page's `next_cursor` as `after` while it is
non-null. Each request opens a fresh snapshot and returns its
`snapshot_seq`. Use `max_response_bytes` for a hard wire limit, since the
resident's scan budget always allows the first matching record.

Run the portable vectors with
`python -m unittest discover -s clients/python -v`. The integration tests use
`MEMBUS_BIN` or a locally built binary to start a disposable resident.

## HTTP Prefix Scan Formats

`POST /v2/scan/prefix` accepts an optional `projection` field on the existing
request. The default response uses JSON byte arrays. Unrecognized projection
values fall back to the default response, which omits the `projection` field.

| `projection` | Response records |
| --- | --- |
| `records-base64/1` | `key` and `value` as standard padded base64 strings, plus the original `meta` object |
| `keys-base64/1` | Only `key` as a standard padded base64 string |

Both opt-in responses echo `projection` and encode a non-null `next_cursor` as
standard padded base64. Pass that string directly as `after_key_b64` to continue.
`snapshot_seq`, `truncated`, authorization, ordering, and cursor semantics follow
the default scan. For `keys-base64/1`, storage walks a keys-only directory
instead of the records, so no record value is read, decompressed, or copied.
Each row costs its raw key length plus 16 bytes against `max_bytes`. The record formats charge raw key and stored record
bytes, so their page boundaries can differ. All formats allow the first matching
row to make cursor progress. If a subsequent point read supplies evidence,
verify it against the expected edition and proof budget.

The loopback benchmark runs a fresh resident on an ephemeral port and compares
100 warmed, interleaved pairs for each opt-in format. The key-only comparison
includes an exact point read and verifies the selected proof's digest and edition.
Use `--case enumeration` to time two-page enumeration of 4,500 keys with
7,500-byte values at a 262,144-byte budget and limit of 4,096. This case also
times a single request at a 1 MiB budget and limit of 4,096.

Use `--case tail` to time the same two-page enumeration at matched cardinality
under concurrent load. It writes 5,163 keys of about 54 bytes; every twelfth
value is 45,000 bytes, so it is stored in a blob file. It then reopens the
resident so the data is on disk. Separate processes run whole-namespace
default-format scans at 1 MiB pages plus a steady writer. Each page reports
queue, snapshot, storage, encoding, and transport clocks. With `--check`, the
p95 enumeration must finish within 300 ms in two pages.

### Keys-only directory

RocksDB iterators load the value of every entry they visit. Under BlobDB this
includes reading and decompressing each large value from its blob file. The
C API offers no way to defer it. A keys-only walk over the records therefore
reads every value in range. When the file cache is cold or the disk is busy,
that costs seconds per page. Membus keeps one empty-valued entry per live record
key in `CF_META` under the `kdir:` prefix. Every put, delete, transaction, tier
swap, and replicated delta writes the entry in the same transaction as its
record. The same snapshot therefore sees the same key set in both places.

A clean close records the RocksDB sequence number of its own final write as a
seal. Open trusts the directory only if the database sequence still matches,
meaning nothing was written since. Otherwise open reconciles the directory
against the records before serving. The seal is removed when serving starts, so
a crash or a write by an older binary also triggers reconciliation on the next
open. Reconciling a 1.8 GB store took about one second. The directory lives in
an existing column family, so older binaries still open the store and ignore it.

```bash
cargo build --locked --bin membus
python examples/prefix_scan_bench.py --binary target/debug/membus --state-dir <NEW_DIR> --check
```

Use `--fixture` with a saved legacy page of 32 native `records/` heads and
`--expected-cut` with the SHA-256 of its ordered `(id, sha256)` pairs to replay a
pinned cohort. On Windows, pass the binary path ending in `.exe`.

## Strict HTTP Request Contract

For a version-checked read, use `GET /v2/kv/{ns}/{key}?version=N`.
If the key exists but its current version differs from `N`, the server returns
HTTP 409 Conflict with the current version in `detail.actual`. The version check
does not retrieve historical values.

HTTP JSON request bodies may contain only the fields each route declares.

- **Required PUT value:** `PUT /v2/kv/{ns}/{key}`, `PUT /v2/index/graph/owner/{ns}/{key}`, and
  WebSocket `Put` require `value_utf8` or `value_b64` in every mode, matching the required
  `value` of `/v2/tx` puts. A body without either returns HTTP 400 `invalid_argument` with
  `detail.missing_one_of: ["value_utf8", "value_b64"]` and writes nothing; pass
  `"value_utf8": ""` (or `"value_b64": ""`) to store an empty value.
- **Write routes fail closed on unknown fields:** `PUT`/`DELETE /v2/kv/{ns}/{key}`,
  `POST /v2/tx`, `PUT /v2/index/graph/owner/{ns}/{key}`, and `POST /v2/index/graph/owners`
  refuse unknown top-level JSON fields by default with HTTP 400 `invalid_argument`,
  `detail.unknown_fields`, and `detail.accepted_fields`, without writing anything. On a server
  started without `--strict-request-fields`, legacy callers may opt out per request with
  `X-Membus-Strict-Fields: false` (or `0`); admitted opt-outs still return
  `X-Membus-Unknown-Fields` and increment `GET /v2/health`
  `unknown_request_fields_admitted["METHOD /example/path"]`.
- **Read routes keep compatible defaults:** Other observed routes (such as `POST /v2/scan/prefix`)
  continue to accept unknown top-level JSON fields by default and report them in the
  `X-Membus-Unknown-Fields` response header. The header lists up to 16 names and summarizes
  additional names as `+N`. Names in the header are limited to 64 bytes, with commas and
  characters outside printable ASCII rendered as `?`.

Send `X-Membus-Strict-Fields: 1` (or `true`) to reject unknown fields for one request on any
observed route. Set `membus serve --strict-request-fields` or `MEMBUS_STRICT_REQUEST_FIELDS=1`
to require the same validation on every observed HTTP route (ignoring `false`/`0` opt-out
headers). A strict request with unknown fields returns HTTP 400 with `error: "invalid_argument"`
and the exact names in `detail.unknown_fields`. The handler does not run.

`GET /v2/health` reports `unknown_request_fields_total`, `unknown_request_fields`, and
`unknown_request_fields_admitted` (omitted while empty). `unknown_request_fields` counts names of
up to 64 bytes by `METHOD /example/path field`, with 32 named counters per observed route and a
shared `<overflow>` counter. Both ignored and rejected fields are counted. Compatible requests
observe up to 256 distinct unknown names per request. Strict requests report all rejected names in
the error body, and names beyond the first 256 contribute to the health overflow count. Counters
reset on restart.

- **Graph read locators & neighbor completeness:** `POST /v2/index/graph/neighbors`,
  `POST /v2/index/graph/postings`, `POST /v2/index/graph/bfs`, and
  `POST /v2/index/graph/batch-neighbors` reject readable cross-graph locators
  (`graph:<namespace>:<key>`) supplied in `node_id_utf8`, `seed_node_utf8`, or `frontier[].utf8`
  with HTTP 400 `invalid_argument` and `detail.unsupported_locator` instead of silently returning
  zero edges; callers addressing literal raw bytes pass them via the corresponding `*_b64` field.
  HTTP neighbor and posting pages additively report `completed_directions` and
  `incomplete_directions` (plus `direction` and `next_cursor_b64` on `/v2/index/graph/neighbors`)
  so callers reading a truncated `Both` page never infer absence of unscanned incoming edges.

This setting covers top-level JSON body fields. Routes with their own strict
schemas, including graph selection and chains, batch graph neighbors,
record patches, atomic KV and anchor requests, keep their existing validation.

## Longitudinal Architecture & Semantic Profiling

Membus tracks architectural health (zero circular dependency clusters, bounded function size and
hotspot scores, layer boundaries, and suppression budgets) with a local profiler, configured via
[`semantic-profile.json`](semantic-profile.json) and locked against
[`semantic-baseline.json`](semantic-baseline.json).

The budgets are a ceiling set at the measured state, so they stop regressions; lower them as hotspots are
reduced. The check is not part of hosted CI (the profiler is not published); maintainers run it as a
local gate before each release. Without the profiler the files are inert and the build and tests do not
depend on them.

## Graph projection and guarded chains

Discover the serving binary's capabilities with `GET /v2/graph/capabilities`.
Require `capability: "graph-plan/1"` and `projection: "json-pointers/1"` in the
reply before using these routes. Check the same echo and the ordered `fields`
list in each successful response. An unsupported endpoint or mismatched echo
leaves the capability unavailable. A caller can separately choose the existing
primitive endpoints within its own budget.

`POST /v2/graph/select` accepts a bounded read with one source and one projection.

```json
{
  "capability": "graph-plan/1",
  "namespace": "catalog",
  "source": {"kind": "prefix", "prefix_b64": "cmVjb3Jkcy8="},
  "projection": {
    "fields": ["/id", "/revision", "/content/title"],
    "filter": {"pointer": "/active", "equals": true}
  },
  "limit": 16,
  "max_stored_bytes": 262144,
  "max_proof_bytes": 16384
}
```

A source can also be `{"kind":"keys","keys_b64":["cmVjb3Jkcy9h"]}` or
`{"kind":"postings","index_id":"catalog-v1","node_b64":"cm9vdA==","direction":"In","relation_b64":"b3ducw=="}`.
The server uses a single storage snapshot for enumeration and owning head reads.
Key batches are sorted by raw key. Posting owners follow posting order and are
deduplicated within a page. An unfiltered exact key read returns an absence
witness for a missing key. Missing fields are omitted, and explicit JSON nulls are retained. Filtering uses
JSON equality and considers a missing pointer different from JSON null. Each
present witness carries the base64 key, a Membus KV version, SHA-256 of the exact
stored value bytes, and the selected fields. Graph record revision and any
embedded digest are ordinary optional projections.

`complete` describes source enumeration, including candidates filtered out.
Continue an incomplete prefix or posting page with its `continuation` and
identical selection scope. A continuation keeps its original cut across at most
64 RocksDB sequence increments when the resident can account for every increment
as a committed lease write in another namespace. A changed epoch, a lease in the
selected namespace, any other write, or incomplete history returns HTTP 409.
Start a fresh read on conflict. An optional `cut` on a fresh read pins the exact
snapshot. Use the `scope_sha256` echo to check that pages share the same scope.
The byte limits cap key/value and posting payload processed and serialized
witness bytes. A prefix or posting page ends after the last witness that fits
whole, and its `continuation` resumes strictly after it. If the first entry
alone does not fit, the request returns `422 size_budget_too_small` with
`detail: {"budget": "max_proof_bytes" | "max_stored_bytes", "required_bytes",
"max_bytes"}`, where `required_bytes` is what that entry needs. A key selection
does not paginate, so it returns the same refusal when its witnesses do not fit.

`POST /v2/graph/chain` takes `capability`, `namespace`, `storage_epoch`,
`heads`, `mutations`, `fields`, both byte budgets, and optional `ack`.
`heads` contains exact `key_b64`, `version`, and `value_sha256` triples.
Use null for both version and digest to guard absence. The server verifies
those pins and uses their KV versions as atomic transaction guards. Supply
native `/v2/tx` indexed mutations and an `X-Membus-Idempotency-Key`. Every
unique target requires a pin. Additional pins can protect supporting heads
in the same namespace. A chain guards named heads against changes. Use
selection completeness separately when the caller needs a full predicate cut.

A successful reply retains the native commit receipt and adds `readback`.
`readback.status: "verified"` contains an independently read cut and the
mutation-ordered field witnesses. Check each put's receipt version and raw
value digest. A verified removal returns an absence witness. A committed
write whose receiver proof is unavailable or has since changed returns its
receipt with `readback.status: "unverified"`. Retry the identical request
with the same idempotency key to recover a retained receipt and revalidate the
current heads. A stale predecessor on a new request conflicts before any
mutation. As with `/v2/tx`, idempotency history is bounded by resident retention.

Pins are read from one consistent snapshot. Commits to other keys never fail
a chain; only a changed pinned head does.

### Graph RPC pressure

Send `X-Membus-RPC-Pressure: 1` to opt into a same-named response header on graph
select, graph chain, prefix scan, graph postings, transactions, and point reads.
The JSON header reports HTTP entity body bytes in both directions, alongside
operation class, status, and monotonic blocking-queue and service durations.
Prefix scans also report `snapshot_ns` (MVCC snapshot acquisition), `storage_ns`
(the storage walk), and `encode_ns` (JSON response encoding). All three are
part of `service_ns`.
HTTP headers, transport framing, and TLS are outside the body-byte measurement.
If a value is unavailable, its field is null. Read costs include bytes of
stored key/value and posting payload, raw JSON value bytes decoded by the
projection, serialized witness bytes, internal head reads and chain revalidations.
The header distinguishes full, projected, and legacy fallback modes. Without
the opt-in header the legacy routes retain their response wire format.

```bash
python examples/graph_plan_bench.py --binary target/debug/membus --state-dir <NEW_DIR>
```

The benchmark starts a separate loopback resident on an OS-assigned port. It
compares 100 warmed, interleaved pairs whose two workloads start with identical
keys, value bytes, and KV versions. It checks projected fields, exact stored
value digests, and the winner's versions against each commit receipt. It reports
directional body bytes and latency distributions for one chain and the equivalent
primitive sequence.

## Record patches and recovery reserves

`POST /v2/record/patch` applies JSON-pointer edits (RFC 6901) to one JSON
record on the server. Use it when many writers keep independent entries in one
record. Whole-record CAS makes those writers invalidate each other: with `n`
synchronized writers the last one needs `n` attempts even though no two edits
overlap. Patches to one key take turns on the server, so a patch never loses a
race to another patch. In tests, 64 and 65 synchronized writers each commit on
their first attempt, alongside a disjoint campaign.

```json
{"namespace": "campaigns", "key_utf8": "campaign/a",
 "ops": [{"op": "set", "pointer": "/tasks/t65", "value": {"status": "open"},
          "expect": "absent"},
         {"op": "remove", "pointer": "/tasks/t12/claimant",
          "expect": {"equals": "agent-7"}}],
 "budget": {"max_bytes": 131072, "reserve_bytes": 11495, "admit": true},
 "dry_run": false, "ack": "Fast"}
```

- **Ops.** `set` creates or replaces an object member, replaces an array
  element, or appends with `-`. Its parent must exist. `remove` is a no-op when
  nothing is stored there. Pointer `""` is the whole record. An absent record
  starts as `{}`. Up to 256 ops are applied in order. The record must hold JSON
  without header flags (a cold record is refused). Secondary indexes are kept.
- **Guards.** `expect` is `"absent"` or `{"equals": <json>}`. All guards are
  checked against the stored record before any op applies. A failed guard
  returns `409 pointer_conflict` with
  `detail: {"pointer", "version", "actual_sha256"}`. Hash the value you sent to
  see whether the record already holds your own earlier write.
- **Receipt.** `committed`, `changed` (an unchanged record is not written),
  `attempts`, `seq`, `epoch`, `version`, `before_bytes` and `after_bytes`
  (compact JSON serialization). A plain write to the same key between the
  server's read and commit costs a retry after a fixed 1, 2, 3... ms pause. After
  8 attempts the patch returns `503 busy`.
- **Budget.** `max_bytes` bounds the record and `reserve_bytes` is held back for
  recovery. Ordinary writes (`admit: true`, the default) are admitted up to
  `max_bytes - reserve_bytes`. Recovery writes (`admit: false`) may spend the
  reserve up to `max_bytes`. A write that does not grow the record is always
  admitted. A refused write returns `413 record_budget_refused` and writes
  nothing. Its `detail` is the budget report (`max_bytes`, `reserve_bytes`,
  `admission_limit_bytes`, `admit`, `limit_bytes`, `before_bytes`,
  `after_bytes`, `delta_bytes`, `remaining_admission_bytes`,
  `remaining_reserve_bytes`, `remaining_total_bytes`, `admitted`). Negative
  `remaining_*` values are the overshoot.
- **Preflight.** `dry_run: true` evaluates guards and the budget and returns
  the same report in `budget` without writing. With no ops it reports the
  current headroom. Dry runs need read permission; writes need write
  permission and honor the role fence.

The reserve tests admit 193 equal tasks into one record, refuse the 194th at
119,578 bytes in both the preflight and the write with identical reports, and
then show that a recovery write still fits up to `max_bytes`.

### Typed refusals

| Code | Status | `detail` |
| --- | --- | --- |
| `size_budget_too_small` | 422 | `budget`, `required_bytes`, `max_bytes` |
| `record_budget_refused` | 413 | record budget report |
| `pointer_conflict` | 409 | `pointer`, `version`, `actual_sha256` |
| `conflict` | 409 | `actual` (current version) |

The binary protocol carries the same errors as wire tags 20 to 22.

## Artifact anchors: coarse chunks, fine selectors

Diagrams and agents often need to point at a region inside an artifact: a few
lines of a function, a frame range and region of a shot, primitives of a model
node seen through a camera, a masked area of a painting layer, or a quote in a
chapter. Storing every such region as its own chunk would multiply chunk counts.
Instead, `membus::anchor` stores each revision as a few coarse
content-addressed chunks in the namespace's CAS blob store. Next to them it
keeps a manifest of the logical units a domain toolkit declares over those
chunks under any open modality identifier (`[a-z0-9][a-z0-9_-]*`, 1..=64 ASCII
characters). Validation and selector geometry are driven by the unit's
domain-neutral `LocusKind`, not a closed vertical domain list:

| Locus geometry | Unit locus | Fine parts | Selector (`selector` tag) |
| --- | --- | --- | --- |
| `text` | half-open byte range in a chunk | (bytes are searched) | `TextSpanTarget` (`text_span`) |
| `timeline` | half-open frame range on a timeline | frame-block fingerprints | `TimelineRoiTarget` (`timeline_roi`) |
| `graph` | parent key and sibling ordinal | ordered part fingerprints | `GraphNodeTarget` (`graph_node`) |
| `layer` | z-order and 2D pixel bounds | row-major tile fingerprints | `LayerRegionTarget` (`layer_region`) |

`membus.anchor.manifest/1` accepts any valid open lowercase modality string
(for example `text`, `audio`, `spreadsheet`, `journey`, `code`, `scene`, etc.)
and hashes it verbatim into the manifest digest. Every unit in a manifest
shares one geometric `LocusKind`, and `settings` (`frame_rate` /
`frames_per_part` for `timeline`, `tile_px` for `layer`) are validated against
that geometry.

Membus hashes textual units itself. Non-textual units carry a fingerprint from
the toolkit, and may carry ordered fine parts (`frames_per_part` and `tile_px`
in the manifest settings fix their meaning). A manifest is verified on every
read: its units are in canonical order and its digest covers every field.
Revisions are immutable. Recommitting identical content returns the stored
manifest (and enforces a WAL sync barrier when `ack="Flush"` so the winning
manifest is durable); different content under an existing revision id is a
`409 conflict`.

A selector records the artifact, revision and manifest digest, the chunk
digests and unit fingerprints it was made from, typed coordinates (byte and
line span, frames with non-drop-frame timecodes and a ROI in parts per million,
primitive range and camera, layer-relative rectangle and optional mask digest)
and a logical anchor hash of the selected content. Its id is the SHA-256 of its
canonical JSON. Stored selectors are indexed by chunk digest and by artifact.

### Resolution

`resolve` maps a selector onto another revision and returns one of three
outcomes:

- `exact`: the same content is at the same coordinates under the same unit
  key and chunk label. Edits elsewhere in the unit or chunk do not matter.
- `reanchored`: the same content was found elsewhere. The rebased selector is
  returned with a `shift_summary` that gives, for each anchor, the method, the
  old and new key and chunk, whether the unit was edited outside the region, any
  locus change, and the delta (`text` bytes and lines, `frames` with
  timecodes, `primitives`, or canvas `pixels`).
- `stale`: a `reason` and no region (`unit_missing`, `content_changed`,
  `ambiguous` with sorted candidates, `settings_changed`, `modality_changed`,
  `chunk_unavailable`, `verification_failed`).

The search order is fixed:

1. Same key with the same fingerprint.
2. A unique unit of the same kind with the same fingerprint under another key.
   When several units match, their neighbors' fingerprints break the tie.
3. A search for the selected content: first inside the unit that kept the key,
   then (if `ResolvePolicy` allows it) across all units of that kind. Textual
   content is matched by bytes. Frame and primitive runs are matched in
   sequence, and image tiles as a 2-D block.

A search with more than one match is reported as `ambiguous` and never guessed.
Wide searches need at least 32 bytes or 2 parts by default. A rebased selector
is rebuilt from the new revision's own bytes or fingerprints. It is returned
only if its anchor hash equals the original's, so no outcome can carry a shifted
or wrong region.

### HTTP

All requests are `POST` with JSON bodies that reject unknown fields. Access is
authorized against the `anchor/` key prefix of the namespace. Committing
inline chunks also needs namespace blob write access. Committing stored chunks
also needs namespace blob read access.

| Route | Body | Returns |
| --- | --- | --- |
| `/v2/anchor/revision` | `namespace`, `revision` (`artifact`, `revision`, `modality`, `settings`, `chunks`, `units`), `ack` | manifest |
| `/v2/anchor/manifest` | `namespace`, `artifact`, `revision` | manifest |
| `/v2/anchor/select` | `namespace`, `artifact`, `revision`, `request`, `store`, `ack` | `selector_id`, `stored`, `selector` |
| `/v2/anchor/resolve` | `namespace`, `revision`, `selector_id` or `selector`, optional `policy` | outcome, plus `selector_id` unless stale |
| `/v2/anchor/selectors` | `namespace`, `chunk` or `artifact` | `selector_ids` |

A chunk is `{"label": ..., "data": {"type": "inline", "bytes": <base64>}}`, or
`{"type": "stored", "digest": <hex>}` for a blob uploaded with
`PUT /v2/blobs/{ns}`.

```json
{"namespace": "docs", "artifact": "service-artifact", "revision": "r1", "store": true,
 "request": {"selector": "text_span", "unit": "src/lib.rs::alpha",
             "bytes": {"start": 20, "end": 55}}}
```

### Graph owner updates and alias lookup

Indexed PUT and transaction mutations still supply each owner's complete desired
posting set. Membus updates the two graph directions by identity and exact value
inside the same transaction as the owning record. Use an expected version (or
an owner version guard in a transaction) when publishing a set derived from a
previous version. A write with no indexes clears that owner's existing postings.

The Python client's `put` accepts `graph_owner_pin` and `graph_node_aliases`.
`commit_tx` accepts the same keys per mutation. A pin supplies the exact metadata
for every edge of that owner; omit individual edge metadata in that case. An
alias mapping gives explicit alternate IDs as keys and their canonical IDs as
values. Membus rewrites declared aliases in both endpoints before indexing and
rejects chained or ambiguous aliases. Use `query_graph_aliases` to read the
canonical ID and selected historical forms together at a retained cut. The
lookup returns stored endpoint IDs and follows the existing batch neighbor ACL
and cursor rules. Existing postings keep their IDs until their owner republishes.

The extended HTTP routes are `PUT /v2/index/graph/owner/{ns}/{key}` and
`POST /v2/index/graph/owners`. They accept the existing PUT and transaction bodies
with optional `indexes.owner_pin` (bytes, with `meta: []` on each edge) and
`indexes.node_aliases` (a list of
`{alias, canonical}` byte pairs). The Python client uses these routes for extended
writes so an unsupported server rejects the request.

Owner-pin factoring is opt-in. By default every write route (`PUT /v2/kv`,
`POST /v2/tx`, the extended graph routes and replicated apply) stores graph
postings in the legacy inline layout, which every Membus reader decodes; an
explicit `owner_pin` is stored inline on each edge. Start `membus serve` with
`--graph-owner-factoring` to let the local RocksDB index store the shared
nonempty metadata of an owner's edges once in its owner manifest. Readers accept
both layouts, and graph reads hydrate the exact bytes from their snapshot.
Rewriting a factored owner with the flag off restores the inline layout. Logical
replication carries full inline images, so existing replicas can still consume
them. A store written with the flag on needs a reader that supports the format,
including its physical backups and checkpoints.
