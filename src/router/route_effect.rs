//! The A/B router's route-effect boundary: what a client request does, from one table.
//!
//! Each `(method, template)` that `src/transport/http/routes.rs` registers has exactly one row
//! here giving its effect class and upstream replay rule; a test parses `routes.rs` and fails
//! when the two disagree. The proxy classifies the percent-decoded, lowercased path. Upstream
//! replay and shadow extraction look up the raw path, as before this module existed.
//!
//! Requests outside the table keep fixed fallbacks: GET, HEAD and OPTIONS are reads and may be
//! replayed; control-plane prefixes and WebSocket upgrades are refused for any method; signal
//! streams and exact `/v2/updates` GETs are relayed to the primary; anything else is an
//! `OtherWrite` that is never replayed and gets no synthesized idempotency key.

use axum::http::{HeaderMap, Method};
use serde::Deserialize;

use crate::transport::http::graph_write::GRAPH_OWNERS_ROUTE;

/// What the proxy does with a request before forwarding it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Disposition {
    Proxied,
    /// Answered 403: the path is reserved for internal control-plane operations.
    BlockedControlPlane,
    /// Answered 501: WebSocket upgrades do not fit the proxy.
    UnsupportedStreaming,
    /// A server-sent signal stream, relayed unbuffered from the primary.
    SignalStream,
    /// Exact `/v2/updates`: a GET is relayed to the primary as a read under the caller's own
    /// credentials; other methods stay refused as control plane.
    UpdatesRead,
}

/// How a proxied request affects the primary, which decides teeing and parity bookkeeping.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum EffectClass {
    Read,
    KvPut,
    KvAtomic,
    KvDelete,
    Tx,
    BlobWrite,
    OtherWrite,
}

impl EffectClass {
    /// Whether the proxy attaches a per-boot idempotency key when the caller sent none.
    pub(super) fn synthesizes_idempotency_key(self) -> bool {
        matches!(
            self,
            Self::KvPut | Self::KvAtomic | Self::KvDelete | Self::Tx | Self::BlobWrite
        )
    }
}

/// When an upstream request may be resent after a stale pooled connection fails.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Replay {
    Always,
    /// Only with `x-membus-idempotency-key`, which the route's handler deduplicates by.
    WithIdempotencyKey,
    Never,
}

/// A registered route template.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum RouteId {
    Health,
    Metrics,
    LeasesRenew,
    Checkpoint,
    CheckpointCold,
    Kv,
    Tx,
    GraphOwner,
    GraphOwners,
    RecordPatch,
    AnchorRevision,
    AnchorManifest,
    AnchorSelect,
    AnchorResolve,
    AnchorSelectors,
    GraphCapabilities,
    GraphSelect,
    GraphChain,
    ScanPrefix,
    ScanRange,
    OrderedQuery,
    GraphNeighbors,
    GraphPostings,
    GraphBatchNeighbors,
    GraphBfs,
    Blobs,
    Blob,
    BlobPlaceCold,
    LeasesAcquire,
    LeasesRelease,
    LeasesValidate,
    Lease,
    Collections,
    Namespaces,
    Collection,
    CollectionIndexes,
    CollectionVersion,
    MigrationBegin,
    MigrationAdvance,
    MigrationReverseShadow,
    MigrationRollback,
    MigrationContract,
    MigrationCommit,
    MigrationAbort,
    NamespaceDigest,
    AdminRole,
    AdminAuth,
    AdminMaintenance,
    ReplicationApply,
    ReplicationBlobs,
    ReplicationLeases,
    ReplicationCatalog,
    ReplicationSearchOps,
    Updates,
    SearchDocuments,
    SearchDocument,
    SearchRevokePrefix,
    SearchQuery,
    SignalsStream,
    Ws,
}

/// Template of each route, in the server's `{param}` / `{*rest}` syntax.
const TEMPLATES: &[(RouteId, &str)] = &[
    (RouteId::Health, "/v2/health"),
    (RouteId::Metrics, "/metrics"),
    (RouteId::LeasesRenew, "/v2/leases/renew"),
    (RouteId::Checkpoint, "/v2/checkpoint"),
    (RouteId::CheckpointCold, "/v2/checkpoint/cold"),
    (RouteId::Kv, "/v2/kv/{ns}/{*key}"),
    (RouteId::Tx, "/v2/tx"),
    (RouteId::GraphOwner, "/v2/index/graph/owner/{ns}/{*key}"),
    (RouteId::GraphOwners, GRAPH_OWNERS_ROUTE),
    (RouteId::RecordPatch, "/v2/record/patch"),
    (RouteId::AnchorRevision, "/v2/anchor/revision"),
    (RouteId::AnchorManifest, "/v2/anchor/manifest"),
    (RouteId::AnchorSelect, "/v2/anchor/select"),
    (RouteId::AnchorResolve, "/v2/anchor/resolve"),
    (RouteId::AnchorSelectors, "/v2/anchor/selectors"),
    (RouteId::GraphCapabilities, "/v2/graph/capabilities"),
    (RouteId::GraphSelect, "/v2/graph/select"),
    (RouteId::GraphChain, "/v2/graph/chain"),
    (RouteId::ScanPrefix, "/v2/scan/prefix"),
    (RouteId::ScanRange, "/v2/scan/range"),
    (RouteId::OrderedQuery, "/v2/index/ordered/query"),
    (RouteId::GraphNeighbors, "/v2/index/graph/neighbors"),
    (RouteId::GraphPostings, "/v2/index/graph/postings"),
    (
        RouteId::GraphBatchNeighbors,
        "/v2/index/graph/batch-neighbors",
    ),
    (RouteId::GraphBfs, "/v2/index/graph/bfs"),
    (RouteId::Blobs, "/v2/blobs/{ns}"),
    (RouteId::Blob, "/v2/blobs/{ns}/{sha256}"),
    (RouteId::BlobPlaceCold, "/v2/blobs/{ns}/{sha256}/place-cold"),
    (RouteId::LeasesAcquire, "/v2/leases/acquire"),
    (RouteId::LeasesRelease, "/v2/leases/release"),
    (RouteId::LeasesValidate, "/v2/leases/validate"),
    (RouteId::Lease, "/v2/leases/{ns}/{*resource}"),
    (RouteId::Collections, "/v2/catalog/collections"),
    (RouteId::Namespaces, "/v2/namespaces"),
    (RouteId::Collection, "/v2/catalog/collections/{ns}"),
    (
        RouteId::CollectionIndexes,
        "/v2/catalog/collections/{ns}/indexes",
    ),
    (
        RouteId::CollectionVersion,
        "/v2/catalog/collections/{ns}/versions/{ver}",
    ),
    (
        RouteId::MigrationBegin,
        "/v2/catalog/collections/{ns}/migrations/begin",
    ),
    (
        RouteId::MigrationAdvance,
        "/v2/catalog/collections/{ns}/migrations/advance",
    ),
    (
        RouteId::MigrationReverseShadow,
        "/v2/catalog/collections/{ns}/migrations/reverse-shadow",
    ),
    (
        RouteId::MigrationRollback,
        "/v2/catalog/collections/{ns}/migrations/rollback",
    ),
    (
        RouteId::MigrationContract,
        "/v2/catalog/collections/{ns}/migrations/contract",
    ),
    (
        RouteId::MigrationCommit,
        "/v2/catalog/collections/{ns}/migrations/commit",
    ),
    (
        RouteId::MigrationAbort,
        "/v2/catalog/collections/{ns}/migrations/abort",
    ),
    (RouteId::NamespaceDigest, "/v2/namespaces/{ns}/digest"),
    (RouteId::AdminRole, "/v2/admin/role"),
    (RouteId::AdminAuth, "/v2/admin/auth"),
    (RouteId::AdminMaintenance, "/v2/admin/maintenance"),
    (RouteId::ReplicationApply, "/v2/replication/apply"),
    (RouteId::ReplicationBlobs, "/v2/replication/blobs/{ns}"),
    (RouteId::ReplicationLeases, "/v2/replication/leases"),
    (RouteId::ReplicationCatalog, "/v2/replication/catalog/{ns}"),
    (RouteId::ReplicationSearchOps, "/v2/replication/search_ops"),
    (RouteId::Updates, "/v2/updates"),
    (RouteId::SearchDocuments, "/v2/search/documents"),
    (
        RouteId::SearchDocument,
        "/v2/search/documents/{ns}/{*doc_id}",
    ),
    (RouteId::SearchRevokePrefix, "/v2/search/revoke-prefix"),
    (RouteId::SearchQuery, "/v2/search/query"),
    (RouteId::SignalsStream, "/v2/signals/{ns}/stream"),
    (RouteId::Ws, "/v2/ws"),
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Verb {
    Get,
    Head,
    Post,
    Put,
    Delete,
}

impl Verb {
    fn of(method: &Method) -> Option<Self> {
        match *method {
            Method::GET => Some(Self::Get),
            Method::HEAD => Some(Self::Head),
            Method::POST => Some(Self::Post),
            Method::PUT => Some(Self::Put),
            Method::DELETE => Some(Self::Delete),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RowClass {
    Is(EffectClass),
    /// `POST /v2/anchor/select` writes only when its body asks to store the selector.
    ReadUnlessStored,
}

#[derive(Clone, Copy, Debug)]
struct Row {
    verb: Verb,
    route: RouteId,
    class: RowClass,
    replay: Replay,
}

const fn row(verb: Verb, route: RouteId, class: EffectClass, replay: Replay) -> Row {
    Row {
        verb,
        route,
        class: RowClass::Is(class),
        replay,
    }
}

/// One row per registered `(method, template)`. Rows of refused routes still record their class
/// and replay rule: the router's own upstream calls use some of them.
const ROWS: &[Row] = {
    use EffectClass::{BlobWrite, KvAtomic, KvDelete, KvPut, OtherWrite, Read, Tx};
    use Replay::{Always, Never, WithIdempotencyKey};
    use RouteId as R;
    use Verb::{Delete, Get, Head, Post, Put};
    &[
        row(Get, R::Health, Read, Always),
        row(Get, R::Metrics, Read, Always),
        row(Post, R::LeasesRenew, OtherWrite, Never),
        row(Post, R::Checkpoint, OtherWrite, Never),
        row(Post, R::CheckpointCold, OtherWrite, Never),
        row(Get, R::Kv, Read, Always),
        row(Post, R::Kv, KvAtomic, WithIdempotencyKey),
        row(Put, R::Kv, KvPut, WithIdempotencyKey),
        row(Delete, R::Kv, KvDelete, WithIdempotencyKey),
        row(Post, R::Tx, Tx, WithIdempotencyKey),
        row(Put, R::GraphOwner, KvPut, WithIdempotencyKey),
        row(Post, R::GraphOwners, Tx, WithIdempotencyKey),
        row(Post, R::RecordPatch, OtherWrite, Never),
        row(Post, R::AnchorRevision, OtherWrite, Never),
        row(Post, R::AnchorManifest, Read, Never),
        Row {
            verb: Post,
            route: R::AnchorSelect,
            class: RowClass::ReadUnlessStored,
            replay: Never,
        },
        row(Post, R::AnchorResolve, Read, Never),
        row(Post, R::AnchorSelectors, Read, Never),
        row(Get, R::GraphCapabilities, Read, Always),
        row(Post, R::GraphSelect, Read, Never),
        row(Post, R::GraphChain, Tx, WithIdempotencyKey),
        row(Post, R::ScanPrefix, Read, Never),
        row(Post, R::ScanRange, Read, Never),
        row(Post, R::OrderedQuery, Read, Never),
        row(Post, R::GraphNeighbors, Read, Never),
        row(Post, R::GraphPostings, Read, Never),
        row(Post, R::GraphBatchNeighbors, Read, Never),
        row(Post, R::GraphBfs, Read, Never),
        // Content-addressed: a resent PUT stores the same bytes.
        row(Put, R::Blobs, BlobWrite, Always),
        row(Get, R::Blobs, Read, Always),
        row(Get, R::Blob, Read, Always),
        row(Head, R::Blob, Read, Always),
        row(Post, R::BlobPlaceCold, BlobWrite, Never),
        row(Post, R::LeasesAcquire, OtherWrite, Never),
        row(Post, R::LeasesRelease, OtherWrite, Never),
        row(Post, R::LeasesValidate, Read, Never),
        row(Get, R::Lease, Read, Always),
        row(Get, R::Collections, Read, Always),
        row(Get, R::Namespaces, Read, Always),
        row(Post, R::Collections, OtherWrite, Never),
        row(Get, R::Collection, Read, Always),
        row(Post, R::CollectionIndexes, OtherWrite, Never),
        row(Get, R::CollectionVersion, Read, Always),
        row(Post, R::MigrationBegin, OtherWrite, Never),
        row(Post, R::MigrationAdvance, OtherWrite, Never),
        row(Post, R::MigrationReverseShadow, OtherWrite, Never),
        row(Post, R::MigrationRollback, OtherWrite, Never),
        row(Post, R::MigrationContract, OtherWrite, Never),
        row(Post, R::MigrationCommit, OtherWrite, Never),
        row(Post, R::MigrationAbort, OtherWrite, Never),
        row(Post, R::NamespaceDigest, Read, Never),
        row(Post, R::AdminRole, OtherWrite, Never),
        row(Post, R::AdminAuth, OtherWrite, Never),
        row(Post, R::AdminMaintenance, OtherWrite, Never),
        row(Post, R::ReplicationApply, OtherWrite, Always),
        row(Put, R::ReplicationBlobs, OtherWrite, Always),
        row(Get, R::ReplicationLeases, Read, Always),
        row(Post, R::ReplicationLeases, OtherWrite, Always),
        row(Get, R::ReplicationCatalog, Read, Always),
        row(Put, R::ReplicationCatalog, OtherWrite, Always),
        row(Post, R::ReplicationSearchOps, OtherWrite, Always),
        row(Get, R::Updates, Read, Always),
        row(Post, R::SearchDocuments, OtherWrite, Never),
        row(Delete, R::SearchDocument, OtherWrite, Never),
        row(Post, R::SearchRevokePrefix, OtherWrite, Never),
        row(Post, R::SearchQuery, Read, Never),
        row(Get, R::SignalsStream, Read, Always),
        row(Get, R::Ws, Read, Always),
    ]
};

/// A path matched to its registered template, with up to two captured raw parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct RouteMatch<'p> {
    pub(super) route: RouteId,
    pub(super) params: [&'p str; 2],
}

/// Find the registered template `path` instantiates. Segments compare exactly, so the caller
/// chooses the path form: decoded and lowercased in the proxy, raw for upstream and extraction.
pub(super) fn lookup(path: &str) -> Option<RouteMatch<'_>> {
    TEMPLATES.iter().find_map(|&(route, template)| {
        match_template(template, path).map(|params| RouteMatch { route, params })
    })
}

/// A `{param}` takes one non-empty segment and a trailing `{*rest}` the non-empty remainder.
fn match_template<'p>(template: &str, path: &'p str) -> Option<[&'p str; 2]> {
    let mut rest = Some(path.strip_prefix('/')?);
    let mut params = [""; 2];
    let mut captured = 0;
    for segment in template.strip_prefix('/')?.split('/') {
        let remaining = rest?;
        let value = if segment.starts_with("{*") {
            rest = None;
            remaining
        } else {
            let (head, tail) = match remaining.split_once('/') {
                Some((head, tail)) => (head, Some(tail)),
                None => (remaining, None),
            };
            rest = tail;
            head
        };
        if segment.starts_with('{') {
            if value.is_empty() {
                return None;
            }
            *params.get_mut(captured)? = value;
            captured += 1;
        } else if segment != value {
            return None;
        }
    }
    rest.is_none().then_some(params)
}

fn row_for(method: &Method, route: RouteId) -> Option<&'static Row> {
    let verb = Verb::of(method)?;
    ROWS.iter()
        .find(|row| row.verb == verb && row.route == route)
}

fn is_safe_method(method: &Method) -> bool {
    matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS)
}

/// Disposition of a normalized path, for any method. Prefixes cover unregistered paths too.
pub(super) fn disposition(path: &str) -> Disposition {
    let trimmed = path.trim_end_matches('/');
    if trimmed == "/v2/admin"
        || trimmed.starts_with("/v2/admin/")
        || trimmed == "/v2/checkpoint"
        || trimmed == "/v2/replication"
        || trimmed.starts_with("/v2/replication/")
    {
        Disposition::BlockedControlPlane
    } else if trimmed == "/v2/updates" {
        Disposition::UpdatesRead
    } else if trimmed == "/v2/ws" {
        Disposition::UnsupportedStreaming
    } else if trimmed.starts_with("/v2/signals/") && trimmed.ends_with("/stream") {
        Disposition::SignalStream
    } else {
        Disposition::Proxied
    }
}

/// Effect class of a request on its normalized path.
pub(super) fn effect_class(method: &Method, path: &str, body: &[u8]) -> EffectClass {
    if is_safe_method(method) {
        return EffectClass::Read;
    }
    let row = lookup(path).and_then(|found| row_for(method, found.route));
    match row.map(|row| row.class) {
        Some(RowClass::Is(class)) => class,
        Some(RowClass::ReadUnlessStored) if !anchor_select_stores(body) => EffectClass::Read,
        Some(RowClass::ReadUnlessStored) | None => EffectClass::OtherWrite,
    }
}

/// A body that does not parse counts as storing, so a successful response can never skip the
/// parity bookkeeping.
fn anchor_select_stores(body: &[u8]) -> bool {
    #[derive(Deserialize)]
    struct SelectStore {
        #[serde(default)]
        store: bool,
    }
    serde_json::from_slice::<SelectStore>(body).map_or(true, |s| s.store)
}

/// Whether an upstream request on its raw path may be resent on a fresh connection.
pub(super) fn replay_allowed(method: &Method, path: &str, headers: &HeaderMap) -> bool {
    if is_safe_method(method) {
        return true;
    }
    let row = lookup(path).and_then(|found| row_for(method, found.route));
    match row.map_or(Replay::Never, |row| row.replay) {
        Replay::Always => true,
        Replay::WithIdempotencyKey => headers.contains_key("x-membus-idempotency-key"),
        Replay::Never => false,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use axum::http::HeaderValue;

    use super::*;

    // BEGIN GOLDEN
    // Golden route-effect matrix (C-PARITY / C-UNKNOWN). The same block runs against the base
    // functions on the parent tree (control) and against this module on the candidate.
    //
    // (method, raw path, normalized path, body, disposition, effect class,
    //  synthesizes key, replay without key, replay with key)
    type Case = (
        &'static str,
        &'static str,
        &'static str,
        &'static [u8],
        &'static str,
        &'static str,
        bool,
        bool,
        bool,
    );
    /// (effect class, synthesizes key, replay without key, replay with key)
    type Columns = (&'static str, bool, bool, bool);

    /// One sample path per registered (method, template) pair: 59.
    const REGISTERED: &[Case] = &[
        ("DELETE", "/v2/kv/ns/dir/k", "/v2/kv/ns/dir/k", b"", "proxied", "KvDelete", true, false, true),
        ("DELETE", "/v2/search/documents/ns/doc/1", "/v2/search/documents/ns/doc/1", b"", "proxied", "OtherWrite", false, false, false),
        ("GET", "/metrics", "/metrics", b"", "proxied", "Read", false, true, true),
        ("GET", "/v2/blobs/ns", "/v2/blobs/ns", b"", "proxied", "Read", false, true, true),
        ("GET", "/v2/blobs/ns/e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "/v2/blobs/ns/e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", b"", "proxied", "Read", false, true, true),
        ("GET", "/v2/catalog/collections", "/v2/catalog/collections", b"", "proxied", "Read", false, true, true),
        ("GET", "/v2/catalog/collections/ns", "/v2/catalog/collections/ns", b"", "proxied", "Read", false, true, true),
        ("GET", "/v2/catalog/collections/ns/versions/3", "/v2/catalog/collections/ns/versions/3", b"", "proxied", "Read", false, true, true),
        ("GET", "/v2/graph/capabilities", "/v2/graph/capabilities", b"", "proxied", "Read", false, true, true),
        ("GET", "/v2/health", "/v2/health", b"", "proxied", "Read", false, true, true),
        ("GET", "/v2/kv/ns/dir/k", "/v2/kv/ns/dir/k", b"", "proxied", "Read", false, true, true),
        ("GET", "/v2/leases/ns/res/1", "/v2/leases/ns/res/1", b"", "proxied", "Read", false, true, true),
        ("GET", "/v2/namespaces", "/v2/namespaces", b"", "proxied", "Read", false, true, true),
        ("GET", "/v2/signals/ns/stream", "/v2/signals/ns/stream", b"", "signal-stream", "Read", false, true, true),
        ("GET", "/v2/updates", "/v2/updates", b"", "updates-read", "Read", false, true, true),
        ("GET", "/v2/ws", "/v2/ws", b"", "streaming-501", "Read", false, true, true),
        ("HEAD", "/v2/blobs/ns/e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "/v2/blobs/ns/e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", b"", "proxied", "Read", false, true, true),
        ("POST", "/v2/admin/role", "/v2/admin/role", b"", "blocked-403", "OtherWrite", false, false, false),
        ("POST", "/v2/anchor/manifest", "/v2/anchor/manifest", b"", "proxied", "Read", false, false, false),
        ("POST", "/v2/anchor/resolve", "/v2/anchor/resolve", b"", "proxied", "Read", false, false, false),
        ("POST", "/v2/anchor/revision", "/v2/anchor/revision", b"", "proxied", "OtherWrite", false, false, false),
        ("POST", "/v2/anchor/select", "/v2/anchor/select", b"{}", "proxied", "Read", false, false, false),
        ("POST", "/v2/anchor/selectors", "/v2/anchor/selectors", b"", "proxied", "Read", false, false, false),
        ("POST", "/v2/blobs/ns/e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855/place-cold", "/v2/blobs/ns/e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855/place-cold", b"", "proxied", "BlobWrite", true, false, false),
        ("POST", "/v2/catalog/collections", "/v2/catalog/collections", b"", "proxied", "OtherWrite", false, false, false),
        ("POST", "/v2/catalog/collections/ns/indexes", "/v2/catalog/collections/ns/indexes", b"", "proxied", "OtherWrite", false, false, false),
        ("POST", "/v2/catalog/collections/ns/migrations/abort", "/v2/catalog/collections/ns/migrations/abort", b"", "proxied", "OtherWrite", false, false, false),
        ("POST", "/v2/catalog/collections/ns/migrations/advance", "/v2/catalog/collections/ns/migrations/advance", b"", "proxied", "OtherWrite", false, false, false),
        ("POST", "/v2/catalog/collections/ns/migrations/begin", "/v2/catalog/collections/ns/migrations/begin", b"", "proxied", "OtherWrite", false, false, false),
        ("POST", "/v2/catalog/collections/ns/migrations/commit", "/v2/catalog/collections/ns/migrations/commit", b"", "proxied", "OtherWrite", false, false, false),
        ("POST", "/v2/catalog/collections/ns/migrations/contract", "/v2/catalog/collections/ns/migrations/contract", b"", "proxied", "OtherWrite", false, false, false),
        ("POST", "/v2/catalog/collections/ns/migrations/reverse-shadow", "/v2/catalog/collections/ns/migrations/reverse-shadow", b"", "proxied", "OtherWrite", false, false, false),
        ("POST", "/v2/catalog/collections/ns/migrations/rollback", "/v2/catalog/collections/ns/migrations/rollback", b"", "proxied", "OtherWrite", false, false, false),
        ("POST", "/v2/checkpoint", "/v2/checkpoint", b"", "blocked-403", "OtherWrite", false, false, false),
        ("POST", "/v2/checkpoint/cold", "/v2/checkpoint/cold", b"", "proxied", "OtherWrite", false, false, false),
        ("POST", "/v2/graph/chain", "/v2/graph/chain", b"", "proxied", "Tx", true, false, true),
        ("POST", "/v2/graph/select", "/v2/graph/select", b"", "proxied", "Read", false, false, false),
        ("POST", "/v2/index/graph/batch-neighbors", "/v2/index/graph/batch-neighbors", b"", "proxied", "Read", false, false, false),
        ("POST", "/v2/index/graph/bfs", "/v2/index/graph/bfs", b"", "proxied", "Read", false, false, false),
        ("POST", "/v2/index/graph/neighbors", "/v2/index/graph/neighbors", b"", "proxied", "Read", false, false, false),
        ("POST", "/v2/index/graph/owners", "/v2/index/graph/owners", b"", "proxied", "Tx", true, false, true),
        ("POST", "/v2/index/graph/postings", "/v2/index/graph/postings", b"", "proxied", "Read", false, false, false),
        ("POST", "/v2/index/ordered/query", "/v2/index/ordered/query", b"", "proxied", "Read", false, false, false),
        ("POST", "/v2/kv/ns/dir/k", "/v2/kv/ns/dir/k", b"", "proxied", "KvAtomic", true, false, true),
        ("POST", "/v2/leases/acquire", "/v2/leases/acquire", b"", "proxied", "OtherWrite", false, false, false),
        ("POST", "/v2/leases/release", "/v2/leases/release", b"", "proxied", "OtherWrite", false, false, false),
        ("POST", "/v2/leases/renew", "/v2/leases/renew", b"", "proxied", "OtherWrite", false, false, false),
        ("POST", "/v2/leases/validate", "/v2/leases/validate", b"", "proxied", "Read", false, false, false),
        ("POST", "/v2/namespaces/ns/digest", "/v2/namespaces/ns/digest", b"", "proxied", "Read", false, false, false),
        ("POST", "/v2/record/patch", "/v2/record/patch", b"", "proxied", "OtherWrite", false, false, false),
        ("POST", "/v2/replication/apply", "/v2/replication/apply", b"", "blocked-403", "OtherWrite", false, true, true),
        ("POST", "/v2/scan/prefix", "/v2/scan/prefix", b"", "proxied", "Read", false, false, false),
        ("POST", "/v2/scan/range", "/v2/scan/range", b"", "proxied", "Read", false, false, false),
        ("POST", "/v2/search/documents", "/v2/search/documents", b"", "proxied", "OtherWrite", false, false, false),
        ("POST", "/v2/search/query", "/v2/search/query", b"", "proxied", "Read", false, false, false),
        ("POST", "/v2/search/revoke-prefix", "/v2/search/revoke-prefix", b"", "proxied", "OtherWrite", false, false, false),
        ("POST", "/v2/tx", "/v2/tx", b"", "proxied", "Tx", true, false, true),
        ("PUT", "/v2/blobs/ns", "/v2/blobs/ns", b"", "proxied", "BlobWrite", true, true, true),
        ("PUT", "/v2/index/graph/owner/ns/dir/k", "/v2/index/graph/owner/ns/dir/k", b"", "proxied", "KvPut", true, false, true),
        ("PUT", "/v2/kv/ns/dir/k", "/v2/kv/ns/dir/k", b"", "proxied", "KvPut", true, false, true),
        ("PUT", "/v2/replication/blobs/ns", "/v2/replication/blobs/ns", b"", "blocked-403", "OtherWrite", false, true, true),
    ];

    /// `POST /v2/anchor/select` computes a selector unless the body asks to store it.
    const BODY_CASES: &[Case] = &[
        (
            "POST",
            "/v2/anchor/select",
            "/v2/anchor/select",
            b"{}",
            "proxied",
            "Read",
            false,
            false,
            false,
        ),
        (
            "POST",
            "/v2/anchor/select",
            "/v2/anchor/select",
            br#"{"store":true}"#,
            "proxied",
            "OtherWrite",
            false,
            false,
            false,
        ),
        (
            "POST",
            "/v2/anchor/select",
            "/v2/anchor/select",
            b"not json",
            "proxied",
            "OtherWrite",
            false,
            false,
            false,
        ),
    ];

    /// The proxy classifies the decoded, lowercased path; upstream replay reads the raw path.
    const PATH_FORM_CASES: &[Case] = &[
        (
            "PUT",
            "/v2/KV/ns/k",
            "/v2/kv/ns/k",
            b"",
            "proxied",
            "KvPut",
            true,
            false,
            false,
        ),
        (
            "POST",
            "/v2/Anchor/Select",
            "/v2/anchor/select",
            b"{}",
            "proxied",
            "Read",
            false,
            false,
            false,
        ),
        (
            "PUT",
            "/v2/kv/n%73/k",
            "/v2/kv/ns/k",
            b"",
            "proxied",
            "KvPut",
            true,
            false,
            true,
        ),
        (
            "POST", "/v2/tx/", "/v2/tx", b"", "proxied", "Tx", true, false, false,
        ),
    ];

    /// Unregistered requests whose outcome is the same at base and after the boundary.
    const UNREGISTERED_CASES: &[Case] = &[
        ("GET", "/", "/", b"", "proxied", "Read", false, true, true),
        (
            "GET", "/v2/nope", "/v2/nope", b"", "proxied", "Read", false, true, true,
        ),
        (
            "HEAD",
            "/v2/kv/ns",
            "/v2/kv/ns",
            b"",
            "proxied",
            "Read",
            false,
            true,
            true,
        ),
        (
            "OPTIONS", "/v2/tx", "/v2/tx", b"", "proxied", "Read", false, true, true,
        ),
        (
            "GET",
            "/v2/admin",
            "/v2/admin",
            b"",
            "blocked-403",
            "Read",
            false,
            true,
            true,
        ),
        (
            "POST",
            "/v2/admin/anything",
            "/v2/admin/anything",
            b"",
            "blocked-403",
            "OtherWrite",
            false,
            false,
            false,
        ),
        (
            "POST",
            "/v2/admin/",
            "/v2/admin",
            b"",
            "blocked-403",
            "OtherWrite",
            false,
            false,
            false,
        ),
        (
            "POST",
            "/v2/replication",
            "/v2/replication",
            b"",
            "blocked-403",
            "OtherWrite",
            false,
            false,
            false,
        ),
        (
            "PUT",
            "/v2/replication/x/y",
            "/v2/replication/x/y",
            b"",
            "blocked-403",
            "OtherWrite",
            false,
            false,
            false,
        ),
        (
            "POST",
            "/v2/checkpoint/",
            "/v2/checkpoint",
            b"",
            "blocked-403",
            "OtherWrite",
            false,
            false,
            false,
        ),
        (
            "GET",
            "/v2/ws/",
            "/v2/ws",
            b"",
            "streaming-501",
            "Read",
            false,
            true,
            true,
        ),
        (
            "GET",
            "/v2/signals/a/b/stream",
            "/v2/signals/a/b/stream",
            b"",
            "signal-stream",
            "Read",
            false,
            true,
            true,
        ),
        (
            "POST",
            "/v2/signals/ns/stream",
            "/v2/signals/ns/stream",
            b"",
            "signal-stream",
            "OtherWrite",
            false,
            false,
            false,
        ),
        (
            "PATCH",
            "/v2/kv/ns/k",
            "/v2/kv/ns/k",
            b"",
            "proxied",
            "OtherWrite",
            false,
            false,
            false,
        ),
        (
            "DELETE",
            "/v2/unknown",
            "/v2/unknown",
            b"",
            "proxied",
            "OtherWrite",
            false,
            false,
            false,
        ),
        (
            "POST",
            "/v2/nope",
            "/v2/nope",
            b"",
            "proxied",
            "OtherWrite",
            false,
            false,
            false,
        ),
        (
            "POST",
            "/v2/leases/acquire/x",
            "/v2/leases/acquire/x",
            b"",
            "proxied",
            "OtherWrite",
            false,
            false,
            false,
        ),
    ];

    /// Declared delta D-UNREG: unregistered requests that base classified by prefix. The primary
    /// answers each 404/405. (method, raw path, normalized path, body, disposition, base, boundary)
    type DUnregCase = (
        &'static str,
        &'static str,
        &'static str,
        &'static [u8],
        &'static str,
        Columns,
        Columns,
    );
    const D_UNREG_CASES: &[DUnregCase] = &[
        (
            "PUT",
            "/v2/kv/ns",
            "/v2/kv/ns",
            b"",
            "proxied",
            ("KvPut", true, false, true),
            ("OtherWrite", false, false, false),
        ),
        (
            "PUT",
            "/v2/kv/ns/",
            "/v2/kv/ns",
            b"",
            "proxied",
            ("KvPut", true, false, true),
            ("OtherWrite", false, false, false),
        ),
        (
            "DELETE",
            "/v2/kv/ns",
            "/v2/kv/ns",
            b"",
            "proxied",
            ("KvDelete", true, false, true),
            ("OtherWrite", false, false, false),
        ),
        (
            "POST",
            "/v2/kv/ns",
            "/v2/kv/ns",
            b"",
            "proxied",
            ("KvAtomic", true, false, true),
            ("OtherWrite", false, false, false),
        ),
        (
            "PUT",
            "/v2/index/graph/owner/ns",
            "/v2/index/graph/owner/ns",
            b"",
            "proxied",
            ("KvPut", true, false, true),
            ("OtherWrite", false, false, false),
        ),
        (
            "POST",
            "/v2/blobs/ns",
            "/v2/blobs/ns",
            b"",
            "proxied",
            ("BlobWrite", true, false, false),
            ("OtherWrite", false, false, false),
        ),
        (
            "PUT",
            "/v2/blobs/ns/e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "/v2/blobs/ns/e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            b"",
            "proxied",
            ("BlobWrite", true, true, true),
            ("OtherWrite", false, false, false),
        ),
        (
            "PUT",
            "/v2/blobs",
            "/v2/blobs",
            b"",
            "proxied",
            ("BlobWrite", true, false, false),
            ("OtherWrite", false, false, false),
        ),
        (
            "PUT",
            "/v2/blobsx/ns",
            "/v2/blobsx/ns",
            b"",
            "proxied",
            ("BlobWrite", true, false, false),
            ("OtherWrite", false, false, false),
        ),
        (
            "PUT",
            "/v2/replication/blobs/ns/extra",
            "/v2/replication/blobs/ns/extra",
            b"",
            "blocked-403",
            ("OtherWrite", false, true, true),
            ("OtherWrite", false, false, false),
        ),
        (
            "POST",
            "/v2/namespaces/digest",
            "/v2/namespaces/digest",
            b"",
            "proxied",
            ("Read", false, false, false),
            ("OtherWrite", false, false, false),
        ),
        (
            "POST",
            "/v2/namespaces/a/b/digest",
            "/v2/namespaces/a/b/digest",
            b"",
            "proxied",
            ("Read", false, false, false),
            ("OtherWrite", false, false, false),
        ),
    ];
    // END GOLDEN

    fn method(name: &str) -> Method {
        Method::from_bytes(name.as_bytes()).expect("method")
    }

    fn disposition_name(path: &str) -> &'static str {
        match disposition(path) {
            Disposition::Proxied => "proxied",
            Disposition::BlockedControlPlane => "blocked-403",
            Disposition::UnsupportedStreaming => "streaming-501",
            Disposition::SignalStream => "signal-stream",
            Disposition::UpdatesRead => "updates-read",
        }
    }

    fn proxy_columns(m: &str, normalized: &str, body: &[u8]) -> (&'static str, String, bool) {
        let class = effect_class(&method(m), normalized, body);
        (
            disposition_name(normalized),
            format!("{class:?}"),
            class.synthesizes_idempotency_key(),
        )
    }

    fn replay_columns(m: &str, raw: &str) -> (bool, bool) {
        let mut headers = HeaderMap::new();
        let without = replay_allowed(&method(m), raw, &headers);
        headers.insert("x-membus-idempotency-key", HeaderValue::from_static("k"));
        (without, replay_allowed(&method(m), raw, &headers))
    }

    #[test]
    fn boundary_matches_the_golden_matrix() {
        assert_eq!(REGISTERED.len(), 61);
        for &(m, raw, normalized, body, disp, class, synth, without, with) in REGISTERED
            .iter()
            .chain(BODY_CASES)
            .chain(PATH_FORM_CASES)
            .chain(UNREGISTERED_CASES)
        {
            assert_eq!(
                proxy_columns(m, normalized, body),
                (disp, class.to_owned(), synth),
                "{m} {normalized}"
            );
            assert_eq!(replay_columns(m, raw), (without, with), "{m} {raw}");
        }
    }

    #[test]
    fn unregistered_prefix_matches_take_the_declared_d_unreg_outcome() {
        for &(m, raw, normalized, body, disp, _base, (class, synth, without, with)) in D_UNREG_CASES
        {
            assert_eq!(
                proxy_columns(m, normalized, body),
                (disp, class.to_owned(), synth),
                "{m} {normalized}"
            );
            assert_eq!(replay_columns(m, raw), (without, with), "{m} {raw}");
        }
    }

    #[test]
    fn every_golden_sample_names_exactly_one_template() {
        for &(_, raw, normalized, ..) in REGISTERED {
            for path in [raw, normalized] {
                let matches = TEMPLATES
                    .iter()
                    .filter(|(_, template)| match_template(template, path).is_some())
                    .count();
                assert_eq!(matches, 1, "{path}");
            }
        }
    }

    #[test]
    fn lookup_captures_raw_parameters() {
        let found = lookup("/v2/blobs/n%41s").expect("blobs");
        assert_eq!(found.route, RouteId::Blobs);
        assert_eq!(found.params, ["n%41s", ""]);
        let found = lookup("/v2/kv/ns/a//b").expect("kv");
        assert_eq!((found.route, found.params), (RouteId::Kv, ["ns", "a//b"]));
        for path in [
            "/v2/blobs/ns/",
            "/v2/kv/ns",
            "/v2/kv/ns/",
            "/v2/tx/",
            "v2/tx",
            "",
        ] {
            assert_eq!(lookup(path).map(|m| m.route), None, "{path}");
        }
        assert_eq!(
            lookup(GRAPH_OWNERS_ROUTE).map(|m| m.route),
            Some(RouteId::GraphOwners)
        );
    }

    #[test]
    fn write_replay_requires_a_route_that_honors_the_key() {
        let mut headers = HeaderMap::new();
        assert!(!replay_allowed(&Method::PUT, "/v2/kv/ns/key", &headers));
        headers.insert(
            "x-membus-idempotency-key",
            HeaderValue::from_static("test-key"),
        );
        for (method, path) in [
            (Method::PUT, "/v2/kv/ns/key"),
            (Method::DELETE, "/v2/kv/ns/key"),
            (Method::POST, "/v2/kv/ns/key"),
            (Method::POST, "/v2/tx"),
            (Method::POST, "/v2/graph/chain"),
            (Method::PUT, "/v2/index/graph/owner/ns/key"),
            (Method::POST, GRAPH_OWNERS_ROUTE),
        ] {
            assert!(replay_allowed(&method, path, &headers), "{method} {path}");
        }
        assert!(!replay_allowed(
            &Method::POST,
            "/v2/leases/acquire",
            &headers
        ));
        assert!(!replay_allowed(&Method::DELETE, "/v2/unknown", &headers));
    }

    #[test]
    fn table_rows_are_unique_and_every_template_has_one() {
        let mut pairs = BTreeSet::new();
        for row in ROWS {
            assert!(
                pairs.insert((format!("{:?}", row.verb), format!("{:?}", row.route))),
                "duplicate row {row:?}"
            );
        }
        let mut routes = BTreeSet::new();
        for (route, _) in TEMPLATES {
            assert!(
                routes.insert(format!("{route:?}")),
                "duplicate template {route:?}"
            );
            assert!(
                ROWS.iter().any(|row| row.route == *route),
                "{route:?} has no row"
            );
        }
    }

    // --- C-COMPLETE: the table against the registrations in routes.rs, parsed as source ---

    const ROUTES_RS: &str = include_str!("../transport/http/routes.rs");
    const GRAPH_WRITE_RS: &str = include_str!("../transport/http/graph_write.rs");
    const ROUTE_FNS: [&str; 4] = [
        "health_routes",
        "renewal_routes",
        "control_routes",
        "data_routes",
    ];
    const METHOD_FNS: [&str; 5] = ["get", "head", "post", "put", "delete"];
    /// Registration forms the parser does not model; meeting one fails the check.
    const UNMODELLED: [&str; 12] = [
        "any",
        "on",
        "any_service",
        "on_service",
        "get_service",
        "head_service",
        "post_service",
        "put_service",
        "delete_service",
        "patch",
        "options",
        "trace",
    ];

    #[derive(Clone, Debug, PartialEq, Eq)]
    enum Tok {
        Ident(String),
        Str(String),
        Punct(char),
    }

    /// Minimal Rust lexer: identifiers, string literals (plain and raw), punctuation; comments
    /// and other literals are skipped.
    fn lex(src: &str) -> Vec<Tok> {
        let chars: Vec<char> = src.chars().collect();
        let mut out = Vec::new();
        let mut i = 0;
        while i < chars.len() {
            let c = chars[i];
            let next = chars.get(i + 1).copied();
            if c.is_whitespace() {
                i += 1;
            } else if c == '/' && next == Some('/') {
                while i < chars.len() && chars[i] != '\n' {
                    i += 1;
                }
            } else if c == '/' && next == Some('*') {
                let mut depth = 0;
                while i < chars.len() {
                    if chars[i] == '/' && chars.get(i + 1) == Some(&'*') {
                        depth += 1;
                        i += 2;
                    } else if chars[i] == '*' && chars.get(i + 1) == Some(&'/') {
                        depth -= 1;
                        i += 2;
                        if depth == 0 {
                            break;
                        }
                    } else {
                        i += 1;
                    }
                }
            } else if c == 'r' && matches!(next, Some('"') | Some('#')) {
                let mut j = i + 1;
                let mut hashes = 0;
                while chars.get(j) == Some(&'#') {
                    hashes += 1;
                    j += 1;
                }
                if chars.get(j) != Some(&'"') {
                    out.push(Tok::Ident("r".to_owned()));
                    i += 1;
                    continue;
                }
                let close: String = std::iter::once('"')
                    .chain(std::iter::repeat_n('#', hashes))
                    .collect();
                let body_start = j + 1;
                let rest: String = chars[body_start..].iter().collect();
                let end = rest.find(&close).expect("unterminated raw string");
                out.push(Tok::Str(rest[..end].to_owned()));
                i = body_start + rest[..end].chars().count() + close.chars().count();
            } else if c == '"' {
                let mut value = String::new();
                i += 1;
                while chars[i] != '"' {
                    if chars[i] == '\\' {
                        i += 1;
                    }
                    value.push(chars[i]);
                    i += 1;
                }
                out.push(Tok::Str(value));
                i += 1;
            } else if c == '\'' {
                // A char literal ('x', '\n') or a lifetime ('a).
                if chars.get(i + 2) == Some(&'\'') {
                    i += 3;
                } else if next == Some('\\') {
                    // Skip the quote, the backslash and the escaped char, then the rest.
                    i += 3;
                    while chars[i] != '\'' {
                        i += 1;
                    }
                    i += 1;
                } else {
                    i += 1;
                }
            } else if c.is_alphanumeric() || c == '_' {
                let start = i;
                while i < chars.len() && (chars[i].is_alphanumeric() || chars[i] == '_') {
                    i += 1;
                }
                out.push(Tok::Ident(chars[start..i].iter().collect()));
            } else {
                out.push(Tok::Punct(c));
                i += 1;
            }
        }
        out
    }

    fn is_open(tok: &Tok) -> bool {
        matches!(tok, Tok::Punct('(' | '[' | '{'))
    }

    fn is_close(tok: &Tok) -> bool {
        matches!(tok, Tok::Punct(')' | ']' | '}'))
    }

    /// Index just past the delimiter group that opens at `open`.
    fn group_end(toks: &[Tok], open: usize) -> Result<usize, String> {
        let mut depth = 0usize;
        for (i, tok) in toks.iter().enumerate().skip(open) {
            if is_open(tok) {
                depth += 1;
            } else if is_close(tok) {
                depth -= 1;
                if depth == 0 {
                    return Ok(i + 1);
                }
            }
        }
        Err("unbalanced delimiters".to_owned())
    }

    /// Split a call's argument tokens at top-level commas.
    fn split_args(toks: &[Tok]) -> Vec<&[Tok]> {
        let mut args = Vec::new();
        let (mut depth, mut start) = (0usize, 0);
        for (i, tok) in toks.iter().enumerate() {
            if is_open(tok) {
                depth += 1;
            } else if is_close(tok) {
                depth -= 1;
            } else if depth == 0 && *tok == Tok::Punct(',') {
                args.push(&toks[start..i]);
                start = i + 1;
            }
        }
        if start < toks.len() {
            args.push(&toks[start..]);
        }
        args
    }

    fn string_consts(src: &str) -> Vec<(String, String)> {
        let toks = lex(src);
        let mut out = Vec::new();
        for (i, tok) in toks.iter().enumerate() {
            if *tok != Tok::Ident("const".to_owned()) {
                continue;
            }
            if let (Some(Tok::Ident(name)), Some(eq)) = (toks.get(i + 1), toks.get(i + 2..)) {
                let value = eq
                    .iter()
                    .take_while(|t| **t != Tok::Punct(';'))
                    .skip_while(|t| **t != Tok::Punct('='))
                    .skip(1)
                    .collect::<Vec<_>>();
                if let [Tok::Str(value)] = value.as_slice() {
                    out.push((name.clone(), value.clone()));
                }
            }
        }
        out
    }

    fn template_of(arg: &[Tok], consts: &[(String, String)]) -> Result<String, String> {
        match arg {
            [Tok::Str(template)] => Ok(template.clone()),
            [.., Tok::Ident(name)]
                if arg
                    .iter()
                    .all(|t| matches!(t, Tok::Ident(_) | Tok::Punct(':'))) =>
            {
                consts
                    .iter()
                    .find(|(n, _)| n == name)
                    .map(|(_, v)| v.clone())
                    .ok_or_else(|| format!("unresolved route constant {name}"))
            }
            _ => Err(format!("unrecognised route path argument {arg:?}")),
        }
    }

    /// Methods a method-router expression registers, read from its top-level
    /// `get(..)` / `.post(..)` calls; wrappers inside a call's arguments are skipped.
    fn methods_of(arg: &[Tok]) -> Result<Vec<String>, String> {
        let mut methods = Vec::new();
        let mut i = 0;
        while i < arg.len() {
            if let (Tok::Ident(name), Some(Tok::Punct('('))) = (&arg[i], arg.get(i + 1)) {
                if UNMODELLED.contains(&name.as_str()) {
                    return Err(format!("unmodelled method router `{name}`"));
                }
                if METHOD_FNS.contains(&name.as_str()) {
                    methods.push(name.to_ascii_uppercase());
                }
                i = group_end(arg, i + 1)?;
            } else if is_open(&arg[i]) {
                i = group_end(arg, i)?;
            } else {
                i += 1;
            }
        }
        if methods.is_empty() {
            return Err(format!("no method found in {arg:?}"));
        }
        Ok(methods)
    }

    /// Every `(METHOD, template)` registered by the three route functions of `routes_src`.
    fn registrations(
        routes_src: &str,
        graph_write_src: &str,
    ) -> Result<BTreeSet<(String, String)>, String> {
        let toks = lex(routes_src);
        let consts = string_consts(graph_write_src);
        let mut found = BTreeSet::new();
        for function in ROUTE_FNS {
            let starts: Vec<usize> = (0..toks.len().saturating_sub(1))
                .filter(|&i| {
                    toks[i] == Tok::Ident("fn".to_owned())
                        && toks[i + 1] == Tok::Ident(function.to_owned())
                })
                .collect();
            let [start] = starts.as_slice() else {
                return Err(format!(
                    "expected one `fn {function}`, found {}",
                    starts.len()
                ));
            };
            let open = (*start..toks.len())
                .find(|&i| toks[i] == Tok::Punct('{'))
                .ok_or("function body")?;
            let end = group_end(&toks, open)?;
            let body = &toks[open + 1..end - 1];
            let mut i = 0;
            while i < body.len() {
                match (&body[i], body.get(i + 1), body.get(i + 2)) {
                    (Tok::Punct('.'), Some(Tok::Ident(call)), Some(Tok::Punct('('))) => {
                        let close = group_end(body, i + 2)?;
                        if call != "route" {
                            return Err(format!(
                                "unmodelled registration `.{call}(` in {function}"
                            ));
                        }
                        let args = split_args(&body[i + 3..close - 1]);
                        let [path, router] = args.as_slice() else {
                            return Err(format!("`.route` with {} arguments", args.len()));
                        };
                        let template = template_of(path, &consts)?;
                        for method in methods_of(router)? {
                            if !found.insert((method.clone(), template.clone())) {
                                return Err(format!("{method} {template} registered twice"));
                            }
                        }
                        i = close;
                    }
                    _ => i += 1,
                }
            }
        }
        Ok(found)
    }

    fn template(route: RouteId) -> &'static str {
        TEMPLATES
            .iter()
            .find(|(id, _)| *id == route)
            .map(|(_, t)| *t)
            .expect("template")
    }

    fn table_pairs(rows: &[Row]) -> BTreeSet<(String, String)> {
        rows.iter()
            .map(|row| {
                (
                    format!("{:?}", row.verb).to_ascii_uppercase(),
                    template(row.route).to_owned(),
                )
            })
            .collect()
    }

    /// `Ok` when the table and the registrations name the same pairs, each row once.
    fn completeness(rows: &[Row], routes_src: &str) -> Result<(), String> {
        let registered = registrations(routes_src, GRAPH_WRITE_RS)?;
        let table = table_pairs(rows);
        if table.len() != rows.len() {
            return Err("duplicate table rows".to_owned());
        }
        let missing: Vec<_> = registered.difference(&table).collect();
        let unregistered: Vec<_> = table.difference(&registered).collect();
        if missing.is_empty() && unregistered.is_empty() {
            Ok(())
        } else {
            Err(format!(
                "rows missing for {missing:?}; rows for unregistered {unregistered:?}"
            ))
        }
    }

    #[test]
    fn every_registered_route_has_exactly_one_row() {
        completeness(ROWS, ROUTES_RS).unwrap();
        assert_eq!(
            registrations(ROUTES_RS, GRAPH_WRITE_RS).unwrap().len(),
            ROWS.len()
        );
    }

    #[test]
    fn dropping_any_row_fails_completeness() {
        for (skip, dropped) in ROWS.iter().enumerate() {
            let rows: Vec<Row> = ROWS
                .iter()
                .enumerate()
                .filter(|(i, _)| *i != skip)
                .map(|(_, row)| *row)
                .collect();
            assert!(completeness(&rows, ROUTES_RS).is_err(), "{dropped:?}");
        }
    }

    #[test]
    fn a_new_registration_without_a_row_fails_completeness() {
        let function = ROUTES_RS.find("fn data_routes").expect("data_routes");
        let new_router = "Router::new()";
        let at =
            function + ROUTES_RS[function..].find(new_router).expect("router") + new_router.len();
        let fixture = format!(
            "{}\n        .route(\"/v2/zz\", post(h)){}",
            &ROUTES_RS[..at],
            &ROUTES_RS[at..]
        );
        let err = completeness(ROWS, &fixture).unwrap_err();
        assert!(err.contains("/v2/zz"), "{err}");
    }

    #[test]
    fn wrapped_handlers_are_recognised_by_their_method_call() {
        let fixture = r#"
            fn health_routes() -> Router<S> { Router::new().route("/a", get(h)) }
            fn renewal_routes() -> Router<S> {
                Router::new().route("/b", post(observed!(h, T)))
            }
            fn control_routes() -> Router<S> {
                Router::new().route("/role", post(observed!(h, T)))
            }
            fn data_routes() -> Router<S> {
                Router::new()
                    // .route("/commented", put(h))
                    .route("/c/{x}", get(marker!(h, "post(x)")).head(h).delete(observed!(d, D)))
                    .route(super::graph_write::GRAPH_OWNERS_ROUTE, post(observed!(handle_tx, HttpTxReq)))
            }
        "#;
        let found = registrations(fixture, GRAPH_WRITE_RS).unwrap();
        let expected: BTreeSet<(String, String)> = [
            ("GET", "/a"),
            ("POST", "/b"),
            ("POST", "/role"),
            ("GET", "/c/{x}"),
            ("HEAD", "/c/{x}"),
            ("DELETE", "/c/{x}"),
            ("POST", GRAPH_OWNERS_ROUTE),
        ]
        .into_iter()
        .map(|(m, t)| (m.to_owned(), t.to_owned()))
        .collect();
        assert_eq!(found, expected);
        let any = fixture.replace("get(h))", "any(h))");
        assert!(registrations(&any, GRAPH_WRITE_RS).is_err());
        let nested = fixture.replace(
            "Router::new().route(\"/a\", get(h))",
            "Router::new().nest(\"/a\", r)",
        );
        assert!(registrations(&nested, GRAPH_WRITE_RS).is_err());
    }

    #[test]
    fn graph_owner_row_uses_the_registered_constant() {
        let consts = string_consts(GRAPH_WRITE_RS);
        let owner = consts
            .iter()
            .find(|(name, _)| name == "GRAPH_OWNER_ROUTE")
            .map(|(_, v)| v.as_str());
        assert_eq!(owner, Some(template(RouteId::GraphOwner)));
    }
}
