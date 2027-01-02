//! Data-plane Axum reverse proxy implementing Primary-first multi-route write-teeing,
//! deterministic idempotency key attachment, role-epoch forwarding, control-plane path
//! blocking, and strict echo-loop rejection.

use std::sync::Arc;
use std::time::Instant;

use axum::body::{to_bytes, Body};
use axum::extract::{Request, State};
use axum::http::header::{self, HeaderName, HeaderValue};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::watch;

use crate::mesh::WireReplicatedIdempotencyReceipt;
use crate::router::coalesce::{CoalescedOutcome, ReadCoalescer, DEFAULT_COALESCE_WINDOW_MS};
use crate::router::cutover_hold::CutoverHoldError;
use crate::router::http_headers::{is_hop_by_hop, strip_hop_by_hop_headers};
use crate::router::route_effect::{self, Disposition, EffectClass, RouteId, RouteMatch};
use crate::router::shadow_queue::{
    mutation_value_sha256, RouterRuntime, ShadowBlob, ShadowEnqueueStatus, ShadowItem,
};
use crate::router::shard_map::{ShardRouter, ShardTarget};
use crate::router::slot::SlotId;
use crate::router::stream;
use crate::router::upstream::UpstreamClient;
use crate::transport::http::graph_write::{
    normalize_indexes, normalize_mutations, HttpIndexedMutation, HttpIndexes, GRAPH_OWNER_PREFIX,
};
use crate::types::{
    MutationOp, ReplicatedDelta, ReplicatedIdempotencyReceipt, ReplicationStamp, SearchLogOp,
};

const HEADER_ROUTE_PRIMARY: HeaderName = HeaderName::from_static("x-route-primary");
const HEADER_ROUTE_SHADOW_SYNC: HeaderName = HeaderName::from_static("x-route-shadow-sync");
const HEADER_IDEMPOTENCY_KEY: HeaderName = HeaderName::from_static("x-membus-idempotency-key");
const HEADER_IDEMPOTENT_REPLAY: HeaderName = HeaderName::from_static("x-membus-idempotent-replay");
const HEADER_COMMIT_TS_MS: HeaderName = HeaderName::from_static("x-membus-commit-ts-ms");
const HEADER_ROLE_EPOCH: HeaderName = HeaderName::from_static("x-membus-role-epoch");
const HEADER_ROUTE_ORIGIN: HeaderName = HeaderName::from_static("x-membus-route-origin");
const HEADER_ECHO_LOOP: HeaderName = HeaderName::from_static("x-membus-echo-loop");
const HEADER_INCLUDE_RECEIPT: HeaderName = HeaderName::from_static("x-membus-include-receipt");
const HEADER_IDEMPOTENCY_RECEIPT: HeaderName =
    HeaderName::from_static("x-membus-idempotency-receipt");
const HEADER_DEADLINE_MS: HeaderName = HeaderName::from_static("x-membus-deadline-ms");
const HEADER_NODE_ID: HeaderName = HeaderName::from_static("x-membus-node-id");
/// Pre-fence `role_fenced` reroutes are governed by the caller/hold deadline budget rather
/// than a small hardcoded retry count so multi-swap sequences complete transparently within budget.

#[derive(Clone)]
struct ProxyState {
    runtime: Arc<RouterRuntime>,
    max_body_bytes: usize,
    /// Ends relayed signal streams when the data listener shuts down.
    stream_stop: Option<watch::Receiver<bool>>,
    coalescer: Arc<ReadCoalescer>,
    shard_router: Arc<ShardRouter>,
}

#[derive(Serialize)]
struct ProxyErrorBody {
    error: &'static str,
    message: String,
}

/// Build the data-plane Axum router bound to `--data-listen`.
pub fn build_data_router(runtime: Arc<RouterRuntime>, max_body_bytes: usize) -> Router {
    data_router(
        runtime,
        max_body_bytes,
        None,
        Arc::new(ReadCoalescer::new(true, DEFAULT_COALESCE_WINDOW_MS)),
        Arc::new(ShardRouter::new(&[], max_body_bytes).expect("empty shard map")),
    )
}

/// [`build_data_router`] whose relayed signal streams end once `shutdown` turns true, so an
/// open stream never holds up the data listener's graceful drain.
pub fn build_data_router_with_shutdown(
    runtime: Arc<RouterRuntime>,
    max_body_bytes: usize,
    shutdown: watch::Receiver<bool>,
) -> Router {
    data_router(
        runtime,
        max_body_bytes,
        Some(shutdown),
        Arc::new(ReadCoalescer::new(true, DEFAULT_COALESCE_WINDOW_MS)),
        Arc::new(ShardRouter::new(&[], max_body_bytes).expect("empty shard map")),
    )
}

pub(crate) fn build_data_router_full(
    runtime: Arc<RouterRuntime>,
    max_body_bytes: usize,
    stream_stop: Option<watch::Receiver<bool>>,
    coalescer: Arc<ReadCoalescer>,
    shard_router: Arc<ShardRouter>,
) -> Router {
    data_router(runtime, max_body_bytes, stream_stop, coalescer, shard_router)
}

fn data_router(
    runtime: Arc<RouterRuntime>,
    max_body_bytes: usize,
    stream_stop: Option<watch::Receiver<bool>>,
    coalescer: Arc<ReadCoalescer>,
    shard_router: Arc<ShardRouter>,
) -> Router {
    let state = ProxyState {
        runtime,
        max_body_bytes: max_body_bytes.max(1024),
        stream_stop,
        coalescer,
        shard_router,
    };
    Router::new()
        .fallback(handle_data_request)
        .with_state(state)
}

async fn handle_data_request(State(state): State<ProxyState>, req: Request) -> Response {
    let Ok(_in_flight_permit) =
        Arc::clone(state.runtime.data_concurrency_sem()).try_acquire_owned()
    else {
        state.runtime.record_fan_in_rejected();
        return proxy_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "busy",
            "data-plane concurrency limit reached".to_owned(),
        );
    };
    state.runtime.record_fan_in_admitted();

    let method = req.method().clone();
    let uri = req.uri().clone();
    let path = uri.path().to_owned();
    let path_and_query = uri
        .path_and_query()
        .map(|pq| pq.as_str().to_owned())
        .unwrap_or_else(|| path.clone());

    let raw_route = route_effect::lookup(&path);
    let normalized_path = match validate_and_normalize_path(&path, &method, raw_route) {
        Ok(p) => p,
        Err(msg) => {
            return proxy_error(StatusCode::BAD_REQUEST, "invalid_argument", msg);
        }
    };

    match route_effect::disposition(&normalized_path) {
        Disposition::Proxied => {}
        other => return route_unproxied(&state, other, req, &path, &path_and_query).await,
    }

    // Strip standard and RFC 9110 `Connection`-nominated hop-by-hop headers BEFORE security
    // checks and proxy header injection.
    let mut headers = strip_hop_by_hop_headers(req.headers());
    if !state.runtime.caller_auth_passthrough {
        headers.remove(header::AUTHORIZATION);
        headers.remove(header::PROXY_AUTHORIZATION);
    }

    let body = match to_bytes(req.into_body(), state.max_body_bytes).await {
        Ok(b) => b,
        Err(err) => {
            return proxy_error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "frame_too_large",
                format!("request body exceeds router limit: {err}"),
            );
        }
    };

    let class = route_effect::effect_class(&method, &normalized_path, &body);

    // Strict echo-loop validation across ALL `X-Membus-Route-Origin` header occurrences.
    if let Some(err_resp) =
        validate_and_strip_route_origin(&mut headers, class != EffectClass::Read)
    {
        return err_resp;
    }

    let normalized_route = route_effect::lookup(&normalized_path);
    let shard_target = state.shard_router.resolve(normalized_route, &method, &body);
    match shard_target {
        ShardTarget::CrossShard(msg) => {
            return proxy_error(StatusCode::BAD_REQUEST, "cross_shard_tx_unsupported", msg);
        }
        ShardTarget::Mapped { shard_id, client } => {
            if class == EffectClass::Read {
                return forward_read_coalesced(
                    &state,
                    ReadForwardArgs {
                        shard_id: &shard_id,
                        route: normalized_route.map(|r| r.route),
                        mapped_client: Some(client),
                        method,
                        path_and_query: &path_and_query,
                        headers,
                        body,
                    },
                )
                .await;
            }
            return forward_mapped_shard_write(
                &state.runtime,
                &shard_id,
                &client,
                method,
                &path_and_query,
                headers,
                body,
            )
            .await;
        }
        ShardTarget::Default => {}
    }

    if class == EffectClass::Read {
        return forward_read_coalesced(
            &state,
            ReadForwardArgs {
                shard_id: "default",
                route: normalized_route.map(|r| r.route),
                mapped_client: None,
                method,
                path_and_query: &path_and_query,
                headers,
                body,
            },
        )
        .await;
    }

    // Hold writes cleanly across a planned fenced slot swap, charging each waiter under a unique
    // monotonic entry ID so duplicate concurrent IDs never collide in retained byte accounting.
    // Acquire an `ActiveDispatchGuard` via the SeqCst barrier so pre-fence drain observes already
    // admitted writes, and transparently re-hold + re-route if an in-flight write is still
    // overtaken by the fence (`409/503 role_fenced`) during a planned swap.
    let request_start = Instant::now();
    let caller_deadline_ms = parse_deadline_ms_header(&headers);
    let caller_supplied_role_epoch = headers.contains_key(&HEADER_ROLE_EPOCH);
    let charged_bytes = body.len().saturating_add(path_and_query.len()).max(1);
    let hold_cfg = state.runtime.cutover_hold().config();
    let effective_reroute_budget_ms = match caller_deadline_ms {
        Some(limit) => limit.min(hold_cfg.timeout_ms),
        None => hold_cfg.timeout_ms,
    };
    let mut synthesized_idem: Option<HeaderValue> = None;
    let mut reroutes = 0usize;

    loop {
        let elapsed_ms = u64::try_from(request_start.elapsed().as_millis()).unwrap_or(u64::MAX);
        let remaining_deadline_ms = match caller_deadline_ms {
            Some(_) if reroutes > 0 => Some(effective_reroute_budget_ms.saturating_sub(elapsed_ms)),
            Some(limit) => Some(limit.saturating_sub(elapsed_ms)),
            None if reroutes > 0 => Some(effective_reroute_budget_ms.saturating_sub(elapsed_ms)),
            None => None,
        };
        if (reroutes > 0 || (hold_cfg.enabled && caller_deadline_ms == Some(0)))
            && remaining_deadline_ms == Some(0)
        {
            state.runtime.cutover_hold().record_expired();
            return cutover_hold_error_response(CutoverHoldError::Expired);
        }

        let dispatch_guard = match state
            .runtime
            .cutover_hold()
            .acquire_dispatch_or_wait(charged_bytes, remaining_deadline_ms)
            .await
        {
            Ok(g) => g,
            Err(err) => return cutover_hold_error_response(err),
        };

        // Read fresh topology AFTER cutover hold release so held or re-routed writes route
        // directly to the active Primary with its current role epoch.
        let topo = state.runtime.topology_snapshot();
        let primary_slot = topo.primary_slot;

        // Single-node forwarding has no shadow receipt to transfer. With no
        // caller key the upstream may retry only a provably unsent request.
        // Keep one synthesized key across dual-slot attempts, including a `role_fenced` re-route.
        if (!state.runtime.single_node || topo.shadow_enabled)
            && !headers.contains_key(&HEADER_IDEMPOTENCY_KEY)
            && synthesized_idem.is_none()
            && class.synthesizes_idempotency_key()
        {
            let req_id = state.runtime.next_request_id();
            let idem_key = synthesize_idempotency_key(
                state.runtime.boot_nonce(),
                primary_slot,
                topo.primary_role_epoch,
                req_id,
                &method,
                &path_and_query,
                &body,
            );
            synthesized_idem = HeaderValue::from_str(&idem_key).ok();
        }

        let mut attempt_headers = headers.clone();
        if let Some(val) = &synthesized_idem {
            attempt_headers.insert(HEADER_IDEMPOTENCY_KEY, val.clone());
        }
        // Attach current Primary role epoch if caller omitted one and epoch is known.
        if !caller_supplied_role_epoch && topo.primary_role_epoch > 0 {
            if let Ok(val) = HeaderValue::from_str(&topo.primary_role_epoch.to_string()) {
                attempt_headers.insert(HEADER_ROLE_EPOCH, val);
            }
        }
        // Ask the Primary to return the authoritative ReplicatedIdempotencyReceipt header so live
        // shadow write-tee transfers receipt custody alongside the mutation.
        if topo.shadow_enabled && attempt_headers.contains_key(&HEADER_IDEMPOTENCY_KEY) {
            attempt_headers.insert(HEADER_INCLUDE_RECEIPT, HeaderValue::from_static("true"));
        } else {
            attempt_headers.remove(&HEADER_INCLUDE_RECEIPT);
        }

        let first_possible_seq = topo.last_shadowed_seq.saturating_add(1);

        let primary_client = state.runtime.client_for(primary_slot);
        let upstream_resp = primary_client
            .forward_client_raw(
                method.clone(),
                &path_and_query,
                attempt_headers,
                body.clone(),
                state.runtime.primary_timeout(),
            )
            .await;

        // A missing response or server error can follow a commit, except typed pre-execution
        // busy refusals raised before any storage mutation runs. Use the watermark from
        // before forwarding, since faster writes could already have advanced it.
        let possibly_committed = match &upstream_resp {
            Err(_) => true,
            Ok(resp) => resp.status.is_server_error() && !is_pre_execution_refusal(resp),
        };
        if topo.shadow_enabled && possibly_committed {
            let stored = extract_blobs(class, raw_route, &body);
            if let Some(ns) = &stored.namespace {
                state.runtime.record_touched_namespace(ns);
            }
            state.runtime.mark_primary_write_unmirrored(
                primary_slot,
                first_possible_seq,
                stored.complete || stored.uncertain || !stored.blobs.is_empty(),
            );
        }

        let upstream_resp = match upstream_resp {
            Ok(resp) => resp,
            Err(err) => {
                drop(dispatch_guard);
                return proxy_error(
                    StatusCode::BAD_GATEWAY,
                    "primary_upstream_error",
                    format!("primary {primary_slot} request failed: {err}"),
                );
            }
        };

        // If a router-admitted write was overtaken by a planned cutover fence before reaching
        // the outgoing primary, the resident rejected it pre-mutation with `role_fenced`.
        // Drop the dispatch guard immediately, re-enter the bounded cutover hold if a swap is
        // in progress, and dispatch once onto the promoted/compensated primary.
        if hold_cfg.enabled
            && !caller_supplied_role_epoch
            && is_role_fenced_response(upstream_resp.status, &upstream_resp.body)
        {
            let latest_topo = state.runtime.topology_snapshot();
            let swap_active_or_advanced = state.runtime.cutover_hold().is_holding()
                || latest_topo.primary_slot != primary_slot
                || latest_topo.primary_role_epoch != topo.primary_role_epoch;
            if swap_active_or_advanced {
                drop(dispatch_guard);
                let elapsed_ms =
                    u64::try_from(request_start.elapsed().as_millis()).unwrap_or(u64::MAX);
                if elapsed_ms >= effective_reroute_budget_ms {
                    state.runtime.cutover_hold().record_expired();
                    return cutover_hold_error_response(CutoverHoldError::Expired);
                }
                state.runtime.cutover_hold().record_reroute();
                reroutes += 1;
                continue;
            }
        }

        // Only tee authoritative Primary commits. Idempotent replays use log catch-up.
        let shadow_sync = if upstream_resp.status.is_success() {
            handle_primary_write_shadow(
                &state.runtime,
                &PrimaryWriteContext {
                    primary_slot,
                    class,
                    raw_route,
                    path: &path,
                    req_body: &body,
                    resp_headers: &upstream_resp.headers,
                    resp_body: &upstream_resp.body,
                    first_possible_seq,
                },
            )
        } else {
            None
        };

        drop(dispatch_guard);

        return build_client_response(
            upstream_resp.status,
            upstream_resp.headers,
            upstream_resp.body,
            primary_slot,
            shadow_sync,
        );
    }
}

struct ReadForwardArgs<'a> {
    shard_id: &'a str,
    route: Option<RouteId>,
    mapped_client: Option<Arc<UpstreamClient>>,
    method: Method,
    path_and_query: &'a str,
    headers: HeaderMap,
    body: Bytes,
}

async fn forward_read_coalesced(state: &ProxyState, args: ReadForwardArgs<'_>) -> Response {
    let ReadForwardArgs {
        shard_id,
        route,
        mapped_client,
        method,
        path_and_query,
        headers,
        body,
    } = args;
    let primary_slot = state.runtime.primary_slot();
    let key = state
        .coalescer
        .build_key(shard_id, route, &method, path_and_query, &headers, &body);

    if let Some(coalesce_key) = key {
        let runtime = &state.runtime;
        let (outcome, _hit) = state
            .coalescer
            .execute(coalesce_key, || async move {
                let _dispatch = if mapped_client.is_none() && runtime.single_node {
                    let charge = body.len().saturating_add(path_and_query.len()).max(1);
                    match runtime
                        .cutover_hold()
                        .acquire_dispatch_or_wait(charge, parse_deadline_ms_header(&headers))
                        .await
                    {
                        Ok(guard) => Some(guard),
                        Err(err) => {
                            let resp = cutover_hold_error_response(err);
                            let status = resp.status();
                            let resp_headers = resp.headers().clone();
                            let resp_body = to_bytes(resp.into_body(), 64 * 1024)
                                .await
                                .unwrap_or_default();
                            return CoalescedOutcome::Response {
                                status,
                                headers: resp_headers,
                                body: resp_body,
                            };
                        }
                    }
                } else {
                    None
                };
                let client = mapped_client.unwrap_or_else(|| runtime.client_for(primary_slot));
                CoalescedOutcome::from_upstream(
                    client
                        .forward_client_raw(
                            method,
                            path_and_query,
                            headers,
                            body,
                            runtime.primary_timeout(),
                        )
                        .await,
                )
            })
            .await;

        return match outcome.as_ref() {
            CoalescedOutcome::Response {
                status,
                headers,
                body,
            } => build_client_response(*status, headers.clone(), body.clone(), primary_slot, None),
            CoalescedOutcome::Error(err) => proxy_error(
                StatusCode::BAD_GATEWAY,
                "primary_upstream_error",
                format!("shard {shard_id} read failed: {err}"),
            ),
        };
    }

    match mapped_client {
        Some(client) => match client
            .forward_client_raw(
                method,
                path_and_query,
                headers,
                body,
                state.runtime.primary_timeout(),
            )
            .await
        {
            Ok(resp) => {
                build_client_response(resp.status, resp.headers, resp.body, primary_slot, None)
            }
            Err(err) => proxy_error(
                StatusCode::BAD_GATEWAY,
                "primary_upstream_error",
                format!("shard {shard_id} read failed: {err}"),
            ),
        },
        None => {
            forward_read(
                &state.runtime,
                primary_slot,
                method,
                path_and_query,
                headers,
                body,
            )
            .await
        }
    }
}

async fn forward_mapped_shard_write(
    runtime: &RouterRuntime,
    shard_id: &str,
    client: &UpstreamClient,
    method: Method,
    path_and_query: &str,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let primary_slot = runtime.primary_slot();
    match client
        .forward_client_raw(
            method,
            path_and_query,
            headers,
            body,
            runtime.primary_timeout(),
        )
        .await
    {
        Ok(resp) => build_client_response(resp.status, resp.headers, resp.body, primary_slot, None),
        Err(err) => proxy_error(
            StatusCode::BAD_GATEWAY,
            "primary_upstream_error",
            format!("shard {shard_id} write failed: {err}"),
        ),
    }
}

async fn forward_read(
    runtime: &RouterRuntime,
    primary_slot: SlotId,
    method: Method,
    path_and_query: &str,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let _dispatch = if runtime.single_node {
        let charge = body.len().saturating_add(path_and_query.len()).max(1);
        match runtime
            .cutover_hold()
            .acquire_dispatch_or_wait(charge, parse_deadline_ms_header(&headers))
            .await
        {
            Ok(guard) => Some(guard),
            Err(err) => return cutover_hold_error_response(err),
        }
    } else {
        None
    };
    let client = runtime.client_for(primary_slot);
    match client
        .forward_client_raw(
            method,
            path_and_query,
            headers,
            body,
            runtime.primary_timeout(),
        )
        .await
    {
        Ok(resp) => build_client_response(resp.status, resp.headers, resp.body, primary_slot, None),
        Err(err) => proxy_error(
            StatusCode::BAD_GATEWAY,
            "primary_upstream_error",
            format!("primary {primary_slot} read failed: {err}"),
        ),
    }
}

/// Answer a request whose path is not plainly proxied: control-plane paths are refused, signal
/// streams and exact `/v2/updates` GETs are relayed to the primary under the caller's own
/// credentials, and WebSocket upgrades are refused.
async fn route_unproxied(
    state: &ProxyState,
    disposition: Disposition,
    req: Request,
    path: &str,
    path_and_query: &str,
) -> Response {
    match disposition {
        Disposition::SignalStream => forward_signal_stream(state, req, path_and_query).await,
        Disposition::UpdatesRead if req.method() == Method::GET => {
            let mut headers = strip_hop_by_hop_headers(req.headers());
            if !state.runtime.caller_auth_passthrough {
                headers.remove(header::AUTHORIZATION);
                headers.remove(header::PROXY_AUTHORIZATION);
            }
            if let Some(err_resp) = validate_and_strip_route_origin(&mut headers, false) {
                return err_resp;
            }
            let primary_slot = state.runtime.primary_slot();
            let (method, body) = (Method::GET, Bytes::new());
            forward_read(
                &state.runtime,
                primary_slot,
                method,
                path_and_query,
                headers,
                body,
            )
            .await
        }
        Disposition::BlockedControlPlane | Disposition::UpdatesRead => proxy_error(
            StatusCode::FORBIDDEN,
            "forbidden_control_plane_path",
            format!("path '{path}' is restricted to internal control-plane operations"),
        ),
        Disposition::UnsupportedStreaming => proxy_error(
            StatusCode::NOT_IMPLEMENTED,
            "streaming_not_supported",
            format!("streaming endpoint '{path}' is not supported over the buffered A/B proxy"),
        ),
        Disposition::Proxied => proxy_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            format!("path '{path}' is proxied and has no other handling"),
        ),
    }
}

/// Relay a server-sent signal stream from the current primary, carrying the caller's own
/// credentials; the stream ends immediately when that primary is replaced or the router shuts down.
async fn forward_signal_stream(state: &ProxyState, req: Request, path_and_query: &str) -> Response {
    if req.method() != Method::GET {
        return proxy_error(
            StatusCode::NOT_IMPLEMENTED,
            "streaming_not_supported",
            format!("signal stream '{path_and_query}' accepts GET only"),
        );
    }
    let mut headers = strip_hop_by_hop_headers(req.headers());
    if !state.runtime.caller_auth_passthrough {
        headers.remove(header::AUTHORIZATION);
        headers.remove(header::PROXY_AUTHORIZATION);
    }
    if let Some(err_resp) = validate_and_strip_route_origin(&mut headers, false) {
        return err_resp;
    }

    // Gate new stream opens. Established streams reconnect after the resident exits.
    let _dispatch = if state.runtime.single_node {
        match state
            .runtime
            .cutover_hold()
            .acquire_dispatch_or_wait(path_and_query.len(), parse_deadline_ms_header(&headers))
            .await
        {
            Ok(guard) => Some(guard),
            Err(err) => return cutover_hold_error_response(err),
        }
    } else {
        None
    };
    let mut stop = state.stream_stop.clone();
    if stream::is_stopped(&stop) {
        return proxy_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "router_shutting_down",
            "router is shutting down; refusing new signal stream".to_owned(),
        );
    }

    let deadline = Instant::now() + state.runtime.primary_timeout();
    const MAX_PRIMARY_TURNOVER_ATTEMPTS: usize = 4;

    for attempt in 0..MAX_PRIMARY_TURNOVER_ATTEMPTS {
        let (opened, mut primary_rx) = state.runtime.subscribe_primary_mark();
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return proxy_error(
                StatusCode::BAD_GATEWAY,
                "primary_upstream_error",
                format!(
                    "primary {} signal stream timed out before opening",
                    opened.slot()
                ),
            );
        }

        let client = state.runtime.client_for(opened.slot());
        let open_fut =
            client.open_client_stream(Method::GET, path_and_query, headers.clone(), remaining);
        tokio::pin!(open_fut);

        enum OpenOutcome {
            Opened(Result<crate::router::upstream::ClientStream, crate::types::MembusError>),
            Stopped,
            PrimaryChanged,
        }

        let outcome = tokio::select! {
            biased;
            () = stream::wait_stopped(&mut stop) => OpenOutcome::Stopped,
            () = stream::wait_primary_changed(&mut primary_rx, opened) => {
                OpenOutcome::PrimaryChanged
            }
            res = &mut open_fut => OpenOutcome::Opened(res),
        };

        match outcome {
            OpenOutcome::Stopped => {
                return proxy_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "router_shutting_down",
                    "router is shutting down; signal stream aborted before open".to_owned(),
                );
            }
            OpenOutcome::PrimaryChanged => {
                // Drop the in-flight dial to the outgoing slot and re-target the current primary.
                continue;
            }
            OpenOutcome::Opened(Ok(upstream)) => {
                // Re-check shutdown and primary turnover before committing response headers so a
                // late race never binds a response or long-lived stream to a demoted slot.
                if stream::is_stopped(&stop) {
                    drop(upstream);
                    return proxy_error(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "router_shutting_down",
                        "router is shutting down; signal stream aborted before response".to_owned(),
                    );
                }
                if stream::primary_invalidated(&primary_rx, opened) {
                    drop(upstream);
                    if attempt + 1 < MAX_PRIMARY_TURNOVER_ATTEMPTS {
                        continue;
                    }
                    return proxy_error(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "role_fenced",
                        "primary rotated while opening signal stream; retry against current primary"
                            .to_owned(),
                    );
                }
                let (status, upstream_headers) = (upstream.status, upstream.headers.clone());
                let mut resp = build_client_response(
                    status,
                    upstream_headers,
                    Bytes::new(),
                    opened.slot(),
                    None,
                );
                *resp.body_mut() = stream::relay(upstream, opened, primary_rx, stop);
                return resp;
            }
            OpenOutcome::Opened(Err(err)) => {
                if stream::is_stopped(&stop) {
                    return proxy_error(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "router_shutting_down",
                        "router is shutting down; signal stream aborted".to_owned(),
                    );
                }
                if stream::primary_invalidated(&primary_rx, opened)
                    && attempt + 1 < MAX_PRIMARY_TURNOVER_ATTEMPTS
                {
                    continue;
                }
                return proxy_error(
                    StatusCode::BAD_GATEWAY,
                    "primary_upstream_error",
                    format!("primary {} signal stream failed: {err}", opened.slot()),
                );
            }
        }
    }

    proxy_error(
        StatusCode::SERVICE_UNAVAILABLE,
        "role_fenced",
        "primary rotated repeatedly while opening signal stream; retry against current primary"
            .to_owned(),
    )
}

fn validate_and_strip_route_origin(headers: &mut HeaderMap, is_write: bool) -> Option<Response> {
    let mut values = headers.get_all(&HEADER_ROUTE_ORIGIN).iter();
    if let Some(first) = values.next() {
        if values.next().is_some() {
            return Some(proxy_error(
                StatusCode::BAD_REQUEST,
                "invalid_argument",
                "duplicate X-Membus-Route-Origin header is not permitted".to_owned(),
            ));
        }
        let Ok(origin_str) = first.to_str() else {
            return Some(proxy_error(
                StatusCode::BAD_REQUEST,
                "invalid_argument",
                "X-Membus-Route-Origin header must be valid UTF-8".to_owned(),
            ));
        };
        if is_write && is_self_route_origin(origin_str) {
            let mut resp = proxy_error(
                StatusCode::CONFLICT,
                "echo_loop_rejected",
                format!(
                    "inbound write rejected: X-Membus-Route-Origin '{origin_str}' matches router echo loop"
                ),
            );
            resp.headers_mut()
                .insert(HEADER_ECHO_LOOP, HeaderValue::from_static("rejected"));
            return Some(resp);
        }
    }
    // Always strip untrusted client-supplied X-Membus-Route-Origin before forwarding.
    headers.remove(&HEADER_ROUTE_ORIGIN);
    None
}

struct PrimaryWriteContext<'a> {
    primary_slot: SlotId,
    class: EffectClass,
    /// The route the raw request path names, which selects how it is mirrored.
    raw_route: Option<RouteMatch<'a>>,
    path: &'a str,
    req_body: &'a [u8],
    resp_headers: &'a HeaderMap,
    resp_body: &'a [u8],
    first_possible_seq: u64,
}

fn handle_primary_write_shadow(
    runtime: &RouterRuntime,
    ctx: &PrimaryWriteContext<'_>,
) -> Option<ShadowEnqueueStatus> {
    if !runtime.topology_snapshot().shadow_enabled {
        return Some(ShadowEnqueueStatus::Disabled);
    }

    let replayed = is_idempotent_replay(ctx.resp_headers);
    // Only the primary evaluates a compare or counter guard. The shadow gets the
    // exact bytes, version and clock stamp from the successful exchange.
    let (delta_body, delta_class, origin_seq) = if ctx.class == EffectClass::KvAtomic {
        #[derive(Deserialize)]
        struct Receipt {
            swapped: bool,
            version: Option<u64>,
            value_b64: Option<serde::de::IgnoredAny>,
        }
        match serde_json::from_slice::<Receipt>(ctx.resp_body) {
            Ok(Receipt { swapped: false, .. }) => return None,
            Ok(Receipt {
                swapped: true,
                version: Some(seq),
                value_b64: Some(_),
            }) if seq > 0 => (ctx.resp_body, EffectClass::KvPut, seq),
            _ => {
                let rewind_seq = if replayed { 1 } else { ctx.first_possible_seq };
                runtime.mark_primary_write_unmirrored(ctx.primary_slot, rewind_seq, false);
                return Some(ShadowEnqueueStatus::Deferred);
            }
        }
    } else {
        (ctx.req_body, ctx.class, parse_commit_seq(ctx.resp_body))
    };

    if replayed {
        // A retry may be the first response the router saw. Recover from the original log
        // entry, including its stamp, so reconstructing an old receipt cannot resurrect data.
        runtime.mark_primary_write_unmirrored(ctx.primary_slot, origin_seq.max(1), false);
        return Some(ShadowEnqueueStatus::Deferred);
    }

    // CAS blobs the request stored. They are not in `CF_LOG`, so they are copied by digest.
    let stored = extract_blobs(ctx.class, ctx.raw_route, ctx.req_body);
    if let Some(ns) = &stored.namespace {
        runtime.record_touched_namespace(ns);
    }
    if stored.uncertain {
        runtime.mark_cas_dirty();
    }

    let origin_node_id = match parse_node_id_header(ctx.resp_headers) {
        Some(node_id) => {
            runtime.record_slot_node_id(ctx.primary_slot, Some(&node_id));
            node_id
        }
        None => runtime.slot_node_id(ctx.primary_slot),
    };

    // Never stamp live shadow deltas with the router's local clock: if the Primary omitted
    // `X-Membus-Commit-Ts-Ms` (except complete blob-only writes), defer to `CF_LOG` catch-up
    // so the Shadow receives the Primary's exact committed HLC stamp.
    let commit_ts_ms = match parse_commit_ts_ms(ctx.resp_headers) {
        Some(ts) => ts,
        None if stored.complete => 0,
        None => {
            let rewind_seq = if origin_seq > 0 {
                origin_seq
            } else {
                ctx.first_possible_seq
            };
            runtime.mark_primary_write_unmirrored(ctx.primary_slot, rewind_seq, false);
            if !stored.blobs.is_empty() {
                let _ =
                    runtime.enqueue_shadow(blob_item(ctx, origin_node_id.clone(), stored.blobs));
            }
            return Some(ShadowEnqueueStatus::Deferred);
        }
    };

    let preserve_indexes = ctx.class == EffectClass::KvAtomic;
    let mut deltas = match extract_deltas(
        &origin_node_id,
        delta_class,
        ctx.raw_route,
        ctx.path,
        delta_body,
        origin_seq,
        commit_ts_ms,
        preserve_indexes,
    ) {
        Ok(d) if !d.is_empty() => d,
        _ if stored.complete => Vec::new(),
        _ => {
            // Any 2xx mutating request we cannot mirror (e.g., catalog/lease/search/anchor
            // OtherWrite, or parse mismatch) MUST invalidate parity rather than drifting
            // silently. `CF_LOG` catch-up restores KV records, while `/v2/replication/*`
            // snapshot sync restores `CF_META` catalog/lease state; blobs still go out below.
            let rewind_seq = if origin_seq > 0 {
                origin_seq
            } else {
                ctx.first_possible_seq
            };
            runtime.mark_primary_write_unmirrored(ctx.primary_slot, rewind_seq, false);
            if !stored.blobs.is_empty() {
                let _ =
                    runtime.enqueue_shadow(blob_item(ctx, origin_node_id.clone(), stored.blobs));
            }
            return Some(ShadowEnqueueStatus::Deferred);
        }
    };

    if let Some(receipt) = parse_idempotency_receipt_header(ctx.resp_headers) {
        if let Some(last) = deltas.last_mut() {
            last.idempotency_receipt = Some(Box::new(receipt));
        }
    }

    for delta in &deltas {
        runtime.record_touched_namespace(&delta.namespace);
    }

    let approx_bytes = ctx.req_body.len().max(
        deltas.iter().map(estimate_delta_bytes).sum::<usize>()
            + stored.blobs.iter().map(|b| b.data.len()).sum::<usize>(),
    );
    let item = ShadowItem {
        origin_slot: ctx.primary_slot,
        origin_node_id,
        origin_seq,
        approx_bytes,
        deltas,
        blobs: stored.blobs,
    };
    Some(runtime.enqueue_shadow(item))
}

fn blob_item(
    ctx: &PrimaryWriteContext<'_>,
    origin_node_id: String,
    blobs: Vec<ShadowBlob>,
) -> ShadowItem {
    ShadowItem {
        origin_slot: ctx.primary_slot,
        origin_node_id,
        // Blobs carry no commit sequence: a failed copy marks `cas_dirty` instead of
        // rewinding `CF_LOG` catch-up.
        origin_seq: 0,
        approx_bytes: blobs.iter().map(|b| b.data.len()).sum(),
        deltas: Vec::new(),
        blobs,
    }
}

/// CAS blobs written by one successful Primary request.
#[derive(Default)]
struct StoredBlobs {
    namespace: Option<String>,
    blobs: Vec<ShadowBlob>,
    /// The blobs are the request's whole effect, so copying them mirrors it completely.
    complete: bool,
    /// The request may have stored blobs that could not be extracted.
    uncertain: bool,
}

fn extract_blobs(
    class: EffectClass,
    raw_route: Option<RouteMatch<'_>>,
    req_body: &[u8],
) -> StoredBlobs {
    let Some(RouteMatch { route, params }) = raw_route else {
        return StoredBlobs::default();
    };
    match (class, route) {
        // `PUT /v2/blobs/{ns}`: the body is the blob.
        (EffectClass::BlobWrite, RouteId::Blobs) => {
            let [raw_ns, _] = params;
            let Some(namespace) = percent_decode(raw_ns)
                .ok()
                .and_then(|b| String::from_utf8(b).ok())
            else {
                return StoredBlobs::default();
            };
            let data = Bytes::copy_from_slice(req_body);
            StoredBlobs {
                blobs: vec![shadow_blob(&namespace, data)],
                namespace: Some(namespace),
                complete: true,
                uncertain: false,
            }
        }
        // `POST /v2/anchor/select` with `store` writes records only.
        (EffectClass::OtherWrite, RouteId::AnchorSelect) => {
            #[derive(Deserialize)]
            struct AnchorSelect {
                namespace: String,
            }
            StoredBlobs {
                namespace: serde_json::from_slice::<AnchorSelect>(req_body)
                    .ok()
                    .map(|s| s.namespace),
                ..StoredBlobs::default()
            }
        }
        // `POST /v2/anchor/revision` stores its inline chunks as CAS blobs and its manifest as
        // a record.
        (EffectClass::OtherWrite, RouteId::AnchorRevision) => {
            #[derive(Deserialize)]
            struct AnchorWrite {
                namespace: String,
                revision: AnchorRevision,
            }
            #[derive(Deserialize)]
            struct AnchorRevision {
                #[serde(default)]
                chunks: Vec<AnchorChunk>,
            }
            #[derive(Deserialize)]
            struct AnchorChunk {
                data: AnchorChunkData,
            }
            #[derive(Deserialize)]
            #[serde(tag = "type", rename_all = "snake_case")]
            enum AnchorChunkData {
                Inline { bytes: String },
                Stored {},
            }
            // The Primary accepted the body, so these parses should not fail. If one does,
            // fall back to a verified inventory sync rather than leave a silent gap.
            let uncertain = StoredBlobs {
                uncertain: true,
                ..StoredBlobs::default()
            };
            let Ok(parsed) = serde_json::from_slice::<AnchorWrite>(req_body) else {
                return uncertain;
            };
            let mut blobs = Vec::new();
            for chunk in parsed.revision.chunks {
                if let AnchorChunkData::Inline { bytes } = chunk.data {
                    let Ok(data) = B64.decode(bytes) else {
                        return StoredBlobs {
                            namespace: Some(parsed.namespace),
                            ..uncertain
                        };
                    };
                    blobs.push(shadow_blob(&parsed.namespace, Bytes::from(data)));
                }
            }
            StoredBlobs {
                namespace: Some(parsed.namespace),
                blobs,
                complete: false,
                uncertain: false,
            }
        }
        _ => StoredBlobs::default(),
    }
}

fn shadow_blob(namespace: &str, data: Bytes) -> ShadowBlob {
    let digest: [u8; 32] = Sha256::digest(&data).into();
    ShadowBlob {
        namespace: namespace.to_owned(),
        sha256_hex: crate::types::encode_sha256_hex(&digest),
        data,
    }
}

/// Classify a decoded path without changing the request target sent upstream.
/// Only a raw key capture may contain escaped separators.
fn validate_and_normalize_path(
    raw_path: &str,
    method: &Method,
    route: Option<RouteMatch<'_>>,
) -> Result<String, String> {
    if raw_path == "/" {
        return Ok("/".to_owned());
    }
    if !raw_path.starts_with('/') {
        return Err(format!("request path '{raw_path}' must start with '/'"));
    }

    let key_len = route.map_or(0, |m| match (m.route, method) {
        (RouteId::Kv, &Method::GET | &Method::PUT | &Method::POST | &Method::DELETE)
        | (RouteId::GraphOwner, &Method::PUT) => m.params[1].len(),
        _ => 0,
    });
    let prefix = &raw_path.as_bytes()[..raw_path.len() - key_len];
    if prefix.windows(3).any(|w| w.eq_ignore_ascii_case(b"%2F")) {
        return Err(format!("encoded slash outside key in '{raw_path}'"));
    }

    // Remove only a literal trailing slash. Validate every decoded component.
    let raw = raw_path.strip_suffix('/').unwrap_or(raw_path);
    let bytes = percent_decode(raw)
        .map_err(|()| format!("malformed percent-encoding in request path '{raw_path}'"))?;
    let mut path = String::from_utf8(bytes)
        .map_err(|_| format!("request path '{raw_path}' contains non-UTF-8 segment"))?;
    if path.bytes().any(|b| b == b'\\' || b.is_ascii_control()) {
        return Err(format!("backslash or control byte in '{raw_path}'"));
    }
    if path[1..].split('/').any(|s| matches!(s, "" | "." | "..")) {
        return Err(format!("empty or dot segment in '{raw_path}'"));
    }
    path.make_ascii_lowercase();
    Ok(path)
}

fn is_self_route_origin(origin: &str) -> bool {
    let trimmed = origin.trim();
    trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("router:")
}

fn is_idempotent_replay(headers: &HeaderMap) -> bool {
    headers
        .get(&HEADER_IDEMPOTENT_REPLAY)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| s.trim().eq_ignore_ascii_case("true"))
}

fn parse_commit_ts_ms(headers: &HeaderMap) -> Option<u64> {
    headers
        .get(&HEADER_COMMIT_TS_MS)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
}

fn synthesize_idempotency_key(
    boot_nonce: &[u8; 16],
    primary_slot: SlotId,
    role_epoch: u64,
    req_id: u64,
    method: &Method,
    path_and_query: &str,
    body: &[u8],
) -> String {
    let mut h = Sha256::new();
    h.update(b"membus-ab-router:idem:v2\0");
    h.update(boot_nonce);
    h.update(primary_slot.as_str().as_bytes());
    h.update(role_epoch.to_be_bytes());
    h.update(req_id.to_be_bytes());
    h.update(method.as_str().as_bytes());
    h.update(b"\0");
    h.update(path_and_query.as_bytes());
    h.update(b"\0");
    h.update(body);
    let digest = h.finalize();
    let mut hex = String::with_capacity(40);
    hex.push_str("router-");
    for b in &digest[..16] {
        use std::fmt::Write as _;
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

fn parse_commit_seq(resp_body: &[u8]) -> u64 {
    #[derive(Deserialize)]
    struct SeqOnly {
        seq: Option<u64>,
    }
    serde_json::from_slice::<SeqOnly>(resp_body)
        .ok()
        .and_then(|s| s.seq)
        .unwrap_or(0)
}

#[derive(Deserialize)]
struct KvPutShadowBody {
    value_utf8: Option<String>,
    value_b64: Option<String>,
    indexes: Option<HttpIndexes>,
    search_op: Option<SearchLogOp>,
}

#[derive(Default, Deserialize)]
struct KvDeleteShadowBody {
    search_op: Option<SearchLogOp>,
}

#[derive(Deserialize)]
struct TxShadowBody {
    mutations: Vec<HttpIndexedMutation>,
}

#[allow(clippy::too_many_arguments)]
fn extract_deltas(
    origin_node_id: &str,
    class: EffectClass,
    raw_route: Option<RouteMatch<'_>>,
    path: &str,
    req_body: &[u8],
    origin_seq: u64,
    ts_ms: u64,
    preserve_indexes: bool,
) -> Result<Vec<ReplicatedDelta>, ()> {
    let origin_node_id = origin_node_id.to_owned();
    let route = raw_route.map(|found| found.route);
    match class {
        EffectClass::KvPut => {
            let (namespace, key) = parse_kv_path(path)?;
            let parsed: KvPutShadowBody = serde_json::from_slice(req_body).map_err(|_| ())?;
            let value = match (parsed.value_utf8, parsed.value_b64) {
                (Some(s), None) => s.into_bytes(),
                (None, Some(b64)) => B64.decode(b64).map_err(|_| ())?,
                (None, None) => Vec::new(),
                (Some(_), Some(_)) => return Err(()),
            };
            let op = MutationOp::Put { value };
            let stamp = ReplicationStamp {
                timestamp_ms: ts_ms,
                origin_node_id,
                origin_seq,
                value_sha256: mutation_value_sha256(&op),
            };
            Ok(vec![ReplicatedDelta {
                stamp,
                namespace,
                key,
                op,
                preserve_indexes,
                indexes: if preserve_indexes {
                    None
                } else {
                    normalize_indexes(parsed.indexes, route == Some(RouteId::GraphOwner))
                        .map_err(|_| ())?
                },
                search_op: parsed.search_op,
                idempotency_receipt: None,
            }])
        }
        EffectClass::KvDelete => {
            let (namespace, key) = parse_kv_path(path)?;
            let parsed: KvDeleteShadowBody = if req_body.is_empty() {
                KvDeleteShadowBody::default()
            } else {
                serde_json::from_slice(req_body).map_err(|_| ())?
            };
            let op = MutationOp::Remove;
            let stamp = ReplicationStamp {
                timestamp_ms: ts_ms,
                origin_node_id,
                origin_seq,
                value_sha256: [0u8; 32],
            };
            Ok(vec![ReplicatedDelta {
                stamp,
                namespace,
                key,
                op,
                preserve_indexes: false,
                indexes: None,
                search_op: parsed.search_op,
                idempotency_receipt: None,
            }])
        }
        EffectClass::Tx => {
            let parsed: TxShadowBody = serde_json::from_slice(req_body).map_err(|_| ())?;
            let mutations =
                normalize_mutations(parsed.mutations, route == Some(RouteId::GraphOwners))
                    .map_err(|_| ())?;
            let mut out = Vec::with_capacity(mutations.len());
            for item in mutations {
                let stamp = ReplicationStamp {
                    timestamp_ms: ts_ms,
                    origin_node_id: origin_node_id.clone(),
                    origin_seq,
                    value_sha256: mutation_value_sha256(&item.mutation.op),
                };
                out.push(ReplicatedDelta {
                    stamp,
                    namespace: item.mutation.namespace,
                    key: item.mutation.key,
                    op: item.mutation.op,
                    preserve_indexes: false,
                    indexes: item.indexes,
                    search_op: item.search_op,
                    idempotency_receipt: None,
                });
            }
            Ok(out)
        }
        EffectClass::KvAtomic
        | EffectClass::BlobWrite
        | EffectClass::OtherWrite
        | EffectClass::Read => Err(()),
    }
}

fn parse_kv_path(path: &str) -> Result<(String, Vec<u8>), ()> {
    let rest = path
        .strip_prefix("/v2/kv/")
        .or_else(|| path.strip_prefix(GRAPH_OWNER_PREFIX))
        .ok_or(())?;
    let (raw_ns, raw_key) = rest.split_once('/').ok_or(())?;
    let ns_bytes = percent_decode(raw_ns)?;
    let namespace = String::from_utf8(ns_bytes).map_err(|_| ())?;
    let key = percent_decode(raw_key)?;
    Ok((namespace, key))
}

fn percent_decode(raw: &str) -> Result<Vec<u8>, ()> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0;
    while idx < bytes.len() {
        if bytes[idx] == b'%' {
            if idx + 2 >= bytes.len() {
                return Err(());
            }
            let hi = decode_hex_nibble(bytes[idx + 1])?;
            let lo = decode_hex_nibble(bytes[idx + 2])?;
            out.push((hi << 4) | lo);
            idx += 3;
        } else {
            out.push(bytes[idx]);
            idx += 1;
        }
    }
    Ok(out)
}

fn decode_hex_nibble(b: u8) -> Result<u8, ()> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(()),
    }
}

fn estimate_delta_bytes(delta: &ReplicatedDelta) -> usize {
    let val_len = match &delta.op {
        MutationOp::Put { value } => value.len(),
        MutationOp::Remove => 0,
    };
    delta.namespace.len() + delta.key.len() + val_len + 128
}

fn build_client_response(
    status: StatusCode,
    upstream_headers: HeaderMap,
    body: Bytes,
    primary_slot: SlotId,
    shadow_sync: Option<ShadowEnqueueStatus>,
) -> Response {
    let mut resp = Response::builder()
        .status(status)
        .body(Body::from(body))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());

    for (name, value) in &upstream_headers {
        if !is_hop_by_hop(name) && name != HEADER_IDEMPOTENCY_RECEIPT && name != HEADER_NODE_ID {
            resp.headers_mut().append(name.clone(), value.clone());
        }
    }
    resp.headers_mut().insert(
        HEADER_ROUTE_PRIMARY,
        HeaderValue::from_static(primary_slot.as_str()),
    );
    if let Some(sync_status) = shadow_sync {
        resp.headers_mut().insert(
            HEADER_ROUTE_SHADOW_SYNC,
            HeaderValue::from_static(sync_status.as_str()),
        );
    }
    resp
}

fn proxy_error(status: StatusCode, code: &'static str, message: String) -> Response {
    (
        status,
        Json(ProxyErrorBody {
            error: code,
            message,
        }),
    )
        .into_response()
}

fn parse_deadline_ms_header(headers: &HeaderMap) -> Option<u64> {
    headers
        .get(&HEADER_DEADLINE_MS)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
}

fn parse_idempotency_receipt_header(headers: &HeaderMap) -> Option<ReplicatedIdempotencyReceipt> {
    let raw = headers.get(&HEADER_IDEMPOTENCY_RECEIPT)?.to_str().ok()?;
    let bytes = B64.decode(raw.trim()).ok()?;
    let wire: WireReplicatedIdempotencyReceipt = serde_json::from_slice(&bytes).ok()?;
    Some(ReplicatedIdempotencyReceipt::from(wire))
}

fn parse_node_id_header(headers: &HeaderMap) -> Option<String> {
    headers
        .get(&HEADER_NODE_ID)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

/// Busy gates the Primary raises before a handler executes any storage effect.
const PRE_EXECUTION_BUSY_GATES: [&str; 3] =
    ["http_requests", "write_dispatch", "write_start_timeout"];

fn is_pre_execution_refusal(resp: &crate::router::UpstreamResponse) -> bool {
    resp.status == StatusCode::SERVICE_UNAVAILABLE
        && serde_json::from_slice::<serde_json::Value>(&resp.body).is_ok_and(|b| {
            b["error"] == "busy"
                && b["detail"]["gate"]
                    .as_str()
                    .is_some_and(|g| PRE_EXECUTION_BUSY_GATES.contains(&g))
        })
}

fn is_role_fenced_response(status: StatusCode, body: &[u8]) -> bool {
    if status != StatusCode::CONFLICT && status != StatusCode::SERVICE_UNAVAILABLE {
        return false;
    }
    #[derive(Deserialize)]
    struct ErrCode<'a> {
        error: Option<&'a str>,
    }
    serde_json::from_slice::<ErrCode<'_>>(body)
        .ok()
        .and_then(|e| e.error)
        == Some("role_fenced")
}

fn cutover_hold_error_response(err: CutoverHoldError) -> Response {
    match err {
        CutoverHoldError::Saturated {
            waiting_ops,
            waiting_bytes,
            max_ops,
            max_bytes,
        } => proxy_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "cutover_hold_saturated",
            format!(
                "cutover hold queue saturated (ops={waiting_ops}/{max_ops}, bytes={waiting_bytes}/{max_bytes})"
            ),
        ),
        CutoverHoldError::Expired => proxy_error(
            StatusCode::GATEWAY_TIMEOUT,
            "cutover_hold_expired",
            "request deadline expired during cutover hold; dispatch refused".to_owned(),
        ),
    }
}
