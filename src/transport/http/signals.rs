use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use axum::response::sse::{Event, KeepAlive, Sse};
use serde::Deserialize;
use tokio::sync::{mpsc, watch};
use tokio_stream::wrappers::ReceiverStream;

use crate::auth::AuthStore;
use crate::transport::helpers::ConnectionGuard;
use sha2::{Digest, Sha256};

use super::request_fields::{struct_fields, RequestFields};
use crate::transport::http::state::{
    authenticate_http, decode_bytes_field, extract_bearer_token, wait_shutdown_ref, HttpError,
    HttpState, StreamSub,
};
use crate::types::{MembusError, Permission};

#[derive(Deserialize)]
pub(super) struct SseQuery {
    mode: Option<String>,
    #[serde(alias = "prefix_utf8")]
    prefix: Option<String>,
    prefix_b64: Option<String>,
    epoch: Option<u64>,
    since_seq: Option<u64>,
    max_pending: Option<usize>,
}

impl RequestFields for SseQuery {
    fn is_known(field: &str) -> bool {
        field == "prefix_utf8"
            || struct_fields::<Self>().is_none_or(|fields| fields.contains(&field))
    }
}

struct PreparedSseAuth {
    auth_store: Arc<AuthStore>,
    auth_gen_rx: watch::Receiver<u64>,
    token_digest: Option<[u8; 32]>,
    auth_ns: String,
    auth_prefix: Vec<u8>,
}

fn recheck_sse_auth(
    auth_store: &AuthStore,
    token_digest: Option<&[u8; 32]>,
    namespace: &str,
    key_prefix: &[u8],
) -> Result<(), MembusError> {
    let principal = match token_digest {
        Some(dig) => auth_store.authenticate_digest(dig)?,
        None => auth_store.authenticate_token(None)?,
    };
    auth_store.authorize(principal.as_ref(), namespace, key_prefix, Permission::Read)
}

fn check_sse_auth_if_changed(
    auth_gen_rx: &mut watch::Receiver<u64>,
    auth_store: &AuthStore,
    token_digest: Option<&[u8; 32]>,
    namespace: &str,
    key_prefix: &[u8],
) -> Result<(), MembusError> {
    match auth_gen_rx.has_changed() {
        Ok(false) => Ok(()),
        Ok(true) => {
            // Mark the observed generation seen BEFORE reading AuthStore so any subsequent
            // mutation still marks the watch receiver changed.
            let _ = auth_gen_rx.borrow_and_update();
            recheck_sse_auth(auth_store, token_digest, namespace, key_prefix)
        }
        Err(_) => Err(MembusError::Unauthorized(
            "subscription authorization revoked".to_owned(),
        )),
    }
}

fn authenticate_and_authorize_sse(
    state: &HttpState,
    headers: &HeaderMap,
    ns: &str,
    key_prefix: &[u8],
) -> Result<PreparedSseAuth, HttpError> {
    // Subscribe BEFORE authentication/authorization so any revocation concurrent with or after
    // auth is guaranteed to be observed either by auth itself or by `auth_gen_rx`.
    let auth_store = Arc::clone(&state.ctx.auth);
    let auth_gen_rx = auth_store.subscribe_generation();
    let principal = authenticate_http(state, headers)?;
    let token_digest: Option<[u8; 32]> = extract_bearer_token(headers)
        .filter(|t| !t.is_empty())
        .map(|t| Sha256::digest(t.as_bytes()).into());
    auth_store.authorize(principal.as_ref(), ns, key_prefix, Permission::Read)?;
    Ok(PreparedSseAuth {
        auth_store,
        auth_gen_rx,
        token_digest,
        auth_ns: ns.to_owned(),
        auth_prefix: key_prefix.to_vec(),
    })
}

fn open_sse_subscription(
    state: &HttpState,
    headers: &HeaderMap,
    ns: &str,
    key_prefix: Vec<u8>,
    q: &SseQuery,
) -> Result<(StreamSub, u64, u64), HttpError> {
    let mode = q.mode.as_deref().unwrap_or("each");
    if mode.eq_ignore_ascii_case("live") {
        let s = state
            .ctx
            .broker
            .subscribe_live(ns, key_prefix, q.max_pending)?;
        let ep = s.epoch();
        let seq = state.ctx.storage.latest_seq();
        Ok((StreamSub::Live(s), ep, seq))
    } else if mode.eq_ignore_ascii_case("each") {
        let ep = q.epoch.unwrap_or(0);
        let since = match q.since_seq {
            Some(s) => s,
            None => match headers.get("last-event-id") {
                Some(raw) => {
                    let text = raw.to_str().map_err(|_| {
                        MembusError::InvalidArgument(
                            "invalid Last-Event-ID header (expected non-negative integer)"
                                .to_owned(),
                        )
                    })?;
                    text.trim().parse::<u64>().map_err(|_| {
                        MembusError::InvalidArgument(format!(
                            "invalid Last-Event-ID header '{text}' (expected non-negative integer)"
                        ))
                    })?
                }
                None => state.ctx.storage.latest_seq(),
            },
        };
        let s = state
            .ctx
            .broker
            .subscribe_each_change(ns, key_prefix, ep, since)?;
        let ep_out = s.epoch();
        let seq_out = s.cursor_seq();
        Ok((StreamSub::EachChange(s), ep_out, seq_out))
    } else {
        Err(HttpError(MembusError::InvalidArgument(format!(
            "invalid SSE mode '{mode}' (expected 'each' or 'live')"
        ))))
    }
}

fn spawn_sse_stream(
    state: &HttpState,
    mut prepared: PreparedSseAuth,
    mut sub: StreamSub,
    epoch: u64,
    start_seq: u64,
) -> Result<mpsc::Receiver<Result<Event, Infallible>>, HttpError> {
    let stream_guard = state.ctx.try_acquire_stream_guard()?;
    // Re-check auth before accepting/spawning in case the token was revoked or narrowed between
    // authentication and subscription creation.
    check_sse_auth_if_changed(
        &mut prepared.auth_gen_rx,
        prepared.auth_store.as_ref(),
        prepared.token_digest.as_ref(),
        &prepared.auth_ns,
        &prepared.auth_prefix,
    )?;

    let (tx, rx) = mpsc::channel::<Result<Event, Infallible>>(256);
    let mut shutdown_rx = state.shutdown_rx.clone();
    let active_connections = Arc::clone(&state.ctx.active_connections);
    let send_stall = state.ctx.config.sse_send_stall;

    tokio::spawn(async move {
        let _stream_guard = stream_guard;
        let _conn_guard = ConnectionGuard::acquire(&active_connections);
        let PreparedSseAuth {
            auth_store,
            mut auth_gen_rx,
            token_digest,
            auth_ns,
            auth_prefix,
        } = prepared;

        if check_sse_auth_if_changed(
            &mut auth_gen_rx,
            auth_store.as_ref(),
            token_digest.as_ref(),
            &auth_ns,
            &auth_prefix,
        )
        .is_err()
        {
            send_sse_revoked_error(&tx, &mut shutdown_rx, send_stall).await;
            return;
        }

        let init_json = serde_json::json!({
            "epoch": epoch,
            "start_seq": start_seq,
        })
        .to_string();
        match send_sse_authorized_bounded(
            &tx,
            Ok(Event::default().event("subscribed").data(init_json)),
            &mut shutdown_rx,
            &mut auth_gen_rx,
            auth_store.as_ref(),
            token_digest.as_ref(),
            &auth_ns,
            &auth_prefix,
            send_stall,
        )
        .await
        {
            SseSendOutcome::Sent => {}
            SseSendOutcome::Revoked => {
                send_sse_revoked_error(&tx, &mut shutdown_rx, send_stall).await;
                return;
            }
            SseSendOutcome::Stop => return,
        }

        loop {
            tokio::select! {
                biased;
                _ = wait_shutdown_ref(&mut shutdown_rx) => break,
                _ = tx.closed() => break,
                res = auth_gen_rx.changed() => {
                    if res.is_err() {
                        break;
                    }
                    if recheck_sse_auth(
                        auth_store.as_ref(),
                        token_digest.as_ref(),
                        &auth_ns,
                        &auth_prefix,
                    )
                    .is_err()
                    {
                        send_sse_revoked_error(&tx, &mut shutdown_rx, send_stall).await;
                        break;
                    }
                }
                next = sub.next_event() => match next {
                    Ok(Some(ev)) => {
                        if check_sse_auth_if_changed(
                            &mut auth_gen_rx,
                            auth_store.as_ref(),
                            token_digest.as_ref(),
                            &auth_ns,
                            &auth_prefix,
                        )
                        .is_err()
                        {
                            send_sse_revoked_error(&tx, &mut shutdown_rx, send_stall).await;
                            break;
                        }
                        let Ok(data) = serde_json::to_string(&ev) else {
                            continue;
                        };
                        let sse_ev = Event::default()
                            .event("signal")
                            .id(ev.seq.to_string())
                            .data(data);
                        match send_sse_authorized_bounded(
                            &tx,
                            Ok(sse_ev),
                            &mut shutdown_rx,
                            &mut auth_gen_rx,
                            auth_store.as_ref(),
                            token_digest.as_ref(),
                            &auth_ns,
                            &auth_prefix,
                            send_stall,
                        )
                        .await
                        {
                            SseSendOutcome::Sent => {}
                            SseSendOutcome::Revoked => {
                                send_sse_revoked_error(&tx, &mut shutdown_rx, send_stall).await;
                                break;
                            }
                            SseSendOutcome::Stop => break,
                        }
                    }
                    Ok(None) => break,
                    Err(err) => {
                        let payload = serde_json::json!({ "error": err.to_string() }).to_string();
                        let _ = send_sse_bounded(
                            &tx,
                            Ok(Event::default().event("error").data(payload)),
                            &mut shutdown_rx,
                            send_stall,
                        )
                        .await;
                        break;
                    }
                }
            }
        }
    });

    Ok(rx)
}

pub(super) async fn handle_signals_sse(
    State(state): State<HttpState>,
    headers: HeaderMap,
    Path(ns): Path<String>,
    Query(q): Query<SseQuery>,
) -> Result<Sse<impl futures_util::Stream<Item = Result<Event, Infallible>>>, HttpError> {
    let key_prefix = decode_bytes_field(q.prefix.clone(), q.prefix_b64.clone(), "prefix")?;
    let prepared = authenticate_and_authorize_sse(&state, &headers, &ns, &key_prefix)?;
    let (sub, epoch, start_seq) = open_sse_subscription(&state, &headers, &ns, key_prefix, &q)?;
    let rx = spawn_sse_stream(&state, prepared, sub, epoch, start_seq)?;

    Ok(Sse::new(ReceiverStream::new(rx))
        .keep_alive(KeepAlive::new().interval(Duration::from_secs(15))))
}

async fn send_sse_revoked_error(
    tx: &mpsc::Sender<Result<Event, Infallible>>,
    shutdown_rx: &mut watch::Receiver<bool>,
    stall: Duration,
) {
    let payload = serde_json::json!({
        "error": MembusError::Unauthorized("subscription authorization revoked".to_owned()).to_string()
    })
    .to_string();
    let _ = send_sse_bounded(
        tx,
        Ok(Event::default().event("error").data(payload)),
        shutdown_rx,
        stall,
    )
    .await;
}

enum SseSendOutcome {
    Sent,
    Revoked,
    Stop,
}

#[allow(clippy::too_many_arguments)]
async fn send_sse_authorized_bounded(
    tx: &mpsc::Sender<Result<Event, Infallible>>,
    item: Result<Event, Infallible>,
    shutdown_rx: &mut watch::Receiver<bool>,
    auth_gen_rx: &mut watch::Receiver<u64>,
    auth_store: &AuthStore,
    token_digest: Option<&[u8; 32]>,
    namespace: &str,
    key_prefix: &[u8],
    stall: Duration,
) -> SseSendOutcome {
    if *shutdown_rx.borrow() {
        return SseSendOutcome::Stop;
    }
    let deadline = tokio::time::Instant::now() + stall;
    loop {
        tokio::select! {
            biased;
            _ = wait_shutdown_ref(shutdown_rx) => return SseSendOutcome::Stop,
            _ = tokio::time::sleep_until(deadline) => return SseSendOutcome::Stop,
            res = auth_gen_rx.changed() => {
                if res.is_err() {
                    return SseSendOutcome::Stop;
                }
                if recheck_sse_auth(auth_store, token_digest, namespace, key_prefix).is_err() {
                    return SseSendOutcome::Revoked;
                }
            }
            res = tx.reserve() => match res {
                Ok(permit) => {
                    if check_sse_auth_if_changed(
                        auth_gen_rx,
                        auth_store,
                        token_digest,
                        namespace,
                        key_prefix,
                    )
                    .is_err()
                    {
                        return SseSendOutcome::Revoked;
                    }
                    permit.send(item);
                    return SseSendOutcome::Sent;
                }
                Err(_) => return SseSendOutcome::Stop,
            }
        }
    }
}

async fn send_sse_bounded(
    tx: &mpsc::Sender<Result<Event, Infallible>>,
    item: Result<Event, Infallible>,
    shutdown_rx: &mut watch::Receiver<bool>,
    stall: Duration,
) -> bool {
    matches!(
        tokio::time::timeout(stall, send_sse_or_shutdown(tx, item, shutdown_rx)).await,
        Ok(true)
    )
}

async fn send_sse_or_shutdown(
    tx: &mpsc::Sender<Result<Event, Infallible>>,
    item: Result<Event, Infallible>,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> bool {
    if *shutdown_rx.borrow() {
        return false;
    }
    tokio::select! {
        biased;
        _ = wait_shutdown_ref(shutdown_rx) => false,
        res = tx.send(item) => res.is_ok(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{tenant_token_binding, AuthConfig};
    use crate::signals::{SignalBroker, SignalConfig, SignalRing};
    use crate::storage::{RocksDbStorage, StorageConfig, StorageEngine};
    use crate::transport::{ServerConfig, ServerContext};
    use crate::types::{Ack, ExpectedVersion};
    use crate::SignalPublisher;
    use axum::http::{header, HeaderValue};

    fn test_http_state(
        auth_store: Arc<AuthStore>,
    ) -> (
        tempfile::TempDir,
        Arc<RocksDbStorage>,
        watch::Sender<bool>,
        HttpState,
    ) {
        let dir = tempfile::tempdir().expect("tempdir");
        let signal_cfg = SignalConfig::default();
        let ring = Arc::new(SignalRing::new(signal_cfg));
        let storage = Arc::new(
            RocksDbStorage::open(
                dir.path(),
                StorageConfig::default(),
                Arc::clone(&ring) as Arc<dyn SignalPublisher>,
            )
            .expect("open storage"),
        );
        let broker = Arc::new(SignalBroker::new(
            Arc::clone(&storage) as Arc<dyn StorageEngine>,
            ring,
            signal_cfg,
        ));
        let ctx = ServerContext::new(
            Arc::clone(&storage) as Arc<dyn StorageEngine>,
            broker,
            ServerConfig::default(),
        )
        .with_auth_store(auth_store);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        (dir, storage, shutdown_tx, HttpState { ctx, shutdown_rx })
    }

    fn bearer_headers(tok: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {tok}")).expect("header"),
        );
        h
    }

    fn default_query() -> SseQuery {
        SseQuery {
            mode: Some("each".to_owned()),
            prefix: None,
            prefix_b64: None,
            epoch: Some(0),
            since_seq: Some(0),
            max_pending: None,
        }
    }

    #[tokio::test]
    async fn sse_revocation_between_auth_and_spawn_rejects_stream() {
        let tok = "test-sserace-aaaa";
        let binding =
            tenant_token_binding(tok, "tenant:sserace", "sserace", vec![Permission::Read])
                .expect("binding");
        let auth_store = Arc::new(AuthStore::new(AuthConfig::enforced(vec![binding])));
        let (_dir, _storage, _shutdown_tx, state) = test_http_state(Arc::clone(&auth_store));
        let headers = bearer_headers(tok);
        let ns = "t:sserace:ws1";

        let prepared = authenticate_and_authorize_sse(&state, &headers, ns, b"")
            .map_err(|e| e.0)
            .expect("auth");
        let (sub, epoch, start_seq) =
            open_sse_subscription(&state, &headers, ns, Vec::new(), &default_query())
                .map_err(|e| e.0)
                .expect("open sub");

        // Revoke AFTER auth and BEFORE spawning/accepting the SSE stream.
        assert!(auth_store.revoke_token(tok));

        let err = match spawn_sse_stream(&state, prepared, sub, epoch, start_seq) {
            Ok(_) => panic!("revoked SSE stream must be rejected before spawn"),
            Err(err) => err,
        };
        assert!(matches!(err.0, MembusError::Unauthorized(_)), "{:?}", err.0);
        assert_eq!(state.ctx.active_streams(), 0);
    }

    #[tokio::test]
    async fn sse_narrowing_between_auth_and_spawn_rejects_stream() {
        let tok = "test-ssenarrow-aa";
        let binding = tenant_token_binding(
            tok,
            "tenant:ssenarrow",
            "ssenarrow",
            vec![Permission::Read, Permission::Write],
        )
        .expect("binding");
        let auth_store = Arc::new(AuthStore::new(AuthConfig::enforced(vec![binding])));
        let (_dir, _storage, _shutdown_tx, state) = test_http_state(Arc::clone(&auth_store));
        let headers = bearer_headers(tok);
        let ns = "t:ssenarrow:ws1";

        let prepared = authenticate_and_authorize_sse(&state, &headers, ns, b"")
            .map_err(|e| e.0)
            .expect("auth");
        let (sub, epoch, start_seq) =
            open_sse_subscription(&state, &headers, ns, Vec::new(), &default_query())
                .map_err(|e| e.0)
                .expect("open sub");

        // Narrow token to Write-only between auth and spawn.
        let narrowed = tenant_token_binding(
            tok,
            "tenant:ssenarrow",
            "ssenarrow",
            vec![Permission::Write],
        )
        .expect("narrow");
        auth_store.upsert_token(narrowed).expect("upsert");

        let err = match spawn_sse_stream(&state, prepared, sub, epoch, start_seq) {
            Ok(_) => panic!("narrowed SSE stream must be rejected"),
            Err(err) => err,
        };
        assert!(matches!(err.0, MembusError::Unauthorized(_)), "{:?}", err.0);
        assert_eq!(state.ctx.active_streams(), 0);
    }

    #[tokio::test]
    async fn sse_disabled_to_enforced_between_auth_and_spawn_rejects_stream() {
        let auth_store = Arc::new(AuthStore::disabled());
        let (_dir, _storage, _shutdown_tx, state) = test_http_state(Arc::clone(&auth_store));
        let headers = HeaderMap::new();
        let ns = "t:ssemode:ws1";

        let prepared = authenticate_and_authorize_sse(&state, &headers, ns, b"")
            .map_err(|e| e.0)
            .expect("auth");
        let (sub, epoch, start_seq) =
            open_sse_subscription(&state, &headers, ns, Vec::new(), &default_query())
                .map_err(|e| e.0)
                .expect("open sub");

        let other = tenant_token_binding(
            "test-ssemode-aaaa",
            "tenant:ssemode",
            "ssemode",
            vec![Permission::Read],
        )
        .expect("other");
        auth_store
            .reload(AuthConfig::enforced(vec![other]))
            .expect("reload enforced");

        let err = match spawn_sse_stream(&state, prepared, sub, epoch, start_seq) {
            Ok(_) => panic!("anonymous SSE stream must be rejected after Enforced reload"),
            Err(err) => err,
        };
        assert!(matches!(err.0, MembusError::Unauthorized(_)), "{:?}", err.0);
        assert_eq!(state.ctx.active_streams(), 0);
    }

    #[tokio::test]
    async fn sse_unrelated_token_revocation_between_auth_and_spawn_keeps_stream_alive() {
        let tok_a = "test-ssekeep-aaaa";
        let tok_b = "test-ssedrop-bbbb";
        let auth_store = Arc::new(AuthStore::new(AuthConfig::enforced(vec![
            tenant_token_binding(tok_a, "tenant:ssekeep", "ssekeep", vec![Permission::Read])
                .expect("a"),
            tenant_token_binding(tok_b, "tenant:ssedrop", "ssedrop", vec![Permission::Read])
                .expect("b"),
        ])));
        let (_dir, storage, _shutdown_tx, state) = test_http_state(Arc::clone(&auth_store));
        let headers = bearer_headers(tok_a);
        let ns = "t:ssekeep:ws1";

        let prepared = authenticate_and_authorize_sse(&state, &headers, ns, b"")
            .map_err(|e| e.0)
            .expect("auth");
        let (sub, epoch, start_seq) =
            open_sse_subscription(&state, &headers, ns, Vec::new(), &default_query())
                .map_err(|e| e.0)
                .expect("open sub");

        // Revoke unrelated token B between auth and spawn.
        assert!(auth_store.revoke_token(tok_b));

        let mut rx = spawn_sse_stream(&state, prepared, sub, epoch, start_seq)
            .map_err(|e| e.0)
            .expect("unrelated revoke must not break tok_a SSE stream");
        let first = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("subscribed event")
            .expect("open");
        assert!(first.is_ok());

        storage
            .put(ns, b"k1", b"v1", Ack::Flush, ExpectedVersion::Any)
            .expect("put");
        let second = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("signal event")
            .expect("open");
        assert!(second.is_ok());
    }
}
