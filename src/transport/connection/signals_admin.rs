use std::sync::Arc;

use tokio::sync::{oneshot, watch};

use crate::protocol::{
    encode_signal_event, encode_stream_end, Frame, FrameKind, Request, Response,
};
use crate::signals::{EachChangeSubscription, LiveCoalescedSubscription};
use crate::storage::parity::compute_namespace_parity_digest_with_timeout;
use crate::transport::connection::state::{
    build_response_frame, send_or_shutdown, ConnectionState, StreamEndReason,
};
use crate::transport::helpers::{resolve_checkpoint_path, run_blocking_query};
use crate::transport::write_coord::coordinated_apply_replicated_delta;
use crate::types::{MembusError, Permission, SignalEvent};

pub(super) async fn dispatch_admin(conn: &Arc<ConnectionState>, req: Request) -> Response {
    let storage = Arc::clone(&conn.ctx.storage);
    match req {
        Request::Checkpoint { dest_dir } => {
            let safe_dest = match resolve_checkpoint_path(
                conn.ctx.config.checkpoint_root.as_deref(),
                &dest_dir,
            ) {
                Ok(path) => path,
                Err(e) => return Response::Error(e),
            };
            let ctx = conn.ctx.clone();
            let result = tokio::task::spawn_blocking(move || {
                let _policy = ctx.auth.write_policy(ctx.auth_generation)?;
                storage.create_checkpoint(&safe_dest)
            })
            .await
            .unwrap_or_else(|e| Err(MembusError::Storage(format!("checkpoint failed: {e}"))));
            match result {
                Ok(seq) => Response::Checkpoint { seq },
                Err(e) => Response::Error(e),
            }
        }
        Request::Health => Response::Health(conn.ctx.health_status()),
        Request::HealthV2 => Response::HealthV2(conn.ctx.health_status()),
        Request::NamespaceDigest {
            namespace,
            key_prefix,
            mode,
        } => {
            let catalog = Arc::clone(&conn.ctx.catalog);
            let node_id = conn.ctx.node_id().to_owned();
            let timeout = conn.ctx.config.query_timeout;
            let result = run_blocking_query(timeout, "namespace_digest", move || {
                compute_namespace_parity_digest_with_timeout(
                    storage.as_ref(),
                    catalog.as_ref(),
                    &node_id,
                    &namespace,
                    &key_prefix,
                    mode,
                    timeout,
                )
            })
            .await;
            match result {
                Ok(digest) => Response::NamespaceDigest(digest),
                Err(e) => Response::Error(e),
            }
        }
        Request::TransitionSlotRole {
            expected_role,
            expected_role_epoch,
            new_role,
        } => {
            let ctx = conn.ctx.clone();
            let result = tokio::task::spawn_blocking(move || {
                let _policy = ctx.auth.write_policy(ctx.auth_generation)?;
                ctx.transition_slot_role(expected_role, expected_role_epoch, new_role)
            })
            .await
            .unwrap_or_else(|e| {
                Err(MembusError::Storage(format!(
                    "transition_slot_role failed: {e}"
                )))
            });
            match result {
                Ok(state) => Response::SlotRole(state),
                Err(e) => Response::Error(e),
            }
        }
        Request::ApplyReplicatedDelta {
            delta,
            ack,
            route_origin,
        } => {
            let ctx = conn.ctx.clone();
            let search = conn.ctx.search.clone();
            let local_node_id = conn.ctx.node_id().to_owned();
            let result = tokio::task::spawn_blocking(move || {
                let _fence = ctx.acquire_replicated_apply_fence(None)?;
                coordinated_apply_replicated_delta(
                    &storage,
                    search.as_ref(),
                    &local_node_id,
                    route_origin.as_deref(),
                    &delta,
                    ack,
                )
            })
            .await
            .unwrap_or_else(|e| {
                Err(MembusError::Storage(format!(
                    "apply_replicated_delta failed: {e}"
                )))
            });
            match result {
                Ok(coord) => Response::ReplicatedApply(coord.result),
                Err(e) => Response::Error(e),
            }
        }
        _ => Response::Error(MembusError::Protocol(
            "unexpected request in admin dispatch".to_owned(),
        )),
    }
}

pub(super) struct SubscriptionStreamCtx {
    pub(super) conn: Arc<ConnectionState>,
    pub(super) stream_id: u64,
    pub(super) captured_auth_epoch: u64,
    pub(super) shutdown_rx: watch::Receiver<bool>,
    pub(super) cancel_rx: oneshot::Receiver<StreamEndReason>,
}

pub(super) struct EachChangeParams {
    pub(super) namespace: String,
    pub(super) key_prefix: Vec<u8>,
    pub(super) epoch: u64,
    pub(super) since_seq: u64,
}

pub(super) struct LiveStreamParams {
    pub(super) namespace: String,
    pub(super) key_prefix: Vec<u8>,
    pub(super) max_pending: Option<u32>,
}

enum ActiveSubscription {
    EachChange(EachChangeSubscription),
    Live(LiveCoalescedSubscription),
}

impl ActiveSubscription {
    async fn next_event(&mut self) -> Result<Option<SignalEvent>, MembusError> {
        match self {
            Self::EachChange(s) => s.next_event().await,
            Self::Live(s) => s.next_event().await,
        }
    }
}

pub(super) async fn start_each_change_stream(
    mut stream_ctx: SubscriptionStreamCtx,
    params: EachChangeParams,
) {
    let ns = params.namespace.clone();
    let prefix = params.key_prefix.clone();
    match stream_ctx.conn.ctx.broker.subscribe_each_change(
        &params.namespace,
        params.key_prefix,
        params.epoch,
        params.since_seq,
    ) {
        Ok(sub) => {
            let epoch = sub.epoch();
            let start_seq = sub.cursor_seq();
            launch_subscription_stream(
                stream_ctx,
                ns,
                prefix,
                epoch,
                start_seq,
                ActiveSubscription::EachChange(sub),
            )
            .await;
        }
        Err(err) => {
            let reply = build_response_frame(
                stream_ctx.stream_id,
                &Response::Error(err),
                stream_ctx.conn.ctx.config.max_frame_body,
            );
            let _ = send_or_shutdown(
                &stream_ctx.conn.outbound_tx,
                reply,
                &mut stream_ctx.shutdown_rx,
            )
            .await;
            stream_ctx.conn.release_stream(stream_ctx.stream_id);
        }
    }
}

pub(super) async fn start_live_stream(
    mut stream_ctx: SubscriptionStreamCtx,
    params: LiveStreamParams,
) {
    let ns = params.namespace.clone();
    let prefix = params.key_prefix.clone();
    match stream_ctx.conn.ctx.broker.subscribe_live(
        &params.namespace,
        params.key_prefix,
        params.max_pending.map(|v| v as usize),
    ) {
        Ok(sub) => {
            let epoch = sub.epoch();
            let start_seq = stream_ctx.conn.ctx.storage.latest_seq();
            launch_subscription_stream(
                stream_ctx,
                ns,
                prefix,
                epoch,
                start_seq,
                ActiveSubscription::Live(sub),
            )
            .await;
        }
        Err(err) => {
            let reply = build_response_frame(
                stream_ctx.stream_id,
                &Response::Error(err),
                stream_ctx.conn.ctx.config.max_frame_body,
            );
            let _ = send_or_shutdown(
                &stream_ctx.conn.outbound_tx,
                reply,
                &mut stream_ctx.shutdown_rx,
            )
            .await;
            stream_ctx.conn.release_stream(stream_ctx.stream_id);
        }
    }
}

fn end_error_for_cancel(
    reason: Result<StreamEndReason, oneshot::error::RecvError>,
) -> Option<MembusError> {
    match reason {
        Ok(StreamEndReason::AuthChanged) => Some(MembusError::Unauthorized(
            "connection authentication changed".to_owned(),
        )),
        Ok(StreamEndReason::ClientCancel) | Err(_) => None,
    }
}

fn check_open_subscription_auth(
    conn: &ConnectionState,
    captured_auth_epoch: u64,
    namespace: &str,
    key_prefix: &[u8],
) -> Result<bool, MembusError> {
    let (cur_p, cur_auth_epoch, closed) = conn.snapshot_auth_with_closed();
    if closed {
        return Ok(false);
    }
    if cur_auth_epoch != captured_auth_epoch {
        return Err(MembusError::Unauthorized(
            "connection authentication changed while opening subscription".to_owned(),
        ));
    }
    conn.ctx
        .auth
        .authorize(cur_p.as_ref(), namespace, key_prefix, Permission::Read)?;
    Ok(true)
}

fn recheck_active_subscription_auth(
    conn: &ConnectionState,
    captured_auth_epoch: u64,
    namespace: &str,
    key_prefix: &[u8],
) -> Result<(), MembusError> {
    let (cur_p, cur_auth_epoch) = conn.snapshot_auth();
    if cur_auth_epoch != captured_auth_epoch {
        return Err(MembusError::Unauthorized(
            "connection authentication changed".to_owned(),
        ));
    }
    conn.ctx
        .auth
        .authorize(cur_p.as_ref(), namespace, key_prefix, Permission::Read)
}

fn check_active_subscription_auth_if_changed(
    auth_gen_rx: &mut watch::Receiver<u64>,
    conn: &ConnectionState,
    captured_auth_epoch: u64,
    namespace: &str,
    key_prefix: &[u8],
) -> Result<(), MembusError> {
    match auth_gen_rx.has_changed() {
        Ok(false) => Ok(()),
        Ok(true) => {
            // Mark generation seen BEFORE re-reading AuthStore so later mutations still wake us.
            let _ = auth_gen_rx.borrow_and_update();
            recheck_active_subscription_auth(conn, captured_auth_epoch, namespace, key_prefix)
        }
        Err(_) => Err(MembusError::Unauthorized(
            "connection authentication changed".to_owned(),
        )),
    }
}

async fn launch_subscription_stream(
    mut stream_ctx: SubscriptionStreamCtx,
    namespace: String,
    key_prefix: Vec<u8>,
    epoch: u64,
    start_seq: u64,
    mut sub: ActiveSubscription,
) {
    let conn = stream_ctx.conn;
    let stream_id = stream_ctx.stream_id;
    let captured_auth_epoch = stream_ctx.captured_auth_epoch;
    let max_frame_body = conn.ctx.config.max_frame_body;
    let stream_guard = match conn.ctx.try_acquire_stream_guard() {
        Ok(guard) => guard,
        Err(err) => {
            let reply = build_response_frame(stream_id, &Response::Error(err), max_frame_body);
            let _ = send_or_shutdown(&conn.outbound_tx, reply, &mut stream_ctx.shutdown_rx).await;
            conn.release_stream(stream_id);
            return;
        }
    };
    let mut cancel_rx = stream_ctx.cancel_rx;
    // Subscribe BEFORE re-checking live auth so any revocation concurrent with or after the
    // check is guaranteed to be seen either by `check_open_subscription_auth` or by `auth_gen_rx`.
    let mut auth_gen_rx = conn.ctx.auth.subscribe_generation();
    match check_open_subscription_auth(&conn, captured_auth_epoch, &namespace, &key_prefix) {
        Ok(false) => {
            conn.release_stream(stream_id);
            return;
        }
        Err(err) => {
            let reply = build_response_frame(stream_id, &Response::Error(err), max_frame_body);
            let _ = send_or_shutdown(&conn.outbound_tx, reply, &mut stream_ctx.shutdown_rx).await;
            conn.release_stream(stream_id);
            return;
        }
        Ok(true) => {}
    }

    let ack = Response::Subscribed { epoch, start_seq };
    let ack_frame = build_response_frame(stream_id, &ack, max_frame_body);
    let ack_permit = loop {
        if *stream_ctx.shutdown_rx.borrow() {
            conn.release_stream(stream_id);
            return;
        }
        tokio::select! {
            biased;
            res = stream_ctx.shutdown_rx.changed() => {
                if res.is_err() || *stream_ctx.shutdown_rx.borrow() {
                    conn.release_stream(stream_id);
                    return;
                }
            }
            res = auth_gen_rx.changed() => {
                if res.is_err() {
                    conn.release_stream(stream_id);
                    return;
                }
                match check_open_subscription_auth(&conn, captured_auth_epoch, &namespace, &key_prefix) {
                    Ok(true) => {}
                    Ok(false) => {
                        conn.release_stream(stream_id);
                        return;
                    }
                    Err(err) => {
                        let reply = build_response_frame(stream_id, &Response::Error(err), max_frame_body);
                        let _ = send_or_shutdown(&conn.outbound_tx, reply, &mut stream_ctx.shutdown_rx).await;
                        conn.release_stream(stream_id);
                        return;
                    }
                }
            }
            res = conn.outbound_tx.reserve() => match res {
                Ok(permit) => break permit,
                Err(_) => {
                    conn.release_stream(stream_id);
                    return;
                }
            }
        }
    };
    if auth_gen_rx.has_changed().unwrap_or(true) {
        let _ = auth_gen_rx.borrow_and_update();
    }
    match check_open_subscription_auth(&conn, captured_auth_epoch, &namespace, &key_prefix) {
        Ok(true) => ack_permit.send(ack_frame),
        Ok(false) => {
            drop(ack_permit);
            conn.release_stream(stream_id);
            return;
        }
        Err(err) => {
            let reply = build_response_frame(stream_id, &Response::Error(err), max_frame_body);
            ack_permit.send(reply);
            conn.release_stream(stream_id);
            return;
        }
    }

    let outbound_tx = conn.outbound_tx.clone();
    let active_streams = Arc::clone(&conn.active_streams);
    let mut shutdown_rx = stream_ctx.shutdown_rx;
    let conn_auth = Arc::clone(&conn);
    tokio::spawn(async move {
        let _stream_guard = stream_guard;
        let end_err = 'outer: loop {
            tokio::select! {
                biased;
                reason = &mut cancel_rx => break end_error_for_cancel(reason),
                res = shutdown_rx.changed() => {
                    if res.is_err() || *shutdown_rx.borrow() {
                        break None;
                    }
                }
                res = auth_gen_rx.changed() => {
                    if res.is_err() {
                        break None;
                    }
                    if let Err(err) = recheck_active_subscription_auth(
                        &conn_auth,
                        captured_auth_epoch,
                        &namespace,
                        &key_prefix,
                    ) {
                        break Some(err);
                    }
                }
                next = sub.next_event() => match next {
                    Ok(Some(event)) => {
                        if let Err(err) = check_active_subscription_auth_if_changed(
                            &mut auth_gen_rx,
                            &conn_auth,
                            captured_auth_epoch,
                            &namespace,
                            &key_prefix,
                        ) {
                            break Some(err);
                        }
                        let encoded = encode_signal_event(&event);
                        if encoded.len() > max_frame_body {
                            break Some(MembusError::FrameTooLarge {
                                len: encoded.len(),
                                max_len: max_frame_body,
                            });
                        }
                        let frame = Frame::new(FrameKind::StreamEvent, stream_id, encoded);
                        let permit = loop {
                            tokio::select! {
                                biased;
                                reason = &mut cancel_rx => break 'outer end_error_for_cancel(reason),
                                res = shutdown_rx.changed() => {
                                    if res.is_err() || *shutdown_rx.borrow() {
                                        break 'outer None;
                                    }
                                }
                                res = auth_gen_rx.changed() => {
                                    if res.is_err() {
                                        break 'outer None;
                                    }
                                    if let Err(err) = recheck_active_subscription_auth(
                                        &conn_auth,
                                        captured_auth_epoch,
                                        &namespace,
                                        &key_prefix,
                                    ) {
                                        break 'outer Some(err);
                                    }
                                }
                                res = outbound_tx.reserve() => match res {
                                    Ok(permit) => break permit,
                                    Err(_) => break 'outer None,
                                }
                            }
                        };
                        match cancel_rx.try_recv() {
                            Ok(reason) => break end_error_for_cancel(Ok(reason)),
                            Err(oneshot::error::TryRecvError::Closed) => break None,
                            Err(oneshot::error::TryRecvError::Empty) => {}
                        }
                        if let Err(err) = check_active_subscription_auth_if_changed(
                            &mut auth_gen_rx,
                            &conn_auth,
                            captured_auth_epoch,
                            &namespace,
                            &key_prefix,
                        ) {
                            break Some(err);
                        }
                        permit.send(frame);
                    }
                    Ok(None) => break None,
                    Err(err) => break Some(err),
                }
            }
        };
        let end_frame = Frame::new(
            FrameKind::StreamEnd,
            stream_id,
            encode_stream_end(end_err.as_ref()),
        );
        // Queue StreamEnd reliably (raced against connection shutdown) before releasing the
        // stream_id reservation so no ABA reuse or silent terminal loss can occur.
        let _ = send_or_shutdown(&outbound_tx, end_frame, &mut shutdown_rx).await;
        active_streams.lock().streams.remove(&stream_id);
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{tenant_token_binding, AuthConfig, AuthStore};
    use crate::protocol::{decode_response, decode_stream_end};
    use crate::signals::{SignalBroker, SignalConfig, SignalRing};
    use crate::storage::{RocksDbStorage, StorageConfig, StorageEngine};
    use crate::transport::connection::state::apply_authenticate_inline;
    use crate::transport::{ServerConfig, ServerContext};
    use crate::types::{Ack, ExpectedVersion};
    use crate::SignalPublisher;
    use std::time::Duration;
    use tokio::sync::mpsc;

    type ConnTestEnv = (
        tempfile::TempDir,
        Arc<RocksDbStorage>,
        Arc<ConnectionState>,
        mpsc::Receiver<Frame>,
        watch::Sender<bool>,
        watch::Receiver<bool>,
    );

    fn test_conn_env(auth_store: Arc<AuthStore>, outbound_cap: usize) -> ConnTestEnv {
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
        let (outbound_tx, outbound_rx) = mpsc::channel(outbound_cap);
        let conn = Arc::new(ConnectionState::new(ctx, outbound_tx));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        (dir, storage, conn, outbound_rx, shutdown_tx, shutdown_rx)
    }

    #[tokio::test]
    async fn conn_stream_revocation_between_auth_and_launch_rejects_without_subscribed() {
        let tok = "test-connrace-aaa";
        let binding =
            tenant_token_binding(tok, "tenant:connrace", "connrace", vec![Permission::Read])
                .expect("binding");
        let auth_store = Arc::new(AuthStore::new(AuthConfig::enforced(vec![binding])));
        let (_dir, storage, conn, mut outbound_rx, _shutdown_tx, shutdown_rx) =
            test_conn_env(Arc::clone(&auth_store), 16);
        let ns = "t:connrace:ws1";

        assert!(matches!(
            apply_authenticate_inline(&conn, tok),
            Response::Authenticated { .. }
        ));
        let stream_id = 42;
        let cancel_rx = conn.reserve_stream(stream_id).expect("reserve");
        let (_principal, captured_auth_epoch) = conn.snapshot_auth();
        let sub = conn
            .ctx
            .broker
            .subscribe_each_change(ns, Vec::new(), 0, 0)
            .expect("broker sub");

        // Revoke token AFTER auth snapshot and BEFORE launch_subscription_stream runs.
        assert!(auth_store.revoke_token(tok));

        launch_subscription_stream(
            SubscriptionStreamCtx {
                conn: Arc::clone(&conn),
                stream_id,
                captured_auth_epoch,
                shutdown_rx,
                cancel_rx,
            },
            ns.to_owned(),
            Vec::new(),
            sub.epoch(),
            sub.cursor_seq(),
            ActiveSubscription::EachChange(sub),
        )
        .await;

        let frame = tokio::time::timeout(Duration::from_secs(2), outbound_rx.recv())
            .await
            .expect("reply frame")
            .expect("open");
        assert_eq!(frame.kind, FrameKind::Response);
        assert_eq!(frame.stream_id, stream_id);
        let resp = decode_response(&frame.payload).expect("decode response");
        assert!(
            matches!(resp, Response::Error(MembusError::Unauthorized(_))),
            "expected Unauthorized error without Subscribed ack, got {resp:?}"
        );
        assert_eq!(conn.ctx.active_streams(), 0);
        assert!(!conn.active_streams.lock().streams.contains_key(&stream_id));

        // Subsequent writes must NOT produce any StreamEvent on outbound_rx.
        storage
            .put(ns, b"k1", b"secret", Ack::Flush, ExpectedVersion::Any)
            .expect("put");
        assert!(
            tokio::time::timeout(Duration::from_millis(150), outbound_rx.recv())
                .await
                .is_err(),
            "revoked stream must not emit any events"
        );
    }

    #[tokio::test]
    async fn conn_stream_narrowing_and_disabled_reload_between_auth_and_launch_reject() {
        // 1. Permission narrowing (Read+Write -> Write-only).
        let tok = "test-connnarr-aaa";
        let binding = tenant_token_binding(
            tok,
            "tenant:connnarrow",
            "connnarrow",
            vec![Permission::Read, Permission::Write],
        )
        .expect("binding");
        let auth_store = Arc::new(AuthStore::new(AuthConfig::enforced(vec![binding])));
        let (_dir, _storage, conn, mut outbound_rx, _shutdown_tx, shutdown_rx) =
            test_conn_env(Arc::clone(&auth_store), 16);
        let ns = "t:connnarrow:ws1";

        assert!(matches!(
            apply_authenticate_inline(&conn, tok),
            Response::Authenticated { .. }
        ));
        let cancel_rx = conn.reserve_stream(1).expect("reserve");
        let (_, captured_auth_epoch) = conn.snapshot_auth();
        let sub = conn
            .ctx
            .broker
            .subscribe_each_change(ns, Vec::new(), 0, 0)
            .expect("sub");

        let narrowed = tenant_token_binding(
            tok,
            "tenant:connnarrow",
            "connnarrow",
            vec![Permission::Write],
        )
        .expect("narrowed");
        auth_store.upsert_token(narrowed).expect("upsert");

        launch_subscription_stream(
            SubscriptionStreamCtx {
                conn: Arc::clone(&conn),
                stream_id: 1,
                captured_auth_epoch,
                shutdown_rx,
                cancel_rx,
            },
            ns.to_owned(),
            Vec::new(),
            sub.epoch(),
            sub.cursor_seq(),
            ActiveSubscription::EachChange(sub),
        )
        .await;

        let frame = outbound_rx.recv().await.expect("frame");
        let resp = decode_response(&frame.payload).expect("resp");
        assert!(
            matches!(resp, Response::Error(MembusError::Unauthorized(_))),
            "expected Unauthorized after narrowing, got {resp:?}"
        );
        assert_eq!(conn.ctx.active_streams(), 0);

        // 2. Disabled -> Enforced reload between snapshot_auth and launch.
        let auth_store2 = Arc::new(AuthStore::disabled());
        let (_dir2, _storage2, conn2, mut outbound_rx2, _shutdown_tx2, shutdown_rx2) =
            test_conn_env(Arc::clone(&auth_store2), 16);
        let ns2 = "t:connmode:ws1";
        let cancel_rx2 = conn2.reserve_stream(2).expect("reserve");
        let (_, captured_epoch) = conn2.snapshot_auth();
        let sub2 = conn2
            .ctx
            .broker
            .subscribe_each_change(ns2, Vec::new(), 0, 0)
            .expect("sub2");

        let other = tenant_token_binding(
            "test-connmode-aaa",
            "tenant:connmode",
            "connmode",
            vec![Permission::Read],
        )
        .expect("other");
        auth_store2
            .reload(AuthConfig::enforced(vec![other]))
            .expect("reload");

        launch_subscription_stream(
            SubscriptionStreamCtx {
                conn: Arc::clone(&conn2),
                stream_id: 2,
                captured_auth_epoch: captured_epoch,
                shutdown_rx: shutdown_rx2,
                cancel_rx: cancel_rx2,
            },
            ns2.to_owned(),
            Vec::new(),
            sub2.epoch(),
            sub2.cursor_seq(),
            ActiveSubscription::EachChange(sub2),
        )
        .await;

        let frame2 = outbound_rx2.recv().await.expect("frame2");
        let resp2 = decode_response(&frame2.payload).expect("resp2");
        assert!(
            matches!(resp2, Response::Error(MembusError::Unauthorized(_))),
            "expected Unauthorized after Enforced reload, got {resp2:?}"
        );
        assert_eq!(conn2.ctx.active_streams(), 0);
    }

    #[tokio::test]
    async fn conn_stream_revocation_while_ack_backpressured_rejects_without_subscribed() {
        let tok = "test-connbp-aaaaa";
        let binding = tenant_token_binding(tok, "tenant:connbp", "connbp", vec![Permission::Read])
            .expect("binding");
        let auth_store = Arc::new(AuthStore::new(AuthConfig::enforced(vec![binding])));
        let (_dir, _storage, conn, mut outbound_rx, _shutdown_tx, shutdown_rx) =
            test_conn_env(Arc::clone(&auth_store), 1);
        let ns = "t:connbp:ws1";

        assert!(matches!(
            apply_authenticate_inline(&conn, tok),
            Response::Authenticated { .. }
        ));
        let cancel_rx = conn.reserve_stream(9).expect("reserve");
        let (_, captured_auth_epoch) = conn.snapshot_auth();
        let sub = conn
            .ctx
            .broker
            .subscribe_each_change(ns, Vec::new(), 0, 0)
            .expect("sub");

        // Fill outbound_tx (capacity 1) so launch_subscription_stream parks waiting for ack_permit.
        conn.outbound_tx
            .try_send(Frame::new(FrameKind::Pong, 0, bytes::Bytes::new()))
            .expect("fill channel");

        let conn_clone = Arc::clone(&conn);
        let launch_task = tokio::spawn(async move {
            launch_subscription_stream(
                SubscriptionStreamCtx {
                    conn: conn_clone,
                    stream_id: 9,
                    captured_auth_epoch,
                    shutdown_rx,
                    cancel_rx,
                },
                ns.to_owned(),
                Vec::new(),
                sub.epoch(),
                sub.cursor_seq(),
                ActiveSubscription::EachChange(sub),
            )
            .await;
        });

        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(auth_store.revoke_token(tok));

        // Drain the blocker Pong frame; the next frame for stream 9 MUST be Unauthorized Error.
        let blocker = outbound_rx.recv().await.expect("blocker");
        assert_eq!(blocker.kind, FrameKind::Pong);

        let reply = tokio::time::timeout(Duration::from_secs(2), outbound_rx.recv())
            .await
            .expect("reply")
            .expect("open");
        launch_task.await.expect("launch done");
        assert_eq!(reply.kind, FrameKind::Response);
        assert_eq!(reply.stream_id, 9);
        let resp = decode_response(&reply.payload).expect("resp");
        assert!(
            matches!(resp, Response::Error(MembusError::Unauthorized(_))),
            "expected Unauthorized instead of Subscribed, got {resp:?}"
        );
        assert_eq!(conn.ctx.active_streams(), 0);
    }

    #[tokio::test]
    async fn conn_stream_unrelated_revoke_keeps_stream_alive_and_own_revoke_ends_it() {
        let tok_a = "test-connkeep-aaa";
        let tok_b = "test-conndrop-bbb";
        let auth_store = Arc::new(AuthStore::new(AuthConfig::enforced(vec![
            tenant_token_binding(tok_a, "tenant:connkeep", "connkeep", vec![Permission::Read])
                .expect("a"),
            tenant_token_binding(tok_b, "tenant:conndrop", "conndrop", vec![Permission::Read])
                .expect("b"),
        ])));
        let (_dir, storage, conn, mut outbound_rx, _shutdown_tx, shutdown_rx) =
            test_conn_env(Arc::clone(&auth_store), 16);
        let ns = "t:connkeep:ws1";

        assert!(matches!(
            apply_authenticate_inline(&conn, tok_a),
            Response::Authenticated { .. }
        ));
        let cancel_rx = conn.reserve_stream(11).expect("reserve");
        let (_, captured_auth_epoch) = conn.snapshot_auth();
        let sub = conn
            .ctx
            .broker
            .subscribe_each_change(ns, Vec::new(), 0, 0)
            .expect("sub");

        // Revoke unrelated token B before launch -> stream A must still open and deliver.
        assert!(auth_store.revoke_token(tok_b));

        launch_subscription_stream(
            SubscriptionStreamCtx {
                conn: Arc::clone(&conn),
                stream_id: 11,
                captured_auth_epoch,
                shutdown_rx,
                cancel_rx,
            },
            ns.to_owned(),
            Vec::new(),
            sub.epoch(),
            sub.cursor_seq(),
            ActiveSubscription::EachChange(sub),
        )
        .await;

        let ack = outbound_rx.recv().await.expect("ack");
        assert!(matches!(
            decode_response(&ack.payload).expect("resp"),
            Response::Subscribed { .. }
        ));

        storage
            .put(ns, b"k1", b"v1", Ack::Flush, ExpectedVersion::Any)
            .expect("put");
        let ev_frame = tokio::time::timeout(Duration::from_secs(2), outbound_rx.recv())
            .await
            .expect("event")
            .expect("open");
        assert_eq!(ev_frame.kind, FrameKind::StreamEvent);

        // Now revoke token A -> must receive StreamEnd(Some(Unauthorized)).
        assert!(auth_store.revoke_token(tok_a));
        let end_frame = tokio::time::timeout(Duration::from_secs(2), outbound_rx.recv())
            .await
            .expect("end")
            .expect("open");
        assert_eq!(end_frame.kind, FrameKind::StreamEnd);
        let end_err = decode_stream_end(&end_frame.payload).expect("decode end");
        assert!(
            matches!(end_err, Some(MembusError::Unauthorized(_))),
            "expected Unauthorized stream_end, got {end_err:?}"
        );
    }
}
