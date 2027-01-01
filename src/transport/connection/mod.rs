mod auth;
mod index_search;
mod kv;
mod leases_catalog;
mod signals_admin;
mod state;

use std::sync::Arc;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{mpsc, oneshot, watch, OwnedSemaphorePermit};

use crate::protocol::message::{
    OP_AUTHENTICATE, OP_CLOSE_SNAPSHOT, OP_RENEW_LEASE, OP_SUBSCRIBE_EACH, OP_SUBSCRIBE_LIVE,
};
use crate::protocol::{
    decode_request, read_frame, run_batched_frame_writer, Frame, FrameKind, Request, Response,
    WriteOptions,
};
use crate::transport::context::ServerContext;
use crate::transport::helpers::ConnectionGuard;
use crate::types::{AuthMode, MembusError, Principal};

/// Maximum binary frame body accepted from an unauthenticated connection when auth is enforced (64 KiB).
pub const PREAUTH_MAX_FRAME_BODY: usize = 64 * 1024;

use auth::authorize_request;
use signals_admin::{
    start_each_change_stream, start_live_stream, EachChangeParams, LiveStreamParams,
    SubscriptionStreamCtx,
};
use state::{
    apply_authenticate_inline, build_response_frame, send_or_shutdown, ConnectionState,
    StreamEndReason,
};

/// Serve one multiplexed client connection until EOF, protocol error, or server shutdown.
pub async fn serve_connection<S>(
    stream: S,
    ctx: ServerContext,
    mut shutdown_rx: watch::Receiver<bool>,
) where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let _conn_guard = ConnectionGuard::acquire(&ctx.active_connections);
    let (mut reader, mut writer) = tokio::io::split(stream);
    let (outbound_tx, mut outbound_rx) = mpsc::channel::<Frame>(ctx.config.outbound_queue_capacity);
    let max_frame_body = ctx.config.max_frame_body;

    let mut writer_task = tokio::spawn(async move {
        run_batched_frame_writer(&mut writer, &mut outbound_rx, max_frame_body).await;
    });

    let mut conn = Arc::new(ConnectionState::new(ctx, outbound_tx));
    let mut read_buf = BytesMut::with_capacity(64 * 1024);
    let snapshot_ttl = conn.ctx.config.snapshot_ttl;
    let reap_period = if snapshot_ttl.is_zero() {
        Duration::from_secs(3600)
    } else {
        (snapshot_ttl / 2).clamp(Duration::from_millis(25), Duration::from_secs(30))
    };
    let mut reap_interval = tokio::time::interval(reap_period);
    reap_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let preauth_deadline = tokio::time::Instant::now() + conn.ctx.config.preauth_timeout;

    let writer_completed = {
        let ingress = async {
            loop {
                let authed = conn.ctx.auth.mode() != AuthMode::Enforced || conn.is_authenticated();
                let frame_cap = if authed {
                    max_frame_body
                } else {
                    max_frame_body.min(PREAUTH_MAX_FRAME_BODY)
                };
                let frame_opt = tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                        continue;
                    }
                    _ = tokio::time::sleep_until(preauth_deadline), if !authed => {
                        break;
                    }
                    _ = reap_interval.tick() => {
                        conn.snapshots.lock().reap_expired(snapshot_ttl);
                        continue;
                    }
                    res = read_frame(&mut reader, &mut read_buf, frame_cap) => {
                        match res {
                            Ok(frame_opt) => frame_opt,
                            Err(_) => break,
                        }
                    }
                };

                let Some(frame) = frame_opt else {
                    break;
                };

                // Keep the old generation on frames already dispatched. Connection
                // resources and the stream table remain shared across generations.
                let generation = conn.ctx.auth.generation();
                if generation != conn.ctx.auth_generation {
                    Arc::make_mut(&mut conn).ctx.auth_generation = generation;
                }
                if !handle_inbound_frame(&conn, frame, max_frame_body, &mut shutdown_rx).await {
                    break;
                }
            }
        };
        tokio::select! {
            biased;
            _ = &mut writer_task => true,
            _ = ingress => false,
        }
    };

    conn.close_and_cancel_all_streams();
    drop(conn);
    if !writer_completed
        && tokio::time::timeout(Duration::from_secs(5), &mut writer_task)
            .await
            .is_err()
    {
        writer_task.abort();
    }
}

async fn handle_inbound_frame(
    conn: &Arc<ConnectionState>,
    frame: Frame,
    max_frame_body: usize,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> bool {
    match frame.kind {
        FrameKind::Ping => {
            let pong = Frame::new(FrameKind::Pong, frame.stream_id, frame.payload);
            send_or_shutdown(&conn.outbound_tx, pong, shutdown_rx).await
        }
        FrameKind::Cancel => {
            conn.signal_stream_cancel(frame.stream_id, StreamEndReason::ClientCancel);
            true
        }
        FrameKind::Request => {
            // Process `Authenticate` synchronously inline on the reader loop BEFORE
            // dispatching any subsequent pipelined frames so `[Authenticate, Get]`
            // never races and principal switches immediately revoke active streams.
            if frame.payload.first() == Some(&OP_AUTHENTICATE) {
                let response = match decode_request(&frame.payload) {
                    Ok(Request::Authenticate { token }) => apply_authenticate_inline(conn, &token),
                    Ok(_) => Response::Error(MembusError::Protocol(
                        "malformed authenticate frame".to_owned(),
                    )),
                    Err(err) => Response::Error(err),
                };
                let reply = build_response_frame(frame.stream_id, &response, max_frame_body);
                return send_or_shutdown(&conn.outbound_tx, reply, shutdown_rx).await;
            }

            // Snapshot release runs inline ahead of the credit window and auth. It only frees
            // what this connection holds, and ClientSnapshot::drop discards the reply, so
            // admission must never refuse it. Requests that already resolved the snapshot keep
            // their Arc<OwnedSnapshot> and finish on the pinned cut.
            if frame.payload.first() == Some(&OP_CLOSE_SNAPSHOT) {
                let response = match decode_request(&frame.payload) {
                    Ok(Request::CloseSnapshot { snapshot_id }) => conn.close_snapshot(snapshot_id),
                    Ok(_) => Response::Error(MembusError::Protocol(
                        "malformed close_snapshot frame".to_owned(),
                    )),
                    Err(err) => Response::Error(err),
                };
                let reply = build_response_frame(frame.stream_id, &response, max_frame_body);
                return send_or_shutdown(&conn.outbound_tx, reply, shutdown_rx).await;
            }

            // Reserve subscription stream IDs synchronously on the reader loop so a pipelined
            // `Cancel` frame cannot overtake stream registration.
            let reserved_cancel_rx = if matches!(
                frame.payload.first(),
                Some(&OP_SUBSCRIBE_EACH | &OP_SUBSCRIBE_LIVE)
            ) {
                match conn.reserve_stream(frame.stream_id) {
                    Ok(rx) => Some(rx),
                    Err(err) => {
                        let reply = build_response_frame(
                            frame.stream_id,
                            &Response::Error(err),
                            max_frame_body,
                        );
                        return send_or_shutdown(&conn.outbound_tx, reply, shutdown_rx).await;
                    }
                }
            } else {
                None
            };

            // Lease renewals bypass the per-connection credit window and use the shared
            // resident-wide renewal admission gate so bulk load cannot starve renewals.
            let (credit_permit, renewal_permit) = if frame.payload.first() == Some(&OP_RENEW_LEASE)
            {
                match conn.ctx.renewals.try_admit() {
                    Ok(permit) => (None, Some(permit)),
                    Err(err) => {
                        let reply = build_response_frame(
                            frame.stream_id,
                            &Response::Error(err),
                            max_frame_body,
                        );
                        return send_or_shutdown(&conn.outbound_tx, reply, shutdown_rx).await;
                    }
                }
            } else {
                match Arc::clone(&conn.credit_window).try_acquire_owned() {
                    Ok(permit) => (Some(permit), None),
                    Err(_) => {
                        if reserved_cancel_rx.is_some() {
                            conn.release_stream(frame.stream_id);
                        }
                        let busy = Response::Error(MembusError::Busy {
                            retry_after_ms: 5,
                            reason: "per-connection credit window exhausted".to_owned(),
                        });
                        let reply = build_response_frame(frame.stream_id, &busy, max_frame_body);
                        return send_or_shutdown(&conn.outbound_tx, reply, shutdown_rx).await;
                    }
                }
            };

            // Snapshot auth on the reader loop in frame order (re-resolving against current
            // AuthStore generation) so pipelined frames before re-auth bind to their prior principal.
            let admitted_auth = conn.snapshot_auth();
            let conn_ref = Arc::clone(conn);
            let conn_shutdown = shutdown_rx.clone();
            tokio::spawn(async move {
                let _credit_permit = credit_permit;
                handle_request_frame(
                    conn_ref,
                    frame.stream_id,
                    frame.payload,
                    admitted_auth,
                    conn_shutdown,
                    renewal_permit,
                    reserved_cancel_rx,
                )
                .await;
            });
            true
        }
        _ => {
            let err = Response::Error(MembusError::Protocol(format!(
                "unexpected client frame kind {:?}",
                frame.kind
            )));
            let reply = build_response_frame(frame.stream_id, &err, max_frame_body);
            let _ = send_or_shutdown(&conn.outbound_tx, reply, shutdown_rx).await;
            false
        }
    }
}

async fn handle_request_frame(
    conn: Arc<ConnectionState>,
    stream_id: u64,
    payload: Bytes,
    admitted_auth: (Option<Principal>, u64),
    mut shutdown_rx: watch::Receiver<bool>,
    renewal_permit: Option<OwnedSemaphorePermit>,
    mut reserved_cancel_rx: Option<oneshot::Receiver<StreamEndReason>>,
) {
    let max_frame_body = conn.ctx.config.max_frame_body;
    let request = match decode_request(&payload) {
        Ok(req) => req,
        Err(err) => {
            if reserved_cancel_rx.is_some() {
                conn.release_stream(stream_id);
            }
            let reply = build_response_frame(stream_id, &Response::Error(err), max_frame_body);
            let _ = send_or_shutdown(&conn.outbound_tx, reply, &mut shutdown_rx).await;
            return;
        }
    };

    let (principal, captured_auth_epoch) = admitted_auth;
    if let Err(err) = authorize_request(&conn.ctx.auth, principal.as_ref(), &request) {
        if reserved_cancel_rx.is_some() {
            conn.release_stream(stream_id);
        }
        let reply = build_response_frame(stream_id, &Response::Error(err), max_frame_body);
        let _ = send_or_shutdown(&conn.outbound_tx, reply, &mut shutdown_rx).await;
        return;
    }

    match request {
        Request::SubscribeEachChange {
            namespace,
            key_prefix,
            epoch,
            since_seq,
        } => {
            let cancel_rx = match reserved_cancel_rx.take() {
                Some(rx) => rx,
                None => match conn.reserve_stream(stream_id) {
                    Ok(rx) => rx,
                    Err(err) => {
                        let reply =
                            build_response_frame(stream_id, &Response::Error(err), max_frame_body);
                        let _ = send_or_shutdown(&conn.outbound_tx, reply, &mut shutdown_rx).await;
                        return;
                    }
                },
            };
            start_each_change_stream(
                SubscriptionStreamCtx {
                    conn,
                    stream_id,
                    captured_auth_epoch,
                    shutdown_rx,
                    cancel_rx,
                },
                EachChangeParams {
                    namespace,
                    key_prefix,
                    epoch,
                    since_seq,
                },
            )
            .await;
            return;
        }
        Request::SubscribeLive {
            namespace,
            key_prefix,
            max_pending,
        } => {
            let cancel_rx = match reserved_cancel_rx.take() {
                Some(rx) => rx,
                None => match conn.reserve_stream(stream_id) {
                    Ok(rx) => rx,
                    Err(err) => {
                        let reply =
                            build_response_frame(stream_id, &Response::Error(err), max_frame_body);
                        let _ = send_or_shutdown(&conn.outbound_tx, reply, &mut shutdown_rx).await;
                        return;
                    }
                },
            };
            start_live_stream(
                SubscriptionStreamCtx {
                    conn,
                    stream_id,
                    captured_auth_epoch,
                    shutdown_rx,
                    cancel_rx,
                },
                LiveStreamParams {
                    namespace,
                    key_prefix,
                    max_pending,
                },
            )
            .await;
            return;
        }
        _ => {
            if reserved_cancel_rx.is_some() {
                conn.release_stream(stream_id);
            }
        }
    }

    let response = dispatch_unary(&conn, principal.as_ref(), request, renewal_permit).await;
    let reply = build_response_frame(stream_id, &response, max_frame_body);
    let _ = send_or_shutdown(&conn.outbound_tx, reply, &mut shutdown_rx).await;
}

async fn dispatch_unary(
    conn: &Arc<ConnectionState>,
    principal: Option<&Principal>,
    req: Request,
    renewal_permit: Option<OwnedSemaphorePermit>,
) -> Response {
    let (opts, inner_req) = match req {
        Request::WithWriteOptions { options, inner } => (options, *inner),
        other => (WriteOptions::default(), other),
    };
    match inner_req {
        Request::Authenticate { token } => apply_authenticate_inline(conn, &token),
        Request::WithWriteOptions { .. } => Response::Error(MembusError::Protocol(
            "nested WithWriteOptions frames are not permitted".to_owned(),
        )),
        Request::Get { .. }
        | Request::GetMany { .. }
        | Request::AtomicKv { .. }
        | Request::Put { .. }
        | Request::PutIndexed { .. }
        | Request::Remove { .. }
        | Request::RemoveIndexed { .. } => {
            kv::dispatch_kv_rw(conn, principal, inner_req, opts).await
        }
        Request::CommitTx { .. }
        | Request::CommitIndexedTx { .. }
        | Request::CommitIndexedTxWithLeases { .. }
        | Request::CommitIndexedTxWithGuards { .. } => {
            kv::dispatch_tx(conn, principal, inner_req, opts).await
        }
        Request::OpenSnapshot
        | Request::CloseSnapshot { .. }
        | Request::ScanPrefix { .. }
        | Request::ScanRange { .. } => kv::dispatch_snapshot_scan(conn, inner_req).await,
        Request::PutBlob { .. }
        | Request::GetBlob { .. }
        | Request::PutCasBlob { .. }
        | Request::GetCasBlob { .. }
        | Request::HasCasBlob { .. } => kv::dispatch_blob(conn, inner_req).await,
        Request::QueryOrderedIndex { .. }
        | Request::QueryNeighbors { .. }
        | Request::BfsTraverse { .. }
        | Request::BatchNeighbors { .. } => {
            index_search::dispatch_index_query(conn, principal, inner_req).await
        }
        Request::IndexDocument { .. }
        | Request::DeleteSearchDocument { .. }
        | Request::RevokeSearchPrefix { .. }
        | Request::Search(_) => index_search::dispatch_search(conn, inner_req).await,
        Request::AcquireLease { .. }
        | Request::AcquireLeaseRecoverable { .. }
        | Request::RenewLease { .. }
        | Request::ReleaseLease { .. }
        | Request::InspectLease { .. }
        | Request::ValidateLease { .. } => {
            leases_catalog::dispatch_lease(conn, principal, inner_req, opts, renewal_permit).await
        }
        Request::RegisterCollection { .. }
        | Request::GetCollection { .. }
        | Request::ListCollections
        | Request::GetCollectionVersion { .. }
        | Request::BeginMigration { .. }
        | Request::CommitMigration { .. }
        | Request::AbortMigration { .. }
        | Request::AdvanceMigrationVerification { .. }
        | Request::EnterReverseShadow { .. }
        | Request::RollbackMigration { .. }
        | Request::ContractMigration { .. } => {
            leases_catalog::dispatch_catalog(conn, principal, inner_req).await
        }
        Request::Checkpoint { .. }
        | Request::Health
        | Request::HealthV2
        | Request::NamespaceDigest { .. }
        | Request::TransitionSlotRole { .. }
        | Request::ApplyReplicatedDelta { .. } => {
            signals_admin::dispatch_admin(conn, inner_req).await
        }
        Request::SubscribeEachChange { .. } | Request::SubscribeLive { .. } => Response::Error(
            MembusError::Protocol("subscription request misrouted to unary dispatch".to_owned()),
        ),
    }
}

#[cfg(test)]
mod writer_lifetime_tests {
    use super::*;
    use std::io;
    use std::pin::Pin;
    use std::sync::atomic::Ordering;
    use std::task::{Context, Poll};

    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    use crate::protocol::frame::encode_frame_into;
    use crate::signals::{SignalBroker, SignalConfig, SignalRing};
    use crate::storage::{RocksDbStorage, SignalPublisher, StorageConfig, StorageEngine};
    use crate::transport::{MembusServer, ServerConfig};

    struct FailWriteHoldRead {
        inbound: Vec<u8>,
        cursor: usize,
        fail_writes: bool,
    }

    impl AsyncRead for FailWriteHoldRead {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if self.cursor < self.inbound.len() {
                let rem = &self.inbound[self.cursor..];
                let n = rem.len().min(buf.remaining());
                buf.put_slice(&rem[..n]);
                self.cursor += n;
                return Poll::Ready(Ok(()));
            }
            // Hold AsyncRead pending indefinitely (no peer EOF).
            Poll::Pending
        }
    }

    impl AsyncWrite for FailWriteHoldRead {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.fail_writes {
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "simulated half-closed write failure",
                )))
            } else {
                Poll::Ready(Ok(buf.len()))
            }
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn writer_completion_retires_connection_while_read_remains_pending() {
        let dir = tempfile::tempdir().unwrap();
        let signal_cfg = SignalConfig::default();
        let ring = Arc::new(SignalRing::new(signal_cfg));
        let storage = Arc::new(
            RocksDbStorage::open(
                dir.path(),
                StorageConfig::default(),
                Arc::clone(&ring) as Arc<dyn SignalPublisher>,
            )
            .unwrap(),
        );
        let broker = Arc::new(SignalBroker::new(
            Arc::clone(&storage) as Arc<dyn StorageEngine>,
            ring,
            signal_cfg,
        ));
        let server = MembusServer::new(
            Arc::clone(&storage) as Arc<dyn StorageEngine>,
            broker,
            ServerConfig::default(),
        );
        let ctx = server.context().clone();
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);

        // Feed one valid Ping frame, fail the Pong write, and keep AsyncRead pending forever.
        let mut frame_buf = BytesMut::new();
        let ping = Frame::new(FrameKind::Ping, 1, Bytes::from_static(b"hi"));
        encode_frame_into(&ping, &mut frame_buf, 1024).unwrap();
        let transport = FailWriteHoldRead {
            inbound: frame_buf.to_vec(),
            cursor: 0,
            fail_writes: true,
        };

        tokio::time::timeout(
            Duration::from_secs(3),
            serve_connection(transport, ctx.clone(), shutdown_rx),
        )
        .await
        .expect("serve_connection must retire promptly once writer completes");
        assert_eq!(ctx.active_connections.load(Ordering::Acquire), 0);
    }

    #[tokio::test]
    async fn close_snapshot_bypasses_exhausted_credit_window() {
        use crate::protocol::{decode_response, encode_request};

        let dir = tempfile::tempdir().unwrap();
        let signal_cfg = SignalConfig::default();
        let ring = Arc::new(SignalRing::new(signal_cfg));
        let storage = Arc::new(
            RocksDbStorage::open(
                dir.path(),
                StorageConfig::default(),
                Arc::clone(&ring) as Arc<dyn SignalPublisher>,
            )
            .unwrap(),
        );
        let broker = Arc::new(SignalBroker::new(
            Arc::clone(&storage) as Arc<dyn StorageEngine>,
            ring,
            signal_cfg,
        ));
        let cfg = ServerConfig {
            max_in_flight_per_conn: 1,
            ..ServerConfig::default()
        };
        let server = MembusServer::new(Arc::clone(&storage) as Arc<dyn StorageEngine>, broker, cfg);
        let ctx = server.context().clone();
        let (outbound_tx, mut outbound_rx) = mpsc::channel::<Frame>(8);
        let conn = Arc::new(ConnectionState::new(ctx, outbound_tx));

        // Insert a pinned snapshot and exhaust the per-connection credit window completely.
        let snap = Arc::new(storage.open_snapshot().unwrap());
        conn.snapshots.lock().entries.insert(
            77,
            state::SnapshotEntry {
                snapshot: snap,
                last_used: std::time::Instant::now(),
            },
        );
        let _exhausted = Arc::clone(&conn.credit_window).try_acquire_owned().unwrap();
        assert!(conn.credit_window.try_acquire().is_err());

        let (_shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let payload = encode_request(&Request::CloseSnapshot { snapshot_id: 77 }).unwrap();
        let frame = Frame::new(FrameKind::Request, 9, payload);
        assert!(handle_inbound_frame(&conn, frame, 64 * 1024, &mut shutdown_rx).await);

        let reply = outbound_rx.recv().await.expect("inline reply frame");
        assert_eq!(reply.stream_id, 9);
        assert!(matches!(
            decode_response(&reply.payload).unwrap(),
            Response::Unit
        ));
        assert!(!conn.snapshots.lock().entries.contains_key(&77));
    }
}
