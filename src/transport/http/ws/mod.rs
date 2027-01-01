mod stream;

use std::collections::HashMap;
use std::sync::Arc;

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::State;
use axum::response::Response as AxumResponse;
use futures_util::StreamExt;
use parking_lot::Mutex;
use tokio::sync::{mpsc, watch, Semaphore};

use self::stream::{
    apply_ws_authenticate_inline, launch_ws_subscription, run_ws_writer, send_ws_or_shutdown,
    ws_err_msg, ws_ok_msg, WsConnState, WsEnvelope, WsOp, WsStreamSlot, WsStreamTable,
    WsSubscriptionMeta,
};
use crate::transport::helpers::{run_blocking_query, ConnectionGuard};
use crate::transport::http::state::{
    decode_bytes_field, require_value, wait_shutdown_ref, HttpCommitResp, HttpError, HttpState,
    StreamSub, WsUpgradeAuth,
};
use crate::transport::write_coord::{
    coordinated_put_indexed, coordinated_remove_indexed, CoordinatedPutArgs, CoordinatedRemoveArgs,
};
use crate::types::{ExpectedVersion, MembusError, Permission, Principal, SearchQuery};

pub(super) async fn handle_ws_upgrade(
    initial_auth: WsUpgradeAuth,
    State(state): State<HttpState>,
    ws: WebSocketUpgrade,
) -> Result<AxumResponse, HttpError> {
    let max_msg = state.ctx.config.max_frame_body;
    Ok(ws
        .max_message_size(max_msg)
        .max_frame_size(max_msg)
        .on_upgrade(move |socket| handle_ws_socket(socket, state, initial_auth)))
}

async fn handle_ws_socket(socket: WebSocket, state: HttpState, initial_auth: WsUpgradeAuth) {
    let _conn_guard = ConnectionGuard::acquire(&state.ctx.active_connections);
    let (ws_tx, mut ws_rx) = socket.split();
    let control_cap = state
        .ctx
        .config
        .max_subscriptions_per_conn
        .saturating_mul(2)
        .saturating_add(128)
        .max(256);
    let (control_tx, control_rx) = mpsc::channel::<Message>(control_cap);
    let (data_tx, data_rx) = mpsc::channel::<Message>(state.ctx.config.outbound_queue_capacity);

    let writer_task = tokio::spawn(run_ws_writer(
        ws_tx,
        control_rx,
        data_rx,
        state.shutdown_rx.clone(),
    ));

    let credit_window = Arc::new(Semaphore::new(
        state.ctx.config.max_in_flight_per_conn.max(1),
    ));
    let conn = Arc::new(WsConnState {
        http: state.clone(),
        active_streams: Mutex::new(WsStreamTable {
            closed: false,
            auth_epoch: 0,
            auth_generation: initial_auth.auth_generation,
            token_digest: initial_auth.token_digest,
            authenticated: initial_auth.principal,
            streams: HashMap::new(),
        }),
        control_tx,
        data_tx,
    });

    let mut shutdown_rx = state.shutdown_rx.clone();
    loop {
        let next_msg = tokio::select! {
            biased;
            _ = wait_shutdown_ref(&mut shutdown_rx) => break,
            // Writer exited (send timeout or error): stop admitting frames and free the slot.
            _ = conn.control_tx.closed() => break,
            item = ws_rx.next() => item,
        };

        let Some(Ok(msg)) = next_msg else {
            break;
        };

        match msg {
            Message::Text(text) => {
                if !handle_ws_text_frame(&conn, &credit_window, &text, &mut shutdown_rx).await {
                    break;
                }
            }
            Message::Ping(payload) => {
                let _ = conn.control_tx.try_send(Message::Pong(payload));
            }
            Message::Close(_) => break,
            Message::Pong(_) | Message::Binary(_) => {}
        }
    }

    conn.close_all_streams();
    drop(conn);
    let _ = writer_task.await;
}

async fn handle_ws_text_frame(
    conn: &Arc<WsConnState>,
    credit_window: &Arc<Semaphore>,
    text: &str,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> bool {
    let env: WsEnvelope = match serde_json::from_str(text) {
        Ok(e) => e,
        Err(err) => {
            let reply = ws_err_msg(0, &MembusError::Protocol(format!("invalid ws JSON: {err}")));
            return send_ws_or_shutdown(&conn.control_tx, reply, shutdown_rx).await;
        }
    };
    // Handle Authenticate & Cancel synchronously inline BEFORE subsequent messages.
    match env.op {
        WsOp::Authenticate { token } => {
            let reply = apply_ws_authenticate_inline(conn, env.id, &token);
            return send_ws_or_shutdown(&conn.control_tx, reply, shutdown_rx).await;
        }
        WsOp::Cancel { stream_id } => {
            let found = conn.active_streams.lock().cancel(stream_id);
            let ack = ws_ok_msg(
                env.id,
                "cancelled",
                serde_json::json!({ "stream_id": stream_id, "found": found }),
            );
            return send_ws_or_shutdown(&conn.control_tx, ack, shutdown_rx).await;
        }
        _ => {}
    }

    let permit = match Arc::clone(credit_window).try_acquire_owned() {
        Ok(p) => p,
        Err(_) => {
            let busy = ws_err_msg(
                env.id,
                &MembusError::Busy {
                    retry_after_ms: 5,
                    reason: "ws per-connection credit window exhausted".to_owned(),
                },
            );
            return send_ws_or_shutdown(&conn.control_tx, busy, shutdown_rx).await;
        }
    };

    let slot = match &env.op {
        WsOp::SubscribeEach { .. } | WsOp::SubscribeLive { .. } => {
            match conn.reserve_stream(env.id) {
                Ok(slot) => Some(slot),
                Err(err) => {
                    return send_ws_or_shutdown(
                        &conn.control_tx,
                        ws_err_msg(env.id, &err),
                        shutdown_rx,
                    )
                    .await;
                }
            }
        }
        _ => None,
    };
    // Bind the frame to the principal in effect when the reader admitted it (re-resolved against
    // current AuthStore generation) so a pipelined re-authenticate cannot re-authorize it.
    let admitted_auth = (conn.http.ctx.auth.generation(), conn.snapshot_auth());
    let conn_ref = Arc::clone(conn);
    let conn_shutdown = shutdown_rx.clone();
    tokio::spawn(async move {
        let _permit = permit;
        handle_ws_envelope(conn_ref, env, admitted_auth, slot, conn_shutdown).await;
    });
    true
}

async fn send_ws_op_result(
    conn: &WsConnState,
    id: u64,
    result: Result<(&'static str, serde_json::Value), MembusError>,
    shutdown_rx: &mut watch::Receiver<bool>,
) {
    let msg = match result {
        Ok((kind, data)) => ws_ok_msg(id, kind, data),
        Err(err) => ws_err_msg(id, &err),
    };
    let _ = send_ws_or_shutdown(&conn.control_tx, msg, shutdown_rx).await;
}

async fn handle_ws_envelope(
    conn: Arc<WsConnState>,
    env: WsEnvelope,
    admitted_auth: (u64, (Option<Principal>, u64)),
    slot: Option<WsStreamSlot>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let id = env.id;
    let (generation, (principal, captured_auth_epoch)) = admitted_auth;
    match env.op {
        WsOp::Ping => {
            let _ = send_ws_or_shutdown(
                &conn.control_tx,
                ws_ok_msg(id, "pong", serde_json::json!({})),
                &mut shutdown_rx,
            )
            .await;
        }
        // Handled inline on the reader loop; never spawned.
        WsOp::Authenticate { .. } | WsOp::Cancel { .. } => {}
        WsOp::Health => {
            let res = handle_ws_health(&conn, principal.as_ref());
            send_ws_op_result(&conn, id, res, &mut shutdown_rx).await;
        }
        WsOp::Get { .. } | WsOp::Put { .. } | WsOp::Remove { .. } => {
            let res = handle_ws_kv(&conn, generation, principal.as_ref(), env.op).await;
            send_ws_op_result(&conn, id, res, &mut shutdown_rx).await;
        }
        WsOp::Search { query } => {
            let res = handle_ws_search(&conn, principal.as_ref(), query).await;
            send_ws_op_result(&conn, id, res, &mut shutdown_rx).await;
        }
        WsOp::SubscribeEach { .. } | WsOp::SubscribeLive { .. } => {
            if let Some(slot) = slot {
                handle_ws_subscribe(
                    conn,
                    id,
                    principal.as_ref(),
                    captured_auth_epoch,
                    slot,
                    env.op,
                    shutdown_rx,
                )
                .await;
            }
        }
    }
}

fn handle_ws_health(
    conn: &WsConnState,
    principal: Option<&Principal>,
) -> Result<(&'static str, serde_json::Value), MembusError> {
    conn.http.ctx.auth.require_authenticated(principal)?;
    let status = conn.http.ctx.health_status();
    Ok(("health", serde_json::to_value(status).unwrap_or_default()))
}

async fn handle_ws_kv(
    conn: &WsConnState,
    generation: u64,
    principal: Option<&Principal>,
    op: WsOp,
) -> Result<(&'static str, serde_json::Value), MembusError> {
    match op {
        WsOp::Get {
            namespace,
            key_utf8,
            key_b64,
        } => {
            let key = decode_bytes_field(key_utf8, key_b64, "key")?;
            conn.http
                .ctx
                .auth
                .authorize(principal, &namespace, &key, Permission::Read)?;
            let storage = Arc::clone(&conn.http.ctx.storage);
            let rec = tokio::task::spawn_blocking(move || storage.get(&namespace, &key))
                .await
                .unwrap_or_else(|e| Err(MembusError::Storage(format!("ws get failed: {e}"))))?;
            Ok(("get", serde_json::to_value(rec).unwrap_or_default()))
        }
        WsOp::Put {
            namespace,
            key_utf8,
            key_b64,
            value_utf8,
            value_b64,
            ack,
            expected,
            indexes,
            search_op,
        } => {
            let key = decode_bytes_field(key_utf8, key_b64, "key")?;
            let value = require_value(value_utf8, value_b64)?;
            conn.http
                .ctx
                .auth
                .authorize(principal, &namespace, &key, Permission::Write)?;
            if !matches!(expected, ExpectedVersion::Any) {
                conn.http
                    .ctx
                    .auth
                    .authorize(principal, &namespace, &key, Permission::Read)?;
            }
            if let Some(idx) = &indexes {
                conn.http
                    .ctx
                    .auth
                    .authorize_index_mutations(principal, &namespace, idx)?;
            }
            if let Some(op) = &search_op {
                conn.http.ctx.auth.authorize_search_op(principal, op)?;
            }
            let mut ctx = conn.http.ctx.clone();
            ctx.auth_generation = generation;
            let storage = Arc::clone(&conn.http.ctx.storage);
            let search = conn.http.ctx.search.clone();
            let coord = tokio::task::spawn_blocking(move || {
                let _fence = ctx.acquire_client_write_fence(None)?;
                coordinated_put_indexed(
                    &storage,
                    search.as_ref(),
                    CoordinatedPutArgs {
                        namespace: &namespace,
                        key: &key,
                        value: &value,
                        ack,
                        expected,
                        indexes: indexes.as_ref(),
                        search_op,
                        idempotency: None,
                        lease_guard: None,
                    },
                )
            })
            .await
            .unwrap_or_else(|e| Err(MembusError::Storage(format!("ws put failed: {e}"))))?;
            let payload = HttpCommitResp::from(coord);
            Ok(("commit", serde_json::to_value(payload).unwrap_or_default()))
        }
        WsOp::Remove {
            namespace,
            key_utf8,
            key_b64,
            ack,
            expected,
            search_op,
        } => {
            let key = decode_bytes_field(key_utf8, key_b64, "key")?;
            conn.http
                .ctx
                .auth
                .authorize(principal, &namespace, &key, Permission::Write)?;
            if !matches!(expected, ExpectedVersion::Any) {
                conn.http
                    .ctx
                    .auth
                    .authorize(principal, &namespace, &key, Permission::Read)?;
            }
            if let Some(op) = &search_op {
                conn.http.ctx.auth.authorize_search_op(principal, op)?;
            }
            let mut ctx = conn.http.ctx.clone();
            ctx.auth_generation = generation;
            let storage = Arc::clone(&conn.http.ctx.storage);
            let search = conn.http.ctx.search.clone();
            let coord = tokio::task::spawn_blocking(move || {
                let _fence = ctx.acquire_client_write_fence(None)?;
                coordinated_remove_indexed(
                    &storage,
                    search.as_ref(),
                    CoordinatedRemoveArgs {
                        namespace: &namespace,
                        key: &key,
                        ack,
                        expected,
                        search_op,
                        idempotency: None,
                        lease_guard: None,
                    },
                )
            })
            .await
            .unwrap_or_else(|e| Err(MembusError::Storage(format!("ws remove failed: {e}"))))?;
            let payload = HttpCommitResp::from(coord);
            Ok(("commit", serde_json::to_value(payload).unwrap_or_default()))
        }
        _ => Err(MembusError::Protocol(
            "unexpected op in ws kv handler".to_owned(),
        )),
    }
}

async fn handle_ws_search(
    conn: &WsConnState,
    principal: Option<&Principal>,
    query: SearchQuery,
) -> Result<(&'static str, serde_json::Value), MembusError> {
    let ns = query.namespace.as_deref().unwrap_or("*");
    conn.http
        .ctx
        .auth
        .authorize(principal, ns, b"", Permission::Read)?;
    let search = conn.http.ctx.search.clone().ok_or_else(|| {
        MembusError::InvalidArgument("search engine is not enabled on this server".to_owned())
    })?;
    let page = run_blocking_query(conn.http.ctx.config.query_timeout, "ws_search", move || {
        search.search(&query)
    })
    .await?;
    Ok(("search", serde_json::to_value(page).unwrap_or_default()))
}

async fn handle_ws_subscribe(
    conn: Arc<WsConnState>,
    id: u64,
    principal: Option<&Principal>,
    captured_auth_epoch: u64,
    slot: WsStreamSlot,
    op: WsOp,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let open_res: Result<(String, Vec<u8>, u64, u64, StreamSub), MembusError> = match op {
        WsOp::SubscribeEach {
            namespace,
            prefix_utf8,
            prefix_b64,
            epoch,
            since_seq,
        } => (|| {
            let prefix = decode_bytes_field(prefix_utf8, prefix_b64, "prefix")?;
            conn.http
                .ctx
                .auth
                .authorize(principal, &namespace, &prefix, Permission::Read)?;
            let ep = epoch.unwrap_or(0);
            let since = since_seq.unwrap_or_else(|| conn.http.ctx.storage.latest_seq());
            let sub = conn.http.ctx.broker.subscribe_each_change(
                &namespace,
                prefix.clone(),
                ep,
                since,
            )?;
            let ep_out = sub.epoch();
            let seq_out = sub.cursor_seq();
            Ok((
                namespace,
                prefix,
                ep_out,
                seq_out,
                StreamSub::EachChange(sub),
            ))
        })(),
        WsOp::SubscribeLive {
            namespace,
            prefix_utf8,
            prefix_b64,
            max_pending,
        } => (|| {
            let prefix = decode_bytes_field(prefix_utf8, prefix_b64, "prefix")?;
            conn.http
                .ctx
                .auth
                .authorize(principal, &namespace, &prefix, Permission::Read)?;
            let sub =
                conn.http
                    .ctx
                    .broker
                    .subscribe_live(&namespace, prefix.clone(), max_pending)?;
            let ep_out = sub.epoch();
            let seq_out = conn.http.ctx.storage.latest_seq();
            Ok((namespace, prefix, ep_out, seq_out, StreamSub::Live(sub)))
        })(),
        _ => Err(MembusError::Protocol(
            "unexpected op in ws subscribe handler".to_owned(),
        )),
    };

    match open_res {
        Ok((namespace, key_prefix, epoch, start_seq, sub)) => {
            launch_ws_subscription(
                conn,
                WsSubscriptionMeta {
                    stream_id: id,
                    captured_auth_epoch,
                    namespace,
                    key_prefix,
                    epoch,
                    start_seq,
                },
                slot,
                sub,
                shutdown_rx,
            )
            .await;
        }
        Err(err) => {
            let _ =
                send_ws_or_shutdown(&conn.control_tx, ws_err_msg(id, &err), &mut shutdown_rx).await;
            drop(slot);
        }
    }
}
