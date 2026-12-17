use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::ws::{Message, WebSocket};
use futures_util::stream::SplitSink;
use futures_util::SinkExt;
use parking_lot::Mutex;
use serde::Deserialize;
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{mpsc, oneshot, watch};

use crate::transport::http::state::{
    default_ack, default_expected, wait_shutdown_ref, HttpState, StreamSub,
};
use sha2::{Digest, Sha256};

use crate::types::{
    Ack, ExpectedVersion, IndexMutations, MembusError, Permission, Principal, SearchLogOp,
    SearchQuery,
};

#[derive(Deserialize)]
pub(super) struct WsEnvelope {
    pub(super) id: u64,
    #[serde(flatten)]
    pub(super) op: WsOp,
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub(super) enum WsOp {
    Ping,
    Health,
    Authenticate {
        token: String,
    },
    Get {
        namespace: String,
        key_utf8: Option<String>,
        key_b64: Option<String>,
    },
    Put {
        namespace: String,
        key_utf8: Option<String>,
        key_b64: Option<String>,
        value_utf8: Option<String>,
        value_b64: Option<String>,
        #[serde(default = "default_ack")]
        ack: Ack,
        #[serde(default = "default_expected")]
        expected: ExpectedVersion,
        indexes: Option<IndexMutations>,
        search_op: Option<SearchLogOp>,
    },
    Remove {
        namespace: String,
        key_utf8: Option<String>,
        key_b64: Option<String>,
        #[serde(default = "default_ack")]
        ack: Ack,
        #[serde(default = "default_expected")]
        expected: ExpectedVersion,
        search_op: Option<SearchLogOp>,
    },
    Search {
        query: SearchQuery,
    },
    SubscribeEach {
        namespace: String,
        prefix_utf8: Option<String>,
        prefix_b64: Option<String>,
        epoch: Option<u64>,
        since_seq: Option<u64>,
    },
    SubscribeLive {
        namespace: String,
        prefix_utf8: Option<String>,
        prefix_b64: Option<String>,
        max_pending: Option<usize>,
    },
    Cancel {
        stream_id: u64,
    },
}

pub(super) async fn run_ws_writer(
    mut ws_tx: SplitSink<WebSocket, Message>,
    mut control_rx: mpsc::Receiver<Message>,
    mut data_rx: mpsc::Receiver<Message>,
    mut writer_shutdown: watch::Receiver<bool>,
) {
    loop {
        let msg_opt = tokio::select! {
            biased;
            _ = wait_shutdown_ref(&mut writer_shutdown) => None,
            ctrl = control_rx.recv() => ctrl,
            data = data_rx.recv() => data,
        };
        let Some(m) = msg_opt else {
            break;
        };
        let send_ok = tokio::select! {
            biased;
            _ = wait_shutdown_ref(&mut writer_shutdown) => false,
            res = tokio::time::timeout(Duration::from_secs(5), ws_tx.send(m)) => {
                matches!(res, Ok(Ok(())))
            }
        };
        if !send_ok {
            break;
        }
    }
    if !*writer_shutdown.borrow() {
        let _ = tokio::time::timeout(Duration::from_millis(500), ws_tx.close()).await;
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum WsCancelReason {
    ClientCancel,
    AuthChanged,
}

pub(super) struct WsStreamTable {
    pub(super) closed: bool,
    pub(super) auth_epoch: u64,
    pub(super) auth_generation: u64,
    pub(super) token_digest: Option<[u8; 32]>,
    pub(super) authenticated: Option<Principal>,
    /// Stream ids reserved from frame admission until the owning task has queued its final
    /// frame. `None` means cancellation was already signalled; the id stays reserved (and
    /// cannot be reused) until its owner releases it.
    pub(super) streams: HashMap<u64, Option<oneshot::Sender<WsCancelReason>>>,
}

impl WsStreamTable {
    /// Signal cancellation for `stream_id`; returns whether the id is reserved.
    pub(super) fn cancel(&mut self, stream_id: u64) -> bool {
        let Some(slot) = self.streams.get_mut(&stream_id) else {
            return false;
        };
        if let Some(tx) = slot.take() {
            let _ = tx.send(WsCancelReason::ClientCancel);
        }
        true
    }

    pub(super) fn cancel_all(&mut self, reason: WsCancelReason) {
        for slot in self.streams.values_mut() {
            if let Some(tx) = slot.take() {
                let _ = tx.send(reason);
            }
        }
    }
}

pub(super) struct WsConnState {
    pub(super) http: HttpState,
    pub(super) active_streams: Mutex<WsStreamTable>,
    /// Priority control channel for RPC replies, pongs, `subscribed`, and `stream_end` frames.
    pub(super) control_tx: mpsc::Sender<Message>,
    /// Bounded data channel for push `signal` frames (non-blocking `try_send`).
    pub(super) data_tx: mpsc::Sender<Message>,
}

impl WsConnState {
    pub(super) fn snapshot_auth(&self) -> (Option<Principal>, u64) {
        let cur_gen = self.http.ctx.auth.generation();
        let mut table = self.active_streams.lock();
        if table.auth_generation != cur_gen {
            let resolved = match table.token_digest.as_ref() {
                Some(dig) => self.http.ctx.auth.authenticate_digest(dig).ok().flatten(),
                None => None,
            };
            if resolved != table.authenticated {
                table.authenticated = resolved;
                table.auth_epoch = table.auth_epoch.saturating_add(1);
                table.cancel_all(WsCancelReason::AuthChanged);
            }
            table.auth_generation = cur_gen;
        }
        (table.authenticated.clone(), table.auth_epoch)
    }

    pub(super) fn close_all_streams(&self) {
        let mut table = self.active_streams.lock();
        table.closed = true;
        table.cancel_all(WsCancelReason::ClientCancel);
    }

    /// Reserve `stream_id` on the reader loop, in frame order, before its open task is spawned,
    /// so a following `cancel` or re-`authenticate` always finds it.
    pub(super) fn reserve_stream(
        self: &Arc<Self>,
        stream_id: u64,
    ) -> Result<WsStreamSlot, MembusError> {
        let (cancel_tx, cancel_rx) = oneshot::channel::<WsCancelReason>();
        let mut table = self.active_streams.lock();
        if table.closed {
            return Err(MembusError::Closed);
        }
        if table.streams.contains_key(&stream_id) {
            return Err(MembusError::Protocol(format!(
                "duplicate ws stream_id {stream_id}"
            )));
        }
        if table.streams.len() >= self.http.ctx.config.max_subscriptions_per_conn {
            return Err(MembusError::Busy {
                retry_after_ms: 10,
                reason: "ws per-connection subscription limit reached".to_owned(),
            });
        }
        table.streams.insert(stream_id, Some(cancel_tx));
        drop(table);
        Ok(WsStreamSlot {
            conn: Arc::clone(self),
            stream_id,
            cancel_rx,
        })
    }
}

/// Owns one reserved WS stream id. Only the owner removes the id on drop, so a stale cleanup
/// can never release a reused id; drop it only after `stream_end` is queued on `data_tx`.
pub(super) struct WsStreamSlot {
    conn: Arc<WsConnState>,
    stream_id: u64,
    cancel_rx: oneshot::Receiver<WsCancelReason>,
}

impl Drop for WsStreamSlot {
    fn drop(&mut self) {
        self.conn.active_streams.lock().streams.remove(&self.stream_id);
    }
}

pub(super) fn ws_stream_end_msg(stream_id: u64, error: Option<String>) -> Message {
    Message::Text(
        serde_json::json!({
            "id": stream_id,
            "kind": "stream_end",
            "error": error,
        })
        .to_string()
        .into(),
    )
}

pub(super) struct WsSubscriptionMeta {
    pub(super) stream_id: u64,
    pub(super) captured_auth_epoch: u64,
    pub(super) namespace: String,
    pub(super) key_prefix: Vec<u8>,
    pub(super) epoch: u64,
    pub(super) start_seq: u64,
}

pub(super) fn ws_ok_msg(id: u64, kind: &str, data: serde_json::Value) -> Message {
    Message::Text(
        serde_json::json!({
            "id": id,
            "ok": true,
            "kind": kind,
            "data": data,
        })
        .to_string()
        .into(),
    )
}

pub(super) fn ws_err_msg(id: u64, err: &MembusError) -> Message {
    Message::Text(
        serde_json::json!({
            "id": id,
            "ok": false,
            "error": err.to_string(),
        })
        .to_string()
        .into(),
    )
}

pub(super) async fn send_ws_or_shutdown(
    tx: &mpsc::Sender<Message>,
    msg: Message,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> bool {
    if *shutdown_rx.borrow() {
        return false;
    }
    tokio::select! {
        biased;
        _ = wait_shutdown_ref(shutdown_rx) => false,
        res = tx.send(msg) => res.is_ok(),
    }
}

pub(super) fn apply_ws_authenticate_inline(conn: &WsConnState, id: u64, token: &str) -> Message {
    let auth_gen = conn.http.ctx.auth.generation();
    let auth_res = conn.http.ctx.auth.authenticate_token(Some(token));
    let digest: [u8; 32] = Sha256::digest(token.as_bytes()).into();
    let mut table = conn.active_streams.lock();
    table.auth_generation = auth_gen;
    match auth_res {
        Ok(Some(p)) => {
            let pid = p.id.clone();
            let changed = table.authenticated.as_ref() != Some(&p);
            table.authenticated = Some(p);
            table.token_digest = Some(digest);
            if changed {
                table.auth_epoch = table.auth_epoch.saturating_add(1);
                table.cancel_all(WsCancelReason::AuthChanged);
            }
            ws_ok_msg(
                id,
                "authenticated",
                serde_json::json!({ "principal_id": pid }),
            )
        }
        Ok(None) => {
            table.token_digest = None;
            ws_ok_msg(
                id,
                "authenticated",
                serde_json::json!({ "principal_id": "anonymous" }),
            )
        }
        Err(err) => {
            table.authenticated = None;
            table.token_digest = None;
            table.auth_epoch = table.auth_epoch.saturating_add(1);
            table.cancel_all(WsCancelReason::AuthChanged);
            ws_err_msg(id, &err)
        }
    }
}

pub(super) async fn launch_ws_subscription(
    conn: Arc<WsConnState>,
    meta: WsSubscriptionMeta,
    mut slot: WsStreamSlot,
    mut sub: StreamSub,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let stream_id = meta.stream_id;
    let stream_guard = match conn.http.ctx.try_acquire_stream_guard() {
        Ok(guard) => guard,
        Err(err) => {
            let _ = send_ws_or_shutdown(
                &conn.control_tx,
                ws_err_msg(stream_id, &err),
                &mut shutdown_rx,
            )
            .await;
            return;
        }
    };
    let (closed, auth_unchanged) = {
        let table = conn.active_streams.lock();
        (table.closed, table.auth_epoch == meta.captured_auth_epoch)
    };
    if closed {
        return;
    }
    if !auth_unchanged {
        let err = MembusError::Unauthorized(
            "ws connection authentication changed while opening subscription".to_owned(),
        );
        let _ = send_ws_or_shutdown(
            &conn.control_tx,
            ws_err_msg(stream_id, &err),
            &mut shutdown_rx,
        )
        .await;
        return;
    }
    match slot.cancel_rx.try_recv() {
        Ok(WsCancelReason::ClientCancel) | Err(oneshot::error::TryRecvError::Closed) => {
            let _ = send_ws_or_shutdown(
                &conn.data_tx,
                ws_stream_end_msg(stream_id, None),
                &mut shutdown_rx,
            )
            .await;
            return;
        }
        Ok(WsCancelReason::AuthChanged) => {
            let err = MembusError::Unauthorized("ws connection authentication changed".to_owned());
            let _ = send_ws_or_shutdown(
                &conn.data_tx,
                ws_stream_end_msg(stream_id, Some(err.to_string())),
                &mut shutdown_rx,
            )
            .await;
            return;
        }
        Err(oneshot::error::TryRecvError::Empty) => {}
    }

    // Per-stream FIFO lifecycle: `subscribed`, `signal*`, and `stream_end` all travel on `data_tx`
    // so `stream_end` is guaranteed to be the final frame for `stream_id`.
    let ack = ws_ok_msg(
        stream_id,
        "subscribed",
        serde_json::json!({ "epoch": meta.epoch, "start_seq": meta.start_seq }),
    );
    if !send_ws_or_shutdown(&conn.data_tx, ack, &mut shutdown_rx).await {
        return;
    }

    let mut auth_gen_rx = conn.http.ctx.auth.subscribe_generation();
    let sub_ns = meta.namespace;
    let sub_prefix = meta.key_prefix;
    tokio::spawn(async move {
        let _stream_guard = stream_guard;
        let end_err: Option<String> = loop {
            tokio::select! {
                biased;
                reason = &mut slot.cancel_rx => {
                    break match reason {
                        Ok(WsCancelReason::AuthChanged) => Some(
                            MembusError::Unauthorized("ws connection authentication changed".to_owned())
                                .to_string(),
                        ),
                        Ok(WsCancelReason::ClientCancel) | Err(_) => None,
                    };
                }
                _ = wait_shutdown_ref(&mut shutdown_rx) => break None,
                res = auth_gen_rx.changed() => {
                    if res.is_err() {
                        break None;
                    }
                    let (cur_p, _) = conn.snapshot_auth();
                    if let Err(err) = conn.http.ctx.auth.authorize(
                        cur_p.as_ref(),
                        &sub_ns,
                        &sub_prefix,
                        Permission::Read,
                    ) {
                        break Some(err.to_string());
                    }
                }
                next = sub.next_event() => match next {
                    Ok(Some(ev)) => {
                        let msg = Message::Text(
                            serde_json::json!({
                                "id": stream_id,
                                "kind": "signal",
                                "data": ev,
                            })
                            .to_string()
                            .into(),
                        );
                        // Non-blocking try_send ensures a slow subscriber cannot freeze the socket.
                        match conn.data_tx.try_send(msg) {
                            Ok(()) => {}
                            Err(TrySendError::Full(_)) => {
                                break Some("ws outbound queue overflowed".to_owned());
                            }
                            Err(TrySendError::Closed(_)) => break None,
                        }
                    }
                    Ok(None) => break None,
                    Err(err) => break Some(err.to_string()),
                }
            }
        };
        let _ = send_ws_or_shutdown(
            &conn.data_tx,
            ws_stream_end_msg(stream_id, end_err),
            &mut shutdown_rx,
        )
        .await;
        // Release the reserved stream_id strictly after `stream_end` is queued so a subsequent
        // reuse cannot race ahead of the terminal frame.
        drop(slot);
    });
}
