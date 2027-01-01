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
    pub(super) fn snapshot_auth_with_closed(&self) -> (Option<Principal>, u64, bool) {
        let mut table = self.active_streams.lock();
        let cur_gen = self.http.ctx.auth.generation();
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
        (table.authenticated.clone(), table.auth_epoch, table.closed)
    }

    pub(super) fn snapshot_auth(&self) -> (Option<Principal>, u64) {
        let (principal, auth_epoch, _) = self.snapshot_auth_with_closed();
        (principal, auth_epoch)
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
        self.conn
            .active_streams
            .lock()
            .streams
            .remove(&self.stream_id);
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
            table.authenticated = None;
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

fn check_open_ws_subscription_auth(
    conn: &WsConnState,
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
            "ws connection authentication changed while opening subscription".to_owned(),
        ));
    }
    conn.http
        .ctx
        .auth
        .authorize(cur_p.as_ref(), namespace, key_prefix, Permission::Read)?;
    Ok(true)
}

fn recheck_active_ws_subscription_auth(
    conn: &WsConnState,
    captured_auth_epoch: u64,
    namespace: &str,
    key_prefix: &[u8],
) -> Result<(), MembusError> {
    let (cur_p, cur_auth_epoch) = conn.snapshot_auth();
    if cur_auth_epoch != captured_auth_epoch {
        return Err(MembusError::Unauthorized(
            "ws connection authentication changed".to_owned(),
        ));
    }
    conn.http
        .ctx
        .auth
        .authorize(cur_p.as_ref(), namespace, key_prefix, Permission::Read)
}

fn check_active_ws_subscription_auth_if_changed(
    auth_gen_rx: &mut watch::Receiver<u64>,
    conn: &WsConnState,
    captured_auth_epoch: u64,
    namespace: &str,
    key_prefix: &[u8],
) -> Result<(), MembusError> {
    match auth_gen_rx.has_changed() {
        Ok(false) => Ok(()),
        Ok(true) => {
            // Mark generation seen BEFORE re-reading AuthStore so later mutations still wake us.
            let _ = auth_gen_rx.borrow_and_update();
            recheck_active_ws_subscription_auth(conn, captured_auth_epoch, namespace, key_prefix)
        }
        Err(_) => Err(MembusError::Unauthorized(
            "ws connection authentication changed".to_owned(),
        )),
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
    let captured_auth_epoch = meta.captured_auth_epoch;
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
    // Subscribe BEFORE re-checking live auth so any revocation concurrent with or after the
    // check is guaranteed to be seen either by `check_open_ws_subscription_auth` or `auth_gen_rx`.
    let mut auth_gen_rx = conn.http.ctx.auth.subscribe_generation();
    match check_open_ws_subscription_auth(
        &conn,
        captured_auth_epoch,
        &meta.namespace,
        &meta.key_prefix,
    ) {
        Ok(false) => return,
        Err(err) => {
            let _ = send_ws_or_shutdown(
                &conn.control_tx,
                ws_err_msg(stream_id, &err),
                &mut shutdown_rx,
            )
            .await;
            return;
        }
        Ok(true) => {}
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
    let ack_permit = loop {
        if *shutdown_rx.borrow() {
            return;
        }
        tokio::select! {
            biased;
            _ = wait_shutdown_ref(&mut shutdown_rx) => return,
            res = auth_gen_rx.changed() => {
                if res.is_err() {
                    return;
                }
                match check_open_ws_subscription_auth(
                    &conn,
                    captured_auth_epoch,
                    &meta.namespace,
                    &meta.key_prefix,
                ) {
                    Ok(true) => {}
                    Ok(false) => return,
                    Err(err) => {
                        let _ = send_ws_or_shutdown(
                            &conn.control_tx,
                            ws_err_msg(stream_id, &err),
                            &mut shutdown_rx,
                        )
                        .await;
                        return;
                    }
                }
            }
            res = conn.data_tx.reserve() => match res {
                Ok(permit) => break permit,
                Err(_) => return,
            }
        }
    };
    if auth_gen_rx.has_changed().unwrap_or(true) {
        let _ = auth_gen_rx.borrow_and_update();
    }
    match check_open_ws_subscription_auth(
        &conn,
        captured_auth_epoch,
        &meta.namespace,
        &meta.key_prefix,
    ) {
        Ok(true) => {}
        Ok(false) => {
            drop(ack_permit);
            return;
        }
        Err(err) => {
            drop(ack_permit);
            let _ = send_ws_or_shutdown(
                &conn.control_tx,
                ws_err_msg(stream_id, &err),
                &mut shutdown_rx,
            )
            .await;
            return;
        }
    }
    match slot.cancel_rx.try_recv() {
        Ok(WsCancelReason::ClientCancel) | Err(oneshot::error::TryRecvError::Closed) => {
            ack_permit.send(ws_stream_end_msg(stream_id, None));
            return;
        }
        Ok(WsCancelReason::AuthChanged) => {
            let err = MembusError::Unauthorized("ws connection authentication changed".to_owned());
            ack_permit.send(ws_stream_end_msg(stream_id, Some(err.to_string())));
            return;
        }
        Err(oneshot::error::TryRecvError::Empty) => {
            ack_permit.send(ack);
        }
    }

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
                    if let Err(err) = recheck_active_ws_subscription_auth(
                        &conn,
                        captured_auth_epoch,
                        &sub_ns,
                        &sub_prefix,
                    ) {
                        break Some(err.to_string());
                    }
                }
                next = sub.next_event() => match next {
                    Ok(Some(ev)) => {
                        match slot.cancel_rx.try_recv() {
                            Ok(WsCancelReason::AuthChanged) => {
                                break Some(
                                    MembusError::Unauthorized(
                                        "ws connection authentication changed".to_owned(),
                                    )
                                    .to_string(),
                                );
                            }
                            Ok(WsCancelReason::ClientCancel)
                            | Err(oneshot::error::TryRecvError::Closed) => break None,
                            Err(oneshot::error::TryRecvError::Empty) => {}
                        }
                        if let Err(err) = check_active_ws_subscription_auth_if_changed(
                            &mut auth_gen_rx,
                            &conn,
                            captured_auth_epoch,
                            &sub_ns,
                            &sub_prefix,
                        ) {
                            break Some(err.to_string());
                        }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{tenant_token_binding, AuthConfig, AuthStore};
    use crate::signals::{SignalBroker, SignalConfig, SignalRing};
    use crate::storage::{RocksDbStorage, StorageConfig, StorageEngine};
    use crate::transport::{ServerConfig, ServerContext};
    use crate::types::{Ack, ExpectedVersion};
    use crate::SignalPublisher;

    type WsTestEnv = (
        tempfile::TempDir,
        Arc<RocksDbStorage>,
        Arc<WsConnState>,
        mpsc::Receiver<Message>,
        mpsc::Receiver<Message>,
        watch::Sender<bool>,
        watch::Receiver<bool>,
    );

    fn test_ws_env(auth_store: Arc<AuthStore>, data_cap: usize) -> WsTestEnv {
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
        let http = HttpState {
            ctx,
            shutdown_rx: shutdown_rx.clone(),
        };
        let (control_tx, control_rx) = mpsc::channel(16);
        let (data_tx, data_rx) = mpsc::channel(data_cap);
        let conn = Arc::new(WsConnState {
            http,
            active_streams: Mutex::new(WsStreamTable {
                closed: false,
                auth_epoch: 0,
                auth_generation: 0,
                token_digest: None,
                authenticated: None,
                streams: HashMap::new(),
            }),
            control_tx,
            data_tx,
        });
        (
            dir,
            storage,
            conn,
            control_rx,
            data_rx,
            shutdown_tx,
            shutdown_rx,
        )
    }

    fn parse_ws_json(msg: Message) -> serde_json::Value {
        match msg {
            Message::Text(txt) => serde_json::from_str(&txt).expect("valid json"),
            other => panic!("expected ws text message, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn ws_stream_revocation_between_auth_and_launch_rejects_without_subscribed() {
        let tok = "test-wsrace-aaaaa";
        let binding = tenant_token_binding(tok, "tenant:wsrace", "wsrace", vec![Permission::Read])
            .expect("binding");
        let auth_store = Arc::new(AuthStore::new(AuthConfig::enforced(vec![binding])));
        let (_dir, storage, conn, mut control_rx, mut data_rx, _shutdown_tx, shutdown_rx) =
            test_ws_env(Arc::clone(&auth_store), 16);
        let ns = "t:wsrace:ws1";

        let auth_reply = parse_ws_json(apply_ws_authenticate_inline(&conn, 1, tok));
        assert_eq!(auth_reply["ok"], true);

        let stream_id = 77;
        let slot = conn.reserve_stream(stream_id).expect("reserve");
        let (_p, captured_auth_epoch) = conn.snapshot_auth();
        let sub = conn
            .http
            .ctx
            .broker
            .subscribe_each_change(ns, Vec::new(), 0, 0)
            .expect("broker sub");
        let meta = WsSubscriptionMeta {
            stream_id,
            captured_auth_epoch,
            namespace: ns.to_owned(),
            key_prefix: Vec::new(),
            epoch: sub.epoch(),
            start_seq: sub.cursor_seq(),
        };

        // Revoke AFTER snapshot_auth and BEFORE launch_ws_subscription runs.
        assert!(auth_store.revoke_token(tok));

        launch_ws_subscription(
            Arc::clone(&conn),
            meta,
            slot,
            StreamSub::EachChange(sub),
            shutdown_rx,
        )
        .await;

        let ctrl = tokio::time::timeout(Duration::from_secs(2), control_rx.recv())
            .await
            .expect("control reply")
            .expect("open");
        let v = parse_ws_json(ctrl);
        assert_eq!(v["id"], stream_id);
        assert_eq!(v["ok"], false, "{v}");
        assert!(
            v["error"]
                .as_str()
                .is_some_and(|e| e.to_ascii_lowercase().contains("unauthorized")),
            "expected unauthorized error, got {v}"
        );
        assert_eq!(conn.http.ctx.active_streams(), 0);
        assert!(!conn.active_streams.lock().streams.contains_key(&stream_id));

        // Subsequent writes must NOT emit subscribed or signal on data_rx.
        storage
            .put(ns, b"k1", b"secret", Ack::Flush, ExpectedVersion::Any)
            .expect("put");
        assert!(
            tokio::time::timeout(Duration::from_millis(150), data_rx.recv())
                .await
                .is_err(),
            "revoked ws stream must not emit subscribed or signal frames"
        );
    }

    #[tokio::test]
    async fn ws_stream_narrowing_and_disabled_reload_between_auth_and_launch_reject() {
        // 1. Narrowing Read+Write -> Write-only.
        let tok = "test-wsnarrow-aaa";
        let binding = tenant_token_binding(
            tok,
            "tenant:wsnarrow",
            "wsnarrow",
            vec![Permission::Read, Permission::Write],
        )
        .expect("binding");
        let auth_store = Arc::new(AuthStore::new(AuthConfig::enforced(vec![binding])));
        let (_dir, _storage, conn, mut control_rx, mut data_rx, _shutdown_tx, shutdown_rx) =
            test_ws_env(Arc::clone(&auth_store), 16);
        let ns = "t:wsnarrow:ws1";

        let _ = apply_ws_authenticate_inline(&conn, 1, tok);
        let slot = conn.reserve_stream(10).expect("reserve");
        let (_, captured_auth_epoch) = conn.snapshot_auth();
        let sub = conn
            .http
            .ctx
            .broker
            .subscribe_each_change(ns, Vec::new(), 0, 0)
            .expect("sub");
        let meta = WsSubscriptionMeta {
            stream_id: 10,
            captured_auth_epoch,
            namespace: ns.to_owned(),
            key_prefix: Vec::new(),
            epoch: sub.epoch(),
            start_seq: sub.cursor_seq(),
        };

        let narrowed =
            tenant_token_binding(tok, "tenant:wsnarrow", "wsnarrow", vec![Permission::Write])
                .expect("narrowed");
        auth_store.upsert_token(narrowed).expect("upsert");

        launch_ws_subscription(
            Arc::clone(&conn),
            meta,
            slot,
            StreamSub::EachChange(sub),
            shutdown_rx,
        )
        .await;

        let v = parse_ws_json(control_rx.recv().await.expect("ctrl"));
        assert_eq!(v["ok"], false, "{v}");
        assert!(data_rx.try_recv().is_err());
        assert_eq!(conn.http.ctx.active_streams(), 0);

        // 2. Disabled -> Enforced reload between snapshot_auth and launch.
        let auth_store2 = Arc::new(AuthStore::disabled());
        let (_dir2, _storage2, conn2, mut control_rx2, mut data_rx2, _shutdown_tx2, shutdown_rx2) =
            test_ws_env(Arc::clone(&auth_store2), 16);
        let ns2 = "t:wsmode:ws1";
        let slot2 = conn2.reserve_stream(11).expect("reserve");
        let (_, captured_epoch) = conn2.snapshot_auth();
        let sub2 = conn2
            .http
            .ctx
            .broker
            .subscribe_each_change(ns2, Vec::new(), 0, 0)
            .expect("sub2");
        let meta2 = WsSubscriptionMeta {
            stream_id: 11,
            captured_auth_epoch: captured_epoch,
            namespace: ns2.to_owned(),
            key_prefix: Vec::new(),
            epoch: sub2.epoch(),
            start_seq: sub2.cursor_seq(),
        };

        let other = tenant_token_binding(
            "test-wsmode-aaaaa",
            "tenant:wsmode",
            "wsmode",
            vec![Permission::Read],
        )
        .expect("other");
        auth_store2
            .reload(AuthConfig::enforced(vec![other]))
            .expect("reload");

        launch_ws_subscription(
            Arc::clone(&conn2),
            meta2,
            slot2,
            StreamSub::EachChange(sub2),
            shutdown_rx2,
        )
        .await;

        let v2 = parse_ws_json(control_rx2.recv().await.expect("ctrl2"));
        assert_eq!(v2["ok"], false, "{v2}");
        assert!(data_rx2.try_recv().is_err());
        assert_eq!(conn2.http.ctx.active_streams(), 0);
    }

    #[tokio::test]
    async fn ws_stream_revocation_while_ack_backpressured_rejects_without_subscribed() {
        let tok = "test-wsbp-aaaaaaa";
        let binding = tenant_token_binding(tok, "tenant:wsbp", "wsbp", vec![Permission::Read])
            .expect("binding");
        let auth_store = Arc::new(AuthStore::new(AuthConfig::enforced(vec![binding])));
        let (_dir, _storage, conn, mut control_rx, mut data_rx, _shutdown_tx, shutdown_rx) =
            test_ws_env(Arc::clone(&auth_store), 1);
        let ns = "t:wsbp:ws1";

        let _ = apply_ws_authenticate_inline(&conn, 1, tok);
        let slot = conn.reserve_stream(20).expect("reserve");
        let (_, captured_auth_epoch) = conn.snapshot_auth();
        let sub = conn
            .http
            .ctx
            .broker
            .subscribe_each_change(ns, Vec::new(), 0, 0)
            .expect("sub");
        let meta = WsSubscriptionMeta {
            stream_id: 20,
            captured_auth_epoch,
            namespace: ns.to_owned(),
            key_prefix: Vec::new(),
            epoch: sub.epoch(),
            start_seq: sub.cursor_seq(),
        };

        // Fill data_tx (capacity 1) so launch_ws_subscription waits on ack_permit.
        conn.data_tx
            .try_send(Message::Text("blocker".into()))
            .expect("fill data_tx");

        let conn_clone = Arc::clone(&conn);
        let launch_task = tokio::spawn(async move {
            launch_ws_subscription(
                conn_clone,
                meta,
                slot,
                StreamSub::EachChange(sub),
                shutdown_rx,
            )
            .await;
        });

        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(auth_store.revoke_token(tok));

        let ctrl = tokio::time::timeout(Duration::from_secs(2), control_rx.recv())
            .await
            .expect("ctrl error")
            .expect("open");
        launch_task.await.expect("launch done");
        let v = parse_ws_json(ctrl);
        assert_eq!(v["id"], 20);
        assert_eq!(v["ok"], false, "{v}");

        // Drain blocker from data_rx and confirm no `subscribed` frame was queued.
        let blocker = data_rx.recv().await.expect("blocker");
        assert_eq!(blocker, Message::Text("blocker".into()));
        assert!(data_rx.try_recv().is_err());
        assert_eq!(conn.http.ctx.active_streams(), 0);
    }

    #[tokio::test]
    async fn ws_stream_unrelated_revoke_keeps_stream_alive_and_own_revoke_ends_it() {
        let tok_a = "test-wskeep-aaaaa";
        let tok_b = "test-wsdrop-bbbbb";
        let auth_store = Arc::new(AuthStore::new(AuthConfig::enforced(vec![
            tenant_token_binding(tok_a, "tenant:wskeep", "wskeep", vec![Permission::Read])
                .expect("a"),
            tenant_token_binding(tok_b, "tenant:wsdrop", "wsdrop", vec![Permission::Read])
                .expect("b"),
        ])));
        let (_dir, storage, conn, _control_rx, mut data_rx, _shutdown_tx, shutdown_rx) =
            test_ws_env(Arc::clone(&auth_store), 16);
        let ns = "t:wskeep:ws1";

        let _ = apply_ws_authenticate_inline(&conn, 1, tok_a);
        let slot = conn.reserve_stream(30).expect("reserve");
        let (_, captured_auth_epoch) = conn.snapshot_auth();
        let sub = conn
            .http
            .ctx
            .broker
            .subscribe_each_change(ns, Vec::new(), 0, 0)
            .expect("sub");
        let meta = WsSubscriptionMeta {
            stream_id: 30,
            captured_auth_epoch,
            namespace: ns.to_owned(),
            key_prefix: Vec::new(),
            epoch: sub.epoch(),
            start_seq: sub.cursor_seq(),
        };

        // Revoke unrelated token B before launch -> stream A opens and delivers events.
        assert!(auth_store.revoke_token(tok_b));

        launch_ws_subscription(
            Arc::clone(&conn),
            meta,
            slot,
            StreamSub::EachChange(sub),
            shutdown_rx,
        )
        .await;

        let ack = parse_ws_json(data_rx.recv().await.expect("ack"));
        assert_eq!(ack["kind"], "subscribed");

        storage
            .put(ns, b"k1", b"v1", Ack::Flush, ExpectedVersion::Any)
            .expect("put");
        let sig = parse_ws_json(
            tokio::time::timeout(Duration::from_secs(2), data_rx.recv())
                .await
                .expect("sig")
                .expect("open"),
        );
        assert_eq!(sig["kind"], "signal");

        // Now revoke token A -> stream ends with Unauthorized stream_end.
        assert!(auth_store.revoke_token(tok_a));
        let end = parse_ws_json(
            tokio::time::timeout(Duration::from_secs(2), data_rx.recv())
                .await
                .expect("end")
                .expect("open"),
        );
        assert_eq!(end["kind"], "stream_end", "{end}");
        assert_eq!(end["id"], 30);
        assert!(end["error"].as_str().is_some(), "{end}");
    }
}
