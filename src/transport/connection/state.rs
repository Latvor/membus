use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use sha2::{Digest, Sha256};
use tokio::sync::{mpsc, oneshot, watch, Semaphore};

use crate::protocol::{encode_response, Frame, FrameFlags, FrameKind, Response};
use crate::storage::OwnedSnapshot;
use crate::transport::ServerContext;
use crate::types::{MembusError, Principal};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum StreamEndReason {
    ClientCancel,
    AuthChanged,
}

pub(super) struct StreamTable {
    pub(super) closed: bool,
    pub(super) auth_epoch: u64,
    pub(super) auth_generation: u64,
    pub(super) token_digest: Option<[u8; 32]>,
    pub(super) authenticated: Option<Principal>,
    /// Value is `Some(cancel_tx)` until signaled (`Option::take()`), while the entry remains
    /// reserved until the owning stream task finishes queuing `StreamEnd` (owner release).
    pub(super) streams: HashMap<u64, Option<oneshot::Sender<StreamEndReason>>>,
}

pub(super) struct SnapshotEntry {
    pub(super) snapshot: Arc<OwnedSnapshot>,
    pub(super) last_used: Instant,
}

pub(super) struct SnapshotTable {
    pub(super) reserved: usize,
    pub(super) entries: HashMap<u64, SnapshotEntry>,
}

impl SnapshotTable {
    pub(super) fn reap_expired(&mut self, ttl: Duration) {
        if ttl.is_zero() {
            return;
        }
        let now = Instant::now();
        self.entries
            .retain(|_id, entry| now.saturating_duration_since(entry.last_used) < ttl);
    }
}

pub(super) struct SnapshotReservationGuard {
    pub(super) table: Arc<Mutex<SnapshotTable>>,
    pub(super) committed: bool,
}

impl SnapshotReservationGuard {
    pub(super) fn commit(mut self, id: u64, snapshot: Arc<OwnedSnapshot>) {
        let mut table = self.table.lock();
        table.reserved = table.reserved.saturating_sub(1);
        table.entries.insert(
            id,
            SnapshotEntry {
                snapshot,
                last_used: Instant::now(),
            },
        );
        self.committed = true;
    }
}

impl Drop for SnapshotReservationGuard {
    fn drop(&mut self) {
        if !self.committed {
            let mut table = self.table.lock();
            table.reserved = table.reserved.saturating_sub(1);
        }
    }
}

#[derive(Clone)]
pub(super) struct ConnectionState {
    pub(super) ctx: ServerContext,
    pub(super) credit_window: Arc<Semaphore>,
    pub(super) snapshots: Arc<Mutex<SnapshotTable>>,
    pub(super) active_streams: Arc<Mutex<StreamTable>>,
    pub(super) outbound_tx: mpsc::Sender<Frame>,
}

impl ConnectionState {
    pub(super) fn new(ctx: ServerContext, outbound_tx: mpsc::Sender<Frame>) -> Self {
        let credit_window = Arc::new(Semaphore::new(ctx.config.max_in_flight_per_conn.max(1)));
        Self {
            ctx,
            credit_window,
            snapshots: Arc::new(Mutex::new(SnapshotTable {
                reserved: 0,
                entries: HashMap::new(),
            })),
            active_streams: Arc::new(Mutex::new(StreamTable {
                closed: false,
                auth_epoch: 0,
                auth_generation: 0,
                token_digest: None,
                authenticated: None,
                streams: HashMap::new(),
            })),
            outbound_tx,
        }
    }

    pub(super) fn snapshot_auth_with_closed(&self) -> (Option<Principal>, u64, bool) {
        let mut table = self.active_streams.lock();
        let cur_gen = self.ctx.auth.generation();
        if table.auth_generation != cur_gen {
            let resolved = match table.token_digest.as_ref() {
                Some(dig) => self.ctx.auth.authenticate_digest(dig).ok().flatten(),
                None => None,
            };
            if resolved != table.authenticated {
                table.authenticated = resolved;
                table.auth_epoch = table.auth_epoch.saturating_add(1);
                for slot in table.streams.values_mut() {
                    if let Some(cancel_tx) = slot.take() {
                        let _ = cancel_tx.send(StreamEndReason::AuthChanged);
                    }
                }
            }
            table.auth_generation = cur_gen;
        }
        (table.authenticated.clone(), table.auth_epoch, table.closed)
    }

    pub(super) fn snapshot_auth(&self) -> (Option<Principal>, u64) {
        let (principal, auth_epoch, _) = self.snapshot_auth_with_closed();
        (principal, auth_epoch)
    }

    pub(super) fn is_authenticated(&self) -> bool {
        self.active_streams.lock().authenticated.is_some()
    }

    /// Reserve `stream_id` synchronously on the connection reader loop before spawning the
    /// subscription task so a pipelined `Cancel` can never overtake stream registration.
    pub(super) fn reserve_stream(
        &self,
        stream_id: u64,
    ) -> Result<oneshot::Receiver<StreamEndReason>, MembusError> {
        let mut table = self.active_streams.lock();
        if table.closed {
            return Err(MembusError::Closed);
        }
        if table.streams.contains_key(&stream_id) {
            return Err(MembusError::Protocol(format!(
                "duplicate active subscription stream_id {stream_id}"
            )));
        }
        if table.streams.len() >= self.ctx.config.max_subscriptions_per_conn {
            return Err(MembusError::Busy {
                retry_after_ms: 10,
                reason: "per-connection subscription limit reached".to_owned(),
            });
        }
        let (tx, rx) = oneshot::channel();
        table.streams.insert(stream_id, Some(tx));
        Ok(rx)
    }

    /// Signal cancellation for `stream_id` without removing the reservation; the owning stream
    /// task releases the entry after queuing `StreamEnd`.
    pub(super) fn signal_stream_cancel(&self, stream_id: u64, reason: StreamEndReason) {
        if let Some(slot) = self.active_streams.lock().streams.get_mut(&stream_id) {
            if let Some(tx) = slot.take() {
                let _ = tx.send(reason);
            }
        }
    }

    pub(super) fn release_stream(&self, stream_id: u64) {
        self.active_streams.lock().streams.remove(&stream_id);
    }

    pub(super) fn close_and_cancel_all_streams(&self) {
        let mut table = self.active_streams.lock();
        table.closed = true;
        for slot in table.streams.values_mut() {
            if let Some(cancel_tx) = slot.take() {
                let _ = cancel_tx.send(StreamEndReason::ClientCancel);
            }
        }
    }

    pub(super) fn resolve_snapshot(
        &self,
        snapshot_id: Option<u64>,
    ) -> Result<Option<Arc<OwnedSnapshot>>, MembusError> {
        match snapshot_id {
            None => Ok(None),
            Some(id) => {
                let mut table = self.snapshots.lock();
                table.reap_expired(self.ctx.config.snapshot_ttl);
                let entry = table.entries.get_mut(&id).ok_or_else(|| {
                    MembusError::NotFound(format!("unknown or expired snapshot_id {id}"))
                })?;
                entry.last_used = Instant::now();
                Ok(Some(Arc::clone(&entry.snapshot)))
            }
        }
    }

    /// Release a snapshot this connection opened. Release only shrinks what the
    /// connection holds, so neither admission nor authentication gates it.
    pub(super) fn close_snapshot(&self, snapshot_id: u64) -> Response {
        if self.snapshots.lock().entries.remove(&snapshot_id).is_some() {
            Response::Unit
        } else {
            Response::Error(MembusError::NotFound(format!(
                "unknown snapshot_id {snapshot_id}"
            )))
        }
    }
}

pub(super) fn apply_authenticate_inline(conn: &ConnectionState, token: &str) -> Response {
    let auth_gen = conn.ctx.auth.generation();
    let auth_res = conn.ctx.auth.authenticate_token(Some(token));
    let digest: [u8; 32] = Sha256::digest(token.as_bytes()).into();
    let mut table = conn.active_streams.lock();
    table.auth_generation = auth_gen;
    match auth_res {
        Ok(Some(p)) => {
            let principal_id = p.id.clone();
            let changed = table.authenticated.as_ref() != Some(&p);
            table.authenticated = Some(p);
            table.token_digest = Some(digest);
            if changed {
                table.auth_epoch = table.auth_epoch.saturating_add(1);
                for slot in table.streams.values_mut() {
                    if let Some(cancel_tx) = slot.take() {
                        let _ = cancel_tx.send(StreamEndReason::AuthChanged);
                    }
                }
            }
            Response::Authenticated { principal_id }
        }
        Ok(None) => {
            table.authenticated = None;
            table.token_digest = None;
            Response::Authenticated {
                principal_id: "anonymous".to_owned(),
            }
        }
        Err(err) => {
            table.authenticated = None;
            table.token_digest = None;
            table.auth_epoch = table.auth_epoch.saturating_add(1);
            for slot in table.streams.values_mut() {
                if let Some(cancel_tx) = slot.take() {
                    let _ = cancel_tx.send(StreamEndReason::AuthChanged);
                }
            }
            Response::Error(err)
        }
    }
}

pub(super) async fn send_or_shutdown(
    tx: &mpsc::Sender<Frame>,
    frame: Frame,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> bool {
    if *shutdown_rx.borrow() {
        return false;
    }
    tokio::select! {
        biased;
        _ = shutdown_rx.changed() => false,
        res = tx.send(frame) => res.is_ok(),
    }
}

pub(super) fn build_response_frame(
    stream_id: u64,
    resp: &Response,
    max_frame_body: usize,
) -> Frame {
    let encoded = encode_response(resp);
    if encoded.len() > max_frame_body {
        let too_large = Response::Error(MembusError::FrameTooLarge {
            len: encoded.len(),
            max_len: max_frame_body,
        });
        return Frame::with_flags(
            FrameKind::Response,
            FrameFlags::ERROR,
            stream_id,
            encode_response(&too_large),
        );
    }
    let flags = if matches!(resp, Response::Error(_)) {
        FrameFlags::ERROR
    } else {
        FrameFlags::NONE
    };
    Frame::with_flags(FrameKind::Response, flags, stream_id, encoded)
}
