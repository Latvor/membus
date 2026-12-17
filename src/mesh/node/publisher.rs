use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{watch, Mutex as AsyncMutex};
use tokio::task::JoinHandle;

use crate::storage::StorageEngine;
use crate::types::MembusError;

use super::watermarks::persist_published_seq;
use super::{wait_shutdown, MeshNode};
use crate::mesh::protocol::build_envelope_from_log_entry;

/// Cumulative wakeup and drain counts for the off-path mesh publisher task.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PublisherWakeStats {
    /// Wakeups driven by settled-sequence visibility notifications.
    pub notified_wakes: u64,
    /// Wakeups driven by the bounded periodic fallback scan timer.
    pub poll_wakes: u64,
    /// `CF_LOG` delta pages scanned across live drains and explicit flushes.
    pub drain_batches: u64,
}

#[derive(Default)]
pub(super) struct PublisherMetrics {
    pub(super) notified_wakes: AtomicU64,
    pub(super) poll_wakes: AtomicU64,
    pub(super) drain_batches: AtomicU64,
}

impl PublisherMetrics {
    pub(super) fn snapshot(&self) -> PublisherWakeStats {
        PublisherWakeStats {
            notified_wakes: self.notified_wakes.load(Ordering::Relaxed),
            poll_wakes: self.poll_wakes.load(Ordering::Relaxed),
            drain_batches: self.drain_batches.load(Ordering::Relaxed),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum DrainOutcome {
    CaughtUp,
    Stalled,
}

pub(super) struct PublisherContext {
    pub(super) session: zenoh::Session,
    pub(super) pub_ke: String,
    pub(super) node_id: String,
    pub(super) storage: Arc<dyn StorageEngine>,
    pub(super) published_seq: Arc<AtomicU64>,
    pub(super) publish_lock: Arc<AsyncMutex<()>>,
    pub(super) metrics: Arc<PublisherMetrics>,
    pub(super) max_batch: usize,
    pub(super) max_payload_bytes: usize,
    pub(super) shutdown_rx: watch::Receiver<bool>,
}

async fn wait_for_seq_advance(rx: &mut watch::Receiver<u64>, after_seq: u64) -> Result<(), ()> {
    loop {
        rx.changed().await.map_err(|_| ())?;
        if *rx.borrow_and_update() > after_seq {
            return Ok(());
        }
    }
}

pub(super) fn spawn_publisher_task(
    mut ctx: PublisherContext,
    poll_interval: Duration,
) -> JoinHandle<()> {
    // Subscribe synchronously before returning from `MeshNode::start` so commits
    // issued immediately after startup never race ahead of receiver registration.
    let mut published_seq_rx = ctx.storage.subscribe_published_seq();
    tokio::spawn(async move {
        loop {
            if *ctx.shutdown_rx.borrow() {
                break;
            }
            if let Some(rx) = published_seq_rx.as_mut() {
                let _ = rx.borrow_and_update();
            }

            let drain_res = drain_and_publish_once(&ctx).await;

            if *ctx.shutdown_rx.borrow() {
                break;
            }

            let allow_notify_wait = matches!(drain_res, Ok(DrainOutcome::CaughtUp));
            if allow_notify_wait {
                if let Some(rx) = published_seq_rx.as_mut() {
                    let notified_seq = *rx.borrow_and_update();
                    if notified_seq > ctx.published_seq.load(Ordering::Acquire) {
                        ctx.metrics.notified_wakes.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                }
            }

            match (allow_notify_wait, published_seq_rx.as_mut()) {
                (true, Some(rx)) => {
                    let published_seq = ctx.published_seq.load(Ordering::Acquire);
                    tokio::select! {
                        biased;
                        _ = wait_shutdown(&mut ctx.shutdown_rx) => break,
                        res = wait_for_seq_advance(rx, published_seq) => {
                            match res {
                                Ok(()) => {
                                    ctx.metrics.notified_wakes.fetch_add(1, Ordering::Relaxed);
                                }
                                Err(()) => {
                                    // Storage dropped its sequencer sender; keep bounded polling until shutdown.
                                    published_seq_rx = None;
                                    ctx.metrics.poll_wakes.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                        }
                        _ = tokio::time::sleep(poll_interval) => {
                            ctx.metrics.poll_wakes.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
                _ => {
                    tokio::select! {
                        biased;
                        _ = wait_shutdown(&mut ctx.shutdown_rx) => break,
                        _ = tokio::time::sleep(poll_interval) => {
                            ctx.metrics.poll_wakes.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
            }
        }
    })
}

pub(super) async fn drain_and_publish_once(
    ctx: &PublisherContext,
) -> Result<DrainOutcome, MembusError> {
    let _guard = ctx.publish_lock.lock().await;
    let mut persisted_seq = ctx.published_seq.load(Ordering::Acquire);
    let mut outcome = DrainOutcome::CaughtUp;
    let mut drain_err: Option<MembusError> = None;

    loop {
        if *ctx.shutdown_rx.borrow() {
            break;
        }
        let after_seq = ctx.published_seq.load(Ordering::Acquire);
        if ctx.storage.latest_seq() <= after_seq {
            break;
        }
        ctx.metrics.drain_batches.fetch_add(1, Ordering::Relaxed);
        let st = Arc::clone(&ctx.storage);
        let nid = ctx.node_id.clone();
        let max_batch = ctx.max_batch;
        let scan_res = tokio::task::spawn_blocking(move || {
            let page = st.scan_deltas_after(after_seq, max_batch)?;
            let mut envelopes = Vec::new();
            for entry in &page.entries {
                if let Some(env) = build_envelope_from_log_entry(&nid, entry)? {
                    envelopes.push(env);
                }
            }
            Ok::<_, MembusError>((envelopes, page.scanned_through_seq))
        })
        .await
        .map_err(|err| MembusError::Storage(format!("mesh publish scan panicked: {err}")));

        let scan_res = match scan_res {
            Ok(inner) => inner,
            Err(err) => {
                drain_err = Some(err);
                break;
            }
        };

        let (envelopes, scanned_through) = match scan_res {
            Ok(pair) => pair,
            Err(MembusError::Gap {
                earliest_available_seq,
                ..
            }) => {
                // Forced log trim jumped ahead of publisher cursor: advance to the new horizon
                // so the publisher never wedges permanently.
                let recovered_seq = earliest_available_seq.saturating_sub(1);
                ctx.published_seq.store(recovered_seq, Ordering::Release);
                let st = Arc::clone(&ctx.storage);
                if tokio::task::spawn_blocking(move || {
                    persist_published_seq(st.as_ref(), recovered_seq)
                })
                .await
                .is_ok_and(|res| res.is_ok())
                {
                    persisted_seq = recovered_seq;
                }
                continue;
            }
            Err(err) => {
                drain_err = Some(err);
                break;
            }
        };

        let mut publish_failed = None;
        let mut shutdown_mid_batch = false;
        for env in &envelopes {
            if *ctx.shutdown_rx.borrow() {
                shutdown_mid_batch = true;
                break;
            }
            let bytes = match serde_json::to_vec(env) {
                Ok(bytes) => bytes,
                Err(err) => {
                    publish_failed = Some(MembusError::Protocol(format!(
                        "encode mesh envelope failed: {err}"
                    )));
                    break;
                }
            };
            if bytes.len() > ctx.max_payload_bytes {
                publish_failed = Some(MembusError::FrameTooLarge {
                    len: bytes.len(),
                    max_len: ctx.max_payload_bytes,
                });
                break;
            }
            if let Err(err) = ctx.session.put(&ctx.pub_ke, bytes).await {
                publish_failed = Some(MembusError::Io(format!("zenoh publish failed: {err}")));
                break;
            }
        }
        if shutdown_mid_batch {
            break;
        }
        if let Some(err) = publish_failed {
            drain_err = Some(err);
            break;
        }

        if scanned_through > after_seq {
            ctx.published_seq.store(scanned_through, Ordering::Release);
            // Persist immediately once a full batch accumulates so safe log trimming sees
            // forward progress during sustained bursts; otherwise persist once when the
            // drain loop catches up to avoid an extra blocking hop per small burst.
            if scanned_through.saturating_sub(persisted_seq) >= ctx.max_batch as u64 {
                let st = Arc::clone(&ctx.storage);
                if tokio::task::spawn_blocking(move || {
                    persist_published_seq(st.as_ref(), scanned_through)
                })
                .await
                .is_ok_and(|res| res.is_ok())
                {
                    persisted_seq = scanned_through;
                }
            }
        } else {
            outcome = DrainOutcome::Stalled;
            break;
        }
    }

    let final_seq = ctx.published_seq.load(Ordering::Acquire);
    if final_seq > persisted_seq {
        let st = Arc::clone(&ctx.storage);
        let _ = tokio::task::spawn_blocking(move || persist_published_seq(st.as_ref(), final_seq))
            .await;
    }

    match drain_err {
        Some(err) => Err(err),
        None => Ok(outcome),
    }
}

impl MeshNode {
    /// Immediately drain and publish any settled `CF_LOG` entries (serialized with background publisher).
    pub async fn flush_outbound(&self) -> Result<u64, MembusError> {
        let ctx = PublisherContext {
            session: self.session.clone(),
            pub_ke: format!("{}/delta/{}", self.cluster_prefix, self.node_id),
            node_id: self.node_id.clone(),
            storage: Arc::clone(&self.storage),
            published_seq: Arc::clone(&self.published_seq),
            publish_lock: Arc::clone(&self.publish_lock),
            metrics: Arc::clone(&self.publisher_metrics),
            max_batch: self.max_batch_entries,
            max_payload_bytes: self.max_mesh_payload_bytes,
            shutdown_rx: self.shutdown_rx.clone(),
        };
        drain_and_publish_once(&ctx).await?;
        Ok(self.published_seq())
    }
}
