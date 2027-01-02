use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::{http::HeaderMap, response::Response};
use tokio::sync::Semaphore;
use tokio::task::AbortHandle;
use tokio::time::{timeout_at, Instant};

use super::pressure::Meter;
use super::state::{
    attach_idempotency_receipt_header, attach_node_id_header, coordinated_commit_response_with_ts,
    parse_idempotency_key_header, parse_role_epoch_header, wants_idempotency_receipt, HttpError,
    HttpState, WRITE_LIMIT_REASON, WRITE_START_TIMEOUT_REASON,
};
use crate::transport::context::ServerContext;
use crate::transport::write_coord::lookup_commit_ts_ms;
use crate::types::{AuthMode, CoordinatedCommit, IdempotencyContext, MembusError, Principal};

const START_TIMEOUT: Duration = Duration::from_millis(100);
const QUEUED: u8 = 0;
const STARTED: u8 = 1;
const CANCELLED: u8 = 2;

/// Preflight the request before decoding large values. Admission is checked
/// again in the worker because the slot can change while the write is queued.
pub(super) struct WriteHeaders {
    role_epoch: Option<u64>,
    key: Option<String>,
    include_receipt: bool,
}

impl WriteHeaders {
    pub(super) fn parse(state: &HttpState, headers: &HeaderMap) -> Result<Self, MembusError> {
        let role_epoch = parse_role_epoch_header(headers)?;
        state.ctx.check_client_write_allowed(role_epoch)?;
        Ok(Self {
            role_epoch,
            key: parse_idempotency_key_header(headers)?,
            include_receipt: wants_idempotency_receipt(headers),
        })
    }

    /// Only fingerprint requests carrying an idempotency key.
    pub(super) fn prepare(
        self,
        state: &HttpState,
        principal: Option<&Principal>,
        identity: impl FnOnce(String, Option<String>) -> Result<IdempotencyContext, MembusError>,
    ) -> Result<PreparedWrite, MembusError> {
        let idempotency = self
            .key
            .map(|key| {
                let principal_id = if state.ctx.auth.mode() != AuthMode::Disabled {
                    principal.map(|p| p.id.clone())
                } else {
                    None
                };
                identity(key, principal_id)
            })
            .transpose()?;
        Ok(PreparedWrite {
            role_epoch: self.role_epoch,
            include_receipt: self.include_receipt,
            idempotency,
        })
    }
}

pub(super) struct PreparedWrite {
    role_epoch: Option<u64>,
    include_receipt: bool,
    idempotency: Option<IdempotencyContext>,
}

impl PreparedWrite {
    pub(super) async fn commit(
        self,
        state: &HttpState,
        operation: &'static str,
        meter: Meter,
        write: impl FnOnce(
                &ServerContext,
                Option<&IdempotencyContext>,
            ) -> Result<CoordinatedCommit, MembusError>
            + Send
            + 'static,
    ) -> Result<Response, HttpError> {
        let ctx = state.ctx.clone();
        let (coord, ts, receipt) =
            dispatch_write(&state.ctx.http_write_sem, operation, meter, move || {
                let acl_start = std::time::Instant::now();
                let _fence = ctx.acquire_client_write_fence(self.role_epoch)?;
                if ctx.auth.mode() == AuthMode::SelectedWrites {
                    let acl_ns = u64::try_from(acl_start.elapsed().as_nanos()).unwrap_or(u64::MAX);
                    ctx.http_metrics.record_selected_writes_acl(acl_ns);
                }
                let commit_start = std::time::Instant::now();
                let coord = match write(&ctx, self.idempotency.as_ref()) {
                    Ok(c) => {
                        let commit_ns =
                            u64::try_from(commit_start.elapsed().as_nanos()).unwrap_or(u64::MAX);
                        ctx.http_metrics.record_write_commit(commit_ns);
                        c
                    }
                    Err(err) => {
                        if matches!(err, MembusError::Busy { .. }) {
                            ctx.http_metrics.record_rocksdb_stall();
                        }
                        return Err(err);
                    }
                };
                let ts = lookup_commit_ts_ms(ctx.storage.as_ref(), coord.commit.seq);
                let receipt = self
                    .idempotency
                    .filter(|_| self.include_receipt)
                    .map(|identity| (identity, coord.commit.clone()));
                Ok((coord, ts, receipt))
            })
            .await?;
        let mut response = coordinated_commit_response_with_ts(coord, ts);
        attach_node_id_header(&mut response, state.ctx.node_id());
        if let Some((identity, commit)) = receipt {
            attach_idempotency_receipt_header(&mut response, Some(&identity), &commit, None);
        }
        Ok(response)
    }
}

pub(super) async fn dispatch_write<T: Send + 'static>(
    slots: &Arc<Semaphore>,
    operation: &'static str,
    meter: Meter,
    work: impl FnOnce() -> Result<T, MembusError> + Send + 'static,
) -> Result<T, MembusError> {
    let permit = Arc::clone(slots)
        .try_acquire_owned()
        .map_err(|_| MembusError::Busy {
            retry_after_ms: 10,
            reason: WRITE_LIMIT_REASON.into(),
        })?;
    let state = Arc::new(AtomicU8::new(QUEUED));
    let worker_state = Arc::clone(&state);
    let deadline = Instant::now() + START_TIMEOUT;
    meter.queued();
    let mut task = tokio::task::spawn_blocking(move || {
        // The slot belongs to the task even if its caller times out or disconnects.
        let _permit = permit;
        if worker_state
            .compare_exchange(QUEUED, STARTED, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
            || Instant::now() >= deadline
        {
            return Err(start_timeout());
        }
        meter.started();
        work()
    });
    let cancel = CancelQueuedWrite {
        state,
        task: task.abort_handle(),
    };
    let result = match timeout_at(deadline, &mut task).await {
        Ok(result) => result,
        Err(_) if cancel.try_cancel() => return Err(start_timeout()),
        Err(_) => task.await,
    };
    result.map_err(|err| MembusError::Storage(format!("{operation} task failed: {err}")))?
}

fn start_timeout() -> MembusError {
    MembusError::Busy {
        retry_after_ms: 10,
        reason: WRITE_START_TIMEOUT_REASON.into(),
    }
}

struct CancelQueuedWrite {
    state: Arc<AtomicU8>,
    task: AbortHandle,
}

impl CancelQueuedWrite {
    fn try_cancel(&self) -> bool {
        let cancelled = self
            .state
            .compare_exchange(QUEUED, CANCELLED, Ordering::AcqRel, Ordering::Acquire)
            .is_ok();
        if cancelled {
            self.task.abort();
        }
        cancelled
    }
}

impl Drop for CancelQueuedWrite {
    fn drop(&mut self) {
        self.try_cancel();
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;
    use std::task::Poll;

    use super::*;

    #[test]
    fn queued_writes_cannot_execute_after_timeout_or_disconnect() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(1)
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            let (release, barrier) = mpsc::channel();
            let (entered, ready) = tokio::sync::oneshot::channel();
            let blocker = tokio::task::spawn_blocking(move || {
                entered.send(()).unwrap();
                barrier.recv_timeout(Duration::from_secs(5)).unwrap();
            });
            tokio::time::timeout(Duration::from_secs(5), ready)
                .await
                .unwrap()
                .unwrap();

            let slots = Arc::new(Semaphore::new(2));
            let (effects, observed) = mpsc::channel();
            let disconnected = effects.clone();
            let mut pending = Box::pin(dispatch_write(&slots, "test write", Meter::default(), move || {
                disconnected.send(()).unwrap();
                Ok(())
            }));
            assert!(matches!(futures_util::poll!(&mut pending), Poll::Pending));
            assert_eq!(slots.available_permits(), 1);
            drop(pending);
            let error = tokio::time::timeout(
                Duration::from_secs(2),
                dispatch_write(&slots, "test write", Meter::default(), move || {
                    effects.send(()).unwrap();
                    Ok(())
                }),
            )
            .await
            .expect("pre-start timeout while pool is still occupied")
            .unwrap_err();
            assert!(matches!(error, MembusError::Busy { reason, .. } if reason == WRITE_START_TIMEOUT_REASON));
            release.send(()).unwrap();
            blocker.await.unwrap();
            tokio::task::spawn_blocking(|| {}).await.unwrap();
            assert!(matches!(observed.try_recv(), Err(mpsc::TryRecvError::Disconnected)));
            assert_eq!(slots.available_permits(), 2);
        });
    }

    #[tokio::test]
    async fn an_unwinding_worker_returns_its_slot() {
        let slots = Arc::new(Semaphore::new(1));
        let result = dispatch_write::<()>(&slots, "test write", Meter::default(), || {
            panic!("test worker panic")
        })
        .await;
        assert!(matches!(result, Err(MembusError::Storage(_))));
        assert_eq!(slots.available_permits(), 1);
        dispatch_write(&slots, "follow-up write", Meter::default(), || Ok(()))
            .await
            .unwrap();
    }
}
