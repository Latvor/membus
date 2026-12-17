use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::Semaphore;
use tokio::task::AbortHandle;
use tokio::time::{timeout_at, Instant};

use super::pressure::Meter;
use crate::types::MembusError;

pub(super) const WRITE_LIMIT_REASON: &str = "HTTP write dispatch limit reached";
pub(super) const WRITE_START_TIMEOUT_REASON: &str =
    "HTTP write dispatch deadline elapsed before execution";
const START_TIMEOUT: Duration = Duration::from_millis(100);
const QUEUED: u8 = 0;
const STARTED: u8 = 1;
const CANCELLED: u8 = 2;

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
