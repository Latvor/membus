//! Relaying server-sent signal streams from the primary through the data plane.
//!
//! A relayed stream is unbuffered and carries only the caller's own credentials. It ends when the
//! primary it was opened against is no longer the primary (a cutover, rollback or startup
//! rediscovery changes the slot or its role epoch), or when the router begins to shut down, so
//! the subscriber reconnects through the router to the current primary and resumes under that
//! slot's own epoch and sequence contract.

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use bytes::Bytes;
use http_body_util::BodyExt;
use tokio::sync::watch;
use tokio::time::{Interval, MissedTickBehavior};

use crate::router::shadow_queue::{wait_shutdown_ref, RouterRuntime};
use crate::router::slot::SlotId;
use crate::router::upstream::ClientStream;

/// How often a relayed stream re-checks the primary while no upstream frame arrives.
const PRIMARY_CHECK_INTERVAL: Duration = Duration::from_millis(250);

/// The primary slot and its role epoch when a stream was opened.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct PrimaryMark {
    slot: SlotId,
    role_epoch: u64,
}

impl PrimaryMark {
    pub(super) fn current(runtime: &RouterRuntime) -> Self {
        let topology = runtime.topology_snapshot();
        Self {
            slot: topology.primary_slot,
            role_epoch: topology.primary_role_epoch,
        }
    }

    pub(super) fn slot(self) -> SlotId {
        self.slot
    }
}

struct Relay {
    upstream: ClientStream,
    runtime: Arc<RouterRuntime>,
    opened: PrimaryMark,
    stop: Option<watch::Receiver<bool>>,
    tick: Interval,
}

enum Step {
    Data(Bytes),
    Skip,
    End,
}

/// A body relaying `upstream` until it ends, the primary changes or `stop` turns true.
pub(super) fn relay(
    upstream: ClientStream,
    runtime: Arc<RouterRuntime>,
    opened: PrimaryMark,
    stop: Option<watch::Receiver<bool>>,
) -> Body {
    let mut tick = tokio::time::interval(PRIMARY_CHECK_INTERVAL);
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let relay = Relay {
        upstream,
        runtime,
        opened,
        stop,
        tick,
    };
    Body::from_stream(futures_util::stream::unfold(relay, next_chunk))
}

async fn next_chunk(mut relay: Relay) -> Option<(Result<Bytes, std::io::Error>, Relay)> {
    loop {
        let step = tokio::select! {
            frame = relay.upstream.body.frame() => match frame {
                Some(Ok(frame)) => frame.into_data().map_or(Step::Skip, Step::Data),
                Some(Err(_)) | None => Step::End,
            },
            () = stopped(&mut relay.stop) => Step::End,
            _ = relay.tick.tick() => {
                if PrimaryMark::current(&relay.runtime) == relay.opened {
                    Step::Skip
                } else {
                    Step::End
                }
            }
        };
        match step {
            Step::Data(data) => return Some((Ok(data), relay)),
            Step::Skip => {}
            Step::End => return None,
        }
    }
}

async fn stopped(stop: &mut Option<watch::Receiver<bool>>) {
    match stop {
        Some(rx) => wait_shutdown_ref(rx).await,
        None => std::future::pending().await,
    }
}
