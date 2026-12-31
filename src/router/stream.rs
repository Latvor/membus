//! Relaying server-sent signal streams from the primary through the data plane.
//!
//! A relayed stream is unbuffered and carries only the caller's own credentials. It ends
//! immediately when the primary it was opened against is no longer the primary (a cutover,
//! rollback, compensation, or startup rediscovery changes the slot or its role epoch), or when
//! the router begins to shut down, so the subscriber reconnects through the router to the
//! current primary and resumes under that slot's own epoch and sequence contract.

use axum::body::Body;
use bytes::Bytes;
use http_body_util::BodyExt;
use tokio::sync::watch;

use crate::router::shadow_queue::{wait_shutdown_ref, PrimaryMark};
use crate::router::upstream::ClientStream;

struct Relay {
    upstream: ClientStream,
    opened: PrimaryMark,
    primary_rx: watch::Receiver<PrimaryMark>,
    stop: Option<watch::Receiver<bool>>,
}

enum Step {
    Data(Bytes),
    Skip,
    End,
}

/// Returns `true` when router shutdown has already been signaled (or the sender dropped).
pub(super) fn is_stopped(stop: &Option<watch::Receiver<bool>>) -> bool {
    stop.as_ref()
        .is_some_and(|rx| *rx.borrow() || rx.has_changed().is_err())
}

/// Returns `true` when the active primary mark no longer matches `opened`.
pub(super) fn primary_invalidated(
    primary_rx: &watch::Receiver<PrimaryMark>,
    opened: PrimaryMark,
) -> bool {
    *primary_rx.borrow() != opened || primary_rx.has_changed().is_err()
}

/// Resolves once `stop` turns `true` (or its sender drops). Pending forever when `stop` is `None`.
pub(super) async fn wait_stopped(stop: &mut Option<watch::Receiver<bool>>) {
    match stop {
        Some(rx) => wait_shutdown_ref(rx).await,
        None => std::future::pending().await,
    }
}

/// Resolves as soon as `primary_rx` diverges from `opened` (or its sender drops).
pub(super) async fn wait_primary_changed(
    primary_rx: &mut watch::Receiver<PrimaryMark>,
    opened: PrimaryMark,
) {
    if primary_invalidated(primary_rx, opened) {
        return;
    }
    loop {
        if primary_rx.changed().await.is_err() {
            return;
        }
        if *primary_rx.borrow_and_update() != opened {
            return;
        }
    }
}

/// A body relaying `upstream` until it ends, the primary mark changes, or `stop` turns true.
pub(super) fn relay(
    upstream: ClientStream,
    opened: PrimaryMark,
    primary_rx: watch::Receiver<PrimaryMark>,
    stop: Option<watch::Receiver<bool>>,
) -> Body {
    let relay = Relay {
        upstream,
        opened,
        primary_rx,
        stop,
    };
    Body::from_stream(futures_util::stream::unfold(relay, next_chunk))
}

async fn next_chunk(mut relay: Relay) -> Option<(Result<Bytes, std::io::Error>, Relay)> {
    loop {
        if is_stopped(&relay.stop) || primary_invalidated(&relay.primary_rx, relay.opened) {
            return None;
        }
        let step = tokio::select! {
            biased;
            () = wait_stopped(&mut relay.stop) => Step::End,
            () = wait_primary_changed(&mut relay.primary_rx, relay.opened) => Step::End,
            frame = relay.upstream.body.frame() => match frame {
                Some(Ok(frame)) => {
                    // Re-check turnover and shutdown after receiving a frame so a race in the
                    // same poll tick never emits post-cutover frames from a demoted slot.
                    if is_stopped(&relay.stop)
                        || primary_invalidated(&relay.primary_rx, relay.opened)
                    {
                        Step::End
                    } else {
                        frame.into_data().map_or(Step::Skip, Step::Data)
                    }
                }
                Some(Err(_)) | None => Step::End,
            },
        };
        match step {
            Step::Data(data) => return Some((Ok(data), relay)),
            Step::Skip => {}
            Step::End => return None,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use axum::http::{HeaderMap, Method, Request, StatusCode};
    use http_body_util::BodyExt;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::sync::{watch, Notify};
    use tower::ServiceExt;

    use crate::router::config::{RouterConfig, SlotEndpointConfig};
    use crate::router::proxy::build_data_router_with_shutdown;
    use crate::router::shadow_queue::RouterRuntime;
    use crate::router::slot::SlotId;
    use crate::router::upstream::UpstreamClient;

    use super::*;

    fn chunked_frame(payload: &str) -> Vec<u8> {
        format!("{:x}\r\n{payload}\r\n", payload.len()).into_bytes()
    }

    fn test_runtime(slot_a_url: String, slot_b_url: String, timeout_ms: u64) -> Arc<RouterRuntime> {
        let cfg = RouterConfig {
            slot_a: SlotEndpointConfig::new(slot_a_url),
            slot_b: SlotEndpointConfig::new(slot_b_url),
            primary_timeout_ms: timeout_ms,
            ..RouterConfig::default()
        };
        let slot_a = Arc::new(
            UpstreamClient::new(SlotId::SlotA, &cfg.slot_a, cfg.max_body_bytes)
                .expect("slot_a client"),
        );
        let slot_b = Arc::new(
            UpstreamClient::new(SlotId::SlotB, &cfg.slot_b, cfg.max_body_bytes)
                .expect("slot_b client"),
        );
        Arc::new(RouterRuntime::new(slot_a, slot_b, &cfg, None).expect("router runtime"))
    }

    #[tokio::test]
    async fn relay_ends_immediately_on_primary_change_without_leaking_post_swap_frames() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let send_post_swap = Arc::new(Notify::new());
        let peer_closed = Arc::new(Notify::new());

        let send_gate = Arc::clone(&send_post_swap);
        let closed_sig = Arc::clone(&peer_closed);
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.expect("accept");
            let mut req_buf = [0u8; 1024];
            let _ = sock.read(&mut req_buf).await;
            let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n";
            sock.write_all(head.as_bytes()).await.expect("head");
            sock.write_all(&chunked_frame("event: subscribed\ndata: {}\n\n"))
                .await
                .expect("chunk 1");
            sock.flush().await.expect("flush 1");

            send_gate.notified().await;
            let _ = sock
                .write_all(&chunked_frame(
                    "event: signal\nid: 99\ndata: {\"key\":\"post-swap\"}\n\n",
                ))
                .await;
            let _ = sock.flush().await;

            // Wait until the router drops `ClientStream._connection` and closes the socket.
            let mut drain = [0u8; 64];
            loop {
                match sock.read(&mut drain).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
            closed_sig.notify_one();
        });

        let runtime = test_runtime(format!("http://{addr}"), format!("http://{addr}"), 2_000);
        let (opened, primary_rx) = runtime.subscribe_primary_mark();
        let upstream = runtime
            .client_for(SlotId::SlotA)
            .open_client_stream(
                Method::GET,
                "/v2/signals/orders/stream?mode=each",
                HeaderMap::new(),
                Duration::from_secs(2),
            )
            .await
            .expect("open stream");

        let mut body = relay(upstream, opened, primary_rx, None);
        let first = tokio::time::timeout(Duration::from_secs(2), body.frame())
            .await
            .expect("first frame timeout")
            .expect("first frame")
            .expect("first frame ok")
            .into_data()
            .expect("first data");
        assert!(
            std::str::from_utf8(&first)
                .unwrap_or("")
                .contains("subscribed"),
            "unexpected first frame: {first:?}"
        );

        let swap_start = Instant::now();
        runtime.commit_topology_swap(SlotId::SlotB, 2, 1, 0, 0, true);
        send_post_swap.notify_one();

        let mut trailing = Vec::new();
        tokio::time::timeout(Duration::from_millis(200), async {
            while let Some(frame) = body.frame().await {
                if let Ok(data) = frame.expect("frame ok").into_data() {
                    trailing.extend_from_slice(&data);
                }
            }
        })
        .await
        .expect("relay must end immediately on primary change without 250ms polling lag");
        assert!(
            swap_start.elapsed() < Duration::from_millis(200),
            "relay took too long to terminate: {:?}",
            swap_start.elapsed()
        );
        let trailing_str = String::from_utf8_lossy(&trailing);
        assert!(
            !trailing_str.contains("post-swap"),
            "relayed post-swap frame from demoted primary: {trailing_str:?}"
        );

        drop(body);
        tokio::time::timeout(Duration::from_secs(2), peer_closed.notified())
            .await
            .expect("upstream connection must close once relay ends");
        server.await.expect("server task");
    }

    #[tokio::test]
    async fn relay_ends_immediately_on_shutdown_under_continuous_frames() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let peer_closed = Arc::new(Notify::new());
        let closed_sig = Arc::clone(&peer_closed);

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.expect("accept");
            let mut req_buf = [0u8; 1024];
            let _ = sock.read(&mut req_buf).await;
            let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n";
            sock.write_all(head.as_bytes()).await.expect("head");
            let chunk = chunked_frame("event: signal\nid: 1\ndata: {\"k\":\"burst\"}\n\n");
            loop {
                if sock.write_all(&chunk).await.is_err() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            closed_sig.notify_one();
        });

        let runtime = test_runtime(format!("http://{addr}"), format!("http://{addr}"), 2_000);
        let (opened, primary_rx) = runtime.subscribe_primary_mark();
        let (stop_tx, stop_rx) = watch::channel(false);
        let upstream = runtime
            .client_for(SlotId::SlotA)
            .open_client_stream(
                Method::GET,
                "/v2/signals/orders/stream?mode=live",
                HeaderMap::new(),
                Duration::from_secs(2),
            )
            .await
            .expect("open stream");

        let mut body = relay(upstream, opened, primary_rx, Some(stop_rx));
        let _ = tokio::time::timeout(Duration::from_secs(2), body.frame())
            .await
            .expect("initial frame timeout")
            .expect("initial frame")
            .expect("initial frame ok");

        let stop_start = Instant::now();
        let _ = stop_tx.send(true);
        tokio::time::timeout(Duration::from_millis(200), async {
            while let Some(frame) = body.frame().await {
                let _ = frame.expect("frame ok");
            }
        })
        .await
        .expect("relay must end immediately on shutdown even under continuous frames");
        assert!(stop_start.elapsed() < Duration::from_millis(200));

        drop(body);
        tokio::time::timeout(Duration::from_secs(2), peer_closed.notified())
            .await
            .expect("upstream connection must close on shutdown");
        server.await.expect("server task");
    }

    #[tokio::test]
    async fn forward_signal_stream_retargets_on_turnover_during_open_and_aborts_on_shutdown() {
        // Case 1: primary rotates while dialing slot-a -> retargets slot-b transparently.
        let slot_a_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind a");
        let slot_a_addr = slot_a_listener.local_addr().expect("addr a");
        let slot_b_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind b");
        let slot_b_addr = slot_b_listener.local_addr().expect("addr b");

        let slot_a_accepted = Arc::new(Notify::new());
        let slot_a_release = Arc::new(Notify::new());
        let a_acc = Arc::clone(&slot_a_accepted);
        let a_rel = Arc::clone(&slot_a_release);
        let server_a = tokio::spawn(async move {
            let (mut sock, _) = slot_a_listener.accept().await.expect("accept a");
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            a_acc.notify_one();
            a_rel.notified().await;
        });

        let server_b = tokio::spawn(async move {
            let (mut sock, _) = slot_b_listener.accept().await.expect("accept b");
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n";
            let _ = sock.write_all(head.as_bytes()).await;
            let _ = sock
                .write_all(&chunked_frame(
                    "event: subscribed\ndata: {\"slot\":\"b\"}\n\n",
                ))
                .await;
            let _ = sock.write_all(b"0\r\n\r\n").await;
            let _ = sock.flush().await;
        });

        let runtime = test_runtime(
            format!("http://{slot_a_addr}"),
            format!("http://{slot_b_addr}"),
            5_000,
        );
        let (stop_tx, stop_rx) = watch::channel(false);
        let app = build_data_router_with_shutdown(Arc::clone(&runtime), 64 * 1024, stop_rx);

        let req = Request::builder()
            .method(Method::GET)
            .uri("/v2/signals/orders/stream?mode=each")
            .body(Body::empty())
            .expect("req");
        let call = tokio::spawn(async move { app.oneshot(req).await.expect("oneshot") });

        tokio::time::timeout(Duration::from_secs(2), slot_a_accepted.notified())
            .await
            .expect("slot-a accepted open");
        runtime.commit_topology_swap(SlotId::SlotB, 2, 1, 0, 0, true);

        let resp = tokio::time::timeout(Duration::from_secs(2), call)
            .await
            .expect("retarget must not wait on stalled slot-a")
            .expect("call join");
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get("x-route-primary")
                .and_then(|v| v.to_str().ok()),
            Some("slot-b")
        );
        let body_bytes = resp
            .into_body()
            .collect()
            .await
            .expect("collect body")
            .to_bytes();
        assert!(
            String::from_utf8_lossy(&body_bytes).contains("\"slot\":\"b\""),
            "unexpected body: {body_bytes:?}"
        );
        slot_a_release.notify_one();
        server_a.await.expect("server_a");
        server_b.await.expect("server_b");

        // Case 2: router shutdown fires while dialing primary -> aborts immediately with 503.
        let stall_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind stall");
        let stall_addr = stall_listener.local_addr().expect("addr stall");
        let stall_accepted = Arc::new(Notify::new());
        let stall_release = Arc::new(Notify::new());
        let s_acc = Arc::clone(&stall_accepted);
        let s_rel = Arc::clone(&stall_release);
        let stall_server = tokio::spawn(async move {
            let (mut sock, _) = stall_listener.accept().await.expect("accept stall");
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            s_acc.notify_one();
            s_rel.notified().await;
        });

        let rt2 = test_runtime(
            format!("http://{stall_addr}"),
            format!("http://{stall_addr}"),
            5_000,
        );
        let (stop_tx2, stop_rx2) = watch::channel(false);
        let app2 = build_data_router_with_shutdown(rt2, 64 * 1024, stop_rx2);
        let req2 = Request::builder()
            .method(Method::GET)
            .uri("/v2/signals/orders/stream?mode=each")
            .body(Body::empty())
            .expect("req2");
        let call2 = tokio::spawn(async move { app2.oneshot(req2).await.expect("oneshot2") });

        tokio::time::timeout(Duration::from_secs(2), stall_accepted.notified())
            .await
            .expect("stall server accepted");
        let shut_start = Instant::now();
        let _ = stop_tx2.send(true);
        let resp2 = tokio::time::timeout(Duration::from_secs(1), call2)
            .await
            .expect("shutdown must abort in-flight open well before primary_timeout")
            .expect("call2 join");
        assert_eq!(resp2.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(shut_start.elapsed() < Duration::from_secs(1));
        let body2 = resp2
            .into_body()
            .collect()
            .await
            .expect("collect body2")
            .to_bytes();
        assert!(
            String::from_utf8_lossy(&body2).contains("router_shutting_down"),
            "unexpected shutdown body: {body2:?}"
        );

        drop(stop_tx);
        stall_release.notify_one();
        stall_server.await.expect("stall_server");
    }
}
