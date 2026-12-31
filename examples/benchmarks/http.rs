use super::{make_bench_dir, open_server, LatencyStats};
use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use http_body_util::{BodyExt, Empty};
use hyper::{Method, Request as HyperRequest};
use hyper_util::rt::{TokioExecutor, TokioIo};
use membus::{Ack, Endpoint, ExpectedVersion, ServerConfig, StorageConfig, StorageEngine};
use std::net::SocketAddr;
use std::time::Instant;

use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message as WsMessage;

pub(super) async fn bench_http2_and_websocket(root: &std::path::Path) {
    let dir = make_bench_dir(root, "http_ws");
    let (storage, server) = open_server(&dir, StorageConfig::default(), ServerConfig::default());
    let http_handle = server
        .bind_http("127.0.0.1:0".parse::<SocketAddr>().unwrap())
        .await
        .expect("bind http");
    let Endpoint::Http(http_addr) = *http_handle.endpoint() else {
        panic!("expected http endpoint");
    };

    for i in 0..256usize {
        storage
            .put(
                "httpbench",
                format!("k{i}").as_bytes(),
                b"hello-http2-payload",
                Ack::Fast,
                ExpectedVersion::Any,
            )
            .expect("seed");
    }

    // 10a. HTTP/2 prior-knowledge multiplexed GETs (64 concurrent streams over 1 TCP conn).
    let tcp = TcpStream::connect(http_addr).await.expect("connect h2");
    let _ = tcp.set_nodelay(true);
    let (h2_sender, h2_conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tcp))
            .await
            .expect("h2 handshake");
    tokio::spawn(async move {
        let _ = h2_conn.await;
    });

    measure_h2(http_addr, &h2_sender).await;
    measure_websocket(http_addr).await;

    http_handle.shutdown().await;
    drop(server);
    drop(storage);
    let _ = std::fs::remove_dir_all(&dir);
}

async fn measure_h2(
    http_addr: SocketAddr,
    h2_sender: &hyper::client::conn::http2::SendRequest<Empty<Bytes>>,
) {
    let total_h2 = 2_560usize;
    let concurrency = 64usize;
    let per_task = total_h2 / concurrency;
    let start_h2 = Instant::now();
    let mut h2_tasks = Vec::with_capacity(concurrency);
    for tid in 0..concurrency {
        let mut sender = h2_sender.clone();
        h2_tasks.push(tokio::spawn(async move {
            let mut lats = Vec::with_capacity(per_task);
            for r in 0..per_task {
                let k = (tid * per_task + r) % 256;
                let req = HyperRequest::builder()
                    .method(Method::GET)
                    .uri(format!("http://{http_addr}/v2/kv/httpbench/k{k}"))
                    .body(Empty::<Bytes>::new())
                    .expect("req");
                let t0 = Instant::now();
                let resp = sender.send_request(req).await.expect("h2 send");
                assert_eq!(resp.status(), hyper::StatusCode::OK);
                let _ = resp.into_body().collect().await.expect("body");
                lats.push(t0.elapsed().as_nanos() as u64);
            }
            lats
        }));
    }
    let mut h2_samples = Vec::with_capacity(total_h2);
    for t in h2_tasks {
        h2_samples.extend(t.await.expect("h2 join"));
    }
    LatencyStats::from_samples_ns(h2_samples, start_h2.elapsed())
        .print("10a. Axum HTTP/2 (h2c) multiplexed GET (64 streams/1 conn)");
}

async fn measure_websocket(http_addr: SocketAddr) {
    // 10b. WebSocket sequential put+get round-trips over `/v2/ws`.
    let ws_url = format!("ws://{http_addr}/v2/ws");
    let (ws_stream, _) = tokio_tungstenite::connect_async(&ws_url)
        .await
        .expect("ws connect");
    let (mut ws_tx, mut ws_rx) = ws_stream.split();
    let ws_rounds = 1_000usize;
    let mut ws_samples = Vec::with_capacity(ws_rounds);
    let start_ws = Instant::now();
    for i in 0..ws_rounds {
        let t0 = Instant::now();
        let put_msg = format!(
            r#"{{"id":{},"op":"put","namespace":"wsbench","key_utf8":"k{i}","value_utf8":"v{i}"}}"#,
            i * 2 + 1
        );
        ws_tx
            .send(WsMessage::Text(put_msg.into()))
            .await
            .expect("ws send put");
        let _ = ws_rx.next().await.expect("ws put resp").expect("ok");

        let get_msg = format!(
            r#"{{"id":{},"op":"get","namespace":"wsbench","key_utf8":"k{i}"}}"#,
            i * 2 + 2
        );
        ws_tx
            .send(WsMessage::Text(get_msg.into()))
            .await
            .expect("ws send get");
        let _ = ws_rx.next().await.expect("ws get resp").expect("ok");
        ws_samples.push(t0.elapsed().as_nanos() as u64);
    }
    LatencyStats::from_samples_ns(ws_samples, start_ws.elapsed())
        .print("10b. Axum WebSocket put+get round-trip (/v2/ws)");
    let _ = ws_tx.close().await;
}
