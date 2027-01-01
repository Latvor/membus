//! `GET /v2/namespaces` over HTTP lists the namespaces that hold at least one key, sorted, and
//! drops a namespace once its last key is removed.

use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::header::CONTENT_TYPE;
use hyper::{Method, Request, StatusCode};
use hyper_util::rt::TokioIo;
use membus::{
    Endpoint, MembusServer, RocksDbStorage, ServerConfig, ServerHandle, SignalBroker, SignalConfig,
    SignalPublisher, SignalRing, StorageConfig, StorageEngine,
};
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::net::TcpStream;

async fn start(dir: &TempDir) -> (ServerHandle, SocketAddr) {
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
    let server = MembusServer::new(
        storage as Arc<dyn StorageEngine>,
        broker,
        ServerConfig::default(),
    );
    let handle = server
        .bind_http("127.0.0.1:0".parse().expect("addr"))
        .await
        .expect("bind http");
    let Endpoint::Http(addr) = *handle.endpoint() else {
        panic!("expected http endpoint");
    };
    (handle, addr)
}

async fn call(addr: SocketAddr, method: Method, path: &str, body: Value) -> (StatusCode, Value) {
    let stream = TcpStream::connect(addr).await.expect("connect");
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .expect("http1 handshake");
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .method(method)
        .uri(path)
        .header("host", addr.to_string())
        .header(CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(body.to_string())))
        .expect("request");
    let resp = sender.send_request(req).await.expect("send");
    let (parts, body) = resp.into_parts();
    let bytes = body.collect().await.expect("collect").to_bytes();
    (
        parts.status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn put(addr: SocketAddr, ns: &str, key: &str, value: &str) {
    let (status, body) = call(
        addr,
        Method::PUT,
        &format!("/v2/kv/{ns}/{key}"),
        json!({"value_utf8": value}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

async fn delete(addr: SocketAddr, ns: &str, key: &str) {
    let (status, body) = call(
        addr,
        Method::DELETE,
        &format!("/v2/kv/{ns}/{key}"),
        json!({}),
    )
    .await;
    // A key deleted by an earlier pass may already be absent.
    assert!(
        status == StatusCode::OK || status == StatusCode::NOT_FOUND,
        "{status} {body}"
    );
}

#[tokio::test]
async fn namespaces_route_lists_namespaces_with_keys() {
    let dir = TempDir::new().expect("tempdir");
    let (handle, addr) = start(&dir).await;

    let (status, body) = call(addr, Method::GET, "/v2/namespaces", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["namespaces"], json!([]));

    put(addr, "zeta", "k1", "v").await;
    put(addr, "alpha", "k1", "v").await;
    put(addr, "alpha-b", "k1", "v").await;
    put(addr, "alpha-b", "k2", "v").await;
    let (status, body) = call(addr, Method::GET, "/v2/namespaces", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["namespaces"], json!(["alpha", "alpha-b", "zeta"]));

    delete(addr, "alpha", "k1").await;
    let (_, body) = call(addr, Method::GET, "/v2/namespaces", json!({})).await;
    assert_eq!(body["namespaces"], json!(["alpha-b", "zeta"]));

    let (_, repeated) = call(addr, Method::GET, "/v2/namespaces", json!({})).await;
    assert_eq!(repeated["namespaces"], body["namespaces"]);
    delete(addr, "alpha-b", "k1").await;
    let (_, one_left) = call(addr, Method::GET, "/v2/namespaces", json!({})).await;
    assert_eq!(one_left["namespaces"], body["namespaces"]);
    delete(addr, "alpha-b", "k2").await;
    let (_, last_removed) = call(addr, Method::GET, "/v2/namespaces", json!({})).await;
    assert_eq!(last_removed["namespaces"], json!(["zeta"]));
    put(addr, "alpha-b", "new", "v").await;
    let (_, recreated) = call(addr, Method::GET, "/v2/namespaces", json!({})).await;
    assert_eq!(recreated["namespaces"], body["namespaces"]);

    handle.shutdown().await;
}
