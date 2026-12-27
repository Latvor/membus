//! The same public SDK and wire fixtures run with client alone and with the resident.
use std::sync::Arc;

use membus::protocol::{
    decode_request, decode_response, encode_request, Request, Response, DEFAULT_MAX_FRAME_BODY,
    FRAME_HEADER_LEN, WIRE_VERSION,
};
use membus::{
    generate_recovery_secret, Ack, AtomicKvOp, BatchNeighborOptions, CallOutcome, Client,
    ClientSnapshot, ClientSubscription, Endpoint, HealthStatus, MembusError, OsCacheStats,
    SearchMode, SearchQuery, TierReadStats, TlsClientConfig, WriteOptions,
};
use tokio::io::{duplex, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;

// Keep the peer independent of the SDK frame and response encoders.
async fn request(io: &mut (impl AsyncRead + Unpin)) -> (u64, Vec<u8>) {
    let len = io.read_u32().await.unwrap() as usize;
    assert!(len <= DEFAULT_MAX_FRAME_BODY);
    assert_eq!(io.read_u16().await.unwrap(), 2);
    assert_eq!(io.read_u16().await.unwrap(), 0x0100); // Request, no flags
    let id = io.read_u64().await.unwrap();
    let mut body = vec![0; len];
    io.read_exact(&mut body).await.unwrap();
    (id, body)
}

async fn reply(io: &mut (impl AsyncWrite + Unpin), id: u64, payload: &[u8]) {
    io.write_u32(payload.len() as u32).await.unwrap();
    io.write_all(&[0, 2, 2, 0]).await.unwrap(); // v2 response, no flags
    io.write_u64(id).await.unwrap();
    io.write_all(payload).await.unwrap();
    io.flush().await.unwrap();
}

fn legacy() -> Vec<u8> {
    let mut body = vec![0x09];
    for value in 11_u64..=17 {
        body.extend_from_slice(&value.to_be_bytes());
    }
    body
}

fn json_reply(tag: u8, json: &[u8]) -> Vec<u8> {
    let mut body = vec![tag];
    body.extend_from_slice(&(json.len() as u32).to_be_bytes());
    body.extend_from_slice(json);
    body
}

const MINIMAL: &[u8] = br#"{"epoch":11,"latest_seq":12,"log_horizon_seq":13,
    "in_flight_ops":14,"in_flight_bytes":15,"active_connections":16,"active_subscriptions":17}"#;
const POPULATED: &[u8] = br#"{"epoch":11,"latest_seq":12,"log_horizon_seq":13,
    "in_flight_ops":14,"in_flight_bytes":15,"active_connections":16,"active_subscriptions":17,
    "os_cache_stats":{"admitted":1,"busy_or_stale":2,"rate_limited":3,"inflight_limited":4,"oversized":5},
    "tier_read_stats":{"cold_hits":6,"cold_shed":7,"cold_failures":8,"os_hits":9,"hot_fallbacks":10}}"#;

async fn health_peer(mut io: impl AsyncRead + AsyncWrite + Unpin) {
    let (id, body) = request(&mut io).await;
    assert_eq!(body, [0x0d]);
    reply(&mut io, id, &legacy()).await;
}

#[tokio::test]
async fn health_wire_and_optional_counters() {
    assert_eq!(
        (WIRE_VERSION, FRAME_HEADER_LEN, DEFAULT_MAX_FRAME_BODY),
        (2, 16, 32 * 1024 * 1024)
    );
    let (stream, mut peer) = duplex(128);
    let client = Client::from_stream(stream, DEFAULT_MAX_FRAME_BODY);
    let responder = async {
        health_peer(&mut peer).await;
        for json in [MINIMAL, POPULATED] {
            let (id, body) = request(&mut peer).await;
            assert_eq!(body, [0x2a]);
            reply(&mut peer, id, &json_reply(0x17, json)).await;
        }
    };
    let queries = async {
        let status = HealthStatus {
            epoch: 11,
            latest_seq: 12,
            log_horizon_seq: 13,
            in_flight_ops: 14,
            in_flight_bytes: 15,
            active_connections: 16,
            active_subscriptions: 17,
            ..Default::default()
        };
        assert_eq!(client.health().await.unwrap(), status);
        let minimal = client.health_v2().await.unwrap();
        assert_eq!(minimal, status);
        let json = serde_json::to_value(&minimal).unwrap();
        for key in ["os_cache_stats", "tier_read_stats"] {
            assert!(json.get(key).is_none());
        }
        let os: membus::types::OsCacheStats = OsCacheStats {
            admitted: 1,
            busy_or_stale: 2,
            rate_limited: 3,
            inflight_limited: 4,
            oversized: 5,
        };
        let tier: membus::types::TierReadStats = TierReadStats {
            cold_hits: 6,
            cold_shed: 7,
            cold_failures: 8,
            os_hits: 9,
            hot_fallbacks: 10,
        };
        assert_eq!(
            client.health_v2().await.unwrap(),
            HealthStatus {
                os_cache_stats: Some(os),
                tier_read_stats: Some(tier),
                ..status
            }
        );
    };
    tokio::join!(responder, queries);
}

#[test]
fn incomplete_health_payloads_are_errors() {
    let mut short = legacy();
    short.pop();
    assert!(decode_response(&short).is_err());
    let mut truncated = json_reply(0x17, POPULATED);
    truncated.pop();
    assert!(decode_response(&truncated).is_err());
    assert!(decode_response(&json_reply(0x17, b"{")).is_err());
    assert!(decode_response(&[0x17, 0xff, 0xff, 0xff, 0xff]).is_err());
}

#[test]
fn batch_frontier_limit_is_symmetric() {
    let mut batch = Request::BatchNeighbors {
        namespace: "n".into(),
        index_id: "g".into(),
        frontier: (0_u32..4096).map(|i| i.to_be_bytes().to_vec()).collect(),
        options: Box::<BatchNeighborOptions>::default(),
        snapshot_id: Some(8),
    };
    let mut bytes = encode_request(&batch).unwrap().to_vec();
    assert_eq!(decode_request(&bytes).unwrap(), batch);
    let Request::BatchNeighbors { frontier, .. } = &mut batch else {
        unreachable!()
    };
    frontier.push(b"extra".to_vec());
    // Opcode and two one-byte, length-prefixed names precede the count.
    assert_eq!(&bytes[11..15], &4096_u32.to_be_bytes());
    bytes[11..15].copy_from_slice(&4097_u32.to_be_bytes());
    bytes.splice(15..15, *b"\0\0\0\x05extra");
    for err in [
        encode_request(&batch).unwrap_err(),
        decode_request(&bytes).unwrap_err(),
    ] {
        assert!(matches!(err, MembusError::InvalidArgument(ref m) if m.contains("4096")));
    }
}

#[tokio::test]
async fn sdk_retains_remote_operations_and_guarded_atomic_writes() {
    let (stream, mut peer) = duplex(512);
    let client = Client::from_stream(stream, DEFAULT_MAX_FRAME_BODY);
    let options = WriteOptions {
        idempotency_key: Some("swap".into()),
        role_epoch: Some(7),
    };
    let op = AtomicKvOp::Swap {
        value: vec![0, 255],
    };
    let query = SearchQuery {
        query: "needle".into(),
        mode: SearchMode::Bm25,
        namespace: Some("n".into()),
        kind: None,
        limit: 3,
    };
    let responder = async {
        let (id, body) = request(&mut peer).await;
        assert_eq!(
            decode_request(&body).unwrap(),
            Request::WithWriteOptions {
                options: options.clone(),
                inner: Box::new(Request::AtomicKv {
                    namespace: "n".into(),
                    key: b"k".to_vec(),
                    op: op.clone(),
                    ack: Ack::Flush,
                }),
            }
        );
        let error = Response::Error(MembusError::ReadRefused("fixture".into()));
        let encoded = membus::protocol::encode_response(&error);
        reply(&mut peer, id, &encoded).await;
        let (id, body) = request(&mut peer).await;
        assert_eq!(
            decode_request(&body).unwrap(),
            Request::Search(query.clone())
        );
        let page = Response::Search(membus::SearchPage {
            hits: vec![],
            total_hits_estimate: 0,
            committed_seq: 43,
        });
        reply(&mut peer, id, &membus::protocol::encode_response(&page)).await;
        let (id, body) = request(&mut peer).await;
        assert_eq!(decode_request(&body).unwrap(), Request::OpenSnapshot);
        let opened = Response::SnapshotOpened {
            snapshot_id: 9,
            snapshot_seq: 11,
        };
        reply(&mut peer, id, &membus::protocol::encode_response(&opened)).await;
        let (id, body) = request(&mut peer).await;
        assert_eq!(
            decode_request(&body).unwrap(),
            Request::CloseSnapshot { snapshot_id: 9 }
        );
        reply(
            &mut peer,
            id,
            &membus::protocol::encode_response(&Response::Unit),
        )
        .await;
        let (id, body) = request(&mut peer).await;
        assert!(matches!(
            decode_request(&body).unwrap(),
            Request::SubscribeLive { .. }
        ));
        let subscribed = Response::Subscribed {
            epoch: 4,
            start_seq: 10,
        };
        reply(
            &mut peer,
            id,
            &membus::protocol::encode_response(&subscribed),
        )
        .await;
        assert_eq!(peer.read_u32().await.unwrap(), 0);
        assert_eq!(peer.read_u32().await.unwrap(), 0x00020700); // v2 Cancel, no flags
        assert_eq!(peer.read_u64().await.unwrap(), id);
    };
    let requests = async {
        assert!(matches!(
            client
                .atomic_kv_with_options("n", b"k", op.clone(), Ack::Flush, options.clone())
                .await,
            Err(MembusError::ReadRefused(_))
        ));
        assert_eq!(
            client.search(query.clone()).await.unwrap().committed_seq,
            43
        );
        let snapshot: ClientSnapshot = client.open_snapshot().await.unwrap();
        assert_eq!(snapshot.snapshot_id(), 9);
        snapshot.close().await.unwrap();
        let sub: ClientSubscription = client.subscribe_live("n", b"", None).await.unwrap();
        assert_eq!((sub.epoch(), sub.start_seq()), (4, 10));
        sub.cancel().await.unwrap();
    };
    tokio::join!(responder, requests);
}

#[tokio::test]
async fn a_complete_lost_write_is_in_doubt_then_not_sent() {
    let (stream, mut peer) = duplex(512);
    let client = Client::from_stream(stream, DEFAULT_MAX_FRAME_BODY);
    let secret = generate_recovery_secret().unwrap();
    let acquire = || client.acquire_lease_with_recovery_outcome("n", "r", "owner", 60000, &secret);
    let responder = async {
        let (_, body) = request(&mut peer).await;
        assert_eq!(
            decode_request(&body).unwrap(),
            Request::AcquireLeaseRecoverable {
                namespace: "n".into(),
                resource: "r".into(),
                holder: "owner".into(),
                ttl_ms: 60000,
                recovery_secret: secret.clone(),
            }
        );
        drop(peer);
    };
    let (_, lost) = tokio::join!(responder, acquire());
    assert!(matches!(lost.unwrap(), CallOutcome::InDoubt));
    assert!(matches!(acquire().await.unwrap(), CallOutcome::NotSent));

    let (stream, mut peer) = duplex(512);
    let other = Client::from_stream(stream, DEFAULT_MAX_FRAME_BODY);
    let replay = async {
        let (id, body) = request(&mut peer).await;
        assert!(
            matches!(decode_request(&body).unwrap(), Request::AcquireLeaseRecoverable { recovery_secret, .. } if recovery_secret == secret)
        );
        let grant = br#"{"namespace":"n","resource":"r","holder":"owner","token":"fixture","generation":7,"expires_at_ms":90000}"#;
        reply(&mut peer, id, &json_reply(0x11, grant)).await;
    };
    let (_, result) = tokio::join!(
        replay,
        other.acquire_lease_with_recovery("n", "r", "owner", 60000, &secret)
    );
    assert_eq!(result.unwrap().generation, 7);
}

#[tokio::test]
async fn binary_dialer_accepts_tcp_and_rejects_other_protocols() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    for ep in [
        Endpoint::Http(addr),
        Endpoint::HttpTls(addr),
        Endpoint::TcpTls(addr),
    ] {
        assert!(matches!(
            Client::connect(&ep).await,
            Err(MembusError::InvalidArgument(_))
        ));
    }
    let client = Client::connect_tcp(addr).await.unwrap();
    let (stream, _) = listener.accept().await.unwrap();
    let (_, result) = tokio::join!(health_peer(stream), client.health());
    assert_eq!(result.unwrap().epoch, 11);
}

#[tokio::test]
async fn mutual_tls_requires_paired_credentials_and_a_trusted_peer() {
    use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
    use rustls::server::WebPkiClientVerifier;
    use rustls_pki_types::PrivatePkcs8KeyDer;
    use tokio_rustls::TlsAcceptor;

    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_key = KeyPair::generate().unwrap();
    let ca = params.self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(params, ca_key);
    let leaf = |name: &str| {
        let key = KeyPair::generate().unwrap();
        let cert = CertificateParams::new(vec![name.to_string()])
            .unwrap()
            .signed_by(&key, &issuer)
            .unwrap();
        (cert, key)
    };
    let (client_cert, client_key) = leaf("client.local");
    let (server_cert, server_key) = leaf("localhost");
    let dir = tempfile::tempdir().unwrap();
    let pem = |name: &str, data: String| {
        let path = dir.path().join(name);
        std::fs::write(&path, data).unwrap();
        path
    };
    let mut config = TlsClientConfig {
        ca_pem_path: pem("ca.pem", ca.pem()),
        server_name: "localhost".into(),
        client_cert_pem_path: Some(pem("client.pem", client_cert.pem())),
        client_key_pem_path: Some(pem("client.key", client_key.serialize_pem())),
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    for incomplete in [
        TlsClientConfig {
            client_key_pem_path: None,
            ..config.clone()
        },
        TlsClientConfig {
            client_cert_pem_path: None,
            ..config.clone()
        },
    ] {
        assert!(matches!(
            Client::connect_tcp_tls(addr, &incomplete).await,
            Err(MembusError::InvalidArgument(_))
        ));
    }

    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca.der().clone()).unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .build()
        .unwrap();
    let server = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            vec![server_cert.der().clone()],
            PrivatePkcs8KeyDer::from(server_key.serialize_der()).into(),
        )
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(server));
    let accept = async || acceptor.accept(listener.accept().await.unwrap().0).await;
    let (peer, client) = tokio::join!(accept(), Client::connect_tcp_tls(addr, &config));
    let client = client.unwrap();
    let (_, status) = tokio::join!(health_peer(peer.unwrap()), client.health());
    assert_eq!(status.unwrap().epoch, 11);

    let other = rcgen::generate_simple_self_signed(vec!["other.local".into()]).unwrap();
    config.ca_pem_path = pem("other.pem", other.cert.pem());
    let (peer, client) = tokio::join!(accept(), Client::connect_tcp_tls(addr, &config));
    assert!(matches!(client, Err(MembusError::Io(_))));
    assert!(peer.is_err());
}

#[cfg(windows)]
#[tokio::test]
async fn local_pipe_checks_the_owner_before_sending_a_frame() {
    use membus::transport::named_pipe::connect_named_pipe_with_allowed_owners;
    use tokio::net::windows::named_pipe::ServerOptions;

    let name = format!(r"\\.\pipe\membus-client-{}", std::process::id());
    let mut pipe = ServerOptions::new()
        .first_pipe_instance(true)
        .create(&name)
        .unwrap();
    let (connected, rejected) = tokio::join!(
        pipe.connect(),
        connect_named_pipe_with_allowed_owners(&name, &["S-1-0-0"])
    );
    connected.unwrap();
    assert!(matches!(rejected, Err(MembusError::Unauthorized(_))));
    let mut buf = [0; 1];
    match pipe.read(&mut buf).await {
        Ok(n) => assert_eq!(n, 0),
        Err(e) => assert_eq!(e.kind(), std::io::ErrorKind::BrokenPipe),
    }
    pipe.disconnect().unwrap();
    let (connected, client) = tokio::join!(pipe.connect(), Client::connect_named_pipe(&name));
    connected.unwrap();
    let client = client.unwrap();
    let (_, result) = tokio::join!(health_peer(pipe), client.health());
    assert_eq!(result.unwrap().epoch, 11);
}

#[cfg(not(windows))]
#[tokio::test]
async fn pipe_dial_requires_windows() {
    assert!(matches!(
        Client::connect_named_pipe(r"\\.\pipe\membus-client").await,
        Err(MembusError::InvalidArgument(_))
    ));
}

#[cfg(feature = "server")]
#[tokio::test]
async fn tiered_resident_reports_the_same_counters_over_tcp() {
    use membus::{
        MembusServer, RocksDbStorage, ServerConfig, SignalBroker, SignalConfig, SignalRing,
        StorageConfig, StorageEngine, StorageTierConfig,
    };
    let temp = tempfile::tempdir().unwrap();
    let mut tiers = StorageTierConfig::new(temp.path().join("hot"));
    tiers.cold_blob_root = Some(temp.path().join("cold"));
    let config = SignalConfig::default();
    let ring = Arc::new(SignalRing::new(config));
    let storage = Arc::new(
        RocksDbStorage::open_tiered(tiers, StorageConfig::default(), ring.clone()).unwrap(),
    );
    let digest = storage.put_cas_blob("ns", b"tiered", Ack::Flush).unwrap();
    assert!(storage.place_cas_blob("ns", &digest).unwrap());
    assert_eq!(
        storage
            .get_cas_blob_with_source("ns", &digest)
            .unwrap()
            .unwrap()
            .0,
        b"tiered"
    );
    let broker = Arc::new(SignalBroker::new(storage.clone(), ring, config));
    let server = MembusServer::new(storage.clone(), broker, ServerConfig::default());
    let handle = server
        .bind_tcp("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let client = Client::connect(handle.endpoint()).await.unwrap();
    let status = client.health_v2().await.unwrap();
    let os: membus::storage::OsCacheStats = status.os_cache_stats.unwrap();
    let tier: membus::storage::TierReadStats = status.tier_read_stats.unwrap();
    assert_eq!(os, storage.os_cache_stats());
    assert_eq!(tier, storage.tier_read_stats());
    assert_eq!(tier.cold_hits, 1);
    let secret = generate_recovery_secret().unwrap();
    let acquire = || client.acquire_lease_with_recovery("ns", "resource", "owner", 60000, &secret);
    assert_eq!(acquire().await.unwrap(), acquire().await.unwrap());
    drop(client);
    handle.shutdown().await;
}
