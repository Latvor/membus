//! Replay the restricted routes against disposable native storage, including
//! failures that leave the original, receipt and progress in different states.

use std::sync::Arc;

use axum::{
    body::{to_bytes, Body},
    http::{header, Request, StatusCode},
    Router,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use tempfile::TempDir;
use tower::ServiceExt;

use super::{
    open,
    protocol::EDITION,
    store::{event_key, key, stream_key, Fault},
    Binding, Control, Grant, OpenMode, Release, ReleaseVerifier, Stream, VerifiedRelease,
};

const ID: [u8; 32] = [17; 32];
const WRITE: &str = "test-retention-writer";
const READ: &str = "test-retention-reader";

fn stream() -> Stream {
    Stream {
        scope: vec![0, 255],
        request: b"request".to_vec(),
        leg: b"leg".to_vec(),
    }
}

struct Verifier;

impl ReleaseVerifier for Verifier {
    fn verify(&self, scope: &[u8], id: &str) -> Option<VerifiedRelease> {
        let expected = stream().scope;
        if !matches!(
            id,
            "due" | "future" | "outstanding" | "wrong-scope" | "undated" | "wrong-edition"
        ) || scope != expected
        {
            return None;
        }
        Some(VerifiedRelease {
            release: Release {
                scope: if id == "wrong-scope" {
                    vec![2]
                } else {
                    expected
                },
                edition: if id == "wrong-edition" {
                    "other".into()
                } else {
                    EDITION.into()
                },
                record_id: id.into(),
                record_sha256: [11; 32],
                effective_utc_ms: match id {
                    "future" => 20,
                    "undated" => 0,
                    _ => 10,
                },
            },
            observed_utc_ms: 10,
            duties_complete: id != "outstanding",
        })
    }
}

fn bindings() -> Vec<Binding> {
    let mut second = stream();
    second.leg.push(255);
    let mut other_scope = stream();
    other_scope.scope.push(0);
    let mut grants = Vec::new();
    for (stream, writer, reader, attempt) in [
        (stream(), WRITE, READ, b"attempt".to_vec()),
        (
            second.clone(),
            "test-writer-second",
            "test-reader-second",
            b"attempt2".to_vec(),
        ),
        (
            other_scope,
            "test-writer-other",
            "test-reader-other",
            b"attempt".to_vec(),
        ),
    ] {
        grants.push(Binding {
            bearer: writer.into(),
            grant: Grant::Writer {
                stream: stream.clone(),
                attempt,
            },
        });
        grants.push(Binding {
            bearer: reader.into(),
            grant: Grant::Reader { stream },
        });
    }
    grants.push(Binding {
        bearer: "test-writer-competing".into(),
        grant: Grant::Writer {
            stream: stream(),
            attempt: b"competing".to_vec(),
        },
    });
    grants.push(Binding {
        bearer: "test-writer-alias".into(),
        grant: Grant::Writer {
            stream: second,
            attempt: b"attempt".to_vec(),
        },
    });
    grants
}

fn receiver(tmp: &TempDir, mode: OpenMode) -> (Router, Control) {
    open(
        &tmp.path().join("private"),
        ID,
        mode,
        bindings(),
        Arc::new(Verifier),
    )
    .unwrap()
}

async fn call(
    router: &Router,
    method: &str,
    route: &str,
    auth: &[&str],
    body: Vec<u8>,
) -> (StatusCode, Vec<u8>) {
    let mut builder = Request::builder()
        .method(method)
        .uri(route)
        .header(header::CONTENT_TYPE, "application/json");
    for token in auth {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    let response = router
        .clone()
        .oneshot(builder.body(Body::from(body)).unwrap())
        .await
        .unwrap();
    let status = response.status();
    (
        status,
        to_bytes(response.into_body(), 64 * 1024 * 1024)
            .await
            .unwrap()
            .to_vec(),
    )
}

async fn post(router: &Router, route: &str, token: &str, value: &Value) -> (StatusCode, Vec<u8>) {
    call(
        router,
        "POST",
        &format!("/v1/retention/{route}"),
        &[token],
        serde_json::to_vec(value).unwrap(),
    )
    .await
}

async fn ok(router: &Router, route: &str, token: &str, value: &Value) -> Value {
    let (status, body) = post(router, route, token, value).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    serde_json::from_slice(&body).unwrap()
}

fn lookup(sequence: u64, tip: Value) -> Value {
    let stream = stream();
    json!({
        "edition": EDITION, "scope": STANDARD.encode(stream.scope),
        "request": STANDARD.encode(stream.request), "leg": STANDARD.encode(stream.leg),
        "sequence": sequence, "tip": tip
    })
}

fn event(sequence: u64, previous: Value, payload: &[u8]) -> Value {
    let mut event = lookup(sequence, Value::Null);
    let fields = event.as_object_mut().unwrap();
    fields.remove("tip");
    fields.extend(
        json!({
            "attempt": STANDARD.encode(b"attempt"), "previous": previous,
            "kind": STANDARD.encode([0, 255, 17]), "payload": STANDARD.encode(payload),
            "reservation": null, "count": null,
        })
        .as_object()
        .unwrap()
        .clone(),
    );
    event
}

#[tokio::test]
async fn retained_terminal_matrix() {
    #[derive(Clone, Copy, Debug)]
    enum Retained {
        Correct,
        Missing,
        Changed,
    }
    use Retained::*;

    // Independent expected originals. All committed matrix cases share the
    // same prefix and terminal operation.
    let initial = [0, 255, 1];
    let terminal = [200, 0, 255, 2];
    for (committed, original, receipt) in std::iter::once((false, Missing, Missing)).chain(
        [Correct, Missing, Changed]
            .into_iter()
            .flat_map(|original| {
                [Correct, Missing, Changed]
                    .into_iter()
                    .map(move |receipt| (true, original, receipt))
            }),
    ) {
        let tmp = tempfile::tempdir().unwrap();
        let (router, control) = receiver(&tmp, OpenMode::Initialize);
        let start = ok(&router, "open", WRITE, &event(0, Value::Null, &initial)).await;
        let mut close = event(1, start.clone(), &terminal);
        close["count"] = json!(2);
        let closed = if committed {
            let receipt = ok(&router, "close", WRITE, &close).await;
            assert_eq!(receipt["length"], terminal.len());
            assert_eq!(receipt["sha256"], super::protocol::digest(&terminal));
            Some(receipt)
        } else {
            control
                .store
                .lock()
                .unwrap()
                .fault
                .set(Some(Fault::BeforeCommit));
            assert_eq!(
                post(&router, "close", WRITE, &close).await.0,
                StatusCode::SERVICE_UNAVAILABLE
            );
            None
        };

        // Fault injection occurs with the serving router dropped.
        drop(router);
        let prefix = stream_key(b'H', &stream());
        {
            let store = control.store.lock().unwrap();
            for (suffix, state) in [(2, original), (1, receipt)] {
                if committed {
                    match state {
                        Correct => {}
                        Missing => store.damage(event_key(&prefix, 1, suffix), None),
                        Changed => store.damage(event_key(&prefix, 1, suffix), Some(vec![7])),
                    }
                }
            }
            assert_eq!(
                store.inspect(&event_key(&prefix, 1, 0)).is_some(),
                committed
            );
        }
        let continuity = Some(control.position().unwrap());
        drop(control);
        let (router, control) = receiver(&tmp, OpenMode::Reopen { continuity });
        let lookup_start = lookup(0, Value::Null);
        if let Some(closed) = closed.filter(|_| matches!((original, receipt), (Correct, Correct))) {
            let before = control.position().unwrap();
            for _ in 0..2 {
                let first = ok(&router, "recover", READ, &lookup_start).await;
                assert_eq!(first["state"], "closed");
                assert_eq!(first["tip"], closed);
                assert_eq!(first["receipt"], start);
                assert_eq!(
                    STANDARD.decode(first["payload"].as_str().unwrap()).unwrap(),
                    initial
                );
                let last = ok(&router, "recover", READ, &lookup(1, closed.clone())).await;
                assert_eq!(last["receipt"], closed);
                assert_eq!(
                    STANDARD.decode(last["payload"].as_str().unwrap()).unwrap(),
                    terminal
                );
            }
            assert_eq!(ok(&router, "close", WRITE, &close).await, closed);
            assert_eq!(control.position().unwrap(), before);
        } else if committed {
            assert_eq!(
                post(&router, "recover", READ, &lookup_start).await.0,
                StatusCode::SERVICE_UNAVAILABLE,
                "{original:?} {receipt:?}"
            );
            assert_eq!(
                post(&router, "close", WRITE, &close).await.0,
                StatusCode::SERVICE_UNAVAILABLE
            );
        } else {
            let recovered = ok(&router, "recover", READ, &lookup_start).await;
            assert_eq!(recovered["state"], "partial");
            assert_eq!(recovered["tip"], start);
            assert_eq!(
                post(&router, "recover", READ, &lookup(1, start)).await.0,
                StatusCode::CONFLICT
            );
            assert_eq!(ok(&router, "close", WRITE, &close).await["count"], 2);
        }
    }
}

struct Winner {
    token: &'static str,
    attempt: Value,
    first: Value,
    previous: Value,
}

async fn race_and_retry(router: &Router, control: &Control) -> Winner {
    let opened = event(0, Value::Null, b"initial");
    let mut competitor = opened.clone();
    competitor["attempt"] = json!(STANDARD.encode(b"competing"));
    let (winner, loser) = tokio::join!(
        post(router, "open", WRITE, &opened),
        post(router, "open", "test-writer-competing", &competitor),
    );
    assert!(
        (winner.0 == StatusCode::OK && loser.0 == StatusCode::CONFLICT)
            || (loser.0 == StatusCode::OK && winner.0 == StatusCode::CONFLICT)
    );
    let (token, open_request, result) = if winner.0 == StatusCode::OK {
        (WRITE, &opened, winner.1)
    } else {
        ("test-writer-competing", &competitor, loser.1)
    };
    let first: Value = serde_json::from_slice(&result).unwrap();
    let mut step = event(1, first.clone(), b"unbound");
    step["attempt"] = open_request["attempt"].clone();
    let mut rival = step.clone();
    rival["payload"] = json!(STANDARD.encode(b"different successor"));
    let (a, b) = tokio::join!(
        post(router, "append", token, &step),
        post(router, "append", token, &rival)
    );
    let (previous, won) = match (a.0, b.0) {
        (StatusCode::OK, StatusCode::CONFLICT) => {
            (serde_json::from_slice::<Value>(&a.1).unwrap(), step)
        }
        (StatusCode::CONFLICT, StatusCode::OK) => {
            (serde_json::from_slice::<Value>(&b.1).unwrap(), rival)
        }
        pair => panic!("unexpected successor outcomes: {pair:?}"),
    };
    let (a, b) = tokio::join!(
        ok(router, "append", token, &won),
        ok(router, "append", token, &won)
    );
    assert_eq!(a, previous);
    assert_eq!(b, previous);
    control
        .store
        .lock()
        .unwrap()
        .fault
        .set(Some(Fault::Barrier));
    assert_eq!(
        post(router, "append", token, &won).await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );

    Winner {
        token,
        attempt: open_request["attempt"].clone(),
        first,
        previous,
    }
}

#[tokio::test]
async fn ordered_retries_reservation_and_lost_ack() {
    let tmp = tempfile::tempdir().unwrap();
    let (router, control) = receiver(&tmp, OpenMode::Initialize);
    let Winner {
        token,
        attempt,
        first,
        previous,
    } = race_and_retry(&router, &control).await;

    let mut bound = event(2, previous.clone(), &[0, 255]);
    bound["attempt"] = attempt.clone();
    bound["reservation"] = json!(STANDARD.encode(b"reservation"));
    let mut skipped = bound.clone();
    skipped["sequence"] = json!(3);
    assert_eq!(
        post(&router, "append", token, &skipped).await.0,
        StatusCode::CONFLICT
    );
    let mut stale = bound.clone();
    stale["previous"] = first;
    assert_eq!(
        post(&router, "append", token, &stale).await.0,
        StatusCode::CONFLICT
    );
    control
        .store
        .lock()
        .unwrap()
        .fault
        .set(Some(Fault::AfterCommit));
    assert_eq!(
        post(&router, "append", token, &bound).await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    control
        .store
        .lock()
        .unwrap()
        .exercise_ordinary_receipt_pruning();
    let floor = control.position().unwrap();
    drop((router, control));

    let (router, control) = receiver(
        &tmp,
        OpenMode::Reopen {
            continuity: Some(floor),
        },
    );
    let tip = ok(&router, "recover", READ, &lookup(0, Value::Null)).await["tip"].clone();
    assert!(tip["durable_version"]["seq"].as_u64().unwrap() < floor.seq);
    let recovered = ok(&router, "recover", READ, &lookup(2, tip.clone())).await;
    assert_eq!(recovered["state"], "partial");
    assert_eq!(recovered["payload"], bound["payload"]);
    assert_eq!(ok(&router, "append", token, &bound).await, tip);
    assert_eq!(control.position().unwrap(), floor);
    assert_eq!(
        post(&router, "recover", READ, &lookup(1, previous)).await.0,
        StatusCode::CONFLICT
    );

    let mut close = event(3, tip, b"end");
    close["attempt"] = attempt.clone();
    close["count"] = json!(4);
    assert_eq!(
        post(&router, "close", token, &close).await.0,
        StatusCode::CONFLICT
    );
    close["reservation"] = bound["reservation"].clone();
    let terminal = ok(&router, "close", token, &close).await;
    let mut extend = event(4, terminal, b"too late");
    extend["attempt"] = attempt;
    extend["reservation"] = bound["reservation"].clone();
    assert_eq!(
        post(&router, "append", token, &extend).await.0,
        StatusCode::CONFLICT
    );
    close["payload"] = json!(STANDARD.encode(b"changed"));
    assert_eq!(
        post(&router, "close", token, &close).await.0,
        StatusCode::CONFLICT
    );
}

#[tokio::test]
async fn isolation_and_strict_framing() {
    let tmp = tempfile::tempdir().unwrap();
    let (router, control) = receiver(&tmp, OpenMode::Initialize);
    let recover = lookup(0, Value::Null);
    let open_event = event(0, Value::Null, b"original");
    let body = serde_json::to_vec(&open_event).unwrap();
    assert_eq!(
        ok(&router, "recover", READ, &recover).await["state"],
        "absent"
    );
    for auth in [
        vec![],
        vec![WRITE, WRITE],
        vec![WRITE, READ],
        vec!["ordinary-admin"],
        vec!["test-retention-writer,other"],
    ] {
        assert_eq!(
            call(&router, "POST", "/v1/retention/open", &auth, body.clone())
                .await
                .0,
            StatusCode::UNAUTHORIZED
        );
    }
    assert_eq!(
        post(&router, "open", READ, &open_event).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        post(&router, "recover", WRITE, &recover).await.0,
        StatusCode::FORBIDDEN
    );
    for route in [
        "kv",
        "tx",
        "scan",
        "blobs",
        "index",
        "search",
        "signals",
        "logs",
        "backup",
        "replication",
        "admin",
        "release",
    ] {
        for path in [format!("/v2/{route}"), format!("/v1/retention/{route}")] {
            assert_eq!(
                call(&router, "POST", &path, &[WRITE], body.clone()).await.0,
                StatusCode::NOT_FOUND
            );
        }
    }
    for method in ["GET", "PUT", "DELETE", "PATCH", "OPTIONS"] {
        assert_eq!(
            call(
                &router,
                method,
                "/v1/retention/open",
                &[WRITE],
                body.clone()
            )
            .await
            .0,
            StatusCode::METHOD_NOT_ALLOWED
        );
    }
    let invalid = [
        br#"[]"#.to_vec(),
        [br#"{"sequence":0,"#.as_slice(), &body[1..]].concat(),
        [br#"{"ack":"Flush","#.as_slice(), &body[1..]].concat(),
    ];
    for body in invalid {
        assert_eq!(
            call(&router, "POST", "/v1/retention/open", &[WRITE], body)
                .await
                .0,
            StatusCode::BAD_REQUEST
        );
    }
    let mut malformed = open_event.clone();
    malformed.as_object_mut().unwrap().remove("reservation");
    assert_eq!(
        post(&router, "open", WRITE, &malformed).await.0,
        StatusCode::BAD_REQUEST
    );
    malformed["reservation"] = Value::Null;
    malformed["previous"] = json!([]);
    assert_eq!(
        post(&router, "open", WRITE, &malformed).await.0,
        StatusCode::BAD_REQUEST
    );
    malformed["previous"] = Value::Null;
    malformed["scope"] = json!("AP8");
    assert_eq!(
        post(&router, "open", WRITE, &malformed).await.0,
        StatusCode::BAD_REQUEST
    );
    malformed["scope"] = json!(STANDARD.encode([0, 255, 0]));
    assert_eq!(
        post(&router, "open", WRITE, &malformed).await.0,
        StatusCode::FORBIDDEN
    );
    let first = ok(&router, "open", WRITE, &open_event).await;
    let mut second = open_event.clone();
    second["leg"] = json!(STANDARD.encode(b"leg\xff"));
    assert_eq!(
        post(&router, "open", "test-writer-alias", &second).await.0,
        StatusCode::CONFLICT
    );
    second["attempt"] = json!(STANDARD.encode(b"attempt2"));
    ok(&router, "open", "test-writer-second", &second).await;
    let mut other = open_event;
    other["scope"] = json!(STANDARD.encode([0, 255, 0]));
    ok(&router, "open", "test-writer-other", &other).await;
    for (field, input, token) in [
        ("leg", second, "test-reader-second"),
        ("scope", other, "test-reader-other"),
    ] {
        let mut lookup = recover.clone();
        lookup[field] = input[field].clone();
        assert_eq!(
            post(&router, "recover", READ, &lookup).await.0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            ok(&router, "recover", token, &lookup).await["state"],
            "partial"
        );
    }
    assert_eq!(
        ok(&router, "recover", READ, &recover).await["receipt"],
        first
    );
    drop((router, control));

    let mut duplicate = bindings();
    duplicate[1].bearer = duplicate[0].bearer.clone();
    assert!(open(
        &tmp.path().join("duplicate"),
        ID,
        OpenMode::Initialize,
        duplicate,
        Arc::new(Verifier)
    )
    .is_err());
    assert!(!tmp.path().join("duplicate").exists());
}

#[tokio::test]
async fn chunk_boundaries_and_paging() {
    let tmp = tempfile::tempdir().unwrap();
    let (router, control) = receiver(&tmp, OpenMode::Initialize);
    const MIB: usize = 1024 * 1024;
    let mut expected = Vec::new();
    let mut previous = Value::Null;
    for (sequence, length) in [0, 8 * MIB, 8 * MIB + 1, 16 * MIB, 16 * MIB + 1, 32 * MIB]
        .into_iter()
        .enumerate()
    {
        let mut payload = vec![0; length];
        if let Some(last) = payload.last_mut() {
            *last = 255;
        }
        let route = if sequence == 0 { "open" } else { "append" };
        let event = event(sequence as u64, previous, &payload);
        let receipt = ok(&router, route, WRITE, &event).await;
        assert_eq!(receipt["sha256"], super::protocol::digest(&payload));
        expected.push(receipt.clone());
        previous = receipt;
    }
    let too_large = event(6, previous.clone(), &vec![0; 32 * MIB + 1]);
    assert_eq!(
        post(&router, "append", WRITE, &too_large).await.0,
        StatusCode::PAYLOAD_TOO_LARGE
    );
    let oversized_body = vec![b' '; 48 * MIB + 1];
    assert_eq!(
        call(
            &router,
            "POST",
            "/v1/retention/append",
            &[WRITE],
            oversized_body
        )
        .await
        .0,
        StatusCode::PAYLOAD_TOO_LARGE
    );
    let floor = control.position().unwrap();
    drop((router, control));
    let (router, _) = receiver(
        &tmp,
        OpenMode::Reopen {
            continuity: Some(floor),
        },
    );
    for (sequence, receipt) in expected.iter().enumerate() {
        let tip = if sequence == 0 {
            Value::Null
        } else {
            previous.clone()
        };
        let recovered = ok(&router, "recover", READ, &lookup(sequence as u64, tip)).await;
        let payload = STANDARD
            .decode(recovered["payload"].as_str().unwrap())
            .unwrap();
        assert_eq!(recovered["receipt"], *receipt);
        assert_eq!(payload.len() as u64, receipt["length"].as_u64().unwrap());
        if let Some((&last, prefix)) = payload.split_last() {
            assert_eq!(last, 255);
            assert!(prefix.iter().all(|&byte| byte == 0));
        }
    }
}

#[tokio::test]
async fn release_and_continuity() {
    let tmp = tempfile::tempdir().unwrap();
    let (router, control) = receiver(&tmp, OpenMode::Initialize);
    let input = event(0, Value::Null, b"original");
    let first = ok(&router, "open", WRITE, &input).await;
    let scope = stream().scope;
    for id in [
        "unknown",
        "future",
        "outstanding",
        "wrong-scope",
        "undated",
        "wrong-edition",
    ] {
        assert_eq!(control.release(&scope, id), Err(super::Error::Forbidden));
    }
    assert_eq!(
        ok(&router, "recover", READ, &lookup(0, Value::Null)).await["receipt"],
        first
    );
    control.release(&scope, "due").unwrap();
    assert_eq!(
        post(&router, "open", WRITE, &input).await.0,
        StatusCode::GONE
    );
    assert_eq!(
        post(&router, "recover", READ, &lookup(0, Value::Null))
            .await
            .0,
        StatusCode::GONE
    );
    let floor = control.position().unwrap();
    drop((router, control));
    let path = tmp.path().join("private");
    assert!(open(
        &path,
        ID,
        OpenMode::Reopen { continuity: None },
        bindings(),
        Arc::new(Verifier)
    )
    .is_err());
    for version in [
        super::Version {
            seq: floor.seq + 1,
            ..floor
        },
        super::Version {
            epoch: floor.epoch ^ 1,
            ..floor
        },
    ] {
        assert!(open(
            &path,
            ID,
            OpenMode::Reopen {
                continuity: Some(version)
            },
            bindings(),
            Arc::new(Verifier)
        )
        .is_err());
    }
    assert!(open(
        &path,
        [19; 32],
        OpenMode::Reopen {
            continuity: Some(floor)
        },
        bindings(),
        Arc::new(Verifier)
    )
    .is_err());
    let missing = tmp.path().join("missing");
    assert!(open(
        &missing,
        ID,
        OpenMode::Reopen {
            continuity: Some(floor)
        },
        bindings(),
        Arc::new(Verifier)
    )
    .is_err());
    assert!(!missing.exists());
    let (router, control) = receiver(
        &tmp,
        OpenMode::Reopen {
            continuity: Some(floor),
        },
    );
    assert_eq!(
        post(&router, "recover", READ, &lookup(0, Value::Null))
            .await
            .0,
        StatusCode::GONE
    );
    let store = control.store.lock().unwrap();
    let prefix = stream_key(b'H', &stream());
    assert_eq!(
        store.inspect(&event_key(&prefix, 0, 2)).unwrap().value,
        b"original"
    );
    assert!(store.inspect(&event_key(&prefix, 0, 1)).is_some());
}

#[tokio::test]
async fn damaged_mapping_progress_and_extra_rows_refuse() {
    let prefix = stream_key(b'H', &stream());
    for (key, value) in [
        (stream_key(b'F', &stream()), None),
        (
            key(b'R', &[&stream().scope, b"attempt"]),
            Some(b"bad mapping".to_vec()),
        ),
        (event_key(&prefix, 0, 2), Some(b"other original".to_vec())),
        (event_key(&prefix, 1, 0), None),
        (event_key(&prefix, 2, 1), Some(vec![1])),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let (router, control) = receiver(&tmp, OpenMode::Initialize);
        let start = event(0, Value::Null, b"original");
        let first = ok(&router, "open", WRITE, &start).await;
        ok(&router, "append", WRITE, &event(1, first, b"second")).await;
        drop(router);
        control.store.lock().unwrap().damage(key, value);
        let floor = control.position().unwrap();
        drop(control);
        let (router, _) = receiver(
            &tmp,
            OpenMode::Reopen {
                continuity: Some(floor),
            },
        );
        assert_eq!(
            post(&router, "recover", READ, &lookup(0, Value::Null))
                .await
                .0,
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(
            post(&router, "open", WRITE, &start).await.0,
            StatusCode::SERVICE_UNAVAILABLE
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn release_serializes_with_operations() {
    struct PausedVerifier {
        entered: std::sync::mpsc::Sender<()>,
        proceed: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
    }

    impl ReleaseVerifier for PausedVerifier {
        fn verify(&self, scope: &[u8], id: &str) -> Option<VerifiedRelease> {
            self.entered.send(()).unwrap();
            self.proceed.lock().unwrap().recv().unwrap();
            Verifier.verify(scope, id)
        }
    }

    let (entered, wait_for_release) = std::sync::mpsc::channel();
    let (proceed, release_gate) = std::sync::mpsc::channel();
    let tmp = tempfile::tempdir().unwrap();
    let (router, control) = open(
        &tmp.path().join("private"),
        ID,
        OpenMode::Initialize,
        bindings(),
        Arc::new(PausedVerifier {
            entered,
            proceed: std::sync::Mutex::new(release_gate),
        }),
    )
    .unwrap();
    let input = event(0, Value::Null, b"original");
    let before = ok(&router, "open", WRITE, &input).await;
    assert_eq!(
        ok(&router, "recover", READ, &lookup(0, Value::Null)).await["receipt"],
        before
    );

    let scope = stream().scope;
    let release = tokio::task::spawn_blocking(move || {
        control.release(&scope, "due").unwrap();
        control
    });
    tokio::task::spawn_blocking(move || wait_for_release.recv().unwrap())
        .await
        .unwrap();
    let start = lookup(0, Value::Null);
    let (read, retry, ()) = tokio::join!(
        post(&router, "recover", READ, &start),
        post(&router, "open", WRITE, &input),
        async {
            proceed.send(()).unwrap();
        },
    );
    assert_eq!(read.0, StatusCode::GONE);
    assert_eq!(retry.0, StatusCode::GONE);
    let control = release.await.unwrap();

    drop(router);
    control
        .store
        .lock()
        .unwrap()
        .damage(key(b'X', &[&stream().scope]), None);
    let continuity = Some(control.position().unwrap());
    drop(control);
    assert!(open(
        &tmp.path().join("private"),
        ID,
        OpenMode::Reopen { continuity },
        bindings(),
        Arc::new(Verifier),
    )
    .is_err());
}
