//! Black-box tests. A scripted peer captures the actual HTTP/1.1 requests.
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    io::{self, BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    process::{Command, Stdio},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread,
    time::Duration,
};

const TOKEN: &str = "test-bearer-only";
const MAX: u64 = u64::MAX;

fn executable() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_membus-cli"));
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x08000000);
    }
    cmd.env("MEMBUS_TOKEN", TOKEN)
        .env("MEMBUS_ROLE_EPOCH", "67")
        .env("MEMBUS_IDEMPOTENCY_KEY", "request-abc")
        .env("MEMBUS_INCLUDE_RECEIPT", "true");
    cmd
}

struct Capture {
    line: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}
impl Capture {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap()
    }
}

fn receive(input: &mut BufReader<TcpStream>) -> Option<Capture> {
    let mut line = String::new();
    if input.read_line(&mut line).ok()? == 0 {
        return None;
    }
    let mut headers = BTreeMap::new();
    loop {
        let mut field = String::new();
        input.read_line(&mut field).unwrap();
        if field == "\r\n" {
            break;
        }
        let (name, value) = field.split_once(':').unwrap();
        assert!(headers
            .insert(name.to_ascii_lowercase(), value.trim().to_owned())
            .is_none());
    }
    let mut body = vec![
        0;
        headers
            .get("content-length")
            .map_or(0, |v| v.parse().unwrap())
    ];
    input.read_exact(&mut body).unwrap();
    Some(Capture {
        line: line.trim_end().into(),
        headers,
        body,
    })
}

struct Run {
    output: Value,
    requests: Vec<Capture>,
    accepts: usize,
}

fn invoke(args: &[&str], input: Value, responses: Vec<String>, success: bool) -> Run {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let count = responses.len();
    let done = Arc::new(AtomicBool::new(false));
    let finished = done.clone();
    let peer = thread::spawn(move || {
        let mut responses = responses.into_iter();
        let mut requests = Vec::new();
        let mut accepts = 0;
        loop {
            let (stream, _) = match listener.accept() {
                Ok(pair) => pair,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    if finished.load(Ordering::Acquire) {
                        break;
                    }
                    thread::sleep(Duration::from_millis(1));
                    continue;
                }
                Err(e) => panic!("{e}"),
            };
            accepts += 1;
            stream.set_nonblocking(false).unwrap();
            let mut reader = BufReader::new(stream);
            while let Some(request) = receive(&mut reader) {
                requests.push(request);
                let Some(response) = responses.next() else {
                    break;
                };
                if response.is_empty() {
                    break;
                }
                let _ = reader.get_mut().write_all(response.as_bytes());
                if response.contains("Connection: close") {
                    break;
                }
            }
        }
        (accepts, requests)
    });
    let mut child = executable()
        .args(["--origin", &format!("http://{addr}")])
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.to_string().as_bytes())
        .unwrap();
    let result = child.wait_with_output().unwrap();
    done.store(true, Ordering::Release);
    let (accepts, requests) = peer.join().unwrap();
    assert_eq!(requests.len(), count, "{args:?}");
    for req in &requests {
        assert_eq!(req.headers["host"], addr.to_string());
        assert_eq!(req.headers["authorization"], format!("Bearer {TOKEN}"));
    }
    for bytes in [&result.stdout, &result.stderr] {
        let text = String::from_utf8_lossy(bytes);
        assert!(
            !text.contains(TOKEN)
                && !text.contains("private-value")
                && !text.contains("private-lease")
        );
    }
    let output: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(result.status.success(), success, "{output}");
    assert_eq!(output["ok"], success);
    Run {
        output,
        requests,
        accepts,
    }
}

fn wire(status: u16, body: &str, extra: &str) -> String {
    format!("HTTP/1.1 {status} Response\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{extra}\r\n{body}",body.len())
}
fn ok(body: &Value) -> String {
    wire(200, &body.to_string(), "")
}
fn refusal(status: u16, error: &str) -> String {
    wire(
        status,
        &json!({"error":error,"message":format!("{TOKEN} private-value")}).to_string(),
        "",
    )
}
fn point() -> Value {
    json!({"point":{"namespace":"n","key":"a"}})
}
fn record(key: &str) -> Value {
    json!({"key":key,"value":"/wA=","meta":{"version":MAX,"flags":255,"ts_ms":MAX,"crc32":4294967295_u32}})
}
fn hit() -> Value {
    let mut v = record("YQ==");
    v["projection"] = "records-base64/1".into();
    v
}
fn page() -> Value {
    json!({"projection":"records-base64/1","records":[],"next_cursor":null,"truncated":false,"snapshot_seq":71})
}

#[test]
fn help_and_health() {
    let help = executable().arg("--help").output().unwrap();
    assert!(help.status.success());
    let text = String::from_utf8(help.stdout).unwrap();
    for term in [
        "--origin",
        "get-batch",
        "--decode-keys",
        "--utf8-keys",
        "--decode-json",
        "--select",
        "stdin",
        "snapshot_pin",
        "nonzero",
        "after_cursor",
        "publish",
    ] {
        assert!(text.contains(term))
    }
    let health = json!({"epoch":7,"latest_seq":MAX,"log_horizon_seq":1,"in_flight_ops":0,"in_flight_bytes":0,
        "active_connections":2,"active_subscriptions":0});
    let run = invoke(&["health"], Value::Null, vec![ok(&health)], true);
    assert_eq!(run.requests[0].line, "GET /v2/health HTTP/1.1");
    assert_eq!(run.output["result"]["latest_seq"], MAX);
    invoke(
        &["health"],
        Value::Null,
        vec![ok(&json!({"epoch":"7"}))],
        false,
    );
}

#[test]
fn guarded_point_literal_path_and_projection() {
    let key = "a/%+ ?#\u{e9}";
    let query = json!({"point":{"namespace":"n/s","key":key,"version":MAX}});
    let mut reply = hit();
    reply["key"] = "YS8lKyA/I8Op".into();
    reply["value"] = "".into();
    let run = invoke(&["get"], query.clone(), vec![ok(&reply)], true);
    assert_eq!(run.requests[0].line,format!("GET /v2/kv/n%2Fs/a%2F%25%2B%20%3F%23%C3%A9?projection=records-base64%2F1&version={MAX} HTTP/1.1"));
    assert_eq!(run.output["result"], reply);
    for (field, value) in [
        ("projection", "unsupported"),
        ("key", "YQ=="),
        ("value", "?"),
    ] {
        let mut bad = reply.clone();
        bad[field] = value.into();
        invoke(&["get"], query.clone(), vec![ok(&bad)], false);
    }
    reply["meta"]["version"] = 1.into();
    invoke(&["get"], query, vec![ok(&reply)], false);
}

#[test]
fn mixed_order_multiplicity_miss_and_conflict() {
    let prefix = json!({"prefix":{"namespace":"n","prefix_utf8":"a"}});
    let range = json!({"range":{"namespace":"n","start_key_b64":"AA==","end_key_b64":""}});
    let mut open = page();
    open["records"] = json!([record("/w==")]);
    let queries = json!([point(), prefix, point(), point(), range, point()]);
    let run = invoke(
        &["get-batch"],
        queries,
        vec![
            ok(&hit()),
            ok(&page()),
            refusal(404, "not_found"),
            refusal(409, "conflict"),
            ok(&open),
            ok(&hit()),
        ],
        false,
    );
    assert_eq!(run.accepts, 1);
    let rows = run.output["results"].as_array().unwrap();
    assert_eq!(rows.len(), 6);
    for (i, kind) in ["point", "prefix", "point", "point", "range", "point"]
        .iter()
        .enumerate()
    {
        assert_eq!(rows[i]["position"], i);
        assert_eq!(rows[i]["kind"], *kind);
        if *kind == "point" {
            assert_eq!(
                run.requests[i].line,
                "GET /v2/kv/n/a?projection=records-base64%2F1 HTTP/1.1"
            )
        }
    }
    assert_eq!(
        run.requests[1].json(),
        json!({"namespace":"n","prefix_utf8":"a","projection":"records-base64/1"})
    );
    assert_eq!(
        run.requests[4].json(),
        json!({"namespace":"n","start_key_b64":"AA==","end_key_b64":"","projection":"records-base64/1"})
    );
    assert_eq!(rows[0]["result"], hit());
    assert_eq!(rows[1]["result"], page());
    assert_eq!(rows[2]["miss"], true);
    assert_eq!(rows[3]["failure"]["error"], "conflict");
    assert_eq!(rows[4]["result"], open);
    assert_eq!(rows[5]["result"], hit());
    let run = invoke(
        &["get-batch"],
        json!([point(),{"put":{"namespace":"n"}}]),
        vec![],
        false,
    );
    assert_eq!(run.accepts, 0);
}

fn with_value(mut row: Value, bytes: &[u8]) -> Value {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    row["value"] = STANDARD.encode(bytes).into();
    row
}

#[test]
fn key_aliases_are_local_and_preserve_binary_values() {
    let mut reply = hit();
    reply["key_utf8"] = "untrusted".into();
    let plain = invoke(&["get"], point(), vec![ok(&reply)], true);
    assert_eq!(plain.output["result"], hit());

    let mut expected = hit();
    expected["key_utf8"] = "a".into();
    for flag in ["--decode-keys", "--utf8-keys"] {
        let run = invoke(&["get", flag], point(), vec![ok(&reply)], true);
        assert_eq!(run.requests[0].line, plain.requests[0].line);
        assert_eq!(run.output["result"], expected);
    }
}

#[test]
fn decoded_keys_are_lossless_across_mixed_pages_and_misses() {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    let text = "a/雪\0\n";
    let key = STANDARD.encode(text);
    let mut scan = page();
    scan["records"] = json!([record(&key), record("/w==")]);
    scan["next_cursor"] = "/w==".into();
    scan["truncated"] = true.into();
    scan["snapshot_pin"] = MAX.into();
    let mut end = page();
    end["records"] = json!([record(&key)]);
    let run = invoke(
        &["get-batch", "--utf8-keys"],
        json!([
            {"prefix":{"namespace":"n","prefix_utf8":"","pin":true}},
            point(),
            {"range":{"namespace":"n","start_key_utf8":"a","end_key_utf8":"b"}}
        ]),
        vec![ok(&scan), refusal(404, "not_found"), ok(&end)],
        true,
    );
    assert_eq!(run.accepts, 1);
    let rows = &run.output["results"];
    scan["records"][0]["key_utf8"] = text.into();
    scan["records"][1]["key_utf8"] = Value::Null;
    end["records"][0]["key_utf8"] = text.into();
    assert_eq!(rows[0]["result"], scan);
    assert_eq!(rows[1]["miss"], true);
    assert!(rows[1].get("result").is_none());
    assert_eq!(rows[2]["result"], end);
}

#[test]
fn json_point_is_local_and_preserves_metadata() {
    let data = json!({"list":[{"name":"café"}],"value":MAX});
    let reply = with_value(hit(), &serde_json::to_vec(&data).unwrap());
    let raw = invoke(&["get"], point(), vec![ok(&reply)], true);
    assert_eq!(raw.output["result"], reply);
    for (args, expected) in [
        (&["get", "--decode-json"][..], data),
        (&["get", "--select", "list.0.name"], json!("café")),
        (&["get", "--select", "/value", "--decode-json"], json!(MAX)),
    ] {
        let run = invoke(args, point(), vec![ok(&reply)], true);
        assert_eq!(run.requests[0].line, raw.requests[0].line);
        assert_eq!(
            run.output["result"],
            json!({
                "projection":"records-json/1","key":"YQ==","meta":reply["meta"],"value":expected
            })
        );
    }
}

#[test]
fn json_batch_keeps_misses_errors_duplicates_and_connection() {
    let valid = with_value(hit(), br#"{"result":null,"unused":"private-value"}"#);
    let args = ["get-batch", "--decode-json", "--select", "/result"];
    let run = invoke(
        &args,
        Value::Array(vec![point(); 7]),
        vec![
            ok(&valid),
            refusal(404, "not_found"),
            ok(&hit()),
            ok(&with_value(hit(), b"private-value")),
            ok(&with_value(hit(), br#"{"other":"private-value"}"#)),
            refusal(409, "conflict"),
            ok(&valid),
        ],
        false,
    );
    assert_eq!(run.accepts, 1);
    let rows = run.output["results"].as_array().unwrap();
    assert_eq!(rows.len(), 7);
    for (i, row) in rows.iter().enumerate() {
        assert_eq!(row["position"], i);
        assert_eq!(row["kind"], "point");
    }
    assert_eq!(rows[0]["ok"], true);
    assert_eq!(rows[0]["result"].get("value"), Some(&Value::Null));
    assert_eq!(rows[1]["ok"], true);
    assert_eq!(rows[1]["miss"], true);
    for (row, reason) in rows[2..5]
        .iter()
        .zip(["invalid_utf8", "invalid_json", "missing_select"])
    {
        assert_eq!(row["ok"], false);
        assert_eq!(row["failure"]["kind"], "projection");
        assert_eq!(row["failure"]["error"], reason);
        assert!(row.get("result").is_none());
    }
    assert_eq!(rows[5]["failure"]["error"], "conflict");
    assert_eq!(rows[6]["result"], rows[0]["result"]);

    let run = invoke(
        &["get-batch", "--decode-json"],
        json!([point(), point()]),
        vec![refusal(404, "not_found"), ok(&with_value(hit(), b"false"))],
        true,
    );
    assert_eq!(run.output["results"][0]["miss"], true);
    assert_eq!(run.output["results"][1]["result"]["value"], false);
}

#[test]
fn json_scans_keep_cursor_and_fail_the_whole_page_on_missing_path() {
    let prefix = json!({"prefix":{"namespace":"n","prefix_utf8":"","pin":true}});
    let range = json!({"range":{"namespace":"n","start_key_b64":"","end_key_b64":""}});
    let mut first = page();
    first["records"] = json!([
        with_value(record("YQ=="), br#"{"n":1}"#),
        with_value(record("/w=="), br#"{"n":2}"#)
    ]);
    first["next_cursor"] = "/w==".into();
    first["snapshot_pin"] = MAX.into();
    first["truncated"] = true.into();
    let mut end = page();
    end["records"] = first["records"].clone();
    let run = invoke(
        &["get-batch", "--select", "n"],
        json!([prefix, range, range]),
        vec![ok(&first), ok(&end), ok(&page())],
        true,
    );
    let rows = &run.output["results"];
    for i in [0, 1] {
        assert_eq!(run.requests[i].json()["projection"], "records-base64/1");
        let result = &rows[i]["result"];
        assert_eq!(result["projection"], "records-json/1");
        assert_eq!(result["records"][0]["value"], 1);
        assert_eq!(result["records"][1]["value"], 2);
        assert_eq!(result["records"][1]["key"], "/w==");
        assert_eq!(result["snapshot_seq"], 71);
    }
    assert_eq!(rows[0]["result"]["next_cursor"], "/w==");
    assert_eq!(rows[0]["result"]["snapshot_pin"], MAX);
    assert_eq!(rows[0]["result"]["truncated"], true);
    assert_eq!(rows[2]["result"]["records"], json!([]));

    let keys = invoke(
        &["get", "--select", "n", "--decode-keys"],
        range.clone(),
        vec![ok(&end)],
        true,
    );
    let mut expected = rows[1]["result"].clone();
    expected["records"][0]["key_utf8"] = "a".into();
    expected["records"][1]["key_utf8"] = Value::Null;
    assert_eq!(keys.output["result"], expected);

    end["records"][1] = with_value(record("/w=="), b"{}");
    let bad = invoke(&["get", "--select", "n"], range, vec![ok(&end)], false);
    assert_eq!(bad.output["failure"]["error"], "missing_select");
    assert!(bad.output.get("result").is_none());
}

#[test]
fn json_options_are_read_only_and_cannot_hide_protocol_errors() {
    for args in [
        &["get", "--select"][..],
        &["get-batch", "--select", "a..b"],
        &["get", "--decode-json", "--unknown"],
        &["get", "--decode-keys", "--utf8-keys"],
        &["neighbors", "--utf8-keys"],
        &["publish", "--decode-keys"],
        &["health", "--decode-json"],
        &["neighbors", "--select", "field"],
        &["publish", "--decode-json"],
    ] {
        let run = invoke(args, point(), vec![], false);
        assert_eq!(run.output["failure"]["kind"], "input");
        assert_eq!(run.accepts, 0);
    }
    for (field, value) in [
        ("projection", "records-json/1"),
        ("key", "Yg=="),
        ("value", "!"),
    ] {
        let mut bad = hit();
        bad[field] = value.into();
        for flag in ["--decode-json", "--decode-keys"] {
            let run = invoke(&["get", flag], point(), vec![ok(&bad)], false);
            assert_eq!(run.output["failure"]["kind"], "protocol");
        }
    }
}

#[test]
fn framing_close_and_status_errors() {
    let body = hit().to_string();
    let short = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len() + 1
    );
    let chunked = format!(
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{body}\r\n0\r\n\r\n",
        body.len()
    );
    let run = invoke(
        &["get-batch"],
        json!([point(), point(), point()]),
        vec![
            wire(200, &body, "Connection: close\r\n"),
            chunked,
            ok(&hit()),
        ],
        true,
    );
    assert_eq!(run.accepts, 2);
    let both=format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{:x}\r\n{body}\r\n0\r\n\r\n",body.len(),body.len());
    for response in [
        short,
        both,
        wire(206, &body, ""),
        wire(200, "not JSON", ""),
        wire(404, "{}", ""),
        wire(307, &body, "Location: http://127.0.0.1:1/\r\n"),
        ok(&json!({"value":"YQ=="})),
    ] {
        invoke(&["get"], point(), vec![response], false);
    }
    for (status, error, count) in [
        (401, "unauthorized", 1),
        (409, "conflict", 1),
        (502, "primary_upstream_error", 3),
        (503, "busy", 3),
    ] {
        let run = invoke(
            &["get"],
            point(),
            vec![refusal(status, error); count],
            false,
        );
        assert_eq!(run.output["failure"]["status"], status);
        assert_eq!(run.output["failure"]["error"], error);
    }
    // Idempotent reads recover transparently from 1-2 transient 502/503 responses.
    let recovered_get = invoke(
        &["get"],
        point(),
        vec![
            refusal(502, "primary_upstream_error"),
            refusal(503, "busy"),
            ok(&hit()),
        ],
        true,
    );
    assert_eq!(recovered_get.output["result"], hit());
    let recovered_batch = invoke(
        &["get-batch"],
        json!([point(), point()]),
        vec![
            refusal(502, "primary_upstream_error"),
            ok(&hit()),
            refusal(503, "busy"),
            ok(&hit()),
        ],
        true,
    );
    assert_eq!(recovered_batch.output["results"][0]["result"], hit());
    assert_eq!(recovered_batch.output["results"][1]["result"], hit());
    let run = invoke(&["get"], point(), vec![refusal(404, "not_found")], true);
    assert_eq!(run.output["miss"], true);
}

#[test]
fn pinned_scans_require_the_original_cut() {
    for (kind, mut bounds) in [
        ("prefix", json!({"prefix_b64":"/w=="})),
        (
            "range",
            json!({"start_key_b64":"/wA=","end_key_b64":"//8="}),
        ),
    ] {
        bounds["namespace"] = "n".into();
        bounds["limit"] = 2.into();
        bounds["max_bytes"] = 128.into();
        let mut first = bounds.clone();
        first["pin"] = true.into();
        first["retain_ms"] = 4567.into();
        let mut next = bounds;
        next["after_key_b64"] = "/wE=".into();
        next["snapshot_seq"] = 71.into();
        next["snapshot_pin"] = MAX.into();
        let mut more = page();
        more["records"] = json!([record("/wA="), record("/wE=")]);
        more["next_cursor"] = "/wE=".into();
        more["truncated"] = true.into();
        more["snapshot_pin"] = MAX.into();
        let mut middle = more.clone();
        middle["records"] = json!([record("/wI=")]);
        middle["next_cursor"] = "/wI=".into();
        let mut last = next.clone();
        last["after_key_b64"] = "/wI=".into();
        let responses = [more, middle.clone(), page()];
        for (mut q, response) in [first, next.clone(), last.clone()]
            .into_iter()
            .zip(responses)
        {
            let run = invoke(&["get"], json!({(kind):q}), vec![ok(&response)], true);
            q["projection"] = "records-base64/1".into();
            assert_eq!(
                run.requests[0].line,
                format!("POST /v2/scan/{kind} HTTP/1.1")
            );
            assert_eq!(run.requests[0].json(), q);
            assert_eq!(run.output["result"], response);
        }
        for (field, val) in [
            ("snapshot_seq", json!(72)),
            ("snapshot_pin", json!(42)),
            ("snapshot_pin", Value::Null),
            ("next_cursor", Value::Null),
            ("truncated", json!(false)),
        ] {
            let mut bad = middle.clone();
            bad[field] = val;
            invoke(&["get"], json!({(kind):next}), vec![ok(&bad)], false);
        }
        for response in [refusal(410, "cut_expired"), String::new()] {
            invoke(&["get"], json!({(kind):last}), vec![response], false);
        }
    }
}

#[test]
fn single_adjacency_direction_and_binary_cursor() {
    for direction in ["Out", "In", "Both"] {
        let mut q = json!({"namespace":"n","index_id":"idx","node_id_b64":"/w==","rel_filter_utf8":"r",
            "limit":1,"max_bytes":256,"after_cursor_b64":"RgE="});
        if direction != "Out" {
            q["direction"] = direction.into()
        }
        let mut edge =
            json!({"src_id":[255],"dst_id":[0],"rel_label":[114],"meta":[255,0],"direction":"Out"});
        if direction == "In" {
            edge["direction"] = "In".into();
            edge["src_id"] = json!([0]);
            edge["dst_id"] = json!([255]);
        }
        let mut response = json!({"edges":[edge],"next_cursor":[82,255],"next_cursor_b64":"Uv8=","truncated":true,
            "snapshot_seq":MAX,"direction":direction,"completed_directions":[],"incomplete_directions":[direction]});
        if direction == "Both" {
            response["completed_directions"] = json!(["Out"]);
            response["incomplete_directions"] = json!(["In"])
        }
        if direction == "Out" {
            response["next_cursor"] = json!([70, 255]);
            response["next_cursor_b64"] = "Rv8=".into()
        }
        let run = invoke(&["neighbors"], q.clone(), vec![ok(&response)], true);
        q["direction"] = direction.into();
        assert_eq!(
            run.requests[0].line,
            "POST /v2/index/graph/neighbors HTTP/1.1"
        );
        assert_eq!(run.requests[0].json(), q);
        assert_eq!(run.output["result"], response);
        response["next_cursor_b64"] = "AA==".into();
        invoke(&["neighbors"], q, vec![ok(&response)], false);
    }
    let q = json!({"namespace":"n","index_id":"idx","node_id_utf8":"x"});
    let terminal = json!({"edges":[],"next_cursor":null,"next_cursor_b64":null,"truncated":false,"snapshot_seq":1,
        "direction":"Out","completed_directions":["Out"],"incomplete_directions":[]});
    invoke(&["neighbors"], q.clone(), vec![ok(&terminal)], true);
    invoke(&["neighbors"], q, vec![refusal(403, "unauthorized")], false);
}

#[test]
fn one_frontier_shared_edge_denial_and_continuation() {
    let mut q = json!({"namespace":"n","index_id":"g","frontier":[{"utf8":"a"},{"b64":"/w=="},{"utf8":"a"},{"utf8":"z"}],
        "rel_filter_b64":"cg==","min_position":{"generation":2,"index":12},"retain_ms":500,"limit":3,"max_bytes":32});
    let mut response = json!({"read_cut":{"group":0,"generation":2,"term":3,"index":42,"pin":MAX},
        "frontier":[[97],[255]],"denied_frontier":[[122]],"duplicate_frontier":1,
        "edges":[{"src_id":[97],"dst_id":[255],"owner_key":[111],"rel_label":[114],"meta":[0,255],"out_indexed":true,"in_indexed":true}],
        "views":[{"frontier_id":[97],"direction":"Out","neighbor_id":[255],"edge":0},
                 {"frontier_id":[255],"direction":"In","neighbor_id":[97],"edge":0}],
        "redacted_views":1,"next_cursor":"opaque_1","truncated":true,"posting_bytes":12,"limit":3,"max_bytes":32});
    let run = invoke(&["batch-neighbors"], q.clone(), vec![ok(&response)], true);
    q["direction"] = "Both".into();
    assert_eq!(
        run.requests[0].line,
        "POST /v2/index/graph/batch-neighbors HTTP/1.1"
    );
    assert_eq!(run.requests[0].json(), q);
    assert_eq!(run.output["result"], response);
    q["after_cursor"] = "opaque_1".into();
    response["next_cursor"] = Value::Null;
    response["truncated"] = false.into();
    let resumed = invoke(&["batch-neighbors"], q.clone(), vec![ok(&response)], true);
    assert_eq!(resumed.requests[0].json(), q);
    assert_eq!(resumed.output["result"], response);
    for pointer in ["/views/1/edge", "/edges/0/meta/0", "/frontier/0/0"] {
        let mut bad = response.clone();
        *bad.pointer_mut(pointer).unwrap() = 256.into();
        invoke(&["batch-neighbors"], q.clone(), vec![ok(&bad)], false);
    }
    let run = invoke(
        &["batch-neighbors"],
        q,
        vec![refusal(410, "cut_expired")],
        false,
    );
    assert_eq!(run.output["failure"]["error"], "cut_expired");
}

fn commit() -> Value {
    json!({"epoch":7,"seq":MAX,"versions":[MAX],"search_sync":"synced","idempotent_replay":false})
}

#[test]
fn forwards_original_write_and_protections() {
    let lease = json!({"namespace":"n","resource":"resource","holder":"worker","generation":4,"token":"private-lease"});
    let mut acknowledgement = commit();
    for input in [
        json!({"value_utf8":"","expected":"Absent","ack":"Flush","lease_guard":lease}),
        json!({"value_b64":"/wA=","expected":{"Version":MAX}}),
    ] {
        let run = invoke(
            &["put", "n", "a/b"],
            input.clone(),
            vec![ok(&acknowledgement)],
            true,
        );
        assert_eq!(run.requests[0].line, "PUT /v2/kv/n/a%2Fb HTTP/1.1");
        assert_eq!(run.requests[0].body, input.to_string().as_bytes());
        assert_eq!(run.output["result"], acknowledgement);
    }
    let tx = json!({"ack":"Flush","guards":[{"namespace":"n","key":[1],"expected":{"Version":9}},
        {"namespace":"n","key":[2],"expected":"Absent"}],"lease_guards":[lease],
        "ordered_index_guards":[{"namespace":"n","index_id":"i","expected_version":1}],
        "mutations":[{"mutation":{"namespace":"n","key":[1],"op":{"Put":{"value":[255,0]}}},
        "indexes":{"ordered":[{"index_id":"i","sort_key":[1],"summary":[]}],
        "edges":[{"index_id":"g","src_id":[1],"rel_label":[2],"dst_id":[3],"meta":[255]}]},
        "search_op":{"Index":{"namespace":"n","doc_id":"doc","kind":"item","title":"","tags":[],"body":"private-value","visibility":"Public"}}},
        {"mutation":{"namespace":"n","key":[2],"op":{"Put":{"value":[]}}}}]});
    acknowledgement["versions"] = json!([MAX - 1, MAX]);
    acknowledgement["idempotent_replay"] = true.into();
    acknowledgement["search_committed_seq"] = MAX.into();
    let wire = wire(
        200,
        &acknowledgement.to_string(),
        "X-Membus-Idempotent-Replay: true\r\nX-Membus-Idempotency-Receipt: AQID\r\n",
    );
    let run = invoke(&["publish"], tx.clone(), vec![wire], true);
    let req = &run.requests[0];
    assert_eq!(req.line, "POST /v2/tx HTTP/1.1");
    assert_eq!(req.body, tx.to_string().as_bytes());
    assert_eq!(req.headers["x-membus-role-epoch"], "67");
    assert_eq!(req.headers["x-membus-idempotency-key"], "request-abc");
    assert_eq!(req.headers["x-membus-include-receipt"], "true");
    assert_eq!(run.output["result"], acknowledgement);
    assert_eq!(
        run.output["headers"]["x-membus-idempotency-receipt"],
        "AQID"
    );
    invoke(&["publish"], tx, vec![ok(&commit())], false);
}

#[test]
fn no_mutation_replay_or_guessed_commit() {
    for (response, outcome) in [
        (String::new(), "indeterminate"),
        (wire(200, "{}", ""), "indeterminate"),
        (refusal(409, "conflict"), "refused"),
        (refusal(503, "busy"), "refused"),
        (refusal(500, "storage"), "indeterminate"),
    ] {
        let run = invoke(
            &["put", "ns", "k"],
            json!({"value_utf8":"private-value","expected":"Absent"}),
            vec![response],
            false,
        );
        assert_eq!(run.accepts, 1);
        assert_eq!(run.output["failure"]["outcome"], outcome);
    }
    let run = invoke(
        &["publish"],
        json!({"mutations":[{"mutation":{"namespace":"n","key":[1],"op":"Remove"}}]}),
        vec![],
        false,
    );
    assert_eq!(run.accepts, 0);
}
