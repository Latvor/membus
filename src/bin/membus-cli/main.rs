//! Stateless command boundary for the v2 HTTP API.
mod graph;
mod projection;
mod reads;
mod transport;
mod writes;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use membus::types::HealthStatus;
use projection::Projection;
use serde::de::DeserializeOwned;
use serde_json::{json, Value};
use std::{
    env,
    io::{self, Read, Write},
    process::ExitCode,
};
use transport::{Client, Failure, Result};

const HELP: &str = r#"membus-cli [--origin http://HOST[:PORT] | --pipe \\.\pipe\NAME | --uds PATH] COMMAND
Set MEMBUS_A2S_SOCKET to default to a local zero-TCP pipe/UDS gateway when no
transport flag is given. Set MEMBUS_TOKEN to supply a bearer token. Use a
trusted origin (plaintext HTTP or local pipe/UDS).
Supply one JSON document on stdin except for health. Examples:

  health
  get              {"point":{"namespace":"demo","key":"a/b","version":7}}
  get              {"prefix":{"namespace":"demo","prefix_utf8":"a/","pin":true}}
  get              {"range":{"namespace":"demo","start_key_b64":"AA==","end_key_b64":"/w=="}}
  get-batch        [{"point":{"namespace":"demo","key":"a/b"}},{"prefix":{"namespace":"demo","prefix_utf8":""}}]
  neighbors        {"namespace":"demo","index_id":"links","node_id_utf8":"A"}
  batch-neighbors  {"namespace":"demo","index_id":"links","frontier":[{"utf8":"A"},{"b64":"/w=="}]}
  put NS KEY       {"value_b64":"AA==","expected":"Absent","ack":"Flush"}
  publish          {"guards":[],"mutations":[{"mutation":{"namespace":"demo","key":[97],"op":{"Put":{"value":[0]}}}}]}

Point version is an optional current-version guard. Reads default to records-base64/1.
  get       [--decode-keys] [--decode-json] [--select PATH]
  get-batch [--decode-keys] [--decode-json] [--select PATH]
--decode-keys (alias --utf8-keys) adds key_utf8 beside each base64 key on
point hits and scan records. Non-UTF-8 keys get null. Cursors stay base64.
--decode-json decodes each value in result.value or result.records[].value
as UTF-8 JSON (records-json/1). --select implies --decode-json
and selects a dotted path (items.0.name) or JSON Pointer (/items/0/name).
Invalid UTF-8, invalid JSON or a missing path fails that read, including a
whole scan page. A selected null succeeds. Other batch reads still run.
Scans accept _utf8 or _b64 bounds. Each returns one page. Copy next_cursor to
after_key_b64. To retain a snapshot use pin:true (optional retain_ms), then copy
both snapshot_seq and snapshot_pin on continuation. A terminal page releases it.
Unpinned pages are independent. Scans and batch-neighbors default to limit 256,
max_bytes 1048576. Graph queries take direction Out, In or Both and optional
rel_filter_utf8 or rel_filter_b64. Neighbors defaults to Out, takes node_id_utf8
or node_id_b64 and resumes via after_cursor_b64 from next_cursor_b64. Batch
defaults to Both, takes optional min_position and retain_ms, and resumes with
the opaque next_cursor as after_cursor on the same frontier and query.
Writes take prepared v2 KV or Put-only transaction bodies. Optional write
environment variables are MEMBUS_ROLE_EPOCH, MEMBUS_IDEMPOTENCY_KEY and
MEMBUS_INCLUDE_RECEIPT (true or false). Never automatically replay a write.
Stdout is one JSON result. Batch results have zero-based positions in input order,
including duplicates, with no shared snapshot implied. A typed point miss is
a successful miss. Failures exit nonzero, including any failed batch item.
An indeterminate write may have committed. Reconcile before retrying."#;

fn input<T: DeserializeOwned>(data: &[u8]) -> Result<T> {
    serde_json::from_slice(data).map_err(|_| Failure::input("invalid_request"))
}

fn decode(text: &str) -> Result<Vec<u8>> {
    STANDARD
        .decode(text)
        .map_err(|_| Failure::input("invalid_base64"))
}

fn bytes(utf8: Option<&str>, b64: Option<&str>) -> Result<Vec<u8>> {
    match (utf8, b64) {
        (Some(s), None) => Ok(s.as_bytes().to_vec()),
        (None, Some(s)) => decode(s),
        _ => Err(Failure::input("expected_one_byte_encoding")),
    }
}

fn variable(name: &str) -> Result<Option<String>> {
    match env::var(name) {
        Ok(value) if !value.is_empty() && value.trim() == value => Ok(Some(value)),
        Err(env::VarError::NotPresent) => Ok(None),
        _ => Err(Failure::input("invalid_environment")),
    }
}

async fn run(args: &[String]) -> Result<Value> {
    let token = variable("MEMBUS_TOKEN")?;
    let (mut client, cmd, rest) = match args {
        [flag, target, cmd, rest @ ..] if flag == "--origin" => {
            (Client::new(target, token)?, cmd, rest)
        }
        [flag, target, cmd, rest @ ..] if flag == "--pipe" => {
            (Client::new_pipe(target, token)?, cmd, rest)
        }
        [flag, target, cmd, rest @ ..] if flag == "--uds" => {
            (Client::new_uds(target, token)?, cmd, rest)
        }
        [cmd, rest @ ..] if !cmd.starts_with('-') => {
            let Some(socket) = variable("MEMBUS_A2S_SOCKET")? else {
                return Err(Failure::input("usage"));
            };
            (Client::from_a2s_socket(&socket, token)?, cmd, rest)
        }
        _ => return Err(Failure::input("usage")),
    };
    let projection = match cmd.as_str() {
        "get" | "get-batch" => Projection::parse(rest)?,
        _ if cmd == "put" || rest.is_empty() => Projection::default(),
        _ => return Err(Failure::input("usage")),
    };
    if cmd == "health" {
        let req = transport::ReadRequest::get("/v2/health")?;
        let reply = client.send_idempotent(&req).await?;
        let health: HealthStatus = reply.json()?;
        return Ok(json!({"ok":true,"result":health}));
    }
    if !matches!(
        cmd.as_str(),
        "get" | "get-batch" | "neighbors" | "batch-neighbors" | "put" | "publish"
    ) {
        return Err(Failure::input("usage"));
    }
    let mut data = Vec::new();
    io::stdin()
        .read_to_end(&mut data)
        .map_err(|_| Failure::input("stdin"))?;
    match cmd.as_str() {
        "get" => reads::one(&mut client, input(&data)?, &projection).await,
        "get-batch" => reads::batch(&mut client, input(&data)?, &projection).await,
        "neighbors" => graph::neighbors(&mut client, input(&data)?).await,
        "batch-neighbors" => graph::batch(&mut client, input(&data)?).await,
        _ => writes::forward(&mut client, cmd, rest, data).await,
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let args: Vec<_> = env::args_os()
        .skip(1)
        .map(|s| s.into_string())
        .collect::<std::result::Result<_, _>>()
        .unwrap_or_default();
    if args == ["--help"] || args == ["-h"] {
        println!("{HELP}");
        return ExitCode::SUCCESS;
    }
    let output = run(&args).await.unwrap_or_else(Failure::output);
    let mut out = io::BufWriter::new(io::stdout().lock());
    if serde_json::to_writer(&mut out, &output).is_err()
        || out.write_all(b"\n").and_then(|_| out.flush()).is_err()
    {
        eprintln!("Could not write the result. Check any write outcome before retrying.");
        return ExitCode::FAILURE;
    }
    if output["ok"] == true {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
