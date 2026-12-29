//! Validate the requested operation, then send the original JSON bytes unchanged.
use crate::{
    bytes, input,
    transport::{body_request, kv_path, Client, Failure, Message, Reply, Result},
    variable,
};
use hyper::{header::HeaderValue, Method};
use membus::types::{
    Ack, ExpectedVersion, IndexMutations, LeaseGuard, OrderedIndexVersionGuard, SearchDocument,
    SearchSyncStatus, VersionGuard, MAX_IDEMPOTENCY_KEY_BYTES,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Put {
    value_utf8: Option<String>,
    value_b64: Option<String>,
    #[serde(rename = "ack", default, deserialize_with = "present")]
    _ack: Option<Ack>,
    #[serde(rename = "expected", default, deserialize_with = "present")]
    _expected: Option<ExpectedVersion>,
    #[serde(rename = "indexes")]
    _indexes: Option<IndexMutations>,
    #[serde(rename = "search_op")]
    _search: Option<Search>,
    #[serde(rename = "lease_guard")]
    _lease: Option<LeaseGuard>,
}

// Missing ack/expected keeps the server default. Explicit null is not that default.
fn present<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> std::result::Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Transaction {
    #[serde(rename = "ack", default, deserialize_with = "present")]
    _ack: Option<Ack>,
    #[serde(rename = "guards", default)]
    _guards: Vec<VersionGuard>,
    #[serde(rename = "lease_guards", default)]
    _leases: Vec<LeaseGuard>,
    #[serde(rename = "ordered_index_guards", default)]
    _ordered: Vec<OrderedIndexVersionGuard>,
    mutations: Vec<Entry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    #[serde(rename = "mutation")]
    _mutation: Mutation,
    #[serde(rename = "indexes")]
    _indexes: Option<IndexMutations>,
    #[serde(rename = "search_op")]
    _search: Option<Search>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Mutation {
    #[serde(rename = "namespace")]
    _namespace: String,
    #[serde(rename = "key")]
    _key: Vec<u8>,
    #[serde(rename = "op")]
    _op: Operation,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
enum Operation {
    Put {
        #[serde(rename = "value")]
        _value: Vec<u8>,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Search {
    #[serde(rename = "Index")]
    _index: SearchDocument,
}

fn prepare(cmd: &str, args: &[String], data: Vec<u8>) -> Result<(Message, usize)> {
    if data.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
        return Err(Failure::input("expected_write_object"));
    }
    match (cmd, args) {
        ("put", [ns, key]) => {
            let put: Put = input(&data)?;
            bytes(put.value_utf8.as_deref(), put.value_b64.as_deref())?;
            Ok((body_request(Method::PUT, &kv_path(ns, key)?, data)?, 1))
        }
        ("publish", []) => {
            let tx: Transaction = input(&data)?;
            if tx.mutations.is_empty() {
                return Err(Failure::input("empty_transaction"));
            }
            Ok((
                body_request(Method::POST, "/v2/tx", data)?,
                tx.mutations.len(),
            ))
        }
        _ => Err(Failure::input("usage")),
    }
}

fn controls(request: &mut Message) -> Result<()> {
    for (name, header) in [
        ("MEMBUS_ROLE_EPOCH", "x-membus-role-epoch"),
        ("MEMBUS_IDEMPOTENCY_KEY", "x-membus-idempotency-key"),
        ("MEMBUS_INCLUDE_RECEIPT", "x-membus-include-receipt"),
    ] {
        let Some(raw) = variable(name)? else { continue };
        let valid = match name {
            "MEMBUS_ROLE_EPOCH" => raw.parse::<u64>().is_ok(),
            "MEMBUS_IDEMPOTENCY_KEY" => {
                raw.len() <= MAX_IDEMPOTENCY_KEY_BYTES
                    && raw.bytes().all(|b| b.is_ascii_graphic() || b == b' ')
            }
            _ => matches!(raw.as_str(), "true" | "false"),
        };
        if !valid {
            return Err(Failure::input("invalid_write_header"));
        }
        let mut value =
            HeaderValue::from_str(&raw).map_err(|_| Failure::input("invalid_write_header"))?;
        value.set_sensitive(true);
        request.headers_mut().insert(header, value);
    }
    Ok(())
}

#[derive(Deserialize, Serialize)]
struct Commit {
    seq: u64,
    epoch: u64,
    versions: Vec<u64>,
    search_sync: SearchSyncStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    search_committed_seq: Option<u64>,
    idempotent_replay: bool,
}

fn acknowledged(reply: Reply, count: usize) -> Result<Value> {
    let commit: Commit = reply.json()?;
    if commit.versions.len() != count {
        return Err(Failure::protocol());
    }
    let mut headers = json!({});
    for name in [
        "x-membus-idempotency-receipt",
        "x-membus-commit-ts-ms",
        "x-membus-node-id",
        "x-membus-idempotent-replay",
        "x-membus-search-sync",
    ] {
        let mut values = reply.headers.get_all(name).iter();
        if let Some(value) = values.next() {
            let text = value.to_str().map_err(|_| Failure::protocol())?;
            if values.next().is_some()
                || (name == "x-membus-idempotent-replay"
                    && text.parse::<bool>().ok() != Some(commit.idempotent_replay))
                || (name == "x-membus-search-sync" && text != commit.search_sync.as_str())
            {
                return Err(Failure::protocol());
            }
            headers[name] = text.into();
        }
    }
    Ok(json!({"ok":true,"outcome":"acknowledged","result":commit,"headers":headers}))
}

pub async fn forward(
    client: &mut Client,
    cmd: &str,
    args: &[String],
    data: Vec<u8>,
) -> Result<Value> {
    let (mut request, count) = prepare(cmd, args, data)?;
    controls(&mut request)?;
    client
        .send(request)
        .await
        .and_then(|reply| acknowledged(reply, count))
        .map_err(|mut failure| {
            failure.outcome = Some(match (failure.kind, failure.status) {
                ("connect" | "input", _) => "not_sent",
                ("http", Some(400 | 401 | 403 | 404 | 409 | 410 | 413 | 422 | 429)) => "refused",
                ("http", Some(503))
                    if matches!(
                        failure.error.as_deref(),
                        Some("busy" | "role_fenced" | "read_refused")
                    ) =>
                {
                    "refused"
                }
                _ => "indeterminate",
            });
            failure
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn accepts_values_only() {
        let args = ["ns".to_owned(), "k".to_owned()];
        for body in [
            json!({}),
            json!({"value_b64":"?"}),
            json!({"value_utf8":"","value_b64":""}),
            json!({"value_utf8":"x","expected":null}),
            json!({"value_utf8":"x","url":"http://other"}),
            json!({"value_utf8":"x","search_op":{"Delete":{"namespace":"n","doc_id":"d"}}}),
        ] {
            assert!(prepare("put", &args, body.to_string().into_bytes()).is_err());
        }
        for body in [
            json!({"mutations":[]}),
            json!({"kind":"record"}),
            json!({"mutations":[{"mutation":{"namespace":"n","key":[0],"op":"Remove"}}]}),
            json!({"mutations":[{"mutation":{"namespace":"n","key":[0],"op":{"Put":{"value":[256]}}}}]}),
        ] {
            assert!(prepare("publish", &[], body.to_string().into_bytes()).is_err());
        }
    }
}
