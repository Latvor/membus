use crate::{
    bytes, decode,
    projection::Projection,
    transport::{Client, Failure, ReadRequest, Reply, Result},
};
use membus::types::{RecordMeta, ScanOptions};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

const PROJECTION: &str = "records-base64/1";

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Read {
    Point(Point),
    Prefix(Box<Scan>),
    Range(Box<Scan>),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Point {
    namespace: String,
    key: String,
    version: Option<u64>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Scan {
    namespace: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    prefix_utf8: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    prefix_b64: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    start_key_utf8: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    start_key_b64: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    end_key_utf8: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    end_key_b64: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    after_key_b64: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    limit: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_bytes: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pin: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    snapshot_seq: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    snapshot_pin: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    retain_ms: Option<u64>,
}

#[derive(Deserialize, Serialize)]
struct Record {
    key: String,
    value: String,
    meta: RecordMeta,
    // Absent by default, explicitly null for binary keys when requested.
    #[serde(skip_deserializing, skip_serializing_if = "Option::is_none")]
    key_utf8: Option<Option<String>>,
}

impl Record {
    fn decoded_key(&mut self, projection: &Projection) -> Result<Vec<u8>> {
        let bytes = decode(&self.key).map_err(|_| Failure::protocol())?;
        if projection.decode_keys {
            self.key_utf8 = Some(std::str::from_utf8(&bytes).ok().map(str::to_owned));
        }
        Ok(bytes)
    }
}

#[derive(Deserialize, Serialize)]
struct Hit {
    projection: String,
    #[serde(flatten)]
    record: Record,
}

#[derive(Deserialize, Serialize)]
struct Page {
    projection: String,
    records: Vec<Record>,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    next_cursor: Option<String>,
    truncated: bool,
    snapshot_seq: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    snapshot_pin: Option<u64>,
}

enum Bounds {
    Prefix(Vec<u8>),
    Range(Vec<u8>, Vec<u8>),
}

struct Prepared {
    kind: &'static str,
    request: ReadRequest,
    expected: Expected,
}

enum Expected {
    Point(String, Option<u64>),
    Scan {
        bounds: Bounds,
        after: Option<Vec<u8>>,
        limit: usize,
        pinned: bool,
        seq: Option<u64>,
        pin: Option<u64>,
    },
}

impl Scan {
    fn prepare(self, prefix: bool) -> Result<Prepared> {
        let bounds = if prefix {
            if self.start_key_utf8.is_some()
                || self.start_key_b64.is_some()
                || self.end_key_utf8.is_some()
                || self.end_key_b64.is_some()
            {
                return Err(Failure::input("mixed_bounds"));
            }
            Bounds::Prefix(bytes(
                self.prefix_utf8.as_deref(),
                self.prefix_b64.as_deref(),
            )?)
        } else {
            if self.prefix_utf8.is_some() || self.prefix_b64.is_some() {
                return Err(Failure::input("mixed_bounds"));
            }
            Bounds::Range(
                bytes(
                    self.start_key_utf8.as_deref(),
                    self.start_key_b64.as_deref(),
                )?,
                bytes(self.end_key_utf8.as_deref(), self.end_key_b64.as_deref())?,
            )
        };
        let after = self.after_key_b64.as_deref().map(decode).transpose()?;
        let resume = self.snapshot_pin.is_some();
        if resume != self.snapshot_seq.is_some()
            || self.snapshot_pin == Some(0)
            || (self.pin == Some(true) && after.is_some() && !resume)
        {
            return Err(Failure::input("invalid_snapshot_pair"));
        }
        if self.limit == Some(0) || self.max_bytes == Some(0) {
            return Err(Failure::input("invalid_budget"));
        }
        let (kind, path) = if prefix {
            ("prefix", "/v2/scan/prefix")
        } else {
            ("range", "/v2/scan/range")
        };
        let mut body = json!(&self);
        body["projection"] = PROJECTION.into();
        Ok(Prepared {
            kind,
            request: ReadRequest::post(path, &body)?,
            expected: Expected::Scan {
                bounds,
                after,
                limit: self.limit.unwrap_or(ScanOptions::default().limit),
                pinned: resume || self.pin == Some(true),
                seq: self.snapshot_seq,
                pin: self.snapshot_pin,
            },
        })
    }
}

impl Read {
    fn prepare(self) -> Result<Prepared> {
        match self {
            Self::Point(p) => {
                let mut path = crate::transport::kv_path(&p.namespace, &p.key)?;
                path.push_str("?projection=records-base64%2F1");
                if let Some(v) = p.version {
                    path.push_str(&format!("&version={v}"));
                }
                Ok(Prepared {
                    kind: "point",
                    request: ReadRequest::get(&path)?,
                    expected: Expected::Point(p.key, p.version),
                })
            }
            Self::Prefix(scan) => scan.prepare(true),
            Self::Range(scan) => scan.prepare(false),
        }
    }
}

impl Expected {
    fn check(self, reply: Reply, projection: &Projection) -> Result<Value> {
        match self {
            Self::Point(key, version) => {
                let mut hit: Hit = reply.json()?;
                if hit.projection != PROJECTION
                    || hit.record.decoded_key(projection)? != key.as_bytes()
                    || version.is_some_and(|v| v != hit.record.meta.version)
                {
                    return Err(Failure::protocol());
                }
                Ok(json!(hit))
            }
            Self::Scan {
                bounds,
                mut after,
                limit,
                pinned,
                seq,
                pin,
            } => {
                let mut page: Page = reply.json()?;
                if page.projection != PROJECTION
                    || page.records.len() > limit
                    || seq.is_some_and(|s| s != page.snapshot_seq)
                    || page.snapshot_pin.is_some() != (pinned && page.truncated)
                    || page.snapshot_pin == Some(0)
                    || (page.truncated && pin.is_some() && pin != page.snapshot_pin)
                    || page.truncated != page.next_cursor.is_some()
                    || (page.truncated
                        && page.records.last().map(|row| &row.key) != page.next_cursor.as_ref())
                {
                    return Err(Failure::protocol());
                }
                for record in &mut page.records {
                    let key = record.decoded_key(projection)?;
                    let inside = match &bounds {
                        Bounds::Prefix(prefix) => key.starts_with(prefix),
                        Bounds::Range(start, end) => {
                            start <= &key && (end.is_empty() || &key < end)
                        }
                    };
                    if !inside || after.as_ref().is_some_and(|prev| prev >= &key) {
                        return Err(Failure::protocol());
                    }
                    after = Some(key);
                }
                Ok(json!(page))
            }
        }
    }
}

impl Prepared {
    async fn execute(self, client: &mut Client, projection: &Projection) -> Result<Value> {
        match client.send_idempotent(&self.request).await {
            Err(e)
                if self.kind == "point"
                    && e.status == Some(404)
                    && e.error.as_deref() == Some("not_found") =>
            {
                Ok(json!({"ok":true,"miss":true,"status":404,"error":"not_found"}))
            }
            Err(e) => Err(e),
            Ok(reply) => {
                let result = self
                    .expected
                    .check(reply, projection)
                    .and_then(|result| projection.render(result))
                    .inspect_err(|err| {
                        if err.kind == "protocol" {
                            client.discard();
                        }
                    })?;
                let mut output = json!({"ok":true});
                output["result"] = result;
                Ok(output)
            }
        }
    }
}

pub async fn one(client: &mut Client, read: Read, projection: &Projection) -> Result<Value> {
    read.prepare()?.execute(client, projection).await
}

pub async fn batch(
    client: &mut Client,
    reads: Vec<Read>,
    projection: &Projection,
) -> Result<Value> {
    // Validate all selectors before contacting the peer.
    let prepared = reads
        .into_iter()
        .map(Read::prepare)
        .collect::<Result<Vec<_>>>()?;
    let mut results = Vec::with_capacity(prepared.len());
    let mut ok = true;
    for (position, item) in prepared.into_iter().enumerate() {
        let kind = item.kind;
        let mut row = item
            .execute(client, projection)
            .await
            .unwrap_or_else(Failure::output);
        row["position"] = position.into();
        row["kind"] = kind.into();
        ok &= row["ok"] == true;
        results.push(row);
    }
    let mut output = json!({"ok":ok});
    output["results"] = Value::Array(results);
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn invalid_descriptors() {
        for query in [
            json!({"prefix_utf8":"","snapshot_seq":1}),
            json!({"prefix_utf8":"","snapshot_pin":1}),
            json!({"prefix_utf8":"","after_key_b64":"AQ==","pin":true}),
            json!({"prefix_b64":"*"}),
            json!({"prefix_utf8":"q","start_key_utf8":"x"}),
            json!({"prefix_utf8":"","cursor":null}),
            json!({"prefix_utf8":"","projection":"keys-base64/1"}),
            json!({"prefix_utf8":"","limit":-1}),
        ] {
            let read = json!({"prefix":query_with_namespace(query)});
            assert!(crate::input::<Read>(&serde_json::to_vec(&read).unwrap())
                .and_then(Read::prepare)
                .is_err());
        }
    }
    fn query_with_namespace(mut query: Value) -> Value {
        query["namespace"] = "n".into();
        query
    }
}
