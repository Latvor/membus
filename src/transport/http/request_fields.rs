//! Strict HTTP request contract, phase 1: observe unknown top-level JSON request fields.
//!
//! Lax serde request structs silently drop fields they do not declare, so a misspelled CAS
//! guard (`expected_version` instead of `expected`) degrades to an unguarded write and a
//! misspelled scan prefix (`prefix` instead of `prefix_utf8`) widens to a whole-namespace
//! scan. Before those structs reject unknown fields (phase 2, `deny_unknown_fields` + 422),
//! this layer reports them without changing the outcome of any request: the response carries
//! [`HEADER_UNKNOWN_FIELDS`] and `/v2/health` counts them per route and field.
//!
//! The module is a leaf: request types opt in with `impl RequestFields for T {}` next to their
//! definition, and `routes.rs` attaches [`observe`] to each JSON-body route.

use std::collections::{BTreeMap, HashSet};
use std::error::Error as StdError;
use std::fmt;
use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::extract::{MatchedPath, Request};
use axum::http::{HeaderName, HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::RequestExt;
use http_body_util::LengthLimitError;
use parking_lot::Mutex;
use serde::de::{self, DeserializeOwned, Deserializer, IgnoredAny, MapAccess, Visitor};

/// Response header naming the unknown top-level request fields the server ignored.
pub(super) const HEADER_UNKNOWN_FIELDS: HeaderName =
    HeaderName::from_static("x-membus-unknown-fields");

/// Most field names echoed in one response header; the remainder is summarized as `+N`.
const MAX_REPORTED_FIELDS: usize = 16;
/// Longest field name echoed or counted; longer names are truncated.
const MAX_FIELD_NAME_BYTES: usize = 64;
/// Most distinct `METHOD route field` counters kept; later pairs count under the overflow key.
const MAX_COUNTERS: usize = 256;
/// Most distinct unknown top-level field names collected from a single request body.
const MAX_UNKNOWN_FIELDS_PER_REQUEST: usize = MAX_COUNTERS;
const OVERFLOW_KEY: &str = "<overflow>";

/// Unknown top-level HTTP request fields observed per `METHOD route field`, shared by every
/// HTTP listener of one server and reported by `/v2/health`.
#[derive(Default)]
pub(crate) struct UnknownRequestFields {
    counts: Mutex<(u64, BTreeMap<String, u64>)>,
}

impl UnknownRequestFields {
    /// Count each already header-safe `field` once for `route` (`METHOD /matched/path`).
    fn record(&self, route: &str, fields: &[String]) {
        let mut guard = self.counts.lock();
        let (total, by_field) = &mut *guard;
        for field in fields {
            *total += 1;
            let key = format!("{route} {field}");
            let key = if by_field.len() < MAX_COUNTERS || by_field.contains_key(&key) {
                key
            } else {
                OVERFLOW_KEY.to_owned()
            };
            *by_field.entry(key).or_default() += 1;
        }
    }

    /// The total observation count and the per `METHOD route field` counters.
    pub(crate) fn snapshot(&self) -> (u64, BTreeMap<String, u64>) {
        let guard = self.counts.lock();
        (guard.0, guard.1.clone())
    }
}

/// A JSON request body type whose top-level fields are observed for unknown names.
pub(super) trait RequestFields: DeserializeOwned {
    /// Whether `field` is a declared top-level field of the request body.
    fn is_known(field: &str) -> bool {
        // A type that cannot be introspected never reports, so the probe cannot cause noise;
        // a routes.rs test requires every observed type to introspect or override this.
        struct_fields::<Self>().is_none_or(|fields| fields.contains(&field))
    }
}

/// Middleware for one route: report unknown top-level fields of a `T` JSON body.
///
/// The body is buffered under the router's `DefaultBodyLimit` and replayed unchanged, so the
/// handler's own extractor sees the same bytes and produces the same outcome as before.
pub(super) async fn observe<T: RequestFields>(req: Request, next: Next) -> Response {
    let Some(counters) = req.extensions().get::<Arc<UnknownRequestFields>>().cloned() else {
        return next.run(req).await;
    };
    let route = match req.extensions().get::<MatchedPath>() {
        Some(path) => format!("{} {}", req.method(), path.as_str()),
        None => format!("{} unmatched", req.method()),
    };
    let (parts, body) = req.with_limited_body().into_parts();
    let bytes = match to_bytes(body, usize::MAX).await {
        Ok(bytes) => bytes,
        Err(err) if is_length_limit(&err) => return StatusCode::PAYLOAD_TOO_LARGE.into_response(),
        Err(_) => return StatusCode::BAD_REQUEST.into_response(),
    };
    let unknown: Vec<String> = unknown_top_level_fields(&bytes, T::is_known)
        .iter()
        .map(|name| display_field(name))
        .collect();
    if !unknown.is_empty() {
        counters.record(&route, &unknown);
    }
    let mut response = next
        .run(Request::from_parts(parts, Body::from(bytes)))
        .await;
    if let Some(value) = header_value(&unknown) {
        response.headers_mut().insert(HEADER_UNKNOWN_FIELDS, value);
    }
    response
}

fn is_length_limit(err: &axum::Error) -> bool {
    let mut source: Option<&(dyn StdError + 'static)> = Some(err);
    while let Some(err) = source {
        if err.is::<LengthLimitError>() {
            return true;
        }
        source = err.source();
    }
    false
}

/// Distinct top-level object keys rejected by `is_known`, in body order.
///
/// Anything that is not a JSON object yields no names: the handler's extractor reports the
/// malformed body exactly as it did before this layer existed.
pub(super) fn unknown_top_level_fields(body: &[u8], is_known: fn(&str) -> bool) -> Vec<String> {
    struct Keys(fn(&str) -> bool);

    impl<'de> Visitor<'de> for Keys {
        type Value = Vec<String>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a JSON object")
        }

        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut unknown: Vec<String> = Vec::new();
            let mut seen: HashSet<String> = HashSet::new();
            while let Some(key) = map.next_key::<String>()? {
                map.next_value::<IgnoredAny>()?;
                if unknown.len() < MAX_UNKNOWN_FIELDS_PER_REQUEST
                    && !(self.0)(&key)
                    && seen.insert(key.clone())
                {
                    unknown.push(key);
                }
            }
            Ok(unknown)
        }
    }

    if body.is_empty() {
        return Vec::new();
    }
    let mut de = serde_json::Deserializer::from_slice(body);
    de.deserialize_map(Keys(is_known)).unwrap_or_default()
}

/// Header-safe, bounded rendering of a client-chosen field name (header value and counter key).
fn display_field(name: &str) -> String {
    let mut out = String::with_capacity(name.len().min(MAX_FIELD_NAME_BYTES));
    for ch in name.chars() {
        let ch = if ch.is_ascii_graphic() && ch != ',' {
            ch
        } else {
            '?'
        };
        if out.len() + ch.len_utf8() > MAX_FIELD_NAME_BYTES {
            break;
        }
        out.push(ch);
    }
    out
}

fn header_value(unknown: &[String]) -> Option<HeaderValue> {
    if unknown.is_empty() {
        return None;
    }
    let mut names: Vec<&str> = unknown
        .iter()
        .take(MAX_REPORTED_FIELDS)
        .map(String::as_str)
        .collect();
    let more;
    if unknown.len() > MAX_REPORTED_FIELDS {
        more = format!("+{}", unknown.len() - MAX_REPORTED_FIELDS);
        names.push(&more);
    }
    HeaderValue::from_str(&names.join(",")).ok()
}

/// Top-level field names serde derives for a struct, or `None` when `T` is not a plain struct.
pub(super) fn struct_fields<T: DeserializeOwned>() -> Option<&'static [&'static str]> {
    let mut fields = None;
    let _ = T::deserialize(FieldProbe(&mut fields));
    fields
}

/// A deserializer that records the `fields` argument of `deserialize_struct` and then fails.
struct FieldProbe<'a>(&'a mut Option<&'static [&'static str]>);

impl<'de> Deserializer<'de> for FieldProbe<'_> {
    type Error = de::value::Error;

    fn deserialize_any<V: Visitor<'de>>(self, _visitor: V) -> Result<V::Value, Self::Error> {
        Err(de::Error::custom("field probe"))
    }

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        fields: &'static [&'static str],
        _visitor: V,
    ) -> Result<V::Value, Self::Error> {
        *self.0 = Some(fields);
        Err(de::Error::custom("field probe"))
    }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string bytes byte_buf
        option unit unit_struct newtype_struct seq tuple tuple_struct map enum identifier
        ignored_any
    }
}

#[cfg(test)]
mod tests {
    use serde::Deserialize;

    use super::*;

    #[derive(Deserialize)]
    #[allow(dead_code)]
    struct Put {
        value_utf8: Option<String>,
        #[serde(default)]
        expected: Option<String>,
        #[serde(rename = "ack")]
        durability: Option<String>,
    }
    impl RequestFields for Put {}

    #[derive(Deserialize)]
    #[allow(dead_code)]
    struct Flattened {
        #[serde(flatten)]
        put: Put,
        max_bytes: Option<usize>,
    }
    impl RequestFields for Flattened {}

    #[test]
    fn introspection_names_serialized_fields_and_skips_flattened_structs() {
        assert_eq!(
            struct_fields::<Put>(),
            Some(&["value_utf8", "expected", "ack"][..])
        );
        assert!(Put::is_known("ack") && !Put::is_known("durability"));
        assert_eq!(struct_fields::<Flattened>(), None);
        assert!(
            Flattened::is_known("anything"),
            "uninspectable types never report"
        );
        assert_eq!(struct_fields::<u64>(), None);
    }

    #[test]
    fn scanning_reports_unknown_top_level_names_in_body_order() {
        let body = br#"{"value_utf8":"v","expected_version":{"Version":1},"visibility":"Public"}"#;
        assert_eq!(
            unknown_top_level_fields(body, Put::is_known),
            ["expected_version", "visibility"]
        );
    }

    #[test]
    fn scanning_ignores_nested_values_duplicates_and_non_objects() {
        let body = br#"{"x":{"ack":1,"z":[{"w":2}]},"x":3,"ack":"Fast","expected":null}"#;
        assert_eq!(unknown_top_level_fields(body, Put::is_known), ["x"]);
        for body in [&b""[..], b"[]", b"\"s\"", b"{not json", b"null"] {
            assert!(unknown_top_level_fields(body, Put::is_known).is_empty());
        }
    }

    #[test]
    fn header_rendering_is_bounded_and_header_safe() {
        let names: Vec<String> = (0..20).map(|i| format!("f{i}")).collect();
        let value = header_value(&names).expect("header");
        let text = value.to_str().expect("ascii");
        assert!(text.starts_with("f0,f1,"));
        assert!(text.ends_with(",+4"));
        assert_eq!(display_field("a,b\nc\u{e9}"), "a?b?c?");
        assert_eq!(display_field(&"x".repeat(200)).len(), MAX_FIELD_NAME_BYTES);
        assert!(header_value(&[]).is_none());
    }

    #[test]
    fn counters_are_bounded_with_an_overflow_key() {
        let counters = UnknownRequestFields::default();
        counters.record("PUT /r", &["a".to_owned(), "b".to_owned()]);
        counters.record("PUT /r", &["a".to_owned()]);
        let (total, by_field) = counters.snapshot();
        assert_eq!(total, 3);
        assert_eq!(by_field["PUT /r a"], 2);
        let many: Vec<String> = (0..MAX_COUNTERS + 10).map(|i| format!("f{i}")).collect();
        counters.record("POST /s", &many);
        let (total, by_field) = counters.snapshot();
        assert_eq!(total, 3 + many.len() as u64);
        assert_eq!(by_field.len(), MAX_COUNTERS + 1);
        assert_eq!(by_field[OVERFLOW_KEY], 12);
        counters.record("PUT /r", &["a".to_owned()]);
        assert_eq!(
            counters.snapshot().1["PUT /r a"],
            3,
            "existing keys keep counting"
        );
    }

    #[test]
    fn scanning_caps_distinct_unknown_fields_per_request_in_linear_time() {
        let mut body = String::from("{");
        for i in 0..(MAX_UNKNOWN_FIELDS_PER_REQUEST + 500) {
            if i > 0 {
                body.push(',');
            }
            body.push_str(&format!("\"u{i}\":1"));
        }
        body.push('}');
        let found = unknown_top_level_fields(body.as_bytes(), Put::is_known);
        assert_eq!(found.len(), MAX_UNKNOWN_FIELDS_PER_REQUEST);
        assert_eq!(found[0], "u0");
    }
}
