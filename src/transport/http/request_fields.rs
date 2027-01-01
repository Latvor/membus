//! Observe unknown top-level JSON fields and reject them when strict HTTP validation is enabled.
//!
//! Request types opt in with `RequestFields`. Each observed route shares its field counters
//! with all listeners of the same server and reports the counts through `/v2/health`.

use std::collections::HashSet;
use std::error::Error as StdError;
use std::fmt;
use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::extract::{FromRequest, MatchedPath, Request};
use axum::http::{HeaderName, HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::{Json, RequestExt};
use http_body_util::LengthLimitError;
use serde::de::{
    self, value::MapAccessDeserializer, DeserializeOwned, DeserializeSeed, Deserializer,
    IgnoredAny, IntoDeserializer, MapAccess, Visitor,
};

use super::state::HttpError;
use crate::transport::observations::{
    UnknownRequestFields, MAX_FIELD_NAME_BYTES, MAX_OBSERVED_FIELDS_PER_REQUEST,
};

/// Response header naming the unknown top-level request fields.
pub(super) const HEADER_UNKNOWN_FIELDS: HeaderName =
    HeaderName::from_static("x-membus-unknown-fields");
const HEADER_STRICT_FIELDS: HeaderName = HeaderName::from_static("x-membus-strict-fields");

/// Most field names echoed in one response header; the remainder is summarized as `+N`.
const MAX_REPORTED_FIELDS: usize = 16;
#[derive(Clone)]
pub(super) struct RequestFieldPolicy {
    pub(super) counters: Arc<UnknownRequestFields>,
    pub(super) strict: bool,
}

/// A JSON request body type whose top-level fields are observed for unknown names.
pub(super) trait RequestFields: DeserializeOwned + Send + Sync + 'static {
    /// Opt in only for plain structs extracted with ObservedJson.
    const DECODE_ONCE: bool = false;

    /// Whether `field` is a declared top-level field of the request body.
    fn is_known(field: &str) -> bool {
        // A type that cannot be introspected never reports, so the probe cannot cause noise;
        // a routes.rs test requires every observed type to introspect or override this.
        struct_fields::<Self>().is_none_or(|fields| fields.contains(&field))
    }
}

/// Consume the value validated in the observer. Keep Axum's normal extractor for
/// other media types, unknown fields, malformed input, and routes without a policy.
pub(super) struct ObservedJson<T>(pub(super) T);

struct Decoded<T>(T);

impl<T: RequestFields, S: Send + Sync> FromRequest<S> for ObservedJson<T> {
    type Rejection = <Json<T> as FromRequest<S>>::Rejection;

    async fn from_request(mut req: Request, state: &S) -> Result<Self, Self::Rejection> {
        if let Some(Ok(value)) = req
            .extensions_mut()
            .remove::<Arc<Decoded<T>>>()
            .map(Arc::try_unwrap)
        {
            return Ok(Self(value.0));
        }
        Json::<T>::from_request(req, state)
            .await
            .map(|Json(v)| Self(v))
    }
}

// Check names while serde decodes the values, without building a JSON tree.
// On the first unknown name fall back to the full observer for ordered,
// deduplicated diagnostics and the existing strict / compatible behavior.
struct KnownFields<T, M>(std::marker::PhantomData<T>, M);

impl<'de, T: RequestFields, M: MapAccess<'de>> MapAccess<'de> for KnownFields<T, M> {
    type Error = M::Error;

    fn next_key_seed<K: DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, M::Error> {
        let Some(name) = self.1.next_key::<String>()? else {
            return Ok(None);
        };
        if !T::is_known(&name) {
            return Err(de::Error::custom("unknown request field"));
        }
        seed.deserialize(name.into_deserializer()).map(Some)
    }

    fn next_value_seed<V: DeserializeSeed<'de>>(&mut self, seed: V) -> Result<V::Value, M::Error> {
        self.1.next_value_seed(seed)
    }
}

fn decode_known<T: RequestFields>(body: &[u8]) -> Option<T> {
    struct Object<T>(std::marker::PhantomData<T>);

    impl<'de, T: RequestFields> Visitor<'de> for Object<T> {
        type Value = T;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a JSON object")
        }

        fn visit_map<M: MapAccess<'de>>(self, map: M) -> Result<T, M::Error> {
            T::deserialize(MapAccessDeserializer::new(KnownFields(self.0, map)))
        }
    }

    let mut de = serde_json::Deserializer::from_slice(body);
    let value = de
        .deserialize_map(Object::<T>(std::marker::PhantomData))
        .ok()?;
    de.end().ok()?;
    Some(value)
}

/// Validate a buffered JSON body before dispatching it.
///
/// When `REFUSE_DEFAULT` is `true` (write routes and observed read-only JSON routes), unknown
/// top-level fields are refused by default unless the server is not in `--strict-request-fields`
/// mode and the request explicitly sends `X-Membus-Strict-Fields: false` (or `0`).
/// `WRITE_ROUTE` controls whether refusals append `(nothing was written)` and track write opt-outs.
pub(super) async fn observe<
    T: RequestFields,
    const REFUSE_DEFAULT: bool,
    const WRITE_ROUTE: bool,
>(
    req: Request,
    next: Next,
) -> Response {
    let Some(policy) = req.extensions().get::<RequestFieldPolicy>().cloned() else {
        return next.run(req).await;
    };
    let mut header_true = false;
    let mut header_false = false;
    for value in req.headers().get_all(HEADER_STRICT_FIELDS) {
        if let Ok(value) = value.to_str() {
            let value = value.trim();
            if value == "1" || value.eq_ignore_ascii_case("true") {
                header_true = true;
            } else if value == "0" || value.eq_ignore_ascii_case("false") {
                header_false = true;
            }
        }
    }
    let strict = policy.strict || header_true || (REFUSE_DEFAULT && !header_false);
    let route = req
        .extensions()
        .get::<MatchedPath>()
        .map(|path| format!("{} {}", req.method(), path.as_str()));
    let (mut parts, body) = req.with_limited_body().into_parts();
    let bytes = match to_bytes(body, usize::MAX).await {
        Ok(bytes) => bytes,
        Err(err) if is_length_limit(&err) => return StatusCode::PAYLOAD_TOO_LARGE.into_response(),
        Err(_) => return StatusCode::BAD_REQUEST.into_response(),
    };
    if T::DECODE_ONCE
        && parts
            .headers
            .get(axum::http::header::CONTENT_TYPE)
            .is_some_and(|v| v == "application/json")
    {
        if let Some(value) = decode_known::<T>(&bytes) {
            parts.extensions.insert(Arc::new(Decoded(value)));
            return next
                .run(Request::from_parts(parts, Body::from(bytes)))
                .await;
        }
    }
    let limit = if strict {
        usize::MAX
    } else {
        MAX_OBSERVED_FIELDS_PER_REQUEST
    };
    let unknown = unknown_top_level_fields(&bytes, T::is_known, limit);
    let request = Request::from_parts(parts, Body::from(bytes));
    if unknown.is_empty() {
        return next.run(request).await;
    }
    if let Some(route) = route.clone() {
        policy.counters.record(route, &unknown);
    }
    let summary = field_summary(&unknown);
    if strict {
        return HttpError::unknown_request_fields(
            unknown,
            accepted_fields::<T>(),
            &summary,
            WRITE_ROUTE,
        );
    }
    if WRITE_ROUTE {
        if let Some(route) = route {
            policy.counters.record_admitted(route);
        }
    }
    let mut response = next.run(request).await;
    if let Ok(value) = HeaderValue::from_str(&summary) {
        response.headers_mut().insert(HEADER_UNKNOWN_FIELDS, value);
    }
    response
}

/// Observe unknown URL query parameter names on GET/SSE routes under the same request-field
/// contract (health counters, `X-Membus-Unknown-Fields`, and strict 400 refusal).
pub(super) async fn observe_query<T: RequestFields, const REFUSE_DEFAULT: bool>(
    req: Request,
    next: Next,
) -> Response {
    let Some(policy) = req.extensions().get::<RequestFieldPolicy>().cloned() else {
        return next.run(req).await;
    };
    let mut header_true = false;
    let mut header_false = false;
    for value in req.headers().get_all(HEADER_STRICT_FIELDS) {
        if let Ok(value) = value.to_str() {
            let value = value.trim();
            if value == "1" || value.eq_ignore_ascii_case("true") {
                header_true = true;
            } else if value == "0" || value.eq_ignore_ascii_case("false") {
                header_false = true;
            }
        }
    }
    let strict = policy.strict || header_true || (REFUSE_DEFAULT && !header_false);
    let route = req
        .extensions()
        .get::<MatchedPath>()
        .map(|path| format!("{} {}", req.method(), path.as_str()));
    let limit = if strict {
        usize::MAX
    } else {
        MAX_OBSERVED_FIELDS_PER_REQUEST
    };
    let unknown = unknown_query_fields(req.uri().query().unwrap_or(""), T::is_known, limit);
    if unknown.is_empty() {
        return next.run(req).await;
    }
    if let Some(route) = route {
        policy.counters.record(route, &unknown);
    }
    let summary = field_summary(&unknown);
    if strict {
        return HttpError::unknown_request_fields(unknown, accepted_fields::<T>(), &summary, false);
    }
    let mut response = next.run(req).await;
    if let Ok(value) = HeaderValue::from_str(&summary) {
        response.headers_mut().insert(HEADER_UNKNOWN_FIELDS, value);
    }
    response
}

fn percent_decode_query_key(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                    if let Ok(val) = u8::from_str_radix(hex, 16) {
                        out.push(val);
                        i += 3;
                        continue;
                    }
                }
                out.push(b'%');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub(super) fn unknown_query_fields(
    query: &str,
    is_known: fn(&str) -> bool,
    limit: usize,
) -> Vec<String> {
    let mut unknown = Vec::new();
    let mut seen = HashSet::new();
    if query.is_empty() {
        return unknown;
    }
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let raw_key = pair.split_once('=').map_or(pair, |(k, _)| k);
        let key = percent_decode_query_key(raw_key);
        if unknown.len() < limit && !is_known(&key) && seen.insert(key.clone()) {
            unknown.push(key);
        }
    }
    unknown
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
pub(super) fn unknown_top_level_fields(
    body: &[u8],
    is_known: fn(&str) -> bool,
    limit: usize,
) -> Vec<String> {
    struct Keys {
        is_known: fn(&str) -> bool,
        limit: usize,
    }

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
                if unknown.len() < self.limit && !(self.is_known)(&key) && seen.insert(key.clone())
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
    de.deserialize_map(Keys { is_known, limit })
        .and_then(|names| de.end().map(|()| names))
        .unwrap_or_default()
}

/// Render a client-chosen field name for the response header or error summary.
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

fn field_summary(unknown: &[String]) -> String {
    let mut names: Vec<String> = unknown
        .iter()
        .take(MAX_REPORTED_FIELDS)
        .map(|name| display_field(name))
        .collect();
    if unknown.len() > MAX_REPORTED_FIELDS {
        names.push(format!("+{}", unknown.len() - MAX_REPORTED_FIELDS));
    }
    names.join(",")
}

/// The sorted top-level field names a strict rejection reports as accepted, or `None` when `T`
/// cannot be introspected. A declared field that `is_known` refuses (a legacy spelling kept only
/// to refuse it with guidance) is left out, so the list never names a field the route rejects.
pub(super) fn accepted_fields<T: RequestFields>() -> Option<Vec<&'static str>> {
    let declared = struct_fields::<T>()?;
    let mut fields: Vec<&'static str> = declared
        .iter()
        .copied()
        .filter(|field| T::is_known(field))
        .collect();
    fields.sort_unstable();
    fields.dedup();
    Some(fields)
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
    use crate::transport::observations::{MAX_COUNTERS_PER_ROUTE, OVERFLOW_KEY};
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
    fn typed_observation_requires_complete_known_object() {
        let put = decode_known::<Put>(br#"{"value_\u0075tf8":"text","ack":"Flush"}"#).unwrap();
        assert_eq!(put.value_utf8.as_deref(), Some("text"));
        assert_eq!(put.durability.as_deref(), Some("Flush"));
        for invalid in [
            r#"{"unknown":true}"#,
            r#"{"value_utf8":"a","value_utf8":"b"}"#,
            r#"{"ack":false}"#,
            r#"{} {}"#,
            r#"[]"#,
        ] {
            assert!(
                decode_known::<Put>(invalid.as_bytes()).is_none(),
                "{invalid}"
            );
        }
    }

    #[test]
    fn scanning_reports_unknown_top_level_names_in_body_order() {
        let body = br#"{"value_utf8":"v","expected_version":{"Version":1},"visibility":"Public"}"#;
        assert_eq!(
            unknown_top_level_fields(body, Put::is_known, MAX_OBSERVED_FIELDS_PER_REQUEST),
            ["expected_version", "visibility"]
        );
    }

    #[test]
    fn scanning_ignores_nested_values_duplicates_and_non_objects() {
        let body = br#"{"x":{"ack":1,"z":[{"w":2}]},"x":3,"ack":"Fast","expected":null}"#;
        assert_eq!(
            unknown_top_level_fields(body, Put::is_known, MAX_OBSERVED_FIELDS_PER_REQUEST),
            ["x"]
        );
        for body in [
            &b""[..],
            b"[]",
            b"\"s\"",
            b"{not json",
            b"null",
            br#"{"x":1} true"#,
        ] {
            assert!(
                unknown_top_level_fields(body, Put::is_known, MAX_OBSERVED_FIELDS_PER_REQUEST)
                    .is_empty()
            );
        }
    }

    #[test]
    fn space_saving_preserves_heavy_hitters_and_keeps_overflow_for_oversized_or_excess() {
        let counters = UnknownRequestFields::default();
        let route = "POST /v2/scan/prefix".to_owned();
        // Saturate 32 slots with distinct one-off names.
        let junk: Vec<String> = (0..32).map(|i| format!("junk_{i:02}")).collect();
        counters.record(route.clone(), &junk);
        // Now record a heavy hitter 5 times plus a >64-byte name.
        for _ in 0..5 {
            counters.record(route.clone(), &["prefix".to_owned()]);
        }
        let oversized = "x".repeat(MAX_FIELD_NAME_BYTES + 1);
        counters.record(route.clone(), &[oversized]);

        let (total, map, _) = counters.snapshot();
        assert_eq!(total, 38);
        assert_eq!(map.get("<overflow>"), Some(&1));
        assert!(
            map.get("POST /v2/scan/prefix prefix").copied().unwrap_or(0) >= 5,
            "heavy hitter must survive SpaceSaving eviction: {map:?}"
        );
        let named_sum: u64 = map
            .iter()
            .filter(|(k, _)| k.as_str() != "<overflow>")
            .map(|(_, &v)| v)
            .sum();
        assert_eq!(
            named_sum, 37,
            "sum of named counters must equal admitted observations"
        );
    }

    #[test]
    fn header_rendering_is_bounded_and_header_safe() {
        let names: Vec<String> = (0..20).map(|i| format!("f{i}")).collect();
        let text = field_summary(&names);
        assert!(text.starts_with("f0,f1,"));
        assert!(text.ends_with(",+4"));
        assert_eq!(display_field("a,b\nc\u{e9}"), "a?b?c?");
        assert_eq!(display_field(&"x".repeat(200)).len(), MAX_FIELD_NAME_BYTES);
    }

    #[test]
    fn counters_are_bounded_per_route_and_preserve_existing_keys() {
        let counters = UnknownRequestFields::default();
        let many: Vec<String> = (0..MAX_COUNTERS_PER_ROUTE + 10)
            .map(|i| format!("f{i}"))
            .collect();
        counters.record("POST /scan".to_owned(), &many);
        counters.record("POST /scan".to_owned(), &["f0".to_owned()]);
        counters.record(
            "PUT /kv/{ns}/{*key}".to_owned(),
            &["f0".to_owned(), "x".repeat(MAX_FIELD_NAME_BYTES + 1)],
        );

        let (total, by_field, admitted) = counters.snapshot();
        assert_eq!(total, many.len() as u64 + 3);
        assert_eq!(by_field.len(), MAX_COUNTERS_PER_ROUTE + 2);
        assert_eq!(by_field[OVERFLOW_KEY], 1);
        let scan_sum: u64 = by_field
            .iter()
            .filter(|(k, _)| k.starts_with("POST /scan "))
            .map(|(_, &v)| v)
            .sum();
        assert_eq!(scan_sum, many.len() as u64 + 1);
        assert!(by_field["POST /scan f0"] >= 2);
        assert_eq!(by_field["PUT /kv/{ns}/{*key} f0"], 1);
        assert!(admitted.is_empty());

        counters.record_admitted("PUT /kv/{ns}/{*key}".to_owned());
        counters.record_admitted("PUT /kv/{ns}/{*key}".to_owned());
        let (_, _, admitted) = counters.snapshot();
        assert_eq!(admitted["PUT /kv/{ns}/{*key}"], 2);
    }

    #[test]
    fn scanning_caps_distinct_unknown_fields_per_request_in_linear_time() {
        let mut body = String::from("{");
        for i in 0..(MAX_OBSERVED_FIELDS_PER_REQUEST + 500) {
            if i > 0 {
                body.push(',');
            }
            body.push_str(&format!("\"u{i}\":1"));
        }
        body.push('}');
        let found = unknown_top_level_fields(
            body.as_bytes(),
            Put::is_known,
            MAX_OBSERVED_FIELDS_PER_REQUEST,
        );
        assert_eq!(found.len(), MAX_OBSERVED_FIELDS_PER_REQUEST);
        assert_eq!(found[0], "u0");
    }
}
