use std::collections::HashSet;

use axum::http::header::{self, HeaderMap, HeaderName};

const HOP_BY_HOP_HEADERS: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "trailers",
    "transfer-encoding",
    "upgrade",
    "host",
    "content-length",
];

pub(crate) fn is_hop_by_hop(name: &HeaderName) -> bool {
    let lower = name.as_str();
    HOP_BY_HOP_HEADERS.contains(&lower)
}

/// Strip standard hop-by-hop headers AND any headers nominated by RFC 9110 `Connection`.
pub(crate) fn strip_hop_by_hop_headers(headers: &HeaderMap) -> HeaderMap {
    let mut nominated: HashSet<String> = HashSet::new();
    for val in headers.get_all(header::CONNECTION) {
        if let Ok(s) = val.to_str() {
            for token in s.split(',') {
                let trimmed = token.trim().to_ascii_lowercase();
                if !trimmed.is_empty() {
                    nominated.insert(trimmed);
                }
            }
        }
    }
    let mut out = HeaderMap::new();
    for (name, value) in headers {
        if is_hop_by_hop(name) || nominated.contains(name.as_str()) {
            continue;
        }
        out.append(name.clone(), value.clone());
    }
    out
}
