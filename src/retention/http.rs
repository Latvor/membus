use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use axum::{
    body::to_bytes,
    extract::{Request, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::post,
    Json, Router,
};
use http_body_util::LengthLimitError;

use crate::auth::AuthConfig;

use super::{
    protocol::{Operation, RecoverRequest, WriteRequest, MAX_BODY},
    store::Store,
    Error, Grant,
};

const OPEN: &str = "/v1/retention/open";
const APPEND: &str = "/v1/retention/append";
const CLOSE: &str = "/v1/retention/close";
const RECOVER: &str = "/v1/retention/recover";

struct Receiver {
    auth: AuthConfig,
    grants: HashMap<String, Grant>,
    store: Arc<Mutex<Store>>,
}

pub(super) fn router(
    auth: AuthConfig,
    grants: HashMap<String, Grant>,
    store: Arc<Mutex<Store>>,
) -> Router {
    Router::new()
        .route(OPEN, post(|s, r| serve(s, r, Some(Operation::Open))))
        .route(APPEND, post(|s, r| serve(s, r, Some(Operation::Append))))
        .route(CLOSE, post(|s, r| serve(s, r, Some(Operation::Close))))
        .route(RECOVER, post(|s, r| serve(s, r, None)))
        .with_state(Arc::new(Receiver {
            auth,
            grants,
            store,
        }))
}

async fn serve(
    State(receiver): State<Arc<Receiver>>,
    request: Request,
    operation: Option<Operation>,
) -> Response {
    let mut response = process(receiver, request, operation)
        .await
        .unwrap_or_else(IntoResponse::into_response);
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

async fn process(
    receiver: Arc<Receiver>,
    request: Request,
    operation: Option<Operation>,
) -> Result<Response, Error> {
    let principal = receiver
        .auth
        .authenticate_token(Some(bearer(request.headers())?))
        .map_err(|_| Error::Unauthenticated)?
        .ok_or(Error::Unauthenticated)?;
    let grant = receiver.grants.get(&principal.id).ok_or(Error::Forbidden)?;
    if !matches!(
        (grant, operation),
        (Grant::Writer { .. }, Some(_)) | (Grant::Reader { .. }, None)
    ) {
        return Err(Error::Forbidden);
    }
    if !single_header(request.headers(), header::CONTENT_TYPE)
        .is_some_and(|value| value.eq_ignore_ascii_case("application/json"))
        || request.uri().query().is_some()
    {
        return Err(Error::Invalid);
    }
    let body = to_bytes(request.into_body(), MAX_BODY)
        .await
        .map_err(|err| {
            if std::error::Error::source(&err).is_some_and(|source| source.is::<LengthLimitError>())
            {
                Error::Oversized
            } else {
                Error::Invalid
            }
        })?;
    if body.iter().copied().find(|b| !b.is_ascii_whitespace()) != Some(b'{') {
        return Err(Error::Invalid);
    }
    let store = Arc::clone(&receiver.store);
    match (grant, operation) {
        (Grant::Writer { stream, attempt }, Some(operation)) => {
            let input: WriteRequest = serde_json::from_slice(&body).map_err(|_| Error::Invalid)?;
            let input = input.validate(operation)?;
            if &input.stream != stream || &input.attempt != attempt {
                return Err(Error::Forbidden);
            }
            drop(body);
            let receipt = tokio::task::spawn_blocking(move || {
                store.lock().map_err(|_| Error::Unavailable)?.write(input)
            })
            .await
            .map_err(|_| Error::Unavailable)??;
            Ok(Json(receipt).into_response())
        }
        (Grant::Reader { stream }, None) => {
            let input: RecoverRequest =
                serde_json::from_slice(&body).map_err(|_| Error::Invalid)?;
            let input = input.validate()?;
            if &input.stream != stream {
                return Err(Error::Forbidden);
            }
            drop(body);
            let result = tokio::task::spawn_blocking(move || {
                store.lock().map_err(|_| Error::Unavailable)?.recover(input)
            })
            .await
            .map_err(|_| Error::Unavailable)??;
            Ok(Json(result).into_response())
        }
        _ => Err(Error::Forbidden),
    }
}

fn single_header(headers: &HeaderMap, name: header::HeaderName) -> Option<&str> {
    let values = headers.get_all(name);
    let mut iter = values.iter();
    let first = iter.next()?.to_str().ok()?;
    iter.next().is_none().then_some(first)
}

fn bearer(headers: &HeaderMap) -> Result<&str, Error> {
    let (scheme, token) = single_header(headers, header::AUTHORIZATION)
        .and_then(|value| value.split_once(' '))
        .ok_or(Error::Unauthenticated)?;
    if !scheme.eq_ignore_ascii_case("bearer") || !valid_bearer(token) {
        return Err(Error::Unauthenticated);
    }
    Ok(token)
}

pub(super) fn valid_bearer(token: &str) -> bool {
    let digits = token.trim_end_matches('=');
    !digits.is_empty()
        && digits.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'+' | b'/')
        })
}

impl IntoResponse for Error {
    fn into_response(self) -> Response {
        let status = match self {
            Self::Invalid => StatusCode::BAD_REQUEST,
            Self::Oversized => StatusCode::PAYLOAD_TOO_LARGE,
            Self::Unauthenticated => StatusCode::UNAUTHORIZED,
            Self::Forbidden => StatusCode::FORBIDDEN,
            Self::Conflict => StatusCode::CONFLICT,
            Self::Expired => StatusCode::GONE,
            Self::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
        };
        let mut response = (status, self.to_string()).into_response();
        if self == Self::Unauthenticated {
            response
                .headers_mut()
                .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        }
        response
    }
}
