//! Request extractors that reject with the inbox's error envelope.

use std::net::IpAddr;

use axum::{
    body::Bytes,
    extract::{FromRequest, FromRequestParts, Query, Request},
    http::{header::CONTENT_TYPE, request::Parts, HeaderMap, StatusCode},
};
use serde::de::DeserializeOwned;

use super::error::ApiError;
use crate::client_server::client_identity::client_ip;

/// Extracts a JSON request body, or rejects it with the inbox's error codes:
///
/// - `415 unsupported_media_type` unless `Content-Type` is `application/json`.
/// - `413 request_too_large` if the body exceeds the route's
///   [`DefaultBodyLimit`](axum::extract::DefaultBodyLimit). The limit is
///   enforced while reading, so an oversized body is never fully buffered.
/// - `400 invalid_request` for malformed JSON or a body that doesn't match `T`.
///   Request types use `#[serde(deny_unknown_fields)]`, so unknown fields are
///   rejected too.
pub(crate) struct ApiJson<T>(pub T);

impl<T, S> FromRequest<S> for ApiJson<T>
where
    T: DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request(request: Request, state: &S) -> Result<Self, Self::Rejection> {
        if !has_json_content_type(request.headers()) {
            return Err(ApiError::unsupported_media_type());
        }

        let body =
            Bytes::from_request(request, state)
                .await
                .map_err(|rejection| match rejection.status() {
                    StatusCode::PAYLOAD_TOO_LARGE => ApiError::request_too_large(),
                    _ => ApiError::invalid_request(),
                })?;

        let value = serde_json::from_slice(&body).map_err(|_| ApiError::invalid_request())?;
        Ok(Self(value))
    }
}

/// Accepts `application/json` with optional parameters such as `charset`.
fn has_json_content_type(headers: &HeaderMap) -> bool {
    let Some(content_type) = headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
    else {
        return false;
    };
    let media_type = content_type.split(';').next().unwrap_or_default().trim();
    media_type.eq_ignore_ascii_case("application/json")
}

/// Extracts query parameters, or rejects the request with
/// `400 invalid_request` if they don't match `T`. Query types use
/// `#[serde(deny_unknown_fields)]`, so unknown parameters are rejected too.
pub(crate) struct ApiQuery<T>(pub T);

impl<T, S> FromRequestParts<S> for ApiQuery<T>
where
    T: DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let Query(value) = Query::from_request_parts(parts, state)
            .await
            .map_err(|_| ApiError::invalid_request())?;
        Ok(Self(value))
    }
}

/// The client IP the request comes from, as the listener's client identity
/// settings determine it. The limits per IP key on it.
pub(crate) struct ClientIp(pub IpAddr);

impl<S> FromRequestParts<S> for ClientIp
where
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        // Every listener attaches the address, so its absence is a wiring bug.
        let ip = client_ip(&parts.extensions).ok_or_else(|| {
            tracing::error!("inbox request without a client address");
            ApiError::storage_unavailable()
        })?;
        Ok(Self(ip))
    }
}

#[cfg(test)]
mod tests {
    use axum::http::HeaderValue;

    use super::*;

    fn headers_with_content_type(content_type: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_str(content_type).unwrap());
        headers
    }

    #[test]
    fn accepts_json_with_parameters() {
        assert!(has_json_content_type(&headers_with_content_type(
            "application/json"
        )));
        assert!(has_json_content_type(&headers_with_content_type(
            "Application/JSON; charset=utf-8"
        )));
    }

    #[test]
    fn rejects_other_or_missing_media_types() {
        assert!(!has_json_content_type(&headers_with_content_type(
            "text/plain"
        )));
        assert!(!has_json_content_type(&headers_with_content_type(
            "application/json-patch+json"
        )));
        assert!(!has_json_content_type(&HeaderMap::new()));
    }
}
