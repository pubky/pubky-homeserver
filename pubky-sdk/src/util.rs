use std::{fmt::Write, time::Duration};

use base64::{Engine, engine::general_purpose::STANDARD};
use futures_util::{StreamExt, TryStreamExt};
use pubky_common::crypto::Hash;
use reqwest::{
    Response, StatusCode,
    header::{HeaderMap, RETRY_AFTER},
};
use url::Url;

use crate::{
    PubkyHttpClient,
    client::core::DEFAULT_MAX_ERROR_BODY_BYTES,
    errors::{Error, RequestError, Result},
};

/// Keep the endpoint and whether an invite was supplied, without exposing
/// query values or fragments in logs and errors.
pub(crate) fn diagnostic_url(url: &Url) -> Url {
    let has_signup_token = url.query_pairs().any(|(key, _)| key == "signup_token");
    let mut diagnostic = url.clone();
    diagnostic.set_query(has_signup_token.then_some("signup_token=REDACTED"));
    diagnostic.set_fragment(None);
    diagnostic
}

/// Read a complete response of at most `max_bytes` (inclusive), rejecting
/// oversized declarations and enforcing the limit incrementally. An overflow
/// reports [`RequestError::Oversized`], naming `label`. Dropping the stream on
/// failure cancels the unread browser `ReadableStream` as well as native
/// response consumption.
pub(crate) async fn read_response_body(
    response: Response,
    max_bytes: usize,
    label: &str,
) -> Result<Vec<u8>> {
    let oversized = || RequestError::Oversized {
        limit: max_bytes,
        label: label.to_owned(),
    };
    if response
        .content_length()
        .is_some_and(|length| length > max_bytes as u64)
    {
        drop(response.bytes_stream());
        return Err(oversized().into());
    }

    let mut body = Vec::new();
    let mut chunks = response.bytes_stream();
    while let Some(chunk) = chunks.try_next().await? {
        if chunk.len() > max_bytes - body.len() {
            return Err(oversized().into());
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// Read a JSON response within `max_bytes` and decode it. An oversized body
/// reports [`RequestError::Oversized`] and an undecodable one
/// [`RequestError::DecodeJson`], both naming `label`.
pub(crate) async fn read_json_body<T: serde::de::DeserializeOwned>(
    response: Response,
    max_bytes: usize,
    label: &str,
) -> Result<T> {
    let body = read_response_body(response, max_bytes, label).await?;
    decode_json_body(&body, label)
}

pub(crate) fn decode_json_body<T: serde::de::DeserializeOwned>(
    body: &[u8],
    label: &str,
) -> Result<T> {
    serde_json::from_slice(body).map_err(|e| {
        RequestError::DecodeJson {
            message: format!("decoding {label}: {e}"),
        }
        .into()
    })
}

/// Decode a content hash as homeservers give it: base64 of the 32-byte blake3
/// digest. Anything else reports [`RequestError::Validation`].
pub(crate) fn content_hash_from_base64(base64: &str) -> Result<Hash> {
    let bytes = STANDARD.decode(base64).map_err(|e| {
        Error::from(RequestError::Validation {
            message: format!("Invalid content_hash base64 encoding: {e}"),
        })
    })?;

    let hash_bytes: [u8; 32] = bytes.try_into().map_err(|bytes: Vec<u8>| {
        Error::from(RequestError::Validation {
            message: format!(
                "content_hash must be exactly 32 bytes, got {} bytes",
                bytes.len()
            ),
        })
    })?;

    Ok(Hash::from_bytes(hash_bytes))
}

/// Parse a delta-seconds `Retry-After` value (RFC 9110). Anything else,
/// including the HTTP-date form the homeserver doesn't send, gives `None`.
/// Public only so the JS bindings share it.
#[doc(hidden)]
pub fn parse_retry_after(value: &str) -> Option<Duration> {
    let value = value.trim_matches([' ', '\t']);
    // `u64::from_str` would also accept a leading `+`.
    if !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    value.parse().ok().map(Duration::from_secs)
}

/// Repeated `Retry-After` headers are ambiguous, so they count as none, as in
/// a browser, which joins them into one unparseable value.
pub(crate) fn retry_after(headers: &HeaderMap) -> Option<Duration> {
    let mut values = headers.get_all(RETRY_AFTER).iter();
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }
    parse_retry_after(value.to_str().ok()?)
}

impl PubkyHttpClient {
    pub(crate) async fn check_http_status(
        &self,
        response: reqwest::Response,
    ) -> Result<reqwest::Response> {
        if response.status().is_success() {
            return Ok(response);
        }
        let status = response.status();
        let retry_after = retry_after(response.headers());
        let message = if self.max_error_body_bytes == 0 {
            // `bytes_stream()` acquires the browser body reader; dropping the unpolled
            // stream cancels the underlying `ReadableStream`.
            drop(response.bytes_stream());
            None
        } else {
            self.read_error_message(response).await.ok()
        }
        .unwrap_or_else(|| Self::status_reason(status));
        Err(Error::from(RequestError::Server {
            status,
            message,
            retry_after,
        }))
    }

    fn status_reason(status: StatusCode) -> String {
        status
            .canonical_reason()
            .unwrap_or("Unknown Error")
            .to_owned()
    }

    async fn read_error_message(&self, response: Response) -> reqwest::Result<String> {
        let limit = self.max_error_body_bytes;
        let mut body = Vec::with_capacity(limit.min(DEFAULT_MAX_ERROR_BODY_BYTES));
        let mut chunks = response.bytes_stream();
        let mut truncated = false;
        while let Some(chunk) = chunks.next().await {
            let chunk = chunk?;
            let remaining = limit - body.len();
            body.extend_from_slice(&chunk[..chunk.len().min(remaining)]);
            if chunk.len() > remaining {
                truncated = true;
                break;
            }
        }
        // Cancel the unread remainder before decoding the captured prefix.
        drop(chunks);

        let body = body.as_slice();
        // Strip a leading UTF-8 BOM on all targets, matching browser Response::text().
        let body = body.strip_prefix("\u{FEFF}".as_bytes()).unwrap_or(body);
        let mut message = String::from_utf8_lossy(body).into_owned();
        if truncated {
            write!(message, "\n[response body truncated at {limit} bytes]")
                .expect("writing to a String cannot fail");
        }
        Ok(message)
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
pub(crate) mod tests;
