use crate::js_error::{JsResult, PubkyError};
use futures_util::StreamExt;
use js_sys::Uint8Array;
#[cfg(target_arch = "wasm32")]
use wasm_bindgen::JsCast;
use wasm_bindgen::JsValue;
#[cfg(target_arch = "wasm32")]
use wasm_bindgen_futures::JsFuture;
use wasm_streams::ReadableStream;
#[cfg(target_arch = "wasm32")]
use web_sys::{AbortSignal, Request, RequestCredentials, RequestInit};
use web_sys::{Headers, Response, ResponseInit};

#[cfg(target_arch = "wasm32")]
use crate::client::http::{js_fetch_with_init, map_fetch_error};
#[cfg(target_arch = "wasm32")]
use crate::js_error::PubkyErrorName;

pub(crate) async fn apply_list_options(
    mut builder: pubky::ListBuilder<'_>,
    cursor: Option<String>,
    reverse: Option<bool>,
    limit: Option<u16>,
    shallow: Option<bool>,
) -> JsResult<Vec<String>> {
    if let Some(cursor) = cursor {
        builder = builder.cursor(&cursor);
    }
    if let Some(reverse) = reverse {
        builder = builder.reverse(reverse);
    }
    if let Some(limit) = limit {
        builder = builder.limit(limit);
    }
    if let Some(shallow) = shallow {
        builder = builder.shallow(shallow);
    }

    let entries = builder.send().await?;
    let urls = entries
        .into_iter()
        .map(|entry| entry.to_pubky_url())
        .collect();
    Ok(urls)
}

pub(crate) fn response_to_web_response(resp: reqwest::Response) -> JsResult<Response> {
    let status = resp.status();
    let headers_map = resp.headers().clone();

    let stream = resp.bytes_stream().map(|chunk| match chunk {
        Ok(bytes) => Ok(JsValue::from(Uint8Array::from(bytes.as_ref()))),
        // A `PubkyError`, so a body cut short by the request deadline keeps its reason.
        Err(err) => Err(PubkyError::from(err).into()),
    });

    let readable_stream = ReadableStream::from_stream(stream);
    let web_stream = readable_stream.into_raw();

    let js_headers = Headers::new()?;
    for (name, value) in headers_map.iter() {
        let value_str = value
            .to_str()
            .map_err(|_| JsValue::from_str("invalid header value"))?;
        js_headers.append(name.as_str(), value_str)?;
    }

    let init = ResponseInit::new();
    init.set_status(status.as_u16());
    if let Some(reason) = status.canonical_reason() {
        init.set_status_text(reason);
    }
    let headers_value: JsValue = js_headers.into();
    init.set_headers(&headers_value);

    Response::new_with_opt_readable_stream_and_init(Some(&web_stream), &init).map_err(Into::into)
}

#[cfg(target_arch = "wasm32")]
pub(crate) async fn send_blob_put(
    request: &reqwest::Request,
    body: &web_sys::Blob,
    if_header: Option<&str>,
) -> JsResult<Response> {
    let headers = web_headers(request)?;
    if let Some(value) = if_header {
        headers.set("If", value)?;
    }
    let init = RequestInit::new();
    init.set_method("PUT");
    init.set_credentials(RequestCredentials::Include);
    init.set_headers(&headers);
    init.set_body(body);
    let put_request = Request::new_with_str_and_init(request.url().as_str(), &init)?;
    let fetch_init = RequestInit::new();
    fetch_init.set_signal(deadline_signal(request).as_ref());
    JsFuture::from(js_fetch_with_init(&put_request, &fetch_init))
        .await
        .map_err(map_fetch_error)?
        .dyn_into::<Response>()
        .map_err(Into::into)
}

/// A fetch the binding sends itself bypasses reqwest, so this carries over the
/// client's request deadline.
#[cfg(target_arch = "wasm32")]
pub(crate) fn deadline_signal(request: &reqwest::Request) -> Option<AbortSignal> {
    request.timeout().map(|timeout| {
        // `build()` rejects timeouts above `PubkyHttpClientBuilder::MAX_REQUEST_TIMEOUT`
        // (`i32::MAX` ms), so the fallback is never used.
        let timeout_ms = u32::try_from(timeout.as_millis()).unwrap_or(u32::MAX);
        AbortSignal::timeout_with_u32(timeout_ms)
    })
}

/// The headers of a prepared request, for a fetch the binding sends itself.
#[cfg(target_arch = "wasm32")]
pub(crate) fn web_headers(request: &reqwest::Request) -> JsResult<Headers> {
    let headers = Headers::new()?;
    for (name, value) in request.headers() {
        let value = value
            .to_str()
            .map_err(|error| PubkyError::new(PubkyErrorName::RequestError, error))?;
        headers.append(name.as_str(), value)?;
    }
    Ok(headers)
}

/// Read a whole response of at most `limit` bytes (inclusive). An overflow
/// reports `RequestError::Oversized`, naming `label`, and cancels the rest.
#[cfg(target_arch = "wasm32")]
pub(crate) async fn read_web_body(
    response: Response,
    limit: usize,
    label: &str,
) -> JsResult<Vec<u8>> {
    let Some(body) = response.body() else {
        return Ok(Vec::new());
    };
    let mut chunks = ReadableStream::from_raw(body)
        .try_into_stream()
        .map_err(|(error, _)| map_fetch_error(error.into()))?;
    let mut read = Vec::new();
    while let Some(chunk) = chunks.next().await {
        let chunk = Uint8Array::new(&chunk.map_err(map_fetch_error)?);
        if chunk.length() as usize > limit - read.len() {
            return Err(pubky::Error::from(pubky::errors::RequestError::Oversized {
                limit,
                label: label.to_owned(),
            })
            .into());
        }
        read.extend_from_slice(&chunk.to_vec());
    }
    Ok(read)
}

/// Returns a successful response, as `PubkyHttpClient::check_http_status` does.
#[cfg(target_arch = "wasm32")]
pub(crate) async fn check_web_http_status(
    response: web_sys::Response,
    limit: usize,
) -> JsResult<Response> {
    let status = reqwest::StatusCode::from_u16(response.status())
        .map_err(|error| PubkyError::new(PubkyErrorName::RequestError, error))?;
    if status.is_success() {
        return Ok(response);
    }
    // A browser joins repeated headers into one value, which then fails to parse.
    let retry_after = response
        .headers()
        .get("retry-after")
        .ok()
        .flatten()
        .and_then(|value| pubky::parse_retry_after(&value));
    let message = read_error_message(response, limit)
        .await
        .unwrap_or_else(|| {
            status
                .canonical_reason()
                .unwrap_or("Unknown Error")
                .to_owned()
        });
    Err(pubky::Error::from(pubky::errors::RequestError::Server {
        status,
        message,
        retry_after,
    })
    .into())
}

#[cfg(target_arch = "wasm32")]
async fn read_error_message(response: Response, limit: usize) -> Option<String> {
    let Some(body) = response.body() else {
        return (limit > 0).then(String::new);
    };
    let mut chunks = ReadableStream::from_raw(body).try_into_stream().ok()?;
    if limit == 0 {
        return None;
    }

    let mut captured = Vec::new();
    let mut truncated = false;
    while let Some(chunk) = chunks.next().await {
        let chunk = Uint8Array::new(&chunk.ok()?);
        let remaining = limit - captured.len();
        let count = (chunk.length() as usize).min(remaining);
        captured.extend_from_slice(&chunk.subarray(0, count as u32).to_vec());
        if chunk.length() as usize > remaining {
            truncated = true;
            break;
        }
    }
    drop(chunks);

    let captured = captured.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&captured);
    let mut message = String::from_utf8_lossy(captured).into_owned();
    if truncated {
        message.push_str(&format!("\n[response body truncated at {limit} bytes]"));
    }
    Some(message)
}

#[cfg(all(test, target_arch = "wasm32"))]
mod tests {
    use super::*;
    use wasm_bindgen_test::wasm_bindgen_test;

    #[wasm_bindgen_test]
    async fn status_errors_keep_retry_after() {
        for (header, expected) in [(Some("7"), Some(7)), (None, None), (Some("soon"), None)] {
            let headers = Headers::new().unwrap();
            if let Some(value) = header {
                headers.set("Retry-After", value).unwrap();
            }
            let init = ResponseInit::new();
            init.set_status(429);
            init.set_headers(&headers);
            let response = Response::new_with_opt_str_and_init(None, &init).unwrap();

            let error = check_web_http_status(response, 0).await.unwrap_err();
            let data = error.data.unwrap();
            assert_eq!(data["statusCode"], 429, "{header:?}");
            assert_eq!(data["retryAfter"].as_u64(), expected, "{header:?}");
        }
    }
}
