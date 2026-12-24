// js/src/client/storage/session.rs
use js_sys::Uint8Array;
use serde::Serialize;
use tsify::Ts;
use wasm_bindgen::prelude::*;
use web_sys::Response;

use super::stats::ResourceStats;
use crate::js_error::{JsResult, serialize_ts};
#[cfg(target_arch = "wasm32")]
use crate::js_error::{PubkyError, PubkyErrorName};

#[wasm_bindgen(typescript_custom_section)]
const TS_PATH: &'static str = r#"export type Path = `/pub/${string}` | `/priv/${string}`;"#;

/// Read/write storage scoped to **your** session (absolute paths: `/pub/...` or `/priv/...`).
///
/// Failures reject with a {@link PubkyError}. Path validation, transport, and HTTP
/// failures use `RequestError`; only HTTP errors include `data.statusCode`.
/// Automatic grant refresh failures use `CredentialRefreshError`. A refresh
/// HTTP failure has the status in `data.statusCode`, and the wait in seconds
/// in `data.retryAfter` when the server sent a `Retry-After` header. A refresh
/// response over the client's byte limit has `data.reason` set to
/// `"Oversized"`. URL parsing failures
/// use `InvalidInput`. Other credential preparation and reading response bodies
/// can also fail.
///
/// Only {@link SessionStorage.exists} and {@link SessionStorage.stats} treat
/// HTTP 404/410 as missing. Other HTTP failures, including 401/403 and 5xx, reject.
/// Writes require write permission and can fail on directory targets (400),
/// file/directory path conflicts (409), a path someone holds a
/// {@link StorageLock} on (423), or exceeded quotas (507).
#[wasm_bindgen]
pub struct SessionStorage(pub(crate) pubky::SessionStorage);

#[wasm_bindgen]
impl SessionStorage {
    /// List a directory (absolute session path).
    ///
    /// @param {Path} path Must end with `/`.
    /// @param {string|null=} cursor Optional last entry (as returned) to start **after**.
    /// @param {boolean=} reverse Default `false`.
    /// @param {number=} limit Optional result limit.
    /// @param {boolean=} shallow Default `false`.
    /// @returns {Promise<string[]>} `pubky://<pk><path>` entries, or an empty array for an empty page.
    /// @throws {PubkyError} Missing directory (404), invalid cursor (400), invalid response
    /// entries, or shared errors (see {@link SessionStorage}).
    #[wasm_bindgen]
    pub async fn list(
        &self,
        #[wasm_bindgen(unchecked_param_type = "Path")] path: String,
        cursor: Option<String>,
        reverse: Option<bool>,
        limit: Option<u16>,
        shallow: Option<bool>,
    ) -> JsResult<Vec<String>> {
        let builder = self.0.list(path)?;
        super::utils::apply_list_options(builder, cursor, reverse, limit, shallow).await
    }

    /// GET a streaming response for an absolute session path.
    ///
    /// Reading the body can still fail after this resolves, with a `PubkyError` such as
    /// reason `Timeout` (see the README for browser `text()` and `json()`).
    ///
    /// @param {Path} path
    /// @returns {Promise<Response>} A successful response with an unread body.
    /// @throws {PubkyError} Missing resource (404/410) or other request/response errors.
    /// See {@link SessionStorage} for shared errors.
    #[wasm_bindgen]
    pub async fn get(
        &self,
        #[wasm_bindgen(unchecked_param_type = "Path")] path: String,
    ) -> JsResult<Response> {
        let resp = self.0.get(path).await?;
        super::utils::response_to_web_response(resp)
    }

    /// GET bytes from an absolute session path.
    ///
    /// @param {Path} path
    /// @returns {Promise<Uint8Array>} The complete response body.
    /// @throws {PubkyError} Missing resource (404/410) or shared errors (see {@link SessionStorage}).
    #[wasm_bindgen(js_name = "getBytes")]
    pub async fn get_bytes(
        &self,
        #[wasm_bindgen(unchecked_param_type = "Path")] path: String,
    ) -> JsResult<Uint8Array> {
        let resp = self.0.get(path).await?;
        let bytes = resp.bytes().await?;
        Ok(Uint8Array::from(bytes.as_ref()))
    }

    /// GET text from an absolute session path.
    ///
    /// @param {Path} path
    /// @returns {Promise<string>} The complete response body decoded as text.
    /// @throws {PubkyError} Missing resource (404/410) or shared errors (see {@link SessionStorage}).
    #[wasm_bindgen(js_name = "getText")]
    pub async fn get_text(
        &self,
        #[wasm_bindgen(unchecked_param_type = "Path")] path: String,
    ) -> JsResult<String> {
        let resp = self.0.get(path).await?;
        Ok(resp.text().await?)
    }

    /// GET JSON from an absolute session path.
    ///
    /// @param {Path} path
    /// @returns {Promise<any>} The parsed JSON value.
    /// @throws {PubkyError} Missing resource (404/410), JSON parsing/conversion failures,
    /// or shared errors (see {@link SessionStorage}).
    #[wasm_bindgen(js_name = "getJson")]
    pub async fn get_json(
        &self,
        #[wasm_bindgen(unchecked_param_type = "Path")] path: String,
    ) -> JsResult<JsValue> {
        let v: serde_json::Value = self.0.get_json(path).await?;
        let ser = serde_wasm_bindgen::Serializer::new().serialize_maps_as_objects(true);
        Ok(v.serialize(&ser)?)
    }

    /// Check existence with a HEAD request.
    ///
    /// @param {Path} path
    /// @returns {Promise<boolean>} `true` on success; `false` for HTTP 404/410.
    /// @throws {PubkyError} All other failures (see {@link SessionStorage}).
    #[wasm_bindgen]
    pub async fn exists(
        &self,
        #[wasm_bindgen(unchecked_param_type = "Path")] path: String,
    ) -> JsResult<bool> {
        Ok(self.0.exists(path).await?)
    }

    /// Get metadata for an absolute, session-scoped path (e.g. `"/pub/app/file.json"`).
    ///
    /// On success, missing or unparseable metadata headers leave their properties absent.
    ///
    /// @param {Path} path Absolute path under your user (starts with `/`).
    /// @returns {Promise<ResourceStats|undefined>} Metadata on success; `undefined` for HTTP 404/410.
    /// @throws {PubkyError} All other failures (see {@link SessionStorage}).
    #[wasm_bindgen(js_name = "stats")]
    pub async fn stats(
        &self,
        #[wasm_bindgen(unchecked_param_type = "Path")] path: String,
    ) -> JsResult<Option<Ts<ResourceStats>>> {
        match self.0.stats(path).await? {
            Some(stats) => Ok(Some(serialize_ts(&ResourceStats::from(stats))?)),
            None => Ok(None),
        }
    }

    /// Create or replace a file with binary data at an absolute session path.
    ///
    /// @param {Path} path File path; must not end with `/`.
    /// @param {Uint8Array} body
    /// @returns {Promise<void>} Resolves once the homeserver confirmed it stored the
    /// file; a pending or partial write never resolves as success.
    /// @throws {PubkyError} Upload or shared write/request errors (see {@link SessionStorage}).
    #[wasm_bindgen(js_name = "putBytes")]
    pub async fn put_bytes(
        &self,
        #[wasm_bindgen(unchecked_param_type = "Path")] path: String,
        body: &[u8],
    ) -> JsResult<()> {
        self.0.put(path, body.to_vec()).await?;
        Ok(())
    }

    /// Upload a Blob or File without copying its contents into WASM memory.
    ///
    /// @param {Path} path File path; must not end with `/`.
    /// @param {Blob} body A Blob or File to upload.
    /// @returns {Promise<void>} Resolves as {@link SessionStorage.putBytes}.
    /// @throws {PubkyError} `InvalidInput` if body is not a Blob or File;
    /// otherwise upload or shared write/request errors (see {@link SessionStorage}).
    /// @example
    /// await session.storage.putBlob("/pub/example.com/file.bin", file);
    #[cfg(target_arch = "wasm32")]
    #[wasm_bindgen(js_name = "putBlob")]
    pub async fn put_blob(
        &self,
        #[wasm_bindgen(unchecked_param_type = "Path")] path: String,
        body: &web_sys::Blob,
    ) -> JsResult<()> {
        self.put_blob_inner(&path, body, None).await
    }

    /// Create or replace a file with text at an absolute session path.
    ///
    /// @param {Path} path File path; must not end with `/`.
    /// @param {string} body
    /// @returns {Promise<void>} Resolves as {@link SessionStorage.putBytes}.
    /// @throws {PubkyError} Upload or shared write/request errors (see {@link SessionStorage}).
    #[wasm_bindgen(js_name = "putText")]
    pub async fn put_text(
        &self,
        #[wasm_bindgen(unchecked_param_type = "Path")] path: String,
        body: &str,
    ) -> JsResult<()> {
        self.0.put(path, body.as_bytes().to_vec()).await?;
        Ok(())
    }

    /// Create or replace a file with JSON at an absolute session path.
    ///
    /// @param {Path} path File path (e.g. `"/pub/app/data.json"`); must not end with `/`.
    /// @param {any} body JSON-serializable value.
    /// @returns {Promise<void>} Resolves as {@link SessionStorage.putBytes}.
    /// @throws {PubkyError} `InvalidInput` if `body` cannot be converted to JSON;
    /// otherwise serialization, upload, or shared write/request errors (see {@link SessionStorage}).
    #[wasm_bindgen(js_name = "putJson")]
    pub async fn put_json(
        &self,
        #[wasm_bindgen(unchecked_param_type = "Path")] path: String,
        body: JsValue,
    ) -> JsResult<()> {
        let v: serde_json::Value = serde_wasm_bindgen::from_value(body)?;
        self.0.put_json(path, &v).await?;
        Ok(())
    }

    /// Delete a file. Directory targets are unsupported.
    ///
    /// @param {Path} path File path; must not end with `/`.
    /// @returns {Promise<void>} Resolves once the homeserver confirmed the file is
    /// deleted.
    /// @throws {PubkyError} Missing file (404), directory target (400), or shared errors
    /// (see {@link SessionStorage}).
    #[wasm_bindgen]
    pub async fn delete(
        &self,
        #[wasm_bindgen(unchecked_param_type = "Path")] path: String,
    ) -> JsResult<()> {
        self.0.delete(path).await?;
        Ok(())
    }
}

#[cfg(target_arch = "wasm32")]
impl SessionStorage {
    pub(super) async fn put_blob_inner(
        &self,
        path: &str,
        body: &web_sys::Blob,
        if_header: Option<&str>,
    ) -> JsResult<()> {
        if !body.is_instance_of::<web_sys::Blob>() {
            return Err(PubkyError::new(
                PubkyErrorName::InvalidInput,
                "body must be a Blob or File",
            ));
        }
        let mut retried = false;
        loop {
            let (request, limit) = self.0.prepare_blob_put(path).await?;
            let response = super::utils::send_blob_put(&request, body, if_header).await?;
            if !retried && response.status() == 401 && self.0.retry_blob_put(&request).await? {
                retried = true;
                continue;
            }
            super::utils::check_web_http_status(response, limit).await?;
            return Ok(());
        }
    }
}
