// js/src/client/storage/public.rs
#[cfg(target_arch = "wasm32")]
use super::batch_read::BatchReadOptions;
use super::stats::ResourceStats;
#[cfg(target_arch = "wasm32")]
use js_sys::Array;
use js_sys::Uint8Array;
use serde::Serialize;
use tsify::Ts;
use wasm_bindgen::prelude::*;
use web_sys::Response;

use crate::js_error::{JsResult, serialize_ts};
use crate::pubky::feature_support_name;
use crate::wrappers::keys::PublicKey;

#[wasm_bindgen(typescript_custom_section)]
const TS_ADDRESS: &'static str =
    r#"export type Address = `pubky${string}/pub/${string}` | `pubky://${string}/pub/${string}`;"#;

/// Read-only public storage using addressed paths (`"pubky<user>/pub/..."`).
#[wasm_bindgen]
pub struct PublicStorage(pub(crate) pubky::PublicStorage);

#[wasm_bindgen]
impl PublicStorage {
    /// Construct PublicStorage using global client (mainline relays).
    #[wasm_bindgen(constructor)]
    pub fn new() -> JsResult<PublicStorage> {
        Ok(PublicStorage(pubky::PublicStorage::new()?))
    }

    /// List a directory. Results are `pubky://<pk><path>` entries.
    ///
    /// @param {Address} address Addressed directory (must end with `/`).
    /// @param {string|null=} cursor Optional suffix or entry (as returned) to start **after**.
    /// @param {boolean=} reverse Default `false`. When `true`, newest/lexicographically-last first.
    /// @param {number=} limit Optional result limit.
    /// @param {boolean=} shallow Default `false`. When `true`, lists only first-level entries.
    /// @returns {Promise<string[]>}
    #[wasm_bindgen]
    pub async fn list(
        &self,
        #[wasm_bindgen(unchecked_param_type = "Address")] address: String,
        cursor: Option<String>,
        reverse: Option<bool>,
        limit: Option<u16>,
        shallow: Option<bool>,
    ) -> JsResult<Vec<String>> {
        let builder = self.0.list(address)?;
        super::utils::apply_list_options(builder, cursor, reverse, limit, shallow).await
    }

    /// Perform a streaming `GET` and expose the raw `Response` object.
    ///
    /// Reading the body can still fail after this resolves, with a `PubkyError` such as
    /// reason `Timeout` (see the README for browser `text()` and `json()`).
    ///
    /// @param {Address} address
    /// @returns {Promise<Response>}
    #[wasm_bindgen]
    pub async fn get(
        &self,
        #[wasm_bindgen(unchecked_param_type = "Address")] address: String,
    ) -> JsResult<Response> {
        let resp = self.0.get(address).await?;
        super::utils::response_to_web_response(resp)
    }

    /// Fetch bytes from an addressed path.
    ///
    /// @param {Address} address
    /// @returns {Promise<Uint8Array>}
    #[wasm_bindgen(js_name = "getBytes")]
    pub async fn get_bytes(
        &self,
        #[wasm_bindgen(unchecked_param_type = "Address")] address: String,
    ) -> JsResult<Uint8Array> {
        let resp = self.0.get(address).await?;
        let bytes = resp.bytes().await?;
        Ok(Uint8Array::from(bytes.as_ref()))
    }

    /// Fetch text from an addressed path as UTF-8 text.
    ///
    /// @param {Address} address
    /// @returns {Promise<string>}
    #[wasm_bindgen(js_name = "getText")]
    pub async fn get_text(
        &self,
        #[wasm_bindgen(unchecked_param_type = "Address")] address: String,
    ) -> JsResult<String> {
        let resp = self.0.get(address).await?;
        Ok(resp.text().await?)
    }

    /// Fetch JSON from an addressed path.
    ///
    /// @param {Address} address `"pubky<user>/pub/.../file.json"` (preferred) or `pubky://<user>/pub/...`.
    /// @returns {Promise<any>}
    #[wasm_bindgen(js_name = "getJson")]
    pub async fn get_json(
        &self,
        #[wasm_bindgen(unchecked_param_type = "Address")] address: String,
    ) -> JsResult<JsValue> {
        let v: serde_json::Value = self.0.get_json(address).await?;
        let ser = serde_wasm_bindgen::Serializer::new().serialize_maps_as_objects(true);
        Ok(v.serialize(&ser)?)
    }

    /// Check if a path exists.
    ///
    /// @param {Address} address
    /// @returns {Promise<boolean>}
    #[wasm_bindgen]
    pub async fn exists(
        &self,
        #[wasm_bindgen(unchecked_param_type = "Address")] address: String,
    ) -> JsResult<bool> {
        Ok(self.0.exists(address).await?)
    }

    /// Get metadata for an address
    ///
    /// @param {Address} address `"pubky<user>/pub/.../file.json"` (preferred) or `pubky://<user>/pub/...`.
    /// @returns {Promise<ResourceStats|undefined>} `undefined` if the resource does not exist.
    /// @throws {PubkyError} On invalid input or transport/server errors.
    #[wasm_bindgen(js_name = "stats")]
    pub async fn stats(
        &self,
        #[wasm_bindgen(unchecked_param_type = "Address")] address: String,
    ) -> JsResult<Option<Ts<ResourceStats>>> {
        match self.0.stats(address).await? {
            Some(stats) => Ok(Some(serialize_ts(&ResourceStats::from(stats))?)),
            None => Ok(None),
        }
    }

    /// Read many small public files from one homeserver in a single request.
    ///
    /// Sends one `QUERY /storage` to `homeserver` and resolves with one item per
    /// address, in the order given. The files may belong to any users of that
    /// homeserver. Unlike `get`, the homeserver is the one named here, not the
    /// one each owner's record points to, so a crawler can read from the
    /// homeserver whose event stream listed the files.
    ///
    /// The call is one request and nothing more: it does not split a long list,
    /// ask again for `deferred` files, fetch `too_large` ones, or fall back to
    /// `get`. Check {@link PublicStorage.batchReadSupport} first.
    ///
    /// @param {PublicKey} homeserver The homeserver to read from.
    /// @param {Address[]} addresses Files, not directories.
    /// @param {BatchReadOptions=} options `signal` and `priority` for the fetch.
    /// @returns {Promise<BatchReadItem[]>}
    /// @throws {PubkyError} What goes wrong with the request, not with one file:
    /// - `RequestError` with `data.reason` `"InvalidRequest"` for an address that
    ///   cannot be sent, and `InvalidInput` for a bad option.
    /// - `RequestError` with `data.statusCode` for a refusal: 429 when rate
    ///   limited, with `data.retryAfter` when the homeserver sent one; an error
    ///   status such as 405 from a homeserver without batch reads; 413 for more
    ///   addresses than it accepts.
    /// - `RequestError` when the homeserver cannot be reached, the request is
    ///   aborted, or the response is over 16 MiB or not a batch read response.
    /// - `PkarrError` when the homeserver's record cannot be resolved.
    /// @example
    /// const items = await pubky.publicStorage.getManyFrom(homeserver, addresses, { signal });
    /// for (const item of items) {
    ///   if (item.status === "ok") console.log(item.content.length);
    /// }
    #[cfg(target_arch = "wasm32")]
    #[wasm_bindgen(js_name = "getManyFrom", unchecked_return_type = "BatchReadItem[]")]
    pub async fn get_many_from(
        &self,
        homeserver: &PublicKey,
        #[wasm_bindgen(unchecked_param_type = "Address[]")] addresses: Vec<String>,
        options: Option<BatchReadOptions>,
    ) -> JsResult<Array> {
        let batch = pubky::BatchReadRequest::new(addresses)?;
        if batch.is_empty() {
            return Ok(Array::new());
        }
        let (request, error_limit) = self
            .0
            .prepare_get_many_from(homeserver.as_inner(), &batch)
            .await?;
        let response = super::batch_read::send(&request, options).await?;
        let response = super::utils::check_web_http_status(response, error_limit).await?;
        let body = super::utils::read_web_body(
            response,
            pubky::MAX_BATCH_READ_BYTES,
            pubky::BATCH_READ_RESPONSE_LABEL,
        )
        .await?;
        super::batch_read::items_to_js(batch.decode(&body)?)
    }

    /// Whether a homeserver serves batch reads, to choose between
    /// {@link PublicStorage.getManyFrom} and one `get` per file.
    ///
    /// `unknown` means the homeserver gave no usable answer, so the check can be
    /// retried. Answers are cached for a short time.
    ///
    /// @param {PublicKey} homeserver
    /// @returns {Promise<"supported" | "unsupported" | "unknown">}
    #[wasm_bindgen(
        js_name = "batchReadSupport",
        unchecked_return_type = "\"supported\" | \"unsupported\" | \"unknown\""
    )]
    pub async fn batch_read_support(&self, homeserver: &PublicKey) -> String {
        feature_support_name(self.0.batch_read_support(homeserver.as_inner()).await).to_owned()
    }
}
