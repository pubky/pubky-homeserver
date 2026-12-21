//! Batch read (`PublicStorage.getManyFrom`): its JS types, and the fetch the
//! binding sends itself so the caller's `signal` and `priority` apply.

#[cfg(target_arch = "wasm32")]
use base64::{Engine, engine::general_purpose::STANDARD};
#[cfg(target_arch = "wasm32")]
use js_sys::{Array, Object, Reflect, Uint8Array};
use wasm_bindgen::prelude::*;
#[cfg(target_arch = "wasm32")]
use wasm_bindgen::{JsCast, JsValue};
#[cfg(target_arch = "wasm32")]
use wasm_bindgen_futures::JsFuture;
#[cfg(target_arch = "wasm32")]
use web_sys::{AbortSignal, Request, RequestCredentials, RequestInit, Response};

#[cfg(target_arch = "wasm32")]
use super::utils::{deadline_signal, web_headers};
#[cfg(target_arch = "wasm32")]
use crate::client::http::{js_fetch_with_init, map_fetch_error};
#[cfg(target_arch = "wasm32")]
use crate::js_error::{JsResult, PubkyError, PubkyErrorName};

#[wasm_bindgen(typescript_custom_section)]
const TS_BATCH_READ: &'static str = r#"
/** Fetch options for `PublicStorage.getManyFrom`. */
export interface BatchReadOptions {
  /** Aborts the request, and the reading of its response. */
  signal?: AbortSignal;
  /** Fetch priority. Ignored where the platform has none. */
  priority?: "high" | "low" | "auto";
}

/**
 * What a homeserver reports for one file of a batch read.
 *
 * - `ok`: the file. `contentHash` is the base64 blake3 hash the homeserver
 *   computed, as event streams give it; the SDK does not verify it.
 * - `not_found`: the homeserver has no such file.
 * - `too_large`: larger than the homeserver returns in a batch; read it with
 *   `get`. `contentHash` is absent when the homeserver does not know it.
 * - `deferred`: past the number of files the homeserver reads in one batch;
 *   ask again in another request.
 * - `forbidden`: not publicly readable.
 * - `error`: the homeserver could not read the file, or answered for it in a
 *   way this SDK does not understand.
 */
export type BatchReadItem =
  | { status: "ok"; contentHash: string; contentType: string; content: Uint8Array }
  | { status: "not_found" }
  | { status: "too_large"; contentHash?: string; size: number }
  | { status: "deferred" }
  | { status: "forbidden" }
  | { status: "error" };
"#;

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(typescript_type = "BatchReadOptions")]
    pub type BatchReadOptions;
}

/// Send a prepared batch read with the caller's fetch options.
#[cfg(target_arch = "wasm32")]
pub(super) async fn send(
    request: &reqwest::Request,
    options: Option<BatchReadOptions>,
) -> JsResult<Response> {
    let init = RequestInit::new();
    init.set_method(request.method().as_str());
    // The files are read anonymously.
    init.set_credentials(RequestCredentials::Omit);
    init.set_headers(&web_headers(request)?.into());
    if let Some(body) = request.body().and_then(reqwest::Body::as_bytes) {
        init.set_body(&Uint8Array::from(body));
    }
    let web_request = Request::new_with_str_and_init(request.url().as_str(), &init)?;

    let (signal, priority) = fetch_options(options)?;
    let fetch_init = RequestInit::new();
    let signal = match (signal, deadline_signal(request)) {
        // `AbortSignal.any` is newer than the rest, so it is used only when needed.
        (Some(signal), Some(deadline)) => Some(AbortSignal::any(&Array::of2(&signal, &deadline))),
        (signal, deadline) => signal.or(deadline),
    };
    fetch_init.set_signal(signal.as_ref());
    if let Some(priority) = priority {
        Reflect::set(&fetch_init, &JsValue::from_str("priority"), &priority)?;
    }

    JsFuture::from(js_fetch_with_init(&web_request, &fetch_init))
        .await
        .map_err(map_fetch_error)?
        .dyn_into::<Response>()
        .map_err(Into::into)
}

/// The caller's `signal` and `priority`, checked.
#[cfg(target_arch = "wasm32")]
fn fetch_options(
    options: Option<BatchReadOptions>,
) -> JsResult<(Option<AbortSignal>, Option<JsValue>)> {
    let Some(options) = options
        .map(JsValue::from)
        .filter(|options| !options.is_null())
    else {
        return Ok((None, None));
    };
    let field = |name: &str| -> JsResult<Option<JsValue>> {
        let value = Reflect::get(&options, &JsValue::from_str(name))?;
        Ok((!value.is_undefined() && !value.is_null()).then_some(value))
    };
    let signal = field("signal")?
        .map(|signal| {
            signal.dyn_into::<AbortSignal>().map_err(|_| {
                PubkyError::new(
                    PubkyErrorName::InvalidInput,
                    "signal must be an AbortSignal",
                )
            })
        })
        .transpose()?;
    let priority = field("priority")?;
    if let Some(priority) = &priority
        && !["high", "low", "auto"]
            .iter()
            .any(|known| priority.as_string().as_deref() == Some(known))
    {
        return Err(PubkyError::new(
            PubkyErrorName::InvalidInput,
            "priority must be \"high\", \"low\" or \"auto\"",
        ));
    }
    Ok((signal, priority))
}

/// The items as the `BatchReadItem` objects TypeScript describes.
#[cfg(target_arch = "wasm32")]
pub(super) fn items_to_js(items: Vec<pubky::BatchReadItem>) -> JsResult<Array> {
    items.into_iter().map(item_to_js).collect()
}

#[cfg(target_arch = "wasm32")]
fn item_to_js(item: pubky::BatchReadItem) -> JsResult<JsValue> {
    let object = Object::new();
    let set = |name: &str, value: JsValue| Reflect::set(&object, &JsValue::from_str(name), &value);
    let hash = |hash: &pubky_common::crypto::Hash| JsValue::from(STANDARD.encode(hash.as_bytes()));
    let status = match item {
        pubky::BatchReadItem::Found {
            content_hash,
            content_type,
            content,
        } => {
            set("contentHash", hash(&content_hash))?;
            set("contentType", content_type.into())?;
            set("content", Uint8Array::from(content.as_slice()).into())?;
            "ok"
        }
        pubky::BatchReadItem::NotFound => "not_found",
        pubky::BatchReadItem::TooLarge { content_hash, size } => {
            if let Some(content_hash) = content_hash {
                set("contentHash", hash(&content_hash))?;
            }
            set("size", JsValue::from(size as f64))?;
            "too_large"
        }
        pubky::BatchReadItem::Deferred => "deferred",
        pubky::BatchReadItem::Forbidden => "forbidden",
        // The Rust enum is open; a kind added later is not understood here.
        pubky::BatchReadItem::Failed | _ => "error",
    };
    set("status", status.into())?;
    Ok(object.into())
}
