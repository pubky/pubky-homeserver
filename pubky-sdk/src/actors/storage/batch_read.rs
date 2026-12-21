use std::collections::HashMap;

use base64::{Engine, engine::general_purpose::STANDARD};
use pubky_common::{constants::features::BATCH_READ, crypto::Hash};
use reqwest::{Method, RequestBuilder, header::CONTENT_TYPE};
use serde::Deserialize;
use url::Url;

use super::core::PublicStorage;
use super::resource::{IntoPubkyResource, PubkyResource, invalid};
use crate::util::{content_hash_from_base64, decode_json_body, read_response_body};
use crate::{FeatureSupport, PublicKey, Result, cross_log};

/// Maximum size, inclusive, of a batch read response. A client-side bound:
/// with the homeserver's default limits a full response is about 0.6 MiB, so
/// this leaves room for operators that raise them.
#[doc(hidden)]
pub const MAX_BATCH_READ_BYTES: usize = 16 * 1024 * 1024;
#[doc(hidden)]
pub const BATCH_READ_RESPONSE_LABEL: &str = "Batch read response";

/// What a homeserver reports for one file of a
/// [batch read](PublicStorage::get_many_from).
///
/// Homeservers may add statuses; one this SDK does not know is reported as
/// [`Self::Failed`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum BatchReadItem {
    /// The file, with its content.
    Found {
        /// Blake3 hash of `content` as the homeserver computed it. The SDK
        /// does not verify it.
        content_hash: Hash,
        /// Media type the homeserver stores for the file.
        content_type: String,
        /// The whole file.
        content: Vec<u8>,
    },
    /// The homeserver has no such file.
    NotFound,
    /// The file is larger than the homeserver returns in a batch. Read it with
    /// [`PublicStorage::get`].
    TooLarge {
        /// Blake3 hash of the file. `None` when the homeserver does not know it.
        content_hash: Option<Hash>,
        /// Size of the file in bytes.
        size: u64,
    },
    /// The request named more files than the homeserver reads in one batch, and
    /// this one was past the limit. Ask for it again in another request.
    Deferred,
    /// The file is not publicly readable.
    Forbidden,
    /// The homeserver could not read the file, or answered for it in a way this
    /// SDK does not understand.
    Failed,
}

/// The files of one batch read: writes the request body and reads the
/// response. Public only so the JS bindings can send the request themselves.
#[doc(hidden)]
#[derive(Debug)]
pub struct BatchReadRequest {
    resources: Vec<PubkyResource>,
}

impl BatchReadRequest {
    /// # Errors
    /// Returns [`RequestError::Validation`](crate::errors::RequestError::Validation)
    /// for an address that names a
    /// directory or contains a line break, and the address's own error when
    /// it does not parse.
    pub fn new<A: IntoPubkyResource>(addresses: impl IntoIterator<Item = A>) -> Result<Self> {
        let resources = addresses
            .into_iter()
            .map(|address| {
                let resource = address.into_pubky_resource()?;
                let path = resource.path.as_str();
                if path.ends_with('/') {
                    return Err(invalid("a batch read takes files, not directories"));
                }
                // The request names one file per line.
                if path.contains(['\n', '\r']) {
                    return Err(invalid("a batch read path cannot contain a line break"));
                }
                Ok(resource)
            })
            .collect::<Result<_>>()?;
        Ok(Self { resources })
    }

    /// Whether no file was asked for, so there is nothing to send.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.resources.is_empty()
    }

    /// One `pubky://` URI per line, the spelling the homeserver answers with.
    fn body(&self) -> String {
        let uris: Vec<String> = self
            .resources
            .iter()
            .map(PubkyResource::to_pubky_url)
            .collect();
        uris.join("\n")
    }

    /// One item per requested address, in the order asked. The homeserver
    /// answers once per distinct file, so a repeated address repeats its item,
    /// and a file it left out is [`BatchReadItem::Failed`].
    ///
    /// # Errors
    /// Returns [`RequestError::DecodeJson`](crate::errors::RequestError::DecodeJson)
    /// when `body` is not a batch read response.
    pub fn decode(&self, body: &[u8]) -> Result<Vec<BatchReadItem>> {
        let response: BatchReadResponse = decode_json_body(body, BATCH_READ_RESPONSE_LABEL)?;
        let mut answered: HashMap<String, BatchReadItem> = response
            .items
            .into_iter()
            .map(|mut item| (std::mem::take(&mut item.uri), BatchReadItem::from(item)))
            .collect();
        let mut items: Vec<BatchReadItem> = Vec::with_capacity(self.resources.len());
        // Where each file's item went, so only a repeated address copies one.
        let mut placed: HashMap<String, usize> = HashMap::new();
        for resource in &self.resources {
            let uri = resource.to_pubky_url();
            let item = if let Some(&index) = placed.get(&uri) {
                items[index].clone()
            } else {
                let item = answered.remove(&uri).unwrap_or(BatchReadItem::Failed);
                placed.insert(uri, items.len());
                item
            };
            items.push(item);
        }
        Ok(items)
    }
}

#[derive(Deserialize)]
struct BatchReadResponse {
    items: Vec<ResponseItem>,
}

/// An item of any status: each status uses some of the fields.
#[derive(Deserialize)]
struct ResponseItem {
    uri: String,
    status: String,
    content_hash: Option<String>,
    content_type: Option<String>,
    size: Option<u64>,
    /// Base64 of the file.
    body: Option<String>,
}

impl From<ResponseItem> for BatchReadItem {
    fn from(item: ResponseItem) -> Self {
        match item.status.as_str() {
            "ok" => found(item).unwrap_or(Self::Failed),
            "not_found" => Self::NotFound,
            "too_large" => item.size.map_or(Self::Failed, |size| Self::TooLarge {
                content_hash: item
                    .content_hash
                    .as_deref()
                    .and_then(|hash| content_hash_from_base64(hash).ok()),
                size,
            }),
            "deferred" => Self::Deferred,
            "forbidden" => Self::Forbidden,
            _ => Self::Failed,
        }
    }
}

/// `None` when an `ok` item lacks a field or one does not decode.
fn found(item: ResponseItem) -> Option<BatchReadItem> {
    Some(BatchReadItem::Found {
        content_hash: content_hash_from_base64(&item.content_hash?).ok()?,
        content_type: item.content_type?,
        content: STANDARD.decode(item.body?).ok()?,
    })
}

impl PublicStorage {
    /// Read many small public files from one homeserver in a single request.
    ///
    /// Sends one `QUERY /storage` to `homeserver` and returns one
    /// [`BatchReadItem`] per address, in the order given. The files may belong
    /// to any users of that homeserver. Unlike [`Self::get`], the homeserver is
    /// the one named here, not the one each owner's record points to, so a
    /// crawler can read from the homeserver whose event stream listed the files.
    ///
    /// The call is one request and nothing more: it does not split a long list,
    /// ask again for [`Deferred`](BatchReadItem::Deferred) files, fetch
    /// [`TooLarge`](BatchReadItem::TooLarge) ones, or fall back to [`Self::get`].
    /// Check [`Self::batch_read_support`] first; a homeserver without the
    /// feature refuses the request.
    ///
    /// # Example
    /// ```no_run
    /// use pubky::{BatchReadItem, Pubky, PublicKey};
    ///
    /// # async fn example(homeserver: PublicKey, user: PublicKey) -> pubky::Result<()> {
    /// let public = Pubky::new()?.public_storage();
    /// let addresses = [
    ///     (&user, "/pub/my.app/a.json"),
    ///     (&user, "/pub/my.app/b.json"),
    /// ];
    /// for item in public.get_many_from(&homeserver, addresses).await? {
    ///     if let BatchReadItem::Found { content, .. } = item {
    ///         println!("{} bytes", content.len());
    ///     }
    /// }
    /// # Ok(()) }
    /// ```
    ///
    /// # Errors
    /// What goes wrong with one file is its [`BatchReadItem`]; what goes wrong
    /// with the request fails the call:
    /// - [`RequestError::Validation`](crate::errors::RequestError::Validation)
    ///   for an address that names a directory or
    ///   contains a line break, before anything is sent.
    /// - [`RequestError::Server`](crate::errors::RequestError::Server) for a
    ///   non-success status: 429 when rate limited, with
    ///   [`retry_after`](crate::errors::RequestError::retry_after) when the
    ///   homeserver sent one; an error status such as 405 from a homeserver
    ///   without batch reads; 413 for more addresses than it accepts in one
    ///   request; 400 for a path it does not accept.
    /// - [`RequestError::Transport`](crate::errors::RequestError::Transport)
    ///   when the homeserver cannot be reached. In a
    ///   browser, a homeserver whose record cannot be resolved is
    ///   [`Error::Pkarr`](crate::Error::Pkarr).
    /// - [`RequestError::Oversized`](crate::errors::RequestError::Oversized)
    ///   for a response over 16 MiB, and
    ///   [`RequestError::DecodeJson`](crate::errors::RequestError::DecodeJson)
    ///   for one that is not a batch read response.
    pub async fn get_many_from<A: IntoPubkyResource>(
        &self,
        homeserver: &PublicKey,
        addresses: impl IntoIterator<Item = A>,
    ) -> Result<Vec<BatchReadItem>> {
        let batch = BatchReadRequest::new(addresses)?;
        if batch.is_empty() {
            return Ok(Vec::new());
        }
        let request = self.batch_read_request(homeserver, &batch).await?;
        let response = self.client.check_http_status(request.send().await?).await?;
        let body =
            read_response_body(response, MAX_BATCH_READ_BYTES, BATCH_READ_RESPONSE_LABEL).await?;
        batch.decode(&body)
    }

    /// Whether `homeserver` serves batch reads, so a caller can choose between
    /// [`Self::get_many_from`] and one [`Self::get`] per file.
    ///
    /// [`FeatureSupport::Unknown`] means the homeserver gave no usable answer,
    /// so the check can be retried. Answers are cached for a short time.
    pub async fn batch_read_support(&self, homeserver: &PublicKey) -> FeatureSupport {
        self.client
            .features
            .support(&self.client, homeserver, BATCH_READ)
            .await
    }

    /// Prepare a batch read for the JS binding, which sends it with the
    /// caller's fetch options.
    ///
    /// Returns the request and the error-body byte limit.
    ///
    /// # Errors
    /// Propagates homeserver resolution errors.
    #[cfg(target_arch = "wasm32")]
    #[doc(hidden)]
    pub async fn prepare_get_many_from(
        &self,
        homeserver: &PublicKey,
        batch: &BatchReadRequest,
    ) -> Result<(reqwest::Request, usize)> {
        let request = self.batch_read_request(homeserver, batch).await?;
        Ok((request.build()?, self.client.max_error_body_bytes))
    }

    /// The files are read anonymously, so the request carries no credentials.
    async fn batch_read_request(
        &self,
        homeserver: &PublicKey,
        batch: &BatchReadRequest,
    ) -> Result<RequestBuilder> {
        let method = Method::from_bytes(b"QUERY").expect("QUERY is a valid HTTP method");
        let url = Url::parse(&format!("https://{}/storage", homeserver.z32()))?;
        cross_log!(debug, "Public storage {} request {}", method, url);
        Ok(self
            .client
            .cross_request_anonymous(method, url)
            .await?
            .header(CONTENT_TYPE, "text/plain")
            .body(batch.body()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Error, Keypair, errors::RequestError};

    fn hash_base64(content: &[u8]) -> String {
        STANDARD.encode(pubky_common::crypto::hash(content).as_bytes())
    }

    #[test]
    fn items_follow_the_requested_order_and_repeat_for_repeated_addresses() {
        let user = Keypair::random().public_key();
        let batch = BatchReadRequest::new([
            (&user, "/pub/b.txt"),
            (&user, "/pub/a.txt"),
            (&user, "/pub/b.txt"),
        ])
        .unwrap();
        assert_eq!(
            batch.body(),
            format!(
                "pubky://{0}/pub/b.txt\npubky://{0}/pub/a.txt\npubky://{0}/pub/b.txt",
                user.z32()
            )
        );

        // Answered in another order, once per distinct file.
        let response = serde_json::json!({ "items": [
            { "uri": format!("pubky://{}/pub/a.txt", user.z32()), "status": "not_found" },
            {
                "uri": format!("pubky://{}/pub/b.txt", user.z32()),
                "status": "ok",
                "content_hash": hash_base64(b"b"),
                "content_type": "text/plain",
                "size": 1,
                "body": STANDARD.encode(b"b"),
            },
        ]});

        let found = BatchReadItem::Found {
            content_hash: pubky_common::crypto::hash(b"b"),
            content_type: "text/plain".to_string(),
            content: b"b".to_vec(),
        };
        assert_eq!(
            batch.decode(response.to_string().as_bytes()).unwrap(),
            vec![found.clone(), BatchReadItem::NotFound, found]
        );
    }

    #[test]
    fn every_status_is_decoded() {
        let hash = hash_base64(b"large");
        let user = Keypair::random().public_key();
        let batch = BatchReadRequest::new([(&user, "/pub/file")]).unwrap();
        for (mut item, expected) in [
            (
                serde_json::json!({ "status": "too_large", "content_hash": hash, "size": 9000 }),
                BatchReadItem::TooLarge {
                    content_hash: Some(pubky_common::crypto::hash(b"large")),
                    size: 9000,
                },
            ),
            (
                serde_json::json!({ "status": "too_large", "size": 9000 }),
                BatchReadItem::TooLarge {
                    content_hash: None,
                    size: 9000,
                },
            ),
            (
                serde_json::json!({ "status": "deferred" }),
                BatchReadItem::Deferred,
            ),
            (
                serde_json::json!({ "status": "forbidden" }),
                BatchReadItem::Forbidden,
            ),
            (
                serde_json::json!({ "status": "error" }),
                BatchReadItem::Failed,
            ),
            // A status added after this SDK was written.
            (
                serde_json::json!({ "status": "moved", "location": "elsewhere" }),
                BatchReadItem::Failed,
            ),
            // An `ok` item that cannot be decoded fails alone.
            (
                serde_json::json!({ "status": "ok", "content_hash": hash, "content_type": "text/plain", "size": 1, "body": "not base64!" }),
                BatchReadItem::Failed,
            ),
            (
                serde_json::json!({ "status": "ok", "content_type": "text/plain", "size": 1, "body": "" }),
                BatchReadItem::Failed,
            ),
        ] {
            item["uri"] = format!("pubky://{}/pub/file", user.z32()).into();
            let response = serde_json::json!({ "items": [item.clone()] });

            assert_eq!(
                batch.decode(response.to_string().as_bytes()).unwrap(),
                vec![expected],
                "{item}"
            );
        }
    }

    #[test]
    fn a_file_the_response_leaves_out_has_failed() {
        let user = Keypair::random().public_key();
        let batch = BatchReadRequest::new([(&user, "/pub/file")]).unwrap();

        assert_eq!(
            batch.decode(br#"{"items":[]}"#).unwrap(),
            vec![BatchReadItem::Failed]
        );
    }

    #[test]
    fn a_response_that_is_not_a_batch_read_fails_the_call() {
        let user = Keypair::random().public_key();
        let batch = BatchReadRequest::new([(&user, "/pub/file")]).unwrap();

        let error = batch.decode(b"<html>").unwrap_err();

        assert!(
            matches!(error, Error::Request(RequestError::DecodeJson { .. })),
            "{error:?}"
        );
    }

    #[test]
    fn addresses_that_would_corrupt_the_request_are_refused() {
        let user = Keypair::random().public_key();
        for path in ["/pub/dir/", "/pub/a\npubky://other/pub/b", "/pub/a\rb"] {
            let error = BatchReadRequest::new([(&user, path)]).unwrap_err();

            assert!(
                matches!(error, Error::Request(RequestError::Validation { .. })),
                "{path:?}: {error:?}"
            );
        }
    }
}
