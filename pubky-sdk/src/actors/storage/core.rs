use crate::PublicKey;
use crate::actors::session::credential::SessionCredential;
use reqwest::{Method, RequestBuilder, Response};
use std::sync::Arc;
use url::Url;

use super::resource::{IntoPubkyResource, IntoResourcePath, PubkyResource};
use crate::{PubkyHttpClient, PubkySession, Result, cross_log};

/// Read and write **your own data** with simple path-based operations (authenticated).
///
/// Obtained via [`PubkySession::storage()`]. The user is implied by the session —
/// you only supply **absolute paths** (e.g. `"/pub/my.app/file.txt"`).
/// Grant-backed requests always use the homeserver that issued the session bearer.
///
/// # Request failures
///
/// Invalid paths return [`Validation`](crate::errors::RequestError::Validation) inside [`crate::Error::Request`];
/// URL parsing returns [`crate::Error::Parse`]. Automatic grant refresh failures
/// return [`crate::Error::CredentialRefresh`]; its secret-safe payload retains
/// an optional refresh HTTP status. Homeserver resolution, other credential
/// preparation, and transport errors propagate.
///
/// Non-success HTTP statuses return [`Server`](crate::errors::RequestError::Server) with the status and
/// server message, including authentication/permission failures (401/403) and 5xx.
/// Only [`exists`](Self::exists) and [`stats`](Self::stats) treat 404/410 as missing.
///
/// # Path conventions
///
/// - Paths under `/pub/` are **publicly readable** by anyone via [`PublicStorage`].
/// - Paths under `/priv/` are **private** to the signed-in user.
/// - Paths are plain names, such as `"/pub/my.app/My File.txt"`; see [`ResourcePath`](crate::ResourcePath).
///
/// # Example
///
/// ```no_run
/// # async fn example(session: pubky::PubkySession) -> pubky::Result<()> {
/// let storage = session.storage();
///
/// // Write
/// storage.put("/pub/my.app/hello.txt", "world").await?;
///
/// // Read
/// let body = storage.get("/pub/my.app/hello.txt").await?.text().await?;
///
/// // Check existence
/// let exists = storage.exists("/pub/my.app/hello.txt").await?;
///
/// // Metadata (content-length, content-type, etag, last-modified)
/// if let Some(stats) = storage.stats("/pub/my.app/hello.txt").await? {
///     println!("size: {:?}", stats.content_length);
/// }
///
/// // List a directory (path must end with `/`)
/// let entries = storage.list("/pub/my.app/")?.limit(50).send().await?;
///
/// // Delete
/// storage.delete("/pub/my.app/hello.txt").await?;
/// # Ok(()) }
/// ```
#[derive(Debug, Clone)]
pub struct SessionStorage {
    pub(crate) client: PubkyHttpClient,
    pub(crate) user: PublicKey,
    /// Cloned credential — sharing the same `Arc<dyn SessionCredential>` as
    /// the parent session is cheap and gives the storage layer access to the
    /// latest authentication material (with auto-refresh for grant credentials).
    pub(crate) credential: Arc<dyn SessionCredential>,
}

impl SessionStorage {
    /// Construct from an existing session.
    ///
    /// Equivalent to `session.storage()`.
    #[must_use]
    pub fn new(session: &PubkySession) -> Self {
        Self {
            client: session.client.clone(),
            user: session.info().public_key().clone(),
            credential: Arc::clone(session.credential()),
        }
    }

    /// Convenience: unauthenticated public reader using the same client.
    #[must_use]
    pub fn public(&self) -> PublicStorage {
        PublicStorage {
            client: self.client.clone(),
        }
    }

    /// Build a request for this storage.
    ///
    /// Paths are **absolute** (session-scoped).
    /// Authentication is attached by `send`, after the caller has set the body and headers.
    pub(crate) async fn request<P: IntoResourcePath>(
        &self,
        method: Method,
        path: P,
    ) -> Result<RequestBuilder> {
        let resource = PubkyResource::new(self.user.clone(), path)?;
        let url = resource.to_transport_url()?;
        cross_log!(debug, "Session storage {} request {}", method, url);
        session_storage_request(&self.client, self.credential.as_ref(), method, url).await
    }

    /// Attach credentials and keep their coordination lock through the send.
    pub(crate) async fn send(&self, rb: RequestBuilder) -> Result<Response> {
        self.credential.send(rb, &self.client).await
    }
}

/// Keep the storage owner in the path while routing through the credential's issuer.
pub(super) async fn session_storage_request(
    client: &PubkyHttpClient,
    credential: &dyn SessionCredential,
    method: Method,
    mut url: Url,
) -> Result<RequestBuilder> {
    if let Some(homeserver) = credential.bound_homeserver().await {
        url.set_host(Some(&homeserver.z32()))?;
    }
    client.cross_request(method, url).await
}

/// Read **anyone's public data** without signing in (unauthenticated).
///
/// No keys or session needed. Accepts **addressed resources** that pair a user's
/// public key with an absolute path. Supported address formats:
/// - `"pubky://<z32-pubkey>/pub/..."` (canonical)
/// - `"pubky<z32-pubkey>/pub/..."` (compact)
/// - `(PublicKey, "/pub/...")` tuple
///
/// Writes are not available — use [`SessionStorage`] for that.
///
/// # Example
///
/// ```no_run
/// use pubky::{Pubky, PublicKey};
///
/// # async fn example() -> pubky::Result<()> {
/// let pubky = Pubky::new()?;
/// let user: PublicKey = "o1gg96ewuojmopcjbz8895478wdtxtzzuxnfjjz8o8e77csa1ngo"
///     .parse().unwrap();
///
/// let public = pubky.public_storage();
///
/// // Read a file
/// let body = public
///     .get(format!("pubky://{}/pub/pubky.app/profile.json", user.z32()))
///     .await?
///     .text().await?;
///
/// // Or use a tuple
/// let exists = public.exists((&user, "/pub/pubky.app/profile.json")).await?;
///
/// // List a directory
/// let entries = public
///     .list(format!("pubky://{}/pub/pubky.app/", user.z32()))?
///     .shallow(true)
///     .send().await?;
/// # Ok(()) }
/// ```
#[derive(Debug, Clone)]
pub struct PublicStorage {
    pub(crate) client: PubkyHttpClient,
}

impl PublicStorage {
    /// Create a public (unauthenticated) storage handle using a new client.
    ///
    /// Tip: If you already have a `Pubky` facade, prefer `pubky.public_storage()`
    /// to reuse its underlying client and configuration.
    ///
    /// # Errors
    /// - Returns [`crate::errors::Error`] if the underlying [`PubkyHttpClient`] cannot be constructed.
    pub fn new() -> Result<Self> {
        Ok(Self {
            client: PubkyHttpClient::new()?,
        })
    }

    /// Build a request for this public storage (no cookies).
    pub(crate) async fn request<A: IntoPubkyResource>(
        &self,
        method: Method,
        addr: A,
    ) -> Result<RequestBuilder> {
        let resource: PubkyResource = addr.into_pubky_resource()?;
        let url = resource.to_transport_url()?;
        cross_log!(debug, "Public storage {} request {}", method, url);
        self.client.cross_request(method, url).await
    }
}
