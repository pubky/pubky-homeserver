//! Homeserver inbox: send small pings to other users, and receive your own.
//!
//! **Experimental:** expect breaking changes in any release. See
//! [the inbox guide](https://github.com/pubky/pubky-homeserver/blob/main/docs/INBOX.md).
//!
//! A ping is a wake-up signal with an optional payload of at most 512 bytes,
//! usually pointing to new content elsewhere. The recipient's homeserver
//! stores the payload as you send it, so encrypt it if it's private.
//!
//! An app opens an inbox in a directory of the user's storage with
//! [`Inbox::open`], for example `/pub/example.com/`, which writes a `.inbox`
//! file there. Senders then ping that directory. The inbox is scoped like the
//! file: sending needs write capability on it, fetching read capability, and
//! acknowledging write capability, so each app sees only its own pings. Each
//! sender holds at most one pending ping per inbox; a newer one replaces it.
//!
//! - **Receive** with your own session: [`PubkySession::inbox`] returns an
//!   [`Inbox`] that opens and closes inboxes, and fetches and acknowledges the
//!   pings your capabilities cover.
//! - **Send** with [`Inbox::send`]. It finds the recipient's homeserver, signs
//!   in there as a sender with a proof from your grant, and sends. You don't
//!   need an account there. Sender sessions are kept in memory, one per
//!   homeserver, and renewed when they end.
//!
//! [`InboxSender`] is the lower-level sender session, for apps that manage
//! sign-ins themselves.
//!
//! This module is a thin client of the HTTP API. Retries and an outgoing queue
//! are up to your application; see `docs/INBOX.md`.
//!
//! Errors from the homeserver arrive as
//! [`RequestError::Server`](crate::errors::RequestError::Server). Its message
//! holds the JSON error body, whose `error.code`, for example `inbox_full`,
//! says what to do next; `retry_after` carries the `Retry-After` delay.

use std::{collections::HashMap, sync::Arc, time::Duration};

use pubky_common::crypto::PublicKey;
use reqwest::{Method, Response, StatusCode, Url};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::Mutex;

use crate::{
    Pkdns, PubkyHttpClient, PubkySession, Result,
    client::user_endpoint_url,
    errors::{Error, RequestError},
    util::{read_json_body, read_response_body},
};

/// The proof data an inbox sender session signs.
const SESSION_PROOF_TYPE: &str = "pubky-inbox-session-v1";
/// Generous bounds on the inbox's JSON responses: a fetch returns at most 100
/// pings of at most 512 bytes each, plus their metadata.
const MAX_FETCH_RESPONSE_BYTES: usize = 256 * 1024;
const MAX_SMALL_RESPONSE_BYTES: usize = 4 * 1024;

/// Longest wait a fetch can ask for. Set the client's request timeout above
/// it, or leave the timeout disabled, as it is by default.
pub const MAX_FETCH_WAIT: Duration = Duration::from_secs(25);

/// The file that opens an inbox in its directory.
const MARKER_FILE_NAME: &str = ".inbox";

/// A pending ping, as its recipient receives it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceivedPing {
    /// The sender's public key in z-base-32, from the sender's session.
    pub sender: String,
    /// The inbox the ping arrived in: the directory an app opened, such as
    /// `/pub/example.com/`.
    pub inbox: String,
    /// The version of the ping in its inbox. Acknowledge with it.
    pub revision: String,
    /// When the homeserver accepted the ping, as RFC 3339.
    pub received_at: String,
    /// When the ping stops being pending, as RFC 3339.
    pub expires_at: String,
    /// The payload exactly as the sender submitted it, if it had one.
    pub payload: Option<String>,
    /// The ping's position in the order you receive pings in. Pass it as
    /// [`FetchOptions::after`] to fetch the pings after this one. Opaque:
    /// don't parse or compare it.
    pub cursor: String,
}

/// A ping to send.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutgoingPing {
    /// The recipient.
    pub recipient: PublicKey,
    /// The recipient's inbox: a directory an app of theirs opened, such as
    /// `/pub/example.com/`, ending in `/`. Your grant needs write capability
    /// on its `.inbox` file. A newer ping to the same inbox replaces your
    /// pending one.
    pub inbox: String,
    /// 1 to 512 UTF-8 bytes, without NUL characters, delivered unchanged.
    /// `None` sends a ping whose inbox alone says what's new.
    pub payload: Option<String>,
    /// How long the ping stays pending. `None` uses the homeserver's default;
    /// longer requests are capped at its maximum.
    pub ttl: Option<Duration>,
}

/// What the recipient's homeserver reports for an accepted ping. Creating and
/// replacing a ping look the same.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct AcceptedPing {
    /// When the homeserver accepted the ping, as RFC 3339.
    pub accepted_at: String,
    /// When the ping stops being pending, as RFC 3339.
    pub expires_at: String,
}

/// Options of [`Inbox::fetch`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FetchOptions {
    /// Maximum number of pings, 1 to 100. `None` returns up to 100.
    pub limit: Option<u32>,
    /// How long to wait for a ping if none is pending, up to
    /// [`MAX_FETCH_WAIT`]. Whole seconds; `None` returns at once.
    pub wait: Option<Duration>,
    /// Only the pings in this inbox: a directory such as `/pub/example.com/`,
    /// ending in `/`. `None` returns pings from every inbox the session may
    /// read.
    pub inbox: Option<String>,
    /// Only the pings after the one with this [`ReceivedPing::cursor`]. Use
    /// it to read past pings you haven't acknowledged. `None` starts at the
    /// oldest pending ping.
    pub after: Option<String>,
}

#[derive(Deserialize)]
struct FetchResponse {
    pings: Vec<WirePing>,
}

/// A ping as the homeserver sends it: the inbox is the marker file's path.
#[derive(Deserialize)]
struct WirePing {
    sender: String,
    path: String,
    revision: String,
    received_at: String,
    expires_at: String,
    payload: Option<String>,
    cursor: String,
}

impl From<WirePing> for ReceivedPing {
    fn from(ping: WirePing) -> Self {
        let inbox = ping
            .path
            .strip_suffix(MARKER_FILE_NAME)
            .unwrap_or(&ping.path)
            .to_owned();
        Self {
            sender: ping.sender,
            inbox,
            revision: ping.revision,
            received_at: ping.received_at,
            expires_at: ping.expires_at,
            payload: ping.payload,
            cursor: ping.cursor,
        }
    }
}

/// The path of the `.inbox` file that opens the inbox in the directory
/// `inbox`.
///
/// # Errors
/// [`RequestError::Validation`] unless `inbox` is a directory path: absolute
/// and ending in `/`.
fn marker_path(inbox: &str) -> Result<String> {
    if !inbox.starts_with('/') || !inbox.ends_with('/') {
        return Err(RequestError::Validation {
            message: format!("an inbox is a directory such as /pub/example.com/, not {inbox:?}"),
        }
        .into());
    }
    Ok(format!("{inbox}{MARKER_FILE_NAME}"))
}

/// **Experimental:** expect breaking changes in any release.
///
/// Your inbox through your grant session: receive the pings your
/// capabilities cover, and send pings to other users.
///
/// Run one receive loop per app: fetch, store the pings durably, acknowledge
/// them, then process them. Reading doesn't remove pings, and acknowledging
/// removes them for every device.
#[derive(Clone, Debug)]
pub struct Inbox {
    session: PubkySession,
}

/// A session's sender sessions, one per recipient homeserver, kept in memory
/// for as long as the session. Cloning shares them.
#[derive(Clone, Default)]
pub(crate) struct InboxSenders(Arc<Mutex<HashMap<PublicKey, InboxSender>>>);

impl std::fmt::Debug for InboxSenders {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InboxSenders").finish_non_exhaustive()
    }
}

impl PubkySession {
    /// This user's inbox on their homeserver.
    ///
    /// Requests need a grant-backed session; cookie sessions get `401`.
    #[must_use]
    pub fn inbox(&self) -> Inbox {
        Inbox {
            session: self.clone(),
        }
    }
}

impl Inbox {
    /// Opens an inbox in the directory `inbox`, such as `/pub/example.com/` or
    /// `/priv/example.com/`, by writing its `.inbox` file. Senders can then
    /// ping that directory. Opening an open inbox keeps its pings.
    ///
    /// Anyone can tell whether an inbox exists by sending to it, also under
    /// `/priv/`. For an inbox only your contacts should know of, use a
    /// directory with a random name and share it with them.
    ///
    /// # Errors
    /// - [`RequestError::Validation`] unless `inbox` ends in `/`.
    /// - The storage errors of writing a file, for example `403` without write
    ///   capability on the directory.
    pub async fn open(&self, inbox: &str) -> Result<()> {
        self.session
            .storage()
            .put(marker_path(inbox)?.as_str(), Vec::<u8>::new())
            .await?;
        Ok(())
    }

    /// Closes the inbox in the directory `inbox` by deleting its `.inbox`
    /// file. The homeserver deletes the inbox's pending pings with it, and
    /// rejects new ones.
    ///
    /// # Errors
    /// - [`RequestError::Validation`] unless `inbox` ends in `/`.
    /// - The storage errors of deleting a file, for example `404` if the
    ///   inbox isn't open.
    pub async fn close(&self, inbox: &str) -> Result<()> {
        self.session
            .storage()
            .delete(marker_path(inbox)?.as_str())
            .await?;
        Ok(())
    }

    /// Sends `ping` to its recipient: resolves the recipient's homeserver,
    /// signs in there as a sender unless this session already did, and sends.
    /// If the sender session has ended, signs in again once and retries.
    ///
    /// Creating and replacing a ping look the same, so retrying is safe.
    ///
    /// # Errors
    /// - [`RequestError::Validation`] if the recipient has no published
    ///   homeserver, the session isn't grant-backed, or the grant can't sign
    ///   the sign-in proof, for example a child grant.
    /// - [`RequestError::Server`] for the homeserver's rejections, for example
    ///   `403 path_not_permitted` when your grant can't write to the inbox,
    ///   `404 inbox_not_found` if the recipient has no such inbox, or `429 inbox_full`.
    /// - Pkarr and transport errors.
    pub async fn send(&self, ping: &OutgoingPing) -> Result<AcceptedPing> {
        let homeserver = Pkdns::with_client(self.session.client().clone())
            .require_homeserver_of(&ping.recipient)
            .await?;
        let sender = self.sender_at(&homeserver).await?;
        match sender.send(ping).await {
            Err(error) if is_unauthorized(&error) => {
                let renewed = self.renew_sender(&sender).await?;
                renewed.send(ping).await
            }
            result => result,
        }
    }

    /// The cached sender session at `homeserver`, or a new one.
    async fn sender_at(&self, homeserver: &PublicKey) -> Result<InboxSender> {
        // Signing in under the lock keeps concurrent sends from each creating
        // a session; an identity keeps at most 10 per homeserver.
        let mut senders = self.session.inbox_senders.0.lock().await;
        if let Some(sender) = senders.get(homeserver) {
            return Ok(sender.clone());
        }
        let sender = InboxSender::sign_in(&self.session, homeserver).await?;
        senders.insert(homeserver.clone(), sender.clone());
        Ok(sender)
    }

    /// Replaces `ended`, a sender session the homeserver rejected, unless a
    /// concurrent send already replaced it.
    async fn renew_sender(&self, ended: &InboxSender) -> Result<InboxSender> {
        let mut senders = self.session.inbox_senders.0.lock().await;
        if let Some(current) = senders.get(&ended.homeserver)
            && current.token != ended.token
        {
            return Ok(current.clone());
        }
        let sender = InboxSender::sign_in(&self.session, &ended.homeserver).await?;
        senders.insert(ended.homeserver.clone(), sender.clone());
        Ok(sender)
    }

    /// Returns the pending pings this session may read, oldest first. With
    /// [`FetchOptions::wait`], waits up to that long for a ping when none is
    /// pending.
    ///
    /// Fetching doesn't remove pings: until you acknowledge them, the next
    /// fetch returns them again. To read past them, set
    /// [`FetchOptions::after`].
    ///
    /// # Errors
    /// - [`RequestError::Validation`] if `wait` exceeds [`MAX_FETCH_WAIT`], or
    ///   `inbox` doesn't end in `/`.
    /// - [`RequestError::Server`] for the homeserver's rejections, for example
    ///   `401` for a signed-out session, `403 path_not_permitted` for an
    ///   `inbox` the session can't read, or `429 rate_limited` when this app
    ///   has too many waiting fetches.
    /// - Transport errors, and [`RequestError::Oversized`] or
    ///   [`RequestError::DecodeJson`] for unexpected responses.
    pub async fn fetch(&self, options: FetchOptions) -> Result<Vec<ReceivedPing>> {
        if options.wait.is_some_and(|wait| wait > MAX_FETCH_WAIT) {
            return Err(RequestError::Validation {
                message: format!("an inbox fetch waits at most {MAX_FETCH_WAIT:?}"),
            }
            .into());
        }
        let mut url = self.endpoint("/inbox/pings")?;
        {
            let mut query = url.query_pairs_mut();
            if let Some(limit) = options.limit {
                query.append_pair("limit", &limit.to_string());
            }
            if let Some(wait) = options.wait {
                query.append_pair("wait", &wait.as_secs().to_string());
            }
            if let Some(inbox) = &options.inbox {
                query.append_pair("path", &marker_path(inbox)?);
            }
            if let Some(after) = &options.after {
                query.append_pair("after", after);
            }
        }
        let response = self.request(Method::GET, url, None).await?;
        let body: FetchResponse =
            read_json_body(response, MAX_FETCH_RESPONSE_BYTES, "inbox fetch response").await?;
        Ok(body.pings.into_iter().map(ReceivedPing::from).collect())
    }

    /// Removes `pings` from the inbox, but only in the revision you received:
    /// a ping its sender replaced since stays pending. Needs write capability
    /// on each inbox's `.inbox` file; pings outside it, unknown, and repeated
    /// entries are ignored. Acknowledge at most 100 at once, and only pings you have
    /// stored.
    ///
    /// # Errors
    /// - [`RequestError::Server`] for the homeserver's rejections, for example
    ///   `400` for an empty or oversized batch.
    /// - Transport errors.
    pub async fn acknowledge(&self, pings: &[ReceivedPing]) -> Result<()> {
        let entries = pings
            .iter()
            .map(|ping| {
                Ok(json!({
                    "sender": ping.sender,
                    "path": marker_path(&ping.inbox)?,
                    "revision": ping.revision,
                }))
            })
            .collect::<Result<Vec<_>>>()?;
        let url = self.endpoint("/inbox/pings/ack")?;
        let response = self
            .request(Method::POST, url, Some(json!({ "pings": entries })))
            .await?;
        read_response_body(response, MAX_SMALL_RESPONSE_BYTES, "inbox acknowledgment").await?;
        Ok(())
    }

    fn endpoint(&self, path: &str) -> Result<Url> {
        user_endpoint_url(self.session.info().public_key(), path)
    }

    async fn request(
        &self,
        method: Method,
        url: Url,
        body: Option<serde_json::Value>,
    ) -> Result<Response> {
        let client = self.session.client();
        let mut request = client.cross_request(method, url).await?;
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = self.session.credential().send(request, client).await?;
        client.check_http_status(response).await
    }
}

/// A sender session at one homeserver: it sends pings to that homeserver's
/// users, in inboxes the grant it was signed in with may write to.
///
/// [`Inbox::send`] manages these for you. Use this type directly to control
/// sign-ins, for example to persist sessions with [`Self::token`] and
/// [`Self::restore`]. A session lasts up to a year, as long as its grant, and
/// ends after 30 days without use. When a send returns `401`, sign in again.
#[derive(Clone)]
pub struct InboxSender {
    client: PubkyHttpClient,
    homeserver: PublicKey,
    token: String,
}

impl std::fmt::Debug for InboxSender {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InboxSender")
            .field("homeserver", &self.homeserver)
            .finish_non_exhaustive()
    }
}

#[derive(Deserialize)]
struct SessionResponse {
    access_token: String,
}

impl InboxSender {
    /// Signs `session`'s user in as a sender at `homeserver`, which must be the
    /// recipients' homeserver. Find it with
    /// [`Pkdns::get_homeserver_of`](crate::Pkdns::get_homeserver_of).
    ///
    /// Signs a fresh proof each time; the homeserver accepts each proof once.
    ///
    /// # Errors
    /// - [`RequestError::Validation`] if `session` isn't grant-backed.
    /// - [`CustomPopError`](crate::custom_pop::CustomPopError) failures, as
    ///   [`RequestError::Validation`], for example for an expired grant or a
    ///   child grant, which can't sign custom proofs yet.
    /// - [`RequestError::Server`] for the homeserver's rejections, for example
    ///   `401 invalid_authentication` or `429 rate_limited`.
    pub async fn sign_in(session: &PubkySession, homeserver: &PublicKey) -> Result<Self> {
        let grant = session.as_grant().ok_or_else(|| RequestError::Validation {
            message: "signing in to an inbox needs a grant session".into(),
        })?;
        let proof = grant
            .create_custom_pop(json!({ "type": SESSION_PROOF_TYPE, "audience": homeserver.z32() }))
            .await
            .map_err(|error| RequestError::Validation {
                message: format!("couldn't sign the inbox session proof: {error}"),
            })?;
        let client = session.client().clone();
        let url = homeserver_endpoint(homeserver, "/inbox/session")?;
        let request = client
            .cross_request_anonymous(Method::POST, url)
            .await?
            .json(&json!({ "grant": proof.grant, "pop": proof.pop }));
        let response = client.check_http_status(request.send().await?).await?;
        let body: SessionResponse =
            read_json_body(response, MAX_SMALL_RESPONSE_BYTES, "inbox session response").await?;
        Ok(Self {
            client,
            homeserver: homeserver.clone(),
            token: body.access_token,
        })
    }

    /// A sender session from a token that [`Self::token`] returned earlier.
    #[must_use]
    pub fn restore(client: PubkyHttpClient, homeserver: PublicKey, token: String) -> Self {
        Self {
            client,
            homeserver,
            token,
        }
    }

    /// The homeserver this session sends to.
    #[must_use]
    pub const fn homeserver(&self) -> &PublicKey {
        &self.homeserver
    }

    /// The bearer token, for persisting the session. Store it as you would a
    /// password: anyone who holds it can send as this user.
    #[must_use]
    pub fn token(&self) -> &str {
        &self.token
    }

    /// Creates the ping in its inbox, or replaces your pending ping there.
    /// Retrying is safe.
    ///
    /// # Errors
    /// - [`RequestError::Server`] for the homeserver's rejections, for example
    ///   `403 path_not_permitted`,
    ///   `404 inbox_not_found` if the recipient has no such inbox here,
    ///   `429 inbox_full`, or `401` when the session ended.
    /// - Transport errors.
    pub async fn send(&self, ping: &OutgoingPing) -> Result<AcceptedPing> {
        let mut body = json!({
            "recipient": ping.recipient.z32(),
            "path": marker_path(&ping.inbox)?,
        });
        if let Some(payload) = &ping.payload {
            body["payload"] = json!(payload);
        }
        if let Some(ttl) = ping.ttl {
            body["ttl_seconds"] = json!(ttl.as_secs());
        }
        let response = self
            .send_authenticated(Method::POST, "/inbox/pings", Some(body))
            .await?;
        read_json_body(response, MAX_SMALL_RESPONSE_BYTES, "inbox send response").await
    }

    /// Ends this sender session on the homeserver.
    ///
    /// # Errors
    /// - [`RequestError::Server`], for example `401` if the session already ended.
    /// - Transport errors.
    pub async fn sign_out(self) -> Result<()> {
        let response = self
            .send_authenticated(Method::DELETE, "/inbox/session", None)
            .await?;
        read_response_body(response, MAX_SMALL_RESPONSE_BYTES, "inbox sign-out").await?;
        Ok(())
    }

    async fn send_authenticated(
        &self,
        method: Method,
        path: &str,
        body: Option<serde_json::Value>,
    ) -> Result<Response> {
        let url = homeserver_endpoint(&self.homeserver, path)?;
        let mut request = self
            .client
            .cross_request_anonymous(method, url)
            .await?
            .bearer_auth(&self.token);
        if let Some(body) = body {
            request = request.json(&body);
        }
        self.client.check_http_status(request.send().await?).await
    }
}

/// Whether the homeserver rejected the request's authentication.
fn is_unauthorized(error: &Error) -> bool {
    matches!(
        error,
        Error::Request(RequestError::Server { status, .. }) if *status == StatusCode::UNAUTHORIZED
    )
}

/// The URL of `path` on `homeserver` itself, rather than on a user's
/// `_pubky` name: a sender talks to the recipient's homeserver.
fn homeserver_endpoint(homeserver: &PublicKey, path: &str) -> Result<Url> {
    Ok(Url::parse(&format!("https://{}{path}", homeserver.z32()))?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_inbox_directory_maps_to_its_marker_file_and_back() {
        let marker = marker_path("/pub/example.com/chat/").unwrap();
        assert_eq!(marker, "/pub/example.com/chat/.inbox");

        let received = ReceivedPing::from(WirePing {
            sender: "s".into(),
            path: marker,
            revision: "1".into(),
            received_at: "t".into(),
            expires_at: "t".into(),
            payload: None,
            cursor: "c".into(),
        });
        assert_eq!(received.inbox, "/pub/example.com/chat/");
    }

    #[test]
    fn an_inbox_must_be_an_absolute_directory() {
        for inbox in ["/pub/example.com", "pub/example.com/", ""] {
            assert!(marker_path(inbox).is_err(), "{inbox:?}");
        }
    }
}
