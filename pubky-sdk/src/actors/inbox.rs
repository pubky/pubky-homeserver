//! Homeserver inbox: send small pings to other users, and receive your own.
//!
//! **Experimental:** expect breaking changes in any release. See
//! [the inbox guide](https://github.com/pubky/pubky-homeserver/blob/main/docs/INBOX.md).
//!
//! A ping is a wake-up signal with an optional payload of at most 512 bytes,
//! usually pointing to new content elsewhere. The recipient's homeserver
//! stores the payload as you send it, so encrypt it if it's private.
//!
//! An app creates an inbox in a directory of the user's storage with
//! [`Inbox::create`], for example `/pub/example.com/`, which writes a `.inbox`
//! file there. Senders then ping that directory. The inbox is scoped like the
//! file: sending needs write capability on it, fetching read capability, and
//! acknowledging write capability, so each app sees only its own pings. Each
//! sender holds at most one pending ping per inbox; a newer one replaces it.
//!
//! - **Receive** with your own session: [`PubkySession::inbox`] returns an
//!   [`Inbox`] that creates and deletes inboxes, and fetches and acknowledges the
//!   pings in the inboxes your capabilities cover.
//! - **Send** with [`Inbox::send`]. It finds the recipient's homeserver and
//!   sends the ping there, signed with your grant. You don't need an account
//!   or a session there.
//!
//! This module is a thin client of the HTTP API. Retries and an outgoing queue
//! are up to your application; see `docs/INBOX.md`.
//!
//! The module is private, so rustdoc doesn't render this text. What callers
//! need is on [`Inbox`].

use std::time::Duration;

pub use pubky_common::inbox::AcceptedPing;
use pubky_common::{
    crypto::PublicKey,
    inbox::{self as wire, PING_PROOF_TYPE, PingProofData, SignedPing},
};
use reqwest::{Method, RequestBuilder, Response, Url};
use serde::{Deserialize, Serialize};

use crate::{
    GrantSessionView, Pkdns, PubkySession, Result,
    client::{homeserver_url, user_endpoint_url},
    custom_pop::CustomPopError,
    errors::{AuthError, Error, RequestError},
    util::{read_json_body, read_response_body},
};

/// Bound on a fetch response: the most pings a fetch returns, each with the
/// longest payload and path in their longest JSON form, where every byte is a
/// six-byte `\uXXXX` escape, plus room for a ping's other fields.
const MAX_FETCH_RESPONSE_BYTES: usize = wire::FETCH_LIMIT_MAX as usize
    * (6 * (wire::PAYLOAD_MAX_BYTES + wire::PATH_MAX_BYTES) + PING_OTHER_FIELDS_MAX_BYTES);
/// Generous room for a pending ping's sender, revision, times, cursor, and
/// JSON syntax.
const PING_OTHER_FIELDS_MAX_BYTES: usize = 512;
/// Bound on the response to a send, which is an [`AcceptedPing`], and to an
/// acknowledgment, which is empty.
const MAX_SMALL_RESPONSE_BYTES: usize = 4 * 1024;

// The docs in this module spell these limits out.
const _: () = assert!(
    wire::PAYLOAD_MAX_BYTES == 512
        && wire::PATH_MAX_BYTES == 255
        && wire::FETCH_LIMIT_MAX == 100
        && wire::ACK_BATCH_MAX_ENTRIES == 100
        && wire::MAX_PROOF_AGE_SECONDS == 120
);

/// Longest wait a fetch can ask for.
pub const MAX_INBOX_FETCH_WAIT: Duration = Duration::from_secs(wire::MAX_WAIT_SECONDS as u64);

/// How much longer than its wait a waiting fetch may take: the time its
/// request and its response spend on the way.
const FETCH_WAIT_MARGIN: Duration = Duration::from_secs(10);

/// A pending ping, as its recipient receives it.
///
/// It serializes, so an app can store a ping and handle or acknowledge it
/// later.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceivedPing {
    /// The sender: the identity whose grant signed the ping, as the
    /// homeserver verified it.
    pub sender: PublicKey,
    /// The inbox the ping arrived in: the directory of an inbox, such as
    /// `/pub/example.com/`.
    pub inbox: String,
    /// The version of the ping in its inbox. An acknowledgment names it.
    pub revision: String,
    /// When the homeserver accepted the ping, as RFC 3339.
    pub received_at: String,
    /// When the ping stops being pending, as RFC 3339.
    pub expires_at: String,
    /// The payload exactly as the sender submitted it, if it had one.
    pub payload: Option<String>,
    /// The ping's position in the order its inbox returns pings in. Pass it
    /// as [`InboxFetchOptions::after`] to fetch the pings after this one. Opaque:
    /// don't parse or compare it.
    pub cursor: String,
}

/// One version of one pending ping: what [`Inbox::acknowledge`] needs of a
/// [`ReceivedPing`].
///
/// An app that handles pings later can store these three fields alone. It
/// serializes for that.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PingAcknowledgment {
    /// The [`ReceivedPing::sender`].
    pub sender: PublicKey,
    /// The [`ReceivedPing::inbox`].
    pub inbox: String,
    /// The [`ReceivedPing::revision`]. A ping its sender replaced since has
    /// another one and stays pending.
    pub revision: String,
}

impl From<&ReceivedPing> for PingAcknowledgment {
    fn from(ping: &ReceivedPing) -> Self {
        Self {
            sender: ping.sender.clone(),
            inbox: ping.inbox.clone(),
            revision: ping.revision.clone(),
        }
    }
}

impl From<ReceivedPing> for PingAcknowledgment {
    fn from(ping: ReceivedPing) -> Self {
        Self {
            sender: ping.sender,
            inbox: ping.inbox,
            revision: ping.revision,
        }
    }
}

/// A ping to send.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutgoingPing {
    /// The recipient.
    pub recipient: PublicKey,
    /// The recipient's inbox: a directory where an app of theirs created an
    /// inbox, such as
    /// `/pub/example.com/`, ending in `/`. Your grant needs write capability
    /// on its `.inbox` file. A newer ping to the same inbox replaces your
    /// pending one.
    pub inbox: String,
    /// 1 to 512 UTF-8 bytes, without NUL characters, delivered unchanged.
    /// `None` sends a ping whose inbox alone says what's new.
    pub payload: Option<String>,
    /// How long the ping stays pending: more than zero, and rounded up to
    /// whole seconds. `None` uses the homeserver's default; longer requests
    /// are capped at its maximum.
    pub ttl: Option<Duration>,
}

/// Options of [`Inbox::fetch`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InboxFetchOptions {
    /// Maximum number of pings, 1 to 100. `None` returns up to 100.
    pub limit: Option<u32>,
    /// How long to wait for a ping if the fetch has none to return, up to
    /// [`MAX_INBOX_FETCH_WAIT`], rounded up to whole seconds. `None` returns at
    /// once.
    ///
    /// A fetch that waits doesn't time out before its wait plus 10 seconds,
    /// even if the client's request timeout is shorter. A longer client
    /// timeout, or none, stays as it is.
    ///
    /// On native, a client's read timeout also runs while the homeserver
    /// waits, and a fetch can't extend it. So it must be at least the wait
    /// plus 10 seconds, or the fetch returns [`RequestError::Validation`].
    pub wait: Option<Duration>,
    /// Only the pings after the one with this [`ReceivedPing::cursor`]. Use
    /// it to read past pings you haven't acknowledged, and to wait for new
    /// ones. `None` starts at the oldest pending ping.
    pub after: Option<String>,
}

impl ReceivedPing {
    /// The ping as an app sees it: in the inbox's directory, where the
    /// homeserver names the inbox's `.inbox` file.
    ///
    /// # Errors
    /// [`RequestError::DecodeJson`] if the homeserver's path isn't the path
    /// of an `.inbox` file, or its sender isn't a public key.
    fn from_wire(ping: wire::PendingPing) -> Result<Self> {
        let Some(inbox) = wire::inbox_directory(&ping.path) else {
            return Err(RequestError::DecodeJson {
                message: format!(
                    "the homeserver sent a ping outside an inbox: {:?}",
                    ping.path
                ),
            }
            .into());
        };
        let Some(sender) = PublicKey::from_exact_z32(&ping.sender) else {
            return Err(RequestError::DecodeJson {
                message: format!(
                    "the homeserver sent a ping whose sender isn't a public key: {:?}",
                    ping.sender
                ),
            }
            .into());
        };
        Ok(Self {
            sender,
            inbox: inbox.to_owned(),
            revision: ping.revision,
            received_at: ping.received_at,
            expires_at: ping.expires_at,
            payload: ping.payload,
            cursor: ping.cursor,
        })
    }
}

/// The path of the `.inbox` file that makes the inbox in the directory
/// `inbox`.
///
/// # Errors
/// [`RequestError::Validation`] unless `inbox` is a directory path, absolute
/// and ending in `/`, whose `.inbox` file path fits the homeserver's limit.
/// The homeserver would store a longer file, but never deliver a ping to it.
fn marker_path(inbox: &str) -> Result<String> {
    let Some(marker_path) = wire::inbox_marker_path(inbox) else {
        return Err(RequestError::Validation {
            message: format!("an inbox is a directory such as /pub/example.com/, not {inbox:?}"),
        }
        .into());
    };
    if marker_path.len() > wire::PATH_MAX_BYTES {
        return Err(RequestError::Validation {
            message: format!(
                "the path of an inbox's .inbox file can be at most {} bytes, and {marker_path:?} \
                 has {}",
                wire::PATH_MAX_BYTES,
                marker_path.len()
            ),
        }
        .into());
    }
    Ok(marker_path)
}

/// The request timeout that a fetch which waits `wait` sets for itself, or
/// `None` if it keeps the client's.
///
/// A fetch only ever gets more time than its client allows: the client's
/// request timeout can be shorter than the wait, and would then end every
/// waiting fetch before the homeserver answers. A fetch that doesn't wait
/// keeps the client's timeout, and one whose client has none gets none.
fn fetch_request_timeout(wait: Duration, client_timeout: Option<Duration>) -> Option<Duration> {
    if wait.is_zero() {
        return None;
    }
    let needed = wait + FETCH_WAIT_MARGIN;
    client_timeout
        .is_some_and(|client_timeout| client_timeout < needed)
        .then_some(needed)
}

/// Checks that a client with `read_timeout` can make a fetch that waits
/// `wait`.
///
/// The read timeout runs from when a request is sent until its response's
/// headers arrive, so through the homeserver's wait, and reqwest has no way
/// to extend it for one request. Without this check, such a fetch would fail
/// with a transport timeout every time, and a receive loop would never wait.
///
/// # Errors
/// [`RequestError::Validation`] if `read_timeout` is shorter than `wait` plus
/// [`FETCH_WAIT_MARGIN`].
#[cfg(not(target_arch = "wasm32"))]
fn check_read_timeout_allows(wait: Duration, read_timeout: Option<Duration>) -> Result<()> {
    let needed = wait + FETCH_WAIT_MARGIN;
    match read_timeout {
        Some(read_timeout) if !wait.is_zero() && read_timeout < needed => {
            Err(RequestError::Validation {
                message: format!(
                    "an inbox fetch that waits {wait:?} needs a client read timeout of at least \
                     {needed:?}, and this client's is {read_timeout:?}: wait less, or raise the \
                     read timeout"
                ),
            }
            .into())
        }
        _ => Ok(()),
    }
}

/// `duration` in whole seconds, rounded up: the homeserver counts in seconds,
/// and a wait or a TTL must not get shorter than the caller asked for.
fn whole_seconds_rounded_up(duration: Duration) -> u64 {
    duration.as_secs() + u64::from(duration.subsec_nanos() > 0)
}

/// **Experimental:** expect breaking changes in any release. See
/// [the inbox guide](https://github.com/pubky/pubky-homeserver/blob/main/docs/INBOX.md).
///
/// The inbox client of a session, from [`PubkySession::inbox`]. It creates
/// and deletes the user's inboxes, receives the pings in the inboxes that the
/// session's capabilities cover, and sends pings to other users.
///
/// Run one receive loop per inbox: fetch, handle the pings, then acknowledge
/// them. Reading doesn't remove pings, and acknowledging removes them for
/// every device.
///
/// # Inbox directories
///
/// A method names an inbox by its directory: an absolute path that ends in
/// `/`, such as `/pub/example.com/chat/`, and is short enough that the path
/// of its `.inbox` file has at most 255 bytes. For any other path, the method
/// returns [`RequestError::Validation`] and sends no request.
///
/// # Errors
///
/// - **The homeserver rejects a request:** [`RequestError::Server`].
///   [`RequestError::error_code`] returns the homeserver's code, for example
///   `inbox_full`, which says what to do next, and
///   [`RequestError::retry_after`] the `Retry-After` delay.
/// - **The session was signed out, or its grant expired:** the SDK tries to
///   refresh it first, so creating, deleting, fetching, and acknowledging
///   return
///   [`Error::CredentialRefresh`](crate::errors::Error::CredentialRefresh)
///   with status 401.
/// - **The session has no grant:** sending, fetching, and acknowledging
///   return [`Error::Authentication`](crate::errors::Error::Authentication)
///   and send no request.
#[derive(Clone, Debug)]
pub struct Inbox {
    session: PubkySession,
}

impl PubkySession {
    /// The inbox client of this session.
    ///
    /// Sending, fetching, and acknowledging need a grant-backed session.
    #[must_use]
    pub fn inbox(&self) -> Inbox {
        Inbox {
            session: self.clone(),
        }
    }
}

impl Inbox {
    /// Creates an inbox in the directory `inbox`, such as `/pub/example.com/`
    /// or `/priv/example.com/`, by writing its `.inbox` file. Senders can
    /// then ping that directory.
    ///
    /// The inbox stays until you [delete](Self::delete) it, also while your
    /// app isn't running. Create it once; creating an inbox that exists keeps
    /// its pings.
    ///
    /// Anyone can tell whether an inbox exists by sending to it, also under
    /// `/priv/`. For an inbox only your contacts should know of, use a
    /// directory with a random name and share it with them.
    ///
    /// # Errors
    /// - [`RequestError::Validation`] if `inbox` isn't an
    ///   [inbox directory](Inbox#inbox-directories).
    /// - The storage errors of writing a file, for example `403` without write
    ///   capability on the directory.
    pub async fn create(&self, inbox: &str) -> Result<()> {
        self.session
            .storage()
            .put(marker_path(inbox)?.as_str(), Vec::<u8>::new())
            .await?;
        Ok(())
    }

    /// Deletes the inbox in the directory `inbox`, and its pending pings with
    /// it, by deleting its `.inbox` file. The homeserver then rejects new
    /// pings to that directory.
    ///
    /// This isn't a cleanup step for when your app stops: delete an inbox
    /// only when the app won't receive there anymore.
    ///
    /// # Errors
    /// - [`RequestError::Validation`] if `inbox` isn't an
    ///   [inbox directory](Inbox#inbox-directories).
    /// - The storage errors of deleting a file, for example `404` if the
    ///   inbox doesn't exist.
    pub async fn delete(&self, inbox: &str) -> Result<()> {
        self.session
            .storage()
            .delete(marker_path(inbox)?.as_str())
            .await?;
        Ok(())
    }

    /// Sends `ping` to its recipient, where it replaces the ping you have
    /// pending in the same inbox, if any. The recipient gets your latest ping
    /// to an inbox, not every one you sent: a ping says that something is
    /// new, so keep the messages themselves elsewhere, for example in your
    /// storage.
    ///
    /// Resolves the recipient's homeserver and sends the ping there, signed
    /// with this session's grant. The signature is what authenticates you to
    /// that homeserver, so you need no account or session there.
    ///
    /// A new ping and a replacement get the same response, so retrying is
    /// safe.
    ///
    /// The homeserver accepts a signed ping for 120 seconds, so your clock
    /// must be roughly right.
    ///
    /// # Errors
    /// - [`RequestError::Validation`] if the ping's `inbox` isn't an
    ///   [inbox directory](Inbox#inbox-directories), its TTL is zero, or the
    ///   recipient has no published homeserver.
    /// - [`Error::Authentication`](crate::errors::Error::Authentication) if
    ///   the session can't sign the ping. No ping is sent then.
    ///   - It isn't grant-backed, its grant expired, or its signing key is
    ///     gone: sign the user in again.
    ///   - Its grant is a child grant, which can't send yet.
    ///   - Signing failed, which a browser's key store can cause: retry.
    ///
    ///   All but a missing key and a failed signature are found before the
    ///   recipient's homeserver is looked up.
    /// - [`RequestError::Server`] for the homeserver's rejections, for example
    ///   `401 invalid_authentication` for a wrong clock,
    ///   `403 path_not_permitted` when your grant can't write to the inbox,
    ///   `404 inbox_not_found` if the recipient has no such inbox, or
    ///   `429 inbox_full`.
    /// - Pkarr and transport errors.
    pub async fn send(&self, ping: &OutgoingPing) -> Result<AcceptedPing> {
        // Check what needs no network before the lookup, which can take
        // seconds and fails in its own way if the recipient has no homeserver.
        let ping_to_sign = ping_to_sign(ping)?;
        let grant = self.grant_session()?;
        grant
            .check_can_create_custom_pop()
            .await
            .map_err(signing_error)?;

        let client = self.session.client();
        let homeserver = Pkdns::with_client(client.clone())
            .require_homeserver_of(&ping.recipient)
            .await?;
        let proof_data = PingProofData {
            r#type: PING_PROOF_TYPE.to_owned(),
            audience: homeserver.z32(),
            ping: to_json(&ping_to_sign),
        };
        let proof = grant
            .create_custom_pop(to_json(&proof_data))
            .await
            .map_err(signing_error)?;

        // The ping goes to the recipient's homeserver itself, not to a user's
        // `_pubky` name, and carries no session: the proof authenticates it.
        let url = homeserver_url(&homeserver, wire::PINGS_ROUTE)?;
        let request = client
            .cross_request_anonymous(Method::POST, url)
            .await?
            .json(&proof);
        let response = client.check_http_status(request.send().await?).await?;
        read_json_body(response, MAX_SMALL_RESPONSE_BYTES, "inbox send response").await
    }

    /// Returns the pending pings in the inbox in the directory `inbox`, such
    /// as `/pub/example.com/`, oldest first. Fetching doesn't remove them:
    /// until you acknowledge a ping, every fetch returns it again.
    ///
    /// With [`InboxFetchOptions::wait`], the fetch waits up to that long, but
    /// only if it has no ping to return. Pings you haven't acknowledged count,
    /// so the fetch returns them at once instead of waiting for a new one. To
    /// wait for pings you haven't seen, pass the last ping's
    /// [`cursor`](ReceivedPing::cursor) as [`InboxFetchOptions::after`].
    ///
    /// A fetch reads one inbox. To receive from several, run one fetch loop
    /// for each.
    ///
    /// # Errors
    /// - [`RequestError::Validation`] if `wait` exceeds
    ///   [`MAX_INBOX_FETCH_WAIT`] or what the client's read timeout allows
    ///   (see [`InboxFetchOptions::wait`]), or if `inbox` isn't an
    ///   [inbox directory](Inbox#inbox-directories).
    /// - [`Error::Authentication`](crate::errors::Error::Authentication) if
    ///   the session isn't grant-backed. No request is sent then.
    /// - [`RequestError::Server`] for the homeserver's rejections, for example
    ///   `403 path_not_permitted` for an `inbox` the session can't read, or
    ///   `429 rate_limited` when this app has too many waiting fetches or
    ///   fetches too often.
    /// - [`Error::CredentialRefresh`](crate::errors::Error::CredentialRefresh)
    ///   with status 401 for a signed-out session.
    /// - Transport errors, and [`RequestError::Oversized`] or
    ///   [`RequestError::DecodeJson`] for unexpected responses.
    pub async fn fetch(
        &self,
        inbox: &str,
        options: InboxFetchOptions,
    ) -> Result<Vec<ReceivedPing>> {
        self.grant_session()?;
        if options.wait.is_some_and(|wait| wait > MAX_INBOX_FETCH_WAIT) {
            return Err(RequestError::Validation {
                message: format!("an inbox fetch waits at most {MAX_INBOX_FETCH_WAIT:?}"),
            }
            .into());
        }
        let marker_path = marker_path(inbox)?;
        let wait = Duration::from_secs(options.wait.map_or(0, whole_seconds_rounded_up));
        let client = self.session.client();
        #[cfg(not(target_arch = "wasm32"))]
        check_read_timeout_allows(wait, client.read_timeout)?;

        let mut url = self.endpoint(wire::PINGS_ROUTE)?;
        {
            let mut query = url.query_pairs_mut();
            query.append_pair("path", &marker_path);
            if let Some(limit) = options.limit {
                query.append_pair("limit", &limit.to_string());
            }
            if options.wait.is_some() {
                query.append_pair("wait", &wait.as_secs().to_string());
            }
            if let Some(after) = &options.after {
                query.append_pair("after", after);
            }
        }
        let request = client.cross_request(Method::GET, url).await?;
        let request = match fetch_request_timeout(wait, client.request_timeout) {
            Some(timeout) => request.timeout(timeout),
            None => request,
        };
        let response = self.send_as_session(request).await?;
        let body: wire::PendingPings =
            read_json_body(response, MAX_FETCH_RESPONSE_BYTES, "inbox fetch response").await?;
        body.pings
            .into_iter()
            .map(ReceivedPing::from_wire)
            .collect()
    }

    /// Deletes `pings` from their inboxes. No device or app of the user
    /// receives them again, and their senders aren't told. Acknowledge only
    /// pings you no longer need the homeserver to keep.
    ///
    /// A ping is deleted only in the revision you received: one its sender
    /// replaced since stays pending. Needs write capability on each inbox's
    /// `.inbox` file; pings outside it, unknown, and repeated entries are
    /// ignored.
    ///
    /// Pass the pings a fetch returned, as `acknowledge(&pings)`, or the
    /// [`PingAcknowledgment`]s you kept of them.
    ///
    /// The homeserver takes 100 pings a request, so more are sent in several
    /// requests, one after the other. Without pings, no request is sent.
    ///
    /// # Errors
    /// - [`RequestError::Validation`] if a ping's `inbox` isn't an
    ///   [inbox directory](Inbox#inbox-directories), and
    ///   [`Error::Authentication`](crate::errors::Error::Authentication) if
    ///   the session isn't grant-backed. No request is sent then.
    /// - [`RequestError::Server`] for the homeserver's rejections, for example
    ///   `429 rate_limited` when this app acknowledges too often.
    /// - [`Error::CredentialRefresh`](crate::errors::Error::CredentialRefresh)
    ///   with status 401 for a signed-out session.
    /// - Transport errors.
    ///
    /// If a request fails, the pings of the requests before it stay
    /// acknowledged. Acknowledging all of them again is safe.
    pub async fn acknowledge<P>(&self, pings: impl IntoIterator<Item = P>) -> Result<()>
    where
        P: Into<PingAcknowledgment>,
    {
        self.grant_session()?;
        let entries = pings
            .into_iter()
            .map(|ping| {
                let ping: PingAcknowledgment = ping.into();
                Ok(wire::Acknowledgment {
                    sender: ping.sender.z32(),
                    path: marker_path(&ping.inbox)?,
                    revision: ping.revision,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let url = self.endpoint(wire::ACKNOWLEDGMENTS_ROUTE)?;
        for batch in entries.chunks(wire::ACK_BATCH_MAX_ENTRIES) {
            let request = wire::AcknowledgeRequest {
                pings: batch.to_vec(),
            };
            let request = self
                .session
                .client()
                .cross_request(Method::POST, url.clone())
                .await?
                .json(&request);
            let response = self.send_as_session(request).await?;
            read_response_body(response, MAX_SMALL_RESPONSE_BYTES, "inbox acknowledgment").await?;
        }
        Ok(())
    }

    /// This session's grant. Only a grant can sign a ping, and the homeserver
    /// answers a fetch or an acknowledgment of any other session with
    /// `401 unauthenticated`, which reads as if the session had ended.
    ///
    /// # Errors
    /// [`AuthError::Validation`] if the session isn't grant-backed.
    fn grant_session(&self) -> Result<GrantSessionView<'_>> {
        self.session
            .as_grant()
            .ok_or_else(|| AuthError::Validation("the inbox needs a grant session".into()).into())
    }

    fn endpoint(&self, path: &str) -> Result<Url> {
        user_endpoint_url(self.session.info().public_key(), path)
    }

    /// Sends `request` with this session's credential and returns the
    /// response, or the homeserver's rejection as an error.
    async fn send_as_session(&self, request: RequestBuilder) -> Result<Response> {
        // A browser looks a GET up in its HTTP cache first, one request per
        // URL at a time. A waiting fetch would hold back every equal one
        // until it returns, in other tabs too. Inbox responses are never
        // stored, so the lookup can only cost time: skip it.
        #[cfg(target_arch = "wasm32")]
        let request = request.fetch_cache_no_store();
        let client = self.session.client();
        let response = self.session.credential().send(request, client).await?;
        client.check_http_status(response).await
    }
}

/// `ping` as its proof is about to sign it.
///
/// # Errors
/// [`RequestError::Validation`] if `ping.inbox` isn't an
/// [inbox directory](Inbox#inbox-directories), or `ping.ttl` is zero.
fn ping_to_sign(ping: &OutgoingPing) -> Result<SignedPing> {
    if ping.ttl.is_some_and(|ttl| ttl.is_zero()) {
        return Err(RequestError::Validation {
            message: "a ping's TTL must be more than zero".into(),
        }
        .into());
    }
    Ok(SignedPing {
        path: marker_path(&ping.inbox)?,
        recipient: ping.recipient.z32(),
        payload: ping.payload.clone(),
        // A TTL beyond what fits is beyond every homeserver's maximum too.
        ttl_seconds: ping
            .ttl
            .map(|ttl| i64::try_from(whole_seconds_rounded_up(ttl)).unwrap_or(i64::MAX)),
    })
}

/// The error of a ping that couldn't be signed.
///
/// A failure of the browser's session coordination keeps the error it came
/// with, for example a storage error, so callers can still tell it apart.
/// Every other failure means that this session can't sign.
fn signing_error(error: CustomPopError) -> Error {
    match error {
        CustomPopError::SessionState(source) => *source,
        cannot_sign => {
            AuthError::Validation(format!("couldn't sign the ping: {cannot_sign}")).into()
        }
    }
}

/// A wire value as JSON. The inbox's wire types hold only strings, numbers,
/// and JSON, so they always serialize.
fn to_json<T: Serialize>(value: &T) -> serde_json::Value {
    serde_json::to_value(value).expect("an inbox wire value serializes to JSON")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        GrantCredential, PubkyHttpClient,
        actors::auth::grant::{
            credential::{GrantChain, now_unix},
            custom_pop::tests::credential,
        },
    };

    #[test]
    fn a_fetch_sets_a_request_timeout_only_to_outlast_its_wait() {
        const SECOND: Duration = Duration::from_secs(1);
        let outlasting_a_wait_of_5 = 5 * SECOND + FETCH_WAIT_MARGIN;

        for (wait, client_timeout, expected) in [
            // The client's timeout would end the wait: the fetch brings its own.
            (5 * SECOND, Some(SECOND), Some(outlasting_a_wait_of_5)),
            // The client allows more, or has no timeout: the fetch keeps that.
            (5 * SECOND, Some(60 * SECOND), None),
            (5 * SECOND, Some(outlasting_a_wait_of_5), None),
            (5 * SECOND, None, None),
            // A fetch that doesn't wait is an ordinary request.
            (Duration::ZERO, Some(SECOND), None),
            (Duration::ZERO, None, None),
        ] {
            assert_eq!(
                fetch_request_timeout(wait, client_timeout),
                expected,
                "wait {wait:?}, client timeout {client_timeout:?}"
            );
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn a_fetch_that_would_run_into_the_clients_read_timeout_is_rejected() {
        const SECOND: Duration = Duration::from_secs(1);
        let wait = 3 * SECOND;
        let outlasting_the_wait = wait + FETCH_WAIT_MARGIN;

        // The wait alone isn't enough: connecting and the response take time too.
        let too_short = check_read_timeout_allows(wait, Some(wait));
        let message = match too_short {
            Err(Error::Request(RequestError::Validation { message })) => message,
            other => panic!("{other:?}"),
        };
        assert_eq!(
            message,
            "an inbox fetch that waits 3s needs a client read timeout of at least 13s, \
             and this client's is 3s: wait less, or raise the read timeout"
        );
        check_read_timeout_allows(wait, Some(outlasting_the_wait)).unwrap();
        check_read_timeout_allows(wait, None).unwrap();
        // A fetch that doesn't wait is an ordinary request.
        check_read_timeout_allows(Duration::ZERO, Some(SECOND)).unwrap();
    }

    /// A ping to a recipient who has no homeserver, sent with the session of
    /// `credential` and a client that can't look anything up.
    async fn send_to_a_recipient_without_a_homeserver(credential: GrantCredential) -> Error {
        let mut client = PubkyHttpClient::builder();
        client.isolated_pkarr_test();
        let session = PubkySession::from_grant_credential(client.build().unwrap(), credential);
        let ping = OutgoingPing {
            recipient: pubky_common::crypto::Keypair::random().public_key(),
            inbox: "/pub/example.com/chat/".into(),
            payload: None,
            ttl: None,
        };
        session.inbox().send(&ping).await.unwrap_err()
    }

    #[tokio::test]
    async fn a_grant_that_cannot_sign_is_reported_before_the_recipient_is_looked_up() {
        let (expired, _) = credential();
        expired.state.lock().await.grant_claims.exp = now_unix();
        let (mut child, _) = credential();
        child.chain = GrantChain::Child {
            parent_jws: "a parent grant".into(),
        };

        for cannot_sign in [expired, child] {
            let error = send_to_a_recipient_without_a_homeserver(cannot_sign).await;

            // The lookup would fail as a request or a Pkarr error.
            assert!(matches!(error, Error::Authentication(_)), "{error}");
        }
    }

    #[test]
    fn a_failed_session_coordination_keeps_its_own_error() {
        let storage_failure = Error::Request(RequestError::Validation {
            message: "the key store is unavailable".into(),
        });

        let error = signing_error(CustomPopError::SessionState(Box::new(storage_failure)));

        assert!(
            matches!(error, Error::Request(RequestError::Validation { .. })),
            "{error}"
        );
    }

    #[test]
    fn a_received_ping_names_its_inbox_by_directory() {
        let received =
            ReceivedPing::from_wire(wire_ping_at("/pub/example.com/chat/.inbox")).unwrap();

        assert_eq!(received.inbox, "/pub/example.com/chat/");
    }

    #[test]
    fn a_ping_is_signed_with_its_inbox_path_and_its_ttl_in_seconds() {
        let ping = OutgoingPing {
            recipient: pubky_common::crypto::Keypair::random().public_key(),
            inbox: "/pub/example.com/chat/".into(),
            payload: Some("payload".into()),
            ttl: Some(Duration::from_secs(3600)),
        };

        let signed = ping_to_sign(&ping).unwrap();

        assert_eq!(
            signed,
            SignedPing {
                path: "/pub/example.com/chat/.inbox".into(),
                recipient: ping.recipient.z32(),
                payload: Some("payload".into()),
                ttl_seconds: Some(3600),
            }
        );
    }

    #[test]
    fn a_ttl_is_rounded_up_to_whole_seconds_and_must_not_be_zero() {
        let ping_with_ttl = |ttl| OutgoingPing {
            recipient: pubky_common::crypto::Keypair::random().public_key(),
            inbox: "/pub/example.com/chat/".into(),
            payload: None,
            ttl: Some(ttl),
        };

        let signed = ping_to_sign(&ping_with_ttl(Duration::from_millis(1500))).unwrap();
        assert_eq!(signed.ttl_seconds, Some(2));
        let signed = ping_to_sign(&ping_with_ttl(Duration::from_millis(1))).unwrap();
        assert_eq!(signed.ttl_seconds, Some(1));
        let error = ping_to_sign(&ping_with_ttl(Duration::ZERO)).unwrap_err();
        assert!(
            matches!(error, Error::Request(RequestError::Validation { .. })),
            "{error}"
        );
    }

    #[test]
    fn an_inbox_whose_marker_path_exceeds_the_limit_is_rejected() {
        // "/pub/" + name + "/.inbox" is 255 bytes with a name of 243.
        let longest = format!("/pub/{}/", "k".repeat(243));
        let too_long = format!("/pub/{}/", "k".repeat(244));

        assert_eq!(marker_path(&longest).unwrap().len(), wire::PATH_MAX_BYTES);
        let error = marker_path(&too_long).unwrap_err();
        assert!(
            matches!(error, Error::Request(RequestError::Validation { .. })),
            "{error}"
        );
    }

    #[test]
    fn a_received_ping_outside_an_inbox_is_rejected() {
        let error =
            ReceivedPing::from_wire(wire_ping_at("/pub/example.com/chat/file")).unwrap_err();

        assert!(
            matches!(error, Error::Request(RequestError::DecodeJson { .. })),
            "{error}"
        );
    }

    #[test]
    fn a_received_ping_whose_sender_is_not_a_public_key_is_rejected() {
        let ping = wire::PendingPing {
            sender: "not a public key".into(),
            ..wire_ping_at("/pub/example.com/chat/.inbox")
        };

        let error = ReceivedPing::from_wire(ping).unwrap_err();

        assert!(
            matches!(error, Error::Request(RequestError::DecodeJson { .. })),
            "{error}"
        );
    }

    fn wire_ping_at(path: &str) -> wire::PendingPing {
        wire::PendingPing {
            sender: pubky_common::crypto::Keypair::random().public_key().z32(),
            path: path.into(),
            revision: "1".into(),
            received_at: "t".into(),
            expires_at: "t".into(),
            payload: None,
            cursor: "c".into(),
        }
    }

    #[test]
    fn a_ping_to_an_inbox_that_is_not_a_directory_is_not_signed() {
        let ping = OutgoingPing {
            recipient: pubky_common::crypto::Keypair::random().public_key(),
            inbox: "/pub/example.com/chat".into(),
            payload: None,
            ttl: None,
        };

        let error = ping_to_sign(&ping).unwrap_err();

        assert!(
            matches!(error, Error::Request(RequestError::Validation { .. })),
            "{error}"
        );
    }
}
