//! JavaScript bindings for the homeserver inbox.

use std::time::Duration;

use serde::{Deserialize, Serialize};
use tsify::{Ts, Tsify};
use wasm_bindgen::prelude::*;

use super::session::Session;
use crate::client::constructor::Client;
use crate::js_error::{JsResult, PubkyError, PubkyErrorName, deserialize_ts, serialize_ts};
use crate::wrappers::keys::PublicKey;

/// A pending ping, as its recipient receives it.
#[derive(Serialize, Deserialize, Tsify)]
#[serde(rename_all = "camelCase")]
pub struct ReceivedPing {
    /// The sender's public key in z-base-32.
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
    /// The payload exactly as the sender submitted it, or `null` without one.
    pub payload: Option<String>,
    /// The ping's position in the order you receive pings in. Pass it as
    /// `after` to `Inbox.fetch` to get the pings after this one. Opaque:
    /// don't parse or compare it.
    pub cursor: String,
}

impl From<pubky::ReceivedPing> for ReceivedPing {
    fn from(ping: pubky::ReceivedPing) -> Self {
        Self {
            sender: ping.sender,
            inbox: ping.inbox,
            revision: ping.revision,
            received_at: ping.received_at,
            expires_at: ping.expires_at,
            payload: ping.payload,
            cursor: ping.cursor,
        }
    }
}

impl From<ReceivedPing> for pubky::ReceivedPing {
    fn from(ping: ReceivedPing) -> Self {
        Self {
            sender: ping.sender,
            inbox: ping.inbox,
            revision: ping.revision,
            received_at: ping.received_at,
            expires_at: ping.expires_at,
            payload: ping.payload,
            cursor: ping.cursor,
        }
    }
}

/// A list of received pings: what `Inbox.fetch` returns and
/// `Inbox.acknowledge` takes.
#[derive(Serialize, Deserialize, Tsify)]
#[serde(transparent)]
pub struct ReceivedPings(pub Vec<ReceivedPing>);

/// Options of `Inbox.fetch`.
#[derive(Default, Deserialize, Tsify)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FetchOptions {
    /// Maximum number of pings, 1 to 100. Defaults to 100.
    #[tsify(optional)]
    pub limit: Option<u32>,
    /// Seconds to wait for a ping if none is pending, 0 to 25. Defaults to 0.
    #[tsify(optional)]
    pub wait_seconds: Option<u32>,
    /// Only the pings in this inbox: a directory such as `/pub/example.com/`,
    /// ending in `/`. Defaults to every inbox the session may read.
    #[tsify(optional)]
    pub inbox: Option<String>,
    /// Only the pings after the one with this `cursor`. Use it to read past
    /// pings you haven't acknowledged. Defaults to the oldest pending ping.
    #[tsify(optional)]
    pub after: Option<String>,
}

/// A ping to send.
#[derive(Deserialize, Tsify)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OutgoingPing {
    /// The recipient's public key in z-base-32.
    pub recipient: String,
    /// The recipient's inbox: a directory an app of theirs opened, such as
    /// `/pub/example.com/`, ending in `/`. Your grant needs write capability
    /// on its `.inbox` file. A newer ping to the same inbox replaces your
    /// pending one.
    pub inbox: String,
    /// 1 to 512 UTF-8 bytes, without NUL characters. Encrypt and encode it
    /// first. Omit it to send a ping whose inbox alone says what's new.
    #[tsify(optional)]
    pub payload: Option<String>,
    /// Seconds the ping stays pending. Defaults to the homeserver's default and
    /// is capped at its maximum.
    #[tsify(optional)]
    pub ttl_seconds: Option<u32>,
}

/// What the recipient's homeserver reports for an accepted ping.
#[derive(Serialize, Tsify)]
#[serde(rename_all = "camelCase")]
pub struct AcceptedPing {
    /// When the homeserver accepted the ping, as RFC 3339.
    pub accepted_at: String,
    /// When the ping stops being pending, as RFC 3339.
    pub expires_at: String,
}

/// Experimental: expect breaking changes in any release.
///
/// Your inbox through your grant session: open and close inboxes, receive the
/// pings your capabilities cover, and send pings to other users.
///
/// Run one receive loop per app: fetch, store the pings durably, acknowledge
/// them, then process them.
#[wasm_bindgen]
pub struct Inbox(pub(crate) pubky::Inbox);

#[wasm_bindgen]
impl Session {
    /// This user's inbox on their homeserver. Needs a grant-backed session.
    /// Experimental: expect breaking changes in any release.
    ///
    /// @returns {Inbox}
    #[wasm_bindgen(getter)]
    pub fn inbox(&self) -> Inbox {
        Inbox(self.0.inbox())
    }
}

#[wasm_bindgen]
impl Inbox {
    /// Opens an inbox in the directory `inbox`, such as `/pub/example.com/`,
    /// by writing its `.inbox` file. Senders can then ping that directory.
    /// Opening an open inbox keeps its pings.
    ///
    /// Anyone can tell whether an inbox exists by sending to it, also under
    /// `/priv/`. For an inbox only your contacts should know of, use a
    /// directory with a random name and share it with them.
    pub async fn open(&self, inbox: String) -> JsResult<()> {
        self.0.open(&inbox).await?;
        Ok(())
    }

    /// Closes the inbox in the directory `inbox` by deleting its `.inbox`
    /// file. The homeserver deletes its pending pings and rejects new ones.
    pub async fn close(&self, inbox: String) -> JsResult<()> {
        self.0.close(&inbox).await?;
        Ok(())
    }

    /// Sends a ping to its recipient: finds the recipient's homeserver, signs
    /// in there as a sender unless this session already did, and sends.
    /// Retrying is safe.
    pub async fn send(&self, ping: Ts<OutgoingPing>) -> JsResult<Ts<AcceptedPing>> {
        let accepted = self.0.send(&outgoing_ping(&ping)?).await?;
        serialize_ts(&AcceptedPing {
            accepted_at: accepted.accepted_at,
            expires_at: accepted.expires_at,
        })
    }

    /// Pending pings this session may read, oldest first. With `waitSeconds`,
    /// waits up to that long for a ping when none is pending.
    ///
    /// Fetching doesn't remove pings: until you acknowledge them, the next
    /// fetch returns them again. To read past them, pass the last ping's
    /// `cursor` as `after`.
    pub async fn fetch(&self, options: Option<Ts<FetchOptions>>) -> JsResult<Ts<ReceivedPings>> {
        let options = options
            .as_ref()
            .map(deserialize_ts)
            .transpose()?
            .unwrap_or_default();
        let pings = self
            .0
            .fetch(pubky::FetchOptions {
                limit: options.limit,
                wait: options
                    .wait_seconds
                    .map(|seconds| Duration::from_secs(u64::from(seconds))),
                inbox: options.inbox,
                after: options.after,
            })
            .await?;
        serialize_ts(&ReceivedPings(
            pings.into_iter().map(ReceivedPing::from).collect(),
        ))
    }

    /// Removes the pings in the revision you received. A ping its sender
    /// replaced since stays pending. Needs write capability on each inbox's
    /// `.inbox` file; others are ignored. Acknowledge only pings you have stored.
    pub async fn acknowledge(&self, pings: Ts<ReceivedPings>) -> JsResult<()> {
        let ReceivedPings(pings) = deserialize_ts(&pings)?;
        let pings: Vec<pubky::ReceivedPing> = pings.into_iter().map(Into::into).collect();
        self.0.acknowledge(&pings).await?;
        Ok(())
    }
}

/// A sender session at one homeserver: it sends pings to that homeserver's users.
///
/// `session.inbox.send` manages these for you. Use this class to control
/// sign-ins, for example to persist sessions with `token` and
/// `InboxSender.restore`. When a send fails with `401`, sign in again.
#[wasm_bindgen]
pub struct InboxSender(pubky::InboxSender);

#[wasm_bindgen]
impl InboxSender {
    /// Signs the session's user in as a sender at `homeserver`, the recipients'
    /// homeserver. Find it with `pubky.getHomeserverOf(recipient)`.
    #[wasm_bindgen(js_name = "signIn")]
    pub async fn sign_in(session: &Session, homeserver: &PublicKey) -> JsResult<InboxSender> {
        Ok(Self(
            pubky::InboxSender::sign_in(&session.0, &homeserver.0).await?,
        ))
    }

    /// A sender session from a token that `token` returned earlier.
    pub fn restore(client: &Client, homeserver: &PublicKey, token: String) -> InboxSender {
        Self(pubky::InboxSender::restore(
            client.0.clone(),
            homeserver.0.clone(),
            token,
        ))
    }

    /// The bearer token, for persisting the session. Store it as you would a
    /// password: anyone who holds it can send as this user.
    #[wasm_bindgen(getter)]
    pub fn token(&self) -> String {
        self.0.token().to_owned()
    }

    /// The homeserver this session sends to.
    #[wasm_bindgen(getter)]
    pub fn homeserver(&self) -> PublicKey {
        PublicKey(self.0.homeserver().clone())
    }

    /// Creates the ping in its inbox, or replaces your pending ping there.
    /// Retrying is safe.
    pub async fn send(&self, ping: Ts<OutgoingPing>) -> JsResult<Ts<AcceptedPing>> {
        let accepted = self.0.send(&outgoing_ping(&ping)?).await?;
        serialize_ts(&AcceptedPing {
            accepted_at: accepted.accepted_at,
            expires_at: accepted.expires_at,
        })
    }

    /// Ends this sender session on the homeserver.
    #[wasm_bindgen(js_name = "signOut")]
    pub async fn sign_out(&self) -> JsResult<()> {
        self.0.clone().sign_out().await?;
        Ok(())
    }
}

/// Converts a JS ping into the SDK's.
fn outgoing_ping(ping: &Ts<OutgoingPing>) -> JsResult<pubky::OutgoingPing> {
    let ping: OutgoingPing = deserialize_ts(ping)?;
    let recipient = pubky::PublicKey::try_from_z32(&ping.recipient)
        .map_err(|error| PubkyError::new(PubkyErrorName::InvalidInput, error))?;
    Ok(pubky::OutgoingPing {
        recipient,
        inbox: ping.inbox,
        payload: ping.payload,
        ttl: ping
            .ttl_seconds
            .map(|seconds| Duration::from_secs(u64::from(seconds))),
    })
}
