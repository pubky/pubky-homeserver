//! JavaScript bindings for the homeserver inbox.

use std::time::Duration;

use pubky_common::inbox as wire;
use serde::{Deserialize, Serialize};
use tsify::{Ts, Tsify};
use wasm_bindgen::prelude::*;

use super::session::Session;
use crate::js_error::{JsResult, PubkyError, PubkyErrorName, deserialize_ts, serialize_ts};

// The docs in this module spell these limits out. JS doc comments can't link
// the constants.
const _: () = assert!(
    wire::PAYLOAD_MAX_BYTES == 512
        && wire::PATH_MAX_BYTES == 255
        && wire::FETCH_LIMIT_MAX == 100
        && wire::ACK_BATCH_MAX_ENTRIES == 100
        && wire::MAX_WAIT_SECONDS == 25
        && wire::MAX_PROOF_AGE_SECONDS == 120
);

/// A pending ping, as its recipient receives it.
#[derive(Serialize, Tsify)]
#[serde(rename_all = "camelCase")]
pub struct ReceivedPing {
    /// The sender's public key in z-base-32: the identity whose grant signed
    /// the ping, as the homeserver verified it.
    pub sender: String,
    /// The inbox the ping arrived in: the directory of an inbox, such as
    /// `/pub/example.com/`.
    pub inbox: String,
    /// The version of the ping in its inbox. An acknowledgment names it.
    pub revision: String,
    /// When the homeserver accepted the ping, as RFC 3339.
    pub received_at: String,
    /// When the ping stops being pending, as RFC 3339.
    pub expires_at: String,
    /// The payload exactly as the sender submitted it, or `null` without one.
    pub payload: Option<String>,
    /// The ping's position in the order its inbox returns pings in. Pass it
    /// as `after` to `Inbox.fetch` to get the pings after this one. Opaque:
    /// don't parse or compare it.
    pub cursor: String,
}

impl From<pubky::ReceivedPing> for ReceivedPing {
    fn from(ping: pubky::ReceivedPing) -> Self {
        Self {
            sender: ping.sender.z32(),
            inbox: ping.inbox,
            revision: ping.revision,
            received_at: ping.received_at,
            expires_at: ping.expires_at,
            payload: ping.payload,
            cursor: ping.cursor,
        }
    }
}

/// One version of one pending ping: what `Inbox.acknowledge` needs of a
/// received ping. A received ping is one, so pass the pings of a fetch as
/// they are. An app that handles pings later can store these three fields
/// alone.
#[derive(Deserialize, Tsify)]
#[serde(rename_all = "camelCase")]
pub struct PingAcknowledgment {
    /// The ping's `sender`.
    pub sender: String,
    /// The ping's `inbox`.
    pub inbox: String,
    /// The ping's `revision`. A ping its sender replaced since has another
    /// one and stays pending.
    pub revision: String,
}

impl TryFrom<PingAcknowledgment> for pubky::PingAcknowledgment {
    type Error = PubkyError;

    fn try_from(ping: PingAcknowledgment) -> JsResult<Self> {
        Ok(Self {
            sender: public_key(&ping.sender)?,
            inbox: ping.inbox,
            revision: ping.revision,
        })
    }
}

/// The public key that `value` spells out: its 52 z-base-32 characters, with
/// or without the `pubky` prefix. These are what `PublicKey.z32()` and
/// `PublicKey.toString()` return.
///
/// Nothing else names a key here, in particular no URL and no host name. The
/// lenient parser reads the last label of `<key A>.<key B>`, so a ping could
/// go to another recipient than the one the app showed its user.
fn public_key(value: &str) -> JsResult<pubky::PublicKey> {
    let z32 = if pubky::PublicKey::is_pubky_prefixed(value) {
        value.strip_prefix("pubky").unwrap_or(value)
    } else {
        value
    };
    pubky::PublicKey::from_exact_z32(z32).ok_or_else(|| {
        PubkyError::new(
            PubkyErrorName::InvalidInput,
            "a public key is 52 z-base-32 characters, optionally after `pubky`",
        )
    })
}

/// A list of received pings: what `Inbox.fetch` returns.
#[derive(Serialize, Tsify)]
#[serde(transparent)]
pub struct ReceivedPings(pub Vec<ReceivedPing>);

/// A list of pings to acknowledge: what `Inbox.acknowledge` takes.
#[derive(Deserialize, Tsify)]
#[serde(transparent)]
pub struct PingAcknowledgments(pub Vec<PingAcknowledgment>);

/// Options of `Inbox.fetch`.
#[derive(Default, Deserialize, Tsify)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InboxFetchOptions {
    /// Maximum number of pings, 1 to 100. Defaults to 100.
    #[tsify(optional)]
    pub limit: Option<u32>,
    /// Seconds to wait for a ping if the fetch has none to return, 0 to 25,
    /// which is `Inbox.maxWaitSeconds()`. Defaults to 0.
    ///
    /// A fetch that waits doesn't time out before its wait plus 10 seconds,
    /// even if the client's `requestTimeout` is shorter. A longer client
    /// timeout, or none, stays as it is.
    #[tsify(optional)]
    pub wait_seconds: Option<u32>,
    /// Only the pings after the one with this `cursor`. Use it to read past
    /// pings you haven't acknowledged, and to wait for new ones. Defaults to
    /// the oldest pending ping.
    #[tsify(optional)]
    pub after: Option<String>,
}

/// A ping to send.
#[derive(Deserialize, Tsify)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OutgoingPing {
    /// The recipient's public key in z-base-32, with or without the `pubky`
    /// prefix, and nothing else: not a URL or a host name.
    pub recipient: String,
    /// The recipient's inbox: a directory where an app of theirs created an
    /// inbox, such as
    /// `/pub/example.com/`, ending in `/`. Your grant needs write capability
    /// on its `.inbox` file. A newer ping to the same inbox replaces your
    /// pending one.
    pub inbox: String,
    /// 1 to 512 UTF-8 bytes, without NUL characters, delivered unchanged.
    /// Omit it to send a ping whose inbox alone says what's new.
    #[tsify(optional)]
    pub payload: Option<String>,
    /// Seconds the ping stays pending, at least 1. Defaults to the
    /// homeserver's default and is capped at its maximum.
    #[tsify(optional)]
    pub ttl_seconds: Option<u32>,
}

/// What the recipient's homeserver reports for an accepted ping.
#[derive(Serialize, Tsify)]
#[serde(rename_all = "camelCase")]
pub struct AcceptedPing {
    /// When the homeserver accepted the ping, as RFC 3339.
    pub accepted_at: String,
    /// When the ping stops being pending, as RFC 3339. Check it: a requested
    /// TTL above the homeserver's maximum is capped.
    pub expires_at: String,
}

/// Experimental: expect breaking changes in any release. See
/// [the inbox guide](https://github.com/pubky/pubky-homeserver/blob/main/docs/INBOX.md).
///
/// The inbox client of a session, from `session.inbox`. It creates and deletes
/// the user's inboxes, receives the pings in the inboxes that the session's
/// capabilities cover, and sends pings to other users.
///
/// Run one receive loop per inbox: fetch, handle the pings, then acknowledge
/// them. Reading doesn't remove pings, and acknowledging removes them for
/// every device.
///
/// A method names an inbox by its directory: an absolute path that ends in
/// `/`, such as `/pub/example.com/chat/`, and is short enough that the path
/// of its `.inbox` file has at most 255 bytes. For any other path, the method
/// throws a `RequestError` with reason `InvalidRequest` and sends no request.
///
/// When the homeserver rejects a request, the method throws a `RequestError`
/// whose `data.code`, for example `"inbox_full"`, says what to do next, and
/// whose `data.retryAfter` is the `Retry-After` delay in seconds. Sending,
/// fetching, and acknowledging throw an `AuthenticationError` for a session
/// without a grant.
#[wasm_bindgen]
pub struct Inbox(pub(crate) pubky::Inbox);

#[wasm_bindgen]
impl Session {
    /// The inbox client of this session. Sending, fetching, and acknowledging
    /// need a grant-backed session.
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
    /// Creates an inbox in the directory `inbox`, such as `/pub/example.com/`,
    /// by writing its `.inbox` file. Senders can then ping that directory.
    ///
    /// The inbox stays until you delete it, also while your app isn't
    /// running. Create it once; creating an inbox that exists keeps its
    /// pings.
    ///
    /// Anyone can tell whether an inbox exists by sending to it, also under
    /// `/priv/`. For an inbox only your contacts should know of, use a
    /// directory with a random name and share it with them.
    pub async fn create(&self, inbox: String) -> JsResult<()> {
        self.0.create(&inbox).await?;
        Ok(())
    }

    /// Deletes the inbox in the directory `inbox`, and its pending pings with
    /// it, by deleting its `.inbox` file. The homeserver then rejects new
    /// pings to that directory.
    ///
    /// This isn't a cleanup step for when your app stops: delete an inbox
    /// only when the app won't receive there anymore.
    pub async fn delete(&self, inbox: String) -> JsResult<()> {
        self.0.delete(&inbox).await?;
        Ok(())
    }

    /// Sends a ping to its recipient, where it replaces the ping you have
    /// pending in the same inbox, if any. The recipient gets your latest ping
    /// to an inbox, not every one you sent: a ping says that something is
    /// new, so keep the messages themselves elsewhere, for example in your
    /// storage.
    ///
    /// Finds the recipient's homeserver and sends the ping there, signed with
    /// this session's grant. You need no account or session there.
    ///
    /// A new ping and a replacement get the same response, so retrying is
    /// safe. The homeserver accepts a signed ping for 120 seconds, so the
    /// device's clock must be roughly right.
    pub async fn send(&self, ping: Ts<OutgoingPing>) -> JsResult<Ts<AcceptedPing>> {
        let accepted = self.0.send(&outgoing_ping(&ping)?).await?;
        serialize_ts(&AcceptedPing {
            accepted_at: accepted.accepted_at,
            expires_at: accepted.expires_at,
        })
    }

    /// Pending pings in the inbox in the directory `inbox`, such as
    /// `/pub/example.com/`, oldest first. Fetching doesn't remove them: until
    /// you acknowledge a ping, every fetch returns it again.
    ///
    /// With `waitSeconds`, the fetch waits up to that long, but only if it
    /// has no ping to return. Pings you haven't acknowledged count, so the
    /// fetch returns them at once instead of waiting for a new one. To wait
    /// for pings you haven't seen, pass the last ping's `cursor` as `after`.
    ///
    /// A fetch reads one inbox. To receive from several, run one fetch loop
    /// for each.
    pub async fn fetch(
        &self,
        inbox: String,
        options: Option<Ts<InboxFetchOptions>>,
    ) -> JsResult<Ts<ReceivedPings>> {
        let options = options
            .as_ref()
            .map(deserialize_ts)
            .transpose()?
            .unwrap_or_default();
        let pings = self
            .0
            .fetch(
                &inbox,
                pubky::InboxFetchOptions {
                    limit: options.limit,
                    wait: options
                        .wait_seconds
                        .map(|seconds| Duration::from_secs(u64::from(seconds))),
                    after: options.after,
                },
            )
            .await?;
        serialize_ts(&ReceivedPings(
            pings.into_iter().map(ReceivedPing::from).collect(),
        ))
    }

    /// Deletes the pings from their inboxes. No device or app of the user
    /// receives them again, and their senders aren't told. Acknowledge only
    /// pings you no longer need the homeserver to keep.
    ///
    /// A ping is deleted only in the revision you received: one its sender
    /// replaced since stays pending. Needs write capability on each inbox's
    /// `.inbox` file; others are ignored.
    ///
    /// Pass the pings a fetch returned, or objects with their `sender`,
    /// `inbox`, and `revision`.
    ///
    /// The homeserver takes 100 pings a request, so more are sent in several
    /// requests, one after the other. If one fails, the pings of the
    /// requests before it stay acknowledged.
    pub async fn acknowledge(&self, pings: Ts<PingAcknowledgments>) -> JsResult<()> {
        let PingAcknowledgments(pings) = deserialize_ts(&pings)?;
        let pings = pings
            .into_iter()
            .map(pubky::PingAcknowledgment::try_from)
            .collect::<JsResult<Vec<_>>>()?;
        self.0.acknowledge(pings).await?;
        Ok(())
    }

    /// The longest `waitSeconds` a fetch can ask for.
    #[wasm_bindgen(js_name = "maxWaitSeconds")]
    pub fn max_wait_seconds() -> u32 {
        wire::MAX_WAIT_SECONDS
    }
}

/// Converts a JS ping into the SDK's.
fn outgoing_ping(ping: &Ts<OutgoingPing>) -> JsResult<pubky::OutgoingPing> {
    let ping: OutgoingPing = deserialize_ts(ping)?;
    Ok(pubky::OutgoingPing {
        recipient: public_key(&ping.recipient)?,
        inbox: ping.inbox,
        payload: ping.payload,
        ttl: ping
            .ttl_seconds
            .map(|seconds| Duration::from_secs(u64::from(seconds))),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn a_key_is_spelled_out_with_or_without_the_prefix_and_nothing_else() {
        let key = pubky::Keypair::random().public_key();
        let another_key = pubky::Keypair::random().public_key().z32();
        let z32 = key.z32();

        assert_eq!(public_key(&z32).unwrap(), key);
        assert_eq!(public_key(&key.to_string()).unwrap(), key);
        for other_form in [
            // The lenient parser reads the other key out of these two.
            format!("{z32}.{another_key}"),
            format!("https://{z32}.{another_key}/x"),
            format!("https://{z32}"),
            format!("pubky://{z32}"),
            z32.to_uppercase(),
        ] {
            let error = public_key(&other_form).unwrap_err();
            assert!(
                matches!(error.name, PubkyErrorName::InvalidInput),
                "{other_form:?}"
            );
        }
    }
}
