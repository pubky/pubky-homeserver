//! The wire format of the homeserver inbox, shared between the homeserver and
//! the SDK.
//!
//! **Experimental:** expect breaking changes in any release. See
//! [the inbox guide](https://github.com/pubky/pubky-homeserver/blob/main/docs/INBOX.md).
//!
//! - **Send:** `POST /inbox/pings` takes a
//!   [`CustomPop`](crate::auth::custom_pop::CustomPop), whose proof signs a
//!   [`PingProofData`], and returns an [`AcceptedPing`].
//! - **Receive:** `GET /inbox/pings` returns a [`PendingPings`].
//! - **Acknowledge:** `POST /inbox/pings/ack` takes an [`AcknowledgeRequest`].
//!
//! Requests reject unknown fields. Responses don't, so a client keeps working
//! when a homeserver adds one.

use serde::{Deserialize, Serialize};

/// The name of the file that opens an inbox in its directory. An inbox's path
/// on the wire is this file's path, such as `/pub/example.com/.inbox`.
pub const INBOX_MARKER_FILE_NAME: &str = ".inbox";

/// The [`PingProofData::type`] of a ping proof. It separates ping proofs from
/// other custom proofs.
pub const PING_PROOF_TYPE: &str = "pubky-inbox-ping-v1";

/// The data a ping's custom proof signs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PingProofData {
    /// [`PING_PROOF_TYPE`].
    pub r#type: String,
    /// The recipient's homeserver: its public key in z-base-32, without the
    /// `pubky` prefix. A proof for one homeserver can't send at another.
    pub audience: String,
    /// The ping to send: a [`SignedPing`]. It stays raw JSON here, so a
    /// homeserver can tell a proof that isn't a ping proof for it from a ping
    /// proof with a malformed ping.
    pub ping: serde_json::Value,
}

/// The ping a proof signs. It has no sender: the sender is whoever signed the
/// proof's grant.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedPing {
    /// The inbox the ping goes to: the path of its `.inbox` file.
    pub path: String,
    /// The recipient's public key in z-base-32, without the `pubky` prefix.
    pub recipient: String,
    /// Opaque string of 1 to 512 UTF-8 bytes in an encoding the application
    /// chooses. Optional: the inbox alone can say what's new.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload: Option<String>,
    /// Seconds until the ping expires. Defaults to the homeserver's default
    /// and is capped at its maximum.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_seconds: Option<i64>,
}

/// What a homeserver reports for an accepted ping. Identical whether the
/// ping was created or replaced a pending one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcceptedPing {
    /// When the homeserver accepted the ping, as RFC 3339.
    pub accepted_at: String,
    /// When the ping stops being pending, as RFC 3339. Check it: a requested
    /// TTL above the homeserver's maximum is capped.
    pub expires_at: String,
}

/// The pending pings a fetch returns, oldest first.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingPings {
    /// At most as many as the fetch asked for.
    pub pings: Vec<PendingPing>,
}

/// A pending ping, as its recipient receives it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingPing {
    /// The sender's public key in z-base-32.
    pub sender: String,
    /// The inbox the ping arrived in: the path of its `.inbox` file.
    pub path: String,
    /// The version of the ping in its inbox. Acknowledge with it.
    pub revision: String,
    /// When the homeserver accepted the ping, as RFC 3339.
    pub received_at: String,
    /// When the ping stops being pending, as RFC 3339.
    pub expires_at: String,
    /// The payload exactly as the sender submitted it, or `null` without one.
    pub payload: Option<String>,
    /// The ping's position in the receive order. Pass it as `after` to fetch
    /// the pings after this one. Opaque: don't parse or compare it.
    pub cursor: String,
}

/// The pings a recipient acknowledges.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcknowledgeRequest {
    /// 1 to 100 entries.
    pub pings: Vec<Acknowledgment>,
}

/// One version of one ping, as its recipient received it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Acknowledgment {
    /// The [`PendingPing::sender`].
    pub sender: String,
    /// The [`PendingPing::path`].
    pub path: String,
    /// The [`PendingPing::revision`]. A ping its sender replaced since has
    /// another one and stays pending.
    pub revision: String,
}
