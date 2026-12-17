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
//! - **Errors:** every route reports a failure as an [`ErrorResponse`].
//!
//! Requests are JSON objects and reject unknown fields; see
//! [`from_json_object`]. Responses accept unknown fields, so a client keeps
//! working when a homeserver adds one.

use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::Value;

/// The route that sends a ping (`POST`) and fetches pending pings (`GET`).
pub const PINGS_ROUTE: &str = "/inbox/pings";

/// The route that acknowledges pings (`POST`).
pub const ACKNOWLEDGMENTS_ROUTE: &str = "/inbox/pings/ack";

/// The name of the file that opens an inbox in its directory. An inbox's path
/// on the wire is this file's path; see [`inbox_marker_path`].
pub const INBOX_MARKER_FILE_NAME: &str = ".inbox";

/// The [`PingProofData::type`] of a ping proof. It separates ping proofs from
/// other custom proofs.
pub const PING_PROOF_TYPE: &str = "pubky-inbox-ping-v1";

/// A homeserver rejects a ping proof once `now >= iat + MAX_PROOF_AGE_SECONDS`,
/// so a sender signs each ping right before sending it. It bounds how long a
/// captured request can be sent again.
pub const MAX_PROOF_AGE_SECONDS: u64 = 120;

/// Maximum payload size, in UTF-8 bytes of the unescaped string. Clients that
/// don't want payload lengths to reveal anything pad every payload to this
/// size.
pub const PAYLOAD_MAX_BYTES: usize = 512;

/// Maximum length of an inbox's path on the wire, in UTF-8 bytes.
pub const PATH_MAX_BYTES: usize = 255;

/// Maximum and default number of pings one fetch returns.
pub const FETCH_LIMIT_MAX: u32 = 100;

/// Longest time a fetch can wait for a ping, in seconds. Client and
/// reverse-proxy timeouts must exceed it.
pub const MAX_WAIT_SECONDS: u32 = 25;

/// Maximum number of entries in one [`AcknowledgeRequest`].
pub const ACK_BATCH_MAX_ENTRIES: usize = 100;

/// The path that names the inbox in `directory` on the wire: the path of its
/// `.inbox` file, such as `/pub/example.com/.inbox` for `/pub/example.com/`.
///
/// `None` unless `directory` is absolute and ends in `/`.
#[must_use]
pub fn inbox_marker_path(directory: &str) -> Option<String> {
    let is_directory = directory.starts_with('/') && directory.ends_with('/');
    is_directory.then(|| format!("{directory}{INBOX_MARKER_FILE_NAME}"))
}

/// The directory of the inbox that `marker_path` names: the inverse of
/// [`inbox_marker_path`].
///
/// `None` unless `marker_path` is the path of a file named `.inbox`.
#[must_use]
pub fn inbox_directory(marker_path: &str) -> Option<&str> {
    marker_path
        .strip_suffix(INBOX_MARKER_FILE_NAME)
        .filter(|directory| directory.starts_with('/') && directory.ends_with('/'))
}

/// Deserializes one structure of a request from `value`, if it's a JSON
/// object that matches `T`.
///
/// Serde also reads a struct from a JSON array of its fields in order. The
/// wire format only defines objects, so a homeserver reads requests with
/// this function to reject arrays.
#[must_use]
pub fn from_json_object<T: DeserializeOwned>(value: &Value) -> Option<T> {
    if !value.is_object() {
        return None;
    }
    T::deserialize(value).ok()
}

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
///
/// `Entry` is [`Acknowledgment`], or [`Value`] for a homeserver that checks
/// each entry with [`from_json_object`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcknowledgeRequest<Entry = Acknowledgment> {
    /// 1 to 100 entries.
    pub pings: Vec<Entry>,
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

/// The body of an error response: `{"error": {"code": …, "message": …}}`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorResponse {
    /// What went wrong.
    pub error: ErrorDetail,
}

/// What went wrong with a request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorDetail {
    /// Stable and machine-readable, such as `inbox_full`. Clients branch on
    /// it.
    pub code: String,
    /// For people who read logs. It can change between releases.
    pub message: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_inbox_directory_maps_to_its_marker_path_and_back() {
        let marker_path = inbox_marker_path("/pub/example.com/chat/").unwrap();

        assert_eq!(marker_path, "/pub/example.com/chat/.inbox");
        assert_eq!(
            inbox_directory(&marker_path),
            Some("/pub/example.com/chat/")
        );
    }

    #[test]
    fn only_absolute_directories_have_a_marker_path() {
        for directory in ["/pub/example.com", "pub/example.com/", ""] {
            assert_eq!(inbox_marker_path(directory), None, "{directory:?}");
        }
    }

    #[test]
    fn only_a_file_named_inbox_names_an_inbox() {
        for path in [
            "/pub/example.com/chat/file",
            "/pub/example.com/x.inbox",
            "/pub/example.com/.inbox/",
            "pub/.inbox",
            ".inbox",
        ] {
            assert_eq!(inbox_directory(path), None, "{path:?}");
        }
    }
}
