//! Validated ping values and stored ping records.

use time::OffsetDateTime;
use uuid::Uuid;

use super::limits::{PAYLOAD_MAX_BYTES, SLOT_MAX_CHARS};
use pubky_common::crypto::PublicKey;

use crate::client_server::inbox::client_ip_hash::ClientIpHashes;

/// A client-chosen slot: 1 to 64 characters from the unpadded Base64url
/// alphabet. Each `(sender, recipient, slot)` holds at most one pending ping,
/// so a newer ping in the same slot replaces it. Slots are opaque and compared
/// exactly.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PingSlot(String);

#[derive(Debug, thiserror::Error)]
#[error("invalid slot")]
pub(crate) struct InvalidPingSlot;

impl PingSlot {
    pub(crate) fn parse(value: &str) -> Result<Self, InvalidPingSlot> {
        let has_valid_length = (1..=SLOT_MAX_CHARS).contains(&value.len());
        let has_valid_alphabet = value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'));
        if !has_valid_length || !has_valid_alphabet {
            return Err(InvalidPingSlot);
        }
        Ok(Self(value.to_owned()))
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

/// An opaque string of 1 to [`PAYLOAD_MAX_BYTES`] UTF-8 bytes, stored and
/// delivered unchanged. The application chooses its encoding; the service never
/// interprets it.
pub(crate) struct PingPayload(String);

#[derive(Debug, thiserror::Error)]
pub(crate) enum InvalidPingPayload {
    #[error("payload is empty")]
    Empty,
    /// Postgres text can't store the NUL character.
    #[error("payload contains a NUL character")]
    ContainsNul,
    #[error("payload exceeds {PAYLOAD_MAX_BYTES} bytes")]
    TooLarge,
}

impl PingPayload {
    pub(crate) fn new(value: String) -> Result<Self, InvalidPingPayload> {
        if value.is_empty() {
            return Err(InvalidPingPayload::Empty);
        }
        if value.contains('\0') {
            return Err(InvalidPingPayload::ContainsNul);
        }
        if value.len() > PAYLOAD_MAX_BYTES {
            return Err(InvalidPingPayload::TooLarge);
        }
        Ok(Self(value))
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

/// A validated ping to create or replace. The sender comes from the session.
pub(crate) struct PingSubmission {
    pub sender: PublicKey,
    /// The client IP the send comes from. A new ping counts against its
    /// limits; a replacement keeps the origin of the ping it replaces.
    pub sender_origin: ClientIpHashes,
    pub recipient: PublicKey,
    pub slot: PingSlot,
    pub payload: PingPayload,
    pub ttl_seconds: u32,
}

/// The times the service reports back to the sender of an accepted ping.
pub(crate) struct AcceptedPing {
    pub accepted_at: OffsetDateTime,
    pub expires_at: OffsetDateTime,
}

/// A pending ping as delivered to its recipient.
#[derive(sqlx::FromRow)]
pub(crate) struct PendingPing {
    #[sqlx(rename = "sender_pubky")]
    pub sender: String,
    pub slot: String,
    pub revision: Uuid,
    pub received_at: OffsetDateTime,
    pub expires_at: OffsetDateTime,
    pub payload: String,
}

/// Identifies one version of a ping the recipient has taken responsibility for.
pub(crate) struct Acknowledgment {
    pub sender: PublicKey,
    pub slot: PingSlot,
    pub revision: Uuid,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slot_accepts_base64url_up_to_64_characters() {
        assert!(PingSlot::parse("a").is_ok());
        assert!(PingSlot::parse("Az09-_").is_ok());
        assert!(PingSlot::parse(&"k".repeat(64)).is_ok());
    }

    #[test]
    fn slot_rejects_empty_long_or_foreign_characters() {
        for slot in ["", &"k".repeat(65), "a=", "a+b", "a/b", "a b", "é"] {
            assert!(PingSlot::parse(slot).is_err(), "{slot:?}");
        }
    }

    #[test]
    fn payload_accepts_any_string_of_1_to_512_bytes() {
        assert!(PingPayload::new("a".to_owned()).is_ok());
        assert!(PingPayload::new("not base64!".to_owned()).is_ok());
        assert!(PingPayload::new("a".repeat(512)).is_ok());
        assert!(matches!(
            PingPayload::new(String::new()),
            Err(InvalidPingPayload::Empty)
        ));
        assert!(matches!(
            PingPayload::new("a".repeat(513)),
            Err(InvalidPingPayload::TooLarge)
        ));
    }

    #[test]
    fn payload_size_counts_utf8_bytes_not_characters() {
        // "é" is two bytes in UTF-8.
        assert!(PingPayload::new("é".repeat(256)).is_ok());
        assert!(matches!(
            PingPayload::new(format!("{}a", "é".repeat(256))),
            Err(InvalidPingPayload::TooLarge)
        ));
    }

    #[test]
    fn payload_rejects_nul_characters() {
        assert!(matches!(
            PingPayload::new("a\0b".to_owned()),
            Err(InvalidPingPayload::ContainsNul)
        ));
    }
}
