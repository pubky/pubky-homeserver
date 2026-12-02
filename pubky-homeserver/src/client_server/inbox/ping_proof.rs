//! The proof a sender signs for each ping.
//!
//! Senders can be users of any homeserver, so they can't use this
//! homeserver's grant sessions. A sender signs every ping instead, with a
//! custom proof of their grant, and this homeserver verifies it without a
//! database or network access. The verifier in `pubky-common` establishes who
//! signed the grant and the proof. This module adds the checks the verifier
//! leaves to applications: credential size, purpose, audience, and freshness.
//!
//! `pubky-custom-pop-v1` is a general-purpose proof type, so the signed data
//! says what the proof is for:
//!
//! ```json
//! { "type": "pubky-inbox-ping-v1", "audience": "<homeserver>", "ping": { .. } }
//! ```
//!
//! - **`type`** separates ping proofs from other custom proofs.
//! - **`audience`** is this homeserver's public key in z-base-32, so a proof
//!   for one homeserver's inbox can't send at another.
//! - **`ping`** is the ping to send. The request has no other copy of it, so
//!   the signed ping and the sent ping can't differ.
//!
//! # Proofs aren't recorded
//!
//! A proof is accepted for [`MAX_PROOF_AGE_SECONDS`], as often as it arrives.
//! Someone who captures a request can therefore only send the same ping
//! again, which replaces the pending ping with an equal one, or stores it
//! again if the recipient acknowledged it meanwhile. Capturing a request
//! takes whoever ends its TLS connection: this homeserver or its reverse
//! proxy, which can drop or delay pings anyway.

use std::time::Duration;

use pubky_common::{
    auth::custom_pop::{verify_custom_grant_pop, CustomPop, CustomPopVerificationError},
    capabilities::Capabilities,
    crypto::PublicKey,
};
use serde::Deserialize;
use serde_json::Value;

use super::limits::{
    GRANT_JWS_MAX_BYTES, MAX_FUTURE_CLOCK_SKEW_SECONDS, MAX_PROOF_AGE_SECONDS, PROOF_JWS_MAX_BYTES,
};

pub(crate) const PING_PROOF_TYPE: &str = "pubky-inbox-ping-v1";

/// A ping whose signatures, purpose, audience, and freshness are verified.
/// The ping itself isn't validated yet.
pub(crate) struct SignedPing {
    /// The identity that signed the grant.
    pub sender: PublicKey,
    /// The grant's capabilities. A send needs write capability on the ping's
    /// path.
    pub sender_capabilities: Capabilities,
    /// The `ping` object of the signed data.
    pub ping: Value,
}

/// Why a send's credentials don't authenticate it.
#[derive(Debug, thiserror::Error)]
pub(crate) enum PingProofError {
    #[error("a credential exceeds its size limit")]
    CredentialTooLarge,
    /// Any rejected credential: bad signature, expired grant, wrong purpose
    /// or audience, or stale proof. Callers must not reveal which.
    #[error("invalid authentication credentials")]
    Invalid,
    /// The host clock is before the Unix epoch, so nothing can be verified.
    #[error("host clock is before the Unix epoch")]
    InvalidHostClock,
}

/// The data a ping proof signs.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PingProofData {
    r#type: String,
    audience: String,
    ping: Value,
}

/// Verifies that `credentials` are a fresh ping proof for `homeserver`, and
/// returns the ping with the identity and capabilities of its sender.
///
/// The type and audience compare byte for byte: no trimming, case folding, or
/// `pubky` prefix.
pub(crate) fn verify_signed_ping(
    credentials: &CustomPop,
    homeserver: &PublicKey,
) -> Result<SignedPing, PingProofError> {
    // The verifier only bounds the JWS header, so limit the whole strings first.
    if credentials.grant.len() > GRANT_JWS_MAX_BYTES || credentials.pop.len() > PROOF_JWS_MAX_BYTES
    {
        return Err(PingProofError::CredentialTooLarge);
    }
    let clock_skew = Duration::from_secs(MAX_FUTURE_CLOCK_SKEW_SECONDS);
    let verified =
        verify_custom_grant_pop(credentials, clock_skew).map_err(|error| match error {
            CustomPopVerificationError::InvalidClock => PingProofError::InvalidHostClock,
            _ => PingProofError::Invalid,
        })?;

    // The verifier rejects proofs from the future, but none for their age.
    let now = unix_now().ok_or(PingProofError::InvalidHostClock)?;
    let is_fresh = now < verified.iat().saturating_add(MAX_PROOF_AGE_SECONDS);
    if !is_fresh {
        return Err(PingProofError::Invalid);
    }

    // Serde also deserializes structs from JSON arrays, so require an object.
    if !verified.data().is_object() {
        return Err(PingProofError::Invalid);
    }
    let data = PingProofData::deserialize(verified.data()).map_err(|_| PingProofError::Invalid)?;
    if data.r#type != PING_PROOF_TYPE || data.audience != homeserver.z32() {
        return Err(PingProofError::Invalid);
    }

    Ok(SignedPing {
        sender: verified.identity().clone(),
        sender_capabilities: Capabilities::from(verified.grant_claims().caps.clone()),
        ping: data.ping,
    })
}

fn unix_now() -> Option<u64> {
    let since_epoch = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?;
    Some(since_epoch.as_secs())
}
