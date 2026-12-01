//! Exchanging Pubky custom grant proofs for sender sessions.
//!
//! A client presents a root-signed grant and a custom proof signed by the
//! grant's client key. The verifier in `pubky-common` establishes who signed
//! them. The inbox adds the checks the verifier leaves to applications:
//! credential size, proof purpose and audience, freshness, and replay.

use std::time::Duration;

use pubky_common::{
    auth::custom_pop::{verify_custom_grant_pop, CustomPop, CustomPopVerificationError},
    capabilities::Capabilities,
};
use time::OffsetDateTime;

use super::{
    error::{ExchangeError, SessionCreationError},
    limits::{
        GRANT_JWS_MAX_BYTES, MAX_FUTURE_CLOCK_SKEW_SECONDS, MAX_PROOF_AGE_SECONDS,
        PROOF_JWS_MAX_BYTES, SESSION_LIFETIME_SECONDS,
    },
    proof_data::is_inbox_session_proof_for,
    replay_repository::{self, ProofConsumption},
    session_repository::{self, IssuedSession, SessionGrant},
    SenderSessions,
};
use crate::client_server::inbox::client_ip_hash::ClientIpHashes;

/// Verifies the credentials, consumes the proof, and issues a session for the
/// identity that signed the grant. The session records the hashes of the
/// client's IP address.
///
/// The proof is consumed in its own committed statement before the session is
/// created. If session creation fails, the proof stays consumed and the client
/// must sign a fresh one to retry.
pub(crate) async fn exchange_credentials(
    sessions: &SenderSessions,
    credentials: CustomPop,
    client_ip_hashes: &ClientIpHashes,
) -> Result<IssuedSession, ExchangeError> {
    // The verifier only bounds the JWS header, so limit the whole strings first.
    if credentials.grant.len() > GRANT_JWS_MAX_BYTES || credentials.pop.len() > PROOF_JWS_MAX_BYTES
    {
        return Err(ExchangeError::CredentialTooLarge);
    }

    let clock_skew = Duration::from_secs(MAX_FUTURE_CLOCK_SKEW_SECONDS.into());
    let verified =
        verify_custom_grant_pop(&credentials, clock_skew).map_err(|error| match error {
            CustomPopVerificationError::InvalidClock => ExchangeError::InvalidHostClock,
            _ => ExchangeError::InvalidAuthentication,
        })?;

    if !is_inbox_session_proof_for(verified.data(), &sessions.homeserver) {
        return Err(ExchangeError::InvalidAuthentication);
    }

    let grant = verified.grant_claims();
    let fresh_until = verified
        .iat()
        .checked_add(MAX_PROOF_AGE_SECONDS.into())
        .and_then(unix_seconds_to_datetime)
        .ok_or(ExchangeError::InvalidAuthentication)?;
    let grant_expires_at =
        unix_seconds_to_datetime(grant.exp).ok_or(ExchangeError::InvalidAuthentication)?;

    // Wait for the identity's turn before consuming the proof, so a sign-in
    // rejected here can retry with the same proof. Holding the turn until the
    // session exists keeps this identity's sign-ins from waiting for its
    // advisory lock while they hold pooled connections.
    let identity = verified.identity();
    let _turn = sessions.sign_in_queues.wait_for_turn(identity).await?;

    if !sessions.capacity.has_room_for_exchange() {
        return Err(ExchangeError::CapacityExceeded);
    }

    let consumption = replay_repository::consume_fresh_proof(
        &sessions.db,
        grant.jti.as_str(),
        verified.nonce().as_str(),
        fresh_until,
    )
    .await?;
    if consumption == ProofConsumption::Rejected {
        return Err(ExchangeError::InvalidAuthentication);
    }
    sessions.capacity.record_consumed_proof();

    let session_grant = SessionGrant {
        identity: identity.clone(),
        capabilities: Capabilities::from(grant.caps.clone()),
        expires_at: grant_expires_at,
    };
    let session = session_repository::create_session(
        &sessions.db,
        &session_grant,
        client_ip_hashes,
        SESSION_LIFETIME_SECONDS,
    )
    .await
    .map_err(|error| match error {
        SessionCreationError::GrantExpired => ExchangeError::InvalidAuthentication,
        SessionCreationError::Storage(error) => ExchangeError::Storage(error),
    })?;
    Ok(session)
}

/// Converts a signed Unix timestamp, or `None` if it's outside the range
/// the homeserver can represent.
fn unix_seconds_to_datetime(unix_seconds: u64) -> Option<OffsetDateTime> {
    let unix_seconds = i64::try_from(unix_seconds).ok()?;
    OffsetDateTime::from_unix_timestamp(unix_seconds).ok()
}
