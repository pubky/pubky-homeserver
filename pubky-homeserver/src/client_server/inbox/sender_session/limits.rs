//! Fixed limits of the sender session exchange.
//!
//! These are part of the protocol contract with clients, or are security
//! parameters, so they change with a release rather than per deployment.

use std::time::Duration;

/// A proof is rejected once `database now >= iat + MAX_PROOF_AGE_SECONDS`.
///
/// Before raising this value, pause session exchanges on all instances for at
/// least the old value plus [`MAX_FUTURE_CLOCK_SKEW_SECONDS`]. Otherwise a
/// proof whose replay record has already expired could be accepted again.
pub(crate) const MAX_PROOF_AGE_SECONDS: u32 = 120;

/// How far a grant's or proof's `iat` may lie ahead of the host clock. Passed
/// to the SDK verifier; it never extends grant expiry.
pub(crate) const MAX_FUTURE_CLOCK_SKEW_SECONDS: u32 = 30;

const DAY_SECONDS: u32 = 24 * 60 * 60;

/// Upper bound for a session's lifetime. Sessions never outlive their grant.
/// Long, because a client signs in once per device and then keeps its session.
pub(crate) const SESSION_LIFETIME_SECONDS: u32 = 365 * DAY_SECONDS;

/// A session that isn't used for this long ends early. It bounds how many
/// sessions an attacker can keep without using them, and how long a token
/// that leaked from a forgotten device stays valid.
pub(crate) const SESSION_IDLE_TIMEOUT_SECONDS: u32 = 30 * DAY_SECONDS;

/// How often a used session's idle expiry is pushed back, at most. Using a
/// session more often writes nothing, so most requests stay read-only. An
/// active session can therefore end up to this much earlier than
/// [`SESSION_IDLE_TIMEOUT_SECONDS`] after its last use.
pub(crate) const IDLE_EXPIRY_EXTENSION_INTERVAL_SECONDS: u32 = DAY_SECONDS;

/// Sender sessions one identity can hold. Creating another deletes the oldest, so a
/// client that loses its tokens can't lock its user out. Any holder of the
/// grant can create sessions anyway, so evicting protects nothing that
/// rejecting would.
pub(crate) const MAX_SESSIONS_PER_IDENTITY: u32 = 10;

/// Unexpired replay records on the whole homeserver, checked approximately. A
/// record lives [`MAX_PROOF_AGE_SECONDS`] at most, so reaching this takes more
/// than 8,000 session exchanges per second.
pub(crate) const MAX_REPLAY_RECORDS: u64 = 1_000_000;

/// Client IPs whose sign-in limit is tracked at once, about 50 bytes each.
/// Bounds the limiter's memory. Beyond it, IPs that aren't tracked yet must
/// wait until tracked ones have used no sign-ins for a while.
pub(crate) const MAX_TRACKED_SIGN_IN_IPS: usize = 1_000_000;

/// Sign-ins of one identity that can be running or waiting at once. Beyond it,
/// a sign-in is rejected right away instead of waiting. A client signs in once
/// per device, so a legitimate identity rarely has more than one at a time.
pub(crate) const SIGN_IN_QUEUE_MAX_LENGTH: usize = 8;

/// `Retry-After` of a sign-in rejected because its identity's queue is full.
pub(crate) const SIGN_IN_QUEUE_RETRY_AFTER: Duration = Duration::from_secs(1);

/// Maximum length of the compact grant JWS.
pub(crate) const GRANT_JWS_MAX_BYTES: usize = 64 * 1024;

/// Maximum length of the compact custom proof JWS. The inbox proof data is
/// small, so this leaves ample room.
pub(crate) const PROOF_JWS_MAX_BYTES: usize = 4 * 1024;

/// Maximum HTTP body size of `POST /inbox/v1/session`.
pub(crate) const REQUEST_BODY_MAX_BYTES: usize = 72 * 1024;

/// Room for the JSON envelope around both credentials, `{"grant":"","pop":""}`,
/// plus incidental whitespace.
const ENVELOPE_OVERHEAD_BYTES: usize = 64;

const _: () = assert!(
    REQUEST_BODY_MAX_BYTES >= GRANT_JWS_MAX_BYTES + PROOF_JWS_MAX_BYTES + ENVELOPE_OVERHEAD_BYTES,
    "the request body limit must fit both credentials and the JSON envelope"
);
