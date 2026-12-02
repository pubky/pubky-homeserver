//! Fixed limits of the ping API.
//!
//! These are part of the protocol contract with clients, so they change with a
//! release rather than per deployment.

use std::time::Duration;

/// Maximum payload size, in UTF-8 bytes of the unescaped string. Clients pad
/// every payload to this size, so the service learns nothing from payload
/// lengths.
pub(crate) const PAYLOAD_MAX_BYTES: usize = 512;

/// Maximum length of a ping path, in UTF-8 bytes.
pub(crate) const PATH_MAX_BYTES: usize = 255;

/// A ping proof is rejected once `now >= iat + MAX_PROOF_AGE_SECONDS`. Bounds
/// how long a captured request can be sent again; see
/// [`ping_proof`](super::ping_proof).
pub(crate) const MAX_PROOF_AGE_SECONDS: u64 = 120;

/// How far a grant's or proof's `iat` may lie ahead of the host clock. Passed
/// to the proof verifier; it never extends a grant's expiry.
pub(crate) const MAX_FUTURE_CLOCK_SKEW_SECONDS: u64 = 30;

/// Maximum length of the compact grant JWS of a send. A grant grows with its
/// capabilities; a typical one is under 1 KiB.
pub(crate) const GRANT_JWS_MAX_BYTES: usize = 16 * 1024;

/// Maximum length of the compact ping proof JWS of a send.
pub(crate) const PROOF_JWS_MAX_BYTES: usize = 8 * 1024;

/// Maximum HTTP body size of `POST /inbox/pings`: both credentials and the
/// JSON envelope around them, `{"grant":"","pop":""}`.
pub(crate) const SEND_BODY_MAX_BYTES: usize =
    GRANT_JWS_MAX_BYTES + PROOF_JWS_MAX_BYTES + JSON_OVERHEAD_BYTES;

/// Maximum HTTP body size of `POST /inbox/pings/ack`.
pub(crate) const ACK_BODY_MAX_BYTES: usize = 64 * 1024;

/// Maximum number of entries in one acknowledgment batch.
pub(crate) const ACK_BATCH_MAX_ENTRIES: usize = 100;

/// Maximum and default number of pings returned by one fetch.
pub(crate) const FETCH_LIMIT_MAX: u32 = 100;

/// Maximum time a fetch waits for a ping. Reverse-proxy timeouts must exceed it.
pub(crate) const MAX_WAIT_SECONDS: u32 = 25;

/// How often a waiting fetch rechecks the database, in case a notification
/// was lost.
pub(crate) const RECHECK_INTERVAL: Duration = Duration::from_secs(5);

/// Long polls one grant, that is one app on one device, can have waiting at
/// once. A newer one ends the oldest. An app usually runs one receive loop;
/// the rest leaves room for loops per inbox and for a client that loses track
/// of its requests. A waiting poll ends by itself after [`MAX_WAIT_SECONDS`],
/// so leaked ones clean themselves up.
pub(crate) const MAX_LONG_POLLS_PER_GRANT: usize = 16;

/// Long polls one recipient can have waiting at once, across all their apps
/// and devices. Bounds the load one account causes: each waiting poll checks
/// the database every [`RECHECK_INTERVAL`]. Beyond it, a new poll is
/// rejected: it never ends another app's poll.
pub(crate) const MAX_LONG_POLLS_PER_RECIPIENT: usize = 64;

/// How long a long poll waits before a newer one can end it. Until then, a
/// poll beyond [`MAX_LONG_POLLS_PER_GRANT`] is rejected. As long as the
/// recheck interval, so taking over a place costs about as much as keeping a
/// poll waiting.
pub(crate) const MIN_WAIT_BEFORE_ENDING: Duration = RECHECK_INTERVAL;

/// Sends that can be running or waiting at once for one sender, and for one
/// recipient. Beyond it, a send is rejected right away instead of waiting.
/// Each send takes milliseconds, so a full queue still drains quickly.
pub(crate) const SEND_QUEUE_MAX_LENGTH: usize = 32;

/// How long a send waits in memory for its turn before it gives up with
/// `503 storage_unavailable`. Waiting longer means the database is too slow to
/// keep up, and piling up more requests wouldn't help.
pub(crate) const SEND_TURN_TIMEOUT: Duration = Duration::from_secs(5);

/// `Retry-After` of a send rejected because its queue is full.
pub(crate) const SEND_QUEUE_RETRY_AFTER: Duration = Duration::from_secs(1);

/// Sends one sender can make per minute, on average. Replacements count:
/// they cost a database write and a notification like any send.
pub(crate) const SENDS_PER_SENDER_PER_MINUTE: u32 = 30;

/// Sends one sender can make at once.
pub(crate) const SEND_BURST_PER_SENDER: u32 = 10;

/// Senders whose send rate is tracked at once, about 100 bytes each. Beyond
/// it, senders that aren't tracked yet must wait until tracked ones have
/// sent nothing for a while.
pub(crate) const MAX_TRACKED_SENDERS: usize = 1_000_000;

/// Client IPs whose send rate is tracked at once, per level.
pub(crate) const MAX_TRACKED_SEND_IPS: usize = 1_000_000;

/// Length of a public key in raw z-base-32: 32 bytes, 5 bits per character.
const PUBKY_ID_CHARS: usize = 52;

/// Length of a revision: a hyphenated UUID.
const REVISION_CHARS: usize = 36;

/// Room for JSON field names, quotes, and separators around each object.
const JSON_OVERHEAD_BYTES: usize = 64;

/// Clients may write any character as a six-byte `\uXXXX` escape, so a string
/// grows at most sixfold in JSON. One-byte characters reach that worst case.
const fn json_escaped_max_bytes(utf8_bytes: usize) -> usize {
    utf8_bytes * 6
}

/// Length of the Base64 encoding of `bytes` bytes without padding.
const fn base64_len(bytes: usize) -> usize {
    (bytes * 4).div_ceil(3)
}

/// Room for a proof's JWS header and signature, and for the claims and the
/// proof data around the ping: grant ID, time, nonce, type, and audience.
const PROOF_OVERHEAD_BYTES: usize = 512;

const _: () = assert!(
    PROOF_JWS_MAX_BYTES
        >= base64_len(
            json_escaped_max_bytes(PAYLOAD_MAX_BYTES + PATH_MAX_BYTES + PUBKY_ID_CHARS)
                + JSON_OVERHEAD_BYTES
                + PROOF_OVERHEAD_BYTES
        ),
    "the proof limit must fit the longest path, a recipient, and the largest payload, \
     all fully escaped"
);

const _: () = assert!(
    ACK_BODY_MAX_BYTES
        >= ACK_BATCH_MAX_ENTRIES
            * (PUBKY_ID_CHARS + PATH_MAX_BYTES + REVISION_CHARS + JSON_OVERHEAD_BYTES),
    "the acknowledgment body limit must fit a full batch"
);
