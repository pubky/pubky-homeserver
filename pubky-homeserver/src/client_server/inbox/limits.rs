//! Fixed limits of the ping API.
//!
//! These are part of the protocol contract with clients, so they change with a
//! release rather than per deployment. The ones clients have to know live in
//! [`pubky_common::inbox`], which the SDK shares, and are re-exported here.

use std::time::Duration;

pub(crate) use pubky_common::inbox::{
    ACK_BATCH_MAX_ENTRIES, FETCH_LIMIT_MAX, MAX_PROOF_AGE_SECONDS, MAX_WAIT_SECONDS,
    PATH_MAX_BYTES, PAYLOAD_MAX_BYTES,
};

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

/// Long polls one grant, that is one app on one device, can have waiting at
/// once. Beyond it, a new poll is rejected. A fetch reads one inbox, so an
/// app runs one receive loop per inbox, and this is how many inboxes it can
/// wait on. A waiting poll ends by itself after [`MAX_WAIT_SECONDS`], so
/// leaked ones clean themselves up.
pub(crate) const MAX_LONG_POLLS_PER_GRANT: usize = 16;

/// Long polls one recipient can have waiting at once, across all their apps
/// and devices. Bounds the load one account causes: every ping to the
/// recipient makes each of their waiting polls check the database. A poll
/// has at most one check running or waiting for a query slot, however many
/// pings arrive meanwhile, so one account never has more checks in line than
/// this. Beyond it, a new poll is rejected: it never ends another app's poll.
pub(crate) const MAX_LONG_POLLS_PER_RECIPIENT: usize = 64;

/// `Retry-After` of a fetch rejected because its grant or its recipient has
/// the maximum number of long polls waiting. The rejected fetch has checked
/// its inbox once, so a receive loop without a place that retries after this
/// delay checks its inbox this often. Each try takes a fetch from the
/// grant's request rate, which this delay keeps a small share of.
pub(crate) const LONG_POLL_RETRY_AFTER: Duration = Duration::from_secs(5);

/// Sends that can be running or waiting at once for one sender, and for one
/// recipient. Beyond it, a send is rejected right away instead of waiting.
/// Each send takes milliseconds, so a full queue still drains quickly.
pub(crate) const SEND_QUEUE_MAX_LENGTH: usize = 32;

/// How long a send waits in memory for its turn before it gives up with
/// `503 storage_unavailable`. Waiting longer means the database is too slow to
/// keep up, and piling up more requests wouldn't help.
pub(crate) const SEND_TURN_TIMEOUT: Duration = Duration::from_secs(5);

/// How long a fetch or an acknowledgment waits in memory for a query slot
/// before it gives up with `503 storage_unavailable`, for the same reason.
pub(crate) const QUERY_SLOT_TIMEOUT: Duration = Duration::from_secs(5);

/// Connections in the inbox's own database pool. Sends use up to half of
/// them and the queries of fetches and acknowledgments up to a quarter; the
/// rest is for the inbox's background tasks, which count the pending pings
/// and delete the expired ones.
///
/// Four are the fewest that give each of the three a connection of its own.
/// Inbox statements take milliseconds, so few connections carry many
/// requests.
pub(crate) const POOL_CONNECTIONS: u32 = 4;

/// How long a query waits for a connection of the inbox's pool before it
/// gives up with `503 storage_unavailable`. The turns and slots above keep
/// requests within the pool, so a query only waits here while cancelled
/// requests' statements still run; see [`STATEMENT_TIMEOUT`].
pub(crate) const POOL_ACQUIRE_TIMEOUT: Duration = Duration::from_secs(5);

/// How long PostgreSQL lets a statement on the inbox's pool run, lock waits
/// included, before it cancels it. Inbox statements take milliseconds. The
/// one exception is the count of all pending pings, which gets slower as the
/// table grows: a count that is cancelled here is tried again later.
///
/// A request that is cancelled, for example because its client disconnects,
/// frees its turn or slot at once, but its connection stays busy until the
/// statement ends. This timeout bounds that, so a lock that stalls the pings
/// table can't hold the pool's connections for as long as it lasts.
pub(crate) const STATEMENT_TIMEOUT: Duration = Duration::from_secs(30);

/// The `Retry-After` of a send rejected for capacity, in seconds. It's
/// advisory: capacity frees up when recipients acknowledge pings or pings
/// expire, which the inbox can't predict, so a retry after this delay can
/// fail again.
pub(crate) const CAPACITY_RETRY_AFTER_SECONDS: u32 = 60;

/// The `Retry-After` of `503 storage_unavailable`, in seconds: a request
/// waited too long for the database, or the database failed. It's advisory,
/// because the inbox can't predict when the database keeps up again. It
/// keeps clients from retrying at once, which would keep a busy database
/// busy. As long as a request waits before it gives up, so a client that
/// honours it tries at most every 10 seconds.
pub(crate) const STORAGE_RETRY_AFTER_SECONDS: u32 = 5;

/// `Retry-After` of a send rejected because its queue is full.
pub(crate) const SEND_QUEUE_RETRY_AFTER: Duration = Duration::from_secs(1);

/// Sends one sender can make per minute, on average. Replacements count:
/// they cost a database write and a notification like any send.
pub(crate) const SENDS_PER_SENDER_PER_MINUTE: u32 = 30;

/// Sends one sender can make at once.
pub(crate) const SEND_BURST_PER_SENDER: u32 = 10;

/// Fetches one recipient can start per minute, on average, across all their
/// apps and devices, and as many acknowledgments. One grant gets half; see
/// [`request_rate`](super::request_rate) for what the numbers rest on.
pub(crate) const REQUESTS_PER_RECIPIENT_PER_MINUTE: u32 = 300;

/// Fetches one recipient can start at once, and as many acknowledgments.
pub(crate) const REQUEST_BURST_PER_RECIPIENT: u32 = 120;

/// Recipients whose request rate is tracked at once, and as many grants.
/// Both are local users with a valid session, so they can't be made up.
pub(crate) const MAX_TRACKED_REQUESTERS: usize = 1_000_000;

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
