//! Why the inbox's use cases fail.

use super::{
    capacity::CapacityExceeded, long_polls::TooManyLongPolls, ping_proof::PingProofError,
    query_slots::NoQuerySlot, rate_limit::RateLimited, send_queue::NoSendTurn,
    types::InvalidPingPayload,
};

/// Why a send wasn't stored.
#[derive(Debug, thiserror::Error)]
pub(crate) enum SendError {
    /// The send's credentials don't authenticate it.
    #[error(transparent)]
    Proof(#[from] PingProofError),
    /// The proof is valid, but the ping it signs isn't.
    #[error(transparent)]
    InvalidPing(#[from] InvalidPing),
    /// The sender sends too often.
    #[error("the sender sends too often")]
    SenderRateLimited(RateLimited),
    /// The sender's capabilities don't allow writing to the ping's path.
    #[error("the sender may not send pings to this path")]
    InboxNotPermitted,
    /// The recipient isn't a user of this homeserver, is disabled, or has no
    /// inbox at the ping's path.
    #[error("this homeserver has no inbox at this path for the recipient")]
    NoInbox,
    /// Creating the ping would exceed a pending-ping limit.
    #[error(transparent)]
    CapacityExceeded(#[from] CapacityExceeded),
    /// The send didn't get its turn: its queue was full, or it waited too
    /// long.
    #[error(transparent)]
    NoTurn(#[from] NoSendTurn),
    #[error(transparent)]
    Storage(#[from] sqlx::Error),
}

/// What is wrong with a signed ping.
#[derive(Debug, thiserror::Error)]
pub(crate) enum InvalidPing {
    /// A field is missing, unknown, or of the wrong type.
    #[error("the ping is malformed")]
    Malformed,
    #[error("the path isn't the path of an inbox")]
    Path,
    #[error("the recipient isn't a public key")]
    Recipient,
    #[error(transparent)]
    Payload(#[from] InvalidPingPayload),
    #[error("the TTL must be at least one second")]
    Ttl,
}

/// Why a fetch returned no pings.
#[derive(Debug, thiserror::Error)]
pub(crate) enum FetchError {
    /// The fetch asks for no ping, for more than a fetch returns, or to wait
    /// longer than a fetch waits.
    #[error("the limit or the wait is out of range")]
    InvalidQuery,
    /// The fetch asks for one inbox, and the session's capabilities don't
    /// allow reading it.
    #[error("the session may not read this inbox")]
    InboxNotPermitted,
    /// The grant or the recipient has the maximum number of waiting long
    /// polls, and none can be ended yet.
    #[error("too many long polls are waiting for the same grant or recipient")]
    TooManyLongPolls(TooManyLongPolls),
    /// The fetch's query didn't get a slot in time.
    #[error(transparent)]
    NoQuerySlot(#[from] NoQuerySlot),
    #[error(transparent)]
    Storage(#[from] sqlx::Error),
}

/// Why an acknowledgment removed no pings.
#[derive(Debug, thiserror::Error)]
pub(crate) enum AcknowledgeError {
    /// The batch is empty, or has more entries than one request can carry.
    #[error("the batch is empty or too large")]
    InvalidBatch,
    /// The acknowledgment's query didn't get a slot in time.
    #[error(transparent)]
    NoQuerySlot(#[from] NoQuerySlot),
    #[error(transparent)]
    Storage(#[from] sqlx::Error),
}
