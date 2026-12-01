use super::{
    capacity::CapacityExceeded, long_polls::TooManyLongPolls, send_queue::NoSendTurn,
    send_rate::SendRateRejection,
};
use crate::client_server::inbox::rate_limit::RateLimited;

/// Why a send wasn't stored.
#[derive(Debug, thiserror::Error)]
pub(crate) enum SendError {
    /// The sender sends too often.
    #[error("the sender sends too often")]
    IdentityRateLimited(RateLimited),
    /// The sends from the client IP the send comes from are too frequent.
    #[error("the sender's client IP sends too often")]
    OriginRateLimited(RateLimited),
    /// The sender's capabilities don't allow writing to the ping's path.
    #[error("the sender may not send pings to this path")]
    PathNotPermitted,
    /// The recipient isn't a user of this homeserver, or is disabled.
    #[error("this homeserver has no inbox for the recipient")]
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

impl From<SendRateRejection> for SendError {
    fn from(rejection: SendRateRejection) -> Self {
        match rejection {
            SendRateRejection::Identity(limited) => Self::IdentityRateLimited(limited),
            SendRateRejection::Origin(limited) => Self::OriginRateLimited(limited),
        }
    }
}

/// Why a fetch returned no pings.
#[derive(Debug, thiserror::Error)]
pub(crate) enum ReceiveError {
    /// The grant or the recipient has the maximum number of waiting long
    /// polls, and none can be ended yet.
    #[error("too many long polls are waiting for the same grant or recipient")]
    TooManyLongPolls(TooManyLongPolls),
    #[error(transparent)]
    Storage(#[from] sqlx::Error),
}
