use super::sign_in_queue::NoSignInTurn;

/// Why a sign-in didn't create a sender session.
#[derive(Debug, thiserror::Error)]
pub(crate) enum ExchangeError {
    #[error("a credential exceeds its size limit")]
    CredentialTooLarge,
    /// Any rejected credential: bad signature, expired grant, wrong proof
    /// data, stale proof, or replay. Callers must not reveal which.
    #[error("invalid authentication credentials")]
    InvalidAuthentication,
    /// The homeserver holds the maximum number of replay records.
    #[error("replay-record capacity exhausted")]
    CapacityExceeded,
    /// The sign-in didn't get its turn: its identity's queue was full, or it
    /// waited too long. The proof wasn't consumed.
    #[error(transparent)]
    NoTurn(#[from] NoSignInTurn),
    /// The host clock is before the Unix epoch, so nothing can be verified.
    #[error("host clock is before the Unix epoch")]
    InvalidHostClock,
    #[error(transparent)]
    Storage(#[from] sqlx::Error),
}

/// Why a bearer token doesn't authenticate a request.
#[derive(Debug, thiserror::Error)]
pub(crate) enum SessionError {
    /// The token was never issued, or its session was logged out or cleaned up.
    #[error("unknown session")]
    Unknown,
    #[error("session expired")]
    Expired,
    #[error(transparent)]
    Storage(#[from] sqlx::Error),
}

/// Why storing a new sender session failed.
#[derive(Debug, thiserror::Error)]
pub(crate) enum SessionCreationError {
    /// The grant expired, in database time, before the session could be created.
    #[error("grant expired before the session was created")]
    GrantExpired,
    #[error(transparent)]
    Storage(#[from] sqlx::Error),
}
