//! Bearer-token authentication of senders.

use axum::{
    extract::{FromRef, FromRequestParts},
    http::{header::AUTHORIZATION, request::Parts, HeaderMap},
};
use pubky_common::{capabilities::Capabilities, crypto::PublicKey};
use sqlx::PgPool;
use time::OffsetDateTime;

use super::{
    error::SessionError,
    session_repository::{self, ActiveSession, SessionLookup},
    session_token::{SessionToken, SessionTokenHash},
};
use crate::client_server::inbox::api::ApiError;

/// The active sender session behind a request's `Authorization: Bearer` token.
///
/// Extracting it rejects the request with `401 unauthenticated` for a missing,
/// malformed, or unknown token and `401 session_expired` for an expired one.
/// Each extraction checks the database, so a logged-out session stops working
/// immediately.
///
/// Works with any router state that provides the database pool through
/// [`FromRef`], so the ping routes can authenticate senders without sharing
/// the sender session state.
pub(crate) struct AuthenticatedSender {
    pub identity: PublicKey,
    /// The capabilities of the grant the session was exchanged for. A send
    /// needs write capability on the ping's path.
    pub capabilities: Capabilities,
    /// The latest the session can end: a year after it was created, or when
    /// its grant expires. It ends earlier if it's unused for 30 days.
    pub lifetime_expires_at: OffsetDateTime,
    pub token_hash: SessionTokenHash,
}

impl<S> FromRequestParts<S> for AuthenticatedSender
where
    PgPool: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, ApiError> {
        let token = bearer_token(&parts.headers).ok_or(ApiError::unauthenticated())?;
        let token_hash = token.hash();
        let session = find_active_session(&PgPool::from_ref(state), &token_hash).await?;
        Ok(Self {
            identity: session.identity,
            capabilities: session.capabilities,
            lifetime_expires_at: session.lifetime_expires_at,
            token_hash,
        })
    }
}

async fn find_active_session(
    db: &PgPool,
    token_hash: &SessionTokenHash,
) -> Result<ActiveSession, SessionError> {
    match session_repository::find_session_and_extend_idle_expiry(db, token_hash).await? {
        SessionLookup::Active(session) => Ok(*session),
        SessionLookup::Expired => Err(SessionError::Expired),
        SessionLookup::Unknown => Err(SessionError::Unknown),
    }
}

fn bearer_token(headers: &HeaderMap) -> Option<SessionToken> {
    let authorization = headers.get(AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = authorization.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("Bearer") {
        return None;
    }
    SessionToken::parse(token)
}

impl From<SessionError> for ApiError {
    fn from(error: SessionError) -> Self {
        match error {
            SessionError::Unknown => ApiError::unauthenticated(),
            SessionError::Expired => ApiError::session_expired(),
            SessionError::Storage(error) => ApiError::from(error),
        }
    }
}
