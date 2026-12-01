//! HTTP routes for creating, checking, and revoking sender sessions.

use axum::{
    extract::{DefaultBodyLimit, State},
    http::StatusCode,
    middleware,
    routing::post,
    Extension, Json, Router,
};
use pubky_common::auth::custom_pop::CustomPop;
use serde::{Deserialize, Serialize};

use super::{
    authenticated_session::AuthenticatedSender,
    error::ExchangeError,
    limits::{REQUEST_BODY_MAX_BYTES, SIGN_IN_QUEUE_RETRY_AFTER},
    service::exchange_credentials,
    session_repository,
    sign_in_limit::limit_sign_ins,
    sign_in_queue::NoSignInTurn,
    SenderSessions,
};
use crate::client_server::inbox::{
    api::{format_timestamp, ApiError, ApiJson},
    client_ip_hash::ClientIpHashes,
};

/// The `/inbox/v1/session` routes. They need no homeserver account: senders
/// can be users of any homeserver.
pub(crate) fn router(sessions: SenderSessions) -> Router {
    Router::new()
        .route(
            "/inbox/v1/session",
            // The sign-in limit runs first, before the body is read.
            post(create_session)
                .layer(DefaultBodyLimit::max(REQUEST_BODY_MAX_BYTES))
                .layer(middleware::from_fn_with_state(
                    sessions.clone(),
                    limit_sign_ins,
                ))
                .delete(delete_session)
                .get(get_session),
        )
        .with_state(sessions)
}

/// The `POST /inbox/v1/session` request body.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionCredentials {
    /// Root-signed compact grant JWS.
    grant: String,
    /// Compact custom proof JWS signed by the grant's client key.
    pop: String,
}

#[derive(Serialize)]
struct SessionResponse {
    access_token: String,
    expires_at: String,
}

async fn create_session(
    State(sessions): State<SenderSessions>,
    Extension(client_ip_hashes): Extension<ClientIpHashes>,
    ApiJson(credentials): ApiJson<SessionCredentials>,
) -> Result<(StatusCode, Json<SessionResponse>), ApiError> {
    let credentials = CustomPop {
        grant: credentials.grant,
        pop: credentials.pop,
    };
    let session = exchange_credentials(&sessions, credentials, &client_ip_hashes)
        .await
        .map_err(exchange_error_response)?;

    let response = SessionResponse {
        access_token: session.token.into_string(),
        expires_at: format_timestamp(session.lifetime_expires_at),
    };
    Ok((StatusCode::CREATED, Json(response)))
}

/// The `GET /inbox/v1/session` response.
#[derive(Serialize)]
struct SessionStatusResponse {
    identity: String,
    expires_at: String,
}

/// Reports whose session the token belongs to and the latest it can end.
/// Extracting the session rejects invalid tokens with `401`, and counts as
/// use, like any authenticated request.
async fn get_session(session: AuthenticatedSender) -> Json<SessionStatusResponse> {
    Json(SessionStatusResponse {
        identity: session.identity.z32(),
        expires_at: format_timestamp(session.lifetime_expires_at),
    })
}

async fn delete_session(
    State(sessions): State<SenderSessions>,
    session: AuthenticatedSender,
) -> Result<StatusCode, ApiError> {
    let was_revoked = session_repository::revoke_session(&sessions.db, &session.token_hash).await?;
    if !was_revoked {
        // A concurrent logout or expiry won the race.
        return Err(ApiError::unauthenticated());
    }
    Ok(StatusCode::NO_CONTENT)
}

fn exchange_error_response(error: ExchangeError) -> ApiError {
    match error {
        ExchangeError::CredentialTooLarge => ApiError::credential_too_large(),
        ExchangeError::InvalidAuthentication => ApiError::invalid_authentication(),
        ExchangeError::CapacityExceeded => ApiError::auth_capacity_exceeded(),
        ExchangeError::NoTurn(NoSignInTurn::QueueFull) => {
            ApiError::rate_limited(SIGN_IN_QUEUE_RETRY_AFTER)
        }
        ExchangeError::NoTurn(NoSignInTurn::TimedOut) => {
            tracing::warn!(
                "an inbox sign-in didn't get its turn in time; the database may be overloaded"
            );
            ApiError::storage_unavailable()
        }
        ExchangeError::InvalidHostClock => {
            tracing::error!("host clock is before the Unix epoch");
            ApiError::storage_unavailable()
        }
        ExchangeError::Storage(error) => ApiError::from(error),
    }
}
