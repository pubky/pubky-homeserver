//! The inbox's HTTP routes: sending, receiving, and acknowledging pings.
//!
//! The handlers turn requests into calls of the use cases in
//! [`service`](super::service) and their results into responses. Errors are
//! JSON with a stable code; see [`ApiError`].
//!
//! Senders can be users of any homeserver, so each send carries a proof
//! signed with the sender's grant; see [`ping_proof`](super::ping_proof).
//! Recipients are users of this homeserver and authenticate with their normal
//! grant session, so revoking the grant also stops them from reading their
//! inbox.

mod error;
mod extract;

use std::time::Duration;

use axum::{
    extract::{DefaultBodyLimit, FromRequestParts, State},
    handler::Handler,
    http::{header::CACHE_CONTROL, request::Parts, StatusCode},
    middleware,
    response::Response,
    routing::post,
    Json, Router,
};
use pubky_common::{auth::custom_pop::CustomPop, crypto::PublicKey};
use serde::{Deserialize, Serialize};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use self::{
    error::ApiError,
    extract::{ApiJson, ApiQuery, ClientIp},
};
use super::{
    limits::{
        ACK_BATCH_MAX_ENTRIES, ACK_BODY_MAX_BYTES, FETCH_LIMIT_MAX, MAX_WAIT_SECONDS,
        SEND_BODY_MAX_BYTES,
    },
    send_rate::AdmittedSend,
    service::ReceiveQuery,
    types::{Acknowledgment, PendingPing, PingCursor, PingPath},
    Inbox,
};
use crate::client_server::{
    auth::{
        grant::session::GrantSession,
        grant::{middleware::GrantAuthenticationLayer, service_error::AuthServiceError},
        AuthSession, AuthState,
    },
    cache_policy::CACHE_CONTROL_NO_STORE,
};

/// State of the inbox routes. Cloning is cheap.
#[derive(Clone)]
struct InboxRoutes {
    inbox: Inbox,
    /// Resolves and rechecks the recipients' grant sessions.
    auth: AuthState,
    /// Cancelled when the client server shuts down, so waiting fetches end
    /// promptly.
    shutdown: CancellationToken,
}

/// The `/inbox/...` routes. Waiting fetches end when `shutdown` is cancelled.
pub(super) fn router(inbox: Inbox, auth: AuthState, shutdown: CancellationToken) -> Router {
    // Only the recipient's routes resolve grant sessions. A send carries its
    // own proof and needs no account here.
    let grant_authentication = GrantAuthenticationLayer::new(auth.clone());
    let routes = InboxRoutes {
        inbox,
        auth,
        shutdown,
    };
    Router::new()
        .route(
            "/inbox/pings",
            post(send_ping.layer(DefaultBodyLimit::max(SEND_BODY_MAX_BYTES)))
                .get(receive_pings.layer(grant_authentication.clone())),
        )
        .route(
            "/inbox/pings/ack",
            post(
                acknowledge_pings
                    .layer(grant_authentication)
                    .layer(DefaultBodyLimit::max(ACK_BODY_MAX_BYTES)),
            ),
        )
        .layer(middleware::map_response(no_store))
        .with_state(routes)
}

/// Every inbox response is personal: identities or pings.
async fn no_store(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(CACHE_CONTROL, CACHE_CONTROL_NO_STORE);
    response
}

/// The recipient's grant session. Cookie sessions are deprecated and never
/// had inbox access.
fn recipient_session(session: Option<AuthSession>) -> Result<GrantSession, ApiError> {
    match session {
        Some(AuthSession::Grant(session)) => Ok(session),
        Some(AuthSession::Cookie(_)) | None => Err(ApiError::unauthenticated()),
    }
}

/// Formats a timestamp for API responses: RFC 3339 in UTC with whole seconds,
/// for example `2026-10-07T12:00:00Z`. Sub-second precision is truncated, so a
/// reported expiry is never later than the real one.
fn format_timestamp(timestamp: OffsetDateTime) -> String {
    timestamp
        .to_offset(time::UtcOffset::UTC)
        .replace_nanosecond(0)
        .expect("zero nanoseconds are always valid")
        .format(&Rfc3339)
        .expect("a UTC timestamp within PostgreSQL's range formats as RFC 3339")
}

// --- Send ---------------------------------------------------------------------

/// The `POST /inbox/pings` request body: the sender's credentials. The ping
/// is in the proof's signed data, and the sender is whoever signed the grant.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SendPingRequest {
    /// Root-signed compact grant JWS.
    grant: String,
    /// Compact ping proof JWS signed by the grant's client key.
    pop: String,
}

/// Identical for creation and replacement, so the sender can't tell whether
/// the recipient acknowledged an earlier ping at the same path.
#[derive(Serialize)]
struct SendPingResponse {
    accepted_at: String,
    expires_at: String,
}

/// Admits a send if its client IP has a send left, and rejects it with
/// `429 ip_rate_limited` otherwise.
///
/// Handlers list it before the body, so axum runs it first: a request from
/// an IP without sends is rejected before its body is read, and one whose
/// body is rejected still takes a send from its IP, because the
/// [`AdmittedSend`] is dropped then.
impl FromRequestParts<InboxRoutes> for AdmittedSend {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        routes: &InboxRoutes,
    ) -> Result<Self, Self::Rejection> {
        let ClientIp(client_ip) = ClientIp::from_request_parts(parts, routes).await?;
        routes
            .inbox
            .admit_send(client_ip)
            .map_err(|limited| ApiError::ip_rate_limited(limited.retry_after))
    }
}

async fn send_ping(
    State(routes): State<InboxRoutes>,
    send: AdmittedSend,
    ApiJson(request): ApiJson<SendPingRequest>,
) -> Result<Json<SendPingResponse>, ApiError> {
    let credentials = CustomPop {
        grant: request.grant,
        pop: request.pop,
    };
    let accepted = routes.inbox.send_ping(send, &credentials).await?;

    Ok(Json(SendPingResponse {
        accepted_at: format_timestamp(accepted.accepted_at),
        expires_at: format_timestamp(accepted.expires_at),
    }))
}

// --- Receive ------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReceiveParameters {
    /// Maximum number of pings to return, 1 to 100. Defaults to 100.
    limit: Option<u32>,
    /// Seconds to wait for a ping if none is pending, 0 to 25. Defaults to 0.
    wait: Option<u32>,
    /// Only the pings in the inbox at this path.
    path: Option<String>,
    /// Only the pings after the one with this `cursor`.
    after: Option<String>,
}

impl ReceiveParameters {
    fn into_query(self) -> Result<ReceiveQuery, ApiError> {
        let limit = self.limit.unwrap_or(FETCH_LIMIT_MAX);
        let wait_seconds = self.wait.unwrap_or(0);
        if !(1..=FETCH_LIMIT_MAX).contains(&limit) || wait_seconds > MAX_WAIT_SECONDS {
            return Err(ApiError::invalid_request());
        }
        let inbox = self
            .path
            .as_deref()
            .map(PingPath::parse)
            .transpose()
            .map_err(|_| ApiError::invalid_path())?;
        let after = self
            .after
            .as_deref()
            .map(PingCursor::parse)
            .transpose()
            .map_err(|_| ApiError::invalid_request())?;
        Ok(ReceiveQuery {
            inbox,
            after,
            limit,
            wait: Duration::from_secs(wait_seconds.into()),
        })
    }
}

#[derive(Serialize)]
struct ReceiveResponse {
    pings: Vec<PingResponse>,
}

#[derive(Serialize)]
struct PingResponse {
    sender: String,
    path: String,
    revision: String,
    received_at: String,
    expires_at: String,
    /// The payload exactly as the sender submitted it, or `null` without one.
    payload: Option<String>,
    /// The ping's position in the receive order, for `after`.
    cursor: String,
}

impl From<PendingPing> for PingResponse {
    fn from(ping: PendingPing) -> Self {
        Self {
            sender: ping.sender,
            path: ping.path,
            revision: ping.revision.to_string(),
            received_at: format_timestamp(ping.received_at),
            expires_at: format_timestamp(ping.expires_at),
            payload: ping.payload,
            cursor: PingCursor::of(ping.received_at).to_string(),
        }
    }
}

/// Returns only pings whose paths the session may read. Disabled users can
/// still fetch their pings.
///
/// Pings a client leaves unacknowledged stay at the front of the receive
/// order. `after` lets it read past them, and `path` read one inbox apart
/// from the others.
async fn receive_pings(
    State(routes): State<InboxRoutes>,
    session: Option<AuthSession>,
    ApiQuery(parameters): ApiQuery<ReceiveParameters>,
) -> Result<Json<ReceiveResponse>, ApiError> {
    let session = recipient_session(session)?;
    let query = parameters.into_query()?;

    let pending = routes
        .inbox
        .receive_pings(
            &session.user_key,
            &session.grant_id,
            &session.capabilities,
            query,
            &routes.shutdown,
        )
        .await?;

    // The session can be signed out or its grant revoked while the fetch
    // waits. Such a session gets no pings.
    routes
        .auth
        .grant_auth_service
        .validate_active_grant_session(&session)
        .await
        .map_err(|error| match error {
            AuthServiceError::Internal(error) => ApiError::from(error),
            _ => ApiError::unauthenticated(),
        })?;

    Ok(Json(ReceiveResponse {
        pings: pending.into_iter().map(PingResponse::from).collect(),
    }))
}

// --- Acknowledge --------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AcknowledgeRequest {
    pings: Vec<AcknowledgmentRequest>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AcknowledgmentRequest {
    sender: String,
    path: String,
    revision: String,
}

/// Always `204`: entries that match no pending ping, or whose path the
/// session may not write, are ignored without revealing whether they exist.
/// Disabled users can acknowledge too: like deleting their files, it only
/// removes data.
async fn acknowledge_pings(
    State(routes): State<InboxRoutes>,
    session: Option<AuthSession>,
    ApiJson(request): ApiJson<AcknowledgeRequest>,
) -> Result<StatusCode, ApiError> {
    let session = recipient_session(session)?;
    if !(1..=ACK_BATCH_MAX_ENTRIES).contains(&request.pings.len()) {
        return Err(ApiError::invalid_request());
    }
    let acknowledgments = request
        .pings
        .iter()
        .map(parse_acknowledgment)
        .collect::<Result<Vec<_>, _>>()?;

    routes
        .inbox
        .acknowledge_pings(&session.user_key, &session.capabilities, &acknowledgments)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

fn parse_acknowledgment(entry: &AcknowledgmentRequest) -> Result<Acknowledgment, ApiError> {
    Ok(Acknowledgment {
        sender: PublicKey::try_from_z32(&entry.sender).map_err(|_| ApiError::invalid_request())?,
        path: PingPath::parse(&entry.path).map_err(|_| ApiError::invalid_path())?,
        revision: Uuid::parse_str(&entry.revision).map_err(|_| ApiError::invalid_request())?,
    })
}

#[cfg(test)]
mod tests {
    use time::macros::datetime;

    use super::*;

    #[test]
    fn timestamps_are_utc_with_whole_seconds() {
        let timestamp = datetime!(2026-10-07 14:00:00.999 +2);

        assert_eq!(format_timestamp(timestamp), "2026-10-07T12:00:00Z");
    }
}
