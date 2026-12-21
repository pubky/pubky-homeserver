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
//!
//! The two kinds of routes therefore sit in different places of the client
//! server; see [`InboxRouters`].

mod error;
mod extract;

use std::time::Duration;

use axum::{
    extract::{DefaultBodyLimit, FromRequestParts, State},
    handler::Handler,
    http::{header::CACHE_CONTROL, request::Parts, StatusCode},
    middleware,
    response::Response,
    routing::{get, post},
    Json, Router,
};
use pubky_common::{auth::custom_pop::CustomPop, crypto::PublicKey, inbox as wire};
use serde::Deserialize;
use serde_json::Value;
use time::{format_description::well_known::Rfc3339, OffsetDateTime};
use tokio_util::sync::CancellationToken;

use self::{
    error::ApiError,
    extract::{client_ip_of, ApiJson, ApiQuery},
};
use super::{
    limits::{ACK_BATCH_MAX_ENTRIES, ACK_BODY_MAX_BYTES, FETCH_LIMIT_MAX, SEND_BODY_MAX_BYTES},
    send_rate::AdmittedSend,
    types::{
        from_json_object, parse_revision, Acknowledgment, FetchQuery, InboxPath, PendingPing,
        PingCursor,
    },
    Inbox,
};
use crate::client_server::{
    auth::{
        grant::{service_error::AuthServiceError, session::GrantSession},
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

/// The `/inbox/...` routes, split by where the client server merges them.
pub(crate) struct InboxRouters {
    /// The route of senders. Merge it outside the client server's
    /// middleware: a send carries its own proof, not a grant bearer, and the
    /// inbox applies its own limits to it.
    pub send: Router,
    /// The routes of recipients, which fetch and acknowledge. Merge them
    /// inside the client server's middleware: it resolves their grant
    /// session, and applies the operator's `drive.rate_limits` to them like
    /// to any other request with a session.
    pub recipient: Router,
}

/// The `/inbox/...` routes. Recipients' sessions are rechecked through
/// `auth`, and waiting fetches end when `shutdown` is cancelled.
pub(super) fn routers(inbox: Inbox, auth: AuthState, shutdown: CancellationToken) -> InboxRouters {
    let routes = InboxRoutes {
        inbox,
        auth,
        shutdown,
    };
    // Sending and fetching share a path, and the client server merges their
    // method routers. Only one of two merged method routers can have a
    // fallback, so the send's answers that path's unsupported methods.
    let send = Router::new().route(
        wire::PINGS_ROUTE,
        post(send_ping.layer(DefaultBodyLimit::max(SEND_BODY_MAX_BYTES)))
            .fallback(method_not_allowed),
    );
    let recipient = Router::new()
        .route(wire::PINGS_ROUTE, get(fetch_pings))
        .route(
            wire::ACKNOWLEDGMENTS_ROUTE,
            post(acknowledge_pings.layer(DefaultBodyLimit::max(ACK_BODY_MAX_BYTES)))
                .fallback(method_not_allowed),
        );
    let finish = |router: Router<InboxRoutes>| {
        router
            .layer(middleware::map_response(no_store))
            .with_state(routes.clone())
    };
    InboxRouters {
        send: finish(send),
        recipient: finish(recipient),
    }
}

/// Every inbox response is personal: it holds pings, or says something
/// about one sender or recipient.
async fn no_store(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(CACHE_CONTROL, CACHE_CONTROL_NO_STORE);
    response
}

/// Answers a method that a route doesn't support in the inbox's error
/// envelope. axum adds the `Allow` header.
async fn method_not_allowed() -> ApiError {
    ApiError::method_not_allowed()
}

/// The recipient's grant session, or `401 unauthenticated` without one.
/// Cookie sessions are deprecated and never had inbox access.
fn recipient_session(parts: &Parts) -> Result<GrantSession, ApiError> {
    match parts.extensions.get::<AuthSession>() {
        Some(AuthSession::Grant(session)) => Ok(session.clone()),
        Some(AuthSession::Cookie(_)) | None => Err(ApiError::unauthenticated()),
    }
}

/// The grant session of a recipient who fetches. The fetch is taken from the
/// rates of the recipient and of the grant, and rejected with
/// `429 rate_limited` if either has none left.
///
/// The handler lists it before the query, so axum runs it first: a request
/// without a session is rejected with `401 unauthenticated` before anything
/// else in it is read, and takes nothing from a rate.
struct FetchingSession(GrantSession);

impl FromRequestParts<InboxRoutes> for FetchingSession {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        routes: &InboxRoutes,
    ) -> Result<Self, Self::Rejection> {
        let session = recipient_session(parts)?;
        routes
            .inbox
            .admit_fetch(&session.user_key, &session.grant_id)
            .map_err(|limited| ApiError::rate_limited(limited.retry_after))?;
        Ok(Self(session))
    }
}

/// The grant session of a recipient who acknowledges, like
/// [`FetchingSession`] with the acknowledgment rates. The handler lists it
/// before the body, so a rejected acknowledgment's body is never read.
struct AcknowledgingSession(GrantSession);

impl FromRequestParts<InboxRoutes> for AcknowledgingSession {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        routes: &InboxRoutes,
    ) -> Result<Self, Self::Rejection> {
        let session = recipient_session(parts)?;
        routes
            .inbox
            .admit_acknowledgment(&session.user_key, &session.grant_id)
            .map_err(|limited| ApiError::rate_limited(limited.retry_after))?;
        Ok(Self(session))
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
        .expect("a UTC timestamp with a four-digit year formats as RFC 3339")
}

// --- Send ---------------------------------------------------------------------

/// The `POST /inbox/pings` request body: the sender's credentials, as a
/// [`CustomPop`] that rejects unknown fields. The ping is in the proof's
/// signed data, a [`wire::PingProofData`], and the sender is whoever signed
/// the grant.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SendPingRequest {
    /// Root-signed compact grant JWS.
    grant: String,
    /// Compact ping proof JWS signed by the grant's client key.
    pop: String,
}

/// Admits a send by taking a send from its client IP's rate, and rejects it
/// with `429 ip_rate_limited` if the IP has none left.
///
/// Handlers list it before the body, so axum runs it first: a request from
/// an IP without sends is rejected before its body is read, and one whose
/// body is rejected has used up a send of its IP.
impl FromRequestParts<InboxRoutes> for AdmittedSend {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        routes: &InboxRoutes,
    ) -> Result<Self, Self::Rejection> {
        routes
            .inbox
            .admit_send(client_ip_of(parts)?)
            .map_err(|limited| ApiError::ip_rate_limited(limited.retry_after))
    }
}

/// The response is identical for creation and replacement, so the sender
/// can't tell whether the recipient acknowledged an earlier ping.
async fn send_ping(
    State(routes): State<InboxRoutes>,
    send: AdmittedSend,
    ApiJson(request): ApiJson<SendPingRequest>,
) -> Result<Json<wire::AcceptedPing>, ApiError> {
    let credentials = CustomPop {
        grant: request.grant,
        pop: request.pop,
    };
    let accepted = routes.inbox.send_ping(send, &credentials).await?;

    Ok(Json(wire::AcceptedPing {
        accepted_at: format_timestamp(accepted.accepted_at),
        expires_at: format_timestamp(accepted.expires_at),
    }))
}

// --- Fetch --------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FetchParameters {
    /// Maximum number of pings to return, 1 to 100. Defaults to 100.
    limit: Option<u32>,
    /// Seconds to wait for a ping if none is pending, 0 to 25. Defaults to 0.
    wait: Option<u32>,
    /// The inbox to fetch from: the path of its `.inbox` file.
    path: String,
    /// Only the pings after the one with this `cursor`.
    after: Option<String>,
}

impl FetchParameters {
    /// The query and the wait these parameters ask for, with the defaults
    /// applied. The service checks their ranges.
    fn into_query_and_wait(self) -> Result<(FetchQuery, Duration), ApiError> {
        let inbox = InboxPath::parse(&self.path).map_err(|_| ApiError::invalid_path())?;
        let after = self
            .after
            .as_deref()
            .map(PingCursor::parse)
            .transpose()
            .map_err(|_| ApiError::invalid_request())?;
        let query = FetchQuery {
            inbox,
            after,
            limit: self.limit.unwrap_or(FETCH_LIMIT_MAX),
        };
        let wait = Duration::from_secs(self.wait.unwrap_or(0).into());
        Ok((query, wait))
    }
}

fn pending_ping_response(ping: PendingPing) -> wire::PendingPing {
    wire::PendingPing {
        sender: ping.sender,
        path: ping.inbox,
        revision: ping.revision.to_string(),
        received_at: format_timestamp(ping.received_at),
        expires_at: format_timestamp(ping.expires_at),
        payload: ping.payload,
        cursor: PingCursor::of(ping.received_at, ping.row_id).to_string(),
    }
}

/// Returns the pings in the inbox at `path`, which the session must be
/// allowed to read. Disabled users can still fetch their pings.
///
/// Pings a client leaves unacknowledged stay at the front of the inbox's
/// receive order. `after` lets it read past them.
async fn fetch_pings(
    State(routes): State<InboxRoutes>,
    FetchingSession(session): FetchingSession,
    ApiQuery(parameters): ApiQuery<FetchParameters>,
) -> Result<Json<wire::PendingPings>, ApiError> {
    let (query, wait) = parameters.into_query_and_wait()?;

    let fetched = routes
        .inbox
        .fetch_pings(
            &session.user_key,
            &session.grant_id,
            &session.capabilities,
            &query,
            wait,
            &routes.shutdown,
        )
        .await?;

    if fetched.must_recheck_session {
        // The session can be signed out or its grant revoked while the fetch
        // runs. Such a session gets no pings.
        routes
            .auth
            .grant_auth_service
            .validate_active_grant_session(&session)
            .await
            .map_err(|error| match error {
                AuthServiceError::Internal(error) => ApiError::from(error),
                _ => ApiError::unauthenticated(),
            })?;
    }

    Ok(Json(wire::PendingPings {
        pings: fetched
            .pings
            .into_iter()
            .map(pending_ping_response)
            .collect(),
    }))
}

// --- Acknowledge --------------------------------------------------------------

/// Always `204`: entries that match no pending ping, or whose path the
/// session may not write, are ignored without revealing whether they exist.
/// Disabled users can acknowledge too: like deleting their files, it only
/// removes data.
async fn acknowledge_pings(
    State(routes): State<InboxRoutes>,
    AcknowledgingSession(session): AcknowledgingSession,
    ApiJson(request): ApiJson<AcknowledgeRequestBody>,
) -> Result<StatusCode, ApiError> {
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

/// A [`wire::AcknowledgeRequest`] whose entries are still JSON, so that
/// [`from_json_object`] can reject an entry that isn't a JSON object.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AcknowledgeRequestBody {
    pings: Vec<Value>,
}

fn parse_acknowledgment(entry: &Value) -> Result<Acknowledgment, ApiError> {
    let entry: wire::Acknowledgment =
        from_json_object(entry).ok_or_else(ApiError::invalid_request)?;
    Ok(Acknowledgment {
        sender: PublicKey::from_exact_z32(&entry.sender).ok_or_else(ApiError::invalid_request)?,
        inbox: InboxPath::parse(&entry.path).map_err(|_| ApiError::invalid_path())?,
        revision: parse_revision(&entry.revision).ok_or_else(ApiError::invalid_request)?,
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
