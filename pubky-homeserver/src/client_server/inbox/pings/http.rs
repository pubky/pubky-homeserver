//! HTTP routes for sending, receiving, and acknowledging pings.
//!
//! Senders can be users of any homeserver, so each send carries a proof
//! signed with the sender's grant; see [`ping_proof`](super::ping_proof).
//! Recipients are users of this homeserver and authenticate with their normal
//! grant session, so revoking the grant also stops them from reading their
//! inbox.

use std::time::{Duration, Instant};

use axum::{
    extract::{DefaultBodyLimit, Request, State},
    handler::Handler,
    http::StatusCode,
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::post,
    Extension, Json, Router,
};
use pubky_common::{
    auth::custom_pop::CustomPop,
    capabilities::{Action, Capabilities},
    crypto::PublicKey,
};
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use super::{
    capacity::CapacityExceeded,
    error::{ReceiveError, SendError},
    limits::{
        ACK_BATCH_MAX_ENTRIES, ACK_BODY_MAX_BYTES, FETCH_LIMIT_MAX, MAX_WAIT_SECONDS,
        SEND_BODY_MAX_BYTES, SEND_QUEUE_RETRY_AFTER,
    },
    ping_proof::{verify_signed_ping, PingProofError},
    send_queue::NoSendTurn,
    service,
    types::{
        Acknowledgment, InvalidPingPayload, PathScope, PendingPing, PingCursor, PingPath,
        PingPayload, PingSelection, PingSubmission,
    },
    Pings,
};
use crate::client_server::{
    auth::{
        grant::session::GrantSession,
        grant::{middleware::GrantAuthenticationLayer, service_error::AuthServiceError},
        AuthSession, AuthState,
    },
    inbox::{
        api::{format_timestamp, ApiError, ApiJson, ApiQuery, ClientIp},
        client_ip_hash::ClientIpHashes,
    },
};

/// State of the ping routes. Cloning is cheap.
#[derive(Clone)]
struct PingRoutes {
    pings: Pings,
    /// Resolves and rechecks the recipients' grant sessions.
    auth: AuthState,
    /// Cancelled when the client server shuts down, so waiting fetches end
    /// promptly.
    shutdown: CancellationToken,
}

/// The `/inbox/pings` routes. Waiting fetches end when `shutdown` is
/// cancelled.
pub(crate) fn router(pings: Pings, auth: AuthState, shutdown: CancellationToken) -> Router {
    // Only the recipient's routes resolve grant sessions. A send carries its
    // own proof and needs no account here.
    let grant_authentication = GrantAuthenticationLayer::new(auth.clone());
    let routes = PingRoutes {
        pings,
        auth,
        shutdown,
    };
    Router::new()
        .route(
            "/inbox/pings",
            post(send_ping)
                .layer(DefaultBodyLimit::max(SEND_BODY_MAX_BYTES))
                // Runs first, before the body is read.
                .layer(middleware::from_fn_with_state(
                    routes.clone(),
                    reject_origins_without_sends,
                ))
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
        .with_state(routes)
}

/// The recipient's grant session. Cookie sessions are deprecated and never
/// had inbox access.
fn recipient_session(session: Option<AuthSession>) -> Result<GrantSession, ApiError> {
    match session {
        Some(AuthSession::Grant(session)) => Ok(session),
        Some(AuthSession::Cookie(_)) | None => Err(ApiError::unauthenticated()),
    }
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

/// The `ping` object of a ping proof's signed data. There is no `sender`
/// field: unknown fields are rejected.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedPingFields {
    /// The inbox the ping goes to: the path of its `.inbox` file.
    path: String,
    recipient: String,
    /// Opaque string in an encoding the application chooses. Optional: the
    /// path alone can say what's new.
    payload: Option<String>,
    /// Seconds until the ping expires. Defaults to the configured default TTL
    /// and is capped at the configured maximum.
    ttl_seconds: Option<i64>,
}

/// Identical for creation and replacement, so the sender can't tell whether
/// the recipient acknowledged an earlier ping at the same path.
#[derive(Serialize)]
struct SendPingResponse {
    accepted_at: String,
    expires_at: String,
}

/// Rejects a send with `429 ip_rate_limited` if its client IP has no send
/// left, before the body is read or a signature checked. Otherwise passes the
/// request on with the [`ClientIpHashes`] in its extensions, so the handler
/// doesn't hash the address again.
///
/// It takes no send: [`send_ping`] does, once it knows whether the sender has
/// one left.
async fn reject_origins_without_sends(
    State(routes): State<PingRoutes>,
    ClientIp(client_ip): ClientIp,
    mut request: Request,
    next: Next,
) -> Response {
    let pings = &routes.pings;
    let sender_origin = pings.ip_hash_pepper.hash_client_ip(client_ip);
    if let Err(limited) = pings
        .send_rate_limit
        .check_origin(&sender_origin, Instant::now())
    {
        return ApiError::ip_rate_limited(limited.retry_after).into_response();
    }
    request.extensions_mut().insert(sender_origin);
    next.run(request).await
}

async fn send_ping(
    State(routes): State<PingRoutes>,
    Extension(sender_origin): Extension<ClientIpHashes>,
    request: Result<ApiJson<SendPingRequest>, ApiError>,
) -> Result<Json<SendPingResponse>, ApiError> {
    let pings = &routes.pings;
    let verified = request
        .and_then(|ApiJson(request)| verified_submission(pings, request, sender_origin.clone()));
    let (sender_capabilities, ping) = match verified {
        Ok(verified) => verified,
        Err(rejection) => {
            // Reading the body and checking its signatures cost work, and
            // until they succeed, no sender is known who could be charged.
            // The origin pays instead, so these requests are limited too.
            pings
                .send_rate_limit
                .charge_rejected_request(&sender_origin, Instant::now());
            return Err(rejection);
        }
    };

    let accepted = service::send_ping(pings, &sender_capabilities, &ping)
        .await
        .map_err(|error| match error {
            SendError::IdentityRateLimited(limited) => ApiError::rate_limited(limited.retry_after),
            SendError::OriginRateLimited(limited) => ApiError::ip_rate_limited(limited.retry_after),
            SendError::PathNotPermitted => ApiError::path_not_permitted(),
            SendError::NoInbox => ApiError::inbox_not_found(),
            SendError::CapacityExceeded(limit) => capacity_error_response(limit),
            SendError::NoTurn(NoSendTurn::QueueFull) => {
                ApiError::rate_limited(SEND_QUEUE_RETRY_AFTER)
            }
            SendError::NoTurn(NoSendTurn::TimedOut) => {
                tracing::warn!(
                    "an inbox send didn't get its turn in time; the database may be overloaded"
                );
                ApiError::storage_unavailable()
            }
            SendError::Storage(error) => ApiError::from(error),
        })?;

    Ok(Json(SendPingResponse {
        accepted_at: format_timestamp(accepted.accepted_at),
        expires_at: format_timestamp(accepted.expires_at),
    }))
}

/// Verifies the request's proof and validates the ping it signs. Returns the
/// ping to store, sent from `sender_origin`, and the sender's capabilities.
fn verified_submission(
    pings: &Pings,
    request: SendPingRequest,
    sender_origin: ClientIpHashes,
) -> Result<(Capabilities, PingSubmission), ApiError> {
    let credentials = CustomPop {
        grant: request.grant,
        pop: request.pop,
    };
    let signed =
        verify_signed_ping(&credentials, &pings.homeserver).map_err(|error| match error {
            PingProofError::CredentialTooLarge => ApiError::credential_too_large(),
            PingProofError::Invalid => ApiError::invalid_authentication(),
            PingProofError::InvalidHostClock => {
                tracing::error!("host clock is before the Unix epoch");
                ApiError::storage_unavailable()
            }
        })?;
    let fields =
        SignedPingFields::deserialize(signed.ping).map_err(|_| ApiError::invalid_request())?;

    let path = PingPath::parse(&fields.path).map_err(|_| ApiError::invalid_path())?;
    let recipient =
        PublicKey::try_from_z32(&fields.recipient).map_err(|_| ApiError::invalid_recipient())?;
    let payload =
        fields
            .payload
            .map(PingPayload::new)
            .transpose()
            .map_err(|error| match error {
                InvalidPingPayload::Empty | InvalidPingPayload::ContainsNul => {
                    ApiError::invalid_payload()
                }
                InvalidPingPayload::TooLarge => ApiError::payload_too_large(),
            })?;
    let ttl_seconds = pings
        .ttl_policy
        .resolve(fields.ttl_seconds)
        .map_err(|_| ApiError::invalid_ttl())?;

    let ping = PingSubmission {
        sender: signed.sender,
        // Pings are charged to the network they're sent from, so a user who
        // switches networks escapes a full one at once.
        sender_origin,
        recipient,
        path,
        payload,
        ttl_seconds,
    };
    Ok((signed.sender_capabilities, ping))
}

fn capacity_error_response(limit: CapacityExceeded) -> ApiError {
    match limit {
        CapacityExceeded::Sender => ApiError::sender_limit(),
        // Clients react to all three the same way: by switching networks.
        CapacityExceeded::OriginNetwork
        | CapacityExceeded::OriginSite
        | CapacityExceeded::OriginInInbox => ApiError::ip_limit(),
        // A sender can't tell one full inbox from all of the recipient's
        // inboxes together, and needn't: both clear as the recipient
        // acknowledges pings.
        CapacityExceeded::Recipient | CapacityExceeded::Inbox => ApiError::inbox_full(),
        CapacityExceeded::Service => ApiError::service_capacity_exceeded(),
    }
}

// --- Receive ------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReceiveQuery {
    /// Maximum number of pings to return, 1 to 100. Defaults to 100.
    limit: Option<u32>,
    /// Seconds to wait for a ping if none is pending, 0 to 25. Defaults to 0.
    wait: Option<u32>,
    /// Only the pings in the inbox at this path.
    path: Option<String>,
    /// Only the pings after the one with this `cursor`.
    after: Option<String>,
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
    State(routes): State<PingRoutes>,
    session: Option<AuthSession>,
    ApiQuery(query): ApiQuery<ReceiveQuery>,
) -> Result<Json<ReceiveResponse>, ApiError> {
    let session = recipient_session(session)?;
    let limit = query.limit.unwrap_or(FETCH_LIMIT_MAX);
    let wait_seconds = query.wait.unwrap_or(0);
    if !(1..=FETCH_LIMIT_MAX).contains(&limit) || wait_seconds > MAX_WAIT_SECONDS {
        return Err(ApiError::invalid_request());
    }
    let inbox = query
        .path
        .as_deref()
        .map(PingPath::parse)
        .transpose()
        .map_err(|_| ApiError::invalid_path())?;
    // An inbox the session can't read would look empty forever. Tell the
    // client instead; it learns nothing about the inbox from this.
    if let Some(inbox) = &inbox {
        if !session
            .capabilities
            .permits(inbox.as_storage_path(), Action::Read)
        {
            return Err(ApiError::path_not_permitted());
        }
    }
    let after = query
        .after
        .as_deref()
        .map(PingCursor::parse)
        .transpose()
        .map_err(|_| ApiError::invalid_request())?;
    let selection = PingSelection {
        scope: PathScope::of(&session.capabilities, Action::Read),
        inbox,
        after,
        limit,
    };

    let pending = service::receive_pings(
        &routes.pings,
        &session.user_key,
        &session.grant_id,
        &selection,
        Duration::from_secs(wait_seconds.into()),
        &routes.shutdown,
    )
    .await
    .map_err(|error| match error {
        ReceiveError::TooManyLongPolls(rejected) => ApiError::rate_limited(rejected.retry_after),
        ReceiveError::Storage(error) => ApiError::from(error),
    })?;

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
    State(routes): State<PingRoutes>,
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

    service::acknowledge_pings(
        &routes.pings,
        &session.user_key,
        &session.capabilities,
        &acknowledgments,
    )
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
