//! Grant-based route handlers.
//!
//! Grant session creation and grant management endpoints.

use axum::{
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    Json,
};
use pubky_common::auth::{
    grant_session_responses::{
        GrantInfo, GRANT_LIST_CURSOR_HEADER, GRANT_LIST_LIMIT_HEADER, MAX_GRANT_LIST_PAGE_SIZE,
    },
    jws::GrantId,
};
use serde::Deserialize;

use super::crypto::jws_crypto::JwsCompact;
use super::persistence::grant::GrantEntity;
use super::service::GrantAuthService;
use super::service_error::AuthServiceError;
use crate::client_server::auth::AuthSession;
use crate::client_server::auth::AuthState;
use crate::persistence::sql::signup_code::SignupCode;
use crate::shared::{split_list_page, HttpError, HttpResult};

// ── Request/response types ─────────────────────────────────────────────────

/// JSON request body for grant-based session creation.
#[derive(Deserialize)]
pub struct CreateGrantSessionRequest {
    /// Parent grant JWS (user-signed), present when `grant` is a child grant.
    pub parent: Option<JwsCompact>,
    /// Grant JWS, signed by the user or, for a child grant, by the parent's key.
    pub grant: JwsCompact,
    /// PoP proof JWS (client-signed).
    pub pop: JwsCompact,
}

/// JSON request body for reconnecting a blocked app.
#[derive(Deserialize)]
pub struct ReconnectRequest {
    /// Parent grant JWS (user-signed).
    pub parent: JwsCompact,
    /// `pubky-reconnect` proof JWS, signed by the parent's key.
    pub proof: JwsCompact,
}

/// Query parameters for the signup endpoint.
#[derive(Deserialize)]
pub(crate) struct SignupParams {
    signup_token: Option<String>,
}

fn grant_info_from_entity(g: GrantEntity) -> GrantInfo {
    GrantInfo {
        grant_id: g.id,
        client_id: g.client_id.to_string(),
        capabilities: g.capabilities.to_string(),
        issued_at: g.issued_at as u64,
        expires_at: g.expires_at as u64,
        kind: g.kind,
        parent_id: g.parent_id,
    }
}

fn parse_signup_token(token: Option<String>) -> HttpResult<Option<SignupCode>> {
    token
        .map(SignupCode::new)
        .transpose()
        .map_err(|e| HttpError::bad_request(format!("Invalid signup token format: {e}")))
}

// ── Grant session creation ─────────────────────────────────────────────────

/// `POST /auth/grant/session` — exchange a grant or parent/child chain + PoP for
/// an opaque bearer.
pub async fn create_grant_session(
    State(state): State<AuthState>,
    Json(request): Json<CreateGrantSessionRequest>,
) -> HttpResult<impl IntoResponse> {
    let service = &state.grant_auth_service;
    let response = match &request.parent {
        Some(parent) => {
            service
                .create_child_grant_session(parent, &request.grant, &request.pop)
                .await?
        }
        None => {
            service
                .create_grant_session(&request.grant, &request.pop)
                .await?
        }
    };
    Ok(Json(response))
}

/// `POST /auth/grant/reconnect` — clear an app's reconnection block under a parent.
pub async fn reconnect(
    State(state): State<AuthState>,
    Json(request): Json<ReconnectRequest>,
) -> HttpResult<impl IntoResponse> {
    state
        .grant_auth_service
        .reconnect_app(&request.parent, &request.proof)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /auth/grant/signup` — create a new user with a grant + PoP proof.
///
/// Same input shape as session creation, but does not store the grant or mint a bearer.
/// Optional `signup_token` query param when signup tokens are required.
pub async fn signup(
    State(state): State<AuthState>,
    Query(params): Query<SignupParams>,
    Json(request): Json<CreateGrantSessionRequest>,
) -> HttpResult<impl IntoResponse> {
    if request.parent.is_some() {
        return Err(HttpError::bad_request("Signup accepts direct grants only"));
    }
    let signup_token = parse_signup_token(params.signup_token)?;
    state
        .grant_auth_service
        .signup_grant_account(&request.grant, &request.pop, signup_token.as_ref())
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

// ── Session info & signout ─────────────────────────────────────────────────

/// `GET /auth/grant/session` — returns grant session info as JSON.
pub async fn get_session(
    State(state): State<AuthState>,
    auth: AuthSession,
) -> HttpResult<impl IntoResponse> {
    let AuthSession::Grant(session) = auth else {
        return Err(HttpError::unauthorized());
    };
    let info = state
        .grant_auth_service
        .get_grant_session_info(&session)
        .await?;
    Ok(Json(info))
}

/// `DELETE /auth/grant/session` — idempotently revokes the grant (if any).
///
/// Clients may send grant + PoP JSON to revoke without a live bearer. A parent +
/// child + PoP body signs out one app; a parent grant in place of the grant
/// signs out the parent and all its children.
/// Takes `Option<AuthSession>` rather than `AuthSession` so a second signout with an
/// already-revoked bearer is a 200 no-op rather than a 401.
pub async fn signout(
    State(state): State<AuthState>,
    auth: Option<AuthSession>,
    proof: Option<Json<CreateGrantSessionRequest>>,
) -> HttpResult<impl IntoResponse> {
    if let Some(Json(proof)) = proof {
        let service = &state.grant_auth_service;
        if let Some(parent) = &proof.parent {
            return match service
                .signout_child_with_proof(parent, &proof.grant, &proof.pop)
                .await
            {
                Ok(()) => Ok(StatusCode::OK),
                // The verified chain cannot own a session under the conflicting ID.
                Err(AuthServiceError::GrantClaimsMismatch) => Ok(StatusCode::NO_CONTENT),
                Err(error) => Err(error.into()),
            };
        }
        service.signout_with_proof(&proof.grant, &proof.pop).await?;
    } else if let Some(AuthSession::Grant(session)) = auth {
        state
            .grant_auth_service
            .signout_grant_session(&session)
            .await?;
    }
    Ok(StatusCode::OK)
}

// ── Grant management ───────────────────────────────────────────────────────

#[derive(Deserialize)]
pub(crate) struct GrantListParams {
    limit: Option<u16>,
    cursor: Option<GrantId>,
}

/// `GET /sessions` — list active grants, optionally one page at a time.
///
/// Requires root capability.
pub async fn list_grants(
    State(state): State<AuthState>,
    auth: AuthSession,
    Query(params): Query<GrantListParams>,
) -> HttpResult<impl IntoResponse> {
    GrantAuthService::require_root_capability(&auth)?;

    let limit = params
        .limit
        .or(params.cursor.as_ref().map(|_| MAX_GRANT_LIST_PAGE_SIZE));
    if limit.is_some_and(|n| !(1..=MAX_GRANT_LIST_PAGE_SIZE).contains(&n)) {
        return Err(HttpError::bad_request(format!(
            "limit must be between 1 and {MAX_GRANT_LIST_PAGE_SIZE}"
        )));
    }
    let user_id = auth.user_id();
    let grants = state
        .grant_auth_service
        .list_active_grants(user_id, params.cursor.as_ref(), limit)
        .await?;
    let mut headers = HeaderMap::new();
    let grants = if let Some(limit) = limit {
        headers.insert(GRANT_LIST_LIMIT_HEADER, limit.into());
        let (page, next) = split_list_page(grants, limit, |grant| grant.id.clone());
        if let Some(id) = next {
            headers.insert(
                GRANT_LIST_CURSOR_HEADER,
                id.as_str().parse().expect("a grant ID is base64url"),
            );
        }
        page
    } else {
        grants
    };
    Ok((
        headers,
        Json(
            grants
                .into_iter()
                .map(grant_info_from_entity)
                .collect::<Vec<_>>(),
        ),
    ))
}

/// `DELETE /session/{gid}` — revoke a specific grant and all its sessions.
///
/// Revoking a parent also revokes its children. Revoking a child also blocks the
/// app under that parent until it is reconnected. Requires root capability.
pub async fn revoke_grant(
    State(state): State<AuthState>,
    auth: AuthSession,
    Path(grant_id): Path<String>,
) -> HttpResult<impl IntoResponse> {
    GrantAuthService::require_root_capability(&auth)?;

    let grant_id = GrantId::parse(&grant_id).map_err(|_| {
        HttpError::new_with_message(StatusCode::BAD_REQUEST, "Invalid grant ID format")
    })?;

    state
        .grant_auth_service
        .revoke_user_grant(&grant_id, &auth)
        .await?;
    Ok(StatusCode::OK)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::response::IntoResponse;
    use pubky_common::{
        auth::jws::GrantId,
        capabilities::{Capabilities, Capability},
        crypto::Keypair,
    };

    use crate::client_server::auth::grant::session::GrantSession;

    fn bearer_auth(caps: Capabilities) -> AuthSession {
        let now = time::Timestamp::now().as_seconds() as u64;
        AuthSession::Grant(GrantSession::test(
            Keypair::random().public_key(),
            caps,
            GrantId::generate(),
            now + 3600,
        ))
    }

    #[test]
    fn test_require_root_capability_accepts_root() {
        let auth = bearer_auth(Capabilities::builder().cap(Capability::root()).finish());
        assert!(GrantAuthService::require_root_capability(&auth).is_ok());
    }

    #[test]
    fn test_require_root_capability_rejects_read_only() {
        let auth = bearer_auth(Capabilities::builder().read("/").unwrap().finish());
        let err = GrantAuthService::require_root_capability(&auth).unwrap_err();
        let resp = HttpError::from(err).into_response();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }

    #[test]
    fn test_require_root_capability_rejects_scoped_rw() {
        let auth = bearer_auth(
            Capabilities::builder()
                .read_write("/pub/app/")
                .unwrap()
                .finish(),
        );
        let err = GrantAuthService::require_root_capability(&auth).unwrap_err();
        let resp = HttpError::from(err).into_response();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }
}
