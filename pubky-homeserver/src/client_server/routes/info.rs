//! Client-facing homeserver feature information.

use axum::{
    extract::State,
    http::{header, StatusCode},
    response::IntoResponse,
    Json,
};
use pubky_common::constants::features::{
    ACCOUNT_DELETION, BATCH_READ, GRANT_DELEGATION, GRANT_PROOF_LOGOUT, INBOX,
    PATH_ADDRESSED_STORAGE, WEBDAV_LOCKS, WEBSITES,
};
use serde::Serialize;

use crate::client_server::AppState;

#[derive(Serialize)]
struct InfoResponse {
    features: Vec<&'static str>,
}

/// Return the client features supported by this homeserver.
pub async fn get(State(state): State<AppState>) -> impl IntoResponse {
    let mut features = vec![
        PATH_ADDRESSED_STORAGE,
        GRANT_PROOF_LOGOUT,
        GRANT_DELEGATION,
        WEBDAV_LOCKS,
        BATCH_READ,
        ACCOUNT_DELETION,
    ];
    if state.context.config_toml.drive.websites {
        features.push(WEBSITES);
    }
    if state.context.inbox.is_some() {
        features.push(INBOX);
    }
    (
        StatusCode::OK,
        [(header::CACHE_CONTROL, "no-store")],
        Json(InfoResponse { features }),
    )
}
