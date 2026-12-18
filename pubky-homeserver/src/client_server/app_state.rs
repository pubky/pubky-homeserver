use std::sync::Arc;

use axum::extract::FromRef;
use tokio_util::sync::CancellationToken;

use crate::client_server::auth::AuthState;
use crate::AppContext;

#[derive(Clone)]
pub(crate) struct AppState {
    /// Auth sub-state (extracted via `FromRef` by auth handlers).
    pub(crate) auth_state: AuthState,
    pub(crate) context: Arc<AppContext>,
    /// Cancelled when the client server shuts down, so long-lived requests
    /// such as waiting inbox fetches end instead of holding up the shutdown.
    pub(crate) shutdown: CancellationToken,
}

impl AppState {
    pub(crate) fn new(context: Arc<AppContext>) -> Self {
        Self {
            auth_state: super::auth::AuthState::new(&context),
            context,
            shutdown: CancellationToken::new(),
        }
    }
}

impl FromRef<AppState> for AuthState {
    fn from_ref(state: &AppState) -> Self {
        state.auth_state.clone()
    }
}
