//! Admin control server.
//!
//! Separate HTTP server for operator-only actions: generating
//! signup tokens, enabling/disabling users, and a WebDAV interface for file
//! management. Protected routes require the `X-Admin-Password` header.
//!
//! The server is not callable from web pages: it sends no CORS headers and
//! refuses every request that carries an `Origin` header.

mod app;
mod app_state;
mod auth_middleware;
mod origin_rejection;
mod routes;
mod trace;

pub use app::{AdminServer, AdminServerBuildError};

/// Extension trait to add the default admin password header to test requests.
#[cfg(test)]
pub(crate) trait AdminAuthExt {
    fn admin_auth(self) -> Self;
}

#[cfg(test)]
impl AdminAuthExt for axum_test::TestRequest {
    fn admin_auth(self) -> Self {
        self.add_header("X-Admin-Password", "admin")
    }
}
