//! HTTP route handlers for the client server.
//!
//! - [`account`]: The authenticated user's own account.
//! - [`batch_read`]: Many small public files in one request.
//! - [`dav`]: Read-only WebDAV access to public folders.
//! - [`events`]: Historical event feed and live SSE stream for file change notifications.
//! - [`info`]: Homeserver feature discovery.
//! - [`root`]: Server info endpoint.
//! - [`signup_tokens`]: Signup token validation.
//! - [`tenants`]: Per-user data routes (read, write).
//! - [`website`]: Users' static websites, selected by `Host`.
//!
//! Auth routes (signup, signin, session management) live in [`crate::client_server::auth::routes`].

pub(crate) mod account;
pub(crate) mod batch_read;
pub(crate) mod dav;
pub(crate) mod events;
pub(crate) mod info;
pub(crate) mod root;
pub(crate) mod signup_tokens;
pub(crate) mod tenants;
pub(crate) mod website;
