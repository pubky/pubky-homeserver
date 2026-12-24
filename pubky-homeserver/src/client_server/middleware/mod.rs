//! Request middleware for the client server.
//!
//! - [`request_tenant`]: Resolves path-addressed and legacy request tenants.
//! - [`pubky_host`]: Compatibility resolver for legacy tenant addressing.
//! - [`rate_limiter`]: Configurable per-path request rate limiting, keyed by IP or user,
//!   with optional per-user speed overrides resolved from DB.
//! - [`storage_metrics`]: Records low-cardinality storage migration metrics.
//! - [`trace`]: Request/response logging via `tracing`.
//! - [`unread_body`]: Discards the request body an HTTP/1 response leaves unread, or adds
//!   `Connection: close` to the response.
//!
//! Authentication and authorization middleware live in [`crate::client_server::auth::middleware`].

pub mod pubky_host;
pub mod rate_limiter;
pub mod request_tenant;
pub mod storage_metrics;
pub mod trace;
pub(super) mod unread_body;
pub(super) mod upload_idle_timeout;
