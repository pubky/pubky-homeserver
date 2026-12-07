//! Keeps web pages from calling the admin server.
//!
//! A browser adds an `Origin` header to every request a page's script sends
//! to another origin and can read the answer to, and to every request with a
//! method other than `GET` or `HEAD`. A request that carries one was
//! therefore sent by a page, and no page has a reason to call this server:
//! its clients are command-line tools, native WebDAV clients and other
//! servers, none of which send `Origin`.
//!
//! Refusing these requests matters because `/dav` uses HTTP Basic
//! authentication, which a browser caches and attaches by itself. Without
//! this check, any page an operator visits could act on `/dav` with the
//! operator's cached login.
//!
//! A request from this server's own origin is refused as well: nothing this
//! server serves needs to script requests back to it.
//!
//! A browser sends no `Origin` with a plain `GET` or `HEAD`, such as a
//! navigation or an image load. Those still reach the handlers, so a `GET`
//! that Basic authentication alone can reach must never change state.

use axum::{
    extract::Request,
    http::header::ORIGIN,
    middleware::Next,
    response::{IntoResponse, Response},
};

use crate::shared::HttpError;

/// Answer `403 Forbidden` to a request that carries an `Origin` header, before
/// authentication or any handler runs. This includes CORS preflights, so a
/// browser never gets permission to send the request it asked about.
pub(super) async fn reject_requests_with_origin(request: Request, next: Next) -> Response {
    if request.headers().contains_key(ORIGIN) {
        return HttpError::forbidden_with_message(
            "The admin server does not accept requests from web pages (requests with an Origin header)",
        )
        .into_response();
    }
    next.run(request).await
}
