//! How often one client IP can try to sign in as a sender.
//!
//! Pubky identities cost nothing, so without this limit one machine could
//! create sessions with fresh identities without end. The limit ties sign-ins
//! to IP addresses instead, which an attacker has to pay for. It counts every
//! attempt, failed ones included, and runs before the request body is read,
//! so a rejected attempt costs neither the body nor a signature check.
//!
//! The limit applies at both levels of the client IP; see
//! [`PerIpRateLimiter`].

use std::time::{Duration, Instant};

use axum::{
    extract::{Request, State},
    middleware::Next,
    response::{IntoResponse, Response},
};
use tokio_util::sync::CancellationToken;

use super::{limits::MAX_TRACKED_SIGN_IN_IPS, SenderSessions};
use crate::{
    client_server::inbox::{
        api::{ApiError, ClientIp},
        rate_limit::{PerIpRateLimiter, RateLimitPolicy},
    },
    InboxToml,
};

const DAY: Duration = Duration::from_secs(24 * 60 * 60);

/// The sign-in budgets of every client network and site, keyed by their
/// hashes, so raw addresses never stay in memory. Cloning is cheap.
#[derive(Clone)]
pub(crate) struct SignInLimit(PerIpRateLimiter);

impl SignInLimit {
    /// Applies the configured limits until `shutdown` is cancelled.
    pub(crate) fn start(config: &InboxToml, shutdown: CancellationToken) -> Self {
        let network_policy = RateLimitPolicy {
            burst: config.sign_in_burst_per_ip,
            refill_interval: DAY / config.sign_ins_per_ip_per_day,
        };
        Self(PerIpRateLimiter::start(
            network_policy,
            MAX_TRACKED_SIGN_IN_IPS,
            shutdown,
        ))
    }
}

/// Rejects the request with `429 rate_limited` if its client IP has no
/// sign-ins left. Otherwise passes it on with the
/// [`ClientIpHashes`](crate::client_server::inbox::client_ip_hash::ClientIpHashes)
/// in its extensions, so the handler doesn't hash the address again.
pub(crate) async fn limit_sign_ins(
    State(sessions): State<SenderSessions>,
    ClientIp(client_ip): ClientIp,
    mut request: Request,
    next: Next,
) -> Response {
    let client_ip_hashes = sessions.ip_hash_pepper.hash_client_ip(client_ip);
    if let Err(limited) = sessions
        .sign_in_limit
        .0
        .try_take(&client_ip_hashes, Instant::now())
    {
        return ApiError::rate_limited(limited.retry_after).into_response();
    }
    request.extensions_mut().insert(client_ip_hashes);
    next.run(request).await
}
