//! The inbox: other users send small encrypted pings to this homeserver's
//! users, who fetch and acknowledge them.
//!
//! A ping is a wake-up signal of at most 512 bytes that usually points to new
//! content elsewhere, for example on the sender's homeserver. The inbox never
//! reads a payload. See `docs/INBOX.md` for the client flows and
//! `docs/inbox-spam-resistance.md` for how the limits work together.
//!
//! - [`sender_session`]: senders, who can be users of any homeserver,
//!   exchange a signed grant proof for a bearer token that can send.
//! - [`pings`]: sending, receiving with long polling, and acknowledging.
//!   Recipients use their normal grant session.
//!
//! The rest are building blocks both use: the JSON error envelope, keyed
//! hashes of client IPs, rate limits and queues in memory, approximate
//! homeserver-wide caps, and advisory locks.
//!
//! # Several replicas
//!
//! Correctness lives in PostgreSQL: limits count rows under advisory locks,
//! proofs are consumed by a unique key, and expiry uses database time.
//! Rate limits, queues, and long-poll counts live in memory, so each replica
//! keeps its own.

mod advisory_lock;
mod api;
mod approximate_capacity;
mod client_ip_hash;
mod keyed_queue;
mod metrics;
pub(crate) mod pings;
mod rate_limit;
mod sender_session;
#[cfg(test)]
mod tests;

use std::{sync::Arc, time::Duration};

use axum::{http::header::CACHE_CONTROL, middleware, response::Response, Router};
use opentelemetry::metrics::ObservableGauge;
use pubky_common::crypto::Keypair;
use sqlx::PgPool;
use tokio_util::sync::{CancellationToken, DropGuard};

use self::{
    client_ip_hash::IpHashPepper, metrics::InboxMetrics, pings::Pings,
    sender_session::SenderSessions,
};
use crate::{
    client_server::{auth::AuthState, cache_policy::CACHE_CONTROL_NO_STORE},
    observability::Metrics,
    services::user_service::UserService,
    InboxToml,
};

/// How long a sign-in or send waits in memory for its turn before it gives
/// up with `503 storage_unavailable`. Waiting longer means the database is
/// too slow to keep up, and piling up more requests wouldn't help.
const TURN_TIMEOUT: Duration = Duration::from_secs(5);

/// The running inbox: its state and its background tasks. Cloning is cheap;
/// the background tasks stop when the last clone is dropped.
#[derive(Clone)]
pub(crate) struct Inbox {
    sender_sessions: SenderSessions,
    pings: Pings,
    _background: Arc<BackgroundTasks>,
}

/// Keeps the background tasks and the capacity gauges alive.
struct BackgroundTasks {
    _stop_on_drop: DropGuard,
    _capacity_gauges: Vec<ObservableGauge<u64>>,
}

impl Inbox {
    /// Starts the inbox's background tasks: the ping notifier, the capacity
    /// counts, the pruning of the rate limits, and the cleanup of expired
    /// records. The proofs senders sign must name `keypair`'s public key, and
    /// the client IP hashes are keyed with a secret derived from it.
    ///
    /// # Errors
    /// Fails if the notifier can't connect or a table can't be counted.
    pub(crate) async fn start(
        db: PgPool,
        keypair: &Keypair,
        user_service: UserService,
        config: &InboxToml,
        metrics: &Metrics,
    ) -> Result<Self, sqlx::Error> {
        let stop = CancellationToken::new();
        let ip_hash_pepper = IpHashPepper::derive_from(keypair);
        let inbox_metrics = InboxMetrics::new(metrics);

        let sender_sessions = SenderSessions::start(
            db.clone(),
            keypair.public_key(),
            ip_hash_pepper.clone(),
            config,
            stop.clone(),
        )
        .await?;
        let pings = Pings::start(
            db.clone(),
            user_service,
            ip_hash_pepper,
            config,
            inbox_metrics.clone(),
            stop.clone(),
        )
        .await?;
        tokio::spawn(sender_session::run_cleanup_worker(
            db.clone(),
            inbox_metrics.clone(),
            stop.clone(),
        ));
        tokio::spawn(pings::run_cleanup_worker(db, inbox_metrics, stop.clone()));

        let capacity_gauges = InboxMetrics::observe_capacity(
            metrics,
            pings.capacity().clone(),
            sender_sessions.capacity().clone(),
        );
        Ok(Self {
            sender_sessions,
            pings,
            _background: Arc::new(BackgroundTasks {
                _stop_on_drop: stop.drop_guard(),
                _capacity_gauges: capacity_gauges,
            }),
        })
    }

    /// The `/inbox/v1/...` routes. Recipients' grant sessions resolve through
    /// `auth`. Waiting fetches end when `shutdown` is cancelled.
    ///
    /// Merge them outside the client server's middleware: senders' tokens
    /// aren't grant bearers, and the routes apply their own limits.
    pub(crate) fn router(&self, auth: AuthState, shutdown: CancellationToken) -> Router {
        sender_session::router(self.sender_sessions.clone())
            .merge(pings::router(self.pings.clone(), auth, shutdown))
            .layer(middleware::map_response(no_store))
    }
}

/// Every inbox response is personal: tokens, identities, or pings.
async fn no_store(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(CACHE_CONTROL, CACHE_CONTROL_NO_STORE);
    response
}

/// A test homeserver whose inbox tables exist but whose inbox isn't running,
/// so its cleanup can't race a test that sets up expired rows. Keep the
/// context alive as long as the pool is used.
#[cfg(test)]
pub(crate) async fn test_database() -> (Arc<crate::AppContext>, PgPool) {
    let context = crate::AppContext::test_with_config(|config| config.inbox.enabled = false).await;
    let db = context.sql_db.pool().clone();
    (context, db)
}
