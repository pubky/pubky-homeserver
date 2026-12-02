//! The inbox: other users send small pings to this homeserver's users, who
//! fetch and acknowledge them.
//!
//! A ping is a wake-up signal with an optional payload of at most 512 bytes
//! that usually points to new content elsewhere, for example on the sender's
//! homeserver. The inbox never interprets a payload. See `docs/INBOX.md` for
//! the client flows and `docs/inbox-spam-resistance.md` for how the limits
//! work together.
//!
//! Senders, who can be users of any homeserver, sign each ping with their
//! grant. Recipients use their normal grant session.
//!
//! - [`http`] turns requests into calls of the use cases in [`service`], and
//!   their results into responses.
//! - [`service`] holds the rules of sending, receiving, and acknowledging.
//! - [`repository`] reads and writes the pending pings.
//!
//! The other modules each own one part of those rules: the proof of a send,
//! the send rates, the queues sends wait in, the limits on pending pings, the
//! long polls and their wake-ups, and cleanup.
//!
//! # Send
//!
//! An inbox is a `.inbox` marker file in a user's storage, and a ping's path is
//! the marker's path. Each sender holds at most one pending ping per inbox.
//! Deleting the marker deletes the inbox's pings, through database triggers
//! from the inbox migration.
//!
//! A send carries a proof the sender signed with their grant, which contains
//! the ping; see [`ping_proof`]. A request whose origin IP has no send left is
//! rejected before its body is read. Then the proof is verified, the send
//! takes a token from the send rates per identity and per origin IP, the
//! sender's capabilities must allow writing to the ping's path, and the send
//! waits for its turn in memory: one send at a time per sender and per
//! recipient, and at most half the connection pool for all sends together. Then
//! one transaction takes the sender's and the recipient's advisory locks, checks that the inbox is open and locks its marker, counts
//! the pending pings the limits apply to, creates or replaces the ping, and
//! notifies the recipient. PostgreSQL delivers the notification only on
//! commit, so a woken fetch always finds the ping.
//!
//! # Delivery invariants
//!
//! - **The sender is whoever signed the grant of the ping's proof.** The
//!   signed ping rejects unknown fields, including `sender`.
//! - **Every request that gets past the origin's send rate takes a send from
//!   it**, also one with an invalid proof or an invalid ping, so no request
//!   costs a signature check for free. Only a send its sender's own rate
//!   rejects takes none: a sender over its rate then can't use up the rate
//!   its origin shares with others.
//! - **A ping's path scopes it like a file at that path.** Sending needs write
//!   capability on it, fetching read capability, and acknowledging write
//!   capability, so one app can neither read, inject, nor drop another app's
//!   pings. Acknowledgments outside the scope are ignored like unknown ones.
//! - **The database resolves concurrent sends to one path.** The unique
//!   constraint and `ON CONFLICT` leave exactly one pending ping.
//! - **Creation and replacement look the same to the sender**, so it can't
//!   tell whether the recipient acknowledged an earlier ping.
//! - **Subscribe before the first fetch.** A ping committed between the fetch
//!   and the wait still wakes the request.
//! - **Notifications are only hints.** A woken fetch reads the database, and a
//!   recheck every few seconds covers lost notifications. Notifications carry
//!   the recipient's identity, never payloads or paths.
//! - **No connection is held while waiting.**
//! - **A session is checked again before pings are returned**, so a session
//!   signed out or revoked during a wait gets `401` and no pings.
//! - **Acknowledgments match the revision**, so acknowledging an outdated
//!   version doesn't remove the newer one.
//! - **A recipient's pings get strictly increasing receive times in commit
//!   order**, because a send takes the time under the recipient's lock. A
//!   fetch for the pings after a cursor therefore never misses one; see
//!   [`repository::create_or_replace_ping`].
//! - **Fetches hide expired pings themselves.** Correctness doesn't depend on
//!   cleanup progress.
//! - **Capacity counts pending rows, not counters.** Acknowledgment, expiry,
//!   and cleanup free capacity just by deleting or expiring rows.
//! - **Every send takes its locks in one order: sender, then recipient**, in
//!   the database and in the in-memory queues, so sends can't deadlock.
//! - **A ping is charged to the origin it was sent from, and a replacement
//!   keeps that charge**, so replacing from another address can't free an
//!   address's allowance; see [`repository::create_or_replace_ping`].
//! - **Replacement never checks capacity.** A sender can always update its
//!   pending ping, even when the inbox is full.

//!
//! # Several replicas
//!
//! Correctness lives in PostgreSQL: limits count rows under advisory locks,
//! and expiry uses database time. Verifying a send's proof needs no state.
//! Rate limits, queues, and long-poll counts live in memory, so each replica
//! keeps its own.

mod advisory_lock;
mod capacity;
mod cleanup;
mod client_ip_hash;
mod error;
mod http;
mod keyed_queue;
pub(crate) mod limits;
mod long_polls;
mod metrics;
mod notifier;
mod pending_ping_total;
mod ping_proof;
mod rate_limit;
mod repository;
mod send_queue;
mod send_rate;
mod service;
#[cfg(test)]
mod tests;
mod ttl;
mod types;

use std::sync::Arc;

use axum::Router;
use opentelemetry::metrics::ObservableGauge;
use pubky_common::crypto::{Keypair, PublicKey};
use sqlx::PgPool;
use tokio_util::sync::{CancellationToken, DropGuard};

use self::{
    capacity::PingCapacity, client_ip_hash::IpHashPepper, limits::SEND_TURN_TIMEOUT,
    long_polls::LongPolls, metrics::InboxMetrics, notifier::PingNotifier, send_queue::SendQueues,
    send_rate::SendRateLimit, ttl::TtlPolicy,
};
use crate::{client_server::auth::AuthState, observability::Metrics, InboxToml};

/// The running inbox: what its use cases need, and its background tasks.
/// Cloning is cheap; the background tasks stop when the last clone is
/// dropped.
///
/// The use cases are in [`service`].
#[derive(Clone)]
pub(crate) struct Inbox {
    db: PgPool,
    /// The audience every ping proof must name.
    homeserver: PublicKey,
    notifier: PingNotifier,
    long_polls: LongPolls,
    capacity: PingCapacity,
    send_rate_limit: SendRateLimit,
    send_queues: SendQueues,
    ip_hash_pepper: IpHashPepper,
    ttl_policy: TtlPolicy,
    metrics: InboxMetrics,
    _background: Arc<BackgroundTasks>,
}

/// Keeps the background tasks and the capacity gauges alive.
struct BackgroundTasks {
    _stop_on_drop: DropGuard,
    _capacity_gauges: Vec<ObservableGauge<u64>>,
}

impl Inbox {
    /// Starts the inbox's background tasks: the ping notifier, which holds
    /// one dedicated database connection, the refresh of the pending-ping
    /// count, the pruning of the send rates, and the cleanup of expired
    /// pings. The proofs senders sign must name `keypair`'s public key, and
    /// the client IP hashes are keyed with a secret derived from it.
    ///
    /// # Errors
    /// Fails if the notifier can't connect or the pings can't be counted.
    pub(crate) async fn start(
        db: PgPool,
        keypair: &Keypair,
        config: &InboxToml,
        metrics: &Metrics,
    ) -> Result<Self, sqlx::Error> {
        let stop = CancellationToken::new();
        let inbox_metrics = InboxMetrics::new(metrics);

        let notifier = PingNotifier::start(&db, inbox_metrics.clone(), stop.clone()).await?;
        let capacity = PingCapacity::start(&db, config, stop.clone()).await?;
        let send_queues = SendQueues::new(db.options().get_max_connections(), SEND_TURN_TIMEOUT);
        tokio::spawn(cleanup::run_cleanup_worker(
            db.clone(),
            inbox_metrics.clone(),
            stop.clone(),
        ));
        let capacity_gauges = InboxMetrics::observe_capacity(metrics, capacity.clone());

        Ok(Self {
            db,
            homeserver: keypair.public_key(),
            notifier,
            long_polls: LongPolls::new(inbox_metrics.clone()),
            capacity,
            send_rate_limit: SendRateLimit::start(config, stop.clone()),
            send_queues,
            ip_hash_pepper: IpHashPepper::derive_from(keypair),
            ttl_policy: TtlPolicy::new(config),
            metrics: inbox_metrics,
            _background: Arc::new(BackgroundTasks {
                _stop_on_drop: stop.drop_guard(),
                _capacity_gauges: capacity_gauges,
            }),
        })
    }

    /// The `/inbox/...` routes. Recipients' grant sessions resolve through
    /// `auth`. Waiting fetches end when `shutdown` is cancelled.
    ///
    /// Merge them outside the client server's middleware: sends carry no
    /// grant bearer, and the routes apply their own limits.
    pub(crate) fn router(&self, auth: AuthState, shutdown: CancellationToken) -> Router {
        http::router(self.clone(), auth, shutdown)
    }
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
