//! Pings: sending, receiving with optional long polling, and acknowledging
//! small wake-up signals to this homeserver's users.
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
//! recipient, and at most half the connection pool for all sends together. Then one transaction takes the sender's and the recipient's
//! advisory locks, checks that the inbox is open and locks its marker, counts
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
//!   [`ping_repository::create_or_replace_ping`].
//! - **Fetches hide expired pings themselves.** Correctness doesn't depend on
//!   cleanup progress.
//! - **Capacity counts pending rows, not counters.** Acknowledgment, expiry,
//!   and cleanup free capacity just by deleting or expiring rows.
//! - **Every send takes its locks in one order: sender, then recipient**, in
//!   the database and in the in-memory queues, so sends can't deadlock.
//! - **A ping is charged to the origin it was sent from, and a replacement
//!   keeps that charge**, so replacing from another address can't free an
//!   address's allowance; see [`ping_repository::create_or_replace_ping`].
//! - **Replacement never checks capacity.** A sender can always update its
//!   pending ping, even when the inbox is full.

mod capacity;
mod cleanup;
mod error;
mod http;
pub(crate) mod limits;
mod long_polls;
mod notifier;
mod ping_proof;
mod ping_repository;
mod send_queue;
mod send_rate;
mod service;
mod ttl;
mod types;

pub(crate) use capacity::PingCapacity;
pub(crate) use cleanup::run_cleanup_worker;
pub(crate) use http::router;

use pubky_common::crypto::PublicKey;
use sqlx::PgPool;
use tokio_util::sync::CancellationToken;

use self::{
    long_polls::LongPolls, notifier::PingNotifier, send_queue::SendQueues,
    send_rate::SendRateLimit, ttl::TtlPolicy,
};
use super::{client_ip_hash::IpHashPepper, metrics::InboxMetrics, TURN_TIMEOUT};
use crate::InboxToml;

/// What the ping routes need. Cloning is cheap.
#[derive(Clone)]
pub(crate) struct Pings {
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
}

impl Pings {
    /// Starts the background tasks pings rely on, until `shutdown` is
    /// cancelled: the notifier, which holds one dedicated database connection,
    /// the refresh of the pending-ping count, and the pruning of the send
    /// rates.
    ///
    /// # Errors
    /// Fails if the notifier can't connect or the pending pings can't be
    /// counted.
    pub(crate) async fn start(
        db: PgPool,
        homeserver: PublicKey,
        ip_hash_pepper: IpHashPepper,
        config: &InboxToml,
        metrics: InboxMetrics,
        shutdown: CancellationToken,
    ) -> Result<Self, sqlx::Error> {
        let notifier = PingNotifier::start(&db, metrics.clone(), shutdown.clone()).await?;
        let capacity = PingCapacity::start(&db, config, shutdown.clone()).await?;
        let send_queues = SendQueues::new(db.options().get_max_connections(), TURN_TIMEOUT);
        Ok(Self {
            notifier,
            long_polls: LongPolls::new(metrics.clone()),
            capacity,
            send_rate_limit: SendRateLimit::start(config, shutdown),
            send_queues,
            ip_hash_pepper,
            ttl_policy: TtlPolicy::new(config),
            metrics,
            db,
            homeserver,
        })
    }

    pub(crate) fn capacity(&self) -> &PingCapacity {
        &self.capacity
    }
}
