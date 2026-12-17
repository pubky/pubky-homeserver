//! The inbox: other users send small pings to this homeserver's users, who
//! fetch and acknowledge them.
//!
//! A ping is a wake-up signal with an optional payload of at most 512 bytes
//! that usually points to new content elsewhere, for example on the sender's
//! homeserver. The inbox never interprets a payload. See `docs/INBOX.md` for
//! the client flows and `docs/inbox-spam-resistance.md` for how the limits
//! work together.
//!
//! Pending pings aren't user data for now: they live in `inbox_pings`, outside
//! the user's storage and the events stream, so backups and mirrors don't carry
//! them. The `.inbox` marker file is user data. How pings sync between
//! homeservers is left for later.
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
//! the ping; see [`ping_proof`]. [`Inbox::send_ping`] lists the steps of a
//! send in order. In short: a request whose origin IP has no send left is
//! rejected before its body is read; the proof is verified and the ping
//! validated; the send takes a token from the send rates; the sender's
//! capabilities must allow writing to the inbox; the send waits for its turn
//! in memory; and one transaction checks that the inbox is open, counts the
//! pending pings the limits apply to, creates or replaces the ping, and
//! notifies the recipient. PostgreSQL delivers the notification only on
//! commit, so a woken fetch always finds the ping.
//!
//! # Delivery invariants
//!
//! - **The sender is whoever signed the grant of the ping's proof.** The
//!   signed ping rejects unknown fields, including `sender`.
//! - **Every request to send takes a send from its origin's rate before its
//!   body is read**, so rejected requests use up the origin's rate like
//!   accepted ones: those with an invalid proof or an invalid ping, and
//!   those whose sender sends too often. Only [`send_rate::SendRateLimit`]
//!   creates the [`send_rate::AdmittedSend`] that a send needs.
//! - **A replacement never turns into a creation.** The send locks the
//!   pending ping it replaces, so an acknowledgment can't remove that ping
//!   before the replacement, which skips the capacity checks, is stored.
//! - **An inbox's path scopes its pings like the file at that path.** Sending needs write
//!   capability on it, fetching read capability, and acknowledging write
//!   capability, so one app can neither read, inject, nor drop another app's
//!   pings. Acknowledgments outside the scope are ignored like unknown ones.
//! - **A fetch reads one inbox.** What it costs then depends on that inbox
//!   alone, not on the pings in the recipient's other inboxes, and whether
//!   the session may read it is one check of one path.
//! - **One statement creates or replaces a ping.** The unique constraint on
//!   `(sender, recipient, path)` and `ON CONFLICT` leave exactly one pending
//!   ping per sender and inbox, also where an expired one is still stored.
//! - **Creation and replacement get the same response**, so an accepted
//!   send doesn't tell the sender whether the recipient acknowledged its
//!   earlier ping. A rejected one does: a replacement passes no capacity
//!   check, so a sender that is told a limit is reached knows that its ping
//!   to that inbox is no longer pending. A sender at its own limit can test
//!   that whenever it likes; `docs/INBOX.md` says so.
//! - **Subscribe before the first fetch.** A ping committed between the fetch
//!   and the wait still wakes the request.
//! - **Notifications are only hints.** A woken fetch reads the database.
//!   Notifications carry the recipient's identity, never payloads or paths.
//!   A woken fetch finds those in the table, and PostgreSQL lets every role
//!   of the database listen to a notification, also one that can't read the
//!   table.
//! - **A lost notification only delays a ping.** A waiting fetch reads the
//!   database once more when its wait ends, and the listener wakes every
//!   waiting fetch when it is connected again after a failure.
//! - **No connection is held while waiting.**
//! - **A session is checked again before pings are returned**, so a session
//!   signed out or revoked during a wait gets `401` and no pings.
//! - **Acknowledgments match the revision**, so acknowledging an outdated
//!   version doesn't remove the newer one.
//! - **A recipient's pings get strictly increasing receive times in commit
//!   order**, because a send takes the time under the recipient's lock. A
//!   fetch for the pings after a cursor therefore doesn't miss a ping that
//!   commits later; see [`repository::create_or_replace_ping`]. Only a step
//!   backwards of the database clock can put a ping behind a cursor, and a
//!   fetch without a cursor still returns it.
//! - **Fetches hide expired pings themselves.** What a recipient receives
//!   doesn't depend on cleanup progress.
//! - **Capacity counts stored rows, not counters.** Acknowledgment and
//!   cleanup free capacity just by deleting rows. An expired ping counts
//!   until cleanup deletes it, so the limits also bound the expired rows
//!   that fetches and counts have to read. Room therefore returns with the
//!   next cleanup run, not at the moment of expiry, and stays away while
//!   cleanup fails. A limit that a count found reached also stays reached
//!   for a few seconds after there is room again; see [`short_memory`].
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
mod limits;
mod long_polls;
mod metrics;
mod notifier;
mod pending_ping_total;
mod ping_proof;
mod query_slots;
mod rate_limit;
mod repository;
mod request_rate;
mod send_queue;
mod send_rate;
mod service;
mod short_memory;
#[cfg(test)]
mod tests;
mod ttl;
mod types;

use std::sync::Arc;

// The `[inbox]` configuration checks its send rates against these.
pub(crate) use self::limits::{SENDS_PER_SENDER_PER_MINUTE, SEND_BURST_PER_SENDER};

use pubky_common::crypto::{Keypair, PublicKey};
use sqlx::{postgres::PgPoolOptions, PgPool};
use tokio_util::sync::{CancellationToken, DropGuard};

pub(crate) use self::http::InboxRouters;
use self::{
    capacity::PingCapacity,
    client_ip_hash::IpHashPepper,
    limits::{
        POOL_ACQUIRE_TIMEOUT, POOL_CONNECTIONS, QUERY_SLOT_TIMEOUT, SEND_TURN_TIMEOUT,
        STATEMENT_TIMEOUT,
    },
    long_polls::LongPolls,
    metrics::InboxMetrics,
    notifier::PingNotifier,
    query_slots::QuerySlots,
    request_rate::RequestRateLimit,
    send_queue::SendQueues,
    send_rate::SendRateLimit,
    short_memory::ShortMemory,
    ttl::TtlPolicy,
    types::InboxPath,
};
use crate::{client_server::auth::AuthState, observability::Metrics, InboxToml};

/// The running inbox: what its use cases need, and its background tasks.
/// Cloning is cheap; the background tasks stop when the last clone is
/// dropped.
///
/// The use cases are in [`service`].
#[derive(Clone)]
pub(crate) struct Inbox {
    /// The inbox's own pool; see [`Inbox::connect_own_pool`].
    db: PgPool,
    /// The audience every ping proof must name.
    homeserver: PublicKey,
    notifier: PingNotifier,
    long_polls: LongPolls,
    capacity: PingCapacity,
    send_rate_limit: SendRateLimit,
    /// How often recipients can fetch, and how often they can acknowledge.
    fetch_rate_limit: RequestRateLimit,
    acknowledgment_rate_limit: RequestRateLimit,
    send_queues: SendQueues,
    /// Bounds the connections that fetches and acknowledgments use.
    query_slots: QuerySlots,
    ip_hash_pepper: IpHashPepper,
    ttl_policy: TtlPolicy,
    /// The full inboxes measured for the metrics a moment ago.
    measured_full_inboxes: ShortMemory<(PublicKey, InboxPath)>,
    metrics: InboxMetrics,
    /// Stops the background tasks when the last clone is dropped.
    _stop_background_tasks: Arc<DropGuard>,
}

impl Inbox {
    /// Opens the inbox's own connection pool to the database of
    /// `homeserver_db`, and starts the inbox's background tasks: the ping
    /// notifier, which holds one more dedicated connection, the count of the
    /// pending pings, the pruning of the send and request rates, and the
    /// cleanup of expired pings. The proofs senders sign must name `keypair`'s public
    /// key, and the client IP hashes are keyed with a secret derived from it.
    ///
    /// `config` must be valid; see [`InboxToml::validate`].
    ///
    /// # Errors
    /// Fails if the notifier can't connect. No query on the pings table can
    /// fail or delay the start: a large or locked table must not keep the
    /// homeserver from starting.
    pub(crate) async fn start(
        homeserver_db: &PgPool,
        keypair: &Keypair,
        config: &InboxToml,
        metrics: &Metrics,
    ) -> Result<Self, sqlx::Error> {
        let db = Self::connect_own_pool(homeserver_db);
        let stop = CancellationToken::new();
        // Also stops the tasks started so far if a later step fails.
        let stop_background_tasks = stop.clone().drop_guard();
        let inbox_metrics = InboxMetrics::new(metrics);

        let notifier = PingNotifier::start(&db, inbox_metrics.clone(), stop.clone()).await?;
        let capacity = PingCapacity::start(&db, config, stop.clone());
        tokio::spawn(cleanup::run_cleanup_worker(
            db.clone(),
            inbox_metrics.clone(),
            stop.clone(),
        ));
        InboxMetrics::observe_pending_pings(metrics, capacity.total().clone());

        Ok(Self {
            db,
            homeserver: keypair.public_key(),
            notifier,
            long_polls: LongPolls::new(inbox_metrics.clone()),
            capacity,
            send_rate_limit: SendRateLimit::start(config, stop.clone()),
            fetch_rate_limit: RequestRateLimit::start(stop.clone()),
            acknowledgment_rate_limit: RequestRateLimit::start(stop.clone()),
            send_queues: SendQueues::new(POOL_CONNECTIONS, SEND_TURN_TIMEOUT),
            query_slots: QuerySlots::new(POOL_CONNECTIONS, QUERY_SLOT_TIMEOUT),
            ip_hash_pepper: IpHashPepper::derive_from(keypair),
            ttl_policy: TtlPolicy::new(config),
            measured_full_inboxes: ShortMemory::default(),
            metrics: inbox_metrics,
            _stop_background_tasks: Arc::new(stop_background_tasks),
        })
    }

    /// The pool every inbox query runs in, with [`POOL_CONNECTIONS`]
    /// connections to the database of `homeserver_db`. It opens them when
    /// they're first needed.
    ///
    /// The inbox doesn't use the homeserver's pool, so that file storage and
    /// sign-in keep their connections however slow the pings table is. A
    /// share of one pool wouldn't do: a cancelled request frees its share at
    /// once, while its connection stays busy until its statement ends.
    /// [`STATEMENT_TIMEOUT`] ends such statements.
    fn connect_own_pool(homeserver_db: &PgPool) -> PgPool {
        PgPoolOptions::new()
            .max_connections(POOL_CONNECTIONS)
            .acquire_timeout(POOL_ACQUIRE_TIMEOUT)
            .after_connect(|connection, _| {
                Box::pin(async move {
                    sqlx::query("SELECT set_config('statement_timeout', $1, false)")
                        .bind(STATEMENT_TIMEOUT.as_millis().to_string())
                        .execute(connection)
                        .await?;
                    Ok(())
                })
            })
            .connect_lazy_with((*homeserver_db.connect_options()).clone())
    }

    /// The `/inbox/...` routes; [`InboxRouters`] says where the client server
    /// merges each. Recipients' grant sessions are rechecked through `auth`.
    /// Waiting fetches end when `shutdown` is cancelled.
    pub(crate) fn routers(&self, auth: AuthState, shutdown: CancellationToken) -> InboxRouters {
        http::routers(self.clone(), auth, shutdown)
    }
}

/// A test homeserver whose inbox tables exist but whose inbox isn't running,
/// so its cleanup can't race a test that sets up expired rows. Keep the
/// context alive as long as the pool is used.
#[cfg(test)]
async fn test_database() -> (Arc<crate::AppContext>, PgPool) {
    let context = crate::AppContext::test_with_config(|config| config.inbox.enabled = false).await;
    let db = context.sql_db.pool().clone();
    (context, db)
}

/// The plan PostgreSQL reuses for all parameters of `statement`, whose
/// parameters have the types `parameter_types`, as `EXPLAIN` reports it in
/// JSON. Sequential and bitmap scans are off, because the planner prefers
/// them on a table as small as a test's.
#[cfg(test)]
async fn reused_plan(
    transaction: &mut sqlx::PgConnection,
    statement: &str,
    parameter_types: &str,
    arguments: &str,
) -> serde_json::Value {
    for setting in [
        "SET LOCAL plan_cache_mode = force_generic_plan",
        "SET LOCAL enable_seqscan = off",
        "SET LOCAL enable_bitmapscan = off",
    ] {
        sqlx::query(setting)
            .execute(&mut *transaction)
            .await
            .unwrap();
    }
    sqlx::query(&format!(
        "PREPARE explained({parameter_types}) AS {statement}"
    ))
    .execute(&mut *transaction)
    .await
    .unwrap();
    sqlx::query_scalar(&format!(
        "EXPLAIN (FORMAT JSON) EXECUTE explained({arguments})"
    ))
    .fetch_one(&mut *transaction)
    .await
    .unwrap()
}
