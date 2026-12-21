//! The inbox's use cases: sending a ping within the limits, fetching pings
//! with optional long polling, and acknowledging them.

use std::time::Duration;

use pubky_common::{
    auth::{custom_pop::CustomPop, jws::GrantId},
    capabilities::{Action, Capabilities},
    crypto::PublicKey,
    inbox::SignedPing,
};
use serde_json::Value;
use sqlx::{PgConnection, PgPool};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use super::{
    capacity::{CapacityExceeded, PingCapacity},
    client_ip_hash::ClientIpHashes,
    error::{AcknowledgeError, FetchError, InvalidPing, SendError},
    limits::{ACK_BATCH_MAX_ENTRIES, FETCH_LIMIT_MAX, MAX_WAIT_SECONDS},
    long_polls::{LongPoll, WokenCheckTurn},
    notifier::PingSubscription,
    ping_proof::verify_ping_proof,
    rate_limit::RateLimited,
    repository,
    send_rate::AdmittedSend,
    types::{
        from_json_object, AcceptedPing, Acknowledgment, FetchQuery, InboxPath, PendingPing,
        PingPayload, PingSubmission, SendOutcome,
    },
    Inbox,
};

/// Result of [`Inbox::fetch_pings`]: the pending pings and whether the caller
/// must recheck the recipient's session before returning them.
pub(super) struct FetchedPings {
    pub pings: Vec<PendingPing>,
    /// True if the request was allowed to wait; callers must recheck the
    /// recipient's session because it can change while the fetch runs.
    pub must_recheck_session: bool,
}

impl Inbox {
    /// Admits a request to send from `client_ip` by taking a send from that
    /// IP's send rate. Call it before reading the request's body, and pass
    /// the result to [`Self::send_ping`].
    ///
    /// # Errors
    /// Reports when the IP's next send is allowed if it has none left.
    pub(super) fn admit_send(
        &self,
        client_ip: std::net::IpAddr,
    ) -> Result<AdmittedSend, RateLimited> {
        // Pings are charged to the network they're sent from, so a user who
        // switches networks escapes a full one at once.
        let origin = self.ip_hash_pepper.hash_client_ip(client_ip);
        self.send_rate_limit
            .admit(origin, std::time::Instant::now())
    }

    /// Admits a fetch of `recipient` through `grant` by taking it from their
    /// fetch rates; see [`request_rate`](super::request_rate). Call it before
    /// anything else of the request is read.
    ///
    /// # Errors
    /// Reports when the next fetch is allowed if either has none left.
    pub(super) fn admit_fetch(
        &self,
        recipient: &PublicKey,
        grant: &GrantId,
    ) -> Result<(), RateLimited> {
        self.fetch_rate_limit
            .try_take(recipient, grant, std::time::Instant::now())
    }

    /// Admits an acknowledgment of `recipient` through `grant`, like
    /// [`Self::admit_fetch`], from the acknowledgment rates.
    ///
    /// # Errors
    /// Reports when the next acknowledgment is allowed if either has none
    /// left.
    pub(super) fn admit_acknowledgment(
        &self,
        recipient: &PublicKey,
        grant: &GrantId,
    ) -> Result<(), RateLimited> {
        self.acknowledgment_rate_limit
            .try_take(recipient, grant, std::time::Instant::now())
    }

    /// Creates the ping that `credentials` sign, or replaces the sender's
    /// pending ping in the same inbox, and notifies the recipient's waiting
    /// fetches.
    ///
    /// The steps run in this order, and a send that fails at one never
    /// reaches the next:
    ///
    /// 1. The credentials must be a fresh ping proof for this homeserver; see
    ///    [`ping_proof`](super::ping_proof). The sender is whoever signed its
    ///    grant.
    /// 2. The signed ping must be valid.
    /// 3. The send takes a token from its sender's send rate. The rate counts
    ///    every send from here on: replacements, sends to inboxes the sender
    ///    may not write, and sends to unknown recipients included. Its origin
    ///    IP paid for the request when it was admitted, so a send that fails
    ///    at any step has used up the origin's rate.
    /// 4. The sender's capabilities must allow writing to the inbox's path,
    ///    as for a file there, so one app can't put pings into another app's
    ///    namespace.
    /// 5. The send waits for its turn in the send queues, so it never holds
    ///    a database connection while it waits for another send.
    /// 6. One transaction stores the ping; see [`store_ping`].
    ///
    /// An accepted send is counted in the metrics as created or replaced. A
    /// send that a full inbox rejects is measured; see
    /// [`Self::measure_full_inbox`].
    pub(super) async fn send_ping(
        &self,
        send: AdmittedSend,
        credentials: &CustomPop,
    ) -> Result<AcceptedPing, SendError> {
        let verified = verify_ping_proof(credentials, &self.homeserver)?;
        let ping = self.validate_ping(verified.ping, verified.sender, send.into_origin())?;

        self.send_rate_limit
            .take_from_sender(&ping.sender, std::time::Instant::now())
            .map_err(SendError::SenderRateLimited)?;

        if !verified
            .sender_capabilities
            .permits(ping.inbox.as_storage_path(), Action::Write)
        {
            return Err(SendError::InboxNotPermitted);
        }

        let turn = self
            .send_queues
            .wait_for_turn(&ping.sender, &ping.recipient)
            .await?;
        let stored = store_ping(&self.db, &self.capacity, &ping).await;
        drop(turn);

        if let Err(SendError::CapacityExceeded(CapacityExceeded::Inbox)) = &stored {
            self.measure_full_inbox(&ping).await;
        }
        let (accepted, outcome) = stored?;
        if outcome == SendOutcome::Created {
            self.capacity.record_new_ping();
        }
        self.metrics.record_ping_sent(outcome);
        Ok(accepted)
    }

    /// Validates the ping a proof signs, sent by `sender` from `sender_origin`.
    fn validate_ping(
        &self,
        signed_ping: Value,
        sender: PublicKey,
        sender_origin: ClientIpHashes,
    ) -> Result<PingSubmission, InvalidPing> {
        let signed_ping: SignedPing =
            from_json_object(&signed_ping).ok_or(InvalidPing::Malformed)?;
        let inbox = InboxPath::parse(&signed_ping.path).map_err(|_| InvalidPing::Path)?;
        let recipient =
            PublicKey::from_exact_z32(&signed_ping.recipient).ok_or(InvalidPing::Recipient)?;
        let payload = signed_ping.payload.map(PingPayload::new).transpose()?;
        let ttl_seconds = self
            .ttl_policy
            .resolve(signed_ping.ttl_seconds)
            .map_err(|_| InvalidPing::Ttl)?;
        Ok(PingSubmission {
            sender,
            sender_origin,
            recipient,
            inbox,
            payload,
            ttl_seconds,
        })
    }

    /// Records in the metrics how the pings of the full inbox that rejected
    /// `ping` spread across origins and how long they've piled up, without
    /// identifying the recipient, the senders, or their addresses. A full
    /// inbox with many origins whose pings piled up within hours means an
    /// attack from more addresses than the limit per origin in an inbox
    /// stops; see `docs/inbox-spam-resistance.md`. One whose pings piled up
    /// over days belongs to a recipient who has been offline.
    ///
    /// It runs after the send's transaction and turn ended, so a flood of
    /// sends to a full inbox doesn't hold locks while it's measured.
    ///
    /// Best effort. Its query takes a query slot only if one is free right
    /// now, and the inbox goes unmeasured otherwise: sends need no account,
    /// so if they waited in line for the slots, a flood of them could keep
    /// recipients from fetching and acknowledging. If the measurement fails,
    /// it logs that instead.
    ///
    /// An inbox is measured at most once in a few seconds, however many pings
    /// it rejects in that time. A flood then doesn't keep a query slot busy,
    /// and one flooded inbox doesn't fill the metrics.
    async fn measure_full_inbox(&self, ping: &PingSubmission) {
        let inbox = (ping.recipient.clone(), ping.inbox.clone());
        let now = std::time::Instant::now();
        if self.measured_full_inboxes.remembers(&inbox, now) {
            return;
        }
        let Some(_query_slot) = self.query_slots.try_acquire() else {
            return;
        };
        self.measured_full_inboxes.remember(inbox, now);
        match repository::inbox_origin_spread(&self.db, &ping.recipient, &ping.inbox).await {
            Ok(spread) => self.metrics.record_full_inbox(
                spread.origins,
                spread.largest_origin_pings,
                spread.oldest_ping_age_seconds,
            ),
            Err(error) => tracing::warn!(%error, "couldn't measure a full inbox"),
        }
    }

    /// Returns the pending pings of `recipient` in the inbox that `query`
    /// names, which `capabilities` must allow reading, waiting up to `wait`
    /// for one to arrive if there are none.
    ///
    /// The fetch checks the database when it starts, when a notification for
    /// the recipient wakes it, and once more starting after its wait ends, so a
    /// ping committed before the wait ended is found. It doesn't check in
    /// between: an idle wait then costs two queries however long it is, and a
    /// ping whose notification was lost is found when the wait ends, at the
    /// latest.
    ///
    /// The wait ends early, with whatever is pending, when `shutdown` is
    /// cancelled. No database connection is held while waiting, and each
    /// check of the database takes a query slot; see
    /// [`query_slots`](super::query_slots).
    /// A ping the query doesn't ask for, for example one to another inbox of
    /// the recipient, wakes the fetch too, which then finds nothing new and
    /// waits again. The recipient's fetches make these checks one at a time;
    /// see [`long_polls`](super::long_polls).
    ///
    /// The caller must check the recipient's session again before it returns
    /// the pings, because the session can end while the fetch waits.
    ///
    /// # Errors
    /// - [`FetchError::InvalidQuery`] if `query.limit` isn't 1 to
    ///   [`FETCH_LIMIT_MAX`], or `wait` exceeds [`MAX_WAIT_SECONDS`].
    /// - [`FetchError::InboxNotPermitted`] if `capabilities` don't allow
    ///   reading the inbox. The caller learns nothing about the inbox from
    ///   the error.
    /// - [`FetchError::TooManyLongPolls`] instead of waiting, if the grant or
    ///   the recipient has the maximum number of polls waiting; see
    ///   [`LongPolls`](super::long_polls::LongPolls). The fetch has checked
    ///   the inbox once by then, and found nothing.
    /// - [`FetchError::NoQuerySlot`] if a check of the database gets no query
    ///   slot in time.
    pub(super) async fn fetch_pings(
        &self,
        recipient: &PublicKey,
        grant: &GrantId,
        capabilities: &Capabilities,
        query: &FetchQuery,
        wait: Duration,
        shutdown: &CancellationToken,
    ) -> Result<FetchedPings, FetchError> {
        let limit_is_valid = (1..=FETCH_LIMIT_MAX).contains(&query.limit);
        if !limit_is_valid || wait > Duration::from_secs(MAX_WAIT_SECONDS.into()) {
            return Err(FetchError::InvalidQuery);
        }
        if !capabilities.permits(query.inbox.as_storage_path(), Action::Read) {
            return Err(FetchError::InboxNotPermitted);
        }

        let deadline = Instant::now() + wait;
        // Subscribe before the first fetch when waiting is allowed, so a ping
        // committed between the fetch and the wait still wakes this request.
        let subscription = (!wait.is_zero()).then(|| self.notifier.subscribe(recipient));
        // Taken only once the fetch actually waits, so fetches that return
        // at once need no place among the long polls.
        let mut long_poll_place: Option<LongPoll> = None;

        // Held by a check that a ping caused. The first check and the one at
        // the end of the wait need none: a fetch makes each of them once.
        let mut woken_check_turn: Option<WokenCheckTurn> = None;

        loop {
            let (pending, started_after_wait_ended) = {
                let _woken_check_turn = woken_check_turn.take();
                let _query_slot = self.query_slots.acquire().await?;
                // A check that starts after the wait ended sees every ping
                // committed before it ended. One that started before can miss
                // a ping committed while it runs, so it isn't the last check.
                let started_after_wait_ended =
                    Instant::now() >= deadline || shutdown.is_cancelled();
                let pending = repository::fetch_pending_pings(&self.db, recipient, query).await?;
                (pending, started_after_wait_ended)
            };
            if !pending.is_empty() || started_after_wait_ended {
                return Ok(FetchedPings {
                    pings: pending,
                    must_recheck_session: !wait.is_zero(),
                });
            }
            if Instant::now() >= deadline || shutdown.is_cancelled() {
                // The wait ended while the check ran. One last check follows,
                // now that it has ended.
                continue;
            }

            let long_poll = match &mut long_poll_place {
                Some(place) => &*place,
                no_place => &*no_place.insert(
                    self.long_polls
                        .start_waiting(recipient, grant)
                        .map_err(FetchError::TooManyLongPolls)?,
                ),
            };
            let subscription = subscription
                .as_ref()
                .expect("a waiting fetch always subscribed before the first check");
            // The wait can end while the fetch waits for a ping or for its
            // turn. Either way, one last check follows.
            woken_check_turn = tokio::select! {
                turn = turn_to_check_after_a_ping(subscription, long_poll) => Some(turn),
                () = tokio::time::sleep_until(deadline) => None,
                () = shutdown.cancelled() => None,
            };
        }
    }

    /// Removes the acknowledged pings of `recipient` whose current revision
    /// matches, if `capabilities` allow writing to their inboxes, as deleting
    /// a file there would. Entries outside that scope are ignored like
    /// unknown ones, so a read-only app can't drop pings another app still
    /// has to process.
    ///
    /// Every entry is counted in the metrics as removed or ignored.
    ///
    /// # Errors
    /// - [`AcknowledgeError::InvalidBatch`] unless there are 1 to
    ///   [`ACK_BATCH_MAX_ENTRIES`] acknowledgments.
    /// - [`AcknowledgeError::NoQuerySlot`] if the removal gets no query slot
    ///   in time; see [`query_slots`](super::query_slots).
    pub(super) async fn acknowledge_pings(
        &self,
        recipient: &PublicKey,
        capabilities: &Capabilities,
        acknowledgments: &[Acknowledgment],
    ) -> Result<(), AcknowledgeError> {
        if !(1..=ACK_BATCH_MAX_ENTRIES).contains(&acknowledgments.len()) {
            return Err(AcknowledgeError::InvalidBatch);
        }
        let permitted: Vec<&Acknowledgment> = acknowledgments
            .iter()
            .filter(|ack| capabilities.permits(ack.inbox.as_storage_path(), Action::Write))
            .collect();
        let removed = if permitted.is_empty() {
            0
        } else {
            let _query_slot = self.query_slots.acquire().await?;
            repository::delete_acknowledged_pings(&self.db, recipient, &permitted).await?
        };
        self.metrics
            .record_acknowledgment(acknowledgments.len() as u64, removed);
        Ok(())
    }
}

/// Waits until a ping to the recipient wakes `subscription`, and then for the
/// turn of `long_poll` among the recipient's woken fetches.
async fn turn_to_check_after_a_ping(
    subscription: &PingSubscription,
    long_poll: &LongPoll,
) -> WokenCheckTurn {
    subscription.notified().await;
    long_poll.turn_to_check().await
}

/// Stores `ping` in one transaction that holds the capacity locks of its
/// sender and its recipient. Concurrent sends that share one therefore see
/// each other's pings when they count, and can't exceed its limits together.
/// The limits per origin IP across inboxes have no lock, so concurrent sends
/// from one origin can exceed them by up to the number of sends in progress; see
/// [`repository::count_pending_pings`].
///
/// The ping's inbox must exist: a `.inbox` marker file of an enabled user
/// of this homeserver. Disabled users can still read and acknowledge their
/// pings, but receive no new ones, as they can read and delete their files
/// but not write.
///
/// Creating a ping must fit the capacity limits. Replacing the sender's
/// pending ping doesn't count against them, so it succeeds even when the
/// inbox is full. The pending pings are counted only for a new ping that
/// isn't known to be too many already; see
/// [`PingCapacity::check_before_counting`].
async fn store_ping(
    db: &PgPool,
    capacity: &PingCapacity,
    ping: &PingSubmission,
) -> Result<(AcceptedPing, SendOutcome), SendError> {
    let mut transaction = db.begin().await?;
    let stored = store_ping_in(&mut transaction, capacity, ping).await;
    match &stored {
        Ok(_) => transaction.commit().await?,
        // End the transaction here, also for a rejected send. Dropping it
        // would only queue the rollback, and its locks could then outlast
        // the send's turn, which exists so that no send waits for them.
        Err(_) => {
            if let Err(error) = transaction.rollback().await {
                // The connection is broken, and PostgreSQL rolls back by
                // itself when it closes. The send's own error is reported.
                tracing::warn!(%error, "couldn't roll back a rejected inbox send");
            }
        }
    }
    stored
}

/// The statements of [`store_ping`], in its transaction.
async fn store_ping_in(
    transaction: &mut PgConnection,
    capacity: &PingCapacity,
    ping: &PingSubmission,
) -> Result<(AcceptedPing, SendOutcome), SendError> {
    repository::lock_capacity(transaction, &ping.sender, &ping.recipient).await?;
    if !repository::inbox_exists(transaction, &ping.recipient, &ping.inbox).await? {
        return Err(SendError::NoInbox);
    }

    let outcome = if repository::lock_pending_ping_to_replace(transaction, ping).await? {
        SendOutcome::Replaced
    } else {
        let now = std::time::Instant::now();
        capacity.check_before_counting(ping, now)?;
        let counts = repository::count_pending_pings(transaction, ping).await?;
        capacity.check_room_for_new_ping(&counts, ping, now)?;
        SendOutcome::Created
    };

    let accepted = repository::create_or_replace_ping(transaction, ping).await?;
    repository::notify_recipient(transaction, &ping.recipient).await?;
    Ok((accepted, outcome))
}
