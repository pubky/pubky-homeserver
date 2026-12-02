//! The inbox's use cases: sending a ping within the limits, receiving pings
//! with optional long polling, and acknowledging them.

use std::time::Duration;

use pubky_common::{
    auth::{custom_pop::CustomPop, jws::GrantId},
    capabilities::{Action, Capabilities},
    crypto::PublicKey,
};
use serde::Deserialize;
use serde_json::Value;
use sqlx::{PgConnection, PgPool};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use super::{
    capacity::{CapacityExceeded, PingCapacity},
    client_ip_hash::ClientIpHashes,
    error::{InvalidPing, ReceiveError, SendError},
    limits::RECHECK_INTERVAL,
    long_polls::LongPoll,
    metrics::InboxMetrics,
    ping_proof::verify_signed_ping,
    rate_limit::RateLimited,
    repository,
    send_rate::AdmittedSend,
    types::{
        AcceptedPing, Acknowledgment, PathScope, PendingPing, PingCursor, PingPath, PingPayload,
        PingSelection, PingSubmission, SendOutcome,
    },
    Inbox,
};

/// The `ping` object of a ping proof's signed data. There is no `sender`
/// field: unknown fields are rejected.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedPingFields {
    /// The inbox the ping goes to: the path of its `.inbox` file.
    path: String,
    recipient: String,
    /// Opaque string in an encoding the application chooses. Optional: the
    /// path alone can say what's new.
    payload: Option<String>,
    /// Seconds until the ping expires. Defaults to the configured default TTL
    /// and is capped at the configured maximum.
    ttl_seconds: Option<i64>,
}

/// Which of a recipient's pending pings a fetch asks for.
#[derive(Debug)]
pub(crate) struct ReceiveQuery {
    /// Only the pings in this inbox, if set.
    pub inbox: Option<PingPath>,
    /// Only the pings received after this position, if set.
    pub after: Option<PingCursor>,
    /// At most this many pings.
    pub limit: u32,
    /// How long to wait for a ping if none is pending.
    pub wait: Duration,
}

impl Inbox {
    /// Admits a request to send from `client_ip`, if that IP has a send left.
    /// Call it before reading the request's body, and pass the result to
    /// [`Self::send_ping`].
    ///
    /// # Errors
    /// Reports when the IP's next send is allowed if it has none left.
    pub(crate) fn admit_send(
        &self,
        client_ip: std::net::IpAddr,
    ) -> Result<AdmittedSend, RateLimited> {
        // Pings are charged to the network they're sent from, so a user who
        // switches networks escapes a full one at once.
        let origin = self.ip_hash_pepper.hash_client_ip(client_ip);
        self.send_rate_limit
            .admit(origin, std::time::Instant::now())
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
    /// 3. The send takes a token from the send rates of its sender and its
    ///    origin IP. They count every send from here on: replacements, sends
    ///    to paths the sender may not write, and sends to unknown recipients
    ///    included. A send that failed before this step takes a token from
    ///    its origin when `send` is dropped.
    /// 4. The sender's capabilities must allow writing to the ping's path, as
    ///    for a file there, so one app can't put pings into another app's
    ///    namespace.
    /// 5. The send waits for its turn in the send queues, so it never holds
    ///    a database connection while it waits for another send.
    /// 6. One transaction stores the ping; see [`store_ping`].
    ///
    /// An accepted send is counted in the metrics as created or replaced.
    pub(crate) async fn send_ping(
        &self,
        send: AdmittedSend,
        credentials: &CustomPop,
    ) -> Result<AcceptedPing, SendError> {
        let signed = verify_signed_ping(credentials, &self.homeserver)?;
        let ping = self.validate_ping(signed.ping, signed.sender, send.origin().clone())?;

        send.charge_to(&ping.sender, std::time::Instant::now())?;

        if !signed
            .sender_capabilities
            .permits(ping.path.as_storage_path(), Action::Write)
        {
            return Err(SendError::PathNotPermitted);
        }

        let _turn = self
            .send_queues
            .wait_for_turn(&ping.sender, &ping.recipient)
            .await?;
        let (accepted, outcome) =
            store_ping(&self.db, &self.capacity, &self.metrics, &ping).await?;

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
        let fields =
            SignedPingFields::deserialize(signed_ping).map_err(|_| InvalidPing::Malformed)?;
        let path = PingPath::parse(&fields.path).map_err(|_| InvalidPing::Path)?;
        let recipient =
            PublicKey::try_from_z32(&fields.recipient).map_err(|_| InvalidPing::Recipient)?;
        let payload = fields.payload.map(PingPayload::new).transpose()?;
        let ttl_seconds = self
            .ttl_policy
            .resolve(fields.ttl_seconds)
            .map_err(|_| InvalidPing::Ttl)?;
        Ok(PingSubmission {
            sender,
            sender_origin,
            recipient,
            path,
            payload,
            ttl_seconds,
        })
    }

    /// Returns the pending pings of `recipient` that `query` asks for and
    /// `capabilities` allow reading, waiting up to `query.wait` for one to
    /// arrive if there are none.
    ///
    /// While waiting, the fetch wakes on a notification for the recipient,
    /// and rechecks the database every [`RECHECK_INTERVAL`] in case a
    /// notification was lost. It ends early, with whatever is pending, when
    /// `shutdown` is cancelled, or when a newer long poll of the same grant
    /// ends it. No database connection is held while waiting. A ping the
    /// query doesn't ask for wakes the fetch too, which then finds nothing
    /// new and waits again.
    ///
    /// The caller must check the recipient's session again before it returns
    /// the pings, because the session can end while the fetch waits.
    ///
    /// # Errors
    /// - [`ReceiveError::InboxNotPermitted`] if the query asks for one inbox
    ///   that `capabilities` don't allow reading. Such an inbox would look
    ///   empty forever otherwise; the caller learns nothing about the inbox
    ///   from the error.
    /// - [`ReceiveError::TooManyLongPolls`] instead of waiting, if the grant
    ///   or the recipient has too many waiting polls that can't be ended; see
    ///   [`LongPolls`](super::long_polls::LongPolls).
    pub(crate) async fn receive_pings(
        &self,
        recipient: &PublicKey,
        grant: &GrantId,
        capabilities: &Capabilities,
        query: ReceiveQuery,
        shutdown: &CancellationToken,
    ) -> Result<Vec<PendingPing>, ReceiveError> {
        if let Some(inbox) = &query.inbox {
            if !capabilities.permits(inbox.as_storage_path(), Action::Read) {
                return Err(ReceiveError::InboxNotPermitted);
            }
        }
        let selection = PingSelection {
            scope: PathScope::of(capabilities, Action::Read),
            inbox: query.inbox,
            after: query.after,
            limit: query.limit,
        };

        let deadline = Instant::now() + query.wait;
        // Subscribe before the first fetch, so a ping committed between the
        // fetch and the wait still wakes this request.
        let subscription = self.notifier.subscribe(recipient);
        // Registered only once the fetch actually waits, so fetches that
        // return at once never end another poll.
        let mut long_poll: Option<LongPoll> = None;

        loop {
            let pending = repository::fetch_pending_pings(&self.db, recipient, &selection).await?;
            let wait_is_over = Instant::now() >= deadline
                || shutdown.is_cancelled()
                || long_poll.as_ref().is_some_and(LongPoll::is_ended);
            if !pending.is_empty() || wait_is_over {
                return Ok(pending);
            }

            if long_poll.is_none() {
                let started = self
                    .long_polls
                    .start_waiting(recipient, grant, std::time::Instant::now())
                    .map_err(ReceiveError::TooManyLongPolls)?;
                long_poll = Some(started);
            }
            let long_poll = long_poll.as_ref().expect("the poll was registered above");
            let next_recheck = deadline.min(Instant::now() + RECHECK_INTERVAL);
            tokio::select! {
                () = subscription.notified() => {}
                () = tokio::time::sleep_until(next_recheck) => {}
                () = shutdown.cancelled() => {}
                () = long_poll.ended() => {}
            }
        }
    }

    /// Removes the acknowledged pings of `recipient` whose current revision
    /// matches, if `capabilities` allow writing to their paths, as deleting a
    /// file there would. Entries outside that scope are ignored like unknown
    /// ones, so a read-only app can't drop pings another app still has to
    /// process.
    ///
    /// Every entry is counted in the metrics as removed or ignored.
    pub(crate) async fn acknowledge_pings(
        &self,
        recipient: &PublicKey,
        capabilities: &Capabilities,
        acknowledgments: &[Acknowledgment],
    ) -> Result<(), sqlx::Error> {
        let permitted: Vec<&Acknowledgment> = acknowledgments
            .iter()
            .filter(|ack| capabilities.permits(ack.path.as_storage_path(), Action::Write))
            .collect();
        let removed = if permitted.is_empty() {
            0
        } else {
            repository::delete_acknowledged_pings(&self.db, recipient, &permitted).await?
        };
        self.metrics
            .record_acknowledgment(acknowledgments.len() as u64, removed);
        Ok(())
    }
}

/// Stores `ping` in one transaction that holds the capacity locks of its
/// sender and its recipient. Concurrent sends that share one therefore see
/// each other's pings when they count, and can't exceed its limits together.
/// The limits per origin IP have no lock, so concurrent sends from one origin
/// can exceed them by up to the number of sends in progress; see
/// [`repository::count_pending_pings`].
///
/// The ping's path must be an open inbox: a `.inbox` marker file of an
/// enabled user of this homeserver. Disabled users can still read and
/// acknowledge their pings, but receive no new ones, as they can read and
/// delete their files but not write.
///
/// Creating a ping must fit the capacity limits. Replacing the sender's
/// pending ping doesn't count against them, so it succeeds even when the
/// inbox is full.
async fn store_ping(
    db: &PgPool,
    capacity: &PingCapacity,
    metrics: &InboxMetrics,
    ping: &PingSubmission,
) -> Result<(AcceptedPing, SendOutcome), SendError> {
    let mut transaction = db.begin().await?;
    repository::lock_capacity(&mut transaction, ping).await?;
    if !repository::inbox_is_open(&mut transaction, ping).await? {
        return Err(SendError::NoInbox);
    }

    let outcome = if repository::lock_pending_ping_to_replace(&mut transaction, ping).await? {
        SendOutcome::Replaced
    } else {
        let counts = repository::count_pending_pings(&mut transaction, ping).await?;
        if let Err(limit) = capacity.check_room_for_new_ping(&counts) {
            if limit == CapacityExceeded::Inbox {
                measure_full_inbox(&mut transaction, ping, metrics).await;
            }
            return Err(limit.into());
        }
        SendOutcome::Created
    };

    let accepted = repository::create_or_replace_ping(&mut transaction, ping).await?;
    repository::notify_recipient(&mut transaction, &ping.recipient).await?;
    transaction.commit().await?;
    Ok((accepted, outcome))
}

/// Records in the metrics how a full inbox's pings spread across origins and
/// how long they've piled up, without identifying the recipient, the senders,
/// or their addresses. A full inbox with many origins whose pings piled up
/// within hours means an attack from more addresses than the limit per origin
/// in an inbox stops; see `docs/inbox-spam-resistance.md`. One whose pings
/// piled up over days belongs to a recipient who has been offline.
///
/// Best effort: if the measurement fails, it logs that instead, and the send
/// still fails with the full inbox.
async fn measure_full_inbox(
    transaction: &mut PgConnection,
    ping: &PingSubmission,
    metrics: &InboxMetrics,
) {
    match repository::inbox_origin_spread(transaction, &ping.recipient, &ping.path).await {
        Ok(spread) => metrics.record_full_inbox(
            spread.origins,
            spread.largest_origin_pings,
            spread.oldest_ping_age_seconds,
        ),
        Err(error) => tracing::warn!(%error, "couldn't measure a full inbox"),
    }
}
