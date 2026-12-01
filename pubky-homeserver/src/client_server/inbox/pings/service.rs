//! Sending pings within the capacity limits, and receiving pings with
//! optional long polling.

use std::time::Duration;

use pubky_common::{
    auth::jws::GrantId,
    capabilities::{Action, Capabilities},
    crypto::PublicKey,
};
use sqlx::{PgConnection, PgPool};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use super::{
    capacity::{CapacityExceeded, PingCapacity},
    error::{ReceiveError, SendError},
    limits::RECHECK_INTERVAL,
    long_polls::LongPoll,
    ping_repository,
    types::{AcceptedPing, Acknowledgment, PathScope, PendingPing, PingSubmission},
    Pings,
};
use crate::client_server::inbox::metrics::{InboxMetrics, SendOutcome};

/// Creates the ping at its path, or replaces the pending ping there, and
/// notifies the recipient's waiting fetches.
///
/// The sender's capabilities must allow writing to the ping's path, as for a
/// file there, so one app can't put pings into another app's namespace. The
/// recipient must be an enabled user of this homeserver. Creating a ping
/// must fit the capacity limits. Replacing one doesn't count against them, so
/// it succeeds even when the recipient's inbox is full.
///
/// Everything runs in one transaction that holds the capacity locks of the
/// sender and the recipient. Concurrent sends that share one therefore see
/// each other's pings when they count, and can't exceed its limits together.
/// The limits per origin IP have no lock, so concurrent sends from one origin
/// can exceed them by up to the number of sends in progress; see
/// [`ping_repository::count_pending_pings`].
///
/// Before anything else, the send takes a token from the send rates, which
/// count every send, replacements and sends to unknown recipients included.
/// Then it waits for its turn in the send queues, so it never holds a
/// database connection while it waits for another send.
///
/// An accepted send is counted in the metrics as created or replaced.
pub(crate) async fn send_ping(
    pings: &Pings,
    sender_capabilities: &Capabilities,
    ping: &PingSubmission,
) -> Result<AcceptedPing, SendError> {
    if !sender_capabilities.permits(ping.path.as_storage_path(), Action::Write) {
        return Err(SendError::PathNotPermitted);
    }

    pings
        .send_rate_limit
        .try_take(&ping.sender, &ping.sender_origin, std::time::Instant::now())?;

    if !recipient_has_inbox(pings, &ping.recipient).await? {
        return Err(SendError::NoInbox);
    }

    let _turn = pings
        .send_queues
        .wait_for_turn(&ping.sender, &ping.recipient)
        .await?;

    // A retry is rare, and it ends: the send holds its turns, so no send of
    // this replica fills the path again in between.
    let (accepted, outcome) = loop {
        match try_to_store_ping(&pings.db, &pings.capacity, &pings.metrics, ping).await? {
            StoreAttempt::Stored { accepted, outcome } => break (accepted, outcome),
            StoreAttempt::PathEmptiedMeanwhile => continue,
        }
    };

    if outcome == SendOutcome::Created {
        pings.capacity.record_new_ping();
    }
    pings.metrics.record_ping_sent(outcome);
    Ok(accepted)
}

/// Whether `recipient` is a user of this homeserver who isn't disabled.
/// Disabled users can still read and acknowledge their pings, but receive no
/// new ones, as they can read and delete their files but not write new ones.
async fn recipient_has_inbox(pings: &Pings, recipient: &PublicKey) -> Result<bool, sqlx::Error> {
    match pings.user_service.get(recipient).await {
        Ok(user) => Ok(!user.disabled),
        Err(sqlx::Error::RowNotFound) => Ok(false),
        Err(error) => Err(error),
    }
}

/// What one attempt to store a send did.
enum StoreAttempt {
    Stored {
        accepted: AcceptedPing,
        outcome: SendOutcome,
    },
    /// The path's pending ping went away after the attempt checked the path,
    /// for example because the recipient acknowledged it. A replacement
    /// skips the capacity checks, so the attempt was rolled back, and the
    /// send must be checked again as a new ping.
    PathEmptiedMeanwhile,
}

/// Stores the send in one transaction, as described at [`send_ping`].
async fn try_to_store_ping(
    db: &PgPool,
    capacity: &PingCapacity,
    metrics: &InboxMetrics,
    ping: &PingSubmission,
) -> Result<StoreAttempt, SendError> {
    let mut transaction = db.begin().await?;
    ping_repository::lock_capacity(&mut transaction, ping).await?;

    let replaces_pending_ping =
        ping_repository::path_has_pending_ping(&mut transaction, ping).await?;
    if !replaces_pending_ping {
        let counts = ping_repository::count_pending_pings(&mut transaction, ping).await?;
        if let Err(limit) = capacity.check_room_for_new_ping(&counts) {
            if limit == CapacityExceeded::Recipient {
                measure_full_inbox(&mut transaction, &ping.recipient, metrics).await;
            }
            return Err(limit.into());
        }
    }

    let stored = ping_repository::create_or_replace_ping(&mut transaction, ping).await?;
    if replaces_pending_ping && stored.inserted_row {
        return Ok(StoreAttempt::PathEmptiedMeanwhile);
    }
    ping_repository::notify_recipient(&mut transaction, &ping.recipient).await?;
    transaction.commit().await?;

    let outcome = if replaces_pending_ping {
        SendOutcome::Replaced
    } else {
        SendOutcome::Created
    };
    Ok(StoreAttempt::Stored {
        accepted: stored.accepted,
        outcome,
    })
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
    recipient: &PublicKey,
    metrics: &InboxMetrics,
) {
    match ping_repository::inbox_origin_spread(transaction, recipient).await {
        Ok(spread) => metrics.record_full_inbox(
            spread.origins,
            spread.largest_origin_pings,
            spread.oldest_ping_age_seconds,
        ),
        Err(error) => tracing::warn!(%error, "couldn't measure a full inbox"),
    }
}

/// Returns up to `limit` pending pings for `recipient` within `scope`, waiting
/// up to `wait` for one to arrive if there are none.
///
/// While waiting, the fetch wakes on a notification for the recipient, and
/// rechecks the database every [`RECHECK_INTERVAL`] in case a notification was
/// lost. It ends early, with whatever is pending, when `shutdown` is
/// cancelled, or when a newer long poll of the same grant ends it. It fails
/// instead of waiting if the grant or the recipient has too many waiting polls
/// that can't be ended; see [`LongPolls`](super::long_polls::LongPolls). No
/// database connection is held while waiting. A ping outside `scope` wakes the
/// fetch too, which then finds nothing new and waits again.
///
/// The caller must check the recipient's session again before it returns the
/// pings, because the session can end while the fetch waits.
pub(crate) async fn receive_pings(
    pings: &Pings,
    recipient: &PublicKey,
    grant: &GrantId,
    scope: &PathScope,
    limit: u32,
    wait: Duration,
    shutdown: &CancellationToken,
) -> Result<Vec<PendingPing>, ReceiveError> {
    let deadline = Instant::now() + wait;
    // Subscribe before the first fetch, so a ping committed between the fetch
    // and the wait still wakes this request.
    let subscription = pings.notifier.subscribe(recipient);
    // Registered only once the fetch actually waits, so fetches that return
    // at once never end another poll.
    let mut long_poll: Option<LongPoll> = None;

    loop {
        let pending =
            ping_repository::fetch_pending_pings(&pings.db, recipient, scope, limit).await?;
        let wait_is_over = Instant::now() >= deadline
            || shutdown.is_cancelled()
            || long_poll.as_ref().is_some_and(LongPoll::is_ended);
        if !pending.is_empty() || wait_is_over {
            return Ok(pending);
        }

        if long_poll.is_none() {
            let started = pings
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
/// matches, if `capabilities` allow writing to their paths, as deleting a file
/// there would. Entries outside that scope are ignored like unknown ones, so a
/// read-only app can't drop pings another app still has to process.
///
/// Every entry is counted in the metrics as removed or ignored.
pub(crate) async fn acknowledge_pings(
    pings: &Pings,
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
        ping_repository::delete_acknowledged_pings(&pings.db, recipient, &permitted).await?
    };
    pings
        .metrics
        .record_acknowledgment(acknowledgments.len() as u64, removed);
    Ok(())
}
