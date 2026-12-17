//! How many long polls one app and one recipient can have waiting at once,
//! and how many of them check the database at once.
//!
//! Each waiting long poll holds memory and a subscription. So the number one
//! grant holds is bounded by [`MAX_LONG_POLLS_PER_GRANT`], and the number one
//! recipient holds across all their apps by [`MAX_LONG_POLLS_PER_RECIPIENT`].
//!
//! Every ping to a recipient wakes all their waiting polls, and a woken poll
//! checks the database. A poll that finds nothing waits again, so senders,
//! who need no account, decide how often it checks: its inbox may be another
//! one than the ping's, or its cursor may be ahead of the ping. These checks
//! take nothing from the recipient's fetch rate. So a recipient's woken polls
//! check one at a time, each in its [turn](LongPoll::turn_to_check): one
//! recipient then has at most one such check in line for a query slot, where
//! it had as many as it has polls. Otherwise the accounts it takes to keep
//! every recipient's fetches waiting for a slot would be that much fewer.
//!
//! A poll beyond either limit is rejected, and never ends a poll that is
//! waiting. A fetch reads one inbox, so an app runs one receive loop per
//! inbox. If the loops of an app with more inboxes than the limit ended each
//! other, every loop would poll again at once and end the next one, and the
//! app would use up its fetch rate on that.
//!
//! A rejected fetch has checked its inbox once before it asks for a place.
//! A loop without a place that retries after [`LONG_POLL_RETRY_AFTER`]
//! therefore still receives its pings, that much later at most.
//!
//! A place is freed when its fetch returns or its client disconnects, and
//! after [`MAX_WAIT_SECONDS`](super::limits::MAX_WAIT_SECONDS) at the latest,
//! so a client that loses track of its requests gets its places back by
//! itself.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
};

use pubky_common::{auth::jws::GrantId, crypto::PublicKey};

use super::limits::{
    LONG_POLL_RETRY_AFTER, MAX_LONG_POLLS_PER_GRANT, MAX_LONG_POLLS_PER_RECIPIENT,
};
use crate::client_server::inbox::{
    keyed_queue::{KeyedQueues, QueueTurn},
    metrics::InboxMetrics,
};

/// A new poll doesn't fit: its grant has [`MAX_LONG_POLLS_PER_GRANT`] waiting,
/// or its recipient has [`MAX_LONG_POLLS_PER_RECIPIENT`].
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct TooManyLongPolls {
    /// When to try again.
    pub retry_after: Duration,
}

/// The waiting long polls of every recipient in this process. Cloning is
/// cheap and shares them.
#[derive(Clone)]
pub(crate) struct LongPolls {
    inner: Arc<Inner>,
}

struct Inner {
    /// How many polls each grant of each recipient has waiting. Recipients
    /// and grants without waiting polls are absent.
    waiting: Mutex<HashMap<PublicKey, HashMap<GrantId, usize>>>,
    /// The order in which each recipient's woken polls check the database.
    /// Every waiting poll of a recipient fits in their queue.
    woken_checks: KeyedQueues<PublicKey>,
    /// Counts the waiting polls.
    metrics: InboxMetrics,
}

/// The turn of one woken poll to check the database. Dropping it passes the
/// turn on to the recipient's next woken poll.
pub(crate) type WokenCheckTurn = QueueTurn<PublicKey>;

/// A long poll that is waiting. Dropping it, when the poll returns or its
/// request is cancelled, frees its place.
pub(crate) struct LongPoll {
    polls: LongPolls,
    recipient: PublicKey,
    grant: GrantId,
}

impl LongPolls {
    pub(crate) fn new(metrics: InboxMetrics) -> Self {
        Self {
            inner: Arc::new(Inner {
                waiting: Mutex::default(),
                woken_checks: KeyedQueues::new(MAX_LONG_POLLS_PER_RECIPIENT),
                metrics,
            }),
        }
    }

    /// Registers a waiting long poll of `grant` for `recipient`.
    ///
    /// # Errors
    /// Returns [`TooManyLongPolls`] instead, and registers nothing, if the
    /// grant has [`MAX_LONG_POLLS_PER_GRANT`] waiting or the recipient has
    /// [`MAX_LONG_POLLS_PER_RECIPIENT`].
    pub(crate) fn start_waiting(
        &self,
        recipient: &PublicKey,
        grant: &GrantId,
    ) -> Result<LongPoll, TooManyLongPolls> {
        let mut waiting = self.lock();

        // Decide before registering anything, so a rejected poll leaves no
        // entry behind.
        let grants = waiting.get(recipient);
        let waiting_for_grant = grants
            .and_then(|grants| grants.get(grant))
            .copied()
            .unwrap_or(0);
        let waiting_for_recipient: usize = grants.map_or(0, |grants| grants.values().sum());
        if waiting_for_grant >= MAX_LONG_POLLS_PER_GRANT
            || waiting_for_recipient >= MAX_LONG_POLLS_PER_RECIPIENT
        {
            return Err(TooManyLongPolls {
                retry_after: LONG_POLL_RETRY_AFTER,
            });
        }

        *waiting
            .entry(recipient.clone())
            .or_default()
            .entry(grant.clone())
            .or_default() += 1;
        self.inner.metrics.record_long_poll_started();
        Ok(LongPoll {
            polls: self.clone(),
            recipient: recipient.clone(),
            grant: grant.clone(),
        })
    }

    fn stop_waiting(&self, recipient: &PublicKey, grant: &GrantId) {
        let mut waiting = self.lock();
        let grants = waiting
            .get_mut(recipient)
            .expect("a waiting poll's recipient is registered");
        let waiting_for_grant = grants
            .get_mut(grant)
            .expect("a waiting poll's grant is registered");
        *waiting_for_grant -= 1;
        if *waiting_for_grant == 0 {
            grants.remove(grant);
        }
        if grants.is_empty() {
            waiting.remove(recipient);
        }
        self.inner.metrics.record_long_poll_stopped();
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<PublicKey, HashMap<GrantId, usize>>> {
        // A panic while holding the lock can't leave the map inconsistent:
        // every update is a single insert, removal, or change of a count.
        self.inner
            .waiting
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

impl LongPoll {
    /// Waits for this poll's turn to check the database after a ping woke it.
    /// Hold the turn until the check is done, the wait for a query slot
    /// included.
    ///
    /// The recipient's woken polls get their turns one at a time, in the
    /// order they ask. A poll whose request is cancelled while it waits gives
    /// up its place.
    pub(crate) async fn turn_to_check(&self) -> WokenCheckTurn {
        self.polls
            .inner
            .woken_checks
            .join(&self.recipient)
            .expect(
                "a recipient's queue holds all their waiting polls, and each asks once at a time",
            )
            .wait_for_turn()
            .await
    }
}

impl Drop for LongPoll {
    fn drop(&mut self) {
        self.polls.stop_waiting(&self.recipient, &self.grant);
    }
}

#[cfg(test)]
mod tests {
    use futures_util::FutureExt;
    use pubky_common::crypto::Keypair;

    use super::*;
    use crate::client_server::inbox::metrics::TestMetrics;

    fn recipient() -> PublicKey {
        Keypair::random().public_key()
    }

    /// Starts as many polls of `grant` as one grant can have.
    fn start_all_places(
        long_polls: &LongPolls,
        recipient: &PublicKey,
        grant: &GrantId,
    ) -> Vec<LongPoll> {
        (0..MAX_LONG_POLLS_PER_GRANT)
            .map(|_| long_polls.start_waiting(recipient, grant).unwrap())
            .collect()
    }

    const REJECTED: Option<TooManyLongPolls> = Some(TooManyLongPolls {
        retry_after: LONG_POLL_RETRY_AFTER,
    });

    #[test]
    fn a_poll_beyond_the_grants_limit_is_rejected_and_the_waiting_ones_stay() {
        let metrics = TestMetrics::new();
        let long_polls = LongPolls::new(metrics.inbox.clone());
        let (recipient, grant) = (recipient(), GrantId::generate());
        let _polls = start_all_places(&long_polls, &recipient, &grant);

        let one_more = long_polls.start_waiting(&recipient, &grant);

        assert_eq!(one_more.err(), REJECTED);
        assert_eq!(waiting_polls(&metrics), MAX_LONG_POLLS_PER_GRANT);
    }

    #[test]
    fn apps_of_one_recipient_have_separate_limits_up_to_the_recipients() {
        let long_polls = LongPolls::new(TestMetrics::new().inbox);
        let recipient = recipient();
        let grants: Vec<_> = (0..MAX_LONG_POLLS_PER_RECIPIENT / MAX_LONG_POLLS_PER_GRANT)
            .map(|_| GrantId::generate())
            .collect();
        let polls: Vec<_> = grants
            .iter()
            .flat_map(|grant| start_all_places(&long_polls, &recipient, grant))
            .collect();

        let another_app = long_polls.start_waiting(&recipient, &GrantId::generate());
        let another_recipient = long_polls.start_waiting(&self::recipient(), &grants[0]);

        assert_eq!(another_app.err(), REJECTED);
        assert!(another_recipient.is_ok());
        // A rejected app leaves nothing behind.
        drop(polls);
        drop(another_recipient);
        assert!(long_polls.lock().is_empty());
    }

    #[test]
    fn a_returned_poll_frees_its_place() {
        let long_polls = LongPolls::new(TestMetrics::new().inbox);
        let (recipient, grant) = (recipient(), GrantId::generate());
        let mut polls = start_all_places(&long_polls, &recipient, &grant);

        drop(polls.pop());
        let newest = long_polls.start_waiting(&recipient, &grant);

        assert!(newest.is_ok());
    }

    #[test]
    fn the_metrics_count_the_polls_that_are_waiting() {
        let metrics = TestMetrics::new();
        let long_polls = LongPolls::new(metrics.inbox.clone());
        let (recipient, grant) = (recipient(), GrantId::generate());
        let mut polls = start_all_places(&long_polls, &recipient, &grant);
        assert_eq!(waiting_polls(&metrics), MAX_LONG_POLLS_PER_GRANT);

        drop(polls.pop());
        assert_eq!(waiting_polls(&metrics), MAX_LONG_POLLS_PER_GRANT - 1);

        drop(polls);
        assert_eq!(waiting_polls(&metrics), 0);
    }

    fn waiting_polls(metrics: &TestMetrics) -> usize {
        metrics.sample("inbox_long_polls_waiting") as usize
    }

    #[tokio::test]
    async fn woken_polls_of_one_recipient_check_one_at_a_time() {
        let long_polls = LongPolls::new(TestMetrics::new().inbox);
        let (recipient, grant) = (recipient(), GrantId::generate());
        let first = long_polls.start_waiting(&recipient, &grant).unwrap();
        let second = long_polls.start_waiting(&recipient, &grant).unwrap();
        let of_another_recipient = long_polls
            .start_waiting(&self::recipient(), &grant)
            .unwrap();

        let first_turn = first.turn_to_check().await;

        let second_turn = second.turn_to_check().now_or_never();
        assert!(second_turn.is_none(), "the first poll has the turn");
        let turn_of_another_recipient = of_another_recipient.turn_to_check().now_or_never();
        assert!(turn_of_another_recipient.is_some());

        drop(first_turn);
        assert!(second.turn_to_check().now_or_never().is_some());
    }

    #[test]
    fn a_recipient_without_waiting_polls_is_forgotten() {
        let long_polls = LongPolls::new(TestMetrics::new().inbox);
        let poll = long_polls
            .start_waiting(&recipient(), &GrantId::generate())
            .unwrap();

        drop(poll);

        assert!(long_polls.lock().is_empty());
    }
}
