//! How many long polls one app and one recipient can have waiting at once.
//!
//! Each waiting long poll holds memory and a subscription, and checks the
//! database on every ping to its recipient. So the number one grant holds is
//! bounded by [`MAX_LONG_POLLS_PER_GRANT`], and the number one recipient holds
//! across all their apps by [`MAX_LONG_POLLS_PER_RECIPIENT`].
//!
//! A new poll beyond the grant's limit ends the grant's oldest, if that one
//! has waited at least [`MIN_WAIT_BEFORE_ENDING`]. This keeps a client that
//! loses track of its requests from locking itself out, for example behind a
//! proxy that keeps dead connections open. Evicting only ever affects the
//! same app's polls.
//!
//! While the oldest poll is younger than that, the new poll is rejected
//! instead. Without this, more receive loops than the limit, for example in
//! several browser tabs that share a session, would end each other in a busy
//! loop: each ended poll returns at once, its client polls again, and that
//! ends the next one. With it, each place is taken over at most once per
//! [`MIN_WAIT_BEFORE_ENDING`].
//!
//! A new poll beyond the recipient's limit is rejected: one app never ends
//! another app's poll.

use std::{
    collections::{HashMap, VecDeque},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex, MutexGuard,
    },
    time::{Duration, Instant},
};

use pubky_common::{auth::jws::GrantId, crypto::PublicKey};
use tokio_util::sync::{CancellationToken, WaitForCancellationFuture};

use super::limits::{
    MAX_LONG_POLLS_PER_GRANT, MAX_LONG_POLLS_PER_RECIPIENT, MIN_WAIT_BEFORE_ENDING,
};
use crate::client_server::inbox::metrics::InboxMetrics;

/// A new poll doesn't fit: its grant has [`MAX_LONG_POLLS_PER_GRANT`] waiting
/// and the oldest hasn't waited [`MIN_WAIT_BEFORE_ENDING`] yet, or its
/// recipient has [`MAX_LONG_POLLS_PER_RECIPIENT`] waiting.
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
    /// Each recipient's waiting polls. Recipients without waiting polls are
    /// absent.
    waiting: Mutex<HashMap<PublicKey, RecipientPolls>>,
    next_poll_id: AtomicU64,
    /// Counts the waiting polls.
    metrics: InboxMetrics,
}

/// One recipient's waiting polls, per grant, oldest first. Grants without
/// waiting polls are absent.
#[derive(Default)]
struct RecipientPolls {
    by_grant: HashMap<GrantId, VecDeque<WaitingPoll>>,
}

impl RecipientPolls {
    fn count(&self) -> usize {
        self.by_grant.values().map(VecDeque::len).sum()
    }

    /// The grant's oldest waiting poll, if it has any.
    fn oldest_of(&self, grant: &GrantId) -> Option<&WaitingPoll> {
        self.by_grant.get(grant).and_then(VecDeque::front)
    }

    fn count_of(&self, grant: &GrantId) -> usize {
        self.by_grant.get(grant).map_or(0, VecDeque::len)
    }
}

struct WaitingPoll {
    id: u64,
    started_at: Instant,
    ended: CancellationToken,
}

/// A long poll that is waiting. Dropping it, when the poll returns or its
/// request is cancelled, frees its place.
pub(crate) struct LongPoll {
    polls: LongPolls,
    recipient: PublicKey,
    grant: GrantId,
    id: u64,
    ended: CancellationToken,
}

impl LongPolls {
    pub(crate) fn new(metrics: InboxMetrics) -> Self {
        Self {
            inner: Arc::new(Inner {
                waiting: Mutex::default(),
                next_poll_id: AtomicU64::new(0),
                metrics,
            }),
        }
    }

    /// Registers a waiting long poll of `grant` for `recipient` at `now`. If
    /// the grant already has [`MAX_LONG_POLLS_PER_GRANT`] waiting, ends its
    /// oldest.
    ///
    /// # Errors
    /// Returns [`TooManyLongPolls`] instead, and registers nothing, if the
    /// grant's oldest poll hasn't waited [`MIN_WAIT_BEFORE_ENDING`] yet, or the
    /// recipient has [`MAX_LONG_POLLS_PER_RECIPIENT`] waiting.
    pub(crate) fn start_waiting(
        &self,
        recipient: &PublicKey,
        grant: &GrantId,
        now: Instant,
    ) -> Result<LongPoll, TooManyLongPolls> {
        let mut waiting = self.lock();

        // Decide before registering anything, so a rejected poll leaves no
        // entry behind.
        let grant_is_full = waiting
            .get(recipient)
            .is_some_and(|polls| polls.count_of(grant) >= MAX_LONG_POLLS_PER_GRANT);
        if grant_is_full {
            let oldest_waited = waiting
                .get(recipient)
                .and_then(|polls| polls.oldest_of(grant))
                .map(|oldest| now.saturating_duration_since(oldest.started_at))
                .expect("a full grant has waiting polls");
            if oldest_waited < MIN_WAIT_BEFORE_ENDING {
                return Err(TooManyLongPolls {
                    retry_after: MIN_WAIT_BEFORE_ENDING - oldest_waited,
                });
            }
        } else {
            let recipient_count = waiting.get(recipient).map_or(0, RecipientPolls::count);
            if recipient_count >= MAX_LONG_POLLS_PER_RECIPIENT {
                return Err(TooManyLongPolls {
                    retry_after: MIN_WAIT_BEFORE_ENDING,
                });
            }
        }

        let grant_polls = waiting
            .entry(recipient.clone())
            .or_default()
            .by_grant
            .entry(grant.clone())
            .or_default();
        if grant_is_full {
            // The new poll takes the place of the grant's oldest.
            let oldest = grant_polls
                .pop_front()
                .expect("a full grant has waiting polls");
            oldest.ended.cancel();
            self.inner.metrics.record_long_poll_stopped();
        }

        let id = self.inner.next_poll_id.fetch_add(1, Ordering::Relaxed);
        let ended = CancellationToken::new();
        grant_polls.push_back(WaitingPoll {
            id,
            started_at: now,
            ended: ended.clone(),
        });
        self.inner.metrics.record_long_poll_started();
        Ok(LongPoll {
            polls: self.clone(),
            recipient: recipient.clone(),
            grant: grant.clone(),
            id,
            ended,
        })
    }

    fn stop_waiting(&self, recipient: &PublicKey, grant: &GrantId, id: u64) {
        let mut waiting = self.lock();
        let Some(recipient_polls) = waiting.get_mut(recipient) else {
            return;
        };
        let Some(grant_polls) = recipient_polls.by_grant.get_mut(grant) else {
            return;
        };
        // An ended poll was already removed, and uncounted, when it was ended.
        let waiting_before = grant_polls.len();
        grant_polls.retain(|poll| poll.id != id);
        if grant_polls.len() < waiting_before {
            self.inner.metrics.record_long_poll_stopped();
        }
        if grant_polls.is_empty() {
            recipient_polls.by_grant.remove(grant);
        }
        if recipient_polls.by_grant.is_empty() {
            waiting.remove(recipient);
        }
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<PublicKey, RecipientPolls>> {
        // A panic while holding the lock can't leave the map inconsistent:
        // every update is a single insert or removal.
        self.inner
            .waiting
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

impl LongPoll {
    /// Completes when a newer poll of the same grant ended this one.
    pub(crate) fn ended(&self) -> WaitForCancellationFuture<'_> {
        self.ended.cancelled()
    }

    pub(crate) fn is_ended(&self) -> bool {
        self.ended.is_cancelled()
    }
}

impl Drop for LongPoll {
    fn drop(&mut self) {
        self.polls
            .stop_waiting(&self.recipient, &self.grant, self.id);
    }
}

#[cfg(test)]
mod tests {
    use pubky_common::crypto::Keypair;

    use super::*;
    use crate::client_server::inbox::metrics::TestMetrics;

    fn recipient() -> PublicKey {
        Keypair::random().public_key()
    }

    /// Starts as many polls of `grant` at `now` as one grant can have.
    fn start_all_places(
        long_polls: &LongPolls,
        recipient: &PublicKey,
        grant: &GrantId,
        now: Instant,
    ) -> Vec<LongPoll> {
        (0..MAX_LONG_POLLS_PER_GRANT)
            .map(|_| long_polls.start_waiting(recipient, grant, now).unwrap())
            .collect()
    }

    #[test]
    fn a_poll_beyond_the_grants_limit_ends_its_oldest_once_it_waited_long_enough() {
        let long_polls = LongPolls::new(TestMetrics::new().inbox);
        let (recipient, grant) = (recipient(), GrantId::generate());
        let start = Instant::now();
        let polls = start_all_places(&long_polls, &recipient, &grant, start);

        let newest = long_polls
            .start_waiting(&recipient, &grant, start + MIN_WAIT_BEFORE_ENDING)
            .unwrap();

        assert!(polls[0].is_ended());
        assert!(polls[1..].iter().all(|poll| !poll.is_ended()));
        assert!(!newest.is_ended());
    }

    #[test]
    fn a_poll_beyond_the_grants_limit_is_rejected_while_the_oldest_is_young() {
        let long_polls = LongPolls::new(TestMetrics::new().inbox);
        let (recipient, grant) = (recipient(), GrantId::generate());
        let start = Instant::now();
        let polls = start_all_places(&long_polls, &recipient, &grant, start);

        let rejected = long_polls.start_waiting(&recipient, &grant, start + Duration::from_secs(2));

        assert_eq!(
            rejected.err(),
            Some(TooManyLongPolls {
                retry_after: MIN_WAIT_BEFORE_ENDING - Duration::from_secs(2)
            })
        );
        assert!(polls.iter().all(|poll| !poll.is_ended()));
    }

    #[test]
    fn a_replacement_poll_must_wait_before_it_can_be_ended_itself() {
        let long_polls = LongPolls::new(TestMetrics::new().inbox);
        let (recipient, grant) = (recipient(), GrantId::generate());
        let start = Instant::now();
        let _polls = start_all_places(&long_polls, &recipient, &grant, start);
        let later = start + MIN_WAIT_BEFORE_ENDING;
        // Each place can be taken over once now.
        let replacements = start_all_places(&long_polls, &recipient, &grant, later);

        let rejected = long_polls.start_waiting(&recipient, &grant, later);

        assert!(rejected.is_err());
        assert!(replacements.iter().all(|poll| !poll.is_ended()));
    }

    #[test]
    fn apps_of_one_recipient_have_separate_limits_up_to_the_recipients() {
        let long_polls = LongPolls::new(TestMetrics::new().inbox);
        let recipient = recipient();
        let now = Instant::now();
        let grants: Vec<_> = (0..MAX_LONG_POLLS_PER_RECIPIENT / MAX_LONG_POLLS_PER_GRANT)
            .map(|_| GrantId::generate())
            .collect();
        let polls: Vec<_> = grants
            .iter()
            .flat_map(|grant| start_all_places(&long_polls, &recipient, grant, now))
            .collect();

        let another_app = long_polls.start_waiting(&recipient, &GrantId::generate(), now);
        let another_recipient = long_polls.start_waiting(&self::recipient(), &grants[0], now);

        assert_eq!(
            another_app.err(),
            Some(TooManyLongPolls {
                retry_after: MIN_WAIT_BEFORE_ENDING
            })
        );
        assert!(another_recipient.is_ok());
        assert!(polls.iter().all(|poll| !poll.is_ended()));
        // A rejected app leaves nothing behind.
        drop(polls);
        drop(another_recipient);
        assert!(long_polls.lock().is_empty());
    }

    #[test]
    fn a_full_recipient_still_lets_an_app_replace_its_own_oldest_poll() {
        let long_polls = LongPolls::new(TestMetrics::new().inbox);
        let recipient = recipient();
        let start = Instant::now();
        let grants: Vec<_> = (0..MAX_LONG_POLLS_PER_RECIPIENT / MAX_LONG_POLLS_PER_GRANT)
            .map(|_| GrantId::generate())
            .collect();
        let polls: Vec<_> = grants
            .iter()
            .flat_map(|grant| start_all_places(&long_polls, &recipient, grant, start))
            .collect();

        let replacement =
            long_polls.start_waiting(&recipient, &grants[0], start + MIN_WAIT_BEFORE_ENDING);

        assert!(replacement.is_ok());
        assert!(polls[0].is_ended());
    }

    #[test]
    fn a_returned_poll_frees_its_place() {
        let long_polls = LongPolls::new(TestMetrics::new().inbox);
        let (recipient, grant) = (recipient(), GrantId::generate());
        let now = Instant::now();
        let mut polls = start_all_places(&long_polls, &recipient, &grant, now);

        drop(polls.pop());
        let newest = long_polls.start_waiting(&recipient, &grant, now);

        assert!(newest.is_ok());
        assert!(polls.iter().all(|poll| !poll.is_ended()));
    }

    #[test]
    fn the_metrics_count_the_polls_that_are_waiting() {
        let metrics = TestMetrics::new();
        let long_polls = LongPolls::new(metrics.inbox.clone());
        let (recipient, grant) = (recipient(), GrantId::generate());
        let start = Instant::now();
        let mut polls = start_all_places(&long_polls, &recipient, &grant, start);
        assert_eq!(waiting_polls(&metrics), MAX_LONG_POLLS_PER_GRANT);

        let newest = long_polls
            .start_waiting(&recipient, &grant, start + MIN_WAIT_BEFORE_ENDING)
            .unwrap();
        assert_eq!(waiting_polls(&metrics), MAX_LONG_POLLS_PER_GRANT);
        // The ended poll was uncounted when it ended, not again when it returns.
        drop(polls.remove(0));
        assert_eq!(waiting_polls(&metrics), MAX_LONG_POLLS_PER_GRANT);

        drop(newest);
        drop(polls);
        assert_eq!(waiting_polls(&metrics), 0);
    }

    fn waiting_polls(metrics: &TestMetrics) -> usize {
        metrics.sample("inbox_long_polls_waiting") as usize
    }

    #[test]
    fn a_recipient_without_waiting_polls_is_forgotten() {
        let long_polls = LongPolls::new(TestMetrics::new().inbox);
        let poll = long_polls
            .start_waiting(&recipient(), &GrantId::generate(), Instant::now())
            .unwrap();

        drop(poll);

        assert!(long_polls.lock().is_empty());
    }
}
