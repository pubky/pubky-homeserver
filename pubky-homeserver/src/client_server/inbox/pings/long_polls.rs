//! How many long polls one identity can have waiting at once.
//!
//! Each waiting long poll holds memory and a subscription, and rechecks the
//! database every few seconds, so the number one identity holds is bounded by
//! [`MAX_LONG_POLLS_PER_IDENTITY`]. A new poll beyond it ends the identity's
//! oldest, if that one has waited at least [`MIN_WAIT_BEFORE_ENDING`].
//! Like a new session evicting the oldest, this keeps a client that loses
//! track of its requests from locking itself out, for example behind a proxy
//! that keeps dead connections open. Evicting only ever affects the identity's
//! own polls.
//!
//! While the oldest poll is younger than that, the new poll is rejected
//! instead. Without this, more receive loops than the limit, for example in
//! several browser tabs that share a session, would end each other in a busy
//! loop: each ended poll returns at once, its client polls again, and that
//! ends the next one. With it, each place is taken over at most once per
//! [`MIN_WAIT_BEFORE_ENDING`].

use std::{
    collections::{HashMap, VecDeque},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex, MutexGuard,
    },
    time::{Duration, Instant},
};

use tokio_util::sync::{CancellationToken, WaitForCancellationFuture};

use super::limits::{MAX_LONG_POLLS_PER_IDENTITY, MIN_WAIT_BEFORE_ENDING};
use pubky_common::crypto::PublicKey;

use crate::client_server::inbox::metrics::InboxMetrics;

/// The identity already has [`MAX_LONG_POLLS_PER_IDENTITY`] waiting polls,
/// and the oldest hasn't waited [`MIN_WAIT_BEFORE_ENDING`] yet.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct TooManyLongPolls {
    /// When the oldest poll can be ended.
    pub retry_after: Duration,
}

/// The waiting long polls of every identity in this process. Cloning is cheap
/// and shares them.
#[derive(Clone)]
pub(crate) struct LongPolls {
    inner: Arc<Inner>,
}

struct Inner {
    /// Each identity's waiting polls, oldest first. Identities without
    /// waiting polls are absent.
    waiting: Mutex<HashMap<PublicKey, VecDeque<WaitingPoll>>>,
    next_poll_id: AtomicU64,
    /// Counts the polls in `waiting`.
    metrics: InboxMetrics,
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
    identity: PublicKey,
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

    /// Registers a waiting long poll for `identity` at `now`. If the identity
    /// already has [`MAX_LONG_POLLS_PER_IDENTITY`] waiting, ends the oldest.
    ///
    /// # Errors
    /// Returns [`TooManyLongPolls`] instead, and registers nothing, if the
    /// oldest hasn't waited [`MIN_WAIT_BEFORE_ENDING`] yet.
    pub(crate) fn start_waiting(
        &self,
        identity: &PublicKey,
        now: Instant,
    ) -> Result<LongPoll, TooManyLongPolls> {
        let mut waiting = self.lock();
        let polls = waiting.entry(identity.clone()).or_default();
        if polls.len() >= MAX_LONG_POLLS_PER_IDENTITY {
            let oldest = polls.front().expect("the identity has waiting polls");
            let oldest_waited = now.saturating_duration_since(oldest.started_at);
            if oldest_waited < MIN_WAIT_BEFORE_ENDING {
                return Err(TooManyLongPolls {
                    retry_after: MIN_WAIT_BEFORE_ENDING - oldest_waited,
                });
            }
            let oldest = polls.pop_front().expect("the identity has waiting polls");
            oldest.ended.cancel();
            self.inner.metrics.record_long_poll_stopped();
        }

        let id = self.inner.next_poll_id.fetch_add(1, Ordering::Relaxed);
        let ended = CancellationToken::new();
        polls.push_back(WaitingPoll {
            id,
            started_at: now,
            ended: ended.clone(),
        });
        self.inner.metrics.record_long_poll_started();
        Ok(LongPoll {
            polls: self.clone(),
            identity: identity.clone(),
            id,
            ended,
        })
    }

    fn stop_waiting(&self, identity: &PublicKey, id: u64) {
        let mut waiting = self.lock();
        let Some(polls) = waiting.get_mut(identity) else {
            return;
        };
        // An ended poll was already removed, and uncounted, when it was ended.
        let waiting_before = polls.len();
        polls.retain(|poll| poll.id != id);
        if polls.len() < waiting_before {
            self.inner.metrics.record_long_poll_stopped();
        }
        if polls.is_empty() {
            waiting.remove(identity);
        }
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<PublicKey, VecDeque<WaitingPoll>>> {
        // A panic while holding the lock can't leave the map inconsistent:
        // every update is a single insert or removal.
        self.inner
            .waiting
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

impl LongPoll {
    /// Completes when a newer poll of the same identity ended this one.
    pub(crate) fn ended(&self) -> WaitForCancellationFuture<'_> {
        self.ended.cancelled()
    }

    pub(crate) fn is_ended(&self) -> bool {
        self.ended.is_cancelled()
    }
}

impl Drop for LongPoll {
    fn drop(&mut self) {
        self.polls.stop_waiting(&self.identity, self.id);
    }
}

#[cfg(test)]
mod tests {
    use pubky_common::crypto::Keypair;

    use super::*;
    use crate::client_server::inbox::metrics::TestMetrics;

    fn identity() -> PublicKey {
        Keypair::random().public_key()
    }

    /// Starts as many polls for `identity` at `now` as one identity can have.
    fn start_all_places(
        long_polls: &LongPolls,
        identity: &PublicKey,
        now: Instant,
    ) -> Vec<LongPoll> {
        (0..MAX_LONG_POLLS_PER_IDENTITY)
            .map(|_| long_polls.start_waiting(identity, now).unwrap())
            .collect()
    }

    #[test]
    fn a_poll_beyond_the_limit_ends_the_oldest_once_it_waited_long_enough() {
        let long_polls = LongPolls::new(TestMetrics::new().inbox);
        let identity = identity();
        let start = Instant::now();
        let polls = start_all_places(&long_polls, &identity, start);

        let newest = long_polls
            .start_waiting(&identity, start + MIN_WAIT_BEFORE_ENDING)
            .unwrap();

        assert!(polls[0].is_ended());
        assert!(polls[1..].iter().all(|poll| !poll.is_ended()));
        assert!(!newest.is_ended());
    }

    #[test]
    fn a_poll_beyond_the_limit_is_rejected_while_the_oldest_is_young() {
        let long_polls = LongPolls::new(TestMetrics::new().inbox);
        let identity = identity();
        let start = Instant::now();
        let polls = start_all_places(&long_polls, &identity, start);

        let rejected = long_polls.start_waiting(&identity, start + Duration::from_secs(2));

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
        let identity = identity();
        let start = Instant::now();
        let _polls = start_all_places(&long_polls, &identity, start);
        let later = start + MIN_WAIT_BEFORE_ENDING;
        // Each of the four places can be taken over once now.
        let replacements: Vec<_> = (0..MAX_LONG_POLLS_PER_IDENTITY)
            .map(|_| long_polls.start_waiting(&identity, later).unwrap())
            .collect();

        let rejected = long_polls.start_waiting(&identity, later);

        assert!(rejected.is_err());
        assert!(replacements.iter().all(|poll| !poll.is_ended()));
    }

    #[test]
    fn identities_have_separate_limits() {
        let long_polls = LongPolls::new(TestMetrics::new().inbox);
        let identity = identity();
        let now = Instant::now();
        let polls = start_all_places(&long_polls, &identity, now);

        let other = long_polls.start_waiting(&self::identity(), now);

        assert!(other.is_ok());
        assert!(polls.iter().all(|poll| !poll.is_ended()));
    }

    #[test]
    fn a_returned_poll_frees_its_place() {
        let long_polls = LongPolls::new(TestMetrics::new().inbox);
        let identity = identity();
        let now = Instant::now();
        let mut polls = start_all_places(&long_polls, &identity, now);

        drop(polls.pop());
        let newest = long_polls.start_waiting(&identity, now);

        assert!(newest.is_ok());
        assert!(polls.iter().all(|poll| !poll.is_ended()));
    }

    #[test]
    fn the_metrics_count_the_polls_that_are_waiting() {
        let metrics = TestMetrics::new();
        let long_polls = LongPolls::new(metrics.inbox.clone());
        let identity = identity();
        let start = Instant::now();
        let mut polls = start_all_places(&long_polls, &identity, start);
        assert_eq!(waiting_polls(&metrics), MAX_LONG_POLLS_PER_IDENTITY);

        let newest = long_polls
            .start_waiting(&identity, start + MIN_WAIT_BEFORE_ENDING)
            .unwrap();
        assert_eq!(waiting_polls(&metrics), MAX_LONG_POLLS_PER_IDENTITY);
        // The ended poll was uncounted when it ended, not again when it returns.
        drop(polls.remove(0));
        assert_eq!(waiting_polls(&metrics), MAX_LONG_POLLS_PER_IDENTITY);

        drop(newest);
        drop(polls);
        assert_eq!(waiting_polls(&metrics), 0);
    }

    fn waiting_polls(metrics: &TestMetrics) -> usize {
        metrics.sample("inbox_long_polls_waiting") as usize
    }

    #[test]
    fn an_identity_without_waiting_polls_is_forgotten() {
        let long_polls = LongPolls::new(TestMetrics::new().inbox);
        let poll = long_polls
            .start_waiting(&identity(), Instant::now())
            .unwrap();

        drop(poll);

        assert!(long_polls.lock().is_empty());
    }
}
