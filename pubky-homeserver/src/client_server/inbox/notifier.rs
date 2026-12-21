//! Wake-up hints for waiting fetches, through PostgreSQL `LISTEN/NOTIFY`.
//!
//! Sending a ping notifies the [`PING_CHANNEL`] with the recipient's identity
//! in the same transaction, so the notification arrives only after commit.
//! Notifications are hints, never the source of ping contents: a woken fetch
//! reads the database. A notification carries no payload and no path.
//!
//! Notifications sent while the listener connection is down are lost. So
//! whenever the listener is connected again, it wakes every waiting fetch;
//! see [`PingNotifier::wake_all_gradually`].
//!
//! Pings wake a recipient's waiting fetches at most once per
//! [`WAKE_COALESCE_INTERVAL`]. A ping or replacement inside that window is
//! remembered, and the fetches are woken once more when the window ends. The
//! window outlives the subscriptions of the fetches it woke, so a receive loop
//! that fetches again within it still coalesces replacements. Senders can
//! replace their pending pings several times a second; coalescing the hints
//! bounds how often that makes the recipient's receive loops fetch.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration,
};

use pubky_common::crypto::PublicKey;
use sqlx::{
    postgres::{PgListener, PgPoolOptions},
    PgPool,
};
use tokio::{
    sync::Notify,
    task::JoinHandle,
    time::{sleep_until, Instant},
};
use tokio_util::sync::CancellationToken;

use crate::client_server::inbox::metrics::{InboxMetrics, ListenerError};

pub(crate) const PING_CHANNEL: &str = "inbox_pings";

/// How long a recipient's waiting fetches stay quiet after a wake-up.
const WAKE_COALESCE_INTERVAL: Duration = Duration::from_secs(1);

/// How long to wait before each attempt to connect the listener again.
const RECONNECT_DELAY: Duration = Duration::from_secs(1);

/// How many waiting fetches a wake-up of all of them wakes at once.
const WAKE_ALL_BATCH: usize = 10;

/// How long a wake-up of all waiting fetches pauses between two batches.
/// With [`WAKE_ALL_BATCH`], it wakes 200 fetches per second.
const WAKE_ALL_BATCH_PAUSE: Duration = Duration::from_millis(50);

/// Routes notifications from one dedicated listener connection to the fetches
/// waiting for each recipient. Cloning is cheap.
#[derive(Clone, Default)]
pub(crate) struct PingNotifier {
    subscribers: Arc<Mutex<Subscribers>>,
}

#[derive(Default)]
struct Subscribers {
    next_id: u64,
    /// The generation handed to the next wake window or trailing wake-up. It
    /// never resets, so a timer from an older window can't match a newer one.
    next_wake_generation: u64,
    /// The live subscriptions of each recipient. An entry is removed with the
    /// recipient's last subscription.
    by_recipient: HashMap<String, HashMap<u64, Arc<Notify>>>,
    /// The wake-up windows of each recipient. A window outlives the
    /// subscriptions that waited when it started, so replacements between two
    /// fetches of one receive loop stay coalesced. It is forgotten when it
    /// expires.
    wake_windows: HashMap<String, WakeWindow>,
}

/// The time in which pings to one recipient are combined into one wake-up.
struct WakeWindow {
    /// When this recipient's waiting fetches were last woken.
    last_wake: Instant,
    /// The generation of the trailing wake-up that is scheduled, if any.
    scheduled_trailing_wake: Option<u64>,
    /// Identifies this window to its expiry timer, so a timer from an older
    /// window can't forget a newer one.
    generation: u64,
}

/// The timer that a ping leaves behind when it wakes a recipient's fetches.
enum WakeTimer {
    /// Ends the current wake window after its deadline.
    Expire { deadline: Instant, generation: u64 },
    /// Wakes the recipient's fetches when the current window ends.
    Trailing { deadline: Instant, generation: u64 },
}

/// A registration to be woken when the recipient may have a new ping.
/// Dropping it, for example when the client disconnects, unregisters it.
pub(crate) struct PingSubscription {
    id: u64,
    recipient: String,
    notify: Arc<Notify>,
    subscribers: Arc<Mutex<Subscribers>>,
}

impl PingNotifier {
    /// Opens a dedicated listener connection to the same database as `db` and
    /// starts routing notifications until `shutdown` is cancelled. Failures of
    /// the connection are counted in `metrics`.
    ///
    /// # Errors
    /// Fails if the listener connection can't be opened.
    pub(crate) async fn start(
        db: &PgPool,
        metrics: InboxMetrics,
        shutdown: CancellationToken,
    ) -> Result<Self, sqlx::Error> {
        // The listener holds its connection for its whole lifetime, so give it
        // a pool of its own instead of taking a slot from the request pool.
        let listener_pool = PgPoolOptions::new()
            .max_connections(1)
            .connect_with((*db.connect_options()).clone())
            .await?;
        let listener = listen_for_pings(&listener_pool).await?;

        let notifier = Self::default();
        tokio::spawn(notifier.clone().route_notifications(
            listener_pool,
            listener,
            metrics,
            shutdown,
        ));
        Ok(notifier)
    }

    /// Registers interest in `recipient`'s pings. Subscribe before checking
    /// the database, so a ping committed between the check and the wait still
    /// wakes the subscription.
    pub(crate) fn subscribe(&self, recipient: &PublicKey) -> PingSubscription {
        let notify = Arc::new(Notify::new());
        let mut subscribers = self.lock_subscribers();
        let id = subscribers.next_id;
        subscribers.next_id += 1;
        subscribers
            .by_recipient
            .entry(recipient.z32())
            .or_default()
            .insert(id, Arc::clone(&notify));

        PingSubscription {
            id,
            recipient: recipient.z32(),
            notify,
            subscribers: Arc::clone(&self.subscribers),
        }
    }

    /// The number of active subscriptions.
    #[cfg(test)]
    pub(crate) fn subscription_count(&self) -> usize {
        self.lock_subscribers()
            .by_recipient
            .values()
            .map(HashMap::len)
            .sum()
    }

    /// Wakes the fetches of each notification's recipient, and all waiting
    /// fetches whenever the listener is connected again after a failure,
    /// until `shutdown` is cancelled.
    async fn route_notifications(
        self,
        listener_pool: PgPool,
        mut listener: PgListener,
        metrics: InboxMetrics,
        shutdown: CancellationToken,
    ) {
        // The latest wake-up of all waiting fetches, which may still run.
        let mut waking_all: Option<JoinHandle<()>> = None;
        loop {
            let received = tokio::select! {
                () = shutdown.cancelled() => return,
                received = listener.try_recv() => received,
            };
            match received {
                Ok(Some(notification)) => {
                    self.wake_recipient(notification.payload());
                    continue;
                }
                Ok(None) => {
                    // The connection dropped, and the listener listens again
                    // on a new one; see `listen_for_pings`.
                    tracing::warn!("ping listener connection lost, reconnected");
                    metrics.record_ping_listener_error(ListenerError::ConnectionLost);
                }
                Err(error) => {
                    tracing::warn!(%error, "ping listener failed, reconnecting");
                    metrics.record_ping_listener_error(ListenerError::ReconnectFailed);
                    // Frees the pool's one connection for the new listener.
                    drop(listener);
                    let reconnected = reconnect(&listener_pool, &metrics, &shutdown).await;
                    let Some(reconnected) = reconnected else {
                        return;
                    };
                    listener = reconnected;
                }
            }
            // Wakes also the fetches an earlier wake-up hasn't reached yet.
            if let Some(earlier) = waking_all.replace(self.wake_all_gradually()) {
                earlier.abort();
            }
        }
    }

    fn wake_recipient(&self, recipient: &str) {
        let timer = {
            let mut subscribers = self.lock_subscribers();
            // Read the clock under the lock, so waiting for the lock can't
            // let the next wake-up come sooner than the interval after this one.
            let now = Instant::now();
            let Subscribers {
                next_wake_generation,
                by_recipient,
                wake_windows,
                ..
            } = &mut *subscribers;
            // A ping with nobody waiting wakes nothing, so it starts no window.
            let Some(subscriptions) = by_recipient.get_mut(recipient) else {
                return;
            };

            let deadline = wake_windows
                .get(recipient)
                .map(|window| window.last_wake + WAKE_COALESCE_INTERVAL);
            let wait_until = match deadline {
                Some(deadline) if now < deadline => Some(deadline),
                _ => None,
            };
            match wait_until {
                None => {
                    let generation = next_generation(next_wake_generation);
                    wake_windows.insert(
                        recipient.to_owned(),
                        WakeWindow {
                            last_wake: now,
                            scheduled_trailing_wake: None,
                            generation,
                        },
                    );
                    wake_subscriptions(subscriptions);
                    Some(WakeTimer::Expire {
                        deadline: now + WAKE_COALESCE_INTERVAL,
                        generation,
                    })
                }
                Some(deadline) => {
                    let Some(window) = wake_windows.get_mut(recipient) else {
                        return;
                    };
                    if window.scheduled_trailing_wake.is_some() {
                        None
                    } else {
                        let generation = next_generation(next_wake_generation);
                        window.scheduled_trailing_wake = Some(generation);
                        Some(WakeTimer::Trailing {
                            deadline,
                            generation,
                        })
                    }
                }
            }
        };
        match timer {
            Some(WakeTimer::Expire {
                deadline,
                generation,
            }) => spawn_expiry(
                &self.subscribers,
                recipient.to_owned(),
                deadline,
                generation,
            ),
            Some(WakeTimer::Trailing {
                deadline,
                generation,
            }) => {
                let subscribers = Arc::clone(&self.subscribers);
                let recipient = recipient.to_owned();
                tokio::spawn(async move {
                    sleep_until(deadline).await;
                    wake_trailing(&subscribers, &recipient, generation);
                });
            }
            None => {}
        }
    }

    /// Wakes every fetch that is waiting now, so that it finds the pings
    /// whose notifications were lost while the listener was down. Returns the
    /// task that does it.
    ///
    /// It wakes [`WAKE_ALL_BATCH`] fetches every [`WAKE_ALL_BATCH_PAUSE`], not
    /// all at once: each woken fetch queries the database, and all of them
    /// together would be more than the fetches' query slots serve in time. A
    /// fetch it hasn't reached yet finds the pings when its wait ends, at the
    /// latest.
    fn wake_all_gradually(&self) -> JoinHandle<()> {
        let waiting: Vec<Arc<Notify>> = self
            .lock_subscribers()
            .by_recipient
            .values()
            .flat_map(HashMap::values)
            .cloned()
            .collect();
        tokio::spawn(async move {
            for batch in waiting.chunks(WAKE_ALL_BATCH) {
                for notify in batch {
                    notify.notify_one();
                }
                tokio::time::sleep(WAKE_ALL_BATCH_PAUSE).await;
            }
        })
    }

    fn lock_subscribers(&self) -> std::sync::MutexGuard<'_, Subscribers> {
        lock(&self.subscribers)
    }
}

impl PingSubscription {
    /// Resolves after the next wake-up. A wake-up that arrived while nobody
    /// was waiting is kept, so it isn't lost between two checks.
    pub(crate) async fn notified(&self) {
        self.notify.notified().await;
    }
}

impl Drop for PingSubscription {
    fn drop(&mut self) {
        let mut subscribers = lock(&self.subscribers);
        if let Some(subscriptions) = subscribers.by_recipient.get_mut(&self.recipient) {
            subscriptions.remove(&self.id);
            if subscriptions.is_empty() {
                subscribers.by_recipient.remove(&self.recipient);
            }
        }
    }
}

/// Wakes the recipient's fetches now that the window ends, if this is still the
/// scheduled trailing wake-up. A timer replaced by an immediate wake-up or a
/// newer timer exits.
fn wake_trailing(subscribers: &Arc<Mutex<Subscribers>>, recipient: &str, generation: u64) {
    let expiry = {
        let mut state = lock(subscribers);
        let Subscribers {
            next_wake_generation,
            by_recipient,
            wake_windows,
            ..
        } = &mut *state;
        let Some(window) = wake_windows.get_mut(recipient) else {
            return;
        };
        if window.scheduled_trailing_wake != Some(generation) {
            return;
        }
        window.scheduled_trailing_wake = None;
        let Some(subscriptions) = by_recipient.get(recipient) else {
            // No waiting fetch was woken, so this window counts as none.
            wake_windows.remove(recipient);
            return;
        };
        let now = Instant::now();
        let expiry_generation = next_generation(next_wake_generation);
        window.last_wake = now;
        window.generation = expiry_generation;
        wake_subscriptions(subscriptions);
        (now + WAKE_COALESCE_INTERVAL, expiry_generation)
    };
    let (deadline, generation) = expiry;
    spawn_expiry(subscribers, recipient.to_owned(), deadline, generation);
}

/// Forgets the recipient's wake window when its timer fires, unless a newer
/// wake-up replaced the window or a trailing wake-up is still due.
fn expire_wake(subscribers: &Arc<Mutex<Subscribers>>, recipient: &str, generation: u64) {
    let mut subscribers = lock(subscribers);
    let window_is_current = subscribers
        .wake_windows
        .get(recipient)
        .is_some_and(|window| {
            window.generation == generation && window.scheduled_trailing_wake.is_none()
        });
    if window_is_current {
        subscribers.wake_windows.remove(recipient);
    }
}

fn spawn_expiry(
    subscribers: &Arc<Mutex<Subscribers>>,
    recipient: String,
    deadline: Instant,
    generation: u64,
) {
    let subscribers = Arc::clone(subscribers);
    tokio::spawn(async move {
        sleep_until(deadline).await;
        expire_wake(&subscribers, &recipient, generation);
    });
}

fn next_generation(counter: &mut u64) -> u64 {
    *counter = counter.wrapping_add(1);
    *counter
}

fn wake_subscriptions(subscriptions: &HashMap<u64, Arc<Notify>>) {
    for notify in subscriptions.values() {
        notify.notify_one();
    }
}

/// Opens a listener connection from `listener_pool` that listens on the
/// [`PING_CHANNEL`].
async fn listen_for_pings(listener_pool: &PgPool) -> Result<PgListener, sqlx::Error> {
    let mut listener = PgListener::connect_with(listener_pool).await?;
    // A listener that loses its connection reports that only once it listens
    // again. Waking the waiting fetches at that report relies on it: a ping
    // sent after they checked the database then notifies them.
    listener.eager_reconnect(true);
    listener.listen(PING_CHANNEL).await?;
    Ok(listener)
}

/// Opens a new listener connection, trying every [`RECONNECT_DELAY`] until it
/// works. Failed attempts are counted in `metrics`. Returns `None` if
/// `shutdown` is cancelled first.
async fn reconnect(
    listener_pool: &PgPool,
    metrics: &InboxMetrics,
    shutdown: &CancellationToken,
) -> Option<PgListener> {
    loop {
        let attempt = async {
            tokio::time::sleep(RECONNECT_DELAY).await;
            listen_for_pings(listener_pool).await
        };
        let attempt = tokio::select! {
            () = shutdown.cancelled() => return None,
            attempt = attempt => attempt,
        };
        match attempt {
            Ok(listener) => return Some(listener),
            Err(error) => {
                tracing::warn!(%error, "ping listener failed to reconnect");
                metrics.record_ping_listener_error(ListenerError::ReconnectFailed);
            }
        }
    }
}

/// Recovers the map if a thread panicked while holding the lock. Every
/// critical section leaves the map consistent, so the data is still valid.
fn lock(subscribers: &Mutex<Subscribers>) -> std::sync::MutexGuard<'_, Subscribers> {
    subscribers
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use futures_util::FutureExt;
    use pubky_common::crypto::Keypair;

    use super::*;

    fn random_identity() -> PublicKey {
        Keypair::random().public_key()
    }

    #[tokio::test]
    async fn wake_up_before_waiting_is_not_lost() {
        let notifier = PingNotifier::default();
        let recipient = random_identity();
        let subscription = notifier.subscribe(&recipient);

        notifier.wake_recipient(&recipient.z32());

        tokio::time::timeout(Duration::from_secs(1), subscription.notified())
            .await
            .expect("the stored wake-up resolves immediately");
    }

    #[tokio::test]
    async fn wake_up_reaches_only_the_recipients_subscriptions() {
        let notifier = PingNotifier::default();
        let recipient = random_identity();
        let other = notifier.subscribe(&random_identity());
        let _subscription = notifier.subscribe(&recipient);

        notifier.wake_recipient(&recipient.z32());

        let other_woke = tokio::time::timeout(Duration::from_millis(50), other.notified()).await;
        assert!(other_woke.is_err());
    }

    /// Whether the subscription was woken since this was last asked.
    fn was_woken(subscription: &PingSubscription) -> bool {
        subscription.notified().now_or_never().is_some()
    }

    /// Lets spawned timers register, then waits past the coalescing interval
    /// so the timers at its end run. Sleeping with paused time advances it only
    /// after the runtime has polled the spawned timers.
    async fn end_coalescing_interval() {
        tokio::time::sleep(WAKE_COALESCE_INTERVAL + Duration::from_millis(1)).await;
    }

    #[tokio::test(start_paused = true)]
    async fn wakes_inside_the_interval_are_coalesced_into_one_trailing_wake() {
        let notifier = PingNotifier::default();
        let recipient = random_identity();
        let subscription = notifier.subscribe(&recipient);

        notifier.wake_recipient(&recipient.z32());
        assert!(was_woken(&subscription), "the first ping wakes at once");

        notifier.wake_recipient(&recipient.z32());
        notifier.wake_recipient(&recipient.z32());
        assert!(
            !was_woken(&subscription),
            "replacement pings wait in the interval"
        );

        end_coalescing_interval().await;
        assert!(was_woken(&subscription), "the interval ends with one wake");
        assert!(
            !was_woken(&subscription),
            "several pings cause only one trailing wake"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_replacement_between_two_fetches_of_one_loop_is_still_coalesced() {
        let notifier = PingNotifier::default();
        let recipient = random_identity();

        let first_fetch = notifier.subscribe(&recipient);
        notifier.wake_recipient(&recipient.z32());
        assert!(was_woken(&first_fetch), "the first ping wakes at once");
        drop(first_fetch);

        let second_fetch = notifier.subscribe(&recipient);
        notifier.wake_recipient(&recipient.z32());
        assert!(
            !was_woken(&second_fetch),
            "the replacement falls inside the first fetch's interval"
        );

        end_coalescing_interval().await;
        assert!(
            was_woken(&second_fetch),
            "the interval ends with one wake of the second fetch"
        );
        assert!(!was_woken(&second_fetch));
    }

    #[tokio::test(start_paused = true)]
    async fn a_trailing_wake_reaches_a_fetch_that_replaced_the_original_one() {
        let notifier = PingNotifier::default();
        let recipient = random_identity();
        let first_fetch = notifier.subscribe(&recipient);

        notifier.wake_recipient(&recipient.z32());
        assert!(was_woken(&first_fetch));
        notifier.wake_recipient(&recipient.z32());
        drop(first_fetch);

        let second_fetch = notifier.subscribe(&recipient);
        assert!(!was_woken(&second_fetch));

        end_coalescing_interval().await;
        assert!(was_woken(&second_fetch));
        assert!(!was_woken(&second_fetch));
    }

    #[tokio::test(start_paused = true)]
    async fn an_expired_window_is_forgotten_and_does_not_block_a_new_wake() {
        let notifier = PingNotifier::default();
        let recipient = random_identity();
        let subscription = notifier.subscribe(&recipient);

        notifier.wake_recipient(&recipient.z32());
        assert!(was_woken(&subscription));
        drop(subscription);

        end_coalescing_interval().await;
        assert!(notifier.lock_subscribers().wake_windows.is_empty());

        let next_fetch = notifier.subscribe(&recipient);
        notifier.wake_recipient(&recipient.z32());
        assert!(
            was_woken(&next_fetch),
            "a ping after the window wakes at once"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_trailing_wake_without_waiting_fetches_forgets_its_window() {
        let notifier = PingNotifier::default();
        let recipient = random_identity();
        let subscription = notifier.subscribe(&recipient);

        notifier.wake_recipient(&recipient.z32());
        assert!(was_woken(&subscription));
        notifier.wake_recipient(&recipient.z32());
        drop(subscription);

        end_coalescing_interval().await;
        assert!(notifier.lock_subscribers().wake_windows.is_empty());

        let next_fetch = notifier.subscribe(&recipient);
        notifier.wake_recipient(&recipient.z32());
        assert!(
            was_woken(&next_fetch),
            "the empty trailing wake consumed no interval"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_trailing_wake_fires_at_the_original_windows_deadline() {
        let notifier = PingNotifier::default();
        let recipient = random_identity();
        let subscription = notifier.subscribe(&recipient);

        notifier.wake_recipient(&recipient.z32());
        assert!(was_woken(&subscription));
        tokio::time::sleep(Duration::from_millis(900)).await;
        notifier.wake_recipient(&recipient.z32());
        assert!(!was_woken(&subscription), "the replacement waits");

        tokio::time::sleep(Duration::from_millis(101)).await;
        assert!(
            was_woken(&subscription),
            "the replacement wakes at the original window's deadline"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn an_old_expiry_timer_does_not_forget_a_new_wake_window() {
        let notifier = PingNotifier::default();
        let recipient = random_identity();
        let subscription = notifier.subscribe(&recipient);

        notifier.wake_recipient(&recipient.z32());
        assert!(was_woken(&subscription));
        let old_generation = notifier.lock_subscribers().wake_windows[&recipient.z32()].generation;
        tokio::time::advance(WAKE_COALESCE_INTERVAL).await;
        notifier.wake_recipient(&recipient.z32());
        assert!(was_woken(&subscription), "the ping after the window wakes");

        expire_wake(&notifier.subscribers, &recipient.z32(), old_generation);
        notifier.wake_recipient(&recipient.z32());
        assert!(
            !was_woken(&subscription),
            "the old timer didn't forget the new window"
        );

        end_coalescing_interval().await;
        assert!(was_woken(&subscription), "the new window ends with a wake");
    }

    #[tokio::test(start_paused = true)]
    async fn a_stale_trailing_wake_does_nothing() {
        let notifier = PingNotifier::default();
        let recipient = random_identity();
        let subscription = notifier.subscribe(&recipient);

        notifier.wake_recipient(&recipient.z32());
        assert!(was_woken(&subscription));
        notifier.wake_recipient(&recipient.z32());
        let stale_generation = notifier.lock_subscribers().wake_windows[&recipient.z32()]
            .scheduled_trailing_wake
            .expect("the replacement scheduled a trailing wake");

        // Let the window expire without running its spawned timer, then start a
        // new window with an immediate wake.
        notifier
            .lock_subscribers()
            .wake_windows
            .get_mut(&recipient.z32())
            .unwrap()
            .last_wake -= WAKE_COALESCE_INTERVAL;
        notifier.wake_recipient(&recipient.z32());
        assert!(was_woken(&subscription));

        wake_trailing(&notifier.subscribers, &recipient.z32(), stale_generation);
        assert!(
            !was_woken(&subscription),
            "the stale timer doesn't wake the new window's fetches"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_later_ping_wakes_again_after_the_interval() {
        let notifier = PingNotifier::default();
        let recipient = random_identity();
        let subscription = notifier.subscribe(&recipient);

        notifier.wake_recipient(&recipient.z32());
        assert!(was_woken(&subscription));

        end_coalescing_interval().await;
        notifier.wake_recipient(&recipient.z32());
        assert!(was_woken(&subscription));
    }

    #[tokio::test(start_paused = true)]
    async fn waking_all_wakes_every_subscription_a_batch_at_a_time() {
        let notifier = PingNotifier::default();
        let subscriptions: Vec<PingSubscription> = (0..WAKE_ALL_BATCH + 1)
            .map(|_| notifier.subscribe(&random_identity()))
            .collect();
        let count_woken = || subscriptions.iter().filter(|s| was_woken(s)).count();

        let waking = notifier.wake_all_gradually();
        tokio::task::yield_now().await;
        assert_eq!(count_woken(), WAKE_ALL_BATCH, "the first batch");

        waking.await.unwrap();
        assert_eq!(count_woken(), 1, "the rest, after the pause");
    }

    #[tokio::test]
    async fn dropping_a_subscription_unregisters_it() {
        let notifier = PingNotifier::default();
        let recipient = random_identity();
        let first = notifier.subscribe(&recipient);
        let second = notifier.subscribe(&recipient);
        assert_eq!(notifier.subscription_count(), 2);
        notifier.wake_recipient(&recipient.z32());

        drop(first);
        drop(second);

        assert_eq!(notifier.subscription_count(), 0);
        assert!(notifier.lock_subscribers().by_recipient.is_empty());
    }
}
