//! Wake-up hints for waiting fetches, through PostgreSQL `LISTEN/NOTIFY`.
//!
//! Sending a ping notifies the [`PING_CHANNEL`] with the recipient's identity
//! in the same transaction, so the notification arrives only after commit.
//! Notifications are hints, never the source of ping contents: a woken fetch
//! reads the database. A notification carries no payload and no path.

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
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

use crate::client_server::inbox::metrics::{InboxMetrics, ListenerError};

pub(crate) const PING_CHANNEL: &str = "inbox_pings";

/// How long to wait before retrying after the listener fails to reconnect.
const RECONNECT_DELAY: Duration = Duration::from_secs(1);

/// Routes notifications from one dedicated listener connection to the fetches
/// waiting for each recipient. Cloning is cheap.
#[derive(Clone, Default)]
pub(crate) struct PingNotifier {
    subscribers: Arc<Mutex<Subscribers>>,
}

#[derive(Default)]
struct Subscribers {
    next_id: u64,
    by_recipient: HashMap<String, HashMap<u64, Arc<Notify>>>,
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
        let mut listener = PgListener::connect_with(&listener_pool).await?;
        listener.listen(PING_CHANNEL).await?;

        let notifier = Self::default();
        tokio::spawn(
            notifier
                .clone()
                .route_notifications(listener, metrics, shutdown),
        );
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

    async fn route_notifications(
        self,
        mut listener: PgListener,
        metrics: InboxMetrics,
        shutdown: CancellationToken,
    ) {
        loop {
            let received = tokio::select! {
                () = shutdown.cancelled() => return,
                received = listener.try_recv() => received,
            };
            match received {
                Ok(Some(notification)) => self.wake_recipient(notification.payload()),
                Ok(None) => {
                    // The connection dropped; the next try_recv reconnects.
                    // Notifications sent meanwhile are lost, so every waiting
                    // fetch rechecks the database.
                    tracing::warn!("ping listener connection lost, reconnecting");
                    metrics.record_ping_listener_error(ListenerError::ConnectionLost);
                    self.wake_all();
                }
                Err(error) => {
                    tracing::warn!(%error, "ping listener failed to reconnect");
                    metrics.record_ping_listener_error(ListenerError::ReconnectFailed);
                    tokio::select! {
                        () = shutdown.cancelled() => return,
                        () = tokio::time::sleep(RECONNECT_DELAY) => {}
                    }
                }
            }
        }
    }

    fn wake_recipient(&self, recipient: &str) {
        let subscribers = self.lock_subscribers();
        let Some(recipient_subscriptions) = subscribers.by_recipient.get(recipient) else {
            return;
        };
        for notify in recipient_subscriptions.values() {
            notify.notify_one();
        }
    }

    fn wake_all(&self) {
        let subscribers = self.lock_subscribers();
        for notify in subscribers.by_recipient.values().flat_map(HashMap::values) {
            notify.notify_one();
        }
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
        if let Some(recipient_subscriptions) = subscribers.by_recipient.get_mut(&self.recipient) {
            recipient_subscriptions.remove(&self.id);
            if recipient_subscriptions.is_empty() {
                subscribers.by_recipient.remove(&self.recipient);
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

    #[test]
    fn dropping_a_subscription_unregisters_it() {
        let notifier = PingNotifier::default();
        let recipient = random_identity();
        let first = notifier.subscribe(&recipient);
        let second = notifier.subscribe(&recipient);
        assert_eq!(notifier.subscription_count(), 2);

        drop(first);
        drop(second);

        assert_eq!(notifier.subscription_count(), 0);
        assert!(notifier.lock_subscribers().by_recipient.is_empty());
    }
}
