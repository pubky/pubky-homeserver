//! The homeserver-wide cap on pending pings.
//!
//! The cap is a backstop that keeps the disk from filling up, not a contract
//! with clients. Checking it exactly would make every new ping lock one shared
//! counter, which serializes all senders. The check therefore uses an
//! estimate: an exact count, refreshed every [`REFRESH_INTERVAL`], plus the
//! pings this instance created since. Concurrent sends and other instances
//! can overshoot the cap slightly before the next refresh.

use std::{
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::Duration,
};

use sqlx::PgPool;
use tokio::time::MissedTickBehavior;
use tokio_util::sync::CancellationToken;

/// How often the estimate is replaced by an exact count. Expired and deleted
/// pings stop counting at the next refresh.
const REFRESH_INTERVAL: Duration = Duration::from_secs(10);

/// An estimate of the homeserver's unexpired pending pings, and the cap it
/// is checked against. Cloning is cheap; clones share the estimate.
#[derive(Clone)]
pub(crate) struct PendingPingTotal {
    inner: Arc<Inner>,
}

struct Inner {
    limit: u64,
    estimate: AtomicU64,
}

impl PendingPingTotal {
    /// Counts the pending pings once, then keeps refreshing the count in the
    /// background until `shutdown` is cancelled.
    ///
    /// # Errors
    /// Fails if the first count fails.
    pub(crate) async fn start(
        db: &PgPool,
        limit: u64,
        shutdown: CancellationToken,
    ) -> Result<Self, sqlx::Error> {
        let total = Self {
            inner: Arc::new(Inner {
                limit,
                estimate: AtomicU64::new(0),
            }),
        };
        total.refresh(db).await?;
        tokio::spawn(total.clone().refresh_periodically(db.clone(), shutdown));
        Ok(total)
    }

    /// Whether the estimate has reached the limit. Check it before creating
    /// a ping.
    pub(crate) fn is_at_limit(&self) -> bool {
        self.estimate() >= self.inner.limit
    }

    /// The cap the estimate is checked against.
    pub(crate) fn limit(&self) -> u64 {
        self.inner.limit
    }

    /// The current estimate of the unexpired pending pings.
    pub(crate) fn estimate(&self) -> u64 {
        self.inner.estimate.load(Ordering::Relaxed)
    }

    /// Counts one committed new ping until the next refresh counts it
    /// exactly.
    pub(crate) fn record_new_ping(&self) {
        self.inner.estimate.fetch_add(1, Ordering::Relaxed);
    }

    /// Replaces the estimate with an exact count of the unexpired pending
    /// pings.
    ///
    /// # Errors
    /// Fails if the count fails. The previous estimate stays in place.
    pub(crate) async fn refresh(&self, db: &PgPool) -> Result<(), sqlx::Error> {
        let pending_pings: i64 =
            sqlx::query_scalar("SELECT count(*) FROM inbox_pings WHERE expires_at > now()")
                .fetch_one(db)
                .await?;
        let pending_pings = u64::try_from(pending_pings).expect("a row count is never negative");
        self.inner.estimate.store(pending_pings, Ordering::Relaxed);
        Ok(())
    }

    /// A failed refresh is logged and retried at the next interval.
    async fn refresh_periodically(self, db: PgPool, shutdown: CancellationToken) {
        let mut interval = tokio::time::interval(REFRESH_INTERVAL);
        interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
        // The first tick completes immediately, and `start` just counted.
        interval.tick().await;

        loop {
            tokio::select! {
                () = shutdown.cancelled() => return,
                _ = interval.tick() => {}
            }
            if let Err(error) = self.refresh(&db).await {
                tracing::warn!(%error, "couldn't refresh the count of pending pings");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn insert_ping(db: &PgPool, sender: &str, expires_in_seconds: i32) {
        sqlx::query(
            "INSERT INTO inbox_pings (sender_pubky, recipient_pubky, path, revision,
                                      received_at, expires_at,
                                      origin_network_hash, origin_site_hash)
             VALUES ($1, 'recipient', '/pub/test.app/.inbox', gen_random_uuid(),
                     now(), now() + make_interval(secs => $2),
                     decode(repeat('00', 32), 'hex'), decode(repeat('00', 32), 'hex'))",
        )
        .bind(sender)
        .bind(f64::from(expires_in_seconds))
        .execute(db)
        .await
        .unwrap();
    }

    async fn start(db: &PgPool, limit: u64) -> PendingPingTotal {
        PendingPingTotal::start(db, limit, CancellationToken::new())
            .await
            .unwrap()
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn counts_only_unexpired_rows() {
        let (_context, db) = crate::client_server::inbox::test_database().await;
        insert_ping(&db, "unexpired", 60).await;
        insert_ping(&db, "expired", -60).await;

        let total = start(&db, 2).await;

        assert!(!total.is_at_limit());
        total.record_new_ping();
        assert!(total.is_at_limit());
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn refresh_replaces_recorded_allocations_with_the_exact_count() {
        let (_context, db) = crate::client_server::inbox::test_database().await;
        let total = start(&db, 1).await;
        total.record_new_ping();
        assert!(total.is_at_limit());

        total.refresh(&db).await.unwrap();

        assert!(!total.is_at_limit());
    }
}
