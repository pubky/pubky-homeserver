//! Service-wide caps on the number of unexpired rows in a table.
//!
//! A service-wide cap is a backstop that keeps the disk from filling up, not a
//! contract with clients. Checking it exactly would make every allocation lock
//! one shared counter, which serializes all writers. The check therefore uses
//! an estimate: an exact count, refreshed every [`REFRESH_INTERVAL`], plus the
//! allocations this instance made since. Concurrent allocations and other
//! instances can overshoot the cap slightly before the next refresh.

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
/// rows stop counting at the next refresh.
const REFRESH_INTERVAL: Duration = Duration::from_secs(10);

/// An approximate cap on one table's unexpired rows. Cloning is cheap; clones
/// share the estimate.
#[derive(Clone)]
pub(crate) struct ApproximateCapacity {
    inner: Arc<Inner>,
}

struct Inner {
    /// Counts the table's unexpired rows, for example
    /// `SELECT count(*) FROM inbox_pings WHERE expires_at > now()`.
    count_statement: &'static str,
    limit: u64,
    estimated_rows: AtomicU64,
}

impl ApproximateCapacity {
    /// Counts the rows once, then keeps refreshing the count in the background
    /// until `shutdown` is cancelled.
    ///
    /// # Errors
    /// Fails if the first count fails.
    pub(crate) async fn start(
        db: &PgPool,
        count_statement: &'static str,
        limit: u64,
        shutdown: CancellationToken,
    ) -> Result<Self, sqlx::Error> {
        let capacity = Self {
            inner: Arc::new(Inner {
                count_statement,
                limit,
                estimated_rows: AtomicU64::new(0),
            }),
        };
        capacity.refresh(db).await?;
        tokio::spawn(capacity.clone().refresh_periodically(db.clone(), shutdown));
        Ok(capacity)
    }

    /// Whether the estimate has reached the limit. Check it before allocating.
    pub(crate) fn is_exhausted(&self) -> bool {
        self.inner.estimated_rows.load(Ordering::Relaxed) >= self.inner.limit
    }

    /// The cap the estimate is checked against.
    pub(crate) fn limit(&self) -> u64 {
        self.inner.limit
    }

    /// The current estimate of the table's unexpired rows.
    pub(crate) fn estimated_rows(&self) -> u64 {
        self.inner.estimated_rows.load(Ordering::Relaxed)
    }

    /// Counts one committed allocation until the next refresh counts it exactly.
    pub(crate) fn record_allocation(&self) {
        self.inner.estimated_rows.fetch_add(1, Ordering::Relaxed);
    }

    /// Replaces the estimate with an exact count of the unexpired rows.
    ///
    /// # Errors
    /// Fails if the count fails. The previous estimate stays in place.
    pub(crate) async fn refresh(&self, db: &PgPool) -> Result<(), sqlx::Error> {
        let row_count: i64 = sqlx::query_scalar(self.inner.count_statement)
            .fetch_one(db)
            .await?;
        let row_count = u64::try_from(row_count).expect("a row count is never negative");
        self.inner
            .estimated_rows
            .store(row_count, Ordering::Relaxed);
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
                tracing::warn!(%error, statement = self.inner.count_statement, "capacity refresh failed");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const COUNT_UNEXPIRED_PINGS: &str = "SELECT count(*) FROM inbox_pings WHERE expires_at > now()";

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

    async fn start(db: &PgPool, limit: u64) -> ApproximateCapacity {
        ApproximateCapacity::start(db, COUNT_UNEXPIRED_PINGS, limit, CancellationToken::new())
            .await
            .unwrap()
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn counts_only_unexpired_rows() {
        let (_context, db) = crate::client_server::inbox::test_database().await;
        insert_ping(&db, "unexpired", 60).await;
        insert_ping(&db, "expired", -60).await;

        let capacity = start(&db, 2).await;

        assert!(!capacity.is_exhausted());
        capacity.record_allocation();
        assert!(capacity.is_exhausted());
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn refresh_replaces_recorded_allocations_with_the_exact_count() {
        let (_context, db) = crate::client_server::inbox::test_database().await;
        let capacity = start(&db, 1).await;
        capacity.record_allocation();
        assert!(capacity.is_exhausted());

        capacity.refresh(&db).await.unwrap();

        assert!(!capacity.is_exhausted());
    }
}
