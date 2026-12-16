//! The homeserver-wide cap on pending pings.
//!
//! The cap is a backstop that keeps the disk from filling up, not a contract
//! with clients. Checking it exactly would make every new ping lock one shared
//! counter, which serializes all senders. The check therefore uses an
//! estimate: an exact count, refreshed in the background, plus the pings this
//! instance created since. Concurrent sends and other instances can overshoot
//! the cap slightly before the next count.
//!
//! The count reads every pending ping, so it gets slower as the table grows.
//! Two rules keep a slow count from hurting the homeserver:
//!
//! - **Start-up doesn't wait for it.** Until the first count succeeds, the
//!   estimate holds only the pings this instance created, so a homeserver
//!   that restarts near its cap can overshoot it until then.
//! - **A slow count is followed by a long pause**; see
//!   [`PAUSE_PER_COUNT_TIME`].

use std::{
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

use sqlx::PgPool;
use tokio_util::sync::CancellationToken;

/// The shortest pause between two counts. Expired and deleted pings stop
/// counting at the next count.
const MIN_PAUSE_BETWEEN_COUNTS: Duration = Duration::from_secs(10);

/// How many times as long as a count took the pause after it lasts, where
/// that is longer than [`MIN_PAUSE_BETWEEN_COUNTS`]. Counting then takes at
/// most about 5% of one database connection, however large the table grows.
const PAUSE_PER_COUNT_TIME: u32 = 20;

/// An estimate of the homeserver's unexpired pending pings, and the cap it
/// is checked against. Cloning is cheap; clones share the estimate.
#[derive(Clone)]
pub(crate) struct PendingPingTotal {
    inner: Arc<Inner>,
}

struct Inner {
    limit: u64,
    estimate: AtomicU64,
    /// Whether a count has succeeded yet. Tests wait for it, so that the
    /// first count can't race the pings they send.
    has_counted: AtomicBool,
}

impl PendingPingTotal {
    /// Starts counting the pending pings in the background, again and again
    /// until `shutdown` is cancelled. It doesn't wait for the first count: the
    /// estimate starts at zero.
    pub(crate) fn start(db: &PgPool, limit: u64, shutdown: CancellationToken) -> Self {
        let total = Self::new(limit);
        tokio::spawn(total.clone().keep_counting(db.clone(), shutdown));
        total
    }

    fn new(limit: u64) -> Self {
        Self {
            inner: Arc::new(Inner {
                limit,
                estimate: AtomicU64::new(0),
                has_counted: AtomicBool::new(false),
            }),
        }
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

    /// Counts one committed new ping until the next count includes it.
    pub(crate) fn record_new_ping(&self) {
        self.inner.estimate.fetch_add(1, Ordering::Relaxed);
    }

    /// Whether a count has succeeded since the start.
    #[cfg(test)]
    pub(crate) fn has_counted(&self) -> bool {
        self.inner.has_counted.load(Ordering::Relaxed)
    }

    /// Replaces the estimate with an exact count of the unexpired pending
    /// pings.
    ///
    /// # Errors
    /// Fails if the count fails. The previous estimate stays in place.
    async fn count(&self, db: &PgPool) -> Result<(), sqlx::Error> {
        let pending_pings: i64 =
            sqlx::query_scalar("SELECT count(*) FROM inbox_pings WHERE expires_at > now()")
                .fetch_one(db)
                .await?;
        let pending_pings = u64::try_from(pending_pings).expect("a row count is never negative");
        self.inner.estimate.store(pending_pings, Ordering::Relaxed);
        self.inner.has_counted.store(true, Ordering::Relaxed);
        Ok(())
    }

    /// Counts, pauses, and counts again. A failed count is logged and
    /// followed by the same pause as a successful one that took as long.
    async fn keep_counting(self, db: PgPool, shutdown: CancellationToken) {
        loop {
            let started = Instant::now();
            if let Err(error) = self.count(&db).await {
                tracing::warn!(%error, "couldn't count the pending pings");
            }
            tokio::select! {
                () = shutdown.cancelled() => return,
                () = tokio::time::sleep(pause_after_count(started.elapsed())) => {}
            }
        }
    }
}

/// How long to pause after a count that took `count_time`.
fn pause_after_count(count_time: Duration) -> Duration {
    MIN_PAUSE_BETWEEN_COUNTS.max(count_time * PAUSE_PER_COUNT_TIME)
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

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn counts_only_unexpired_rows() {
        let (_context, db) = crate::client_server::inbox::test_database().await;
        insert_ping(&db, "unexpired", 60).await;
        insert_ping(&db, "expired", -60).await;
        let total = PendingPingTotal::new(2);

        total.count(&db).await.unwrap();

        assert!(!total.is_at_limit());
        total.record_new_ping();
        assert!(total.is_at_limit());
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn a_count_replaces_the_recorded_new_pings_with_the_exact_count() {
        let (_context, db) = crate::client_server::inbox::test_database().await;
        let total = PendingPingTotal::new(1);
        total.record_new_ping();
        assert!(total.is_at_limit());

        total.count(&db).await.unwrap();

        assert!(!total.is_at_limit());
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn the_first_count_follows_in_the_background_after_the_start() {
        let (_context, db) = crate::client_server::inbox::test_database().await;
        insert_ping(&db, "pending", 60).await;

        let total = PendingPingTotal::start(&db, 1, CancellationToken::new());

        assert_eq!(total.estimate(), 0, "nothing is counted yet");
        tokio::time::timeout(Duration::from_secs(5), async {
            while !total.has_counted() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the background count finishes");
        assert!(total.is_at_limit());
    }

    #[tokio::test]
    async fn a_failed_count_keeps_the_estimate() {
        let db = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://localhost:1/unreachable")
            .unwrap();
        db.close().await;
        let total = PendingPingTotal::new(2);
        total.record_new_ping();

        assert!(total.count(&db).await.is_err());

        assert_eq!(total.estimate(), 1);
        assert!(!total.has_counted());
    }

    #[test]
    fn the_pause_after_a_count_grows_with_how_long_the_count_took() {
        let fast = pause_after_count(Duration::from_millis(5));
        let slow = pause_after_count(Duration::from_secs(3));

        assert_eq!(fast, Duration::from_secs(10));
        assert_eq!(slow, Duration::from_secs(60));
    }
}
