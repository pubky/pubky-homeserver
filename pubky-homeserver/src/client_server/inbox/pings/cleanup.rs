//! Periodic deletion of expired pings.
//!
//! Fetches already hide expired pings, so cleanup only reclaims storage. Every
//! statement deletes a bounded batch, expiry is judged in database time, and
//! runs are idempotent.

use std::time::Duration;

use sqlx::PgPool;
use tokio::time::MissedTickBehavior;
use tokio_util::sync::CancellationToken;

use crate::client_server::inbox::metrics::{CleanupJob, InboxMetrics};

/// Fetches hide expired pings and limits don't count them, so cleanup only
/// reclaims storage and doesn't need to run often.
const CLEANUP_INTERVAL: Duration = Duration::from_secs(30);

/// Maximum rows deleted per statement, so no single statement holds locks long.
const BATCH_SIZE: u32 = 1000;

/// Runs cleanup every [`CLEANUP_INTERVAL`] until `shutdown` is cancelled.
/// A failed run is logged and retried at the next interval. `metrics` counts
/// the deleted pings and the failed runs.
pub(crate) async fn run_cleanup_worker(
    db: PgPool,
    metrics: InboxMetrics,
    shutdown: CancellationToken,
) {
    let mut interval = tokio::time::interval(CLEANUP_INTERVAL);
    interval.set_missed_tick_behavior(MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            () = shutdown.cancelled() => return,
            _ = interval.tick() => {}
        }
        clean_up(&db, &metrics).await;
    }
}

/// One cleanup run: deletes the expired pings and records the outcome.
async fn clean_up(db: &PgPool, metrics: &InboxMetrics) {
    match delete_expired_pings(db, BATCH_SIZE).await {
        Ok(deleted) => {
            tracing::debug!(deleted, "inbox ping cleanup finished");
            metrics.record_expired_pings_deleted(deleted);
        }
        Err(error) => {
            tracing::warn!(%error, "inbox ping cleanup failed");
            metrics.record_cleanup_failure(CleanupJob::Pings);
        }
    }
}

/// Deletes all currently expired pings, in batches of at most `batch_size`
/// rows per statement. Returns the number of deleted pings.
pub(crate) async fn delete_expired_pings(db: &PgPool, batch_size: u32) -> Result<u64, sqlx::Error> {
    let mut total_deleted = 0;
    loop {
        // The outer condition repeats the inner one on purpose. A send can
        // replace an expired ping while the statement waits for its row. Then
        // PostgreSQL rechecks only the outer condition, so without it the new
        // ping would be deleted.
        let deleted = sqlx::query(
            "DELETE FROM inbox_pings
             WHERE row_id IN (SELECT row_id FROM inbox_pings WHERE expires_at <= now() LIMIT $1)
               AND expires_at <= now()",
        )
        .bind(i64::from(batch_size))
        .execute(db)
        .await?
        .rows_affected();
        total_deleted += deleted;
        if deleted < u64::from(batch_size) {
            return Ok(total_deleted);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client_server::inbox::metrics::TestMetrics;

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn a_run_deletes_and_counts_only_the_expired_pings() {
        let (_context, db) = crate::client_server::inbox::test_database().await;
        let db = &db;
        sqlx::query(
            "INSERT INTO inbox_pings
                 (sender_pubky, recipient_pubky, path, revision, payload, received_at, expires_at,
                  origin_network_hash, origin_site_hash)
             VALUES
                 ('a', 'b', '/pub/a/s1', gen_random_uuid(), 'x', now(), now() - interval '1 second',
                  decode(repeat('00', 32), 'hex'), decode(repeat('00', 32), 'hex')),
                 ('a', 'b', '/pub/a/s2', gen_random_uuid(), 'x', now(), now() + interval '1 hour',
                  decode(repeat('00', 32), 'hex'), decode(repeat('00', 32), 'hex'))",
        )
        .execute(db)
        .await
        .unwrap();
        let metrics = TestMetrics::new();

        clean_up(db, &metrics.inbox).await;

        let paths: Vec<String> = sqlx::query_scalar("SELECT path FROM inbox_pings")
            .fetch_all(db)
            .await
            .unwrap();
        assert_eq!(paths, ["/pub/a/s2"]);
        assert_eq!(metrics.sample("inbox_pings_expired_total"), 1.0);
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn a_failed_run_is_counted() {
        let (_context, context_db) = crate::client_server::inbox::test_database().await;
        // A pool of its own, so closing it doesn't affect the context.
        let db = sqlx::PgPool::connect_with((*context_db.connect_options()).clone())
            .await
            .unwrap();
        db.close().await;
        let metrics = TestMetrics::new();

        clean_up(&db, &metrics.inbox).await;

        assert_eq!(
            metrics.sample(r#"inbox_cleanup_failures_total{task="pings""#),
            1.0
        );
    }
}
