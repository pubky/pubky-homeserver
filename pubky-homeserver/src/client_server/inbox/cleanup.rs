//! Periodic deletion of expired pings.
//!
//! Fetches already hide expired pings, but the limits count them until they
//! are deleted, so cleanup frees their capacity as well as their storage.
//! Every statement deletes a bounded batch, expiry is judged in database
//! time, and runs are idempotent.

use std::time::Duration;

use sqlx::PgPool;
use tokio::time::MissedTickBehavior;
use tokio_util::sync::CancellationToken;

use super::metrics::InboxMetrics;

/// How long an expired ping can keep counting against the limits before a
/// run deletes it. Fetches hide expired pings at once, so only senders wait
/// for this, and only where a limit is reached.
const CLEANUP_INTERVAL: Duration = Duration::from_secs(30);

/// Maximum rows deleted per statement, so no single statement holds locks long.
const BATCH_SIZE: u32 = 1000;

/// Deletes up to `$1` expired pings, the longest expired first.
///
/// The subquery picks and locks the pings to delete. It's written as an
/// array, so PostgreSQL runs it once per statement, before it looks for the
/// rows to delete. Written as `row_id IN (SELECT ...)`, PostgreSQL may join
/// the table with the subquery and run the subquery once for every row it
/// considers. It did where its statistics were out of date: with a plan it
/// kept from when nothing was expired, and for a table it took for almost
/// empty. A statement then ran for seconds to minutes, and sends to the
/// inboxes of the pings it had locked waited for it.
///
/// A send can replace an expired ping at the same time. A ping whose row a
/// send has locked is skipped, so neither waits for the other. One that a
/// send replaced since the statement began is checked again when it's
/// locked, and is no longer expired.
const DELETE_EXPIRED_PINGS: &str = "DELETE FROM inbox_pings
     WHERE row_id = ANY(ARRAY(
         SELECT row_id FROM inbox_pings
         WHERE expires_at <= now()
         ORDER BY expires_at
         LIMIT $1
         FOR UPDATE SKIP LOCKED
     ))";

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
    match delete_expired_pings(db).await {
        Ok(deleted) => {
            tracing::debug!(deleted, "inbox ping cleanup finished");
            metrics.record_expired_pings_deleted(deleted);
        }
        Err(error) => {
            tracing::warn!(%error, "inbox ping cleanup failed");
            metrics.record_cleanup_failure();
        }
    }
}

/// Deletes all currently expired pings, in batches of at most [`BATCH_SIZE`]
/// rows per statement. Returns the number of deleted pings.
pub(super) async fn delete_expired_pings(db: &PgPool) -> Result<u64, sqlx::Error> {
    let mut total_deleted = 0;
    loop {
        let deleted = sqlx::query(DELETE_EXPIRED_PINGS)
            .bind(i64::from(BATCH_SIZE))
            .execute(db)
            .await?
            .rows_affected();
        total_deleted += deleted;
        if deleted < u64::from(BATCH_SIZE) {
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

    /// Inserts `count` pings that expired a second ago.
    async fn insert_expired_pings(db: &PgPool, count: u32) {
        sqlx::query(
            "INSERT INTO inbox_pings
                 (sender_pubky, recipient_pubky, path, revision, payload, received_at, expires_at,
                  origin_network_hash, origin_site_hash)
             SELECT 'sender' || number, 'b', '/pub/a/s1', gen_random_uuid(), 'x', now(),
                    now() - interval '1 second',
                    decode(repeat('00', 32), 'hex'), decode(repeat('00', 32), 'hex')
             FROM generate_series(1, $1) AS number",
        )
        .bind(i64::from(count))
        .execute(db)
        .await
        .unwrap();
    }

    async fn count_pings(db: &PgPool) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM inbox_pings")
            .fetch_one(db)
            .await
            .unwrap()
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn a_run_deletes_more_expired_pings_than_one_statement_takes() {
        let (_context, db) = crate::client_server::inbox::test_database().await;
        let more_than_two_batches = 2 * BATCH_SIZE + 500;
        insert_expired_pings(&db, more_than_two_batches).await;

        let deleted = delete_expired_pings(&db).await.unwrap();

        assert_eq!(deleted, u64::from(more_than_two_batches));
        assert_eq!(count_pings(&db).await, 0);
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn a_run_skips_a_ping_that_a_send_is_replacing_without_waiting_for_the_send() {
        let (_context, db) = crate::client_server::inbox::test_database().await;
        insert_expired_pings(&db, 3).await;
        let mut replacing_send = db.begin().await.unwrap();
        sqlx::query(
            "UPDATE inbox_pings SET expires_at = now() + interval '1 hour'
             WHERE sender_pubky = 'sender1'",
        )
        .execute(&mut *replacing_send)
        .await
        .unwrap();

        let run = tokio::time::timeout(Duration::from_secs(2), delete_expired_pings(&db));
        let deleted = run
            .await
            .expect("the run doesn't wait for the send")
            .unwrap();

        assert_eq!(deleted, 2);
        replacing_send.commit().await.unwrap();
        let kept: Vec<String> = sqlx::query_scalar("SELECT sender_pubky FROM inbox_pings")
            .fetch_all(&db)
            .await
            .unwrap();
        assert_eq!(kept, ["sender1"]);
    }

    /// PostgreSQL once ran the subquery that picks the expired pings once for
    /// every row it considered deleting. As an `InitPlan`, it runs once per
    /// statement, whatever plan PostgreSQL chooses for the rest.
    #[tokio::test]
    #[pubky_test_utils::test]
    async fn the_statement_picks_the_expired_pings_once() {
        let (_context, db) = crate::client_server::inbox::test_database().await;
        let mut transaction = db.begin().await.unwrap();

        let plan = crate::client_server::inbox::reused_plan(
            &mut transaction,
            DELETE_EXPIRED_PINGS,
            "bigint",
            "1000",
        )
        .await;

        // The picked pings are an input of the scan that deletes them, not
        // one side of a join with it.
        let relationships_of_the_deletes_inputs: Vec<&str> = plan[0]["Plan"]["Plans"]
            .as_array()
            .unwrap()
            .iter()
            .map(|input| input["Parent Relationship"].as_str().unwrap())
            .collect();
        assert_eq!(
            relationships_of_the_deletes_inputs,
            ["InitPlan", "Outer"],
            "{plan:#}"
        );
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

        assert_eq!(metrics.sample("inbox_cleanup_failures_total"), 1.0);
    }
}
