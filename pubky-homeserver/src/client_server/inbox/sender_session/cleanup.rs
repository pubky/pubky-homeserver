//! Periodic deletion of expired sender sessions and replay records.
//!
//! Every statement deletes a bounded batch, and expiry is judged in database
//! time. Runs are idempotent, so a crash or restart mid-run is harmless, and
//! several replicas can run them at once.

use std::time::Duration;

use sqlx::PgPool;
use tokio::time::MissedTickBehavior;
use tokio_util::sync::CancellationToken;

use crate::client_server::inbox::metrics::{CleanupJob, InboxMetrics};

/// Expired rows don't count against any limit, so cleanup only reclaims
/// storage and doesn't need to run often.
const CLEANUP_INTERVAL: Duration = Duration::from_secs(30);

/// Maximum rows deleted per statement, so no single statement holds locks long.
const BATCH_SIZE: u32 = 1000;

// Each outer condition repeats the inner one, so a row that's updated while a
// statement waits for it is deleted only if it's still expired. Nothing
// renews an expired session or replay record today; the condition keeps it
// that way if something does.
const DELETE_EXPIRED_SESSIONS: &str = "DELETE FROM inbox_sender_sessions
    WHERE id IN (SELECT id FROM inbox_sender_sessions WHERE expires_at <= now() LIMIT $1)
      AND expires_at <= now()";

const DELETE_EXPIRED_REPLAY_RECORDS: &str = "DELETE FROM inbox_replay_records
    WHERE (grant_id, nonce) IN (
        SELECT grant_id, nonce FROM inbox_replay_records WHERE expires_at <= now() LIMIT $1
    )
      AND expires_at <= now()";

#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct CleanupReport {
    pub sessions_deleted: u64,
    pub replay_records_deleted: u64,
}

/// Runs cleanup every [`CLEANUP_INTERVAL`] until `shutdown` is cancelled.
/// A failed run is logged, counted in `metrics`, and retried at the next
/// interval.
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
        match delete_expired_records(&db, BATCH_SIZE).await {
            Ok(report) => tracing::debug!(?report, "inbox sender session cleanup finished"),
            Err(error) => {
                tracing::warn!(%error, "inbox sender session cleanup failed");
                metrics.record_cleanup_failure(CleanupJob::SenderSessions);
            }
        }
    }
}

/// Deletes all currently expired sessions and replay records, in batches of
/// at most `batch_size` rows per statement.
pub(crate) async fn delete_expired_records(
    db: &PgPool,
    batch_size: u32,
) -> Result<CleanupReport, sqlx::Error> {
    Ok(CleanupReport {
        sessions_deleted: delete_in_batches(db, DELETE_EXPIRED_SESSIONS, batch_size).await?,
        replay_records_deleted: delete_in_batches(db, DELETE_EXPIRED_REPLAY_RECORDS, batch_size)
            .await?,
    })
}

/// Repeats a `LIMIT $1` delete statement until a batch comes back short.
async fn delete_in_batches(
    db: &PgPool,
    delete_statement: &str,
    batch_size: u32,
) -> Result<u64, sqlx::Error> {
    let mut total_deleted = 0;
    loop {
        let deleted = sqlx::query(delete_statement)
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
