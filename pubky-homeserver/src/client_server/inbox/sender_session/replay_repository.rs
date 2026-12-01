//! Replay protection for sender session proofs.
//!
//! The custom proof verifier accepts the same proof as often as it's presented
//! while the grant is valid. The inbox therefore records every consumed
//! `(grant_id, nonce)` pair in PostgreSQL, so that protection survives
//! restarts and covers every replica.

use sqlx::PgPool;
use time::OffsetDateTime;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ProofConsumption {
    /// The proof was fresh and unused; it's now recorded as consumed.
    Consumed,
    /// The proof is too old in database time, or was already consumed. The
    /// two cases aren't distinguished because both are rejected identically.
    Rejected,
}

/// Consumes a proof if `database now < fresh_until` and its nonce is unused.
///
/// Freshness and consumption run as one autocommitted statement:
///
/// - A stale proof never allocates a replay record.
/// - The primary key on `(grant_id, nonce)` makes concurrent submissions of
///   the same proof consume it at most once.
/// - The row expires at `fresh_until`. After that, the freshness check rejects
///   the proof by itself, so cleanup can delete the row.
///
/// On `Consumed`, the record is committed. Nothing rolls it back if issuing
/// the session fails later.
pub(crate) async fn consume_fresh_proof(
    db: &PgPool,
    grant_id: &str,
    nonce: &str,
    fresh_until: OffsetDateTime,
) -> Result<ProofConsumption, sqlx::Error> {
    let result = sqlx::query(
        "INSERT INTO inbox_replay_records (grant_id, nonce, expires_at)
         SELECT $1, $2, $3
         WHERE now() < $3
         ON CONFLICT (grant_id, nonce) DO NOTHING",
    )
    .bind(grant_id)
    .bind(nonce)
    .bind(fresh_until)
    .execute(db)
    .await?;

    if result.rows_affected() == 1 {
        Ok(ProofConsumption::Consumed)
    } else {
        Ok(ProofConsumption::Rejected)
    }
}
