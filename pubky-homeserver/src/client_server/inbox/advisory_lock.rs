//! Transaction-scoped PostgreSQL advisory locks of the inbox, keyed by a string.

use sqlx::PgConnection;

/// The kinds of advisory lock the inbox takes. Each kind is its own lock
/// namespace, so equal keys of different kinds never contend, for example the
/// sender and recipient locks of a self-addressed ping.
///
/// The rest of the homeserver takes advisory locks with one 64-bit key.
/// PostgreSQL keeps those apart from the two-key form used here, so the
/// inbox's locks never contend with them.
#[derive(Clone, Copy, Debug)]
pub(crate) enum AdvisoryLock {
    /// Serializes changes to one sender's pending pings.
    PingSender = 1,
    /// Serializes changes to one recipient's pending pings.
    PingRecipient = 2,
    /// Serializes changes to one sender's inbox sessions.
    SenderSessionIdentity = 3,
}

impl AdvisoryLock {
    /// Waits until the transaction on `connection` holds this lock for `key`.
    /// PostgreSQL releases it when the transaction commits or rolls back.
    ///
    /// Keys are hashed to 32 bits, so two keys occasionally share a lock. That
    /// only makes their transactions wait for each other.
    pub(crate) async fn acquire(
        self,
        connection: &mut PgConnection,
        key: &str,
    ) -> Result<(), sqlx::Error> {
        sqlx::query("SELECT pg_advisory_xact_lock($1, hashtext($2))")
            .bind(self as i32)
            .bind(key)
            .execute(connection)
            .await?;
        Ok(())
    }
}
