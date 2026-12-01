//! Sender session storage.

use pubky_common::{capabilities::Capabilities, crypto::PublicKey};
use sqlx::PgPool;
use time::OffsetDateTime;

use super::{
    error::SessionCreationError,
    limits::{
        IDLE_EXPIRY_EXTENSION_INTERVAL_SECONDS, MAX_SESSIONS_PER_IDENTITY,
        SESSION_IDLE_TIMEOUT_SECONDS,
    },
    session_token::{SessionToken, SessionTokenHash},
};
use crate::client_server::inbox::{advisory_lock::AdvisoryLock, client_ip_hash::ClientIpHashes};

/// A session that was just committed. The token is only available here.
pub(crate) struct IssuedSession {
    pub token: SessionToken,
    /// The latest the session can end. It ends earlier if it's unused for
    /// [`SESSION_IDLE_TIMEOUT_SECONDS`].
    pub lifetime_expires_at: OffsetDateTime,
}

/// What a bearer token refers to.
pub(crate) enum SessionLookup {
    // Boxed because a public key is large next to the empty variants.
    Active(Box<ActiveSession>),
    Expired,
    /// The token was never issued, or its session was logged out or cleaned up.
    Unknown,
}

/// The identity behind an active session, what it may send to, and the latest
/// the session can end.
pub(crate) struct ActiveSession {
    pub identity: PublicKey,
    pub capabilities: Capabilities,
    pub lifetime_expires_at: OffsetDateTime,
}

/// What a sender session takes from the verified grant it was exchanged for.
pub(crate) struct SessionGrant {
    /// The grant's issuer, who sends with the session.
    pub identity: PublicKey,
    /// The grant's capabilities. They decide which paths the session sends to.
    pub capabilities: Capabilities,
    pub expires_at: OffsetDateTime,
}

/// Creates a session for the grant's identity, created from the client IP with
/// `client_ip_hashes`, which are stored for spam analysis. It lasts until
/// `min(database now + lifetime, grant expiry)`, unless it's unused for
/// [`SESSION_IDLE_TIMEOUT_SECONDS`] first. Deletes the identity's oldest
/// sessions beyond [`MAX_SESSIONS_PER_IDENTITY`].
///
/// The grant expiry is checked again in database time, because the grant can
/// expire between proof verification and this insert. If it has, nothing is
/// created or deleted.
pub(crate) async fn create_session(
    db: &PgPool,
    grant: &SessionGrant,
    client_ip_hashes: &ClientIpHashes,
    session_lifetime_seconds: u32,
) -> Result<IssuedSession, SessionCreationError> {
    let identity = grant.identity.z32();
    let token = SessionToken::generate();
    let mut transaction = db.begin().await?;
    // Concurrent creations for one identity would otherwise each keep the
    // newest sessions they see, and together leave too many.
    AdvisoryLock::SenderSessionIdentity
        .acquire(&mut transaction, &identity)
        .await?;

    let lifetime_expires_at: Option<OffsetDateTime> = sqlx::query_scalar(
        "WITH lifetime AS (
             SELECT least(now() + make_interval(secs => $4), $5) AS expires_at
         )
         INSERT INTO inbox_sender_sessions (identity, token_hash, client_ip_hash,
                                            client_ip_site_hash, created_at,
                                            lifetime_expires_at, expires_at, grant_expires_at,
                                            capabilities)
         SELECT $1, $2, $3, $7, now(),
                lifetime.expires_at,
                least(lifetime.expires_at, now() + make_interval(secs => $6)),
                $5, $8
         FROM lifetime
         WHERE now() < $5
         RETURNING lifetime_expires_at",
    )
    .bind(&identity)
    .bind(token.hash().as_bytes())
    .bind(client_ip_hashes.network.as_bytes().as_slice())
    .bind(f64::from(session_lifetime_seconds))
    .bind(grant.expires_at)
    .bind(f64::from(SESSION_IDLE_TIMEOUT_SECONDS))
    .bind(client_ip_hashes.site.as_bytes().as_slice())
    .bind(grant.capabilities.to_string())
    .fetch_optional(&mut *transaction)
    .await?;
    let lifetime_expires_at = lifetime_expires_at.ok_or(SessionCreationError::GrantExpired)?;

    // Ids grow with every insert, and the new session got its id after taking
    // the lock, so it has the identity's highest id and is always kept.
    // `created_at` can't order them: `now()` is fixed when a transaction
    // starts, which can be before a concurrent creation committed.
    sqlx::query(
        "DELETE FROM inbox_sender_sessions WHERE id IN (
             SELECT id FROM inbox_sender_sessions WHERE identity = $1
             ORDER BY id DESC
             OFFSET $2
         )",
    )
    .bind(&identity)
    .bind(i64::from(MAX_SESSIONS_PER_IDENTITY))
    .execute(&mut *transaction)
    .await?;

    transaction.commit().await?;
    Ok(IssuedSession {
        token,
        lifetime_expires_at,
    })
}

/// Looks up the session a token refers to, judging expiry in database time.
/// Using an active session pushes its idle expiry back to
/// [`SESSION_IDLE_TIMEOUT_SECONDS`] from now, capped by its lifetime.
///
/// The expiry only moves once it would move by more than
/// [`IDLE_EXPIRY_EXTENSION_INTERVAL_SECONDS`], so most lookups write nothing.
pub(crate) async fn find_session_and_extend_idle_expiry(
    db: &PgPool,
    token_hash: &SessionTokenHash,
) -> Result<SessionLookup, sqlx::Error> {
    // The SELECT sees the row as it was before the UPDATE, which is enough:
    // the UPDATE only touches sessions that were active anyway.
    let row: Option<SessionRow> = sqlx::query_as(
        "WITH extended AS (
             UPDATE inbox_sender_sessions
             SET expires_at = least(lifetime_expires_at, now() + make_interval(secs => $2))
             WHERE token_hash = $1
               AND expires_at > now()
               AND expires_at < least(lifetime_expires_at, now() + make_interval(secs => $2))
                                - make_interval(secs => $3)
         )
         SELECT identity, capabilities, lifetime_expires_at, expires_at > now() AS is_active
         FROM inbox_sender_sessions WHERE token_hash = $1",
    )
    .bind(token_hash.as_bytes())
    .bind(f64::from(SESSION_IDLE_TIMEOUT_SECONDS))
    .bind(f64::from(IDLE_EXPIRY_EXTENSION_INTERVAL_SECONDS))
    .fetch_optional(db)
    .await?;

    let Some(row) = row else {
        return Ok(SessionLookup::Unknown);
    };
    if !row.is_active {
        return Ok(SessionLookup::Expired);
    }
    let identity = PublicKey::try_from_z32(&row.identity)
        .map_err(|error| sqlx::Error::Decode(Box::new(error)))?;
    let capabilities: Capabilities = row
        .capabilities
        .parse()
        .map_err(|error| sqlx::Error::Decode(Box::new(error)))?;
    Ok(SessionLookup::Active(Box::new(ActiveSession {
        identity,
        capabilities,
        lifetime_expires_at: row.lifetime_expires_at,
    })))
}

/// A session as [`find_session_and_extend_idle_expiry`] reads it.
#[derive(sqlx::FromRow)]
struct SessionRow {
    identity: String,
    capabilities: String,
    lifetime_expires_at: OffsetDateTime,
    is_active: bool,
}

/// Deletes the session if it's still active. Returns `false` if it was already
/// deleted or has expired, for example because of a concurrent logout.
pub(crate) async fn revoke_session(
    db: &PgPool,
    token_hash: &SessionTokenHash,
) -> Result<bool, sqlx::Error> {
    let result = sqlx::query(
        "DELETE FROM inbox_sender_sessions WHERE token_hash = $1 AND expires_at > now()",
    )
    .bind(token_hash.as_bytes())
    .execute(db)
    .await?;
    Ok(result.rows_affected() == 1)
}

#[cfg(test)]
mod tests {
    use pubky_common::crypto::Keypair;
    use time::Duration;

    use super::*;
    use crate::client_server::inbox::{client_ip_hash::IpHashPepper, test_database};

    fn random_identity() -> PublicKey {
        Keypair::random().public_key()
    }

    fn grant(identity: &PublicKey, expires_at: OffsetDateTime) -> SessionGrant {
        SessionGrant {
            identity: identity.clone(),
            capabilities: Capabilities::default(),
            expires_at,
        }
    }

    fn client_ip_hashes() -> ClientIpHashes {
        IpHashPepper::new([7; 32]).hash_client_ip("203.0.113.7".parse().unwrap())
    }

    async fn count_sessions(db: &PgPool) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM inbox_sender_sessions")
            .fetch_one(db)
            .await
            .unwrap()
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn session_expiry_is_capped_by_the_grant() {
        let (_context, db) = test_database().await;
        let grant_expires_at = OffsetDateTime::now_utc() + Duration::seconds(60);

        let session = create_session(
            &db,
            &grant(&random_identity(), grant_expires_at),
            &client_ip_hashes(),
            86_400,
        )
        .await
        .unwrap();

        // PostgreSQL stores timestamps with microsecond precision.
        let stored_precision = grant_expires_at
            .replace_microsecond(grant_expires_at.microsecond())
            .unwrap();
        assert_eq!(session.lifetime_expires_at, stored_precision);
    }

    const YEAR_SECONDS: u32 = 365 * 24 * 60 * 60;

    /// Creates a session with a one-year lifetime and returns its token hash.
    async fn create_year_long_session(db: &PgPool) -> SessionTokenHash {
        let grant_expires_at = OffsetDateTime::now_utc() + Duration::days(400);
        let session = create_session(
            db,
            &grant(&random_identity(), grant_expires_at),
            &client_ip_hashes(),
            YEAR_SECONDS,
        )
        .await
        .unwrap();
        session.token.hash()
    }

    /// Sets the session's lifetime and current expiry, as seconds from now.
    async fn set_expiries(db: &PgPool, token_hash: &SessionTokenHash, lifetime: i64, idle: i64) {
        sqlx::query(
            "UPDATE inbox_sender_sessions
             SET lifetime_expires_at = now() + make_interval(secs => $2),
                 expires_at = now() + make_interval(secs => $3)
             WHERE token_hash = $1",
        )
        .bind(token_hash.as_bytes())
        .bind(lifetime as f64)
        .bind(idle as f64)
        .execute(db)
        .await
        .unwrap();
    }

    /// The session's current expiry, as seconds from now.
    async fn seconds_until_expiry(db: &PgPool, token_hash: &SessionTokenHash) -> i64 {
        sqlx::query_scalar(
            "SELECT extract(epoch FROM expires_at - now())::bigint
             FROM inbox_sender_sessions WHERE token_hash = $1",
        )
        .bind(token_hash.as_bytes())
        .fetch_one(db)
        .await
        .unwrap()
    }

    const DAY: i64 = 24 * 60 * 60;

    /// Allows for the time between the statements that set and read an expiry.
    fn assert_about(actual_seconds: i64, expected_seconds: i64) {
        assert!(
            (actual_seconds - expected_seconds).abs() <= 5,
            "expected about {expected_seconds} s, got {actual_seconds} s"
        );
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn a_new_session_lasts_a_year_but_ends_after_30_unused_days() {
        let (_context, db) = test_database().await;
        let token_hash = create_year_long_session(&db).await;

        let lifetime: i64 = sqlx::query_scalar(
            "SELECT extract(epoch FROM lifetime_expires_at - now())::bigint
             FROM inbox_sender_sessions WHERE token_hash = $1",
        )
        .bind(token_hash.as_bytes())
        .fetch_one(&db)
        .await
        .unwrap();
        assert_about(lifetime, i64::from(YEAR_SECONDS));
        assert_about(seconds_until_expiry(&db, &token_hash).await, 30 * DAY);
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn using_a_session_pushes_its_idle_expiry_back_to_30_days() {
        let (_context, db) = test_database().await;
        let token_hash = create_year_long_session(&db).await;
        // Last used 20 days ago.
        set_expiries(&db, &token_hash, 300 * DAY, 10 * DAY).await;

        let lookup = find_session_and_extend_idle_expiry(&db, &token_hash)
            .await
            .unwrap();

        assert!(matches!(lookup, SessionLookup::Active(_)));
        assert_about(seconds_until_expiry(&db, &token_hash).await, 30 * DAY);
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn a_session_used_within_the_last_day_isnt_written() {
        let (_context, db) = test_database().await;
        let token_hash = create_year_long_session(&db).await;
        // Last used 12 hours ago.
        set_expiries(&db, &token_hash, 300 * DAY, 30 * DAY - DAY / 2).await;

        find_session_and_extend_idle_expiry(&db, &token_hash)
            .await
            .unwrap();

        assert_about(
            seconds_until_expiry(&db, &token_hash).await,
            30 * DAY - DAY / 2,
        );
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn the_idle_expiry_never_passes_the_lifetime() {
        let (_context, db) = test_database().await;
        let token_hash = create_year_long_session(&db).await;
        set_expiries(&db, &token_hash, 5 * DAY, DAY).await;

        find_session_and_extend_idle_expiry(&db, &token_hash)
            .await
            .unwrap();

        assert_about(seconds_until_expiry(&db, &token_hash).await, 5 * DAY);
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn a_session_unused_for_30_days_is_expired() {
        let (_context, db) = test_database().await;
        let token_hash = create_year_long_session(&db).await;
        set_expiries(&db, &token_hash, 300 * DAY, -1).await;

        let lookup = find_session_and_extend_idle_expiry(&db, &token_hash)
            .await
            .unwrap();

        assert!(matches!(lookup, SessionLookup::Expired));
        assert!(
            seconds_until_expiry(&db, &token_hash).await < 0,
            "an expired session stays expired"
        );
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn concurrent_creations_cannot_exceed_the_limit_per_identity() {
        let (_context, db) = test_database().await;
        let identity = random_identity();
        let grant_expires_at = OffsetDateTime::now_utc() + Duration::hours(1);

        let creations: Vec<_> = (0..50)
            .map(|_| {
                let db = db.clone();
                let identity = identity.clone();
                tokio::spawn(async move {
                    create_session(
                        &db,
                        &grant(&identity, grant_expires_at),
                        &client_ip_hashes(),
                        86_400,
                    )
                    .await
                })
            })
            .collect();
        for creation in creations {
            creation.await.unwrap().unwrap();
        }

        assert_eq!(
            count_sessions(&db).await,
            i64::from(MAX_SESSIONS_PER_IDENTITY)
        );
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn grant_that_expired_before_issuance_creates_no_session() {
        let (_context, db) = test_database().await;
        let grant_expires_at = OffsetDateTime::now_utc() - Duration::seconds(1);

        let result = create_session(
            &db,
            &grant(&random_identity(), grant_expires_at),
            &client_ip_hashes(),
            86_400,
        )
        .await;

        assert!(matches!(result, Err(SessionCreationError::GrantExpired)));
        assert_eq!(count_sessions(&db).await, 0);
    }
}
