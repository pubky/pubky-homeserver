//! Ping storage.
//!
//! Pending pings live in `inbox_pings`. Two things tie that table to the
//! homeserver's storage tables, `entries` and `users`:
//!
//! - [`inbox_exists`] reads them to find an inbox's `.inbox` marker file and
//!   its owner.
//! - Triggers from the migration `m20261201_create_inbox` delete an inbox's
//!   pings when its marker file is deleted, and a user's when the user is.

use pubky_common::crypto::PublicKey;
use sqlx::{PgConnection, PgPool};
use time::OffsetDateTime;
use uuid::Uuid;

use super::advisory_lock::AdvisoryLock;
use super::{
    capacity::PendingCounts,
    notifier::PING_CHANNEL,
    types::{
        AcceptedPing, Acknowledgment, FetchQuery, InboxPath, PendingPing, PingCursor, PingPayload,
        PingSubmission,
    },
};

/// Takes the capacity locks of the ping's sender and then its recipient, so
/// that concurrent sends that share either can't exceed its limits together.
///
/// Every transaction takes the two locks in this order, so they can't
/// deadlock: no transaction that holds a recipient lock waits for a sender
/// lock.
pub(crate) async fn lock_capacity(
    transaction: &mut PgConnection,
    sender: &PublicKey,
    recipient: &PublicKey,
) -> Result<(), sqlx::Error> {
    AdvisoryLock::PingSender
        .acquire(transaction, &sender.z32())
        .await?;
    AdvisoryLock::PingRecipient
        .acquire(transaction, &recipient.z32())
        .await
}

/// Whether the submission's path holds an unexpired ping that it would
/// replace. An expired ping at the path doesn't count.
///
/// Locks that ping's row until the transaction ends, so it's still there
/// when the submission replaces it: an acknowledgment that would delete it
/// waits, and then finds the new revision instead, and cleanup skips a
/// locked row. A replacement skips the capacity checks, so it must never
/// turn into the creation of a ping.
pub(crate) async fn lock_pending_ping_to_replace(
    transaction: &mut PgConnection,
    ping: &PingSubmission,
) -> Result<bool, sqlx::Error> {
    let pending_ping: Option<i32> = sqlx::query_scalar(LOCK_PENDING_PING_TO_REPLACE)
        .bind(ping.sender.z32())
        .bind(ping.recipient.z32())
        .bind(ping.inbox.as_str())
        .fetch_optional(transaction)
        .await?;
    Ok(pending_ping.is_some())
}

/// The statement of [`lock_pending_ping_to_replace`].
const LOCK_PENDING_PING_TO_REPLACE: &str = "SELECT 1 FROM inbox_pings
     WHERE sender_pubky = $1 AND recipient_pubky = $2 AND path = $3
       AND expires_at > now()
     FOR UPDATE";

/// Whether `recipient`'s `inbox` exists: `recipient` is a user of this
/// homeserver who isn't disabled and has a `.inbox` marker file there.
///
/// Locks the marker's row with `FOR KEY SHARE` until the transaction ends.
/// Deleting the marker, which deletes the inbox's pings with it, then waits
/// for this send to commit, so a ping can't land in an inbox that was deleted
/// meanwhile. Overwriting the marker doesn't wait.
pub(crate) async fn inbox_exists(
    transaction: &mut PgConnection,
    recipient: &PublicKey,
    inbox: &InboxPath,
) -> Result<bool, sqlx::Error> {
    let disabled: Option<bool> = sqlx::query_scalar(
        r#"SELECT users.disabled
           FROM entries JOIN users ON users.id = entries."user"
           WHERE users.public_key = $1 AND entries.path = $2
           FOR KEY SHARE OF entries"#,
    )
    .bind(recipient.z32())
    .bind(inbox.as_str())
    .fetch_optional(transaction)
    .await?;
    Ok(disabled == Some(false))
}

/// Counts the stored pings that limit a new ping like `ping`: the pending
/// ones, and the expired ones that cleanup hasn't deleted yet.
///
/// An expired ping counts until it's deleted, so the rows a sender leaves
/// behind never exceed the limits, however short the pings live. If expired
/// pings stopped counting at once, senders could store pings that expire
/// after a second faster than cleanup deletes them, and every fetch of the
/// inbox and every count for the recipient would read those rows.
///
/// The sender's own ping in the inbox isn't counted. It can only be an
/// expired one here, because a pending one is replaced without a count, and
/// the new ping takes its row.
///
/// The counts per sender, recipient, and inbox are exact under
/// [`lock_capacity`], and so is the count per origin in the inbox, because
/// every send to the recipient holds its lock. The counts per
/// origin network and site across all inboxes have no lock,
/// because a lock would make all sends from one origin run one at a time, and
/// all users behind one shared address wait for each other. Concurrent sends
/// from one origin therefore don't see each other's pings, and can exceed its
/// limits by the number of sends in progress, at most half the inbox's pool per
/// instance.
pub(crate) async fn count_pending_pings(
    transaction: &mut PgConnection,
    ping: &PingSubmission,
) -> Result<PendingCounts, sqlx::Error> {
    // An origin network lies within its origin site, so the site's rows
    // include every row of the network.
    sqlx::query_as(
        "SELECT
             count(*) FILTER (WHERE sender_pubky = $1) AS sender,
             count(*) FILTER (WHERE origin_network_hash = $3) AS origin_network,
             count(*) FILTER (WHERE origin_site_hash = $4) AS origin_site,
             count(*) FILTER (WHERE recipient_pubky = $2) AS recipient,
             count(*) FILTER (WHERE recipient_pubky = $2 AND path = $5) AS inbox,
             count(*) FILTER (WHERE origin_site_hash = $4 AND recipient_pubky = $2 AND path = $5)
                 AS origin_site_in_inbox
         FROM inbox_pings
         WHERE (sender_pubky = $1 OR recipient_pubky = $2 OR origin_site_hash = $4)
           AND NOT (sender_pubky = $1 AND recipient_pubky = $2 AND path = $5)",
    )
    .bind(ping.sender.z32())
    .bind(ping.recipient.z32())
    .bind(ping.sender_origin.network.as_bytes().as_slice())
    .bind(ping.sender_origin.site.as_bytes().as_slice())
    .bind(ping.inbox.as_str())
    .fetch_one(transaction)
    .await
}

/// How an inbox's unexpired pending pings spread across the origin sites
/// they're charged to, and how long they've piled up.
#[derive(sqlx::FromRow)]
pub(crate) struct InboxOriginSpread {
    /// How many origin sites hold pings in the inbox.
    pub origins: i64,
    /// How many pings the origin site with the most holds.
    pub largest_origin_pings: i64,
    /// Age of the oldest ping in the inbox, or 0 without any.
    pub oldest_ping_age_seconds: f64,
}

/// Measures how the pending pings in `recipient`'s `inbox` spread across
/// origin sites.
pub(crate) async fn inbox_origin_spread(
    db: &PgPool,
    recipient: &PublicKey,
    inbox: &InboxPath,
) -> Result<InboxOriginSpread, sqlx::Error> {
    sqlx::query_as(
        "SELECT count(*) AS origins,
                coalesce(max(pings), 0) AS largest_origin_pings,
                coalesce(extract(epoch FROM now() - min(oldest_received_at)), 0)::float8
                    AS oldest_ping_age_seconds
         FROM (
             SELECT count(*) AS pings, min(received_at) AS oldest_received_at FROM inbox_pings
             WHERE recipient_pubky = $1 AND path = $2 AND expires_at > now()
             GROUP BY origin_site_hash
         ) AS per_origin",
    )
    .bind(recipient.z32())
    .bind(inbox.as_str())
    .fetch_one(db)
    .await
}

/// Creates the ping at its `(sender, recipient, path)`, or replaces the ping
/// there.
///
/// Both cases assign a new random revision, set the receive time to the
/// database clock, set the expiry `ttl_seconds` later, and move the ping to
/// the back of the recipient's receive order. An expired ping at the path is
/// simply replaced: the unique constraint on `(sender, recipient, path)`
/// makes creating and replacing one statement.
///
/// The receive time is the clock when the ping is stored, not when its
/// transaction began. The caller holds the recipient's lock from
/// [`lock_capacity`] until it commits, so a recipient's pings get strictly
/// increasing receive times in the order they commit. A fetch for the pings
/// after a [`PingCursor`] relies on that: a ping that commits later is never
/// behind a position a fetch has already returned.
///
/// A new ping is charged to the sender's origin, the client IP the send comes
/// from. A replacement keeps the origin of the ping it replaces, because it
/// passed no capacity check: if it moved the charge, sending new pings from
/// one address and replacing them from another would free the first
/// address's allowance without end. An expired ping at the path counts as
/// gone, so the send was checked as a new ping and is charged to its origin.
pub(crate) async fn create_or_replace_ping(
    transaction: &mut PgConnection,
    ping: &PingSubmission,
) -> Result<AcceptedPing, sqlx::Error> {
    let (accepted_at, expires_at): (OffsetDateTime, OffsetDateTime) = sqlx::query_as(
        "INSERT INTO inbox_pings (sender_pubky, recipient_pubky, path, revision,
                            payload, received_at, expires_at,
                            origin_network_hash, origin_site_hash)
         SELECT $1, $2, $3, $4, $5, clock.now, clock.now + make_interval(secs => $6), $7, $8
         FROM (SELECT clock_timestamp() AS now) AS clock
         ON CONFLICT ON CONSTRAINT inbox_pings_path_unique DO UPDATE SET
             revision = EXCLUDED.revision,
             payload = EXCLUDED.payload,
             received_at = EXCLUDED.received_at,
             expires_at = EXCLUDED.expires_at,
             -- On the right of SET, `inbox_pings` is the row before the update.
             origin_network_hash = CASE WHEN inbox_pings.expires_at > now()
                                        THEN inbox_pings.origin_network_hash
                                        ELSE EXCLUDED.origin_network_hash END,
             origin_site_hash = CASE WHEN inbox_pings.expires_at > now()
                                     THEN inbox_pings.origin_site_hash
                                     ELSE EXCLUDED.origin_site_hash END
         RETURNING received_at, expires_at",
    )
    .bind(ping.sender.z32())
    .bind(ping.recipient.z32())
    .bind(ping.inbox.as_str())
    .bind(Uuid::new_v4())
    .bind(ping.payload.as_ref().map(PingPayload::as_str))
    .bind(f64::from(ping.ttl_seconds))
    .bind(ping.sender_origin.network.as_bytes().as_slice())
    .bind(ping.sender_origin.site.as_bytes().as_slice())
    .fetch_one(transaction)
    .await?;

    Ok(AcceptedPing {
        accepted_at,
        expires_at,
    })
}

/// Queues a wake-up for the recipient's waiting fetches. PostgreSQL delivers
/// it only when the transaction commits, so a woken fetch finds the ping.
pub(crate) async fn notify_recipient(
    transaction: &mut PgConnection,
    recipient: &PublicKey,
) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT pg_notify($1, $2)")
        .bind(PING_CHANNEL)
        .bind(recipient.z32())
        .execute(transaction)
        .await?;
    Ok(())
}

/// The statement of [`fetch_pending_pings`].
///
/// Every condition but the expiry is a condition on the index
/// `inbox_pings_receive_order_idx`, so the statement reads only the rows it
/// returns, however many pings the inbox or the recipient holds. The cursor
/// is written with `coalesce` for that reason: PostgreSQL can reuse one plan
/// for all parameters, and in that plan `$3 IS NULL OR ...` would be checked
/// on every row of the inbox instead.
const FETCH_PENDING_PINGS: &str =
    "SELECT row_id, sender_pubky, path, revision, received_at, expires_at, payload
     FROM inbox_pings
     WHERE recipient_pubky = $1 AND path = $2 AND expires_at > now()
       AND (received_at, row_id)
           > (coalesce($3::timestamptz, '-infinity'), coalesce($4::bigint, 0))
     ORDER BY received_at, row_id
     LIMIT $5";

/// Returns the unexpired pings in `recipient`'s inbox that `query` asks for,
/// oldest first. Expired pings are excluded even if cleanup hasn't deleted
/// them yet. The statement reads those rows to exclude them; the inbox's
/// limit bounds how many there are, see [`count_pending_pings`].
pub(crate) async fn fetch_pending_pings(
    db: &PgPool,
    recipient: &PublicKey,
    query: &FetchQuery,
) -> Result<Vec<PendingPing>, sqlx::Error> {
    sqlx::query_as(FETCH_PENDING_PINGS)
        .bind(recipient.z32())
        .bind(query.inbox.as_str())
        .bind(query.after.map(PingCursor::received_at))
        .bind(query.after.map(PingCursor::row_id))
        .bind(i64::from(query.limit))
        .fetch_all(db)
        .await
}

/// Deletes the acknowledged pings of `recipient` whose current revision
/// matches, as one atomic statement.
///
/// Entries for unknown pings, other recipients, or replaced revisions match
/// nothing and are ignored. Duplicate entries delete the ping once. Returns
/// the number of deleted pings.
pub(crate) async fn delete_acknowledged_pings(
    db: &PgPool,
    recipient: &PublicKey,
    acknowledgments: &[&Acknowledgment],
) -> Result<u64, sqlx::Error> {
    let senders: Vec<String> = acknowledgments.iter().map(|ack| ack.sender.z32()).collect();
    let paths: Vec<&str> = acknowledgments
        .iter()
        .map(|ack| ack.inbox.as_str())
        .collect();
    let revisions: Vec<Uuid> = acknowledgments.iter().map(|ack| ack.revision).collect();

    let deleted = sqlx::query(
        "DELETE FROM inbox_pings
         USING unnest($2::text[], $3::text[], $4::uuid[])
             AS acknowledged(sender_pubky, path, revision)
         WHERE inbox_pings.recipient_pubky = $1
           AND inbox_pings.sender_pubky = acknowledged.sender_pubky
           AND inbox_pings.path = acknowledged.path
           AND inbox_pings.revision = acknowledged.revision",
    )
    .bind(recipient.z32())
    .bind(senders)
    .bind(paths)
    .bind(revisions)
    .execute(db)
    .await?;
    Ok(deleted.rows_affected())
}

#[cfg(test)]
mod tests {
    use pubky_common::crypto::Keypair;
    use serde_json::Value;

    use super::*;
    use crate::client_server::inbox::{client_ip_hash::IpHashPepper, reused_plan};

    fn random_identity() -> PublicKey {
        Keypair::random().public_key()
    }

    fn inbox() -> InboxPath {
        InboxPath::parse("/pub/test.app/.inbox").unwrap()
    }

    /// A fetch of the first 100 pending pings in [`inbox`].
    fn every_ping() -> FetchQuery {
        FetchQuery {
            inbox: inbox(),
            after: None,
            limit: 100,
        }
    }

    async fn store_ping_from(db: &PgPool, recipient: &PublicKey, client_ip: &str) {
        store_ping(db, recipient, inbox(), client_ip).await;
    }

    /// Stores a ping from a new sender at `client_ip` in `recipient`'s `inbox`.
    async fn store_ping(db: &PgPool, recipient: &PublicKey, inbox: InboxPath, client_ip: &str) {
        let ping = PingSubmission {
            sender: random_identity(),
            sender_origin: IpHashPepper::new([7; 32]).hash_client_ip(client_ip.parse().unwrap()),
            recipient: recipient.clone(),
            inbox,
            payload: Some(PingPayload::new("x".to_owned()).unwrap()),
            ttl_seconds: 3600,
        };
        let mut connection = db.acquire().await.unwrap();
        create_or_replace_ping(&mut connection, &ping)
            .await
            .unwrap();
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn a_fetch_returns_the_pings_of_one_inbox_of_one_recipient() {
        let (_context, db) = crate::client_server::inbox::test_database().await;
        let recipient = random_identity();
        let other_inbox = InboxPath::parse("/pub/test.app/other/.inbox").unwrap();
        store_ping_from(&db, &recipient, "203.0.113.7").await;
        store_ping(&db, &recipient, other_inbox, "203.0.113.7").await;
        store_ping_from(&db, &random_identity(), "203.0.113.7").await;

        let fetched = fetch_pending_pings(&db, &recipient, &every_ping())
            .await
            .unwrap();

        let inboxes: Vec<&str> = fetched.iter().map(|ping| ping.inbox.as_str()).collect();
        assert_eq!(inboxes, [inbox().as_str()]);
    }

    /// The scan of `inbox_pings_receive_order_idx` in `plan`.
    fn receive_order_index_scan(plan: &Value) -> &Value {
        fn find(node: &Value) -> Option<&Value> {
            if node["Index Name"] == "inbox_pings_receive_order_idx" {
                return Some(node);
            }
            node["Plans"].as_array()?.iter().find_map(find)
        }
        find(&plan[0]["Plan"])
            .unwrap_or_else(|| panic!("no scan of the receive-order index in {plan:#}"))
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn a_fetch_finds_its_inbox_and_its_cursor_in_the_index() {
        let (_context, db) = crate::client_server::inbox::test_database().await;
        let mut transaction = db.begin().await.unwrap();

        let plan = reused_plan(
            &mut transaction,
            FETCH_PENDING_PINGS,
            "text, text, timestamptz, bigint, bigint",
            "'recipient', '/pub/test.app/.inbox', NULL, NULL, 100",
        )
        .await;

        // A condition in `Filter` is checked on every row the index returns:
        // on every ping of the inbox, or of the recipient.
        let scan = receive_order_index_scan(&plan);
        let index_condition = scan["Index Cond"].as_str().unwrap();
        assert!(index_condition.contains("path = $2"), "{scan:#}");
        assert!(index_condition.contains("received_at"), "{scan:#}");
        assert_eq!(scan["Filter"], "(expires_at > now())", "{scan:#}");
    }

    /// Where most inboxes hold about one ping, PostgreSQL rates the
    /// receive-order index as cheap as the unique one for a statement that
    /// looks for one sender's ping, and can use it. The test takes the
    /// unique index away to see what the statement does then.
    #[tokio::test]
    #[pubky_test_utils::test]
    async fn the_receive_order_index_finds_one_senders_ping_without_reading_the_inbox() {
        let (_context, db) = crate::client_server::inbox::test_database().await;
        let mut transaction = db.begin().await.unwrap();
        sqlx::query("ALTER TABLE inbox_pings DROP CONSTRAINT inbox_pings_path_unique")
            .execute(&mut *transaction)
            .await
            .unwrap();

        let plan = reused_plan(
            &mut transaction,
            LOCK_PENDING_PING_TO_REPLACE,
            "text, text, text",
            "'sender', 'recipient', '/pub/test.app/.inbox'",
        )
        .await;

        let scan = receive_order_index_scan(&plan);
        let index_condition = scan["Index Cond"].as_str().unwrap();
        assert!(index_condition.contains("sender_pubky = $1"), "{scan:#}");
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn the_count_includes_expired_pings_but_not_the_senders_own_in_the_inbox() {
        let (_context, db) = crate::client_server::inbox::test_database().await;
        let recipient = random_identity();
        let new_ping = PingSubmission {
            sender: random_identity(),
            sender_origin: IpHashPepper::new([7; 32])
                .hash_client_ip("203.0.113.7".parse().unwrap()),
            recipient: recipient.clone(),
            inbox: inbox(),
            payload: None,
            ttl_seconds: 3600,
        };
        let mut connection = db.acquire().await.unwrap();
        // The sender's earlier ping in the inbox, and two pings of other
        // senders at the same address. All three expire.
        create_or_replace_ping(&mut connection, &new_ping)
            .await
            .unwrap();
        store_ping_from(&db, &recipient, "203.0.113.7").await;
        store_ping_from(&db, &recipient, "203.0.113.7").await;
        sqlx::query("UPDATE inbox_pings SET expires_at = now() - interval '1 second'")
            .execute(&db)
            .await
            .unwrap();
        // A pending ping in another inbox of the recipient.
        let other_inbox = InboxPath::parse("/pub/test.app/other/.inbox").unwrap();
        store_ping(&db, &recipient, other_inbox, "198.51.100.1").await;

        let counts = count_pending_pings(&mut connection, &new_ping)
            .await
            .unwrap();

        assert_eq!(counts.sender, 0, "its expired ping is the row it reuses");
        assert_eq!(counts.inbox, 2);
        assert_eq!(counts.origin_site_in_inbox, 2);
        assert_eq!(counts.recipient, 3);
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn the_spread_counts_origin_sites_and_the_largest_ones_pings() {
        let (_context, db) = crate::client_server::inbox::test_database().await;
        let recipient = random_identity();
        for _ in 0..3 {
            store_ping_from(&db, &recipient, "203.0.113.7").await;
        }
        // Two /64s in one /48 count as one origin site.
        store_ping_from(&db, &recipient, "2001:db8:1:1::1").await;
        store_ping_from(&db, &recipient, "2001:db8:1:2::1").await;
        // Another inbox doesn't count.
        store_ping_from(&db, &random_identity(), "198.51.100.1").await;

        let spread = inbox_origin_spread(&db, &recipient, &inbox())
            .await
            .unwrap();

        assert_eq!(spread.origins, 2);
        assert_eq!(spread.largest_origin_pings, 3);
        assert!(
            (0.0..60.0).contains(&spread.oldest_ping_age_seconds),
            "{}",
            spread.oldest_ping_age_seconds
        );
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn the_spread_measures_the_age_of_the_oldest_ping() {
        let (_context, db) = crate::client_server::inbox::test_database().await;
        let recipient = random_identity();
        store_ping_from(&db, &recipient, "203.0.113.7").await;
        store_ping_from(&db, &recipient, "198.51.100.1").await;
        sqlx::query(
            "UPDATE inbox_pings SET received_at = now() - interval '2 hours'
             WHERE row_id = (SELECT min(row_id) FROM inbox_pings)",
        )
        .execute(&db)
        .await
        .unwrap();

        let spread = inbox_origin_spread(&db, &recipient, &inbox())
            .await
            .unwrap();

        let two_hours = 7_200.0;
        assert!(
            (two_hours..two_hours + 60.0).contains(&spread.oldest_ping_age_seconds),
            "{}",
            spread.oldest_ping_age_seconds
        );
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn an_empty_inbox_has_no_origins() {
        let (_context, db) = crate::client_server::inbox::test_database().await;
        let spread = inbox_origin_spread(&db, &random_identity(), &inbox())
            .await
            .unwrap();

        assert_eq!(spread.origins, 0);
        assert_eq!(spread.largest_origin_pings, 0);
        assert_eq!(spread.oldest_ping_age_seconds, 0.0);
    }

    /// Creates `recipient` as a user with an inbox at [`inbox`], and
    /// returns the marker's entry id.
    async fn create_inbox(db: &PgPool, recipient: &PublicKey) -> i64 {
        let user_id: i32 =
            sqlx::query_scalar("INSERT INTO users (public_key) VALUES ($1) RETURNING id")
                .bind(recipient.z32())
                .fetch_one(db)
                .await
                .unwrap();
        crate::persistence::sql::entry::EntryRepository::create(
            user_id,
            inbox().as_storage_path(),
            &pubky_common::crypto::Hasher::new().finalize(),
            0,
            "application/octet-stream",
            &mut db.into(),
        )
        .await
        .unwrap()
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn deleting_an_inbox_waits_for_a_send_in_progress_and_deletes_its_ping() {
        let (_context, db) = crate::client_server::inbox::test_database().await;
        let recipient = random_identity();
        let marker_id = create_inbox(&db, &recipient).await;
        let ping = PingSubmission {
            sender: random_identity(),
            sender_origin: IpHashPepper::new([7; 32])
                .hash_client_ip("203.0.113.7".parse().unwrap()),
            recipient: recipient.clone(),
            inbox: inbox(),
            payload: None,
            ttl_seconds: 3600,
        };
        let mut send = db.begin().await.unwrap();
        assert!(inbox_exists(&mut send, &ping.recipient, &ping.inbox)
            .await
            .unwrap());
        create_or_replace_ping(&mut send, &ping).await.unwrap();

        let deletion = tokio::spawn({
            let db = db.clone();
            async move {
                crate::persistence::sql::entry::EntryRepository::delete(
                    marker_id,
                    &mut (&db).into(),
                )
                .await
            }
        });
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert!(!deletion.is_finished(), "deleting waits for the send");
        send.commit().await.unwrap();
        deletion.await.unwrap().unwrap();

        let pings: i64 = sqlx::query_scalar("SELECT count(*) FROM inbox_pings")
            .fetch_one(&db)
            .await
            .unwrap();
        assert_eq!(pings, 0, "the ping went with its inbox");
        let mut after = db.begin().await.unwrap();
        assert!(!inbox_exists(&mut after, &ping.recipient, &ping.inbox)
            .await
            .unwrap());
    }

    /// Sends a ping to `recipient` in `transaction` as the send flow does:
    /// under the capacity locks.
    async fn lock_and_store_ping(
        transaction: &mut PgConnection,
        recipient: &PublicKey,
        payload: &str,
    ) {
        let ping = PingSubmission {
            sender: random_identity(),
            sender_origin: IpHashPepper::new([7; 32])
                .hash_client_ip("203.0.113.7".parse().unwrap()),
            recipient: recipient.clone(),
            inbox: inbox(),
            payload: Some(PingPayload::new(payload.to_owned()).unwrap()),
            ttl_seconds: 3600,
        };
        lock_capacity(transaction, &ping.sender, &ping.recipient)
            .await
            .unwrap();
        create_or_replace_ping(transaction, &ping).await.unwrap();
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn pings_are_received_in_commit_order_even_if_a_send_began_earlier() {
        let (_context, db) = crate::client_server::inbox::test_database().await;
        let recipient = random_identity();
        // This send begins first, but stores its ping last.
        let mut began_first = db.begin().await.unwrap();
        sqlx::query("SELECT now()")
            .execute(&mut *began_first)
            .await
            .unwrap();
        let mut began_second = db.begin().await.unwrap();
        lock_and_store_ping(&mut began_second, &recipient, "committed first").await;
        began_second.commit().await.unwrap();
        let seen = fetch_pending_pings(&db, &recipient, &every_ping())
            .await
            .unwrap();

        lock_and_store_ping(&mut began_first, &recipient, "committed second").await;
        began_first.commit().await.unwrap();

        let after_seen = FetchQuery {
            after: Some(PingCursor::of(seen[0].received_at, seen[0].row_id)),
            ..every_ping()
        };
        let newer = fetch_pending_pings(&db, &recipient, &after_seen)
            .await
            .unwrap();
        let payloads: Vec<_> = newer.iter().map(|ping| ping.payload.as_deref()).collect();
        assert_eq!(payloads, [Some("committed second")]);
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn a_cursor_does_not_skip_a_ping_with_the_same_receive_time() {
        let (_context, db) = crate::client_server::inbox::test_database().await;
        let recipient = random_identity();
        store_ping_from(&db, &recipient, "203.0.113.7").await;
        store_ping_from(&db, &recipient, "203.0.113.8").await;
        sqlx::query("UPDATE inbox_pings SET received_at = '2026-12-02T10:30:00.123456Z'")
            .execute(&db)
            .await
            .unwrap();

        let first_only = FetchQuery {
            limit: 1,
            ..every_ping()
        };
        let first = fetch_pending_pings(&db, &recipient, &first_only)
            .await
            .unwrap();
        assert_eq!(first.len(), 1);

        let next_after_first = FetchQuery {
            after: Some(PingCursor::of(first[0].received_at, first[0].row_id)),
            limit: 1,
            ..every_ping()
        };
        let second = fetch_pending_pings(&db, &recipient, &next_after_first)
            .await
            .unwrap();
        assert_eq!(second.len(), 1);
        assert_ne!(second[0].row_id, first[0].row_id);
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn an_acknowledgment_waits_for_a_replacing_send_and_then_finds_the_new_revision() {
        let (_context, db) = crate::client_server::inbox::test_database().await;
        let recipient = random_identity();
        let ping = PingSubmission {
            sender: random_identity(),
            sender_origin: IpHashPepper::new([7; 32])
                .hash_client_ip("203.0.113.7".parse().unwrap()),
            recipient: recipient.clone(),
            inbox: inbox(),
            payload: None,
            ttl_seconds: 3600,
        };
        let mut first_send = db.begin().await.unwrap();
        create_or_replace_ping(&mut first_send, &ping)
            .await
            .unwrap();
        first_send.commit().await.unwrap();
        let received_revision: Uuid = sqlx::query_scalar("SELECT revision FROM inbox_pings")
            .fetch_one(&db)
            .await
            .unwrap();

        let mut replacing_send = db.begin().await.unwrap();
        assert!(lock_pending_ping_to_replace(&mut replacing_send, &ping)
            .await
            .unwrap());
        let acknowledgment = tokio::spawn({
            let db = db.clone();
            let acknowledged = Acknowledgment {
                sender: ping.sender.clone(),
                inbox: inbox(),
                revision: received_revision,
            };
            async move { delete_acknowledged_pings(&db, &recipient, &[&acknowledged]).await }
        });
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert!(
            !acknowledgment.is_finished(),
            "the acknowledgment waits for the send"
        );
        create_or_replace_ping(&mut replacing_send, &ping)
            .await
            .unwrap();
        replacing_send.commit().await.unwrap();

        // The ping the replacement counted on was still there, and the
        // acknowledgment of the replaced revision removes nothing.
        assert_eq!(acknowledgment.await.unwrap().unwrap(), 0);
        let pending_revision: Uuid = sqlx::query_scalar("SELECT revision FROM inbox_pings")
            .fetch_one(&db)
            .await
            .unwrap();
        assert_ne!(pending_revision, received_revision);
    }
}
