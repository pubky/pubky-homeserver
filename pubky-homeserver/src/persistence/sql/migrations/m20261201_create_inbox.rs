use async_trait::async_trait;
use sqlx::Transaction;

use crate::persistence::sql::migration::MigrationTrait;

/// The inbox's table of pending pings, and the triggers that delete an
/// inbox's pings when its `.inbox` marker file or its user is deleted.
///
/// Identities are stored as z-base-32 public keys. A recipient must be a user
/// of this homeserver when a ping is sent, but pings don't reference `users`:
/// senders aren't users here, and the inbox's limits key on the text.
pub struct M20261201CreateInboxMigration;

const CREATE_INBOX_SCHEMA: [&str; 8] = [
    r#"
-- Pending pings. The path is the inbox's .inbox marker file in the
-- recipient's storage, and scopes the ping by capability like that file.
-- Each (sender, recipient, path) holds at most one ping; a newer submission
-- replaces it in place.
CREATE TABLE inbox_pings (
    row_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    sender_pubky TEXT NOT NULL,
    recipient_pubky TEXT NOT NULL,
    path TEXT COLLATE "C" NOT NULL,
    revision UUID NOT NULL,
    -- NULL for a ping without payload.
    payload TEXT,
    received_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    -- The hashed client network and site the ping was sent from, which a
    -- replacement keeps. The limits per origin IP count them.
    origin_network_hash BYTEA NOT NULL
        CONSTRAINT inbox_pings_origin_network_hash_length
        CHECK (octet_length(origin_network_hash) = 32),
    origin_site_hash BYTEA NOT NULL
        CONSTRAINT inbox_pings_origin_site_hash_length
        CHECK (octet_length(origin_site_hash) = 32),
    -- Its index also serves the per-sender limit, which counts a sender's
    -- pending pings across all recipients.
    CONSTRAINT inbox_pings_path_unique UNIQUE (sender_pubky, recipient_pubky, path)
)
"#,
    r#"
-- A fetch reads one inbox's pings in receive order. A recipient's pings get
-- increasing receive times, so the time alone orders them; row_id only keeps
-- the order stable if a step of the database clock ever gives two the same.
--
-- The index also finds an inbox's pings for the limits per inbox and when
-- the inbox is deleted, and a recipient's pings for the limit per recipient.
--
-- sender_pubky is in it for the statements that look for one sender's ping
-- in an inbox: a send's replacement lookup, and acknowledgments. Where most
-- inboxes hold about one ping, PostgreSQL rates this index as cheap for them
-- as the unique one. With the sender in it, it then finds the ping in the
-- index, instead of reading every ping of the inbox.
CREATE INDEX inbox_pings_receive_order_idx
    ON inbox_pings (recipient_pubky, path, received_at, row_id, sender_pubky)
"#,
    r#"
CREATE INDEX inbox_pings_expires_at_idx ON inbox_pings (expires_at)
"#,
    r#"
-- The limits per origin IP count an origin site's pending pings, and its
-- networks' pings among them.
CREATE INDEX inbox_pings_origin_site_idx ON inbox_pings (origin_site_hash)
"#,
    r#"
-- Deleting an inbox, by deleting its .inbox marker file, deletes its pings in
-- the same transaction. A send locks the marker's row while it stores a ping,
-- so the deletion waits for it and removes that ping too.
CREATE FUNCTION inbox_delete_pings_of_deleted_inbox() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    DELETE FROM inbox_pings
    WHERE path = OLD.path
      AND recipient_pubky = (SELECT public_key FROM users WHERE id = OLD."user");
    RETURN NULL;
END
$$
"#,
    r#"
CREATE TRIGGER inbox_delete_pings_on_marker_delete
AFTER DELETE ON entries
FOR EACH ROW WHEN (OLD.path LIKE '%/.inbox')
EXECUTE FUNCTION inbox_delete_pings_of_deleted_inbox()
"#,
    r#"
-- Deleting a user deletes the pings to them. Their entries go by cascade, but
-- by then the user row the marker trigger looks up is gone already.
--
-- This trigger must fire after the cascade, which waits for sends in progress
-- to the user's inboxes, so that it deletes their pings too. It does:
-- PostgreSQL fires a table's triggers in name order, and the cascade's
-- trigger is named RI_ConstraintTrigger_..., which sorts before inbox_....
CREATE FUNCTION inbox_delete_pings_of_deleted_user() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    DELETE FROM inbox_pings WHERE recipient_pubky = OLD.public_key;
    RETURN NULL;
END
$$
"#,
    r#"
CREATE TRIGGER inbox_delete_pings_on_user_delete
AFTER DELETE ON users
FOR EACH ROW
EXECUTE FUNCTION inbox_delete_pings_of_deleted_user()
"#,
];

#[async_trait]
impl MigrationTrait for M20261201CreateInboxMigration {
    async fn up(&self, tx: &mut Transaction<'static, sqlx::Postgres>) -> anyhow::Result<()> {
        for statement in CREATE_INBOX_SCHEMA {
            sqlx::query(statement).execute(&mut **tx).await?;
        }
        Ok(())
    }

    fn name(&self) -> &str {
        "m20261201_create_inbox"
    }
}
