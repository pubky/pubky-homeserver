use async_trait::async_trait;
use sqlx::Transaction;

use crate::persistence::sql::migration::MigrationTrait;

/// The inbox's tables: sender sessions, the replay records of their sign-ins,
/// and pending pings, and the triggers that delete an inbox's pings when its
/// `.inbox` marker file or its user is deleted.
///
/// Identities are stored as z-base-32 public keys. A recipient must be a user
/// of this homeserver when a ping is sent, but pings don't reference `users`:
/// senders aren't users here, and the inbox's limits key on the text.
pub struct M20261201CreateInboxMigration;

const CREATE_INBOX_TABLES: [&str; 15] = [
    r#"
-- Sender sessions issued by POST /inbox/session.
-- Only a SHA-256 hash of each bearer token is stored.
-- expires_at is the earlier of lifetime_expires_at and 30 days after the last
-- use, so every check of expires_at also enforces the idle expiry.
CREATE TABLE inbox_sender_sessions (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    identity TEXT NOT NULL,
    token_hash BYTEA NOT NULL UNIQUE,
    -- HMAC-SHA256 of the client network and site that signed in, keyed with a
    -- secret derived from the server key. See client_ip_hash.rs.
    client_ip_hash BYTEA NOT NULL
        CONSTRAINT inbox_sender_sessions_client_ip_hash_length
        CHECK (octet_length(client_ip_hash) = 32),
    client_ip_site_hash BYTEA NOT NULL
        CONSTRAINT inbox_sender_sessions_client_ip_site_hash_length
        CHECK (octet_length(client_ip_site_hash) = 32),
    created_at TIMESTAMPTZ NOT NULL,
    lifetime_expires_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    grant_expires_at TIMESTAMPTZ NOT NULL,
    -- The grant's capabilities, as a capability list. A send needs write
    -- capability on the ping's path.
    capabilities TEXT NOT NULL,
    CONSTRAINT inbox_sender_sessions_lifetime_within_grant
        CHECK (lifetime_expires_at <= grant_expires_at),
    CONSTRAINT inbox_sender_sessions_expire_within_lifetime
        CHECK (expires_at <= lifetime_expires_at)
)
"#,
    r#"
CREATE INDEX inbox_sender_sessions_expires_at_idx ON inbox_sender_sessions (expires_at)
"#,
    r#"
-- The per-identity session limit keeps an identity's newest sessions, by id.
CREATE INDEX inbox_sender_sessions_identity_idx ON inbox_sender_sessions (identity, id)
"#,
    r#"
-- Consumed sign-in proofs. A row is only needed until the proof would fail
-- the freshness check anyway, which is its expires_at.
CREATE TABLE inbox_replay_records (
    grant_id TEXT NOT NULL,
    nonce TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (grant_id, nonce)
)
"#,
    r#"
CREATE INDEX inbox_replay_records_expires_at_idx ON inbox_replay_records (expires_at)
"#,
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
    CONSTRAINT inbox_pings_path_unique UNIQUE (sender_pubky, recipient_pubky, path)
)
"#,
    r#"
-- Fetches read a recipient's pings in receive order: acceptance time, then
-- row_id as a stable tiebreaker.
CREATE INDEX inbox_pings_receive_order_idx ON inbox_pings (recipient_pubky, received_at, row_id)
"#,
    r#"
CREATE INDEX inbox_pings_expires_at_idx ON inbox_pings (expires_at)
"#,
    r#"
-- The per-sender limit counts a sender's pending pings across all recipients.
CREATE INDEX inbox_pings_sender_idx ON inbox_pings (sender_pubky)
"#,
    r#"
-- The limits per origin IP count an origin site's pending pings, and its
-- networks' pings among them.
CREATE INDEX inbox_pings_origin_site_idx ON inbox_pings (origin_site_hash)
"#,
    r#"
-- The per-inbox limits count an inbox's pending pings, and closing an inbox
-- deletes them.
CREATE INDEX inbox_pings_inbox_idx ON inbox_pings (recipient_pubky, path)
"#,
    r#"
-- Closing an inbox, by deleting its .inbox marker file, deletes its pings in
-- the same transaction. A send locks the marker's row while it stores a ping,
-- so the deletion waits for it and removes that ping too.
CREATE FUNCTION inbox_delete_pings_of_closed_inbox() RETURNS trigger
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
CREATE TRIGGER inbox_close_on_marker_delete
AFTER DELETE ON entries
FOR EACH ROW WHEN (OLD.path LIKE '%/.inbox')
EXECUTE FUNCTION inbox_delete_pings_of_closed_inbox()
"#,
    r#"
-- Deleting a user deletes the pings to them. Their entries go by cascade, but
-- by then the user row the marker trigger looks up is gone already.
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
        for statement in CREATE_INBOX_TABLES {
            sqlx::query(statement).execute(&mut **tx).await?;
        }
        Ok(())
    }

    fn name(&self) -> &str {
        "m20261201_create_inbox"
    }
}
