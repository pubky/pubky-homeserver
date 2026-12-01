use async_trait::async_trait;
use sqlx::Transaction;

use crate::persistence::sql::migration::MigrationTrait;

/// The inbox's tables: sender sessions, the replay records of their sign-ins,
/// and pending pings.
///
/// Identities are stored as z-base-32 public keys. A recipient must be a user
/// of this homeserver when a ping is sent, but pings don't reference `users`:
/// senders aren't users here, and the inbox's limits key on the text.
pub struct M20261201CreateInboxMigration;

const CREATE_INBOX_TABLES: [&str; 10] = [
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
-- Pending pings. Each (sender, recipient, path) holds at most one ping; a
-- newer submission for the path replaces it in place. The path is a storage
-- path that scopes the ping by capability; no file exists there.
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
