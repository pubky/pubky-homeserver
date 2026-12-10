//! Validated ping values and stored ping records.

use pubky_common::{
    capabilities::{Action, Capabilities},
    crypto::PublicKey,
    inbox::inbox_directory,
    StoragePath,
};
use time::OffsetDateTime;
use uuid::Uuid;

use super::limits::{PATH_MAX_BYTES, PAYLOAD_MAX_BYTES};
use crate::{
    client_server::inbox::client_ip_hash::ClientIpHashes,
    constants::{PRIVATE_ROOT, PUBLIC_ROOT},
    persistence::sql::like_pattern::starts_with_pattern,
};

/// An inbox of a recipient: the path of a `.inbox` marker file under `/pub/`
/// or `/priv/` of at most [`PATH_MAX_BYTES`] bytes, for example
/// `/pub/example.com/.inbox`.
///
/// The recipient's app opens an inbox by writing the marker file. The path
/// scopes the inbox's pings like that file: sending needs write capability on
/// it, fetching read capability, and acknowledging write capability. Each
/// `(sender, recipient, inbox)` holds at most one pending ping, so a newer
/// ping to the same inbox replaces it. Only canonical paths are accepted, so
/// equal inboxes are equal strings.
///
/// The database's triggers that delete a closed inbox's pings match the same
/// file name; see the migration `m20261201_create_inbox`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct InboxPath(StoragePath);

#[derive(Debug, thiserror::Error)]
#[error("not the path of an inbox")]
pub(crate) struct InvalidInboxPath;

impl InboxPath {
    pub(crate) fn parse(value: &str) -> Result<Self, InvalidInboxPath> {
        let path = StoragePath::new(value).map_err(|_| InvalidInboxPath)?;
        let is_under_a_storage_root =
            value.starts_with(PUBLIC_ROOT) || value.starts_with(PRIVATE_ROOT);
        let is_a_marker_file = inbox_directory(value).is_some();
        if !is_under_a_storage_root || !is_a_marker_file || value.len() > PATH_MAX_BYTES {
            return Err(InvalidInboxPath);
        }
        Ok(Self(path))
    }

    pub(crate) fn as_str(&self) -> &str {
        self.0.as_str()
    }

    pub(crate) fn as_storage_path(&self) -> &StoragePath {
        &self.0
    }
}

/// Parses a public key as the wire format writes it: its 52 z-base-32
/// characters and nothing else.
///
/// [`PublicKey::try_from_z32`] also reads a key out of a URL or a host name.
/// Accepting those would let clients depend on forms the format doesn't
/// define.
pub(crate) fn parse_public_key(value: &str) -> Option<PublicKey> {
    let key = PublicKey::try_from_z32(value).ok()?;
    (key.z32() == value).then_some(key)
}

/// Parses a ping's revision as the homeserver writes it: a hyphenated,
/// lower-case UUID. [`Uuid::parse_str`] accepts other spellings too.
pub(crate) fn parse_revision(value: &str) -> Option<Uuid> {
    let revision = Uuid::parse_str(value).ok()?;
    (revision.to_string() == value).then_some(revision)
}

/// A position in a recipient's receive order: the time a ping was received
/// and its row id. A fetch can ask for the pings after one.
///
/// On the wire it's an opaque string, so clients only pass it back. It's the
/// receive time in microseconds since the Unix epoch, the precision
/// PostgreSQL stores, followed by `:row_id`, so it round-trips exactly and
/// stays lossless even if two pings ever share the same microsecond.
///
/// A recipient's pings get increasing receive times as long as the database
/// clock doesn't step backwards; see
/// [`create_or_replace_ping`](super::repository::create_or_replace_ping). A
/// ping that such a step puts behind a cursor is still pending, and a fetch
/// without a cursor returns it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PingCursor {
    received_at: OffsetDateTime,
    row_id: i64,
}

#[derive(Debug, thiserror::Error)]
#[error("invalid ping cursor")]
pub(crate) struct InvalidPingCursor;

impl PingCursor {
    /// The position of a ping received at `received_at` with `row_id`.
    pub(crate) const fn of(received_at: OffsetDateTime, row_id: i64) -> Self {
        Self {
            received_at,
            row_id,
        }
    }

    pub(crate) fn parse(value: &str) -> Result<Self, InvalidPingCursor> {
        let (microseconds, row_id) = value.split_once(':').ok_or(InvalidPingCursor)?;
        // No ping was received before 1970, and PostgreSQL can't compare with
        // every earlier time this type can hold.
        let microseconds: u64 = microseconds.parse().map_err(|_| InvalidPingCursor)?;
        let row_id: i64 = row_id.parse().map_err(|_| InvalidPingCursor)?;
        if row_id < 1 {
            return Err(InvalidPingCursor);
        }
        let received_at =
            OffsetDateTime::from_unix_timestamp_nanos(i128::from(microseconds) * 1_000)
                .map_err(|_| InvalidPingCursor)?;
        Ok(Self {
            received_at,
            row_id,
        })
    }

    pub(crate) const fn received_at(self) -> OffsetDateTime {
        self.received_at
    }

    pub(crate) const fn row_id(self) -> i64 {
        self.row_id
    }
}

impl std::fmt::Display for PingCursor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}:{}",
            self.received_at.unix_timestamp_nanos() / 1_000,
            self.row_id
        )
    }
}

/// Which of a recipient's pending pings a fetch asks for.
#[derive(Debug)]
pub(crate) struct FetchQuery {
    /// Only the pings in this inbox, if set.
    pub inbox: Option<InboxPath>,
    /// Only the pings received after this position, if set.
    pub after: Option<PingCursor>,
    /// At most this many pings: 1 to
    /// [`FETCH_LIMIT_MAX`](super::limits::FETCH_LIMIT_MAX).
    pub limit: u32,
}

/// The paths a session's capabilities cover for one action, in the form the
/// database filters pings by. It covers what
/// [`Capabilities::permits`] covers: a directory scope covers every path
/// inside it, and a file scope only itself.
#[derive(Debug, Default)]
pub(crate) struct PathScope {
    /// `LIKE` patterns of the directory scopes, with `\`, `_`, and `%`
    /// escaped so they match literally.
    pub directory_patterns: Vec<String>,
    /// The file scopes, matched exactly.
    pub files: Vec<String>,
}

impl PathScope {
    pub(crate) fn of(capabilities: &Capabilities, action: Action) -> Self {
        let mut scope = Self::default();
        for capability in capabilities.iter() {
            if !capability.actions().contains(&action) {
                continue;
            }
            let path = capability.scope().as_str();
            if capability.scope().is_directory() {
                scope.directory_patterns.push(starts_with_pattern(path));
            } else {
                scope.files.push(path.to_owned());
            }
        }
        scope
    }
}

/// An opaque string of 1 to [`PAYLOAD_MAX_BYTES`] UTF-8 bytes, stored and
/// delivered unchanged. The application chooses its encoding; the homeserver
/// never interprets it. A ping can also have no payload; the path alone then
/// says what's new.
pub(crate) struct PingPayload(String);

#[derive(Debug, thiserror::Error)]
pub(crate) enum InvalidPingPayload {
    /// An empty payload would be ambiguous with no payload.
    #[error("payload is empty")]
    Empty,
    /// Postgres text can't store the NUL character.
    #[error("payload contains a NUL character")]
    ContainsNul,
    #[error("payload exceeds {PAYLOAD_MAX_BYTES} bytes")]
    TooLarge,
}

impl PingPayload {
    pub(crate) fn new(value: String) -> Result<Self, InvalidPingPayload> {
        if value.is_empty() {
            return Err(InvalidPingPayload::Empty);
        }
        if value.contains('\0') {
            return Err(InvalidPingPayload::ContainsNul);
        }
        if value.len() > PAYLOAD_MAX_BYTES {
            return Err(InvalidPingPayload::TooLarge);
        }
        Ok(Self(value))
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

/// A validated ping to create or replace. The sender is whoever signed the
/// grant of its proof.
pub(crate) struct PingSubmission {
    pub sender: PublicKey,
    /// The client IP the send comes from. A new ping counts against its
    /// limits; a replacement keeps the origin of the ping it replaces.
    pub sender_origin: ClientIpHashes,
    pub recipient: PublicKey,
    pub inbox: InboxPath,
    pub payload: Option<PingPayload>,
    pub ttl_seconds: u32,
}

/// What an accepted send did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SendOutcome {
    /// The sender had no pending ping in the inbox, so the send created one.
    Created,
    /// The send replaced the sender's pending ping in the inbox.
    Replaced,
}

/// The times the service reports back to the sender of an accepted ping.
pub(crate) struct AcceptedPing {
    pub accepted_at: OffsetDateTime,
    pub expires_at: OffsetDateTime,
}

/// A pending ping as delivered to its recipient.
#[derive(sqlx::FromRow)]
pub(crate) struct PendingPing {
    pub row_id: i64,
    #[sqlx(rename = "sender_pubky")]
    pub sender: String,
    /// The path of the inbox's `.inbox` file.
    #[sqlx(rename = "path")]
    pub inbox: String,
    pub revision: Uuid,
    pub received_at: OffsetDateTime,
    pub expires_at: OffsetDateTime,
    pub payload: Option<String>,
}

/// Identifies one version of a ping the recipient has taken responsibility for.
pub(crate) struct Acknowledgment {
    pub sender: PublicKey,
    pub inbox: InboxPath,
    pub revision: Uuid,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_path_is_a_canonical_inbox_marker_path_under_pub_or_priv() {
        for path in [
            "/pub/example.com/.inbox",
            "/priv/example.com/chat/.inbox",
            "/pub/é/a b/.inbox",
            "/pub/.inbox",
        ] {
            assert!(InboxPath::parse(path).is_ok(), "{path:?}");
        }
        let longest = format!("/pub/{}/.inbox", "k".repeat(PATH_MAX_BYTES - 12));
        assert!(InboxPath::parse(&longest).is_ok());
    }

    #[test]
    fn other_paths_are_rejected() {
        let too_long = format!("/pub/{}/.inbox", "k".repeat(PATH_MAX_BYTES - 11));
        for path in [
            "",
            "pub/example.com/.inbox",
            "/pub/example.com/",
            "/pub/example.com/x",
            "/pub/example.com/x.inbox",
            "/pub/example.com/.inbox/",
            "/pub//example.com/.inbox",
            "/pub/./.inbox",
            "/pub/a/../.inbox",
            "/other/.inbox",
            "/.inbox",
            &too_long,
        ] {
            assert!(InboxPath::parse(path).is_err(), "{path:?}");
        }
    }

    #[test]
    fn payload_accepts_any_string_of_1_to_512_bytes() {
        assert!(PingPayload::new("a".to_owned()).is_ok());
        assert!(PingPayload::new("not base64!".to_owned()).is_ok());
        assert!(PingPayload::new("a".repeat(512)).is_ok());
        assert!(matches!(
            PingPayload::new(String::new()),
            Err(InvalidPingPayload::Empty)
        ));
        assert!(matches!(
            PingPayload::new("a".repeat(513)),
            Err(InvalidPingPayload::TooLarge)
        ));
    }

    #[test]
    fn payload_size_counts_utf8_bytes_not_characters() {
        // "é" is two bytes in UTF-8.
        assert!(PingPayload::new("é".repeat(256)).is_ok());
        assert!(matches!(
            PingPayload::new(format!("{}a", "é".repeat(256))),
            Err(InvalidPingPayload::TooLarge)
        ));
    }

    #[test]
    fn payload_rejects_nul_characters() {
        assert!(matches!(
            PingPayload::new("a\0b".to_owned()),
            Err(InvalidPingPayload::ContainsNul)
        ));
    }

    #[test]
    fn a_cursor_round_trips_a_receive_time_and_row_id_to_the_microsecond() {
        let received_at = time::macros::datetime!(2026-12-02 10:30:00.123_456 UTC);

        let cursor = PingCursor::of(received_at, 42).to_string();

        assert_eq!(cursor, "1796207400123456:42");
        let parsed = PingCursor::parse(&cursor).unwrap();
        assert_eq!(parsed.received_at(), received_at);
        assert_eq!(parsed.row_id(), 42);
    }

    #[test]
    fn an_invalid_cursor_is_rejected() {
        for cursor in [
            "",
            "abc",
            "1796207400123456",
            "1796207400123456:0",
            "1796207400123456:-1",
            "1796207400123456:1:2",
            "1.5:1",
            "2026-12-02T10:30:00Z",
            "9223372036854775807:1",
            // Before 1970: PostgreSQL can't compare with the earliest of them.
            "-1:1",
            "-210900000000000000:1",
        ] {
            assert!(PingCursor::parse(cursor).is_err(), "{cursor:?}");
        }
    }

    #[test]
    fn a_public_key_is_its_z_base_32_characters_and_nothing_else() {
        let key = pubky_common::crypto::Keypair::random().public_key();
        let z32 = key.z32();

        assert_eq!(parse_public_key(&z32), Some(key));
        for other_form in [
            format!("pubky{z32}"),
            format!("pubky://{z32}"),
            format!("https://{z32}"),
            format!("{z32}/pub/example.com/"),
            format!("{z32}."),
            z32.to_uppercase(),
        ] {
            assert_eq!(parse_public_key(&other_form), None, "{other_form:?}");
        }
    }

    #[test]
    fn a_revision_is_a_hyphenated_lower_case_uuid() {
        let revision = "1b4e28ba-2fa1-4d3b-a3f5-ef19b5a7633b";

        assert!(parse_revision(revision).is_some());
        for other_spelling in [
            "1B4E28BA-2FA1-4D3B-A3F5-EF19B5A7633B",
            "1b4e28ba2fa14d3ba3f5ef19b5a7633b",
            "{1b4e28ba-2fa1-4d3b-a3f5-ef19b5a7633b}",
            "urn:uuid:1b4e28ba-2fa1-4d3b-a3f5-ef19b5a7633b",
        ] {
            assert_eq!(parse_revision(other_spelling), None, "{other_spelling:?}");
        }
    }
}
