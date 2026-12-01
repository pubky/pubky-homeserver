//! Opaque bearer tokens that identify sender sessions.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use sha2::{Digest, Sha256};

const TOKEN_BYTES: usize = 32;

/// A 256-bit random session token, encoded as unpadded Base64url.
///
/// Only the client keeps the token itself. The database stores its
/// [`SessionTokenHash`], so a database leak doesn't reveal usable tokens.
pub(crate) struct SessionToken(String);

/// SHA-256 of a session token's encoded form; the database lookup key.
pub(crate) struct SessionTokenHash([u8; 32]);

impl SessionToken {
    pub(crate) fn generate() -> Self {
        let bytes: [u8; TOKEN_BYTES] = rand::random();
        Self(URL_SAFE_NO_PAD.encode(bytes))
    }

    /// Accepts only strings with the shape of a generated token, so arbitrary
    /// input never reaches the database.
    pub(crate) fn parse(value: &str) -> Option<Self> {
        let bytes = URL_SAFE_NO_PAD.decode(value).ok()?;
        if bytes.len() != TOKEN_BYTES {
            return None;
        }
        Some(Self(value.to_owned()))
    }

    pub(crate) fn hash(&self) -> SessionTokenHash {
        SessionTokenHash(Sha256::digest(self.0.as_bytes()).into())
    }

    pub(crate) fn into_string(self) -> String {
        self.0
    }
}

impl SessionTokenHash {
    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_tokens_parse_and_differ() {
        let first = SessionToken::generate();
        let second = SessionToken::generate();

        assert!(SessionToken::parse(&first.0).is_some());
        assert_ne!(first.0, second.0);
        assert_ne!(first.hash().as_bytes(), second.hash().as_bytes());
    }

    #[test]
    fn parse_rejects_wrong_lengths_and_alphabets() {
        assert!(SessionToken::parse("").is_none());
        assert!(SessionToken::parse(&URL_SAFE_NO_PAD.encode([0u8; 31])).is_none());
        assert!(SessionToken::parse(&"!".repeat(43)).is_none());
    }
}
