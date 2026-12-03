//! Shared authentication session type.
//!
//! [`AuthSession`] is the unified enum that bridges cookie-based and grant-based
//! authentication. It is inserted into request extensions by the authentication
//! middleware and extracted by route handlers.

use pubky_common::capabilities::Capabilities;
use pubky_common::crypto::PublicKey;

use super::cookie::persistence::SessionEntity;
use super::grant::session::GrantSession;

/// Resolved authentication context — inserted into request extensions by the
/// authentication middleware. Handlers just add `auth: AuthSession` as a parameter.
#[derive(Clone, Debug)]
pub enum AuthSession {
    /// Deprecated cookie-based session.
    Cookie(SessionEntity),
    /// Grant-based bearer session.
    Grant(GrantSession),
}

impl AuthSession {
    /// Database ID of the authenticated user.
    pub(crate) fn user_id(&self) -> i32 {
        match self {
            Self::Cookie(session) => session.user_id,
            Self::Grant(session) => session.user_id,
        }
    }

    /// Capabilities regardless of auth method.
    pub fn capabilities(&self) -> &Capabilities {
        match self {
            AuthSession::Cookie(c) => &c.capabilities,
            AuthSession::Grant(b) => &b.capabilities,
        }
    }

    /// User public key regardless of auth method.
    pub fn user_key(&self) -> &PublicKey {
        match self {
            AuthSession::Cookie(c) => &c.user_pubkey,
            AuthSession::Grant(b) => &b.user_key,
        }
    }
}
