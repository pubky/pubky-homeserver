//! Grant-based session — the resolved session attached to authenticated requests.

use pubky_common::auth::jws::GrantId;
use pubky_common::capabilities::Capabilities;
use pubky_common::crypto::PublicKey;

#[cfg(test)]
use super::crypto::session_token::SessionBearer;
use super::crypto::session_token::SessionTokenHash;

/// Grant-based session data.
///
/// Constructed by [`AuthService::resolve_grant_session_by_bearer`](super::service::AuthService::resolve_grant_session_by_bearer)
/// and wrapped in [`AuthSession::Grant`](crate::client_server::auth::AuthSession::Grant)
/// by the authentication middleware.
#[derive(Clone, Debug)]
pub struct GrantSession {
    /// Database ID of the user that owns the grant.
    pub(crate) user_id: i32,
    /// User public key.
    pub user_key: PublicKey,
    /// Capabilities from the underlying grant.
    pub capabilities: Capabilities,
    /// Grant ID (for revocation).
    pub grant_id: GrantId,
    /// Parent grant whose revocation also ends this session.
    pub(crate) parent_id: Option<GrantId>,
    /// When the bearer expires (Unix seconds).
    pub token_expires_at: u64,
    /// Hash identifying the exact persisted bearer session.
    pub(super) token_hash: SessionTokenHash,
}

#[cfg(test)]
impl GrantSession {
    pub(crate) fn test(
        user_key: PublicKey,
        capabilities: Capabilities,
        grant_id: GrantId,
        token_expires_at: u64,
    ) -> Self {
        Self {
            user_id: 1,
            user_key,
            capabilities,
            grant_id,
            parent_id: None,
            token_expires_at,
            token_hash: SessionBearer::generate().hash(),
        }
    }
}
