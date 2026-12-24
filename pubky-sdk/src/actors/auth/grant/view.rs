//! grant-only capability view — type-safe access to grant-specific operations.
//!
//! [`GrantSessionView`] is obtained via
//! [`PubkySession::as_grant`](crate::actors::session::core::PubkySession::as_grant).
//! The view borrows the session, so it cannot outlive it; this is what makes
//! the grant-only API impossible to misuse against a cookie session.

use pubky_common::{
    account::AccountInfo,
    auth::{grant_session_responses::GrantSessionInfo, jws::GrantId},
    encryption_keys::ScopedEncryptionKeyBundle,
};
use reqwest::Method;

use super::{CustomPopError, DelegatedGrantCredentialState, GrantCredential};
use crate::actors::session::core::PubkySession;
use crate::custom_pop::CustomPop;
use crate::errors::Result;
use crate::util::read_json_body;

// The admin API accepts quota patches up to Axum's default JSON body limit.
const MAX_QUOTA_PATCH_BYTES: usize = 2 * 1024 * 1024;
/// Both quota views include the allowed write paths. Reserve 4 KiB for other fields.
pub(super) const MAX_ACCOUNT_RESPONSE_BYTES: usize = 2 * MAX_QUOTA_PATCH_BYTES + 4 * 1024;

/// grant-only operations on a [`PubkySession`].
#[derive(Debug)]
pub struct GrantSessionView<'a> {
    session: &'a PubkySession,
    credential: &'a GrantCredential,
}

impl PubkySession {
    /// Returns a [`GrantSessionView`] if this session is grant-backed.
    ///
    /// grant-only operations (`session_info`, `account`, `delete_account`, `export_secret`,
    /// `current_bearer`, `force_refresh`, `grant_id`) live on the view.
    /// Cookie-backed sessions return `None`.
    #[must_use]
    pub fn as_grant(&self) -> Option<GrantSessionView<'_>> {
        self.try_downcast_credential::<GrantCredential>()
            .map(|c| GrantSessionView::new(self, c))
    }
}

impl<'a> GrantSessionView<'a> {
    /// Sign arbitrary JSON and return both the custom proof and its root-signed grant.
    ///
    /// Makes no network requests and does not require a fresh homeserver bearer.
    /// Applications define the data's meaning and handle freshness and replay protection.
    /// Future grant issue times are checked by the verifier using its clock-skew policy.
    ///
    /// # Errors
    /// Returns [`CustomPopError`](crate::custom_pop::CustomPopError) for expired or unusable
    /// grants, unavailable signing keys, and signing failures. Browser coordination
    /// and lifecycle failures retain their source in its `SessionState` variant.
    pub async fn create_custom_pop(
        &self,
        data: serde_json::Value,
    ) -> std::result::Result<CustomPop, CustomPopError> {
        self.credential.create_custom_pop(data).await
    }

    /// Checks, without signing, what [`Self::create_custom_pop`] checks about
    /// the grant before it signs; see
    /// [`GrantCredential::check_can_create_custom_pop`].
    pub(crate) async fn check_can_create_custom_pop(
        &self,
    ) -> std::result::Result<(), CustomPopError> {
        self.credential.check_can_create_custom_pop().await
    }

    pub(crate) const fn new(session: &'a PubkySession, credential: &'a GrantCredential) -> Self {
        Self {
            session,
            credential,
        }
    }

    /// Verified scoped keys retained by this session's grant credential.
    ///
    /// Bare grants return `None`; signed approvals return `Some`, with an empty
    /// bundle when no `e` scopes were approved. Secret tokens of signed
    /// approvals (`pubky-grant-credential-v2`) preserve the bundle; bare-grant
    /// tokens have no keys.
    ///
    /// The signer may narrow the requested scopes or decline `e`, so check the
    /// approved scopes before deriving keys. Keys stay usable after the grant
    /// expires or is revoked; see the
    /// [scoped encryption keys guide](https://github.com/pubky/pubky-homeserver/blob/main/docs/scoped-encryption-keys.md).
    ///
    /// ```no_run
    /// # use pubky::{PubkySession, StoragePath};
    /// # fn use_keys(session: &PubkySession) -> Result<(), Box<dyn std::error::Error>> {
    /// let grant = session.as_grant().expect("grant-backed session");
    /// let chat = StoragePath::new("/pub/chat/")?;
    /// if let Some(keys) = grant.encryption_keys() {
    ///     if keys.scopes().any(|scope| scope == &chat) {
    ///         let path = StoragePath::new("/pub/chat/message")?;
    ///         let key = keys.derive_for_path(&path)?; // 32 bytes, wiped on drop.
    ///     }
    /// }
    /// # Ok(()) }
    /// ```
    pub fn encryption_keys(&self) -> Option<&ScopedEncryptionKeyBundle> {
        self.credential.encryption_keys()
    }

    /// Borrow the confidential signed approval for secure browser persistence.
    ///
    /// May contain scoped secret keys. Store separately from non-secret delegated
    /// metadata. Use [`GrantCredential::restore_encryption_keys_from_approval`] for
    /// offline key recovery, or import the credential to authenticate again.
    pub fn signed_approval(&self) -> Option<&str> {
        self.credential.signed_approval()
    }

    /// The public parent grant JWS when this session holds a child grant.
    #[doc(hidden)]
    #[must_use]
    pub fn parent_grant(&self) -> Option<&str> {
        self.credential.parent_grant()
    }

    /// Returns the full grant session metadata from the homeserver.
    ///
    /// This gives access to grant-specific fields like `grant_id`,
    /// `client_id`, `token_expires_at`, and `grant_expires_at` that are
    /// not available via the shared
    /// [`PubkySession::info`](crate::actors::session::core::PubkySession::info)
    /// accessor.
    pub async fn session_info(&self) -> GrantSessionInfo {
        self.credential.state.lock().await.session.clone()
    }

    /// Fetch this user's account: storage used, whether it is disabled, and
    /// the quota that applies.
    ///
    /// Calls `GET /account`, which accepts grant sessions only. Requires
    /// **read permission on the root scope** (`/:r`, `/:rw`, ...); path-scoped
    /// sessions get `403 Forbidden` from the homeserver. A disabled user can
    /// still read it, which is how they learn why writes fail.
    ///
    /// # Errors
    /// - Propagates HTTP errors from the homeserver (`401`/`403` for invalid
    ///   auth or no read permission on the root scope).
    /// - Returns [`RequestError::Oversized`](crate::errors::RequestError::Oversized)
    ///   if the response body exceeds 4 MiB + 4 KiB.
    /// - Returns [`RequestError::Transport`](crate::errors::RequestError::Transport)
    ///   if reading the response body fails, including when the request times out.
    /// - Returns [`RequestError::DecodeJson`](crate::errors::RequestError::DecodeJson)
    ///   if the complete body cannot be decoded as [`AccountInfo`].
    pub async fn account(&self) -> Result<AccountInfo> {
        let resp = self
            .session
            .send_account_request(Method::GET, "/account")
            .await?;
        read_json_body(resp, MAX_ACCOUNT_RESPONSE_BYTES, "/account response").await
    }

    /// Delete this user's account on the homeserver.
    ///
    /// Calls `DELETE /account`, which accepts grant sessions only and requires
    /// **write permission on the root scope** (`/:rw`). The account must hold no
    /// files: the homeserver never purges them on the user's behalf, so delete
    /// every file under `/pub/` and `/priv/` first (for example with
    /// [`SessionStorage::delete`](crate::SessionStorage::delete)).
    ///
    /// On success the user row, every session, grant and grant session are gone.
    /// This [`PubkySession`] is dead: the homeserver rejects its bearer and the
    /// refresh that follows, so requests with it fail with
    /// [`Error::CredentialRefresh`](crate::errors::Error::CredentialRefresh).
    /// Drop it, and any persisted copy. Signing up again with the same key
    /// creates a fresh, empty account.
    ///
    /// Grants are signed by the key, not the account. If the key signs up
    /// again on the same homeserver, any unexpired grant issued before the
    /// delete, including a revoked one, is accepted on first use and its app
    /// signs back in. Revoke such grants again after signing up if that matters.
    ///
    /// # Errors
    /// - `401` for invalid auth, `403` without write permission on the root scope.
    /// - `409 Conflict` if files remain; the account is unchanged. Delete them
    ///   and retry.
    /// - `404` if the account no longer exists, for example after a racing delete.
    pub async fn delete_account(&self) -> Result<()> {
        self.session
            .send_account_request(Method::DELETE, "/account")
            .await?;
        Ok(())
    }

    /// Export the portable local secret material needed to restore this session.
    ///
    /// The returned token contains the grant JWS and `PoP` client secret. Treat
    /// it as a bearer-equivalent secret. Sessions with signed approvals include
    /// those approvals, even with an empty key bundle. Delivered keys remain
    /// sensitive after expiry or revocation.
    /// Delegated/browser-held `PoP` keys return `None` because the private key
    /// is intentionally not extractable.
    pub async fn export_local_secret(&self) -> Option<String> {
        self.credential.export_local_secret().await
    }

    /// Export non-secret delegated restore metadata, if this session uses a
    /// browser-held delegated `PoP` key.
    /// Scoped keys are omitted; persist [`Self::signed_approval`] separately
    /// to restore keys alongside authentication.
    pub async fn export_delegated_restore_state(&self) -> Option<DelegatedGrantCredentialState> {
        self.credential.export_delegated_restore_state().await
    }

    /// Returns the current opaque bearer for this session.
    pub async fn current_bearer(&self) -> String {
        self.credential.current_bearer().await
    }

    /// Returns the grant id (`jti`) backing this session, for callers that
    /// need to revoke or display it.
    pub async fn grant_id(&self) -> GrantId {
        self.credential.state.lock().await.grant_claims.jti.clone()
    }

    /// Refresh shared credential state if its bearer is near expiry.
    ///
    /// Browser restore calls this to keep existing handles usable.
    /// # Errors
    /// HTTP request failures during refresh arrive as
    /// [`crate::Error::CredentialRefresh`]; other error categories keep their
    /// original variants.
    #[doc(hidden)]
    pub async fn refresh_if_needed(&self) -> Result<()> {
        self.credential.refresh(self.session.client()).await
    }

    /// Attach browser coordination to this session and its existing clones.
    #[doc(hidden)]
    pub async fn coordinate(
        &self,
        coordinator: std::sync::Arc<dyn crate::GrantSessionCoordinator>,
        lease: &dyn crate::GrantSessionLease,
    ) -> Result<()> {
        self.credential.coordinate(coordinator, lease).await
    }

    /// Test/debug helper: force a refresh of the credential right now.
    ///
    /// Used by integration tests to verify that a refresh yields a new
    /// bearer. Returns the new bearer for assertions.
    ///
    /// Bypasses the proactive-refresh time check so the refresh always runs.
    ///
    /// # Errors
    /// - HTTP request failures during refresh arrive as
    ///   [`crate::Error::CredentialRefresh`]; other error categories keep their
    ///   original variants.
    #[doc(hidden)]
    pub async fn force_refresh(&self) -> Result<String> {
        if let Some(coordinator) = self.credential.coordinator().await {
            let bearer = self.credential.current_bearer().await;
            self.credential
                .refresh_shared(self.session.client(), coordinator.as_ref(), Some(&bearer))
                .await?;
            return Ok(self.credential.current_bearer().await);
        }
        // Bypass the proactive-refresh time check by setting the expiry
        // to 0; the refresh helper then always hits the network.
        self.credential.state.lock().await.session.token_expires_at = 0;
        self.credential.refresh(self.session.client()).await?;
        Ok(self.credential.state.lock().await.bearer.clone())
    }
}
