//! Auth service facade — orchestrates the full grant-based auth flow.
//!
//! Route handlers call `AuthService` methods instead of orchestrating
//! verification, persistence, and minting steps directly.

mod delegation;

use crate::persistence::sql::{signup_code::SignupCode, uexecutor, SqlDb, UnifiedExecutor};
use crate::services::user_service::{UserEntity, UserService};
use pubky_common::{
    auth::grant::GrantClaims,
    auth::grant_session_responses::{GrantKind, GrantSessionInfo, GrantSessionResponse},
    auth::jws::GrantId,
    crypto::PublicKey,
};
use sqlx::{Postgres, Transaction};
use time::Timestamp;

use super::crypto::{
    grant_verifier::{is_parent_grant, verify_grant, verify_grant_for_revocation},
    jws_crypto::JwsCompact,
    pop_verifier::{
        PopProof, PopVerificationContext, POP_MAX_AGE_SECS, POP_NONCE_GC_THRESHOLD_SECS,
    },
    session_token::SessionBearer,
};
use super::persistence::{
    grant::{GrantEntity, GrantRepository, NewGrant},
    grant_session::{GrantSessionEntity, GrantSessionRepository, NewGrantSession},
    pop_nonce::{PopNonceError, PopNonceRepository},
};
use super::service_error::AuthServiceError;
use super::session::GrantSession;
use crate::client_server::auth::{AuthRevocation, AuthSession};
use crate::services::signup_service::SignupService;

/// Default session bearer lifetime: 1 hour.
const DEFAULT_SESSION_TOKEN_LIFETIME_SECS: u64 = 3600;

/// Reserved client id for one-shot sessionless signup grants.
const SIGNUP_CLIENT_ID: &str = "pubky.signup";

/// Signup grants are single-use account creation proofs, not refresh grants.
const MAX_SIGNUP_GRANT_LIFETIME_SECS: u64 = 5 * 60;

/// Facade for all grant-based auth operations.
///
/// Constructed once and stored in `AppState`. Encapsulates the verify → persist
/// → mint pipeline so route handlers stay thin.
#[derive(Clone, Debug)]
pub struct GrantAuthService {
    sql_db: SqlDb,
    homeserver_public_key: PublicKey,
    signup_service: SignupService,
    user_service: UserService,
}

impl GrantAuthService {
    /// Creates the service from the application context.
    pub fn from_context(context: &crate::AppContext) -> Self {
        Self {
            sql_db: context.sql_db.clone(),
            homeserver_public_key: context.keypair.public_key(),
            signup_service: context.signup_service.clone(),
            user_service: context.user_service.clone(),
        }
    }

    /// Creates the service with explicit dependencies (test-only).
    #[cfg(test)]
    pub fn new(
        sql_db: SqlDb,
        homeserver_public_key: PublicKey,
        signup_service: SignupService,
        user_service: UserService,
    ) -> Self {
        Self {
            sql_db,
            homeserver_public_key,
            signup_service,
            user_service,
        }
    }

    /// The homeserver's public key (used by tests as the PoP audience).
    #[cfg(test)]
    pub fn homeserver_public_key(&self) -> pubky_common::crypto::PublicKey {
        self.homeserver_public_key.clone()
    }

    /// Verify the grant and proof, then replace its current bearer.
    pub async fn create_grant_session(
        &self,
        grant_jws: &JwsCompact,
        pop_jws: &JwsCompact,
    ) -> Result<GrantSessionResponse, AuthServiceError> {
        let grant = self.verify_grant_and_pop(grant_jws, pop_jws).await?;
        let mut tx = self.sql_db.pool().begin().await?;
        let user = self.lock_grant_owner(&grant.iss, &mut tx).await?;
        Self::require_issued_since_signup(&grant.jti, grant.iat, &user, &mut tx).await?;
        let new_grant = NewGrant::direct(&grant, user.id);
        Self::store_grant(&new_grant, uexecutor!(tx)).await?;
        self.mint_session(&grant, tx).await
    }

    /// Grant-based signup: verify → create user (all-or-nothing).
    pub async fn signup_grant_account(
        &self,
        grant_jws: &JwsCompact,
        pop_jws: &JwsCompact,
        signup_token: Option<&SignupCode>,
    ) -> Result<(), AuthServiceError> {
        let grant = self.verify_signup_grant_and_pop(grant_jws, pop_jws).await?;
        self.signup_service
            .create_new_user(&grant.iss, signup_token)
            .await?;
        Ok(())
    }

    /// Revoke with grant + PoP, even after bearer or grant expiry.
    /// Fresh proofs allow retries after revocation.
    ///
    /// A parent grant in place of the grant signs out the parent and all
    /// its children.
    pub async fn signout_with_proof(
        &self,
        grant_jws: &JwsCompact,
        pop_jws: &JwsCompact,
    ) -> Result<(), AuthServiceError> {
        if is_parent_grant(grant_jws) {
            return self.signout_parent_with_proof(grant_jws, pop_jws).await;
        }
        let grant = verify_grant_for_revocation(grant_jws)?;
        self.verify_and_track_pop(pop_jws, &grant).await?;
        let stored = self.get_grant(&grant.jti).await?;
        if stored.user_pubkey != grant.iss || stored.client_cnf_key != grant.cnf.z32() {
            return Err(AuthServiceError::GrantOwnershipMismatch);
        }
        self.revoke_grant(&grant.jti).await
    }

    /// Revoke a grant after verifying it belongs to the authenticated user.
    ///
    /// Revoking a child this way is the user's decision to remove the app, so it
    /// also blocks the app under that parent until it is reconnected.
    ///
    /// An ID the homeserver hasn't seen is recorded as revoked for this user, so
    /// a grant with that ID is refused when it's first used. Nothing else is
    /// revoked or blocked, because the homeserver can't tell what the ID was for.
    pub async fn revoke_user_grant(
        &self,
        grant_id: &GrantId,
        auth: &AuthSession,
    ) -> Result<(), AuthServiceError> {
        let user_id = auth.user_id();
        let mut tx = self.sql_db.pool().begin().await?;
        self.lock_grant_owner(auth.user_key(), &mut tx).await?;
        let stored = GrantRepository::get_by_id(grant_id, uexecutor!(tx)).await;
        match stored {
            Ok(grant) if grant.user_id == user_id => {
                Self::revoke_in_tx(&grant, true, &mut tx).await?;
            }
            Ok(_) => return Err(AuthServiceError::GrantOwnershipMismatch),
            Err(sqlx::Error::RowNotFound) => {
                Self::revoke_unseen_grant(user_id, grant_id, &mut tx).await?;
            }
            Err(e) => return Err(e.into()),
        }
        tx.commit().await?;
        Ok(())
    }

    /// Record the unseen ID and notify listeners in the same transaction.
    async fn revoke_unseen_grant(
        user_id: i32,
        grant_id: &GrantId,
        tx: &mut Transaction<'static, Postgres>,
    ) -> Result<(), sqlx::Error> {
        GrantRepository::record_revocation(user_id, grant_id, uexecutor!(*tx)).await?;
        AuthRevocation::UnseenGrant {
            user_id,
            grant_id: grant_id.clone(),
            parent_id: None,
        }
        .notify_in_transaction(uexecutor!(*tx))
        .await
    }

    /// Revoke a grant and delete all its sessions atomically.
    async fn revoke_grant(&self, grant_id: &GrantId) -> Result<(), AuthServiceError> {
        let mut tx = self.sql_db.pool().begin().await?;
        let grant = map_not_found(
            GrantRepository::get_by_id(grant_id, uexecutor!(tx)).await,
            AuthServiceError::GrantNotFound,
        )?;
        Self::revoke_in_tx(&grant, false, &mut tx).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Revoke a grant according to its stored kind and end the affected sessions.
    ///
    /// A parent takes all its children with it. `block_app` applies to a child:
    /// it blocks the app under the parent and revokes the app's current child,
    /// which may have replaced `grant`.
    async fn revoke_in_tx(
        grant: &GrantEntity,
        block_app: bool,
        tx: &mut Transaction<'static, Postgres>,
    ) -> Result<(), AuthServiceError> {
        let mut revoked = vec![grant.id.clone()];
        if let Some(parent_id) = &grant.parent_id {
            GrantRepository::get_for_update(parent_id, uexecutor!(*tx)).await?;
            if block_app {
                GrantRepository::block_app(
                    grant.user_id,
                    parent_id,
                    &grant.client_id,
                    uexecutor!(*tx),
                )
                .await?;
                let current = GrantRepository::revoke_children(
                    parent_id,
                    Some(&grant.client_id),
                    uexecutor!(*tx),
                )
                .await?;
                // `grant` is listed again when it was still the app's current child.
                revoked.extend(current.into_iter().filter(|id| id != &grant.id));
            }
        } else if grant.kind == GrantKind::Parent {
            GrantRepository::get_for_update(&grant.id, uexecutor!(*tx)).await?;
            revoked
                .extend(GrantRepository::revoke_children(&grant.id, None, uexecutor!(*tx)).await?);
            GrantRepository::delete_app_blocks_for_parent(&grant.id, uexecutor!(*tx)).await?;
        }
        GrantRepository::revoke(&grant.id, uexecutor!(*tx)).await?;
        Self::end_sessions(&revoked, tx).await
    }

    /// Delete revoked grants' sessions and queue their stream shutdown signals.
    async fn end_sessions(
        grant_ids: &[GrantId],
        tx: &mut Transaction<'static, Postgres>,
    ) -> Result<(), AuthServiceError> {
        for grant_id in grant_ids {
            GrantSessionRepository::delete_all_for_grant(grant_id, uexecutor!(*tx)).await?;
            AuthRevocation::notify_grant_in_transaction(grant_id, uexecutor!(*tx)).await?;
        }
        Ok(())
    }

    /// List all active (non-revoked, non-expired) grants for a user.
    ///
    /// A child appears only while its parent is active too.
    pub async fn list_active_grants(
        &self,
        user_id: i32,
        cursor: Option<&GrantId>,
        limit: Option<u16>,
    ) -> Result<Vec<GrantEntity>, AuthServiceError> {
        Ok(GrantRepository::list_active_for_user(
            user_id,
            cursor,
            limit,
            &mut self.sql_db.pool().into(),
        )
        .await?)
    }

    /// Return session info for a grant session.
    pub async fn get_grant_session_info(
        &self,
        session: &GrantSession,
    ) -> Result<GrantSessionInfo, AuthServiceError> {
        let grant = self.get_grant(&session.grant_id).await?;

        Ok(GrantSessionInfo {
            homeserver: self.homeserver_public_key.clone(),
            pubky: session.user_key.clone(),
            client_id: grant.client_id.clone(),
            capabilities: session.capabilities.to_vec(),
            grant_id: session.grant_id.clone(),
            token_expires_at: session.token_expires_at,
            grant_expires_at: grant.expires_at as u64,
            created_at: grant.created_at.assume_utc().unix_timestamp() as u64,
        })
    }

    /// Sign out: Revoke its grant and delete all sessions.
    pub async fn signout_grant_session(
        &self,
        session: &GrantSession,
    ) -> Result<(), AuthServiceError> {
        self.revoke_grant(&session.grant_id).await
    }

    /// Resolve an opaque bearer into a `GrantSession`.
    ///
    /// Hashes the bearer, looks up the matching session row, loads the
    /// backing grant (with JOINed user pubkey), and asserts the grant is
    /// still active.
    pub async fn resolve_grant_session_by_bearer(
        &self,
        bearer: &SessionBearer,
    ) -> Result<GrantSession, AuthServiceError> {
        let hash = bearer.hash();
        let session = map_not_found(
            GrantSessionRepository::get_by_token_hash(&hash, &mut self.sql_db.pool().into()).await,
            AuthServiceError::SessionNotFound,
        )?;

        let grant = self.validate_active_grant_session_entity(&session).await?;

        Ok(GrantSession {
            user_id: grant.user_id,
            user_key: grant.user_pubkey.clone(),
            capabilities: grant.capabilities,
            grant_id: session.grant_id,
            parent_id: grant.parent_id,
            token_expires_at: session.expires_at as u64,
            token_hash: session.token_hash,
        })
    }

    /// Check that the session has root capability.
    pub fn require_root_capability(auth: &AuthSession) -> Result<(), AuthServiceError> {
        if auth.capabilities().iter().any(|cap| cap.is_root()) {
            Ok(())
        } else {
            Err(AuthServiceError::RootCapabilityRequired)
        }
    }

    // ── Private helpers ─────────────────────────────────────────────────

    /// Recheck that this exact bearer session row still exists before opening
    /// a private long-lived stream.
    pub(crate) async fn validate_active_grant_session(
        &self,
        session: &GrantSession,
    ) -> Result<GrantEntity, AuthServiceError> {
        let persisted = map_not_found(
            GrantSessionRepository::get_by_token_hash(
                &session.token_hash,
                &mut self.sql_db.pool().into(),
            )
            .await,
            AuthServiceError::SessionNotFound,
        )?;

        if persisted.grant_id != session.grant_id {
            return Err(AuthServiceError::SessionNotFound);
        }

        self.validate_active_grant_session_entity(&persisted).await
    }

    async fn validate_active_grant_session_entity(
        &self,
        session: &GrantSessionEntity,
    ) -> Result<GrantEntity, AuthServiceError> {
        let now = Timestamp::now().as_seconds();
        if session.expires_at <= now {
            return Err(AuthServiceError::SessionExpired);
        }

        let grant = self.get_grant(&session.grant_id).await?;
        grant.require_active(now)?;
        if let Some(parent_id) = &grant.parent_id {
            let parent = map_not_found(
                GrantRepository::get_parent_state(
                    grant.user_id,
                    parent_id,
                    &grant.client_id,
                    &mut self.sql_db.pool().into(),
                )
                .await,
                AuthServiceError::GrantNotFound,
            )?;
            parent.require_active(now)?;
            if parent.app_blocked {
                return Err(AuthServiceError::AppBlocked);
            }
        }
        Ok(grant)
    }

    /// Shared verification pipeline: verify grant → check revocation → verify PoP → check nonce.
    async fn verify_grant_and_pop(
        &self,
        grant_jws: &JwsCompact,
        pop_jws: &JwsCompact,
    ) -> Result<GrantClaims, AuthServiceError> {
        let grant = self.verify_grant(grant_jws)?;
        self.check_grant_not_revoked(&grant).await?;
        self.verify_and_track_pop(pop_jws, &grant).await?;
        Ok(grant)
    }

    /// Signup grants use the grant + PoP wire shape but are never persisted.
    async fn verify_signup_grant_and_pop(
        &self,
        grant_jws: &JwsCompact,
        pop_jws: &JwsCompact,
    ) -> Result<GrantClaims, AuthServiceError> {
        let grant = self.verify_grant(grant_jws)?;
        Self::require_signup_client_id(&grant)?;
        Self::require_root_capability_claim(&grant)?;
        Self::require_short_signup_lifetime(&grant)?;
        self.verify_and_track_pop(pop_jws, &grant).await?;
        Ok(grant)
    }

    fn require_signup_client_id(grant: &GrantClaims) -> Result<(), AuthServiceError> {
        if grant.client_id.as_str() == SIGNUP_CLIENT_ID {
            return Ok(());
        }
        Err(AuthServiceError::InvalidSignupGrant(
            "signup grants must use client_id pubky.signup".into(),
        ))
    }

    fn require_root_capability_claim(grant: &GrantClaims) -> Result<(), AuthServiceError> {
        if grant.caps.iter().any(|cap| cap.is_root()) {
            return Ok(());
        }
        Err(AuthServiceError::RootCapabilityRequired)
    }

    fn require_short_signup_lifetime(grant: &GrantClaims) -> Result<(), AuthServiceError> {
        let now = Timestamp::now().as_seconds() as u64;
        if grant.iat > now + POP_MAX_AGE_SECS {
            return Err(AuthServiceError::InvalidSignupGrant(
                "signup grant iat is too far in the future".into(),
            ));
        }
        if grant.exp.saturating_sub(grant.iat) > MAX_SIGNUP_GRANT_LIFETIME_SECS {
            return Err(AuthServiceError::InvalidSignupGrant(
                "signup grant lifetime exceeds 5 minutes".into(),
            ));
        }
        Ok(())
    }

    /// Look up a grant by ID. Returns `GrantNotFound` if missing.
    async fn get_grant(&self, grant_id: &GrantId) -> Result<GrantEntity, AuthServiceError> {
        map_not_found(
            GrantRepository::get_by_id(grant_id, &mut self.sql_db.pool().into()).await,
            AuthServiceError::GrantNotFound,
        )
    }

    /// Verify the grant JWS signature, type header, and expiry.
    fn verify_grant(&self, compact: &JwsCompact) -> Result<GrantClaims, AuthServiceError> {
        Ok(verify_grant(compact)?)
    }

    /// Serialize first use and revocation even before the grant has a row to lock.
    async fn lock_grant_owner(
        &self,
        owner: &PublicKey,
        tx: &mut Transaction<'static, Postgres>,
    ) -> Result<UserEntity, AuthServiceError> {
        map_not_found(
            self.user_service
                .get_for_no_key_update(owner, uexecutor!(*tx))
                .await,
            AuthServiceError::UserNotFound,
        )
    }

    /// Verify the PoP proof signature, audience, grant binding, and timestamp window,
    /// then record its nonce so the proof can't be replayed.
    async fn verify_and_track_pop(
        &self,
        compact: &JwsCompact,
        grant: &GrantClaims,
    ) -> Result<(), AuthServiceError> {
        let hs_pubkey_z32 = self.homeserver_public_key.z32();
        let context = PopVerificationContext {
            cnf_key: &grant.cnf,
            expected_audience: &hs_pubkey_z32,
            expected_grant_id: &grant.jti,
        };
        let pop = PopProof::verify(compact, &context)?;
        self.check_nonce_replay(&pop).await
    }

    /// Reject replayed PoP nonces. Garbage-collects expired nonces first.
    async fn check_nonce_replay(&self, pop: &PopProof) -> Result<(), AuthServiceError> {
        if let Err(e) = PopNonceRepository::garbage_collect(
            POP_NONCE_GC_THRESHOLD_SECS,
            &mut self.sql_db.pool().into(),
        )
        .await
        {
            tracing::warn!("PoP nonce garbage collection failed: {e}");
        }

        PopNonceRepository::check_and_track(&pop.nonce, &mut self.sql_db.pool().into())
            .await
            .map_err(|e| match e {
                PopNonceError::AlreadyUsed => AuthServiceError::NonceReplay,
                PopNonceError::Internal(e) => AuthServiceError::Internal(e),
            })
    }

    /// Refuse a grant on first use if it was signed before its owner's
    /// current account was created.
    ///
    /// Deleting an account removes its grants and their revocations with it, so
    /// once the same key signs up again, an old grant, revoked or not, would
    /// pass as a first use. Comparing `iat` with the signup time refuses it
    /// without keeping anything about the deleted account. [`POP_MAX_AGE_SECS`]
    /// of slack covers a signer clock behind the homeserver's, so a sign-in
    /// right after signup still works. A grant this account already stored
    /// keeps working: the row is only looked up when the times disagree.
    async fn require_issued_since_signup(
        grant_id: &GrantId,
        iat: u64,
        user: &UserEntity,
        tx: &mut Transaction<'static, Postgres>,
    ) -> Result<(), AuthServiceError> {
        let signed_up_at = user.created_at.as_utc().unix_timestamp();
        let iat = i64::try_from(iat).unwrap_or(i64::MAX);
        if iat.saturating_add(POP_MAX_AGE_SECS as i64) >= signed_up_at {
            return Ok(());
        }
        match GrantRepository::get_by_id(grant_id, uexecutor!(*tx)).await {
            Ok(stored) if stored.user_id == user.id => Ok(()),
            Ok(_) | Err(sqlx::Error::RowNotFound) => Err(AuthServiceError::GrantPredatesAccount),
            Err(e) => Err(e.into()),
        }
    }

    /// Verify the grant has not been revoked. A not-yet-stored grant passes (first use).
    async fn check_grant_not_revoked(&self, grant: &GrantClaims) -> Result<(), AuthServiceError> {
        let is_revoked = GrantRepository::is_revoked(&grant.jti, &mut self.sql_db.pool().into())
            .await
            .or_else(|e| match e {
                sqlx::Error::RowNotFound => Ok(false),
                other => Err(AuthServiceError::Internal(other)),
            })?;
        if is_revoked {
            return Err(AuthServiceError::GrantRevoked);
        }
        Ok(())
    }

    /// Record a grant on first use, lock it, and return its current state.
    ///
    /// Sessions take their user and capabilities from the stored row, and an
    /// existing row for the same client-chosen ID is kept. Refuse a grant that
    /// row doesn't describe, so a grant ID can't be reused by another user or
    /// re-signed with other claims. The capability list is compared as signed:
    /// parsing canonicalizes each entry's actions, so the stored list round-trips
    /// unchanged.
    async fn store_grant<'a>(
        new_grant: &NewGrant,
        executor: &mut UnifiedExecutor<'a>,
    ) -> Result<GrantEntity, AuthServiceError> {
        GrantRepository::create(new_grant, executor).await?;
        let stored = GrantRepository::get_for_update(&new_grant.id, executor).await?;
        if !stored.has_same_claims(new_grant) {
            return Err(AuthServiceError::GrantClaimsMismatch);
        }
        Ok(stored)
    }

    /// Replace the bearer and commit the grant registration and session together.
    async fn mint_session(
        &self,
        grant: &GrantClaims,
        mut tx: Transaction<'static, Postgres>,
    ) -> Result<GrantSessionResponse, AuthServiceError> {
        let now = Timestamp::now().as_seconds() as u64;
        let expires_at = (now + DEFAULT_SESSION_TOKEN_LIFETIME_SECS).min(grant.exp);
        let bearer = SessionBearer::generate();
        let token_hash = bearer.hash();

        let new_session = NewGrantSession {
            token_hash,
            grant_id: grant.jti.clone(),
            expires_at,
        };
        GrantSessionRepository::replace_in_tx(&new_session, &mut tx).await?;
        tx.commit().await?;
        Ok(GrantSessionResponse {
            token: bearer.into_string(),
            session: GrantSessionInfo {
                homeserver: self.homeserver_public_key.clone(),
                pubky: grant.iss.clone(),
                client_id: grant.client_id.clone(),
                capabilities: grant.caps.clone(),
                grant_id: grant.jti.clone(),
                token_expires_at: expires_at,
                grant_expires_at: grant.exp,
                created_at: now,
            },
        })
    }
}

/// Map a `sqlx::Error::RowNotFound` to a specific domain error.
fn map_not_found<T>(
    result: Result<T, sqlx::Error>,
    not_found_err: AuthServiceError,
) -> Result<T, AuthServiceError> {
    result.map_err(|e| match e {
        sqlx::Error::RowNotFound => not_found_err,
        other => AuthServiceError::Internal(other),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::observability::Metrics;
    use crate::persistence::sql::{signup_code::SignupCode, SqlDb};
    use crate::shared::quota::UserQuota;
    use crate::SignupMode;
    use pubky_common::{
        auth::{
            jws::{ClientId, GrantId, PopNonce, GRANT_JWS_TYP, POP_JWS_TYP},
            pop::PopProofClaims,
        },
        capabilities::{Capabilities, Capability},
        crypto::{Keypair, PublicKey},
    };

    // ── Helpers ─────────────────────────────────────────────────────

    pub(super) async fn test_service() -> GrantAuthService {
        test_service_with_signup_mode(SignupMode::Open).await
    }

    async fn test_service_with_signup_mode(signup_mode: SignupMode) -> GrantAuthService {
        let db = SqlDb::test().await;
        let hs_kp = Keypair::random();
        let user_service = crate::services::user_service::UserService::new(db.clone());
        let signup_service = SignupService::new(
            db.clone(),
            signup_mode,
            user_service.clone(),
            Metrics::new().unwrap(),
        );
        GrantAuthService::new(db, hs_kp.public_key(), signup_service, user_service)
    }

    /// A grant session for a fresh user holding `caps`.
    fn session_with(caps: Capabilities) -> AuthSession {
        AuthSession::Grant(GrantSession::test(
            Keypair::random().public_key(),
            caps,
            GrantId::generate(),
            0,
        ))
    }

    pub(super) async fn create_test_user(service: &GrantAuthService) -> (Keypair, i32) {
        let kp = Keypair::random();
        let user = service.user_service.create(&kp.public_key()).await.unwrap();
        (kp, user.id)
    }

    pub(super) fn sign_grant(
        user_kp: &Keypair,
        client_kp: &Keypair,
        hs_pubkey: &PublicKey,
    ) -> (JwsCompact, JwsCompact, GrantClaims) {
        sign_grant_with_client_id(user_kp, client_kp, hs_pubkey, "test.app", 3600)
    }

    fn sign_signup_grant(
        user_kp: &Keypair,
        client_kp: &Keypair,
        hs_pubkey: &PublicKey,
    ) -> (JwsCompact, JwsCompact, GrantClaims) {
        sign_grant_with_client_id(
            user_kp,
            client_kp,
            hs_pubkey,
            SIGNUP_CLIENT_ID,
            MAX_SIGNUP_GRANT_LIFETIME_SECS,
        )
    }

    fn sign_grant_with_client_id(
        user_kp: &Keypair,
        client_kp: &Keypair,
        hs_pubkey: &PublicKey,
        client_id: &str,
        lifetime_secs: u64,
    ) -> (JwsCompact, JwsCompact, GrantClaims) {
        let now = Timestamp::now().as_seconds() as u64;
        let raw_grant = GrantClaims {
            iss: user_kp.public_key(),
            client_id: ClientId::new(client_id).unwrap(),
            caps: vec![Capability::root()],
            cnf: client_kp.public_key(),
            jti: GrantId::generate(),
            iat: now,
            exp: now + lifetime_secs,
        };
        let (grant_jws, pop_jws) = sign_grant_claims(user_kp, client_kp, hs_pubkey, &raw_grant);
        (grant_jws, pop_jws, raw_grant)
    }

    /// Sign `raw_grant` as the user and a fresh PoP proof for it as the client.
    fn sign_grant_claims(
        user_kp: &Keypair,
        client_kp: &Keypair,
        hs_pubkey: &PublicKey,
        raw_grant: &GrantClaims,
    ) -> (JwsCompact, JwsCompact) {
        let grant_jws = sign_jws(user_kp, GRANT_JWS_TYP, raw_grant);

        let pop_claims = PopProofClaims {
            aud: hs_pubkey.clone(),
            gid: raw_grant.jti.clone(),
            nonce: PopNonce::generate(),
            iat: Timestamp::now().as_seconds() as u64,
        };
        let pop_jws = sign_jws(client_kp, POP_JWS_TYP, &pop_claims);

        (grant_jws, pop_jws)
    }

    pub(super) fn sign_jws<T: serde::Serialize>(kp: &Keypair, typ: &str, claims: &T) -> JwsCompact {
        let token = pubky_common::auth::jws::sign_jws(kp, typ, claims);
        JwsCompact::parse(&token).unwrap()
    }

    pub(super) fn pop_for(
        service: &GrantAuthService,
        key: &Keypair,
        grant_id: &GrantId,
    ) -> JwsCompact {
        sign_jws(
            key,
            POP_JWS_TYP,
            &PopProofClaims {
                aud: service.homeserver_public_key(),
                gid: grant_id.clone(),
                nonce: PopNonce::generate(),
                iat: Timestamp::now().as_seconds() as u64,
            },
        )
    }

    // ── create_grant_session ────────────────────────────────────────

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn create_grant_session_happy_path() {
        let service = test_service().await;
        let (user_kp, _user_id) = create_test_user(&service).await;
        let client_kp = Keypair::random();
        let (grant_jws, pop_jws, _) =
            sign_grant(&user_kp, &client_kp, &service.homeserver_public_key());

        let response = service
            .create_grant_session(&grant_jws, &pop_jws)
            .await
            .unwrap();
        assert!(!response.token.is_empty());
        assert_eq!(response.session.pubky, user_kp.public_key());
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn create_grant_session_user_not_found() {
        let service = test_service().await;
        let user_kp = Keypair::random(); // user not created
        let client_kp = Keypair::random();
        let (grant_jws, pop_jws, _) =
            sign_grant(&user_kp, &client_kp, &service.homeserver_public_key());

        let err = service
            .create_grant_session(&grant_jws, &pop_jws)
            .await
            .unwrap_err();
        assert!(matches!(err, AuthServiceError::UserNotFound));
    }

    /// A grant signed before the account existed was made for an earlier
    /// account with the same key, deleted since, so it must not sign in. One
    /// signed within the clock-skew allowance of signup still does.
    #[tokio::test]
    #[pubky_test_utils::test]
    async fn create_grant_session_refuses_grants_older_than_the_account() {
        let service = test_service().await;
        let (user_kp, _user_id) = create_test_user(&service).await;
        let hs_pubkey = service.homeserver_public_key();
        let now = Timestamp::now().as_seconds() as u64;

        for (age, accepted) in [
            (POP_MAX_AGE_SECS + 60, false),
            (POP_MAX_AGE_SECS - 60, true),
        ] {
            let client_kp = Keypair::random();
            let grant = GrantClaims {
                iss: user_kp.public_key(),
                client_id: ClientId::new("test.app").unwrap(),
                caps: vec![Capability::root()],
                cnf: client_kp.public_key(),
                jti: GrantId::generate(),
                iat: now - age,
                exp: now + 3600,
            };
            let (grant_jws, pop_jws) = sign_grant_claims(&user_kp, &client_kp, &hs_pubkey, &grant);
            let result = service.create_grant_session(&grant_jws, &pop_jws).await;
            if accepted {
                result.unwrap();
            } else {
                let err = result.unwrap_err();
                assert!(
                    matches!(err, AuthServiceError::GrantPredatesAccount),
                    "{err:?}"
                );
            }
        }
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn create_grant_session_invalid_grant_signature() {
        let service = test_service().await;
        let (user_kp, _) = create_test_user(&service).await;
        let client_kp = Keypair::random();
        let wrong_signer = Keypair::random();

        // Sign grant with wrong key
        let (_, pop_jws, _) = sign_grant(&user_kp, &client_kp, &service.homeserver_public_key());
        let now = Timestamp::now().as_seconds() as u64;
        let raw_grant = GrantClaims {
            iss: user_kp.public_key(),
            client_id: ClientId::new("test.app").unwrap(),
            caps: vec![Capability::root()],
            cnf: client_kp.public_key(),
            jti: GrantId::generate(),
            iat: now,
            exp: now + 3600,
        };
        let bad_grant_jws = sign_jws(&wrong_signer, GRANT_JWS_TYP, &raw_grant);

        let err = service
            .create_grant_session(&bad_grant_jws, &pop_jws)
            .await
            .unwrap_err();
        assert!(matches!(err, AuthServiceError::InvalidGrant(_)));
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn create_grant_session_nonce_replay() {
        let service = test_service().await;
        let (user_kp, _) = create_test_user(&service).await;
        let client_kp = Keypair::random();
        let hs_pubkey = service.homeserver_public_key();

        // Create a shared PoP nonce for replay
        let now = Timestamp::now().as_seconds() as u64;
        let grant_id = GrantId::generate();
        let shared_nonce = PopNonce::generate();

        let raw_grant = GrantClaims {
            iss: user_kp.public_key(),
            client_id: ClientId::new("test.app").unwrap(),
            caps: vec![Capability::root()],
            cnf: client_kp.public_key(),
            jti: grant_id.clone(),
            iat: now,
            exp: now + 3600,
        };
        let grant_jws = sign_jws(&user_kp, GRANT_JWS_TYP, &raw_grant);

        let pop_claims = PopProofClaims {
            aud: hs_pubkey.clone(),
            gid: grant_id.clone(),
            nonce: shared_nonce.clone(),
            iat: now,
        };
        let pop_jws = sign_jws(&client_kp, POP_JWS_TYP, &pop_claims);

        // First call succeeds
        service
            .create_grant_session(&grant_jws, &pop_jws)
            .await
            .unwrap();

        // Second call with same nonce fails
        let err = service
            .create_grant_session(&grant_jws, &pop_jws)
            .await
            .unwrap_err();
        assert!(matches!(err, AuthServiceError::NonceReplay));
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn create_grant_session_rejects_grant_id_owned_by_another_user() {
        let service = test_service().await;
        let (owner_kp, owner_id) = create_test_user(&service).await;
        let (attacker_kp, _) = create_test_user(&service).await;
        let hs_pubkey = service.homeserver_public_key();

        let (grant_jws, pop_jws, owner_grant) =
            sign_grant(&owner_kp, &Keypair::random(), &hs_pubkey);
        let owner_session = service
            .create_grant_session(&grant_jws, &pop_jws)
            .await
            .unwrap();

        // The attacker signs their own grant and PoP, reusing only the owner's grant ID.
        let attacker_client_kp = Keypair::random();
        let attacker_grant = GrantClaims {
            iss: attacker_kp.public_key(),
            cnf: attacker_client_kp.public_key(),
            ..owner_grant.clone()
        };
        let (grant_jws, pop_jws) = sign_grant_claims(
            &attacker_kp,
            &attacker_client_kp,
            &hs_pubkey,
            &attacker_grant,
        );
        let err = service
            .create_grant_session(&grant_jws, &pop_jws)
            .await
            .unwrap_err();
        assert!(matches!(err, AuthServiceError::GrantClaimsMismatch));

        // The owner's bearer and stored grant are untouched.
        let session = service
            .resolve_grant_session_by_bearer(&SessionBearer::parse(&owner_session.token).unwrap())
            .await
            .unwrap();
        assert_eq!(session.user_key, owner_kp.public_key());
        let stored = service.get_grant(&owner_grant.jti).await.unwrap();
        assert_eq!(stored.user_id, owner_id);
        assert_eq!(stored.client_cnf_key, owner_grant.cnf.z32());
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn create_grant_session_rejects_changed_claims_from_same_user() {
        let service = test_service().await;
        let (user_kp, _) = create_test_user(&service).await;
        let client_kp = Keypair::random();
        let hs_pubkey = service.homeserver_public_key();

        let (grant_jws, pop_jws, original) = sign_grant(&user_kp, &client_kp, &hs_pubkey);
        service
            .create_grant_session(&grant_jws, &pop_jws)
            .await
            .unwrap();

        let narrower_caps = GrantClaims {
            caps: vec![Capability::read("/pub/").unwrap()],
            ..original.clone()
        };
        let other_client_id = GrantClaims {
            client_id: ClientId::new("other.app").unwrap(),
            ..original.clone()
        };
        let issued_earlier = GrantClaims {
            iat: original.iat - 1,
            ..original.clone()
        };
        let longer_lived = GrantClaims {
            exp: original.exp + 1,
            ..original.clone()
        };
        let new_client_kp = Keypair::random();
        let rebound = GrantClaims {
            cnf: new_client_kp.public_key(),
            ..original.clone()
        };
        for (changed, pop_signer) in [
            (narrower_caps, &client_kp),
            (other_client_id, &client_kp),
            (issued_earlier, &client_kp),
            (longer_lived, &client_kp),
            (rebound, &new_client_kp),
        ] {
            let (grant_jws, pop_jws) =
                sign_grant_claims(&user_kp, pop_signer, &hs_pubkey, &changed);
            let err = service
                .create_grant_session(&grant_jws, &pop_jws)
                .await
                .unwrap_err();
            assert!(matches!(err, AuthServiceError::GrantClaimsMismatch));
        }
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn create_grant_session_allows_re_exchanging_the_same_grant() {
        let service = test_service().await;
        let (user_kp, _) = create_test_user(&service).await;
        let client_kp = Keypair::random();
        let hs_pubkey = service.homeserver_public_key();

        // Unsorted and duplicated capabilities must still match their stored form.
        let now = Timestamp::now().as_seconds() as u64;
        let raw_grant = GrantClaims {
            iss: user_kp.public_key(),
            client_id: ClientId::new("test.app").unwrap(),
            caps: vec![
                Capability::write("/pub/b/").unwrap(),
                Capability::read("/pub/a/").unwrap(),
                Capability::write("/pub/a/").unwrap(),
                Capability::read("/pub/a/").unwrap(),
            ],
            cnf: client_kp.public_key(),
            jti: GrantId::generate(),
            iat: now,
            exp: now + 3600,
        };
        let (grant_jws, pop_jws) = sign_grant_claims(&user_kp, &client_kp, &hs_pubkey, &raw_grant);
        let first = service
            .create_grant_session(&grant_jws, &pop_jws)
            .await
            .unwrap();

        let (grant_jws, pop_jws) = sign_grant_claims(&user_kp, &client_kp, &hs_pubkey, &raw_grant);
        let second = service
            .create_grant_session(&grant_jws, &pop_jws)
            .await
            .unwrap();
        assert_ne!(first.token, second.token);

        let session = service
            .resolve_grant_session_by_bearer(&SessionBearer::parse(&second.token).unwrap())
            .await
            .unwrap();
        assert_eq!(session.user_key, user_kp.public_key());
        assert_eq!(session.capabilities, Capabilities::from(raw_grant.caps));
    }

    // ── signup_grant_account ────────────────────────────────────────

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn signup_grant_account_open_mode() {
        let service = test_service().await;
        let user_kp = Keypair::random();
        let client_kp = Keypair::random();
        let (grant_jws, pop_jws, _) =
            sign_signup_grant(&user_kp, &client_kp, &service.homeserver_public_key());

        service
            .signup_grant_account(&grant_jws, &pop_jws, None)
            .await
            .unwrap();
        let user = service
            .user_service
            .get(&user_kp.public_key())
            .await
            .unwrap();
        assert_eq!(user.public_key, user_kp.public_key());
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn signup_grant_account_user_already_exists() {
        let service = test_service().await;
        let (user_kp, _) = create_test_user(&service).await;
        let client_kp = Keypair::random();
        let (grant_jws, pop_jws, _) =
            sign_signup_grant(&user_kp, &client_kp, &service.homeserver_public_key());

        let err = service
            .signup_grant_account(&grant_jws, &pop_jws, None)
            .await
            .unwrap_err();
        assert!(matches!(err, AuthServiceError::UserAlreadyExists));
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn signup_grant_account_token_required_happy_path() {
        let service = test_service_with_signup_mode(SignupMode::TokenRequired).await;
        let user_kp = Keypair::random();
        let client_kp = Keypair::random();
        let (grant_jws, pop_jws, _) =
            sign_signup_grant(&user_kp, &client_kp, &service.homeserver_public_key());

        let code_id = service
            .signup_service
            .create_token(&UserQuota::default())
            .await
            .unwrap()
            .id;

        service
            .signup_grant_account(&grant_jws, &pop_jws, Some(&code_id))
            .await
            .unwrap();

        let consumed = service.signup_service.get_token(&code_id).await.unwrap();
        assert_eq!(consumed.used_by, Some(user_kp.public_key()));
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn signup_grant_account_token_required_missing_token() {
        let service = test_service_with_signup_mode(SignupMode::TokenRequired).await;
        let user_kp = Keypair::random();
        let client_kp = Keypair::random();
        let (grant_jws, pop_jws, _) =
            sign_signup_grant(&user_kp, &client_kp, &service.homeserver_public_key());

        let err = service
            .signup_grant_account(&grant_jws, &pop_jws, None)
            .await
            .unwrap_err();
        assert!(matches!(err, AuthServiceError::SignupTokenRequired));
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn signup_grant_account_token_required_unknown_token() {
        let service = test_service_with_signup_mode(SignupMode::TokenRequired).await;
        let user_kp = Keypair::random();
        let client_kp = Keypair::random();
        let (grant_jws, pop_jws, _) =
            sign_signup_grant(&user_kp, &client_kp, &service.homeserver_public_key());

        // Well-formed but never inserted into the DB.
        let unknown = SignupCode::random();

        let err = service
            .signup_grant_account(&grant_jws, &pop_jws, Some(&unknown))
            .await
            .unwrap_err();
        assert!(matches!(err, AuthServiceError::InvalidSignupToken));
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn signup_grant_account_token_required_already_used() {
        let service = test_service_with_signup_mode(SignupMode::TokenRequired).await;
        let user_kp = Keypair::random();
        let client_kp = Keypair::random();
        let (grant_jws, pop_jws, _) =
            sign_signup_grant(&user_kp, &client_kp, &service.homeserver_public_key());

        let code_id = service
            .signup_service
            .create_token(&UserQuota::default())
            .await
            .unwrap()
            .id;
        let prior_user = Keypair::random().public_key();
        service
            .signup_service
            .mark_token_used(&code_id, &prior_user)
            .await
            .unwrap();

        let err = service
            .signup_grant_account(&grant_jws, &pop_jws, Some(&code_id))
            .await
            .unwrap_err();
        assert!(matches!(err, AuthServiceError::SignupTokenAlreadyUsed));
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn signup_grant_account_rejects_wrong_client_id() {
        let service = test_service().await;
        let user_kp = Keypair::random();
        let client_kp = Keypair::random();
        let (grant_jws, pop_jws, _) = sign_grant_with_client_id(
            &user_kp,
            &client_kp,
            &service.homeserver_public_key(),
            "test.app",
            MAX_SIGNUP_GRANT_LIFETIME_SECS,
        );

        let err = service
            .signup_grant_account(&grant_jws, &pop_jws, None)
            .await
            .unwrap_err();
        assert!(matches!(err, AuthServiceError::InvalidSignupGrant(_)));
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn signup_grant_account_rejects_long_lifetime() {
        let service = test_service().await;
        let user_kp = Keypair::random();
        let client_kp = Keypair::random();
        let (grant_jws, pop_jws, _) = sign_grant_with_client_id(
            &user_kp,
            &client_kp,
            &service.homeserver_public_key(),
            SIGNUP_CLIENT_ID,
            MAX_SIGNUP_GRANT_LIFETIME_SECS + 1,
        );

        let err = service
            .signup_grant_account(&grant_jws, &pop_jws, None)
            .await
            .unwrap_err();
        assert!(matches!(err, AuthServiceError::InvalidSignupGrant(_)));
    }

    // ── revoke_grant + resolve_grant_session_by_bearer ───────────────

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn resolve_grant_session_happy_path() {
        let service = test_service().await;
        let (user_kp, _) = create_test_user(&service).await;
        let client_kp = Keypair::random();
        let (grant_jws, pop_jws, raw_grant) =
            sign_grant(&user_kp, &client_kp, &service.homeserver_public_key());

        let response = service
            .create_grant_session(&grant_jws, &pop_jws)
            .await
            .unwrap();

        let session = service
            .resolve_grant_session_by_bearer(&SessionBearer::parse(&response.token).unwrap())
            .await
            .unwrap();

        assert_eq!(session.user_key, user_kp.public_key());
        assert_eq!(session.grant_id, raw_grant.jti);
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn validate_active_grant_session_rejects_rotated_bearer() {
        let service = test_service().await;
        let (user_kp, _) = create_test_user(&service).await;
        let client_kp = Keypair::random();
        let (grant_jws, pop_jws, raw_grant) =
            sign_grant(&user_kp, &client_kp, &service.homeserver_public_key());

        let response = service
            .create_grant_session(&grant_jws, &pop_jws)
            .await
            .unwrap();
        let session = service
            .resolve_grant_session_by_bearer(&SessionBearer::parse(&response.token).unwrap())
            .await
            .unwrap();

        service
            .validate_active_grant_session(&session)
            .await
            .unwrap();

        let tx = service.sql_db.pool().begin().await.unwrap();
        service.mint_session(&raw_grant, tx).await.unwrap();

        let err = service
            .validate_active_grant_session(&session)
            .await
            .unwrap_err();
        assert!(matches!(err, AuthServiceError::SessionNotFound));
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn resolve_grant_session_after_revoke() {
        let service = test_service().await;
        let (user_kp, _) = create_test_user(&service).await;
        let client_kp = Keypair::random();
        let (grant_jws, pop_jws, raw_grant) =
            sign_grant(&user_kp, &client_kp, &service.homeserver_public_key());

        let response = service
            .create_grant_session(&grant_jws, &pop_jws)
            .await
            .unwrap();
        service.revoke_grant(&raw_grant.jti).await.unwrap();

        let err = service
            .resolve_grant_session_by_bearer(&SessionBearer::parse(&response.token).unwrap())
            .await
            .unwrap_err();
        // Session was deleted by revoke_grant, so SessionNotFound (or GrantRevoked depending on timing)
        assert!(matches!(
            err,
            AuthServiceError::SessionNotFound | AuthServiceError::GrantRevoked
        ));
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn resolve_grant_session_missing_session() {
        let service = test_service().await;

        // A well-formed but unrecognized bearer must resolve to SessionNotFound.
        let unknown = SessionBearer::parse("abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG").unwrap();
        let err = service
            .resolve_grant_session_by_bearer(&unknown)
            .await
            .unwrap_err();
        assert!(matches!(err, AuthServiceError::SessionNotFound));
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn resolve_grant_session_expired_session() {
        let service = test_service().await;
        let (user_kp, _) = create_test_user(&service).await;
        let client_kp = Keypair::random();
        let (grant_jws, pop_jws, _) =
            sign_grant(&user_kp, &client_kp, &service.homeserver_public_key());

        let response = service
            .create_grant_session(&grant_jws, &pop_jws)
            .await
            .unwrap();
        let bearer = SessionBearer::parse(&response.token).unwrap();
        let expired_at = Timestamp::now().as_seconds().saturating_sub(1);
        sqlx::query("UPDATE grant_sessions SET expires_at = $1 WHERE token_hash = $2")
            .bind(expired_at)
            .bind(bearer.hash().as_ref().to_vec())
            .execute(service.sql_db.pool())
            .await
            .unwrap();

        let err = service
            .resolve_grant_session_by_bearer(&bearer)
            .await
            .unwrap_err();
        assert!(matches!(err, AuthServiceError::SessionExpired));
    }

    // ── get_grant_session_info ─────────────────────────────────────

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn get_grant_session_info_happy_path() {
        let service = test_service().await;
        let (user_kp, _) = create_test_user(&service).await;
        let client_kp = Keypair::random();
        let (grant_jws, pop_jws, _) =
            sign_grant(&user_kp, &client_kp, &service.homeserver_public_key());

        let response = service
            .create_grant_session(&grant_jws, &pop_jws)
            .await
            .unwrap();
        let session = service
            .resolve_grant_session_by_bearer(&SessionBearer::parse(&response.token).unwrap())
            .await
            .unwrap();

        let info = service.get_grant_session_info(&session).await.unwrap();
        assert_eq!(info.pubky, user_kp.public_key());
        assert_eq!(info.homeserver, service.homeserver_public_key());
    }

    // ── revoke_user_grant ─────────────────────────────────────────

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn revoke_user_grant_ownership_mismatch() {
        let service = test_service().await;
        let (user_a_kp, _) = create_test_user(&service).await;
        let (user_b_kp, _) = create_test_user(&service).await;
        let client_kp = Keypair::random();

        // User A creates a grant session
        let (grant_jws, pop_jws, raw_grant) =
            sign_grant(&user_a_kp, &client_kp, &service.homeserver_public_key());
        service
            .create_grant_session(&grant_jws, &pop_jws)
            .await
            .unwrap();

        // User B tries to revoke User A's grant
        let client_b_kp = Keypair::random();
        let (grant_b_jws, pop_b_jws, _) =
            sign_grant(&user_b_kp, &client_b_kp, &service.homeserver_public_key());
        let response_b = service
            .create_grant_session(&grant_b_jws, &pop_b_jws)
            .await
            .unwrap();
        let session_b = service
            .resolve_grant_session_by_bearer(&SessionBearer::parse(&response_b.token).unwrap())
            .await
            .unwrap();
        let auth_b = AuthSession::Grant(session_b);

        let err = service
            .revoke_user_grant(&raw_grant.jti, &auth_b)
            .await
            .unwrap_err();
        assert!(matches!(err, AuthServiceError::GrantOwnershipMismatch));
    }

    // ── list_active_grants ──────────────────────────────────────────

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn list_active_grants_happy_path() {
        let service = test_service().await;
        let (user_kp, user_id) = create_test_user(&service).await;
        let client_kp = Keypair::random();
        let (grant_jws, pop_jws, _) =
            sign_grant(&user_kp, &client_kp, &service.homeserver_public_key());

        service
            .create_grant_session(&grant_jws, &pop_jws)
            .await
            .unwrap();

        let grants = service
            .list_active_grants(user_id, None, None)
            .await
            .unwrap();
        assert_eq!(grants.len(), 1);
    }

    // ── signout_grant_session ──────────────────────────────────────────────

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn signout_grant_session_revokes_grant() {
        let service = test_service().await;
        let (user_kp, _) = create_test_user(&service).await;
        let client_kp = Keypair::random();
        let (grant_jws, pop_jws, _) =
            sign_grant(&user_kp, &client_kp, &service.homeserver_public_key());

        let response = service
            .create_grant_session(&grant_jws, &pop_jws)
            .await
            .unwrap();
        let session = service
            .resolve_grant_session_by_bearer(&SessionBearer::parse(&response.token).unwrap())
            .await
            .unwrap();

        service.signout_grant_session(&session).await.unwrap();

        // Session should be gone
        let err = service
            .resolve_grant_session_by_bearer(&SessionBearer::parse(&response.token).unwrap())
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            AuthServiceError::SessionNotFound | AuthServiceError::GrantRevoked
        ));
    }

    // ── resolve_user_id ─────────────────────────────────────────────

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn resolve_user_id_grant_session() {
        let service = test_service().await;
        let (user_kp, user_id) = create_test_user(&service).await;
        let client_kp = Keypair::random();
        let (grant_jws, pop_jws, _) =
            sign_grant(&user_kp, &client_kp, &service.homeserver_public_key());

        let response = service
            .create_grant_session(&grant_jws, &pop_jws)
            .await
            .unwrap();
        let session = service
            .resolve_grant_session_by_bearer(&SessionBearer::parse(&response.token).unwrap())
            .await
            .unwrap();

        let resolved = AuthSession::Grant(session).user_id();
        assert_eq!(resolved, user_id);
    }

    // ── require_root_capability ─────────────────────────────────────

    #[test]
    fn require_root_capability_passes_with_root() {
        let auth = session_with(Capabilities::builder().cap(Capability::root()).finish());
        assert!(GrantAuthService::require_root_capability(&auth).is_ok());
    }

    #[test]
    fn require_root_capability_fails_without_root() {
        let auth = session_with(
            Capabilities::builder()
                .cap(Capability::read("/").unwrap())
                .finish(),
        );
        let err = GrantAuthService::require_root_capability(&auth).unwrap_err();
        assert!(matches!(err, AuthServiceError::RootCapabilityRequired));
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn proof_logout_works_after_bearer_expiry_and_rotation() {
        let service = test_service().await;
        let (user, _) = create_test_user(&service).await;
        let client = Keypair::random();
        let (grant_jws, pop, grant) = sign_grant(&user, &client, &service.homeserver_public_key());
        let a = service
            .create_grant_session(&grant_jws, &pop)
            .await
            .unwrap();
        sqlx::query("UPDATE grant_sessions SET expires_at = 0 WHERE grant_id = $1")
            .bind(grant.jti.to_string())
            .execute(service.sql_db.pool())
            .await
            .unwrap();
        let tx = service.sql_db.pool().begin().await.unwrap();
        let b = service.mint_session(&grant, tx).await.unwrap();
        assert!(service
            .resolve_grant_session_by_bearer(&SessionBearer::parse(&a.token).unwrap())
            .await
            .is_err());
        for _ in 0..2 {
            let proof = sign_jws(
                &client,
                POP_JWS_TYP,
                &PopProofClaims {
                    aud: service.homeserver_public_key(),
                    gid: grant.jti.clone(),
                    nonce: PopNonce::generate(),
                    iat: Timestamp::now().as_seconds() as u64,
                },
            );
            service
                .signout_with_proof(&grant_jws, &proof)
                .await
                .unwrap();
        }
        assert!(service
            .resolve_grant_session_by_bearer(&SessionBearer::parse(&b.token).unwrap())
            .await
            .is_err());
        let tx = service.sql_db.pool().begin().await.unwrap();
        assert!(matches!(
            service.mint_session(&grant, tx).await,
            Err(AuthServiceError::GrantRevoked)
        ));
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn proof_logout_accepts_expired_grants_but_session_issuance_does_not() {
        let service = test_service().await;
        let (user, user_id) = create_test_user(&service).await;
        let client = Keypair::random();
        let (grant_jws, _, grant) = sign_grant_with_client_id(
            &user,
            &client,
            &service.homeserver_public_key(),
            "test.app",
            0,
        );
        let new_grant = NewGrant::direct(&grant, user_id);
        GrantAuthService::store_grant(&new_grant, &mut service.sql_db.pool().into())
            .await
            .unwrap();

        for _ in 0..2 {
            let proof = sign_jws(
                &client,
                POP_JWS_TYP,
                &PopProofClaims {
                    aud: service.homeserver_public_key(),
                    gid: grant.jti.clone(),
                    nonce: PopNonce::generate(),
                    iat: Timestamp::now().as_seconds() as u64,
                },
            );
            assert!(matches!(
                service.create_grant_session(&grant_jws, &proof).await,
                Err(AuthServiceError::InvalidGrant(
                    super::super::crypto::grant_verifier::Error::Expired
                ))
            ));
            service
                .signout_with_proof(&grant_jws, &proof)
                .await
                .unwrap();
            assert!(service
                .get_grant(&grant.jti)
                .await
                .unwrap()
                .revoked_at
                .is_some());
            assert!(matches!(
                service.signout_with_proof(&grant_jws, &proof).await,
                Err(AuthServiceError::NonceReplay)
            ));
        }
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn proof_logout_requires_the_grants_client_key() {
        let service = test_service().await;
        let (user, _) = create_test_user(&service).await;
        let client = Keypair::random();
        let (grant_jws, pop, grant) = sign_grant(&user, &client, &service.homeserver_public_key());
        let a = service
            .create_grant_session(&grant_jws, &pop)
            .await
            .unwrap();
        let proof = sign_jws(
            &Keypair::random(),
            POP_JWS_TYP,
            &PopProofClaims {
                aud: service.homeserver_public_key(),
                gid: grant.jti,
                nonce: PopNonce::generate(),
                iat: Timestamp::now().as_seconds() as u64,
            },
        );
        assert!(matches!(
            service.signout_with_proof(&grant_jws, &proof).await,
            Err(AuthServiceError::InvalidPopProof(_))
        ));
        service
            .resolve_grant_session_by_bearer(&SessionBearer::parse(&a.token).unwrap())
            .await
            .unwrap();
    }

    // ── Repeated grant IDs ──────────────────────────────────────────

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn repeated_grant_id_with_changed_claims_is_rejected() {
        let service = test_service().await;
        let (user, _) = create_test_user(&service).await;
        let (other_user, _) = create_test_user(&service).await;
        let client = Keypair::random();
        let hs = service.homeserver_public_key();
        let (grant_jws, pop, grant) = sign_grant(&user, &client, &hs);
        let response = service
            .create_grant_session(&grant_jws, &pop)
            .await
            .unwrap();

        // The same grant keeps working.
        let same = pop_for(&service, &client, &grant.jti);
        service
            .create_grant_session(&grant_jws, &same)
            .await
            .unwrap();
        let bearer = SessionBearer::parse(&response.token).unwrap();
        assert!(service
            .resolve_grant_session_by_bearer(&bearer)
            .await
            .is_err());

        let with_caps = GrantClaims {
            caps: vec!["/pub/:r".parse().unwrap()],
            ..grant.clone()
        };
        let with_expiry = GrantClaims {
            exp: grant.exp + 60,
            ..grant.clone()
        };
        let with_client = GrantClaims {
            client_id: ClientId::new("other.app").unwrap(),
            ..grant.clone()
        };
        let with_user = GrantClaims {
            iss: other_user.public_key(),
            ..grant.clone()
        };
        for (signer, claims) in [
            (&user, &with_caps),
            (&user, &with_expiry),
            (&user, &with_client),
            (&other_user, &with_user),
        ] {
            let jws = sign_jws(signer, GRANT_JWS_TYP, claims);
            let proof = pop_for(&service, &client, &grant.jti);
            assert!(matches!(
                service.create_grant_session(&jws, &proof).await,
                Err(AuthServiceError::GrantClaimsMismatch)
            ));
        }

        // The original grant still resolves to its own user and capabilities.
        let proof = pop_for(&service, &client, &grant.jti);
        let response = service
            .create_grant_session(&grant_jws, &proof)
            .await
            .unwrap();
        let session = service
            .resolve_grant_session_by_bearer(&SessionBearer::parse(&response.token).unwrap())
            .await
            .unwrap();
        assert_eq!(session.user_key, user.public_key());
    }
}
