//! Grant credential — grant + Proof-of-Possession + opaque session bearer.
//!
//! This is the **default** session credential. A user-signed grant JWS is
//! exchanged at the homeserver for a short-lived opaque bearer and a session
//! record. The SDK refreshes the bearer transparently using the stored grant
//! and a fresh `PoP` proof.

use std::any::Any;
use std::fmt;
use std::sync::Arc;

use async_trait::async_trait;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use pubky_common::{
    auth::{
        grant::GrantClaims,
        grant_session_responses::{GrantSessionInfo, GrantSessionResponse},
        jws::{POP_JWS_TYP, PopNonce},
        pop::PopProofClaims,
    },
    crypto::{Keypair, PublicKey},
    encryption_keys::ScopedEncryptionKeyBundle,
};

use reqwest::{Method, RequestBuilder, StatusCode};
use tokio::sync::Mutex;
use zeroize::Zeroizing;

use super::{
    approval::{
        ChildApproval, GrantApproval, SignedApproval, VerifiedApproval, require_direct_grant,
    },
    grant_exchange::{
        MAX_GRANT_SESSION_BYTES, credential_from_grant_exchange, grant_proof_body,
        refresh_grant_session,
    },
    pop_signer::{DelegatedSignFn, GrantPopSigner},
    shared_session::GrantSessionCoordinator,
};
use crate::actors::session::core::PubkySession;
use crate::actors::session::credential::{SessionCredential, credential_session_missing};
use crate::util::read_json_body;
use crate::{
    FeatureSupport, PubkyHttpClient,
    actors::session::SessionInfo,
    cross_log,
    errors::{AuthError, CredentialRefreshError, Error, RequestError, Result},
};

/// Refresh the bearer proactively when it has less than this many seconds left.
pub(crate) const REFRESH_SLACK_SECS: u64 = 300;

pub(crate) const GRANT_SESSION_PATH: &str = "/auth/grant/session";
const STORED_GRANT_CREDENTIAL_PREFIX: &str = "pubky-grant-credential-v1";
const STORED_GRANT_CREDENTIAL_APPROVAL_PREFIX: &str = "pubky-grant-credential-v2";
/// A child grant with its signed child approval, which holds the public parent.
const STORED_GRANT_CREDENTIAL_CHILD_PREFIX: &str = "pubky-grant-credential-v3";
const STORED_GRANT_CREDENTIAL_PREFIX_FAMILY: &str = "pubky-grant-credential-";

/// Current Unix timestamp in seconds, cross-target.
pub(crate) fn now_unix() -> u64 {
    web_time::SystemTime::now()
        .duration_since(web_time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .expect("System time duration_since should always valid")
}

/// Whether a credential presents a user-signed grant or a child and its parent.
///
/// The homeserver needs a child's public parent for every exchange and proof-based
/// sign-out. Only the public grants are sent, never an approval or its keys.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum GrantChain {
    /// A `pubky-grant` signed by the user.
    Direct,
    /// A `pubky-child-grant` signed by the parent's `cnf` key.
    Child {
        /// The public `pubky-parent-grant` JWS.
        parent_jws: String,
    },
}

impl GrantChain {
    pub(crate) fn parent_jws(&self) -> Option<&str> {
        match self {
            Self::Direct => None,
            Self::Child { parent_jws } => Some(parent_jws),
        }
    }
}

/// The bearer and its lifetime can change on refresh. The grant fields cannot.
fn validate_grant_session(
    session: &GrantSessionInfo,
    claims: &GrantClaims,
    homeserver: &PublicKey,
) -> Result<()> {
    if &session.homeserver != homeserver
        || session.pubky != claims.iss
        || session.grant_id != claims.jti
        || session.client_id != claims.client_id
        || session.capabilities != claims.caps
        || session.grant_expires_at != claims.exp
    {
        return Err(AuthError::Validation("session does not match its grant".into()).into());
    }
    Ok(())
}

/// Mutable grant credential state. Always wrapped in `Arc<Mutex<...>>`.
///
/// Refresh paths take the mutex and hold it across the HTTP call so
/// concurrent refreshes don't run into a race condition.
pub(crate) struct GrantCredentialState {
    /// Current opaque bearer token (homeserver-issued).
    pub bearer: String,
    /// The grant JWS used to mint this and future bearers (refresh material).
    pub grant_jws: String,
    /// Decoded grant claims — exposes `iss`, `client_id`, `cnf`, `jti`, …
    pub grant_claims: GrantClaims,
    /// `PoP` signer bound to the grant's `cnf` claim. Signs refresh proofs.
    pub client_signer: GrantPopSigner,
    /// Homeserver public key (`PoP` audience).
    pub homeserver_pk: PublicKey,
    /// Latest server-reported session metadata.
    pub session: GrantSessionInfo,
    pub coordinator: Option<Arc<dyn GrantSessionCoordinator>>,
}

impl GrantCredentialState {
    pub(super) fn response(&self) -> GrantSessionResponse {
        GrantSessionResponse {
            token: self.bearer.clone(),
            session: self.session.clone(),
        }
    }

    pub(super) fn validate_session(&self, session: &GrantSessionInfo) -> Result<()> {
        validate_grant_session(session, &self.grant_claims, &self.homeserver_pk)
    }

    pub(super) fn adopt(&mut self, response: GrantSessionResponse) -> Result<()> {
        self.validate_session(&response.session)?;
        self.bearer = response.token;
        self.session = response.session;
        Ok(())
    }

    pub(super) fn needs_refresh(&self, now: u64, slack: u64) -> bool {
        // Refresh cannot extend a valid bearer that already reaches grant expiry.
        self.session.token_expires_at <= now
            || (self.session.token_expires_at < self.grant_claims.exp
                && self.session.token_expires_at.saturating_sub(slack) <= now)
    }
}

/// Cheap-to-clone grant credential. The mutable token state is shared across
/// clones via `Arc<Mutex<…>>` so every `PubkySession` clone observes the
/// same refreshes. Session info is derived from the immutable grant and
/// never changes.
#[derive(Clone)]
pub struct GrantCredential {
    pub(crate) state: Arc<Mutex<GrantCredentialState>>,
    pub(crate) info: SessionInfo,
    /// The grant and, for a child, its parent. Never changes.
    pub(crate) chain: GrantChain,
    /// None for bare grants; Some for signed approvals, even with no `e` scopes.
    /// Retaining an empty bundle preserves the approval format during export.
    /// A child's approval is its signed child approval.
    verified_approval: Option<Arc<VerifiedApproval>>,
}

impl fmt::Debug for GrantCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GrantCredential")
            .field("user", self.info.public_key())
            .finish_non_exhaustive()
    }
}

/// Validated restore inputs, including keys verified against the stored grant.
#[derive(Debug)]
struct GrantRestoreMaterial {
    grant_jws: String,
    grant_claims: GrantClaims,
    client_signer: GrantPopSigner,
    homeserver_pk: PublicKey,
    chain: GrantChain,
    verified_approval: Option<VerifiedApproval>,
}

/// Durable refresh material for restoring a grant-backed session.
///
/// Portable restore material without a bearer or cached session metadata.
/// Generic restore exchanges it for a fresh bearer; browser restore can reuse
/// the bearer saved separately in `IndexedDB`. Encryption keys can also be
/// recovered offline.
///
/// Treat values of this type as bearer-equivalent secrets. Embedded encryption
/// keys remain confidential after the underlying grant expires or is revoked.
#[derive(Clone)]
struct StoredGrantCredential {
    /// User-signed grant JWS, or a child grant JWS for V3 tokens.
    grant_jws: String,
    /// Secret bytes for the `PoP` client keypair bound by the grant `cnf`.
    client_key_secret: [u8; 32],
    /// Homeserver public key used as the `PoP` audience.
    homeserver_pk: PublicKey,
    signed_approval: StoredApproval,
}

/// The confidential approval kept with a stored credential. Each kind has its own
/// token prefix, so one is never read as another.
#[derive(Clone, Debug)]
enum StoredApproval {
    /// V1: a bare grant.
    None,
    /// V2: a signed direct approval.
    Direct(SignedApproval),
    /// V3: a signed child approval.
    Child(SignedApproval),
}

impl StoredApproval {
    fn as_str(&self) -> Option<&str> {
        match self {
            Self::None => None,
            Self::Direct(approval) | Self::Child(approval) => Some(approval.as_str()),
        }
    }
}

/// Non-secret durable metadata for browser delegated grant restore.
#[derive(Clone, PartialEq, Eq)]
pub struct DelegatedGrantCredentialState {
    /// User-signed grant JWS.
    pub grant_jws: String,
    /// Homeserver public key used as the `PoP` audience.
    pub homeserver_pk: PublicKey,
    /// `IndexedDB` key id for the non-extractable private `CryptoKey`.
    pub key_id: String,
    /// Public key for the delegated `PoP` signer.
    pub client_pk: PublicKey,
}

impl fmt::Debug for DelegatedGrantCredentialState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DelegatedGrantCredentialState")
            .field("grant_jws", &"<redacted>")
            .field("homeserver_pk", &self.homeserver_pk)
            .field("key_id", &self.key_id)
            .field("client_pk", &self.client_pk)
            .finish()
    }
}

impl fmt::Debug for StoredGrantCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredGrantCredential")
            .field("grant_jws", &"<redacted>")
            .field("client_key_secret", &"<redacted>")
            .field("homeserver_pk", &self.homeserver_pk)
            .field("signed_approval", &self.signed_approval)
            .finish()
    }
}

impl StoredGrantCredential {
    /// Encode this credential as a compact token suitable for secure storage.
    fn encode(&self) -> String {
        let secret = Zeroizing::new(URL_SAFE_NO_PAD.encode(self.client_key_secret));
        let prefix = match &self.signed_approval {
            StoredApproval::None => None,
            StoredApproval::Direct(_) => Some(STORED_GRANT_CREDENTIAL_APPROVAL_PREFIX),
            StoredApproval::Child(_) => Some(STORED_GRANT_CREDENTIAL_CHILD_PREFIX),
        };
        match (prefix, self.signed_approval.as_str()) {
            (Some(prefix), Some(approval)) => format!(
                "{prefix}:{}:{}:{}:{approval}",
                self.homeserver_pk.z32(),
                secret.as_str(),
                self.grant_jws,
            ),
            _ => format!(
                "{STORED_GRANT_CREDENTIAL_PREFIX}:{}:{}:{}",
                self.homeserver_pk.z32(),
                secret.as_str(),
                self.grant_jws,
            ),
        }
    }

    /// Decode a compact token produced by [`Self::encode`].
    ///
    /// # Errors
    /// Returns validation errors when the token is malformed or contains an
    /// unsupported version, invalid homeserver key, or invalid client secret.
    fn decode(token: &str) -> Result<Self> {
        // V1 remains authentication-only. V2 appends the confidential signed
        // approval, and V3 a signed child approval; compact JWS values contain
        // no colon separators.
        let (prefix, rest) = token.split_once(':').ok_or_else(invalid_stored_grant)?;
        let approval_kind: Option<fn(SignedApproval) -> StoredApproval> = match prefix {
            STORED_GRANT_CREDENTIAL_PREFIX => None,
            STORED_GRANT_CREDENTIAL_APPROVAL_PREFIX => Some(StoredApproval::Direct),
            STORED_GRANT_CREDENTIAL_CHILD_PREFIX => Some(StoredApproval::Child),
            _ => {
                return Err(RequestError::Validation {
                    message: "unsupported grant credential token version".into(),
                }
                .into());
            }
        };

        let (homeserver, rest) = rest.split_once(':').ok_or_else(invalid_stored_grant)?;
        let (secret, grant_jws) = rest.split_once(':').ok_or_else(invalid_stored_grant)?;
        let (grant_jws, signed_approval) = if let Some(kind) = approval_kind {
            let (grant, approval) = grant_jws.split_once(':').ok_or_else(invalid_stored_grant)?;
            if approval.is_empty() {
                return Err(invalid_stored_grant().into());
            }
            (grant, kind(SignedApproval::new(approval)))
        } else {
            (grant_jws, StoredApproval::None)
        };
        if grant_jws.is_empty() {
            return Err(invalid_stored_grant().into());
        }

        let homeserver_pk =
            PublicKey::try_from_z32(homeserver).map_err(|_err| RequestError::Validation {
                message: "invalid stored grant credential homeserver public key".into(),
            })?;
        let secret = Zeroizing::new(URL_SAFE_NO_PAD.decode(secret).map_err(|_err| {
            RequestError::Validation {
                message: "invalid stored grant credential client secret".into(),
            }
        })?);
        let client_key_secret =
            <[u8; 32]>::try_from(secret.as_slice()).map_err(|_err| RequestError::Validation {
                message: "stored grant credential client secret must be 32 bytes".into(),
            })?;

        Ok(Self {
            grant_jws: grant_jws.to_string(),
            client_key_secret,
            homeserver_pk,
            signed_approval,
        })
    }
}

impl GrantCredential {
    /// Bind the session to the grant before exposing its bearer or metadata.
    pub(super) fn from_response(
        response: GrantSessionResponse,
        grant_jws: String,
        grant_claims: GrantClaims,
        client_signer: GrantPopSigner,
        homeserver_pk: PublicKey,
        chain: GrantChain,
    ) -> Result<Self> {
        validate_grant_session(&response.session, &grant_claims, &homeserver_pk)?;
        let info = SessionInfo::new(grant_claims.iss.clone(), grant_claims.caps.clone());
        let state = GrantCredentialState {
            bearer: response.token,
            grant_jws,
            grant_claims,
            client_signer,
            homeserver_pk,
            session: response.session,
            coordinator: None,
        };
        Ok(Self {
            state: Arc::new(Mutex::new(state)),
            info,
            chain,
            verified_approval: None,
        })
    }

    /// Read browser restore material without issuing a bearer.
    /// Expired grants remain usable for finishing a pending logout.
    #[doc(hidden)]
    pub fn from_shared_secret(token: &str) -> Result<Self> {
        let material = restore_material(StoredGrantCredential::decode(token)?, true)?;
        Self::from_shared_material(material)
    }

    /// Read browser-held restore material and verify its confidential approval.
    /// Retains keys without issuing a bearer; expired grants remain usable for logout.
    /// Pass `None` for authentication-only records.
    #[doc(hidden)]
    pub fn from_shared_delegated_state(
        state: DelegatedGrantCredentialState,
        sign: DelegatedSignFn,
        signed_approval: Option<&str>,
    ) -> Result<Self> {
        let material = restore_delegated_material(state, sign, true, signed_approval)?;
        Self::from_shared_material(material)
    }

    /// Read browser-held restore material for a child grant and verify its
    /// signed child approval, without issuing a bearer.
    ///
    /// `state.grant_jws` is the child grant. Expired grants remain usable for logout.
    #[doc(hidden)]
    pub fn from_shared_delegated_child(
        state: DelegatedGrantCredentialState,
        sign: DelegatedSignFn,
        signed_approval: &str,
    ) -> Result<Self> {
        let approval = ChildApproval::decode(signed_approval)?;
        if approval.child_jws != state.grant_jws {
            return Err(AuthError::Validation(
                "stored approval does not match the stored grant".into(),
            )
            .into());
        }
        let material = delegated_material(
            state,
            sign,
            true,
            approval.child_claims.grant.clone(),
            GrantChain::Child {
                parent_jws: approval.parent_jws.clone(),
            },
            Some(VerifiedApproval {
                encryption_keys: approval.encryption_keys,
                signed_approval: approval.signed_approval,
            }),
        )?;
        Self::from_shared_material(material)
    }

    /// Read a child grant whose approval and keys were deleted at sign-out, so the
    /// browser can finish revoking it. The credential has no keys.
    #[doc(hidden)]
    pub fn from_shared_delegated_child_logout(
        state: DelegatedGrantCredentialState,
        parent_jws: &str,
        sign: DelegatedSignFn,
    ) -> Result<Self> {
        let claims = decode_child_grant(&state.grant_jws)?;
        let chain = GrantChain::Child {
            parent_jws: parent_jws.to_owned(),
        };
        let material = delegated_material(state, sign, true, claims, chain, None)?;
        Self::from_shared_material(material)
    }

    /// The public parent grant JWS of a child grant, or `None` for a direct grant.
    #[doc(hidden)]
    #[must_use]
    pub fn parent_grant(&self) -> Option<&str> {
        self.chain.parent_jws()
    }

    fn from_shared_material(material: GrantRestoreMaterial) -> Result<Self> {
        let GrantRestoreMaterial {
            grant_jws,
            grant_claims: claims,
            client_signer: signer,
            homeserver_pk: homeserver,
            chain,
            verified_approval,
        } = material;
        let response = GrantSessionResponse {
            token: String::new(),
            session: GrantSessionInfo {
                homeserver: homeserver.clone(),
                pubky: claims.iss.clone(),
                client_id: claims.client_id.clone(),
                capabilities: claims.caps.clone(),
                grant_id: claims.jti.clone(),
                token_expires_at: 0,
                grant_expires_at: claims.exp,
                created_at: 0,
            },
        };
        let mut credential =
            Self::from_response(response, grant_jws, claims, signer, homeserver, chain)?;
        credential.retain_verified_approval(verified_approval);
        Ok(credential)
    }

    async fn exchange_restored_material(
        material: GrantRestoreMaterial,
        client: &PubkyHttpClient,
    ) -> Result<Self> {
        let mut credential = credential_from_grant_exchange(
            client,
            material.grant_jws,
            material.grant_claims,
            material.client_signer,
            material.homeserver_pk,
            material.chain,
        )
        .await?;
        credential.retain_verified_approval(material.verified_approval);
        Ok(credential)
    }

    /// Retain scoped keys and their signed recovery approval together.
    pub(crate) fn retain_verified_approval(&mut self, approval: Option<VerifiedApproval>) {
        self.verified_approval = approval.map(Arc::new);
    }

    /// Verified scoped keys received with this approval, if any.
    ///
    /// Bare grants return `None`. Signed approvals return `Some`, with an empty
    /// bundle when no `e` scopes were approved. Storage V1 exports have no bundle;
    /// storage V2 preserves it. Clones share the same zeroizing key storage.
    pub fn encryption_keys(&self) -> Option<&ScopedEncryptionKeyBundle> {
        self.verified_approval
            .as_ref()
            .map(|approval| &approval.encryption_keys)
    }

    /// Snapshot of the current bearer token (released immediately).
    pub(crate) async fn current_bearer(&self) -> String {
        self.state.lock().await.bearer.clone()
    }

    /// Export the portable local secret material needed to restore this credential.
    ///
    /// Sessions with a signed approval export V2 tokens, even if the approved
    /// key bundle is empty. Bare-grant sessions retain the compatible V1 format.
    /// Delivered keys remain sensitive after the grant expires or is revoked.
    ///
    /// Returns `None` for delegated/browser-held `PoP` signers because their
    /// private key material is intentionally not extractable.
    pub async fn export_local_secret(&self) -> Option<String> {
        let state = self.state.lock().await;
        let client_key_secret = state.client_signer.local_secret()?;
        let approval = self
            .verified_approval
            .as_ref()
            .map(|approval| approval.signed_approval.clone());
        let signed_approval = match (&self.chain, approval) {
            (GrantChain::Direct, None) => StoredApproval::None,
            (GrantChain::Direct, Some(approval)) => StoredApproval::Direct(approval),
            (GrantChain::Child { .. }, Some(approval)) => StoredApproval::Child(approval),
            // A child without its approval can only finish signing out.
            (GrantChain::Child { .. }, None) => return None,
        };
        Some(
            StoredGrantCredential {
                grant_jws: state.grant_jws.clone(),
                client_key_secret,
                homeserver_pk: state.homeserver_pk.clone(),
                signed_approval,
            }
            .encode(),
        )
    }

    /// Borrow the confidential signed approval for secure key persistence.
    ///
    /// This may contain raw scoped secrets and must stay outside public metadata.
    /// Persist it alongside delegated restore metadata and pass it to
    /// [`Self::import_delegated_state`] to restore authentication
    /// too, or [`Self::restore_encryption_keys_from_approval`] for offline recovery.
    pub fn signed_approval(&self) -> Option<&str> {
        self.verified_approval
            .as_ref()
            .map(|approval| approval.signed_approval.as_str())
    }

    /// Export non-secret delegated restore metadata for browser-held keys.
    ///
    /// This metadata omits scoped encryption keys; restoring it only restores
    /// authentication.
    pub async fn export_delegated_restore_state(&self) -> Option<DelegatedGrantCredentialState> {
        let state = self.state.lock().await;
        let signer = state.client_signer.delegated_state()?;
        Some(DelegatedGrantCredentialState {
            grant_jws: state.grant_jws.clone(),
            homeserver_pk: state.homeserver_pk.clone(),
            key_id: signer.key_id,
            client_pk: signer.public_key,
        })
    }

    pub(crate) fn is_secret_token(token: &str) -> bool {
        token.starts_with(STORED_GRANT_CREDENTIAL_PREFIX_FAMILY)
    }

    /// Recover scoped encryption keys from a local secret token entirely offline.
    ///
    /// Verifies the signed approval, its exact grant binding, and key scopes.
    /// Bare-grant (storage V1) tokens return `None`. Signed approvals without
    /// `e` scopes return `Some` with an empty bundle. Grant expiry and revocation
    /// do not invalidate previously delivered keys. This method
    /// performs no network I/O and does not create an authenticated session.
    ///
    /// Returns authenticated claims alongside the keys. Check `claims.iss` and
    /// `claims.jti` against the user and grant you expect before using the keys.
    ///
    /// ```no_run
    /// use pubky::{GrantCredential, GrantId, PublicKey, StoragePath};
    ///
    /// # fn recover(
    /// #     saved_token: &str, expected_user: PublicKey, expected_grant: GrantId,
    /// # ) -> Result<(), Box<dyn std::error::Error>> {
    /// if let Some((claims, keys)) = GrantCredential::restore_encryption_keys(saved_token)? {
    ///     if claims.iss != expected_user || claims.jti != expected_grant {
    ///         return Err("saved keys belong to a different account or grant".into());
    ///     }
    ///     let path = StoragePath::new("/pub/chat/message")?;
    ///     let key = keys.derive_for_path(&path)?; // Wiped on drop.
    ///     // Use the key for locally downloaded ciphertext.
    /// }
    /// # Ok(()) }
    /// ```
    ///
    /// # Errors
    /// Rejects malformed tokens, invalid approvals, and mismatched grants.
    pub fn restore_encryption_keys(
        token: &str,
    ) -> Result<Option<(GrantClaims, ScopedEncryptionKeyBundle)>> {
        let saved = StoredGrantCredential::decode(token)?;
        match &saved.signed_approval {
            StoredApproval::Child(approval) => {
                Self::restore_child_encryption_keys(&saved.grant_jws, approval.as_str()).map(Some)
            }
            approval => {
                require_direct_grant(&saved.grant_jws)?;
                Self::restore_encryption_keys_from_approval(&saved.grant_jws, approval.as_str())
            }
        }
    }

    /// Recover a child grant's keys and authenticated claims from its signed child
    /// approval, offline.
    ///
    /// Verifies the whole chain and that the approval holds exactly `child_grant`.
    /// Check `claims.iss` and `claims.jti` against the expected record before using
    /// the returned `(claims, keys)`. Direct approvals are rejected; use
    /// [`Self::restore_encryption_keys_from_approval`] for those.
    ///
    /// # Errors
    /// Rejects invalid approvals, inconsistent scopes, and mismatched grants.
    pub fn restore_child_encryption_keys(
        child_grant: &str,
        signed_approval: &str,
    ) -> Result<(GrantClaims, ScopedEncryptionKeyBundle)> {
        let approval = ChildApproval::decode(signed_approval)?;
        if approval.child_jws != child_grant {
            return Err(AuthError::Validation(
                "stored approval does not match the stored grant".into(),
            )
            .into());
        }
        Ok((approval.child_claims.grant, approval.encryption_keys))
    }

    /// Recover keys and authenticated claims from an approval bound to `grant_jws`.
    ///
    /// Works offline, without a signing key or valid grant. No approval returns
    /// `None`. Check `claims.iss` and `claims.jti` against the expected record
    /// before using the returned `(claims, keys)`.
    ///
    /// # Errors
    /// Rejects invalid approvals, inconsistent scopes, and mismatched grants.
    pub fn restore_encryption_keys_from_approval(
        grant_jws: &str,
        signed_approval: Option<&str>,
    ) -> Result<Option<(GrantClaims, ScopedEncryptionKeyBundle)>> {
        let approval = restore_verified_approval(signed_approval, grant_jws)?;
        Ok(approval.map(|(claims, verified)| (claims, verified.encryption_keys)))
    }

    /// Restore a grant credential from an exported secret token.
    ///
    /// This validates the token locally, then exchanges its grant and `PoP`
    /// key with the homeserver for a fresh short-lived bearer. For offline key
    /// recovery without authentication, use [`Self::restore_encryption_keys`].
    ///
    /// # Errors
    /// - Returns validation errors for malformed tokens, expired grants, or
    ///   mismatched `PoP` keys.
    /// - Propagates HTTP/server errors from `POST /auth/grant/session`.
    pub async fn import_secret(token: &str, client: &PubkyHttpClient) -> Result<Self> {
        let saved = StoredGrantCredential::decode(token)?;
        Self::exchange_restored_material(restore_material(saved, false)?, client).await
    }

    /// Restore browser-held authentication and optionally its confidential keys.
    ///
    /// The separate approval must be securely persisted; delegated state remains
    /// non-secret. An approval is verified and must bind the exact stored grant.
    /// `None` restores legacy authentication-only sessions.
    ///
    /// # Errors
    /// Rejects invalid approvals or a different inner grant before network I/O.
    /// Rejects invalid or expired delegated metadata and mismatched signing keys.
    /// Propagates transport/server errors from the grant session exchange.
    pub async fn import_delegated_state(
        state: DelegatedGrantCredentialState,
        client: &PubkyHttpClient,
        sign: DelegatedSignFn,
        signed_approval: Option<&str>,
    ) -> Result<Self> {
        let material = restore_delegated_material(state, sign, false, signed_approval)?;
        Self::exchange_restored_material(material, client).await
    }

    /// Refresh the credential by exchanging the stored grant for a new bearer.
    ///
    /// Holds the credential mutex for the entire refresh so concurrent
    /// refreshes serialize on the same `Arc<Mutex<…>>`.
    pub(crate) async fn refresh(&self, client: &PubkyHttpClient) -> Result<()> {
        if let Some(coordinator) = self.coordinator().await {
            return self
                .refresh_shared(client, coordinator.as_ref(), None)
                .await;
        }
        self.refresh_local(client, None).await
    }

    async fn refresh_local(
        &self,
        client: &PubkyHttpClient,
        rejected_bearer: Option<&str>,
    ) -> Result<()> {
        let mut state = self.state.lock().await;

        // A rejection for an older bearer must not invalidate a concurrent refresh.
        if !state.needs_refresh(now_unix(), REFRESH_SLACK_SECS / 2)
            && rejected_bearer != Some(state.bearer.as_str())
        {
            return Ok(());
        }

        cross_log!(info, "Refreshing grant credential");
        let parsed = refresh_grant_session(
            client,
            &state.grant_jws,
            self.chain.parent_jws(),
            &state.grant_claims,
            &state.client_signer,
            &state.homeserver_pk,
        )
        .await?;
        state.adopt(parsed)
    }

    async fn bearer_for_request(&self, client: &PubkyHttpClient) -> Result<String> {
        let needs_refresh = self
            .state
            .lock()
            .await
            .needs_refresh(now_unix(), REFRESH_SLACK_SECS);
        if needs_refresh {
            self.refresh(client).await?;
        }
        Ok(self.current_bearer().await)
    }

    async fn grant_session_request(
        &self,
        client: &PubkyHttpClient,
        method: Method,
    ) -> Result<RequestBuilder> {
        let (homeserver, user) = {
            let state = self.state.lock().await;
            (state.homeserver_pk.clone(), state.grant_claims.iss.clone())
        };
        client
            .cross_request_via_homeserver(method, &homeserver, &user, GRANT_SESSION_PATH)
            .await
    }
}

// Mirrors the cfg pair on the trait definition: native gets `Send` bounds
// for tokio, WASM uses `?Send` because `wasm-bindgen-futures` are not
// `Send`. See [`crate::actors::session::credential::SessionCredential`] for
// the full rationale.
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
impl SessionCredential for GrantCredential {
    fn info(&self) -> SessionInfo {
        self.info.clone()
    }

    async fn signout(&self, client: &PubkyHttpClient) -> Result<()> {
        let lease = match self.coordinator().await {
            Some(coordinator) => Some(coordinator.acquire(true).await?),
            None => None,
        };
        if let Some(lease) = &lease {
            let Some(mut shared) = lease.load().await? else {
                return Ok(());
            };
            self.state.lock().await.adopt(shared.response.clone())?;
            shared.logout_pending = true;
            lease.store(&shared).await?;
        }
        let request = self.grant_session_request(client, Method::DELETE).await?;
        let homeserver = self.state.lock().await.homeserver_pk.clone();
        let proof_logout = client
            .features
            .support(
                client,
                &homeserver,
                pubky_common::constants::features::GRANT_PROOF_LOGOUT,
            )
            .await;
        let request = match proof_logout {
            FeatureSupport::Supported => {
                let state = self.state.lock().await;
                let pop = sign_pop_for_grant(
                    &state.client_signer,
                    &state.homeserver_pk,
                    &state.grant_claims.jti,
                )
                .await?;
                // A child's proof names its parent, which revokes only the child.
                request.json(&grant_proof_body(
                    &state.grant_jws,
                    self.chain.parent_jws(),
                    &pop,
                ))
            }
            _ if self.chain.parent_jws().is_some() => {
                return Err(AuthError::Validation(
                    "The homeserver hasn't confirmed support for proof-based sign-out. Retry child sign-out."
                        .into(),
                )
                .into());
            }
            // Older servers sign out direct grants with their bearer.
            _ => request.bearer_auth(self.current_bearer().await),
        };
        let response = request.send().await?;
        client.check_http_status(response).await?;
        if let Some(lease) = lease {
            lease.remove().await?;
        }
        Ok(())
    }

    async fn send(
        &self,
        rb: RequestBuilder,
        client: &PubkyHttpClient,
    ) -> Result<reqwest::Response> {
        if let Some(coordinator) = self.coordinator().await {
            return self.send_shared(rb, client, coordinator.as_ref()).await;
        }
        let retry = rb.try_clone();
        let bearer = self.bearer_for_request(client).await?;
        let response = rb.bearer_auth(&bearer).send().await?;
        if response.status() == StatusCode::UNAUTHORIZED
            && let Some(retry) = retry
        {
            // Authentication rejects this request before a storage mutation runs.
            // Transport failures and non-replayable bodies never enter this path.
            drop(response.bytes_stream());
            self.refresh_local(client, Some(&bearer)).await?;
            return Ok(retry
                .bearer_auth(self.current_bearer().await)
                .send()
                .await?);
        }
        Ok(response)
    }

    async fn attach(&self, rb: RequestBuilder, client: &PubkyHttpClient) -> Result<RequestBuilder> {
        let bearer = match self.coordinator().await {
            Some(coordinator) => {
                self.shared_bearer_for_request(client, coordinator.as_ref())
                    .await?
            }
            None => self.bearer_for_request(client).await?,
        };
        Ok(rb.bearer_auth(bearer))
    }

    #[cfg(target_arch = "wasm32")]
    async fn refresh_rejected_bearer(
        &self,
        bearer: &str,
        client: &PubkyHttpClient,
    ) -> Result<bool> {
        if let Some(coordinator) = self.coordinator().await {
            self.refresh_shared(client, coordinator.as_ref(), Some(bearer))
                .await?;
        } else {
            self.refresh_local(client, Some(bearer)).await?;
        }
        Ok(true)
    }

    async fn bound_homeserver(&self) -> Option<PublicKey> {
        Some(self.state.lock().await.homeserver_pk.clone())
    }

    async fn revalidate(
        &self,
        client: &PubkyHttpClient,
        _user: &PublicKey,
    ) -> Result<Option<SessionInfo>> {
        let request = self.grant_session_request(client, Method::GET).await?;
        // A rejected refresh is how the server reports a missing grant before
        // the session GET itself is answered.
        let response = match self.send(request, client).await {
            Err(Error::CredentialRefresh(CredentialRefreshError::Request {
                status: Some(StatusCode::UNAUTHORIZED | StatusCode::NOT_FOUND),
                ..
            })) => return Ok(None),
            result => result?,
        };
        if credential_session_missing(&response) {
            return Ok(None);
        }
        let response = client.check_http_status(response).await?;
        let session: GrantSessionInfo = read_json_body(
            response,
            MAX_GRANT_SESSION_BYTES,
            "/auth/grant/session response",
        )
        .await?;
        self.state.lock().await.validate_session(&session)?;
        Ok(Some(self.info()))
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

impl PubkySession {
    /// Build a grant-backed [`PubkySession`] from a [`GrantCredential`].
    ///
    /// Typical use: after
    /// [`PubkyGrantAuthFlow::await_credential`](crate::PubkyGrantAuthFlow::await_credential)
    /// returns a credential you want to hold separately, this lifts it into
    /// a full session bound to the given HTTP client.
    #[must_use]
    pub fn from_grant_credential(client: PubkyHttpClient, credential: GrantCredential) -> Self {
        Self::from_credential(client, Arc::new(credential))
    }

    /// Restore a grant-backed [`PubkySession`] from an exported secret token.
    ///
    /// This mints a fresh bearer from the token's grant and `PoP` key instead
    /// of replaying an old short-lived bearer. The token should come from
    /// [`GrantSessionView::export_local_secret`](crate::GrantSessionView::export_local_secret)
    /// or [`GrantCredential::export_local_secret`].
    ///
    /// # Errors
    /// - See [`GrantCredential::import_secret`].
    pub async fn import_grant_secret(token: &str, client: Option<PubkyHttpClient>) -> Result<Self> {
        let client = match client {
            Some(client) => client,
            None => PubkyHttpClient::new()?,
        };
        let credential = GrantCredential::import_secret(token, &client).await?;
        Ok(Self::from_grant_credential(client, credential))
    }
}

fn restore_material(
    saved: StoredGrantCredential,
    allow_expired: bool,
) -> Result<GrantRestoreMaterial> {
    let (grant_claims, chain, verified_approval) = match &saved.signed_approval {
        StoredApproval::Child(signed) => {
            let approval = ChildApproval::decode(signed.as_str())?;
            if approval.child_jws != saved.grant_jws {
                return Err(AuthError::Validation(
                    "stored approval does not match the stored grant".into(),
                )
                .into());
            }
            (
                approval.child_claims.grant,
                GrantChain::Child {
                    parent_jws: approval.parent_jws,
                },
                Some(VerifiedApproval {
                    encryption_keys: approval.encryption_keys,
                    signed_approval: approval.signed_approval,
                }),
            )
        }
        approval => {
            require_direct_grant(&saved.grant_jws)?;
            let verified = restore_verified_approval(approval.as_str(), &saved.grant_jws)?
                .map(|(_, approval)| approval);
            let claims = GrantClaims::decode(&saved.grant_jws).map_err(|err| {
                AuthError::Validation(format!("invalid stored grant credential grant JWS: {err}"))
            })?;
            (claims, GrantChain::Direct, verified)
        }
    };
    if !allow_expired && grant_claims.exp <= now_unix() {
        return Err(AuthError::Validation("stored grant credential has expired".into()).into());
    }

    let client_keypair = Keypair::from_secret(&saved.client_key_secret);
    if client_keypair.public_key() != grant_claims.cnf {
        return Err(AuthError::Validation(
            "stored grant credential client key does not match the grant cnf".into(),
        )
        .into());
    }

    Ok(GrantRestoreMaterial {
        grant_jws: saved.grant_jws,
        grant_claims,
        client_signer: GrantPopSigner::local(client_keypair),
        homeserver_pk: saved.homeserver_pk,
        chain,
        verified_approval,
    })
}

fn restore_verified_approval(
    signed: Option<&str>,
    grant_jws: &str,
) -> Result<Option<(GrantClaims, VerifiedApproval)>> {
    let Some(signed) = signed else {
        return Ok(None);
    };
    let approval = GrantApproval::decode_text(
        signed,
        crate::actors::auth::deep_links::GrantApprovalFormat::SignedApprovalV1,
    )?;
    if approval.grant_jws != grant_jws {
        return Err(AuthError::Validation(
            "stored approval does not match the stored grant".into(),
        )
        .into());
    }
    Ok(approval
        .verified_approval
        .map(|verified| (approval.claims, verified)))
}

fn restore_delegated_material(
    saved: DelegatedGrantCredentialState,
    sign: DelegatedSignFn,
    allow_expired: bool,
    signed_approval: Option<&str>,
) -> Result<GrantRestoreMaterial> {
    require_direct_grant(&saved.grant_jws)?;
    let verified_approval =
        restore_verified_approval(signed_approval, &saved.grant_jws)?.map(|(_, approval)| approval);
    let grant_claims = GrantClaims::decode(&saved.grant_jws).map_err(|err| {
        AuthError::Validation(format!(
            "invalid delegated grant credential grant JWS: {err}"
        ))
    })?;
    delegated_material(
        saved,
        sign,
        allow_expired,
        grant_claims,
        GrantChain::Direct,
        verified_approval,
    )
}

/// Decode a child grant's claims without verifying them, for a sign-out that
/// only the homeserver checks.
fn decode_child_grant(child_jws: &str) -> Result<GrantClaims> {
    pubky_common::auth::grant::ChildGrantClaims::decode(child_jws)
        .map(|child| child.grant)
        .map_err(|err| AuthError::Validation(format!("invalid stored child grant: {err}")).into())
}

fn delegated_material(
    saved: DelegatedGrantCredentialState,
    sign: DelegatedSignFn,
    allow_expired: bool,
    grant_claims: GrantClaims,
    chain: GrantChain,
    verified_approval: Option<VerifiedApproval>,
) -> Result<GrantRestoreMaterial> {
    if !allow_expired && grant_claims.exp <= now_unix() {
        return Err(AuthError::Validation("delegated grant credential has expired".into()).into());
    }

    if saved.client_pk != grant_claims.cnf {
        return Err(AuthError::Validation(
            "delegated grant credential client key does not match the grant cnf".into(),
        )
        .into());
    }

    Ok(GrantRestoreMaterial {
        grant_jws: saved.grant_jws,
        grant_claims,
        client_signer: GrantPopSigner::delegated(saved.key_id, saved.client_pk, sign),
        homeserver_pk: saved.homeserver_pk,
        chain,
        verified_approval,
    })
}

fn invalid_stored_grant() -> AuthError {
    AuthError::Validation(format!(
        "invalid stored grant credential: expected `{STORED_GRANT_CREDENTIAL_PREFIX}:<homeserver>:<client_secret>:<grant_jws>`"
    ))
}

/// Sign a Proof-of-Possession proof JWS for a given grant.
///
/// Builds the canonical `pubky-pop` claims (`aud`, `gid`, `nonce`, `iat`)
/// and signs them with the client keypair via
/// [`pubky_common::auth::jws::sign_jws`].
pub(crate) async fn sign_pop_for_grant(
    client_signer: &GrantPopSigner,
    homeserver_pk: &PublicKey,
    grant_id: &pubky_common::auth::jws::GrantId,
) -> Result<String> {
    let claims = PopProofClaims {
        aud: homeserver_pk.clone(),
        gid: grant_id.clone(),
        nonce: PopNonce::generate(),
        iat: now_unix(),
    };
    client_signer
        .sign_jws(POP_JWS_TYP, &claims)
        .await
        .map_err(|error| AuthError::Validation(error.to_string()).into())
}

#[cfg(test)]
mod tests {
    use std::{num::NonZeroUsize, time::Duration};

    use httpmock::MockServer;
    use pkarr::{Cache, InMemoryCache, SignedPacket, dns::rdata::SVCB};
    use pubky_common::{
        auth::jws::{ClientId, GRANT_JWS_TYP, GrantId},
        capabilities::{Capabilities, Capability},
        session::CookieSessionRecord,
    };
    use pubky_testnet::EphemeralTestnet;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
    use tokio::{
        io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };
    use tokio_rustls::TlsAcceptor;

    use super::super::shared_session::{GrantSessionLease, SharedGrantSession};
    use super::super::view::MAX_ACCOUNT_RESPONSE_BYTES;
    use super::*;
    #[allow(
        deprecated,
        reason = "cookie credential is the supported non-grant control"
    )]
    use crate::CookieCredential;

    const TEST_BEARER: &str = "test-bearer";

    #[tokio::test]
    #[pubky_testnet::test]
    async fn capped_bearer_requests_and_legacy_logout_do_not_refresh() {
        let testnet = EphemeralTestnet::builder().build().await.unwrap();
        let user = Keypair::random();
        let homeserver = testnet.homeserver_app().public_key();
        testnet
            .sdk()
            .unwrap()
            .signer(user.clone())
            .signup(&homeserver, None)
            .await
            .unwrap();
        let mut builder = PubkyHttpClient::builder();
        builder.pkarr(|b| {
            *b = testnet.pkarr_client_builder();
            b
        });
        let client = builder.build().unwrap();
        client.features.insert(&homeserver, &[]);
        let pop_key = Keypair::random();
        let now = now_unix();
        let grant = GrantClaims {
            iss: user.public_key(),
            client_id: ClientId::new("refresh.test").unwrap(),
            caps: vec![Capability::root()],
            cnf: pop_key.public_key(),
            jti: GrantId::generate(),
            iat: now,
            exp: now + 120,
        };
        let jws = grant.sign(&user, GRANT_JWS_TYP);
        let signer = GrantPopSigner::local(pop_key);
        let credential = credential_from_grant_exchange(
            &client,
            jws,
            grant,
            signer,
            homeserver,
            GrantChain::Direct,
        )
        .await
        .unwrap();
        let state = credential.state.lock().await;
        let bearer = state.bearer.clone();
        assert_eq!(state.session.token_expires_at, state.grant_claims.exp);
        drop(state);
        for _ in 0..3 {
            credential.refresh(&client).await.unwrap();
            let request = credential
                .grant_session_request(&client, Method::GET)
                .await
                .unwrap();
            let response = credential
                .attach(request, &client)
                .await
                .unwrap()
                .send()
                .await
                .unwrap();
            client.check_http_status(response).await.unwrap();
            assert_eq!(credential.current_bearer().await, bearer);
        }

        // Logout must also work when the cached bearer would normally need a refresh.
        credential.state.lock().await.session.token_expires_at = now_unix() + 60;
        credential.signout(&client).await.unwrap();
        assert!(
            credential
                .revalidate(&client, &user.public_key())
                .await
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn credential_debug_omits_bearer_and_grant() {
        let (stored, claims) = stored_credential(now_unix() + 3600);
        let signed_grant = stored.grant_jws.clone();
        let signer = GrantPopSigner::local(Keypair::from_secret(&stored.client_key_secret));
        let credential = test_credential(stored, claims, signer);

        for output in [format!("{credential:?}"), format!("{credential:#?}")] {
            assert!(!output.contains(TEST_BEARER));
            assert!(!output.contains(&signed_grant));
        }
    }

    #[test]
    fn shared_session_mismatch_preserves_the_current_bearer_and_session() {
        let (stored, claims) = stored_credential(now_unix() + 3600);
        let signer = GrantPopSigner::local(Keypair::from_secret(&stored.client_key_secret));
        let credential = test_credential(stored, claims, signer);
        let mut state = credential.state.blocking_lock();
        let original = state.response();
        let mut other = original.clone();
        other.token = "other-bearer".into();
        other.session.pubky = Keypair::random().public_key();

        assert!(matches!(
            state.adopt(other),
            Err(Error::Authentication(AuthError::Validation(_)))
        ));
        assert_eq!(state.response(), original);
    }

    #[test]
    fn refresh_policy_preserves_capped_bearers_until_expiry() {
        let (stored, claims) = stored_credential(5_000);
        let signer = GrantPopSigner::local(Keypair::from_secret(&stored.client_key_secret));
        let credential = test_credential(stored, claims, signer);
        let mut state = credential.state.blocking_lock();
        let now = 1_000;
        for (bearer_exp, grant_exp, slack, expected) in [
            (1_301, 5_000, 300, false),
            (1_300, 5_000, 300, true),
            (1_151, 5_000, 150, false),
            (1_150, 5_000, 150, true),
            (1_120, 1_120, 150, false),
            (1_120, 1_100, 150, false),
            (1_000, 1_000, 150, true),
            (999, 999, 150, true),
            (0, 1_120, 150, true),
        ] {
            state.session.token_expires_at = bearer_exp;
            state.grant_claims.exp = grant_exp;
            assert_eq!(
                state.needs_refresh(now, slack),
                expected,
                "bearer_exp={bearer_exp}, grant_exp={grant_exp}, slack={slack}"
            );
        }
    }

    #[test]
    fn stored_grant_credential_encode_decode_round_trips() {
        let (stored, _claims) = stored_credential(now_unix() + 3600);

        let encoded = stored.encode();
        let decoded = StoredGrantCredential::decode(&encoded).unwrap();

        assert_eq!(decoded.grant_jws, stored.grant_jws);
        assert_eq!(decoded.client_key_secret, stored.client_key_secret);
        assert_eq!(decoded.homeserver_pk, stored.homeserver_pk);
        assert!(matches!(decoded.signed_approval, StoredApproval::None));
    }

    #[test]
    fn key_bearing_secret_round_trip_verifies_approval_and_preserves_keys() {
        let identity = Keypair::random();
        let (mut stored, mut claims) = stored_credential(now_unix() + 3600);
        claims.iss = identity.public_key();
        claims.caps = vec!["/pub/chat/:re".parse().unwrap()];
        stored.grant_jws = claims.sign(&identity, GRANT_JWS_TYP);
        let signed =
            super::super::approval_envelope::GrantApprovalEnvelope::sign(&identity, &claims);
        stored.signed_approval = StoredApproval::Direct(SignedApproval::new(&signed));

        let encoded = Zeroizing::new(stored.encode());
        assert!(encoded.starts_with(STORED_GRANT_CREDENTIAL_APPROVAL_PREFIX));
        let decoded = StoredGrantCredential::decode(&encoded).unwrap();
        let (_, approval) =
            restore_verified_approval(decoded.signed_approval.as_str(), &decoded.grant_jws)
                .unwrap()
                .unwrap();
        let keys = approval.encryption_keys;
        let path = pubky_common::StoragePath::new("/pub/chat/message").unwrap();
        let expected = ScopedEncryptionKeyBundle::from_identity_secret(&identity.secret(), [&path]);
        assert_eq!(
            *keys.derive_for_path(&path).unwrap(),
            *expected.derive_for_path(&path).unwrap()
        );
        keys.derive_for_path(&pubky_common::StoragePath::new("/pub/other/file").unwrap())
            .unwrap_err();
        assert!(!format!("{decoded:?}").contains(signed.as_str()));

        let (other, _) = stored_credential(now_unix() + 3600);
        restore_verified_approval(Some(&signed), &other.grant_jws).unwrap_err();
        let mut tampered = signed.as_bytes().to_vec();
        let signature_start = signed.rfind('.').unwrap() + 1;
        tampered[signature_start] = if tampered[signature_start] == b'A' {
            b'B'
        } else {
            b'A'
        };
        restore_verified_approval(
            Some(std::str::from_utf8(&tampered).unwrap()),
            &stored.grant_jws,
        )
        .unwrap_err();
    }

    fn expired_key_credential() -> (
        StoredGrantCredential,
        DelegatedGrantCredentialState,
        Keypair,
    ) {
        let identity = Keypair::random();
        let (mut saved, mut claims) = stored_credential(1);
        claims.iat = 0;
        claims.iss = identity.public_key();
        claims.caps = vec!["/pub/chat/:re".parse().unwrap()];
        saved.grant_jws = claims.sign(&identity, GRANT_JWS_TYP);
        let signed =
            super::super::approval_envelope::GrantApprovalEnvelope::sign(&identity, &claims);
        saved.signed_approval = StoredApproval::Direct(SignedApproval::new(&signed));
        let delegated = DelegatedGrantCredentialState {
            grant_jws: saved.grant_jws.clone(),
            homeserver_pk: saved.homeserver_pk.clone(),
            key_id: "missing-browser-key".into(),
            client_pk: claims.cnf,
        };
        (saved, delegated, identity)
    }

    #[test]
    fn offline_key_recovery_accepts_expiry_without_relaxing_session_restore() {
        let (saved, delegated, identity) = expired_key_credential();
        let token = Zeroizing::new(saved.encode());
        let (local_claims, local_keys) = GrantCredential::restore_encryption_keys(&token)
            .unwrap()
            .unwrap();
        let (delegated_claims, delegated_keys) =
            GrantCredential::restore_encryption_keys_from_approval(
                &delegated.grant_jws,
                saved.signed_approval.as_str(),
            )
            .unwrap()
            .unwrap();
        assert_eq!(local_claims.iss, identity.public_key());
        assert_eq!(local_claims.jti, delegated_claims.jti);
        assert_eq!(delegated_claims.iss, identity.public_key());
        let path = pubky_common::StoragePath::new("/pub/chat/message").unwrap();
        let expected = ScopedEncryptionKeyBundle::from_identity_secret(&identity.secret(), [&path]);
        let shared_local = GrantCredential::from_shared_secret(&token).unwrap();
        let shared_delegated = GrantCredential::from_shared_delegated_state(
            delegated.clone(),
            test_delegated_signer(),
            saved.signed_approval.as_str(),
        )
        .unwrap();
        assert!(shared_local.signed_approval().is_some());
        assert!(shared_delegated.signed_approval().is_some());
        for keys in [
            &local_keys,
            &delegated_keys,
            shared_local.encryption_keys().unwrap(),
            shared_delegated.encryption_keys().unwrap(),
        ] {
            assert_eq!(
                *keys.derive_for_path(&path).unwrap(),
                *expected.derive_for_path(&path).unwrap()
            );
            keys.derive_for_path(&pubky_common::StoragePath::new("/pub/other/file").unwrap())
                .unwrap_err();
            keys.derive_for_path(&pubky_common::StoragePath::new("/pub/chat/").unwrap())
                .unwrap_err();
        }
        assert!(
            restore_material(saved, false)
                .unwrap_err()
                .to_string()
                .contains("has expired")
        );
        assert!(
            restore_delegated_material(delegated, test_delegated_signer(), false, None)
                .unwrap_err()
                .to_string()
                .contains("has expired")
        );
    }

    #[test]
    fn offline_key_recovery_rejects_tampering_and_mismatched_grants() {
        let (mut saved, mut delegated, _) = expired_key_credential();
        let StoredApproval::Direct(signed) = saved.signed_approval.clone() else {
            panic!("expected a direct approval");
        };
        let (other, _) = stored_credential(now_unix() + 3600);
        delegated.grant_jws = other.grant_jws.clone();
        GrantCredential::restore_encryption_keys_from_approval(
            &delegated.grant_jws,
            Some(signed.as_str()),
        )
        .unwrap_err();
        let original_grant = std::mem::replace(&mut saved.grant_jws, other.grant_jws);
        GrantCredential::restore_encryption_keys(&saved.encode()).unwrap_err();
        saved.grant_jws = original_grant;
        delegated.grant_jws = saved.grant_jws.clone();

        let mut tampered = signed.as_str().as_bytes().to_vec();
        let signature_start = signed.as_str().rfind('.').unwrap() + 1;
        tampered[signature_start] = if tampered[signature_start] == b'A' {
            b'B'
        } else {
            b'A'
        };
        let tampered = Zeroizing::new(String::from_utf8(tampered).unwrap());
        saved.signed_approval = StoredApproval::Direct(SignedApproval::new(&tampered));
        GrantCredential::from_shared_secret(&saved.encode()).unwrap_err();
        GrantCredential::from_shared_delegated_state(
            delegated.clone(),
            test_delegated_signer(),
            Some(&tampered),
        )
        .unwrap_err();
        GrantCredential::restore_encryption_keys(&saved.encode()).unwrap_err();
        GrantCredential::restore_encryption_keys_from_approval(
            &delegated.grant_jws,
            Some(&tampered),
        )
        .unwrap_err();
        GrantCredential::restore_encryption_keys("malformed").unwrap_err();
    }

    #[test]
    fn offline_legacy_restore_returns_no_keys() {
        let (saved, _) = stored_credential(1);
        assert!(
            GrantCredential::restore_encryption_keys(&saved.encode())
                .unwrap()
                .is_none()
        );
        let (_, delegated, _) = expired_key_credential();
        assert!(
            GrantCredential::restore_encryption_keys_from_approval(&delegated.grant_jws, None)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn v2_secret_rejects_missing_approval() {
        let (stored, _) = stored_credential(now_unix() + 3600);
        let token = stored.encode().replacen(
            STORED_GRANT_CREDENTIAL_PREFIX,
            STORED_GRANT_CREDENTIAL_APPROVAL_PREFIX,
            1,
        );
        StoredGrantCredential::decode(&token).unwrap_err();
        StoredGrantCredential::decode(&format!("{token}:")).unwrap_err();
    }

    #[test]
    fn restore_material_rejects_mismatched_client_key() {
        let (mut stored, _claims) = stored_credential(now_unix() + 3600);
        stored.client_key_secret = Keypair::random().secret();

        let error = restore_material(stored, false).unwrap_err().to_string();

        assert!(error.contains("client key does not match"));
    }

    #[test]
    fn restore_delegated_material_rejects_mismatched_client_key() {
        let (stored, _claims) = stored_credential(now_unix() + 3600);
        let saved = DelegatedGrantCredentialState {
            grant_jws: stored.grant_jws,
            homeserver_pk: stored.homeserver_pk,
            key_id: "delegated-test-key".into(),
            client_pk: Keypair::random().public_key(),
        };

        let error = restore_delegated_material(saved, test_delegated_signer(), false, None)
            .unwrap_err()
            .to_string();

        assert!(error.contains("client key does not match"));
    }

    #[test]
    fn restore_delegated_material_rejects_expired_grant() {
        let (stored, claims) = stored_credential(now_unix().saturating_sub(1));
        let saved = DelegatedGrantCredentialState {
            grant_jws: stored.grant_jws,
            homeserver_pk: stored.homeserver_pk,
            key_id: "delegated-test-key".into(),
            client_pk: claims.cnf,
        };

        let error = restore_delegated_material(saved, test_delegated_signer(), false, None)
            .unwrap_err()
            .to_string();

        assert!(error.contains("has expired"));
    }

    #[tokio::test]
    async fn export_local_secret_is_only_available_for_local_signers() {
        let (stored, claims) = stored_credential(now_unix() + 3600);
        let local_signer = GrantPopSigner::local(Keypair::from_secret(&stored.client_key_secret));
        let delegated_signer = GrantPopSigner::delegated(
            "delegated-test-key".into(),
            claims.cnf.clone(),
            test_delegated_signer(),
        );

        let local = test_credential(stored.clone(), claims.clone(), local_signer);
        let delegated = test_credential(stored, claims, delegated_signer);

        assert!(local.export_local_secret().await.is_some());
        assert!(delegated.export_local_secret().await.is_none());
        assert!(delegated.export_delegated_restore_state().await.is_some());
    }

    #[test]
    fn restore_material_rejects_expired_grant() {
        let (stored, _claims) = stored_credential(now_unix().saturating_sub(1));

        let error = restore_material(stored, false).unwrap_err().to_string();

        assert!(error.contains("has expired"));
    }

    #[test]
    fn shared_restore_keeps_expired_material_for_logout() {
        let (stored, claims) = stored_credential(now_unix().saturating_sub(1));
        GrantCredential::from_shared_secret(&stored.encode()).unwrap();
        let delegated = DelegatedGrantCredentialState {
            grant_jws: stored.grant_jws,
            homeserver_pk: stored.homeserver_pk,
            key_id: "delegated-test-key".into(),
            client_pk: claims.cnf,
        };
        GrantCredential::from_shared_delegated_state(delegated, test_delegated_signer(), None)
            .unwrap();
    }

    #[test]
    fn stored_grant_credential_decode_rejects_wrong_prefix() {
        let error = StoredGrantCredential::decode("wrong:v:secret:grant")
            .unwrap_err()
            .to_string();

        assert!(error.contains("unsupported grant credential token version"));
    }

    #[tokio::test]
    async fn refresh_server_failure_has_typed_secret_safe_provenance() {
        let fixture = RequestFailureFixture::new(TestServerBehavior::Reply(
            b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 9\r\n\r\nsensitive".to_vec(),
        ))
        .await;
        let credential = fixture.grant_credential(true);

        let error = credential.refresh(&fixture.client).await.unwrap_err();

        assert!(
            matches!(
                &error,
                Error::CredentialRefresh(CredentialRefreshError::Request {
                    status: Some(StatusCode::SERVICE_UNAVAILABLE),
                    ..
                })
            ),
            "unexpected error: {error:?}"
        );
        let display = error.to_string();
        assert_eq!(
            display,
            "Credential refresh failed: Grant credential refresh request failed"
        );
        let debug = format!("{error:?}");
        for secret in [
            "sensitive",
            "test-bearer",
            "auth/grant/session",
            "localhost",
        ] {
            assert!(!display.contains(secret));
            assert!(!debug.contains(secret));
        }
    }

    #[tokio::test]
    async fn refresh_error_status_does_not_wait_for_response_body() {
        let fixture = RequestFailureFixture::new_with_timeout(
            TestServerBehavior::HoldOpenAfterReply(
                b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 9\r\n\r\n".to_vec(),
            ),
            Duration::from_secs(5),
        )
        .await;
        let credential = fixture.grant_credential(true);

        let error =
            tokio::time::timeout(Duration::from_secs(1), credential.refresh(&fixture.client))
                .await
                .expect("refresh must discard the unread error body")
                .unwrap_err();

        assert!(matches!(
            error,
            Error::CredentialRefresh(CredentialRefreshError::Request {
                status: Some(StatusCode::SERVICE_UNAVAILABLE),
                ..
            })
        ));
    }

    #[tokio::test]
    async fn refresh_json_decode_failure_preserves_response_status() {
        let fixture = RequestFailureFixture::new(TestServerBehavior::Reply(
            b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nnot-json".to_vec(),
        ))
        .await;
        let credential = fixture.grant_credential(true);

        let error = credential.refresh(&fixture.client).await.unwrap_err();

        assert!(matches!(
            error,
            Error::CredentialRefresh(CredentialRefreshError::Request {
                status: Some(StatusCode::OK),
                ..
            })
        ));
    }

    #[tokio::test]
    async fn refresh_server_failure_keeps_retry_after() {
        for (status, headers, expected) in [
            (429, "Retry-After: 7\r\n", Some(7)),
            (503, "Retry-After: 7\r\n", Some(7)),
            (429, "", None),
            (429, "Retry-After: soon\r\n", None),
            (429, "Retry-After: 7\r\nRetry-After: 8\r\n", None),
        ] {
            let fixture = RequestFailureFixture::new(TestServerBehavior::Reply(
                format!("HTTP/1.1 {status} Test\r\n{headers}Content-Length: 9\r\n\r\nsensitive")
                    .into_bytes(),
            ))
            .await;
            let credential = fixture.grant_credential(true);

            let error = credential.refresh(&fixture.client).await.unwrap_err();

            let Error::CredentialRefresh(error) = &error else {
                panic!("{status} {headers:?}: {error:?}");
            };
            assert!(
                matches!(error, CredentialRefreshError::Request { status: Some(code), .. } if code.as_u16() == status),
                "{status} {headers:?}: {error:?}"
            );
            assert_eq!(
                error.retry_after(),
                expected.map(Duration::from_secs),
                "{status} {headers:?}"
            );
        }
    }

    #[tokio::test]
    async fn signup_transport_error_masks_the_invite_token() {
        let fixture = RequestFailureFixture::new(TestServerBehavior::Stall).await;
        let homeserver = fixture.homeserver_pk();
        let signer = crate::Pubky::with_client(fixture.client).signer(fixture.user);
        let token = "private-invite";

        let error = signer.signup(&homeserver, Some(token)).await.unwrap_err();

        for message in [error.to_string(), format!("{error:?}")] {
            assert!(message.contains("/auth/grant/signup?signup_token=REDACTED"));
            assert!(!message.contains(token));
        }
    }

    #[tokio::test]
    async fn refresh_timeout_has_typed_secret_safe_provenance() {
        let fixture = RequestFailureFixture::new(TestServerBehavior::Stall).await;
        let credential = fixture.grant_credential(true);

        let error = credential.refresh(&fixture.client).await.unwrap_err();

        assert!(
            matches!(
                &error,
                Error::CredentialRefresh(CredentialRefreshError::Request {
                    status: None,
                    retry_after: None,
                })
            ),
            "unexpected error: {error:?}"
        );
        let debug = format!("{error:?}");
        assert!(!debug.contains("localhost"));
        assert!(!debug.contains("auth/grant/session"));
    }

    #[tokio::test]
    async fn shared_refresh_request_failure_uses_same_secret_safe_error() {
        let fixture = RequestFailureFixture::new(TestServerBehavior::Reply(
            b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 9\r\n\r\nsensitive".to_vec(),
        ))
        .await;
        let credential = fixture.grant_credential(true);
        let coordinator = TestCoordinator::for_credential(&credential).await;

        let error = credential
            .refresh_shared(&fixture.client, &coordinator, None)
            .await
            .unwrap_err();

        assert!(matches!(
            error,
            Error::CredentialRefresh(CredentialRefreshError::Request {
                status: Some(StatusCode::SERVICE_UNAVAILABLE),
                ..
            })
        ));
    }

    #[tokio::test]
    async fn refresh_preserves_local_authentication_failure() {
        let (stored, claims) = stored_credential(now_unix() + 3600);
        let credential = test_credential(
            stored,
            claims.clone(),
            GrantPopSigner::delegated(
                "missing-key".into(),
                claims.cnf,
                super::super::pop_signer::delegated_sign_callback(|_| async {
                    Err(super::super::pop_signer::GrantSigningError::KeyUnavailable(
                        "deleted key".into(),
                    ))
                }),
            ),
        );
        credential.state.lock().await.session.token_expires_at = now_unix();
        let client = PubkyHttpClient::new().unwrap();

        let error = credential.refresh(&client).await.unwrap_err();

        assert!(matches!(
            error,
            Error::Authentication(AuthError::Validation(message)) if message.contains("deleted key")
        ));
    }

    #[tokio::test]
    async fn shared_refresh_preserves_coordinator_request_failure() {
        let (stored, claims) = stored_credential(now_unix() + 3600);
        let signer = GrantPopSigner::local(Keypair::from_secret(&stored.client_key_secret));
        let credential = test_credential(stored, claims, signer);
        let client = PubkyHttpClient::new().unwrap();

        let error = credential
            .refresh_shared(&client, &FailingCoordinator, None)
            .await
            .unwrap_err();

        assert!(matches!(
            error,
            Error::Request(RequestError::Validation { message }) if message == "browser storage failed"
        ));
    }

    #[tokio::test]
    async fn request_in_flight_does_not_hold_the_shared_lease() {
        let fixture = RequestFailureFixture::new(TestServerBehavior::Stall).await;
        let credential = fixture.grant_credential(false);
        let coordinator = Arc::new(TestCoordinator::for_credential(&credential).await);
        let shared: Arc<dyn GrantSessionCoordinator> = Arc::<TestCoordinator>::clone(&coordinator);
        credential.state.lock().await.coordinator = Some(shared);

        // This server reads the request and never answers it.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/resource", listener.local_addr().unwrap());
        let client = fixture.client.clone();
        let request = tokio::spawn(async move {
            credential
                .send(reqwest::Client::new().get(url), &client)
                .await
        });
        let (mut stream, _) = listener.accept().await.unwrap();
        read_request_head(&mut stream).await.unwrap();

        // Refresh and sign-out take the lease exclusively.
        tokio::time::timeout(Duration::from_secs(1), coordinator.acquire(true))
            .await
            .expect("an exclusive lease must not wait for a request in flight")
            .unwrap();
        request.abort();
    }

    #[tokio::test]
    async fn bearer_replaced_while_a_request_is_in_flight_is_replayed_without_an_exchange() {
        // An exchange would reach this stalled homeserver and fail the request.
        let fixture = RequestFailureFixture::new(TestServerBehavior::Stall).await;
        let credential = fixture.grant_credential(false);
        let coordinator = Arc::new(TestCoordinator::for_credential(&credential).await);
        let shared: Arc<dyn GrantSessionCoordinator> = Arc::<TestCoordinator>::clone(&coordinator);
        credential.state.lock().await.coordinator = Some(shared);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/resource", listener.local_addr().unwrap());
        let client = fixture.client.clone();
        let request = tokio::spawn(async move {
            credential
                .send(reqwest::Client::new().get(url), &client)
                .await
        });

        let (mut stream, _) = listener.accept().await.unwrap();
        let head = read_request_head(&mut stream).await.unwrap();
        assert!(head.contains("authorization: bearer test-bearer\r\n"));
        // Another tab refreshes and saves its bearer before the answer arrives.
        coordinator
            .shared
            .lock()
            .await
            .as_mut()
            .unwrap()
            .response
            .token = "other-tab-bearer".into();
        let rejection =
            b"HTTP/1.1 401 Unauthorized\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
        stream.write_all(rejection).await.unwrap();
        stream.shutdown().await.unwrap();

        let (mut stream, _) = tokio::time::timeout(Duration::from_secs(1), listener.accept())
            .await
            .expect("expected a replayed request without an exchange")
            .unwrap();
        let head = read_request_head(&mut stream).await.unwrap();
        assert!(head.contains("authorization: bearer other-tab-bearer\r\n"));
        let accepted = b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
        stream.write_all(accepted).await.unwrap();

        assert_eq!(request.await.unwrap().unwrap().status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn direct_exchange_and_restore_reject_another_user() {
        for restore in [false, true] {
            let (fixture, reply) = RequestFailureFixture::with_deferred_reply().await;
            let credential = fixture.grant_credential(false);
            let mut response = credential.state.lock().await.response();
            response.session.pubky = Keypair::random().public_key();
            reply
                .send(ok_response(&serde_json::to_vec(&response).unwrap()))
                .unwrap();

            let result = if restore {
                let secret = credential.export_local_secret().await.unwrap();
                GrantCredential::import_secret(&secret, &fixture.client).await
            } else {
                let state = credential.state.lock().await;
                credential_from_grant_exchange(
                    &fixture.client,
                    state.grant_jws.clone(),
                    state.grant_claims.clone(),
                    state.client_signer.clone(),
                    state.homeserver_pk.clone(),
                    GrantChain::Direct,
                )
                .await
            };
            assert!(matches!(
                result,
                Err(Error::Authentication(AuthError::Validation(_)))
            ));
        }
    }

    #[tokio::test]
    async fn refresh_rejects_another_user_before_replacing_or_saving_the_bearer() {
        for shared in [false, true] {
            let (fixture, reply) = RequestFailureFixture::with_deferred_reply().await;
            let credential = fixture.grant_credential(true);
            let original = credential.state.lock().await.response();
            let mut response = original.clone();
            response.token = "other-bearer".into();
            response.session.pubky = Keypair::random().public_key();
            reply
                .send(ok_response(&serde_json::to_vec(&response).unwrap()))
                .unwrap();

            let coordinator = Arc::new(TestCoordinator::for_credential(&credential).await);
            if shared {
                credential.state.lock().await.coordinator =
                    Some(Arc::<TestCoordinator>::clone(&coordinator));
            }
            assert!(matches!(
                credential.refresh(&fixture.client).await,
                Err(Error::Authentication(AuthError::Validation(_)))
            ));
            assert_eq!(credential.state.lock().await.response(), original);
            if shared {
                let saved = coordinator.shared.lock().await;
                let saved = saved.as_ref().unwrap();
                assert_eq!(saved.response, original);
                assert!(saved.refresh_pending);
            }
        }
    }

    #[tokio::test]
    async fn revalidation_rejects_another_user_or_broader_capabilities() {
        for change_user in [true, false] {
            let (fixture, reply) = RequestFailureFixture::with_deferred_reply().await;
            let credential = fixture
                .grant_credential_with_caps(false, vec![Capability::read("/pub/test/").unwrap()]);
            let mut session = credential.state.lock().await.session.clone();
            if change_user {
                session.pubky = Keypair::random().public_key();
            } else {
                session.capabilities = vec![Capability::root()];
            }
            reply
                .send(ok_response(&serde_json::to_vec(&session).unwrap()))
                .unwrap();

            let session = PubkySession::from_grant_credential(fixture.client, credential);
            let original = session.info();
            assert!(matches!(
                session.revalidate().await,
                Err(Error::Authentication(AuthError::Validation(_)))
            ));
            assert_eq!(session.info(), original);
        }
    }

    #[tokio::test]
    async fn revalidation_distinguishes_missing_grants_from_refresh_failures() {
        for shared in [false, true] {
            for (status, reason) in [
                (401, "Unauthorized"),
                (404, "Not Found"),
                (403, "Forbidden"),
                (503, "Service Unavailable"),
            ] {
                let response =
                    format!("HTTP/1.1 {status} {reason}\r\nContent-Length: 7\r\n\r\nprivate");
                let fixture =
                    RequestFailureFixture::new(TestServerBehavior::Reply(response.into_bytes()))
                        .await;
                let credential = fixture.grant_credential(true);
                if shared {
                    let coordinator = TestCoordinator::for_credential(&credential).await;
                    credential.state.lock().await.coordinator = Some(Arc::new(coordinator));
                }

                let result = credential
                    .revalidate(&fixture.client, &fixture.user.public_key())
                    .await;
                if status == 401 || status == 404 {
                    assert!(
                        matches!(result, Ok(None)),
                        "{status} refresh rejection must mean missing session, got {result:?}"
                    );
                } else {
                    assert!(
                        matches!(result, Err(Error::CredentialRefresh(CredentialRefreshError::Request { status: Some(code), .. })) if code.as_u16() == status),
                        "{status} refresh failure must remain an error"
                    );
                }
            }
        }
    }

    #[tokio::test]
    async fn revalidation_does_not_treat_uncertain_refresh_as_absence() {
        let fixture = RequestFailureFixture::new(TestServerBehavior::Reply(
            b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n".to_vec(),
        ))
        .await;
        let credential = fixture.grant_credential(false);

        // The one-shot server rejects GET, then closes before the refresh exchange.
        let result = credential
            .revalidate(&fixture.client, &fixture.user.public_key())
            .await;

        assert!(matches!(
            result,
            Err(Error::CredentialRefresh(CredentialRefreshError::Request {
                status: None,
                ..
            }))
        ));
    }

    #[tokio::test]
    async fn account_reports_a_stalled_response_body_as_a_transport_timeout() {
        let fixture = RequestFailureFixture::new_with_timeout(
            TestServerBehavior::HoldOpenAfterReply(
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{".to_vec(),
            ),
            Duration::from_secs(1),
        )
        .await;
        let session = fixture.session(CredentialKind::Grant);
        let grant = session.as_grant().unwrap();

        let error = tokio::time::timeout(Duration::from_secs(5), grant.account())
            .await
            .expect("the client must time out while reading the stalled body")
            .unwrap_err();
        let Error::Request(RequestError::Transport(source)) = error else {
            panic!("expected a transport timeout reading the account body, got {error:?}");
        };
        assert!(source.is_timeout(), "{source:?}");
        assert!(
            source.is_body() || source.is_decode(),
            "expected a body read failure: {source:?}"
        );
    }

    #[tokio::test]
    async fn account_rejects_oversized_body_without_content_length() {
        let mut response = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".to_vec();
        response.extend(std::iter::repeat_n(b' ', MAX_ACCOUNT_RESPONSE_BYTES + 1));
        let fixture = RequestFailureFixture::new_with_timeout(
            TestServerBehavior::HoldOpenAfterReply(response),
            Duration::from_secs(5),
        )
        .await;
        let session = fixture.session(CredentialKind::Grant);

        let error = session.as_grant().unwrap().account().await.unwrap_err();
        let Error::Request(RequestError::Oversized { limit, label }) = error else {
            panic!("expected an oversized account response, got {error:?}");
        };
        assert_eq!(limit, MAX_ACCOUNT_RESPONSE_BYTES);
        assert_eq!(label, "/account response");
    }

    #[tokio::test]
    async fn storage_server_failure_remains_request_error_for_all_credentials() {
        for credential in [CredentialKind::Grant, CredentialKind::Cookie] {
            let fixture = RequestFailureFixture::new(TestServerBehavior::Reply(
                b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 7\r\n\r\nstorage".to_vec(),
            ))
            .await;
            let session = fixture.session(credential);

            let error = session.storage().get("/pub/test/file").await.unwrap_err();

            assert!(matches!(
                error,
                Error::Request(RequestError::Server {
                    status: StatusCode::INTERNAL_SERVER_ERROR,
                    ..
                })
            ));
        }
    }

    #[tokio::test]
    async fn storage_timeout_remains_request_error_for_all_credentials() {
        for credential in [CredentialKind::Grant, CredentialKind::Cookie] {
            let fixture = RequestFailureFixture::new(TestServerBehavior::Stall).await;
            let session = fixture.session(credential);

            let error = session.storage().get("/pub/test/file").await.unwrap_err();

            assert!(matches!(
                error,
                Error::Request(RequestError::Transport(ref source)) if source.is_timeout()
            ));
        }
    }

    #[tokio::test]
    async fn rejected_native_bearer_refreshes_once_across_concurrent_requests() {
        for (retry_status, request_count) in [(200, 8), (401, 1)] {
            let (fixture, response_tx) = RequestFailureFixture::with_deferred_reply().await;
            let credential = fixture.grant_credential(false);
            let mut refreshed = credential.state.lock().await.response();
            refreshed.token = "refreshed-bearer".into();
            response_tx
                .send(ok_response(&serde_json::to_vec(&refreshed).unwrap()))
                .unwrap();

            let server = MockServer::start_async().await;
            let rejected = server
                .mock_async(|when, then| {
                    when.method("PUT")
                        .path("/resource")
                        .header("authorization", "Bearer test-bearer")
                        .header("if", "(<existing-lock>)")
                        .body("original payload");
                    then.status(401);
                })
                .await;
            let retried = server
                .mock_async(|when, then| {
                    when.method("PUT")
                        .path("/resource")
                        .header("authorization", "Bearer refreshed-bearer")
                        .header("if", "(<existing-lock>)")
                        .body("original payload");
                    then.status(retry_status);
                })
                .await;
            let client = reqwest::Client::new();
            let results = futures_util::future::join_all((0..request_count).map(|_| {
                credential.send(
                    client
                        .put(server.url("/resource"))
                        .header("if", "(<existing-lock>)")
                        .body("original payload"),
                    &fixture.client,
                )
            }))
            .await;

            for result in results {
                assert_eq!(result.unwrap().status().as_u16(), retry_status);
            }
            assert!(rejected.calls_async().await > 0);
            retried.assert_calls_async(request_count).await;
            assert_eq!(credential.current_bearer().await, "refreshed-bearer");
        }
    }

    #[tokio::test]
    async fn native_recovery_does_not_retry_other_statuses_or_streamed_bodies() {
        for (status, streamed) in [(403, false), (423, false), (503, false), (401, true)] {
            let fixture = RequestFailureFixture::new(TestServerBehavior::Stall).await;
            let credential = fixture.grant_credential(false);
            let server = MockServer::start_async().await;
            let rejected = server
                .mock_async(|when, then| {
                    when.method("PUT")
                        .header("authorization", "Bearer test-bearer");
                    then.status(status);
                })
                .await;
            let body = if streamed {
                reqwest::Body::wrap_stream(futures_util::stream::once(async {
                    Ok::<_, std::io::Error>("payload")
                }))
            } else {
                reqwest::Body::from("payload")
            };
            let response = credential
                .send(
                    reqwest::Client::new()
                        .put(server.url("/resource"))
                        .body(body),
                    &fixture.client,
                )
                .await
                .unwrap();

            assert_eq!(response.status().as_u16(), status);
            rejected.assert_calls_async(1).await;
            assert_eq!(credential.current_bearer().await, "test-bearer");
        }
    }

    #[tokio::test]
    async fn native_refresh_failure_does_not_repeat_the_rejected_mutation() {
        let fixture = RequestFailureFixture::new_with_timeout(
            TestServerBehavior::Reply(
                b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 7\r\n\r\nprivate".to_vec(),
            ),
            Duration::from_secs(5),
        )
        .await;
        let credential = fixture.grant_credential(false);
        let server = MockServer::start_async().await;
        let rejected = server
            .mock_async(|when, then| {
                when.method("PUT");
                then.status(401);
            })
            .await;

        let error = credential
            .send(
                reqwest::Client::new()
                    .put(server.url("/resource"))
                    .body("payload"),
                &fixture.client,
            )
            .await
            .unwrap_err();

        assert!(
            matches!(
                error,
                Error::CredentialRefresh(CredentialRefreshError::Request {
                    status: Some(StatusCode::SERVICE_UNAVAILABLE),
                    ..
                })
            ),
            "unexpected refresh error: {error:?}"
        );
        rejected.assert_calls_async(1).await;
        assert_eq!(credential.current_bearer().await, "test-bearer");
    }

    #[derive(Clone, Copy)]
    enum CredentialKind {
        Grant,
        Cookie,
    }

    /// Stands in for the browser's Web Lock: an exclusive lease waits for
    /// every other lease to be dropped.
    #[derive(Debug)]
    struct TestCoordinator {
        shared: Arc<tokio::sync::Mutex<Option<SharedGrantSession>>>,
        lock: Arc<tokio::sync::RwLock<()>>,
    }

    impl TestCoordinator {
        /// A coordinator whose saved session holds `credential`'s current bearer.
        async fn for_credential(credential: &GrantCredential) -> Self {
            let session = SharedGrantSession {
                response: credential.state.lock().await.response(),
                refresh_pending: false,
                logout_pending: false,
            };
            Self {
                shared: Arc::new(tokio::sync::Mutex::new(Some(session))),
                lock: Arc::default(),
            }
        }
    }

    #[derive(Debug)]
    struct FailingCoordinator;

    #[async_trait]
    impl GrantSessionCoordinator for FailingCoordinator {
        async fn acquire(&self, _: bool) -> Result<Box<dyn GrantSessionLease>> {
            Err(RequestError::Validation {
                message: "browser storage failed".into(),
            }
            .into())
        }
    }

    #[derive(Debug)]
    struct TestLease {
        shared: Arc<tokio::sync::Mutex<Option<SharedGrantSession>>>,
        _guard: Box<dyn fmt::Debug + Send + Sync>,
    }

    #[async_trait]
    impl GrantSessionCoordinator for TestCoordinator {
        async fn acquire(&self, exclusive: bool) -> Result<Box<dyn GrantSessionLease>> {
            let lock = Arc::clone(&self.lock);
            let guard: Box<dyn fmt::Debug + Send + Sync> = if exclusive {
                Box::new(lock.write_owned().await)
            } else {
                Box::new(lock.read_owned().await)
            };
            Ok(Box::new(TestLease {
                shared: Arc::clone(&self.shared),
                _guard: guard,
            }))
        }
    }

    #[async_trait]
    impl GrantSessionLease for TestLease {
        async fn load(&self) -> Result<Option<SharedGrantSession>> {
            Ok(self.shared.lock().await.clone())
        }

        async fn store(&self, session: &SharedGrantSession) -> Result<()> {
            *self.shared.lock().await = Some(session.clone());
            Ok(())
        }

        async fn remove(&self) -> Result<()> {
            *self.shared.lock().await = None;
            Ok(())
        }
    }

    fn ok_response(body: &[u8]) -> Vec<u8> {
        let mut response =
            format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
        response.extend_from_slice(body);
        response
    }

    /// A client whose homeserver resolves to a one-shot TLS server.
    struct RequestFailureFixture {
        client: PubkyHttpClient,
        user: Keypair,
        homeserver: pkarr::Keypair,
    }

    impl RequestFailureFixture {
        async fn new(behavior: TestServerBehavior) -> Self {
            Self::new_with_timeout(behavior, Duration::from_millis(100)).await
        }

        /// Let the test build a response using the fixture's generated identities.
        async fn with_deferred_reply() -> (Self, tokio::sync::oneshot::Sender<Vec<u8>>) {
            let (tx, rx) = tokio::sync::oneshot::channel();
            let fixture = Self::new_with_timeout(
                TestServerBehavior::DeferredReply(rx),
                Duration::from_secs(5),
            )
            .await;
            (fixture, tx)
        }

        async fn new_with_timeout(behavior: TestServerBehavior, timeout: Duration) -> Self {
            let port = spawn_https_test_server(behavior).await;
            let homeserver = pkarr::Keypair::random();
            let user = Keypair::random();
            let cache = resolver_cache(&homeserver, &user, port);

            let mut builder = PubkyHttpClient::builder();
            builder
                .isolated_pkarr_test()
                .pkarr(|builder| builder.cache(cache))
                .request_timeout(timeout)
                .add_root_certificates_pem(include_bytes!("../../../client/test_certs/ca.pem"))
                .unwrap();
            let fixture = Self {
                client: builder.build().unwrap(),
                user,
                homeserver,
            };
            fixture
                .client
                .features
                .insert(&fixture.homeserver_pk(), &[]);
            fixture
        }

        fn homeserver_pk(&self) -> PublicKey {
            PublicKey::try_from_z32(&self.homeserver.public_key().to_string()).unwrap()
        }

        #[allow(
            deprecated,
            reason = "cookie credential is the supported non-grant control"
        )]
        fn session(&self, credential: CredentialKind) -> PubkySession {
            match credential {
                CredentialKind::Grant => PubkySession::from_grant_credential(
                    self.client.clone(),
                    self.grant_credential(false),
                ),
                CredentialKind::Cookie => PubkySession::from_cookie_credential(
                    self.client.clone(),
                    self.cookie_credential(),
                ),
            }
        }

        /// A credential whose bearer is either already due for refresh or
        /// valid for an hour.
        fn grant_credential(&self, refresh: bool) -> GrantCredential {
            self.grant_credential_with_caps(refresh, vec![Capability::root()])
        }

        fn grant_credential_with_caps(
            &self,
            refresh: bool,
            caps: Vec<Capability>,
        ) -> GrantCredential {
            let client_keypair = Keypair::random();
            let now = now_unix();
            let claims = GrantClaims {
                iss: self.user.public_key(),
                client_id: ClientId::new("refresh-errors.test").unwrap(),
                caps,
                cnf: client_keypair.public_key(),
                jti: GrantId::generate(),
                iat: now,
                exp: now + 3600,
            };
            let homeserver = self.homeserver_pk();
            GrantCredential::from_response(
                GrantSessionResponse {
                    token: "test-bearer".into(),
                    session: GrantSessionInfo {
                        homeserver: homeserver.clone(),
                        pubky: claims.iss.clone(),
                        client_id: claims.client_id.clone(),
                        capabilities: claims.caps.clone(),
                        grant_id: claims.jti.clone(),
                        token_expires_at: if refresh { now } else { now + 3600 },
                        grant_expires_at: claims.exp,
                        created_at: now,
                    },
                },
                claims.sign(&self.user, GRANT_JWS_TYP),
                claims,
                GrantPopSigner::local(client_keypair),
                homeserver,
                GrantChain::Direct,
            )
            .unwrap()
        }

        #[allow(
            deprecated,
            reason = "cookie credential is the supported non-grant control"
        )]
        fn cookie_credential(&self) -> CookieCredential {
            let record = CookieSessionRecord::new(
                &self.user.public_key(),
                Capabilities::from(vec![Capability::root()]),
                None,
            );
            CookieCredential::new(
                self.user.public_key(),
                Some("cookie-secret".into()),
                record,
                Some(self.homeserver_pk()),
            )
        }
    }

    /// How the one-shot TLS server answers the single request it accepts.
    enum TestServerBehavior {
        /// Write these raw HTTP bytes once the request headers have arrived.
        Reply(Vec<u8>),
        DeferredReply(tokio::sync::oneshot::Receiver<Vec<u8>>),
        /// Flush the response and let the client close the connection.
        HoldOpenAfterReply(Vec<u8>),
        /// Keep the connection open without answering.
        Stall,
    }

    /// Accept one TLS connection on an ephemeral `localhost` port and return that port.
    async fn spawn_https_test_server(behavior: TestServerBehavior) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let acceptor = TlsAcceptor::from(Arc::new(test_server_config()));

        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut stream = acceptor.accept(stream).await.unwrap();
            if read_request_head(&mut stream).await.is_none() {
                return;
            }
            match behavior {
                TestServerBehavior::Reply(response) => stream.write_all(&response).await.unwrap(),
                TestServerBehavior::DeferredReply(response) => {
                    stream.write_all(&response.await.unwrap()).await.unwrap();
                }
                TestServerBehavior::HoldOpenAfterReply(response) => {
                    stream.write_all(&response).await.unwrap();
                    stream.flush().await.unwrap();
                    // Keep the response open until the client disconnects, even with an unread request body.
                    let _ = tokio::io::copy(&mut stream, &mut tokio::io::sink()).await;
                }
                TestServerBehavior::Stall => tokio::time::sleep(Duration::from_secs(1)).await,
            }
        });

        port
    }

    fn test_server_config() -> rustls::ServerConfig {
        let server_cert =
            CertificateDer::from_pem_slice(include_bytes!("../../../client/test_certs/server.pem"))
                .unwrap();
        let server_key =
            PrivateKeyDer::from_pem_slice(include_bytes!("../../../client/test_certs/server.key"))
                .unwrap();
        rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![server_cert], server_key)
        .unwrap()
    }

    /// The request line and headers, lowercased. `None` when the client hung
    /// up before sending them.
    async fn read_request_head(stream: &mut (impl AsyncRead + Unpin)) -> Option<String> {
        let mut request = Vec::new();
        let mut buffer = [0; 1024];
        while !request.windows(4).any(|window| window == b"\r\n\r\n") {
            let read = stream.read(&mut buffer).await.unwrap();
            if read == 0 {
                return None;
            }
            request.extend_from_slice(&buffer[..read]);
        }
        Some(String::from_utf8_lossy(&request).to_ascii_lowercase())
    }

    /// Pkarr cache that points `user` at `homeserver` and `homeserver` at
    /// `localhost:port`, so no DHT lookups happen.
    fn resolver_cache(homeserver: &pkarr::Keypair, user: &Keypair, port: u16) -> Arc<dyn Cache> {
        let cache: Arc<dyn Cache> = Arc::new(InMemoryCache::new(NonZeroUsize::new(2).unwrap()));

        let mut endpoint = SVCB::new(10, "localhost".try_into().unwrap());
        endpoint.set_port(port);
        let homeserver_packet = SignedPacket::builder()
            .https(".".try_into().unwrap(), endpoint, 3600)
            .sign(homeserver)
            .unwrap();
        cache.put(&homeserver.public_key().into(), &homeserver_packet);

        let homeserver_z32 = homeserver.public_key().to_string();
        let alias = SVCB::new(0, homeserver_z32.as_str().try_into().unwrap());
        let user_pkarr = pkarr::PublicKey::try_from(user.public_key().z32().as_str()).unwrap();
        let user_packet = SignedPacket::builder()
            .https("_pubky".try_into().unwrap(), alias, 3600)
            .sign(&pkarr::Keypair::from_secret_key(&user.secret()))
            .unwrap();
        cache.put(&user_pkarr.into(), &user_packet);

        cache
    }

    fn stored_credential(exp: u64) -> (StoredGrantCredential, GrantClaims) {
        let user_keypair = Keypair::random();
        let client_keypair = Keypair::random();
        let homeserver_keypair = Keypair::random();
        let claims = GrantClaims {
            iss: user_keypair.public_key(),
            client_id: ClientId::new("stored-grant.test").unwrap(),
            caps: vec![Capability::root()],
            cnf: client_keypair.public_key(),
            jti: GrantId::generate(),
            iat: now_unix(),
            exp,
        };
        let grant_jws = claims.sign(&user_keypair, GRANT_JWS_TYP);
        let stored = StoredGrantCredential {
            grant_jws,
            client_key_secret: client_keypair.secret(),
            homeserver_pk: homeserver_keypair.public_key(),
            signed_approval: StoredApproval::None,
        };
        (stored, claims)
    }

    fn test_credential(
        stored: StoredGrantCredential,
        claims: GrantClaims,
        client_signer: GrantPopSigner,
    ) -> GrantCredential {
        let now = now_unix();
        GrantCredential::from_response(
            GrantSessionResponse {
                token: TEST_BEARER.into(),
                session: GrantSessionInfo {
                    homeserver: stored.homeserver_pk.clone(),
                    pubky: claims.iss.clone(),
                    client_id: claims.client_id.clone(),
                    capabilities: claims.caps.clone(),
                    grant_id: claims.jti.clone(),
                    token_expires_at: now + 300,
                    grant_expires_at: claims.exp,
                    created_at: now,
                },
            },
            stored.grant_jws,
            claims,
            client_signer,
            stored.homeserver_pk,
            GrantChain::Direct,
        )
        .unwrap()
    }

    fn test_delegated_signer() -> DelegatedSignFn {
        super::super::pop_signer::delegated_sign_callback(|_| async { Ok(vec![0; 64]) })
    }

    /// A child grant, its signed child approval and the app key its `cnf` binds.
    struct ChildMaterial {
        user: Keypair,
        app: Keypair,
        parent_jws: String,
        child_jws: String,
        claims: GrantClaims,
        approval: Zeroizing<String>,
    }

    fn child_material(exp: u64) -> ChildMaterial {
        use pubky_common::auth::{
            grant::ChildGrantClaims,
            jws::{CHILD_GRANT_JWS_TYP, PARENT_GRANT_JWS_TYP, sign_jws},
        };

        use super::super::approval_envelope::{
            CHILD_APPROVAL_JWS_TYP, ChildApprovalEnvelope, key_scopes,
        };

        let user = Keypair::random();
        let parent_key = Keypair::random();
        let app = Keypair::random();
        let parent = GrantClaims {
            iss: user.public_key(),
            client_id: ClientId::new("https://parent.example/auth/callback").unwrap(),
            caps: vec!["/pub/:rwe".parse().unwrap(), "/priv/:rwe".parse().unwrap()],
            cnf: parent_key.public_key(),
            jti: GrantId::generate(),
            iat: exp.saturating_sub(7200),
            exp,
        };
        let child = ChildGrantClaims {
            grant: GrantClaims {
                iss: user.public_key(),
                client_id: ClientId::new("https://chat.example/auth/callback").unwrap(),
                caps: vec![
                    "/pub/chat/:rw".parse().unwrap(),
                    "/priv/chat/:rwe".parse().unwrap(),
                ],
                cnf: app.public_key(),
                jti: GrantId::generate(),
                iat: exp.saturating_sub(7200),
                exp,
            },
            parent_jti: parent.jti.clone(),
        };
        let parent_jws = sign_jws(&user, PARENT_GRANT_JWS_TYP, &parent);
        let child_jws = sign_jws(&parent_key, CHILD_GRANT_JWS_TYP, &child);
        let envelope = ChildApprovalEnvelope {
            parent: parent_jws.clone(),
            child: child_jws.clone(),
            recipient: "recipient".into(),
            state: "state".into(),
            encryption_keys: ScopedEncryptionKeyBundle::from_identity_secret(
                &user.secret(),
                key_scopes(&child.grant.caps),
            ),
        };
        let approval = Zeroizing::new(sign_jws(&parent_key, CHILD_APPROVAL_JWS_TYP, &envelope));
        ChildMaterial {
            user,
            app,
            parent_jws,
            child_jws,
            claims: child.grant,
            approval,
        }
    }

    fn child_token(material: &ChildMaterial) -> StoredGrantCredential {
        StoredGrantCredential {
            grant_jws: material.child_jws.clone(),
            client_key_secret: material.app.secret(),
            homeserver_pk: Keypair::random().public_key(),
            signed_approval: StoredApproval::Child(SignedApproval::new(&material.approval)),
        }
    }

    fn child_state(material: &ChildMaterial) -> DelegatedGrantCredentialState {
        DelegatedGrantCredentialState {
            grant_jws: material.child_jws.clone(),
            homeserver_pk: Keypair::random().public_key(),
            key_id: "child-key".into(),
            client_pk: material.app.public_key(),
        }
    }

    #[tokio::test]
    async fn child_tokens_keep_the_chain_and_round_trip() {
        let material = child_material(now_unix() + 3600);
        let token = Zeroizing::new(child_token(&material).encode());
        assert!(token.starts_with("pubky-grant-credential-v3:"));

        let credential = GrantCredential::from_shared_secret(&token).unwrap();
        assert_eq!(
            credential.parent_grant(),
            Some(material.parent_jws.as_str())
        );
        assert_eq!(
            credential.signed_approval(),
            Some(material.approval.as_str())
        );
        assert_eq!(credential.export_local_secret().await.unwrap(), *token);

        let (claims, keys) = GrantCredential::restore_encryption_keys(&token)
            .unwrap()
            .unwrap();
        assert_eq!(claims, material.claims);
        let file = pubky_common::StoragePath::new("/priv/chat/message").unwrap();
        let expected = ScopedEncryptionKeyBundle::from_identity_secret(
            &material.user.secret(),
            [&pubky_common::StoragePath::new("/priv/chat/").unwrap()],
        );
        assert_eq!(
            *keys.derive_for_path(&file).unwrap(),
            *expected.derive_for_path(&file).unwrap()
        );
        let (claims, _) =
            GrantCredential::restore_child_encryption_keys(&material.child_jws, &material.approval)
                .unwrap();
        assert_eq!(claims, material.claims);
        assert!(!format!("{credential:?}").contains(material.approval.as_str()));
    }

    #[test]
    fn child_and_direct_formats_never_stand_in_for_each_other() {
        let material = child_material(now_unix() + 3600);
        let v3 = child_token(&material).encode();
        let (direct, _) = stored_credential(now_unix() + 3600);
        let direct_approval = {
            let identity = Keypair::random();
            let (mut stored, mut claims) = stored_credential(now_unix() + 3600);
            claims.iss = identity.public_key();
            stored.grant_jws = claims.sign(&identity, GRANT_JWS_TYP);
            let signed =
                super::super::approval_envelope::GrantApprovalEnvelope::sign(&identity, &claims);
            stored.signed_approval = StoredApproval::Direct(SignedApproval::new(&signed));
            stored
        };

        // A child approval in a V2 token, a child grant in a V1 token, and a
        // direct approval in a V3 token.
        let as_v2 = v3.replacen(
            STORED_GRANT_CREDENTIAL_CHILD_PREFIX,
            STORED_GRANT_CREDENTIAL_APPROVAL_PREFIX,
            1,
        );
        let bare_child = StoredGrantCredential {
            signed_approval: StoredApproval::None,
            ..child_token(&material)
        }
        .encode();
        let direct_as_v3 = direct_approval.encode().replacen(
            STORED_GRANT_CREDENTIAL_APPROVAL_PREFIX,
            STORED_GRANT_CREDENTIAL_CHILD_PREFIX,
            1,
        );
        for token in [as_v2, bare_child, direct_as_v3] {
            GrantCredential::from_shared_secret(&token).unwrap_err();
            GrantCredential::restore_encryption_keys(&token).unwrap_err();
        }
        // The approval must hold exactly the stored child.
        let swapped = StoredGrantCredential {
            grant_jws: child_material(now_unix() + 3600).child_jws,
            ..child_token(&material)
        };
        GrantCredential::from_shared_secret(&swapped.encode()).unwrap_err();

        // Delegated restore keeps the same separation.
        let state = child_state(&material);
        GrantCredential::from_shared_delegated_state(
            state.clone(),
            test_delegated_signer(),
            Some(&material.approval),
        )
        .unwrap_err();
        GrantCredential::from_shared_delegated_state(state.clone(), test_delegated_signer(), None)
            .unwrap_err();
        let direct_state = DelegatedGrantCredentialState {
            grant_jws: direct_approval.grant_jws.clone(),
            homeserver_pk: direct.homeserver_pk,
            key_id: "direct".into(),
            client_pk: Keypair::from_secret(&direct_approval.client_key_secret).public_key(),
        };
        GrantCredential::from_shared_delegated_child(
            direct_state,
            test_delegated_signer(),
            direct_approval.signed_approval.as_str().unwrap(),
        )
        .unwrap_err();
        GrantCredential::restore_child_encryption_keys(
            &direct_approval.grant_jws,
            direct_approval.signed_approval.as_str().unwrap(),
        )
        .unwrap_err();
        GrantCredential::restore_encryption_keys_from_approval(
            &material.child_jws,
            Some(&material.approval),
        )
        .unwrap_err();
    }

    #[tokio::test]
    async fn delegated_children_restore_with_their_approval_or_only_to_sign_out() {
        let material = child_material(now_unix() + 3600);
        let state = child_state(&material);
        let restored = GrantCredential::from_shared_delegated_child(
            state.clone(),
            test_delegated_signer(),
            &material.approval,
        )
        .unwrap();
        assert_eq!(restored.parent_grant(), Some(material.parent_jws.as_str()));
        assert!(restored.encryption_keys().is_some());
        assert!(restored.export_local_secret().await.is_none());

        let mut other_key = state.clone();
        other_key.client_pk = Keypair::random().public_key();
        GrantCredential::from_shared_delegated_child(
            other_key,
            test_delegated_signer(),
            &material.approval,
        )
        .unwrap_err();
        let other_child = child_material(now_unix() + 3600);
        GrantCredential::from_shared_delegated_child(
            state.clone(),
            test_delegated_signer(),
            &other_child.approval,
        )
        .unwrap_err();

        // After sign-out deleted the approval, only the public chain remains.
        let logout = GrantCredential::from_shared_delegated_child_logout(
            state,
            &material.parent_jws,
            test_delegated_signer(),
        )
        .unwrap();
        assert_eq!(logout.parent_grant(), Some(material.parent_jws.as_str()));
        assert!(logout.encryption_keys().is_none());
        assert!(logout.signed_approval().is_none());

        // A local child without its approval can't be exported either.
        let homeserver = Keypair::random().public_key();
        let local = GrantCredential::from_response(
            GrantSessionResponse {
                token: String::new(),
                session: GrantSessionInfo {
                    homeserver: homeserver.clone(),
                    pubky: material.claims.iss.clone(),
                    client_id: material.claims.client_id.clone(),
                    capabilities: material.claims.caps.clone(),
                    grant_id: material.claims.jti.clone(),
                    token_expires_at: 0,
                    grant_expires_at: material.claims.exp,
                    created_at: 0,
                },
            },
            material.child_jws.clone(),
            material.claims.clone(),
            GrantPopSigner::local(material.app),
            homeserver,
            GrantChain::Child {
                parent_jws: material.parent_jws.clone(),
            },
        )
        .unwrap();
        assert!(local.export_local_secret().await.is_none());
    }

    #[tokio::test]
    async fn custom_proofs_refuse_child_grants() {
        let material = child_material(now_unix() + 3600);
        let credential =
            GrantCredential::from_shared_secret(&child_token(&material).encode()).unwrap();
        let error = credential
            .create_custom_pop(serde_json::json!({}))
            .await
            .unwrap_err();
        assert!(error.to_string().contains("child grants"), "{error}");
    }

    #[test]
    fn exchange_and_logout_bodies_carry_the_parent_only_for_children() {
        let direct = super::super::grant_exchange::grant_proof_body("grant", None, "pop");
        assert_eq!(
            direct,
            serde_json::json!({ "grant": "grant", "pop": "pop" })
        );
        let child = super::super::grant_exchange::grant_proof_body("grant", Some("parent"), "pop");
        assert_eq!(
            child,
            serde_json::json!({ "parent": "parent", "grant": "grant", "pop": "pop" })
        );
    }

    #[tokio::test]
    async fn can_attach_to_only_matches_bound_homeserver() {
        let bound = Keypair::random().public_key();
        let other = Keypair::random().public_key();
        let (mut stored, claims) = stored_credential(now_unix() + 3600);
        stored.homeserver_pk = bound.clone();
        let client_signer = GrantPopSigner::local(Keypair::from_secret(&stored.client_key_secret));
        let credential = test_credential(stored, claims, client_signer);

        assert!(
            credential.can_attach_to(&bound).await,
            "grant credential must attach to the homeserver it was minted for"
        );
        assert!(
            !credential.can_attach_to(&other).await,
            "grant credential must NOT attach to a homeserver it was not minted for"
        );
    }

    #[tokio::test]
    async fn grant_session_request_routes_through_bound_homeserver() {
        use pkarr::{SignedPacket, dns::rdata::SVCB};

        let (mut stored, claims) = stored_credential(now_unix() + 3600);
        let homeserver_keypair = pkarr::Keypair::random();
        stored.homeserver_pk =
            PublicKey::try_from_z32(&homeserver_keypair.public_key().to_string()).unwrap();
        let icann = SVCB::new(10, "example.com".try_into().unwrap());
        let homeserver_packet = SignedPacket::builder()
            .https(".".try_into().unwrap(), icann, 3600)
            .sign(&homeserver_keypair)
            .unwrap();
        let client_signer = GrantPopSigner::local(Keypair::from_secret(&stored.client_key_secret));
        let credential = test_credential(stored, claims.clone(), client_signer);

        let cache = Arc::new(InMemoryCache::new(NonZeroUsize::MIN));
        let mut builder = PubkyHttpClient::builder();
        builder
            .isolated_pkarr_test()
            .pkarr(|b| b.cache(Arc::<InMemoryCache>::clone(&cache)));
        let client = builder.build().unwrap();
        cache.put(&homeserver_keypair.public_key().into(), &homeserver_packet);

        let request = credential
            .grant_session_request(&client, Method::POST)
            .await
            .unwrap()
            .build()
            .unwrap();

        assert_eq!(request.url().host_str(), Some("example.com"));
        assert_eq!(request.url().path(), "/auth/grant/session");
        assert_eq!(
            request.headers().get("pubky-host").unwrap(),
            &claims.iss.z32()
        );
    }
}
