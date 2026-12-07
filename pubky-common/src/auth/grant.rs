//! Grant token claims type.
//!
//! A Grant is a user-signed JWS that authorizes a client to act on behalf
//! of the user with specific capabilities. This module provides the claims
//! type shared between Ring (signs), SDK (decodes), and homeserver (verifies).
//!
//! Parent grants use the same claims with the `pubky-parent-grant` JWS type.
//! [`ChildGrantClaims`] are signed by the parent's `cnf` key instead of the user.

use serde::{Deserialize, Serialize};
use url::Url;

use crate::{
    auth::jws::{self, ClientId, GrantId},
    capabilities::{Capabilities, Capability},
    crypto::PublicKey,
    keys::Keypair,
};

/// Maximum parent lifetime: 730 days, matching the SDK's default grant lifetime.
pub const MAX_PARENT_GRANT_LIFETIME_SECS: u64 = 2 * 365 * 24 * 3600;

/// Maximum length of a parent or child grant's capability list, in bytes of
/// the comma-joined form that [`Capabilities`]' `Display` produces.
///
/// Bounds what the homeserver stores and returns per grant.
pub const MAX_GRANT_CAPABILITIES_LEN: usize = 4096;

/// Maximum number of active apps (unrevoked, unexpired children) under one parent.
///
/// Replacing an app's current child doesn't count against the limit.
pub const MAX_ACTIVE_CHILDREN_PER_PARENT: usize = 64;

/// Why a parent or child grant's capability list is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum DelegatedCapsError {
    /// The list names no capability.
    #[error("a parent or child grant must name at least one capability")]
    Empty,
    /// The comma-joined list is longer than [`MAX_GRANT_CAPABILITIES_LEN`].
    #[error("the capability list is longer than {MAX_GRANT_CAPABILITIES_LEN} bytes")]
    TooLong,
}

/// Check a parent or child grant's capability list: not empty, and at most
/// [`MAX_GRANT_CAPABILITIES_LEN`] bytes when comma-joined.
///
/// Direct grants don't have these limits.
pub fn check_delegated_caps(caps: &[Capability]) -> Result<(), DelegatedCapsError> {
    if caps.is_empty() {
        return Err(DelegatedCapsError::Empty);
    }
    let separators = caps.len() - 1;
    let len = caps.iter().map(|cap| cap.to_string().len()).sum::<usize>() + separators;
    if len > MAX_GRANT_CAPABILITIES_LEN {
        return Err(DelegatedCapsError::TooLong);
    }
    Ok(())
}

/// The most a parent grant can authorize. Excludes `/:rw`, so delegated
/// sessions can't manage grants.
pub fn parent_grant_ceiling() -> Capabilities {
    "/pub/:rwe,/priv/:rwe"
        .parse()
        .expect("invariant: the parent ceiling is a valid capability list")
}

/// Parse a redirect callback that is a canonical HTTPS URL without credentials or a fragment.
pub fn parse_exact_callback(callback: &str) -> Option<Url> {
    Url::parse(callback).ok().filter(|url| {
        callback.len() <= 253
            && url.scheme() == "https"
            && url.as_str() == callback
            && url.username().is_empty()
            && url.password().is_none()
            && url.fragment().is_none()
    })
}

/// Whether `limit` permits every scope and action in `caps`.
///
/// Compares canonical paths and actions, not string prefixes.
pub fn caps_within(limit: &Capabilities, caps: &[Capability]) -> bool {
    caps.iter().all(|cap| {
        cap.actions()
            .iter()
            .all(|action| limit.permits(cap.scope(), *action))
    })
}

/// Grant JWS claims — the serializable JWS claims.
///
/// All public key fields use [`PublicKey`] (z32 string in JSON).
/// Capabilities use [`Capability`] (serializes as `"/scope:actions"` strings).
///
/// # JSON representation
/// ```json
/// {
///   "iss": "{user_pubky_z32}",
///   "client_id": "franky.pubky.app",
///   "caps": ["/pub/franky/:rw"],
///   "cnf": "{client_pubky_z32}",
///   "jti": "{grant_id}",
///   "iat": 1700000000,
///   "exp": 1731536000
/// }
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantClaims {
    /// User public key (grant signer).
    pub iss: PublicKey,
    /// Application identifier chosen by the app.
    pub client_id: ClientId,
    /// Authorized capabilities.
    pub caps: Vec<Capability>,
    /// Client public key for Proof-of-Possession.
    pub cnf: PublicKey,
    /// Grant ID (revocation target).
    pub jti: GrantId,
    /// Issued-at timestamp (Unix seconds).
    pub iat: u64,
    /// Expiry timestamp (Unix seconds).
    pub exp: u64,
}

impl GrantClaims {
    /// Decode a Grant JWS without verifying the signature.
    ///
    /// `compact` is a JWS Compact Serialization string (`header.payload.signature`).
    /// SDK uses this to inspect grant contents and check expiry
    /// without needing the signer's public key.
    pub fn decode(compact: &str) -> Result<Self, jws::Error> {
        jws::decode_jws_payload(compact)
    }

    /// Sign the GrantClaims as a JWS using the provided keypair.
    /// `jws_type` is the JWS "typ" header value (e.g. "pubky-grant").
    pub fn sign(&self, keypair: &Keypair, jws_type: &str) -> String {
        jws::sign_jws(keypair, jws_type, self)
    }
}

/// Child grant JWS claims: [`GrantClaims`] plus a reference to the parent.
///
/// `iss` names the authorized user, but the signature is verified against the
/// parent's `cnf` key. `client_id` is the app's stable identifier.
///
/// # JSON representation
/// ```json
/// {
///   "iss": "{user_pubky_z32}",
///   "client_id": "chat",
///   "caps": ["/pub/chat/v1/:rw", "/priv/chat/v1/:rwe"],
///   "cnf": "{app_pubky_z32}",
///   "jti": "{grant_id}",
///   "parent_jti": "{parent_grant_id}",
///   "iat": 1700000000,
///   "exp": 1731536000
/// }
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChildGrantClaims {
    /// Claims shared with direct grants and parent grants.
    #[serde(flatten)]
    pub grant: GrantClaims,
    /// The `jti` of the parent grant.
    pub parent_jti: GrantId,
}

impl ChildGrantClaims {
    /// Decode a child grant JWS without verifying the signature.
    pub fn decode(compact: &str) -> Result<Self, jws::Error> {
        jws::decode_jws_payload(compact)
    }

    /// Sign the claims as a `pubky-child-grant` JWS with the parent's `cnf` key.
    pub fn sign(&self, parent_keypair: &Keypair) -> String {
        jws::sign_jws(parent_keypair, jws::CHILD_GRANT_JWS_TYP, self)
    }
}

#[cfg(test)]
mod tests {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};

    use crate::crypto::Keypair;

    use super::*;

    #[test]
    fn grant_claims_serde_roundtrip() {
        let user_kp = Keypair::random();
        let client_kp = Keypair::random();

        let grant = GrantClaims {
            iss: user_kp.public_key(),
            client_id: ClientId::new("test.app").unwrap(),
            caps: vec![Capability::root()],
            cnf: client_kp.public_key(),
            jti: GrantId::generate(),
            iat: 1700000000,
            exp: 1731536000,
        };

        let json = serde_json::to_string(&grant).unwrap();
        let parsed: GrantClaims = serde_json::from_str(&json).unwrap();
        assert_eq!(grant, parsed);
    }

    #[test]
    fn grant_claims_decode_from_jws() {
        let user_kp = Keypair::random();
        let client_kp = Keypair::random();

        let grant = GrantClaims {
            iss: user_kp.public_key(),
            client_id: ClientId::new("test.app").unwrap(),
            caps: vec![Capability::root()],
            cnf: client_kp.public_key(),
            jti: GrantId::generate(),
            iat: 1700000000,
            exp: 1731536000,
        };

        // Construct a fake JWS compact string (header.payload.signature)
        let header = URL_SAFE_NO_PAD.encode(b"{\"alg\":\"EdDSA\",\"typ\":\"pubky-grant\"}");
        let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&grant).unwrap());
        let compact = format!("{}.{}.fakesignature", header, payload);

        let decoded = GrantClaims::decode(&compact).unwrap();
        assert_eq!(decoded, grant);
    }

    /// A capability list whose comma-joined form is exactly `len` bytes.
    fn caps_of_len(len: usize) -> Vec<Capability> {
        // "/pub/" + name + "/:r" is 8 bytes plus the name.
        let cap = |name_len: usize| -> Capability {
            format!("/pub/{}/:r", "a".repeat(name_len)).parse().unwrap()
        };
        let mut caps = Vec::new();
        let mut remaining = len;
        // Path segments are at most 255 bytes.
        while remaining > 250 {
            caps.push(cap(200));
            remaining -= 208 + 1;
        }
        caps.push(cap(remaining - 8));
        assert_eq!(Capabilities::from(caps.clone()).to_string().len(), len);
        caps
    }

    #[test]
    fn delegated_caps_must_be_non_empty_and_bounded() {
        assert_eq!(check_delegated_caps(&[]), Err(DelegatedCapsError::Empty));
        check_delegated_caps(&caps_of_len(MAX_GRANT_CAPABILITIES_LEN)).unwrap();
        assert_eq!(
            check_delegated_caps(&caps_of_len(MAX_GRANT_CAPABILITIES_LEN + 1)),
            Err(DelegatedCapsError::TooLong)
        );
    }

    #[test]
    fn child_grant_claims_use_flat_json() {
        let child = ChildGrantClaims {
            grant: GrantClaims {
                iss: Keypair::random().public_key(),
                client_id: ClientId::new("https://chat.example/auth/callback").unwrap(),
                caps: vec!["/priv/chat/:rwe".parse().unwrap()],
                cnf: Keypair::random().public_key(),
                jti: GrantId::generate(),
                iat: 1700000000,
                exp: 1731536000,
            },
            parent_jti: GrantId::generate(),
        };

        let compact = child.sign(&Keypair::random());
        assert_eq!(ChildGrantClaims::decode(&compact).unwrap(), child);

        let json = serde_json::to_value(&child).unwrap();
        assert_eq!(json["jti"], child.grant.jti.as_str());
        assert_eq!(json["parent_jti"], child.parent_jti.as_str());
    }
}
