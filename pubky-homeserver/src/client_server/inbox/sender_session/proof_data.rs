//! The application data a sender session proof must sign.
//!
//! `pubky-custom-pop-v1` is a general-purpose proof type, so the signed `data`
//! carries its own `type` to separate inbox session proofs from other custom
//! proofs, and an `audience` to bind the proof to one homeserver: its public
//! key in z-base-32. A proof for one homeserver's inbox therefore can't sign
//! in at another.

use pubky_common::crypto::PublicKey;
use serde::Deserialize;
use serde_json::Value;

pub(crate) const INBOX_SESSION_PROOF_TYPE: &str = "pubky-inbox-session-v1";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InboxSessionProofData {
    r#type: String,
    audience: String,
}

/// Whether `data` is exactly
/// `{"type": "pubky-inbox-session-v1", "audience": <homeserver z-base-32>}`.
///
/// Rejects any other JSON type, missing or unknown fields, and non-string
/// values. Both values compare byte for byte: no trimming, case folding, or
/// `pubky` prefix.
pub(crate) fn is_inbox_session_proof_for(data: &Value, homeserver: &PublicKey) -> bool {
    // Serde also deserializes structs from JSON arrays, so require an object first.
    if !data.is_object() {
        return false;
    }
    let Ok(proof_data) = InboxSessionProofData::deserialize(data) else {
        return false;
    };
    proof_data.r#type == INBOX_SESSION_PROOF_TYPE && proof_data.audience == homeserver.z32()
}

#[cfg(test)]
mod tests {
    use pubky_common::crypto::Keypair;
    use serde_json::json;

    use super::*;

    #[test]
    fn accepts_the_exact_data() {
        let homeserver = Keypair::random().public_key();
        let data = json!({ "type": "pubky-inbox-session-v1", "audience": homeserver.z32() });

        assert!(is_inbox_session_proof_for(&data, &homeserver));
    }

    #[test]
    fn rejects_wrong_values() {
        let homeserver = Keypair::random().public_key();
        let z32 = homeserver.z32();
        for data in [
            json!({ "type": "pubky-inbox-session-v2", "audience": z32 }),
            json!({ "type": "pubky-inbox-session-v1", "audience": Keypair::random().public_key().z32() }),
            json!({ "type": "pubky-inbox-session-v1", "audience": format!("pubky{z32}") }),
            json!({ "type": "pubky-inbox-session-v1", "audience": z32.to_uppercase() }),
            json!({ "type": "pubky-inbox-session-v1", "audience": format!(" {z32}") }),
        ] {
            assert!(!is_inbox_session_proof_for(&data, &homeserver), "{data}");
        }
    }

    #[test]
    fn rejects_wrong_shapes() {
        let homeserver = Keypair::random().public_key();
        let z32 = homeserver.z32();
        for data in [
            json!({ "audience": z32 }),
            json!({ "type": "pubky-inbox-session-v1" }),
            json!({ "type": "pubky-inbox-session-v1", "audience": z32, "extra": "x" }),
            json!({ "type": "pubky-inbox-session-v1", "audience": 1 }),
            json!({ "type": null, "audience": z32 }),
            json!(["pubky-inbox-session-v1", z32]),
            json!("pubky-inbox-session-v1"),
            json!(null),
        ] {
            assert!(!is_inbox_session_proof_for(&data, &homeserver), "{data}");
        }
    }
}
