//! Read the homeserver pointer from a user's signed Pkarr packet.

use pkarr::{
    dns::rdata::{RData, HTTPS},
    errors::PublicKeyError,
    SignedPacket,
};

use crate::crypto::PublicKey;

/// Read the homeserver key from the first `_pubky` HTTPS or SVCB record in
/// packet order, regardless of priority. Return `None` if neither is present.
/// Pkarr accepts a key in the final DNS label, including names with a prefix.
///
/// # Errors
/// Returns [`InvalidHomeserverTarget`] if the selected target cannot be parsed
/// as a public key. Later records are ignored.
pub fn homeserver_key_from_packet(
    packet: &SignedPacket,
) -> Result<Option<PublicKey>, InvalidHomeserverTarget> {
    for record in packet.resource_records("_pubky") {
        let binding = match &record.rdata {
            RData::HTTPS(HTTPS(binding)) | RData::SVCB(binding) => binding,
            _ => continue,
        };
        let target = binding.target.to_string();
        let key = PublicKey::try_from_z32(&target)
            .map_err(|source| InvalidHomeserverTarget { target, source })?;
        return Ok(Some(key));
    }
    Ok(None)
}

/// The selected `_pubky` record contains an invalid homeserver target.
#[derive(Debug, thiserror::Error)]
#[error("`_pubky` target `{target}` is not a valid homeserver public key: {source}")]
pub struct InvalidHomeserverTarget {
    target: String,
    source: PublicKeyError,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::Keypair;
    use pkarr::dns::{rdata::SVCB, Name};

    #[test]
    fn reads_only_the_first_https_or_svcb_record() {
        let signer = Keypair::random();
        let host = Keypair::random().public_key();
        let full_target = format!("_pubky.{}", host.z32());
        let qualified = SVCB::new(10, full_target.as_str().try_into().unwrap());
        let invalid = SVCB::new(0, "_pubky.example.com".try_into().unwrap());
        let owner = Name::new("_pubky").unwrap();

        let https_first = SignedPacket::builder()
            .https(owner.clone(), qualified.clone(), 3600)
            .svcb(owner.clone(), invalid.clone(), 3600)
            .sign(&signer)
            .unwrap();
        assert_eq!(
            homeserver_key_from_packet(&https_first).unwrap(),
            Some(host)
        );

        let svcb_first = SignedPacket::builder()
            .svcb(owner.clone(), invalid, 3600)
            .https(owner, qualified, 3600)
            .sign(&signer)
            .unwrap();
        assert_eq!(
            homeserver_key_from_packet(&svcb_first).unwrap_err().target,
            "_pubky.example.com"
        );
    }
}
