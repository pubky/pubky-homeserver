//! Keyed hashes of client IP addresses.
//!
//! The inbox limits how much each client network can store and how often it
//! can act, and stores the hash of the network a ping was sent from. A hash is
//! `HMAC-SHA256(pepper, address prefix)`. The pepper is a secret outside the
//! database, so the database alone doesn't reveal any address, while equal
//! addresses still get equal hashes and can be grouped.
//!
//! The pepper is derived from the homeserver's secret key. Every replica
//! shares that key, so they all hash alike, and the pepper can't get lost or
//! change on its own: it changes only when the key does, which already makes
//! the homeserver a different server.

use std::net::IpAddr;

use hmac::{Hmac, KeyInit, Mac};
use pubky_common::crypto::Keypair;
use sha2::Sha256;

/// Separates the pepper from every other value derived from the server key.
const PEPPER_DERIVATION_LABEL: &[u8] = b"pubky-homeserver inbox client IP hash pepper v1";

/// How many times a network's allowance a site gets, under every limit per
/// IP. Without the site level, an actor with a `/48`, which tunnel brokers
/// hand out for free, would get 65,536 allowances.
pub(crate) const SITE_ALLOWANCE_MULTIPLIER: u32 = 16;

/// The secret key of every [`ClientIpHash`]. Whoever has it can find the
/// address behind a hash by trying them all, so it never enters the database
/// or the logs. Not `Debug`, for the same reason.
#[derive(Clone)]
pub(crate) struct IpHashPepper([u8; 32]);

/// A client IP address prefix, hashed with the homeserver's [`IpHashPepper`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct ClientIpHash([u8; 32]);

/// The hashes of one client IP address at the two levels that limits per IP
/// apply to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ClientIpHashes {
    /// The prefix one client usually controls: a whole IPv4 address, or an
    /// IPv6 `/64`.
    pub network: ClientIpHash,
    /// The prefix one customer usually controls: a whole IPv4 address, or an
    /// IPv6 `/48`, which contains 65,536 networks. Unrelated clients can
    /// share one, for example phones in a mobile carrier's pool.
    pub site: ClientIpHash,
}

impl IpHashPepper {
    /// Derives the pepper from the homeserver's secret key.
    pub(crate) fn derive_from(keypair: &Keypair) -> Self {
        Self(hmac_sha256(&keypair.secret(), &[PEPPER_DERIVATION_LABEL]))
    }

    #[cfg(test)]
    pub(crate) fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Hashes the address's network and site prefixes. An IPv4 address that a
    /// dual-stack socket reports as IPv6 (`::ffff:a.b.c.d`) hashes as IPv4.
    pub(crate) fn hash_client_ip(&self, client_ip: IpAddr) -> ClientIpHashes {
        // The labels keep the inputs of different prefixes from ever being equal.
        match client_ip.to_canonical() {
            IpAddr::V4(address) => {
                // An IPv4 address is its own site: a shorter IPv4 prefix
                // would group too many unrelated users.
                let hash = ClientIpHash(hmac_sha256(&self.0, &[b"ipv4:", &address.octets()]));
                ClientIpHashes {
                    network: hash.clone(),
                    site: hash,
                }
            }
            IpAddr::V6(address) => ClientIpHashes {
                network: ClientIpHash(hmac_sha256(&self.0, &[b"ipv6/64:", &address.octets()[..8]])),
                site: ClientIpHash(hmac_sha256(&self.0, &[b"ipv6/48:", &address.octets()[..6]])),
            },
        }
    }
}

impl ClientIpHash {
    pub(crate) fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts keys of any length");
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pepper() -> IpHashPepper {
        IpHashPepper::new([7; 32])
    }

    fn hash(address: &str) -> ClientIpHashes {
        pepper().hash_client_ip(address.parse().unwrap())
    }

    #[test]
    fn equal_addresses_have_equal_hashes() {
        assert_eq!(hash("203.0.113.7"), hash("203.0.113.7"));
        assert_ne!(hash("203.0.113.7"), hash("203.0.113.8"));
    }

    #[test]
    fn an_ipv4_address_is_its_own_site() {
        let hashes = hash("203.0.113.7");

        assert_eq!(hashes.site, hashes.network);
    }

    #[test]
    fn ipv6_addresses_in_one_64_share_a_network() {
        assert_eq!(hash("2001:db8:1:2::1"), hash("2001:db8:1:2:ffff::9"));
        assert_ne!(
            hash("2001:db8:1:2::1").network,
            hash("2001:db8:1:3::1").network
        );
    }

    #[test]
    fn ipv6_networks_in_one_48_share_a_site() {
        assert_eq!(
            hash("2001:db8:1:2::1").site,
            hash("2001:db8:1:ffff::1").site
        );
        assert_ne!(hash("2001:db8:1:2::1").site, hash("2001:db8:2:2::1").site);
    }

    #[test]
    fn an_ipv6_site_hash_differs_from_its_network_hash() {
        let hashes = hash("2001:db8:1:2::1");

        assert_ne!(hashes.site, hashes.network);
    }

    #[test]
    fn ipv4_mapped_ipv6_addresses_hash_as_ipv4() {
        assert_eq!(hash("::ffff:203.0.113.7"), hash("203.0.113.7"));
    }

    #[test]
    fn the_pepper_is_stable_per_server_key_and_differs_between_keys() {
        let keypair = Keypair::from_secret(&[1; 32]);
        let address = "203.0.113.7".parse().unwrap();

        let first = IpHashPepper::derive_from(&keypair).hash_client_ip(address);
        let again = IpHashPepper::derive_from(&keypair).hash_client_ip(address);
        let other_server =
            IpHashPepper::derive_from(&Keypair::from_secret(&[2; 32])).hash_client_ip(address);

        assert_eq!(first, again);
        assert_ne!(first, other_server);
    }
}
