//! How often one identity, and all sends from one client IP, can happen.
//!
//! The capacity limits bound how many pings are stored, but not how often a
//! sender writes: replacing a pending ping is free of capacity, yet costs a
//! database write and a notification. These limits bound that rate. Every send
//! counts, replacements and sends rejected for capacity included.
//!
//! The limit per origin IP also bounds the signature checks a client can
//! cause. Identities are free, so only the origin can pay for a request whose
//! proof is invalid: such a request takes a send from its origin too.

use std::time::{Duration, Instant};

use tokio_util::sync::CancellationToken;

use super::limits::{
    MAX_TRACKED_SENDERS, MAX_TRACKED_SEND_IPS, SENDS_PER_IDENTITY_PER_MINUTE,
    SEND_BURST_PER_IDENTITY,
};
use pubky_common::crypto::PublicKey;

use crate::{
    client_server::inbox::{
        client_ip_hash::ClientIpHashes,
        rate_limit::{KeyedRateLimiter, PerIpRateLimiter, RateLimitPolicy, RateLimited},
    },
    InboxToml,
};

const MINUTE: Duration = Duration::from_secs(60);

/// The send budgets of every identity and every origin IP. Cloning is cheap.
#[derive(Clone)]
pub(crate) struct SendRateLimit {
    per_identity: KeyedRateLimiter<PublicKey>,
    per_origin_ip: PerIpRateLimiter,
}

impl SendRateLimit {
    /// Applies the fixed limit per identity and the configured limit per
    /// origin IP until `shutdown` is cancelled.
    pub(crate) fn start(config: &InboxToml, shutdown: CancellationToken) -> Self {
        let identity_policy = RateLimitPolicy {
            burst: SEND_BURST_PER_IDENTITY,
            refill_interval: MINUTE / SENDS_PER_IDENTITY_PER_MINUTE,
        };
        let origin_ip_policy = RateLimitPolicy {
            burst: config.send_burst_per_origin_ip,
            refill_interval: MINUTE / config.sends_per_origin_ip_per_minute,
        };
        Self {
            per_identity: KeyedRateLimiter::start(
                identity_policy,
                MAX_TRACKED_SENDERS,
                shutdown.clone(),
            ),
            per_origin_ip: PerIpRateLimiter::start(
                origin_ip_policy,
                MAX_TRACKED_SEND_IPS,
                shutdown,
            ),
        }
    }

    /// Takes a send from `sender` and from `origin`, the client IP the send
    /// comes from, at `now`, or reports which of them has none left and when
    /// the next one is allowed.
    pub(crate) fn try_take(
        &self,
        sender: &PublicKey,
        origin: &ClientIpHashes,
        now: Instant,
    ) -> Result<(), SendRateRejection> {
        // Take from the identity before the origin. An identity over its own
        // limit then can't use up the origin's allowance, which other
        // identities from the same address share.
        self.per_identity
            .try_take(sender, now)
            .map_err(SendRateRejection::Identity)?;
        self.per_origin_ip
            .try_take(origin, now)
            .map_err(SendRateRejection::Origin)
    }

    /// Reports whether `origin` has a send left at `now`, without taking it.
    /// Lets a request from an origin that has none be rejected before its
    /// body is read.
    pub(crate) fn check_origin(
        &self,
        origin: &ClientIpHashes,
        now: Instant,
    ) -> Result<(), RateLimited> {
        self.per_origin_ip.check(origin, now)
    }

    /// Takes a send from `origin` for a request that was rejected before its
    /// sender was known, so that such requests aren't free. If `origin` has
    /// none left, there is nothing to take, and the request is rejected
    /// either way.
    pub(crate) fn charge_rejected_request(&self, origin: &ClientIpHashes, now: Instant) {
        let _ = self.per_origin_ip.try_take(origin, now);
    }
}

/// Which send rate rejected a send. Only a rejection by the origin can be
/// overcome by sending from another network.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum SendRateRejection {
    /// The identity sends too often.
    Identity(RateLimited),
    /// The sends from the client IP the send comes from are too frequent
    /// together.
    Origin(RateLimited),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client_server::inbox::client_ip_hash::IpHashPepper;

    fn send_rate_limit() -> SendRateLimit {
        let config = InboxToml {
            sends_per_origin_ip_per_minute: 30,
            send_burst_per_origin_ip: 10,
            ..InboxToml::default()
        };
        SendRateLimit::start(&config, CancellationToken::new())
    }

    fn origin() -> ClientIpHashes {
        IpHashPepper::new([7; 32]).hash_client_ip("203.0.113.7".parse().unwrap())
    }

    fn identity() -> PublicKey {
        pubky_common::crypto::Keypair::random().public_key()
    }

    #[tokio::test]
    async fn an_identity_over_its_own_rate_is_rejected_as_the_identity() {
        let limit = send_rate_limit();
        let sender = identity();
        let now = Instant::now();
        for _ in 0..SEND_BURST_PER_IDENTITY {
            limit.try_take(&sender, &origin(), now).unwrap();
        }

        let rejected = limit.try_take(&sender, &origin(), now);

        assert!(matches!(rejected, Err(SendRateRejection::Identity(_))));
    }

    #[tokio::test]
    async fn identities_over_their_origins_rate_are_rejected_as_the_origin() {
        let limit = send_rate_limit();
        let now = Instant::now();
        // Ten identities send once each and use up the origin's burst of 10.
        for _ in 0..10 {
            limit.try_take(&identity(), &origin(), now).unwrap();
        }

        let rejected = limit.try_take(&identity(), &origin(), now);

        assert!(matches!(rejected, Err(SendRateRejection::Origin(_))));
    }
}
