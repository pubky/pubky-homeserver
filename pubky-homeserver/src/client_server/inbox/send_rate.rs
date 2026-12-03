//! How often one sender, and all sends from one client IP, can happen.
//!
//! The capacity limits bound how many pings are stored, but not how often a
//! sender writes: replacing a pending ping is free of capacity, yet costs a
//! database write and a notification. These limits bound that rate. Every send
//! counts, replacements and sends rejected for capacity included.
//!
//! The limit per origin IP also bounds the work requests can cause before
//! their sender is known: reading a body and checking its signatures. Senders
//! are free to make up, so only the origin can pay for that work. Every
//! request therefore takes a send from its origin before its body is read,
//! and keeps it taken whatever happens next: a request with an invalid proof,
//! or one whose sender sends too often, uses up the origin's rate like an
//! accepted one.
//!
//! 1. [`SendRateLimit::admit`] takes the send from the origin, and rejects a
//!    request whose origin has none left.
//! 2. [`SendRateLimit::take_from_sender`] takes the send from the sender,
//!    once the proof says who that is.

use std::time::{Duration, Instant};

use pubky_common::crypto::PublicKey;
use tokio_util::sync::CancellationToken;

use super::{
    client_ip_hash::ClientIpHashes,
    limits::{
        MAX_TRACKED_SENDERS, MAX_TRACKED_SEND_IPS, SENDS_PER_SENDER_PER_MINUTE,
        SEND_BURST_PER_SENDER,
    },
    rate_limit::{KeyedRateLimiter, PerIpRateLimiter, RateLimitPolicy, RateLimited},
};
use crate::InboxToml;

const MINUTE: Duration = Duration::from_secs(60);

/// The send budgets of every sender and every origin IP. Cloning is cheap.
#[derive(Clone)]
pub(crate) struct SendRateLimit {
    per_sender: KeyedRateLimiter<PublicKey>,
    per_origin_ip: PerIpRateLimiter,
}

/// A request to send that took a send from its origin IP.
///
/// Only [`SendRateLimit::admit`] creates one, so a request that reaches the
/// rest of a send has paid for the work it causes.
pub(crate) struct AdmittedSend {
    origin: ClientIpHashes,
}

impl SendRateLimit {
    /// Applies the fixed limit per sender and the configured limit per origin
    /// IP until `shutdown` is cancelled.
    pub(crate) fn start(config: &InboxToml, shutdown: CancellationToken) -> Self {
        let sender_policy = RateLimitPolicy {
            burst: SEND_BURST_PER_SENDER,
            refill_interval: MINUTE / SENDS_PER_SENDER_PER_MINUTE,
        };
        let origin_ip_policy = RateLimitPolicy {
            burst: config.send_burst_per_origin_ip,
            refill_interval: MINUTE / config.sends_per_origin_ip_per_minute,
        };
        Self {
            per_sender: KeyedRateLimiter::start(
                sender_policy,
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

    /// Admits a request from `origin`, the client IP it comes from, by taking
    /// a send from the origin at `now`.
    ///
    /// # Errors
    /// Reports when the origin's next send is allowed if it has none left.
    pub(crate) fn admit(
        &self,
        origin: ClientIpHashes,
        now: Instant,
    ) -> Result<AdmittedSend, RateLimited> {
        self.per_origin_ip.try_take(&origin, now)?;
        Ok(AdmittedSend { origin })
    }

    /// Takes a send from `sender` at `now`.
    ///
    /// # Errors
    /// Reports when the sender's next send is allowed if it has none left.
    pub(crate) fn take_from_sender(
        &self,
        sender: &PublicKey,
        now: Instant,
    ) -> Result<(), RateLimited> {
        self.per_sender.try_take(sender, now)
    }
}

impl AdmittedSend {
    /// The client IP the request comes from.
    pub(crate) fn into_origin(self) -> ClientIpHashes {
        self.origin
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client_server::inbox::client_ip_hash::IpHashPepper;

    /// The burst of an origin in these tests: two more than a sender's.
    const ORIGIN_BURST: u32 = SEND_BURST_PER_SENDER + 2;

    fn send_rate_limit() -> SendRateLimit {
        let config = InboxToml {
            sends_per_origin_ip_per_minute: 30,
            send_burst_per_origin_ip: ORIGIN_BURST,
            ..InboxToml::default()
        };
        SendRateLimit::start(&config, CancellationToken::new())
    }

    fn origin() -> ClientIpHashes {
        IpHashPepper::new([7; 32]).hash_client_ip("203.0.113.7".parse().unwrap())
    }

    fn sender() -> PublicKey {
        pubky_common::crypto::Keypair::random().public_key()
    }

    #[tokio::test]
    async fn an_origin_without_sends_left_admits_no_request() {
        let limit = send_rate_limit();
        let now = Instant::now();
        for _ in 0..ORIGIN_BURST {
            limit.admit(origin(), now).unwrap();
        }

        assert!(limit.admit(origin(), now).is_err());
    }

    #[tokio::test]
    async fn a_sender_has_its_own_rate_whichever_origin_it_sends_from() {
        let limit = send_rate_limit();
        let busy_sender = sender();
        let now = Instant::now();
        for _ in 0..SEND_BURST_PER_SENDER {
            limit.take_from_sender(&busy_sender, now).unwrap();
        }

        assert!(limit.take_from_sender(&busy_sender, now).is_err());
        assert!(limit.take_from_sender(&sender(), now).is_ok());
    }
}
