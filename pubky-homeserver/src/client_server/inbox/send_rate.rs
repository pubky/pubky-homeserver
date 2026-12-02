//! How often one sender, and all sends from one client IP, can happen.
//!
//! The capacity limits bound how many pings are stored, but not how often a
//! sender writes: replacing a pending ping is free of capacity, yet costs a
//! database write and a notification. These limits bound that rate. Every send
//! counts, replacements and sends rejected for capacity included.
//!
//! The limit per origin IP also bounds the work requests can cause before
//! their sender is known: reading a body and checking its signatures. Senders
//! are free to make up, so only the origin can pay for a request that is
//! rejected that early. An [`AdmittedSend`] makes rejected requests use up
//! the origin's rate like accepted ones:
//!
//! 1. [`SendRateLimit::admit`] rejects a request whose origin has no send
//!    left, before its body is read.
//! 2. [`AdmittedSend::charge_to`] takes the send from the sender and from the
//!    origin, once the sender is known.
//! 3. An [`AdmittedSend`] that is dropped without being charged to a sender
//!    takes the send from the origin alone.
//!
//! Admitting takes nothing yet, so requests admitted at the same moment can
//! outnumber the sends their origin has left. The ones beyond take nothing
//! when they are dropped. Their number is bounded by the requests in
//! progress, not by time, so a flood is still cut off at the origin's rate.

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

/// A request to send that its origin IP had a send left for, and that hasn't
/// paid for it yet.
///
/// Charge it to its sender with [`Self::charge_to`]. Dropping it uncharged
/// takes the send from the origin alone, so a request that is rejected before
/// its sender is known still counts.
pub(crate) struct AdmittedSend {
    limit: SendRateLimit,
    origin: ClientIpHashes,
    is_charged: bool,
}

/// Which send rate rejected a send. Only a rejection by the origin can be
/// overcome by sending from another network.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub(crate) enum SendRateRejection {
    #[error("the sender sends too often")]
    Sender(RateLimited),
    #[error("the sends from the sender's client IP are too frequent together")]
    Origin(RateLimited),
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

    /// Admits a request from `origin`, the client IP it comes from, if the
    /// origin has a send left at `now`. Nothing is taken yet: the returned
    /// [`AdmittedSend`] takes it.
    ///
    /// # Errors
    /// Reports when the origin's next send is allowed if it has none left.
    pub(crate) fn admit(
        &self,
        origin: ClientIpHashes,
        now: Instant,
    ) -> Result<AdmittedSend, RateLimited> {
        self.per_origin_ip.check(&origin, now)?;
        Ok(AdmittedSend {
            limit: self.clone(),
            origin,
            is_charged: false,
        })
    }
}

impl AdmittedSend {
    /// The client IP the request comes from.
    pub(crate) const fn origin(&self) -> &ClientIpHashes {
        &self.origin
    }

    /// Takes the send from `sender` and from the origin at `now`.
    ///
    /// # Errors
    /// Reports which of them has none left and when its next one is allowed.
    /// A sender without one takes nothing from the origin.
    pub(crate) fn charge_to(
        mut self,
        sender: &PublicKey,
        now: Instant,
    ) -> Result<(), SendRateRejection> {
        // From here on, this function settles what the request owes.
        self.is_charged = true;
        // Take from the sender before the origin. A sender over its own limit
        // then can't use up the origin's allowance, which other senders from
        // the same address share.
        self.limit
            .per_sender
            .try_take(sender, now)
            .map_err(SendRateRejection::Sender)?;
        self.limit
            .per_origin_ip
            .try_take(&self.origin, now)
            .map_err(SendRateRejection::Origin)
    }
}

impl Drop for AdmittedSend {
    fn drop(&mut self) {
        if !self.is_charged {
            // An origin that has no send left by now has nothing to take, and
            // the request was rejected either way.
            let _ = self
                .limit
                .per_origin_ip
                .try_take(&self.origin, Instant::now());
        }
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

    /// Admits a request from [`origin`] and charges it to `sender`.
    fn send_as(
        limit: &SendRateLimit,
        sender: &PublicKey,
        now: Instant,
    ) -> Result<(), SendRateRejection> {
        limit
            .admit(origin(), now)
            .expect("the origin has a send left")
            .charge_to(sender, now)
    }

    #[tokio::test]
    async fn a_sender_over_its_own_rate_is_rejected_and_takes_nothing_from_its_origin() {
        let limit = send_rate_limit();
        let busy_sender = sender();
        let now = Instant::now();
        for _ in 0..SEND_BURST_PER_SENDER {
            send_as(&limit, &busy_sender, now).unwrap();
        }

        for _ in 0..5 {
            let rejected = send_as(&limit, &busy_sender, now);
            assert!(matches!(rejected, Err(SendRateRejection::Sender(_))));
        }

        // The rejected sends took nothing: the origin still has the rest of
        // its burst for other senders.
        for _ in SEND_BURST_PER_SENDER..ORIGIN_BURST {
            send_as(&limit, &sender(), now).unwrap();
        }
        assert!(limit.admit(origin(), now).is_err());
    }

    #[tokio::test]
    async fn an_origin_without_sends_left_admits_no_request() {
        let limit = send_rate_limit();
        let now = Instant::now();
        for _ in 0..ORIGIN_BURST {
            send_as(&limit, &sender(), now).unwrap();
        }

        assert!(limit.admit(origin(), now).is_err());
    }

    #[tokio::test]
    async fn senders_admitted_together_cannot_exceed_their_origins_rate() {
        let limit = send_rate_limit();
        let now = Instant::now();
        // Admission takes nothing, so one more request than the origin has
        // sends for gets in.
        let admitted: Vec<AdmittedSend> = (0..=ORIGIN_BURST)
            .map(|_| limit.admit(origin(), now).unwrap())
            .collect();

        let rejected_by_origin = admitted
            .into_iter()
            .map(|send| send.charge_to(&sender(), now))
            .filter(|charged| matches!(charged, Err(SendRateRejection::Origin(_))))
            .count();

        assert_eq!(rejected_by_origin, 1);
    }

    #[tokio::test]
    async fn a_request_dropped_before_its_sender_is_known_takes_a_send_from_its_origin() {
        let limit = send_rate_limit();
        for _ in 0..ORIGIN_BURST {
            // Rejected before it was charged to a sender, for example for an
            // invalid proof.
            drop(limit.admit(origin(), Instant::now()).unwrap());
        }

        assert!(limit.admit(origin(), Instant::now()).is_err());
    }
}
