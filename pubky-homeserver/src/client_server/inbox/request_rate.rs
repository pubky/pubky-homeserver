//! How often one account, and one app of it, can fetch and acknowledge.
//!
//! All fetches and acknowledgments of a homeserver share a few database
//! connections; see [`query_slots`](super::query_slots). A request that
//! waits too long for one fails. Nothing else bounds how many requests one
//! signed-in account sends: the limits on long polls count only the fetches
//! that wait, and the operator's `drive.rate_limits` can't tell which user
//! is signed in. Without a limit here, one account that sends requests
//! faster than those connections serve them makes every other recipient's
//! fetches and acknowledgments fail.
//!
//! So each recipient has a rate, across all their apps and devices, and each
//! grant, that is one app on one device, has half of it. A request must fit
//! both. With the grant's rate, one app that sends too often can't use up
//! what the user's other apps need.
//!
//! The rates are far above what receive loops need. A fetch that waits counts
//! once, when it starts, so the 64 fetches a recipient can have waiting start
//! 154 times a minute. Reading all 5,000 pings a recipient can hold takes 50
//! fetches and 50 acknowledgments.
//!
//! Like the send rates, they are per process.

use std::time::{Duration, Instant};

use pubky_common::{auth::jws::GrantId, crypto::PublicKey};
use tokio_util::sync::CancellationToken;

use super::{
    limits::{
        MAX_TRACKED_REQUESTERS, REQUESTS_PER_RECIPIENT_PER_MINUTE, REQUEST_BURST_PER_RECIPIENT,
    },
    rate_limit::{KeyedRateLimiter, RateLimitPolicy, RateLimited},
};

/// How many times the rate of one grant fits into its recipient's.
const GRANT_SHARE_OF_RECIPIENT: u32 = 2;

/// The rate of one kind of request, fetches or acknowledgments, for every
/// recipient and every grant. Cloning is cheap.
#[derive(Clone)]
pub(crate) struct RequestRateLimit {
    per_recipient: KeyedRateLimiter<PublicKey>,
    per_grant: KeyedRateLimiter<GrantId>,
}

impl RequestRateLimit {
    /// Applies the fixed rates until `shutdown` is cancelled.
    pub(crate) fn start(shutdown: CancellationToken) -> Self {
        let recipient_policy = RateLimitPolicy {
            burst: REQUEST_BURST_PER_RECIPIENT,
            refill_interval: Duration::from_secs(60) / REQUESTS_PER_RECIPIENT_PER_MINUTE,
        };
        let grant_policy = RateLimitPolicy {
            burst: REQUEST_BURST_PER_RECIPIENT / GRANT_SHARE_OF_RECIPIENT,
            refill_interval: recipient_policy.refill_interval * GRANT_SHARE_OF_RECIPIENT,
        };
        Self {
            per_recipient: KeyedRateLimiter::start(
                recipient_policy,
                MAX_TRACKED_REQUESTERS,
                shutdown.clone(),
            ),
            per_grant: KeyedRateLimiter::start(grant_policy, MAX_TRACKED_REQUESTERS, shutdown),
        }
    }

    /// Takes a request of `recipient`'s `grant` from both rates at `now`.
    ///
    /// # Errors
    /// Reports when the next request is allowed if either has none left.
    pub(crate) fn try_take(
        &self,
        recipient: &PublicKey,
        grant: &GrantId,
        now: Instant,
    ) -> Result<(), RateLimited> {
        // Check the recipient before taking anything, so a request the
        // recipient's rate rejects doesn't use up the grant's. Two requests
        // at the same instant can both pass this check with one of the
        // recipient's left: the second then uses up one of its grant's and
        // is rejected below. That costs a grant at most one per such pair.
        self.per_recipient.check(recipient, now)?;
        // Take from the grant before the recipient. A grant over its own
        // rate then can't use up the recipient's, which the user's other
        // apps share.
        self.per_grant.try_take(grant, now)?;
        self.per_recipient.try_take(recipient, now)
    }
}

#[cfg(test)]
mod tests {
    use pubky_common::crypto::Keypair;

    use super::*;

    const GRANT_BURST: u32 = REQUEST_BURST_PER_RECIPIENT / GRANT_SHARE_OF_RECIPIENT;

    fn recipient() -> PublicKey {
        Keypair::random().public_key()
    }

    fn take_times(
        limit: &RequestRateLimit,
        recipient: &PublicKey,
        grant: &GrantId,
        times: u32,
        now: Instant,
    ) {
        for _ in 0..times {
            limit.try_take(recipient, grant, now).unwrap();
        }
    }

    #[tokio::test]
    async fn a_grant_that_requests_too_often_leaves_the_users_other_grants_their_share() {
        let limit = RequestRateLimit::start(CancellationToken::new());
        let recipient = recipient();
        let (busy_grant, other_grant) = (GrantId::generate(), GrantId::generate());
        let now = Instant::now();
        take_times(&limit, &recipient, &busy_grant, GRANT_BURST, now);

        assert!(limit.try_take(&recipient, &busy_grant, now).is_err());

        // The rejected request took nothing from the recipient's rate.
        take_times(&limit, &recipient, &other_grant, GRANT_BURST, now);
    }

    #[tokio::test]
    async fn a_recipient_has_one_rate_across_all_its_grants() {
        let limit = RequestRateLimit::start(CancellationToken::new());
        let recipient = recipient();
        let now = Instant::now();
        for _ in 0..GRANT_SHARE_OF_RECIPIENT {
            take_times(&limit, &recipient, &GrantId::generate(), GRANT_BURST, now);
        }

        let another_grant = GrantId::generate();
        assert!(limit.try_take(&recipient, &another_grant, now).is_err());
        assert!(limit
            .try_take(&self::recipient(), &another_grant, now)
            .is_ok());
    }

    #[tokio::test]
    async fn the_rate_refills_one_request_at_a_time() {
        let limit = RequestRateLimit::start(CancellationToken::new());
        let (recipient, grant) = (recipient(), GrantId::generate());
        let now = Instant::now();
        take_times(&limit, &recipient, &grant, GRANT_BURST, now);
        let rejected = limit.try_take(&recipient, &grant, now).unwrap_err();

        let when_allowed = now + rejected.retry_after;

        assert!(limit.try_take(&recipient, &grant, when_allowed).is_ok());
        assert!(limit.try_take(&recipient, &grant, when_allowed).is_err());
    }
}
