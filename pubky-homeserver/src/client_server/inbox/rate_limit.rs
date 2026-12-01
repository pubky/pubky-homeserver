//! Rate limits per key, such as per client IP, held in memory.
//!
//! Each key gets a token bucket that holds up to `burst` tokens and refills
//! one token every `refill_interval`. A request takes a token, or is rejected
//! with the time until the next one.
//!
//! A bucket is stored as a single instant: when it will be full again. A
//! bucket that has `n` tokens missing is full `n * refill_interval` from now,
//! so the instant carries the same information as a token count plus the time
//! of the last refill, and a bucket whose instant has passed is simply full.
//! (This is the token bucket written as the generic cell rate algorithm.)
//!
//! The limits are per process: a restart refills every bucket, and several
//! instances each have their own buckets.
//!
//! [`PerIpRateLimiter`] applies a limit to both levels of a client IP: its
//! network and its site.

use std::{
    collections::HashMap,
    hash::Hash,
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, Instant},
};

use tokio_util::sync::CancellationToken;

use super::client_ip_hash::{ClientIpHash, ClientIpHashes, SITE_ALLOWANCE_MULTIPLIER};

/// How often full buckets are dropped. A full bucket is the same as no
/// bucket, so dropping it changes no decision; it only frees memory.
const PRUNE_INTERVAL: Duration = Duration::from_secs(60);

/// How many requests a key can make: `burst` at once, then one per
/// `refill_interval`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct RateLimitPolicy {
    pub burst: u32,
    pub refill_interval: Duration,
}

impl RateLimitPolicy {
    /// The policy with `factor` times the burst and `factor` times the rate.
    fn scaled(self, factor: u32) -> Self {
        Self {
            burst: self.burst.saturating_mul(factor),
            refill_interval: self.refill_interval / factor,
        }
    }
}

/// A rejected request, and when the key's next token arrives.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct RateLimited {
    pub retry_after: Duration,
}

/// Token buckets for any number of keys, up to `max_keys`. Cloning is cheap
/// and shares the buckets.
#[derive(Clone)]
pub(crate) struct KeyedRateLimiter<K> {
    inner: Arc<Inner<K>>,
}

struct Inner<K> {
    policy: RateLimitPolicy,
    max_keys: usize,
    /// When each key's bucket is full again. Keys whose bucket is full are
    /// usually absent.
    full_at: Mutex<HashMap<K, Instant>>,
}

impl<K: Eq + Hash + Clone + Send + 'static> KeyedRateLimiter<K> {
    /// Creates the limiter and drops full buckets every minute until
    /// `shutdown` is cancelled.
    ///
    /// When `max_keys` buckets are tracked, requests from new keys are
    /// rejected until buckets fill up again. Evicting a bucket instead would
    /// let an attacker who floods the limiter with keys reset other keys'
    /// limits.
    pub(crate) fn start(
        policy: RateLimitPolicy,
        max_keys: usize,
        shutdown: CancellationToken,
    ) -> Self {
        let limiter = Self::new(policy, max_keys);
        tokio::spawn(limiter.clone().prune_periodically(shutdown));
        limiter
    }

    fn new(policy: RateLimitPolicy, max_keys: usize) -> Self {
        Self {
            inner: Arc::new(Inner {
                policy,
                max_keys,
                full_at: Mutex::new(HashMap::new()),
            }),
        }
    }

    /// Takes a token from `key`'s bucket at `now`, or reports when the next
    /// one arrives.
    pub(crate) fn try_take(&self, key: &K, now: Instant) -> Result<(), RateLimited> {
        let mut full_at = self.lock_buckets();
        let full_at_after_taking = self.full_at_after_taking(&full_at, key, now)?;
        full_at.insert(key.clone(), full_at_after_taking);
        Ok(())
    }

    /// Reports whether `key`'s bucket has a token at `now`, without taking it
    /// or creating a bucket.
    pub(crate) fn check(&self, key: &K, now: Instant) -> Result<(), RateLimited> {
        let full_at = self.lock_buckets();
        self.full_at_after_taking(&full_at, key, now).map(|_| ())
    }

    /// When `key`'s bucket would be full again after taking a token at `now`,
    /// or when its next token arrives if it has none.
    fn full_at_after_taking(
        &self,
        full_at: &HashMap<K, Instant>,
        key: &K,
        now: Instant,
    ) -> Result<Instant, RateLimited> {
        let RateLimitPolicy {
            burst,
            refill_interval,
        } = self.inner.policy;

        let bucket_full_at = match full_at.get(key) {
            Some(&instant) => instant.max(now),
            None if full_at.len() >= self.inner.max_keys => {
                return Err(RateLimited {
                    retry_after: refill_interval,
                });
            }
            None => now,
        };

        // Taking a token puts the bucket one more refill away from full. That
        // is allowed while the bucket stays at most `burst` refills from full,
        // that is, while it had a token left.
        let full_at_after_taking = bucket_full_at + refill_interval;
        let capacity = refill_interval * burst;
        let missing_after_taking = full_at_after_taking - now;
        if missing_after_taking > capacity {
            return Err(RateLimited {
                retry_after: missing_after_taking - capacity,
            });
        }
        Ok(full_at_after_taking)
    }

    /// Drops the buckets that are full at `now`.
    fn prune(&self, now: Instant) {
        self.lock_buckets().retain(|_, full_at| *full_at > now);
    }

    async fn prune_periodically(self, shutdown: CancellationToken) {
        let mut interval = tokio::time::interval(PRUNE_INTERVAL);
        loop {
            tokio::select! {
                () = shutdown.cancelled() => return,
                _ = interval.tick() => self.prune(Instant::now()),
            }
        }
    }

    fn lock_buckets(&self) -> MutexGuard<'_, HashMap<K, Instant>> {
        // A panic while holding the lock can't leave a bucket half-updated,
        // because each update is a single insert.
        self.inner
            .full_at
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

/// A limit per client IP at both levels: each network gets the policy, and
/// each site [`SITE_ALLOWANCE_MULTIPLIER`] times as much. A request must fit
/// both. Cloning is cheap and shares the buckets.
#[derive(Clone)]
pub(crate) struct PerIpRateLimiter {
    networks: KeyedRateLimiter<ClientIpHash>,
    sites: KeyedRateLimiter<ClientIpHash>,
}

impl PerIpRateLimiter {
    /// Creates the limiter, tracking up to `max_ips` networks and as many
    /// sites, and drops full buckets until `shutdown` is cancelled.
    pub(crate) fn start(
        network_policy: RateLimitPolicy,
        max_ips: usize,
        shutdown: CancellationToken,
    ) -> Self {
        let site_policy = network_policy.scaled(SITE_ALLOWANCE_MULTIPLIER);
        Self {
            networks: KeyedRateLimiter::start(network_policy, max_ips, shutdown.clone()),
            sites: KeyedRateLimiter::start(site_policy, max_ips, shutdown),
        }
    }

    /// Takes a token from the client's network and site at `now`, or reports
    /// when the next one arrives.
    pub(crate) fn try_take(
        &self,
        client_ip: &ClientIpHashes,
        now: Instant,
    ) -> Result<(), RateLimited> {
        // Check the site before taking anything. A request its site rejects
        // then creates no network bucket, so a large prefix can't fill the cap
        // on tracked networks with requests that never count.
        self.sites.check(&client_ip.site, now)?;
        // Take from the network before the site. A network over its own
        // limit then can't use up the site's allowance, which its neighbors
        // share.
        self.networks.try_take(&client_ip.network, now)?;
        self.sites.try_take(&client_ip.site, now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const REFILL: Duration = Duration::from_secs(10);

    fn limiter(burst: u32, max_keys: usize) -> KeyedRateLimiter<&'static str> {
        KeyedRateLimiter::new(
            RateLimitPolicy {
                burst,
                refill_interval: REFILL,
            },
            max_keys,
        )
    }

    #[test]
    fn the_whole_burst_is_available_at_once() {
        let limiter = limiter(3, 100);
        let now = Instant::now();

        for _ in 0..3 {
            assert_eq!(limiter.try_take(&"a", now), Ok(()));
        }
        assert_eq!(
            limiter.try_take(&"a", now),
            Err(RateLimited {
                retry_after: REFILL
            })
        );
    }

    #[test]
    fn one_token_comes_back_per_refill_interval() {
        let limiter = limiter(3, 100);
        let start = Instant::now();
        for _ in 0..3 {
            limiter.try_take(&"a", start).unwrap();
        }

        let almost = start + REFILL - Duration::from_secs(1);
        assert_eq!(
            limiter.try_take(&"a", almost),
            Err(RateLimited {
                retry_after: Duration::from_secs(1)
            })
        );
        assert_eq!(limiter.try_take(&"a", start + REFILL), Ok(()));
        assert!(limiter.try_take(&"a", start + REFILL).is_err());
    }

    #[test]
    fn a_bucket_holds_no_more_than_the_burst() {
        let limiter = limiter(2, 100);
        let much_later = Instant::now() + REFILL * 100;

        assert_eq!(limiter.try_take(&"a", much_later), Ok(()));
        assert_eq!(limiter.try_take(&"a", much_later), Ok(()));
        assert!(limiter.try_take(&"a", much_later).is_err());
    }

    #[test]
    fn checking_takes_no_token_and_creates_no_bucket() {
        let limiter = limiter(1, 1);
        let now = Instant::now();

        assert_eq!(limiter.check(&"a", now), Ok(()));
        assert_eq!(limiter.check(&"a", now), Ok(()));
        assert_eq!(limiter.try_take(&"b", now), Ok(()), "a has no bucket");
        assert_eq!(
            limiter.check(&"b", now),
            Err(RateLimited {
                retry_after: REFILL
            })
        );
    }

    #[test]
    fn keys_have_separate_buckets() {
        let limiter = limiter(1, 100);
        let now = Instant::now();

        assert_eq!(limiter.try_take(&"a", now), Ok(()));
        assert_eq!(limiter.try_take(&"b", now), Ok(()));
        assert!(limiter.try_take(&"a", now).is_err());
    }

    #[test]
    fn at_the_key_limit_new_keys_wait_and_tracked_keys_keep_their_buckets() {
        let limiter = limiter(2, 1);
        let now = Instant::now();
        limiter.try_take(&"a", now).unwrap();

        assert!(limiter.try_take(&"b", now).is_err());
        assert_eq!(limiter.try_take(&"a", now), Ok(()));
    }

    #[test]
    fn pruning_drops_only_full_buckets() {
        let limiter = limiter(2, 1);
        let start = Instant::now();
        limiter.try_take(&"a", start).unwrap();

        limiter.prune(start + REFILL - Duration::from_secs(1));
        assert!(
            limiter.try_take(&"b", start).is_err(),
            "a's bucket isn't full yet"
        );

        limiter.prune(start + REFILL);
        assert_eq!(limiter.try_take(&"b", start + REFILL), Ok(()));
    }
}
