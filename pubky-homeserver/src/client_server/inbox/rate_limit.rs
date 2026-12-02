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

/// How often full buckets are dropped at most when a new key finds the
/// limiter at `max_keys`, so a flood of new keys can't make every request
/// scan all buckets.
const PRUNE_WHEN_FULL_INTERVAL: Duration = Duration::from_secs(1);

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
    buckets: Mutex<Buckets<K>>,
}

struct Buckets<K> {
    /// When each key's bucket is full again. Keys whose bucket is full are
    /// usually absent.
    full_at: HashMap<K, Instant>,
    /// When a new key last found the limiter at `max_keys` and the full
    /// buckets were dropped for it.
    pruned_when_full_at: Option<Instant>,
}

impl<K: Eq + Hash + Clone + Send + 'static> KeyedRateLimiter<K> {
    /// Creates the limiter and drops full buckets every minute until
    /// `shutdown` is cancelled.
    ///
    /// When `max_keys` buckets that aren't full are tracked, requests from
    /// new keys are rejected until buckets fill up again. Evicting such a
    /// bucket instead would let an attacker who floods the limiter with keys
    /// reset other keys' limits.
    ///
    /// A new key that finds the limiter at `max_keys` first drops the full
    /// buckets, so at the limit a key takes up a place only while its bucket
    /// refills: after one request, for one `refill_interval`. Where keys are
    /// identities, an attacker gets them for free, and the shorter a key
    /// holds its place, the more addresses it takes to fill the limiter.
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
                buckets: Mutex::new(Buckets {
                    full_at: HashMap::new(),
                    pruned_when_full_at: None,
                }),
            }),
        }
    }

    /// Takes a token from `key`'s bucket at `now`, or reports when the next
    /// one arrives.
    pub(crate) fn try_take(&self, key: &K, now: Instant) -> Result<(), RateLimited> {
        let mut buckets = self.lock_buckets();
        self.make_room_for(&mut buckets, key, now);
        let full_at_after_taking = self.full_at_after_taking(&buckets.full_at, key, now)?;
        buckets.full_at.insert(key.clone(), full_at_after_taking);
        Ok(())
    }

    /// Reports whether `key`'s bucket has a token at `now`, without taking it
    /// or creating a bucket.
    pub(crate) fn check(&self, key: &K, now: Instant) -> Result<(), RateLimited> {
        let mut buckets = self.lock_buckets();
        self.make_room_for(&mut buckets, key, now);
        self.full_at_after_taking(&buckets.full_at, key, now)
            .map(|_| ())
    }

    /// If `key` is new and the limiter is at `max_keys`, drops the full
    /// buckets, unless that was done just before. Both a check and a take
    /// do this first, so a key that is only ever checked before it takes,
    /// like a client IP, finds room too.
    fn make_room_for(&self, buckets: &mut Buckets<K>, key: &K, now: Instant) {
        let is_new_key_at_the_limit =
            buckets.full_at.len() >= self.inner.max_keys && !buckets.full_at.contains_key(key);
        if is_new_key_at_the_limit {
            buckets.drop_full_buckets_if_due(now);
        }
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
        self.lock_buckets().drop_full_buckets(now);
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

    fn lock_buckets(&self) -> MutexGuard<'_, Buckets<K>> {
        // A panic while holding the lock can't leave a bucket half-updated,
        // because each update is a single insert.
        self.inner
            .buckets
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

impl<K: Eq + Hash> Buckets<K> {
    fn drop_full_buckets(&mut self, now: Instant) {
        self.full_at.retain(|_, full_at| *full_at > now);
    }

    /// Drops the full buckets, unless that was done for another new key
    /// less than [`PRUNE_WHEN_FULL_INTERVAL`] ago.
    fn drop_full_buckets_if_due(&mut self, now: Instant) {
        let is_due = self.pruned_when_full_at.is_none_or(|pruned_at| {
            now.saturating_duration_since(pruned_at) >= PRUNE_WHEN_FULL_INTERVAL
        });
        if is_due {
            self.drop_full_buckets(now);
            self.pruned_when_full_at = Some(now);
        }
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

    /// Reports whether the client's network and site both have a token at
    /// `now`, without taking one.
    pub(crate) fn check(
        &self,
        client_ip: &ClientIpHashes,
        now: Instant,
    ) -> Result<(), RateLimited> {
        self.sites.check(&client_ip.site, now)?;
        self.networks.check(&client_ip.network, now)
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

    #[test]
    fn at_the_key_limit_a_new_key_takes_the_place_of_a_refilled_bucket() {
        let limiter = limiter(2, 1);
        let start = Instant::now();
        limiter.try_take(&"a", start).unwrap();

        // No periodic pruning ran: the new key drops a's full bucket itself.
        assert_eq!(limiter.try_take(&"b", start + REFILL), Ok(()));
    }

    #[test]
    fn at_the_key_limit_a_check_of_a_new_key_finds_the_place_of_a_refilled_bucket() {
        let limiter = limiter(2, 1);
        let start = Instant::now();
        limiter.try_take(&"a", start).unwrap();

        assert_eq!(limiter.check(&"b", start + REFILL), Ok(()));
    }

    #[test]
    fn at_the_key_limit_new_keys_drop_full_buckets_at_most_once_per_interval() {
        let limiter = limiter(2, 1);
        let start = Instant::now();
        limiter.try_take(&"a", start).unwrap();
        let before_a_is_full = start + REFILL - Duration::from_millis(1);
        assert!(limiter.try_take(&"b", before_a_is_full).is_err());

        // a's bucket is full now, but the buckets were just scanned for b.
        assert!(limiter.try_take(&"b", start + REFILL).is_err());
        let next_scan = before_a_is_full + PRUNE_WHEN_FULL_INTERVAL;
        assert_eq!(limiter.try_take(&"b", next_scan), Ok(()));
    }
}
