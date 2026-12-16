//! Which origins had the maximum number of pending pings a moment ago.
//!
//! Counting an origin's pending pings reads every one of them: up to 32,000
//! rows for a site with the default limits. An origin at its limit can keep
//! sending new pings, and each would be counted only to be rejected, so the
//! sends that can never succeed would cost the most. An origin that a count
//! finds at its limit is therefore remembered for [`MEMORY`], and its new
//! pings are rejected without a count while it's remembered.
//!
//! The price is that an origin can stay rejected for up to [`MEMORY`] after
//! it has room again. A rejected sender is told to retry after a longer time
//! than that anyway.
//!
//! The memory is per process, and needs no limit of its own: only a count
//! adds an origin, and each stays for [`MEMORY`], so it never holds more
//! origins than sends were counted in that time.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, Instant},
};

use super::client_ip_hash::ClientIpHash;

/// How long an origin found at its limit is rejected without a new count.
const MEMORY: Duration = Duration::from_secs(10);

/// The origins of one level, networks or sites, that a count found at their
/// limit less than [`MEMORY`] ago. Cloning is cheap and shares them.
#[derive(Clone, Default)]
pub(crate) struct FullOrigins {
    /// Until when each origin is remembered.
    remembered_until: Arc<Mutex<HashMap<ClientIpHash, Instant>>>,
}

impl FullOrigins {
    /// Remembers that a count at `now` found `origin` at its limit, and
    /// forgets the origins whose time is over.
    pub(crate) fn remember(&self, origin: &ClientIpHash, now: Instant) {
        let mut remembered_until = self.lock();
        remembered_until.retain(|_, until| *until > now);
        remembered_until.insert(origin.clone(), now + MEMORY);
    }

    /// Whether a count found `origin` at its limit less than [`MEMORY`]
    /// before `now`.
    pub(crate) fn is_remembered(&self, origin: &ClientIpHash, now: Instant) -> bool {
        self.lock().get(origin).is_some_and(|until| *until > now)
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<ClientIpHash, Instant>> {
        // A panic while holding the lock can't leave the map half-updated:
        // every update is a single insert or removal.
        self.remembered_until
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client_server::inbox::client_ip_hash::IpHashPepper;

    fn origin(client_ip: &str) -> ClientIpHash {
        IpHashPepper::new([7; 32])
            .hash_client_ip(client_ip.parse().unwrap())
            .network
    }

    #[test]
    fn an_origin_is_remembered_for_a_while_and_then_forgotten() {
        let full_origins = FullOrigins::default();
        let full = origin("203.0.113.7");
        let found_full_at = Instant::now();

        full_origins.remember(&full, found_full_at);

        let just_before_the_end = found_full_at + MEMORY - Duration::from_millis(1);
        assert!(full_origins.is_remembered(&full, found_full_at));
        assert!(full_origins.is_remembered(&full, just_before_the_end));
        assert!(!full_origins.is_remembered(&full, found_full_at + MEMORY));
    }

    #[test]
    fn other_origins_are_not_remembered() {
        let full_origins = FullOrigins::default();
        let now = Instant::now();

        full_origins.remember(&origin("203.0.113.7"), now);

        assert!(!full_origins.is_remembered(&origin("203.0.113.8"), now));
    }

    #[test]
    fn remembering_an_origin_drops_those_whose_time_is_over() {
        let full_origins = FullOrigins::default();
        let start = Instant::now();
        full_origins.remember(&origin("203.0.113.7"), start);
        full_origins.remember(&origin("203.0.113.8"), start + MEMORY / 2);

        full_origins.remember(&origin("203.0.113.9"), start + MEMORY);

        assert_eq!(full_origins.lock().len(), 2);
    }
}
