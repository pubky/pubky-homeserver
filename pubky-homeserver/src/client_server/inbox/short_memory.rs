//! Remembers, for a few seconds, what a database query found.
//!
//! The inbox uses it to avoid running a query again whose answer it just
//! got:
//!
//! - **Limits that are reached.** Counting the pending pings for a new ping
//!   reads every one of them: up to 32,000 rows for an origin site with the
//!   default limits, and 5,000 for a recipient. Someone at a limit can keep
//!   sending new pings, and each would be counted only to be rejected, so
//!   the sends that can never succeed would cost the most. What a count
//!   finds at its limit is therefore remembered, and new pings it rejects
//!   aren't counted while it is; see
//!   [`PingCapacity`](super::capacity::PingCapacity).
//! - **Full inboxes that were measured** for the metrics, so that a flood of
//!   pings to a full inbox measures it once, not once per ping.
//!
//! The price is that an answer can be up to [`MEMORY`] old. An origin, a
//! recipient, or an inbox can stay rejected for that long after it has room
//! again. A rejected sender is told to retry after a longer time than that
//! anyway.
//!
//! A memory is per process, and needs no limit of its own: only a query adds
//! a key, and each stays for [`MEMORY`], so it never holds more keys than
//! queries ran in that time.

use std::{
    collections::HashMap,
    hash::Hash,
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, Instant},
};

/// How long a key is remembered.
const MEMORY: Duration = Duration::from_secs(10);

/// The keys remembered less than [`MEMORY`] ago. Cloning is cheap and shares
/// them.
#[derive(Clone)]
pub(crate) struct ShortMemory<K> {
    /// Until when each key is remembered.
    remembered_until: Arc<Mutex<HashMap<K, Instant>>>,
}

impl<K> Default for ShortMemory<K> {
    fn default() -> Self {
        Self {
            remembered_until: Arc::default(),
        }
    }
}

impl<K: Eq + Hash> ShortMemory<K> {
    /// Remembers `key` from `now` on, and forgets the keys whose time is
    /// over.
    pub(crate) fn remember(&self, key: K, now: Instant) {
        let mut remembered_until = self.lock();
        remembered_until.retain(|_, until| *until > now);
        remembered_until.insert(key, now + MEMORY);
    }

    /// Whether `key` was remembered less than [`MEMORY`] before `now`.
    pub(crate) fn remembers(&self, key: &K, now: Instant) -> bool {
        self.lock().get(key).is_some_and(|until| *until > now)
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<K, Instant>> {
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

    #[test]
    fn a_key_is_remembered_for_a_while_and_then_forgotten() {
        let memory = ShortMemory::default();
        let remembered_at = Instant::now();

        memory.remember("key", remembered_at);

        let just_before_the_end = remembered_at + MEMORY - Duration::from_millis(1);
        assert!(memory.remembers(&"key", remembered_at));
        assert!(memory.remembers(&"key", just_before_the_end));
        assert!(!memory.remembers(&"key", remembered_at + MEMORY));
    }

    #[test]
    fn other_keys_are_not_remembered() {
        let memory = ShortMemory::default();
        let now = Instant::now();

        memory.remember("key", now);

        assert!(!memory.remembers(&"other key", now));
    }

    #[test]
    fn remembering_a_key_drops_those_whose_time_is_over() {
        let memory = ShortMemory::default();
        let start = Instant::now();
        memory.remember("first", start);
        memory.remember("second", start + MEMORY / 2);

        memory.remember("third", start + MEMORY);

        assert_eq!(memory.lock().len(), 2);
    }
}
