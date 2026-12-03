//! How many database connections fetches and acknowledgments use at once.
//!
//! A fetch or an acknowledgment runs one short query. While the database is
//! slow, each one holds a pooled connection for as long as its query takes,
//! and together they could take every connection the sends leave free and
//! stall file storage. So their queries run in at most a quarter of the pool.
//! Sends use at most half; see [`SendQueues`](super::send_queue::SendQueues).
//! The rest stays free for everything else the homeserver does.
//!
//! Waits are bounded: a request that gets no slot within the timeout gives
//! up, like one that gets no pooled connection in time.
//!
//! A send that measures a full inbox runs its query in a slot too, but only
//! while one is free, and never waits for one; see
//! [`QuerySlots::try_acquire`]. Sends need no account, so if they waited in
//! line here, a flood of them could keep recipients from fetching and
//! acknowledging.

use std::{sync::Arc, time::Duration};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// The slots for the queries of fetches and acknowledgments in this process.
/// Cloning is cheap and shares them.
#[derive(Clone)]
pub(crate) struct QuerySlots {
    slots: Arc<Semaphore>,
    /// How long a request waits for a slot before it gives up.
    timeout: Duration,
}

/// The right to run one query. Drop it when the query ends.
pub(crate) struct QuerySlot {
    _permit: OwnedSemaphorePermit,
}

/// No slot came free within the timeout, usually because the database is
/// slow.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[error("no query slot came free in time")]
pub(crate) struct NoQuerySlot;

impl QuerySlots {
    /// Creates the slots for a connection pool of `pool_size` connections: a
    /// quarter of them, and at least one. Requests wait at most `timeout` for
    /// one.
    pub(crate) fn new(pool_size: u32, timeout: Duration) -> Self {
        let slots = usize::try_from(pool_size / 4).unwrap_or(usize::MAX);
        Self {
            slots: Arc::new(Semaphore::new(slots.max(1))),
            timeout,
        }
    }

    /// Waits until a slot is free.
    ///
    /// # Errors
    /// Returns [`NoQuerySlot`] if none comes free within the timeout.
    pub(crate) async fn acquire(&self) -> Result<QuerySlot, NoQuerySlot> {
        let permit = Arc::clone(&self.slots).acquire_owned();
        match tokio::time::timeout(self.timeout, permit).await {
            Ok(permit) => Ok(QuerySlot {
                _permit: permit.expect("the query slots are never closed"),
            }),
            Err(_) => Err(NoQuerySlot),
        }
    }

    /// Takes a slot if one is free right now, without waiting.
    ///
    /// A slot that frees up goes to the requests waiting in
    /// [`Self::acquire`] first, so a query that asks this way never makes
    /// them wait behind it in line.
    pub(crate) fn try_acquire(&self) -> Option<QuerySlot> {
        let permit = Arc::clone(&self.slots).try_acquire_owned().ok()?;
        Some(QuerySlot { _permit: permit })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Long enough for a request that could get a slot to get it.
    const SETTLE: Duration = Duration::from_millis(50);

    #[tokio::test]
    async fn queries_use_at_most_a_quarter_of_the_pool() {
        // A pool of 8 leaves 2 slots.
        let slots = QuerySlots::new(8, SETTLE);
        let first = slots.acquire().await.unwrap();
        let _second = slots.acquire().await.unwrap();

        assert_eq!(slots.acquire().await.err(), Some(NoQuerySlot));

        drop(first);
        assert!(slots.acquire().await.is_ok());
    }

    #[tokio::test]
    async fn a_query_that_wont_wait_gets_a_slot_only_while_one_is_free() {
        // A pool of 4 leaves 1 slot.
        let slots = QuerySlots::new(4, SETTLE);
        let only_slot = slots.try_acquire().unwrap();

        assert!(slots.try_acquire().is_none());

        drop(only_slot);
        assert!(slots.try_acquire().is_some());
    }

    #[tokio::test]
    async fn a_freed_slot_goes_to_a_waiting_request_first() {
        let slots = QuerySlots::new(4, Duration::from_secs(5));
        let only_slot = slots.acquire().await.unwrap();
        let waiting_request = tokio::spawn({
            let slots = slots.clone();
            async move { slots.acquire().await }
        });
        tokio::time::sleep(SETTLE).await;

        drop(only_slot);

        assert!(slots.try_acquire().is_none());
        assert!(waiting_request.await.unwrap().is_ok());
    }

    #[tokio::test]
    async fn a_small_pool_still_has_one_slot() {
        let slots = QuerySlots::new(1, SETTLE);

        assert!(slots.acquire().await.is_ok());
    }
}
