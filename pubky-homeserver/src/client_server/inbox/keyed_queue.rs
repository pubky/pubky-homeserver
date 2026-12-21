//! Queues per key, held in memory, such as per sender or per recipient.
//!
//! Each key's queue hands out one turn at a time, in arrival order. Requests
//! that would otherwise wait for an advisory lock in the database, holding a
//! pooled connection, wait here instead, so a burst of them can't take every
//! connection. The advisory locks stay, for correctness across instances, but
//! on one instance they're never contended.
//!
//! Each queue is bounded: a key that already has the maximum number of
//! requests running or waiting rejects the next one at once, so waits stay
//! short and memory stays bounded. Queues exist only while requests are in
//! them.

use std::{
    collections::HashMap,
    hash::Hash,
    sync::{Arc, Mutex, MutexGuard},
};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// The key's queue already has the maximum number of requests running or
/// waiting.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct QueueFull;

/// One queue per key, each holding up to `max_length` requests. Cloning is
/// cheap and shares the queues.
#[derive(Clone)]
pub(crate) struct KeyedQueues<K> {
    queues: Arc<Mutex<HashMap<K, Queue>>>,
    max_length: usize,
}

struct Queue {
    /// One permit: the turn. Tokio hands it to waiters in arrival order.
    turn: Arc<Semaphore>,
    /// Requests in the queue, the running one included.
    length: usize,
}

/// A request's place in one queue, before its turn. Dropping it leaves the
/// queue, also when the request is cancelled while waiting.
pub(crate) struct QueuePlace<K: Eq + Hash + Clone> {
    queues: KeyedQueues<K>,
    key: K,
    turn: Arc<Semaphore>,
}

/// A request's turn in one queue. Dropping it passes the turn on.
pub(crate) struct QueueTurn<K: Eq + Hash + Clone> {
    // Fields drop in order: the turn passes to the next request before this
    // one leaves the queue, so a queue is never removed while its turn is
    // held.
    _turn: OwnedSemaphorePermit,
    _place: QueuePlace<K>,
}

impl<K: Eq + Hash + Clone> KeyedQueues<K> {
    pub(crate) fn new(max_length: usize) -> Self {
        Self {
            queues: Arc::default(),
            max_length,
        }
    }

    /// Joins `key`'s queue, without waiting for the turn yet.
    ///
    /// # Errors
    /// Returns [`QueueFull`] if the queue holds `max_length` requests.
    pub(crate) fn join(&self, key: &K) -> Result<QueuePlace<K>, QueueFull> {
        let mut queues = self.lock();
        let queue = queues.entry(key.clone()).or_insert_with(|| Queue {
            turn: Arc::new(Semaphore::new(1)),
            length: 0,
        });
        if queue.length >= self.max_length {
            return Err(QueueFull);
        }
        queue.length += 1;
        Ok(QueuePlace {
            queues: self.clone(),
            key: key.clone(),
            turn: Arc::clone(&queue.turn),
        })
    }

    /// Whether no key has a queue, that is, no request is running or waiting.
    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
        self.lock().is_empty()
    }

    fn leave(&self, key: &K) {
        let mut queues = self.lock();
        let Some(queue) = queues.get_mut(key) else {
            return;
        };
        queue.length -= 1;
        if queue.length == 0 {
            queues.remove(key);
        }
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<K, Queue>> {
        // A panic while holding the lock can't leave a queue half-updated,
        // because each update changes one field.
        self.queues
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

impl<K: Eq + Hash + Clone> QueuePlace<K> {
    /// Waits until every request that joined the queue earlier has dropped its
    /// turn.
    pub(crate) async fn wait_for_turn(self) -> QueueTurn<K> {
        let turn = Arc::clone(&self.turn)
            .acquire_owned()
            .await
            .expect("a queue's turn is never closed");
        QueueTurn {
            _turn: turn,
            _place: self,
        }
    }
}

impl<K: Eq + Hash + Clone> Drop for QueuePlace<K> {
    fn drop(&mut self) {
        self.queues.leave(&self.key);
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[tokio::test]
    async fn one_key_hands_out_one_turn_at_a_time_in_arrival_order() {
        let queues = KeyedQueues::new(10);
        let first = queues.join(&"a").unwrap().wait_for_turn().await;
        let second = queues.join(&"a").unwrap();
        let third = queues.join(&"a").unwrap();
        let waiting = tokio::spawn(async move {
            let second = second.wait_for_turn().await;
            let third = tokio::spawn(third.wait_for_turn());
            tokio::time::sleep(Duration::from_millis(50)).await;
            assert!(!third.is_finished(), "the third waits for the second");
            drop(second);
            third.await.unwrap();
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!waiting.is_finished(), "the second waits for the first");

        drop(first);
        waiting.await.unwrap();
    }

    #[tokio::test]
    async fn different_keys_dont_wait_for_each_other() {
        let queues = KeyedQueues::new(10);
        let _a = queues.join(&"a").unwrap().wait_for_turn().await;

        let b = tokio::time::timeout(
            Duration::from_secs(1),
            queues.join(&"b").unwrap().wait_for_turn(),
        )
        .await;

        assert!(b.is_ok());
    }

    #[test]
    fn a_full_queue_rejects_the_next_request() {
        let queues = KeyedQueues::new(3);
        let places: Vec<_> = (0..3).map(|_| queues.join(&"a").unwrap()).collect();

        assert_eq!(queues.join(&"a").err(), Some(QueueFull));
        assert!(queues.join(&"b").is_ok(), "other keys have their own queue");

        drop(places);
        assert!(queues.join(&"a").is_ok());
    }

    #[test]
    fn a_queue_is_removed_when_its_last_request_leaves() {
        let queues = KeyedQueues::new(3);
        let place = queues.join(&"a").unwrap();

        drop(place);

        assert!(queues.is_empty());
    }
}
