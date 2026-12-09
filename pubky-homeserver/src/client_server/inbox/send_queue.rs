//! Where sends wait for their turn before they take a database connection.
//!
//! Every send takes the advisory locks of its sender and its recipient, and a
//! send that waits for one in the database holds a pooled connection while it
//! waits. Concurrent sends that share one of them could take every connection
//! that way and stall all other requests. So sends wait here first, in memory:
//! one at a time per sender and per recipient, in [`KeyedQueues`] of at most
//! [`SEND_QUEUE_MAX_LENGTH`] sends, and only up to half the inbox's pool at
//! once.
//!
//! Waits are bounded too: a send that doesn't get its turn within the turn
//! timeout gives up, like a request that gets no pooled connection in time.
//! Otherwise sends could pile up without end while the database is slow.

use std::{sync::Arc, time::Duration};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use super::limits::SEND_QUEUE_MAX_LENGTH;
use pubky_common::crypto::PublicKey;

use crate::client_server::inbox::keyed_queue::{KeyedQueues, QueueFull, QueueTurn};

/// Why a send didn't get its turn.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub(crate) enum NoSendTurn {
    /// The send's sender or recipient already has the maximum number of sends
    /// running or waiting.
    #[error("too many sends are running or waiting for the same sender or recipient")]
    QueueFull,
    /// The send waited longer than the turn timeout, usually because the
    /// database is slow.
    #[error("the send didn't get its turn in time")]
    TimedOut,
}

impl From<QueueFull> for NoSendTurn {
    fn from(_: QueueFull) -> Self {
        Self::QueueFull
    }
}

/// The queues of all sends in this process. Cloning is cheap and shares them.
#[derive(Clone)]
pub(crate) struct SendQueues {
    senders: KeyedQueues<PublicKey>,
    recipients: KeyedQueues<PublicKey>,
    /// Limits concurrent send transactions to half the inbox's pool, so sends
    /// always leave connections for fetches and acknowledgments.
    transaction_slots: Arc<Semaphore>,
    /// How long a send waits for its turn before it gives up.
    turn_timeout: Duration,
}

/// A send's turn: while it's held, no other send from the same sender or to
/// the same recipient runs. Drop it after the transaction ends.
pub(crate) struct SendTurn {
    _sender: QueueTurn<PublicKey>,
    _recipient: QueueTurn<PublicKey>,
    _transaction_slot: OwnedSemaphorePermit,
}

impl SendQueues {
    /// Creates empty queues for a connection pool of `pool_size` connections,
    /// whose sends wait at most `turn_timeout` for their turn.
    pub(crate) fn new(pool_size: u32, turn_timeout: Duration) -> Self {
        let transaction_slots = usize::try_from(pool_size / 2).unwrap_or(usize::MAX);
        Self {
            senders: KeyedQueues::new(SEND_QUEUE_MAX_LENGTH),
            recipients: KeyedQueues::new(SEND_QUEUE_MAX_LENGTH),
            transaction_slots: Arc::new(Semaphore::new(transaction_slots.max(1))),
            turn_timeout,
        }
    }

    /// Waits until no other send from `sender` or to `recipient` runs, and a
    /// transaction slot is free. Sends wait in the order they arrived.
    ///
    /// # Errors
    /// Returns [`NoSendTurn::QueueFull`] right away, without waiting, if one
    /// of the two queues is full, and [`NoSendTurn::TimedOut`] if the turn
    /// doesn't come within the turn timeout.
    pub(crate) async fn wait_for_turn(
        &self,
        sender: &PublicKey,
        recipient: &PublicKey,
    ) -> Result<SendTurn, NoSendTurn> {
        // Join both queues before waiting in either, so a full queue rejects
        // the send at once.
        let sender_place = self.senders.join(sender)?;
        let recipient_place = self.recipients.join(recipient)?;

        // Every send waits in the same order as it takes the advisory locks:
        // sender, recipient, then a transaction slot. So no send waits for
        // something held by a send that waits for it.
        let turn = async {
            let sender_turn = sender_place.wait_for_turn().await;
            let recipient_turn = recipient_place.wait_for_turn().await;
            let transaction_slot = Arc::clone(&self.transaction_slots)
                .acquire_owned()
                .await
                .expect("the transaction slots are never closed");
            SendTurn {
                _sender: sender_turn,
                _recipient: recipient_turn,
                _transaction_slot: transaction_slot,
            }
        };
        // Giving up drops the places, which leaves both queues.
        tokio::time::timeout(self.turn_timeout, turn)
            .await
            .map_err(|_| NoSendTurn::TimedOut)
    }
}

#[cfg(test)]
mod tests {
    use pubky_common::crypto::Keypair;

    use super::*;

    /// Long enough for a send that could start to start.
    const SETTLE: Duration = Duration::from_millis(50);

    /// Long enough that no test runs into it unless it means to.
    const TURN_TIMEOUT: Duration = Duration::from_secs(5);

    fn identity() -> PublicKey {
        Keypair::random().public_key()
    }

    /// A send with a fresh sender and recipient.
    async fn unrelated_turn(queues: &SendQueues) -> Result<SendTurn, NoSendTurn> {
        queues.wait_for_turn(&identity(), &identity()).await
    }

    fn spawn_wait_for_turn(
        queues: &SendQueues,
        sender: &PublicKey,
        recipient: &PublicKey,
    ) -> tokio::task::JoinHandle<Result<SendTurn, NoSendTurn>> {
        let queues = queues.clone();
        let (sender, recipient) = (sender.clone(), recipient.clone());
        tokio::spawn(async move { queues.wait_for_turn(&sender, &recipient).await })
    }

    /// Asserts that `second` waits until `first` ends, then gets its turn.
    async fn assert_takes_turns(
        first: SendTurn,
        second: tokio::task::JoinHandle<Result<SendTurn, NoSendTurn>>,
    ) {
        tokio::time::sleep(SETTLE).await;
        assert!(!second.is_finished(), "the second send waits for the first");

        drop(first);
        assert!(second.await.unwrap().is_ok());
    }

    #[tokio::test]
    async fn sends_from_one_sender_take_turns() {
        let queues = SendQueues::new(10, TURN_TIMEOUT);
        let sender = identity();
        let first = queues.wait_for_turn(&sender, &identity()).await.unwrap();

        let second = spawn_wait_for_turn(&queues, &sender, &identity());

        assert_takes_turns(first, second).await;
    }

    #[tokio::test]
    async fn sends_to_one_recipient_take_turns() {
        let queues = SendQueues::new(10, TURN_TIMEOUT);
        let recipient = identity();
        let first = queues.wait_for_turn(&identity(), &recipient).await.unwrap();

        let second = spawn_wait_for_turn(&queues, &identity(), &recipient);

        assert_takes_turns(first, second).await;
    }

    #[tokio::test]
    async fn unrelated_sends_run_at_once() {
        let queues = SendQueues::new(10, TURN_TIMEOUT);
        let _first = unrelated_turn(&queues).await.unwrap();

        let second = unrelated_turn(&queues).await;

        assert!(second.is_ok());
    }

    #[tokio::test]
    async fn sends_use_at_most_half_the_pool() {
        // A pool of 2 leaves 1 slot for sends.
        let queues = SendQueues::new(2, TURN_TIMEOUT);
        let first = unrelated_turn(&queues).await.unwrap();

        let second = spawn_wait_for_turn(&queues, &identity(), &identity());

        assert_takes_turns(first, second).await;
    }

    #[tokio::test]
    async fn a_send_that_waits_too_long_gives_up_and_leaves_its_queues() {
        let queues = SendQueues::new(10, SETTLE);
        let sender = identity();
        let first = queues.wait_for_turn(&sender, &identity()).await.unwrap();

        let second = queues.wait_for_turn(&sender, &identity()).await;

        assert!(matches!(second, Err(NoSendTurn::TimedOut)));
        drop(first);
        assert!(queues.senders.is_empty());
        assert!(queues.recipients.is_empty());
    }
}
