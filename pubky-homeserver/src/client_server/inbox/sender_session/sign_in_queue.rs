//! Where sign-ins wait for their turn before they take a database connection.
//!
//! Creating a session takes its identity's advisory lock, and a sign-in that
//! waits for it in the database holds a pooled connection while it waits.
//! Concurrent sign-ins of one identity, which anyone holding a grant can
//! start, could take every connection that way and stall all other requests.
//! So sign-ins wait here first, in memory: one at a time per identity, in
//! [`KeyedQueues`] of at most [`SIGN_IN_QUEUE_MAX_LENGTH`] sign-ins.
//!
//! Waits are bounded too: a sign-in that doesn't get its turn within the turn
//! timeout gives up, like a request that gets no pooled connection in time.

use std::time::Duration;

use pubky_common::crypto::PublicKey;

use super::limits::SIGN_IN_QUEUE_MAX_LENGTH;
use crate::client_server::inbox::keyed_queue::{KeyedQueues, QueueFull, QueueTurn};

/// Why a sign-in didn't get its turn.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub(crate) enum NoSignInTurn {
    /// The identity already has the maximum number of sign-ins running or
    /// waiting.
    #[error("too many sign-ins of the same identity are running or waiting")]
    QueueFull,
    /// The sign-in waited longer than the turn timeout, usually because the
    /// database is slow.
    #[error("the sign-in didn't get its turn in time")]
    TimedOut,
}

impl From<QueueFull> for NoSignInTurn {
    fn from(_: QueueFull) -> Self {
        Self::QueueFull
    }
}

/// The queues of all sign-ins in this process. Cloning is cheap and shares
/// them.
#[derive(Clone)]
pub(crate) struct SignInQueues {
    identities: KeyedQueues<PublicKey>,
    /// How long a sign-in waits for its turn before it gives up.
    turn_timeout: Duration,
}

/// A sign-in's turn: while it's held, no other sign-in of the same identity
/// runs. Drop it after the session is created.
pub(crate) struct SignInTurn {
    _identity: QueueTurn<PublicKey>,
}

impl SignInQueues {
    /// Creates empty queues whose sign-ins wait at most `turn_timeout` for
    /// their turn.
    pub(crate) fn new(turn_timeout: Duration) -> Self {
        Self {
            identities: KeyedQueues::new(SIGN_IN_QUEUE_MAX_LENGTH),
            turn_timeout,
        }
    }

    /// Waits until no other sign-in of `identity` runs. Sign-ins wait in the
    /// order they arrived.
    ///
    /// # Errors
    /// Returns [`NoSignInTurn::QueueFull`] right away, without waiting, if the
    /// identity's queue is full, and [`NoSignInTurn::TimedOut`] if the turn
    /// doesn't come within the turn timeout.
    pub(crate) async fn wait_for_turn(
        &self,
        identity: &PublicKey,
    ) -> Result<SignInTurn, NoSignInTurn> {
        let place = self.identities.join(identity)?;
        // Giving up drops the place, which leaves the queue.
        let turn = tokio::time::timeout(self.turn_timeout, place.wait_for_turn())
            .await
            .map_err(|_| NoSignInTurn::TimedOut)?;
        Ok(SignInTurn { _identity: turn })
    }
}

#[cfg(test)]
mod tests {
    use pubky_common::crypto::Keypair;

    use super::*;

    /// Long enough for a sign-in that could start to start.
    const SETTLE: Duration = Duration::from_millis(50);

    fn identity() -> PublicKey {
        Keypair::random().public_key()
    }

    #[tokio::test]
    async fn sign_ins_of_one_identity_take_turns() {
        let queues = SignInQueues::new(Duration::from_secs(5));
        let identity = identity();
        let first = queues.wait_for_turn(&identity).await.unwrap();

        let second = tokio::spawn({
            let queues = queues.clone();
            let identity = identity.clone();
            async move { queues.wait_for_turn(&identity).await }
        });
        tokio::time::sleep(SETTLE).await;
        assert!(
            !second.is_finished(),
            "the second sign-in waits for the first"
        );

        drop(first);
        assert!(second.await.unwrap().is_ok());
    }

    #[tokio::test]
    async fn a_sign_in_that_waits_too_long_gives_up_and_leaves_the_queue() {
        let queues = SignInQueues::new(SETTLE);
        let identity = identity();
        let first = queues.wait_for_turn(&identity).await.unwrap();

        let second = queues.wait_for_turn(&identity).await;

        assert!(matches!(second, Err(NoSignInTurn::TimedOut)));
        drop(first);
        assert!(queues.identities.is_empty());
    }
}
