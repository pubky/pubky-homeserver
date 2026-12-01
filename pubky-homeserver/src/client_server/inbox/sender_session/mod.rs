//! Sender sessions: exchanging a Pubky grant proof for a bearer token that
//! can send pings to this homeserver's users.
//!
//! Senders can be users of any homeserver, so they can't use this
//! homeserver's grant sessions. They sign a custom proof with their grant
//! instead, and this homeserver verifies it offline. Recipients don't need a
//! sender session: they fetch and acknowledge with their normal grant session.
//!
//! # Security invariants
//!
//! - **A proof is consumed before its session exists.** Consumption commits on
//!   its own. If session creation fails, the proof stays consumed and the
//!   client signs a new one. The reverse order would let a crash between the
//!   steps leave a session whose proof could be used again.
//! - **Freshness and consumption happen in one statement**, and the primary
//!   key on `(grant_id, nonce)` lets concurrent submissions of one proof
//!   consume it at most once; see [`replay_repository`].
//! - **A replay record expires when its proof would fail freshness anyway**,
//!   so cleanup can delete it without reopening a replay window.
//! - **Expiry uses database time**, so every replica agrees. Only the proof
//!   verifier uses the host clock.
//! - **Sessions never outlive their grant**, checked again in database time
//!   when the session is created.
//! - **Every rejected credential looks the same:** `401 invalid_authentication`.
//! - **Only token hashes are stored**, so a database leak reveals no usable
//!   token.
//! - **A session can only send.** Revoking the grant doesn't end it, because
//!   the grant may belong to another homeserver. Sessions end after 30 days
//!   without use, or when the sender logs out.

mod authenticated_session;
mod capacity;
mod cleanup;
mod error;
mod http;
mod limits;
mod proof_data;
mod replay_repository;
mod service;
mod session_repository;
mod session_token;
mod sign_in_limit;
mod sign_in_queue;

pub(crate) use authenticated_session::AuthenticatedSender;
pub(crate) use capacity::SenderSessionCapacity;
pub(crate) use cleanup::run_cleanup_worker;
pub(crate) use http::router;

use axum::extract::FromRef;
use pubky_common::crypto::PublicKey;
use sqlx::PgPool;
use tokio_util::sync::CancellationToken;

use self::{sign_in_limit::SignInLimit, sign_in_queue::SignInQueues};
use super::{client_ip_hash::IpHashPepper, TURN_TIMEOUT};
use crate::InboxToml;

/// What the sender session routes need. Cloning is cheap.
#[derive(Clone)]
pub(crate) struct SenderSessions {
    db: PgPool,
    /// The audience every sender session proof must name.
    homeserver: PublicKey,
    ip_hash_pepper: IpHashPepper,
    capacity: SenderSessionCapacity,
    sign_in_limit: SignInLimit,
    sign_in_queues: SignInQueues,
}

impl SenderSessions {
    /// Counts the replay records and starts the sign-in limit's pruning. Both
    /// run until `shutdown` is cancelled.
    ///
    /// # Errors
    /// Fails if the replay records can't be counted.
    pub(crate) async fn start(
        db: PgPool,
        homeserver: PublicKey,
        ip_hash_pepper: IpHashPepper,
        config: &InboxToml,
        shutdown: CancellationToken,
    ) -> Result<Self, sqlx::Error> {
        Ok(Self {
            capacity: SenderSessionCapacity::start(&db, shutdown.clone()).await?,
            sign_in_limit: SignInLimit::start(config, shutdown),
            sign_in_queues: SignInQueues::new(TURN_TIMEOUT),
            db,
            homeserver,
            ip_hash_pepper,
        })
    }

    pub(crate) fn capacity(&self) -> &SenderSessionCapacity {
        &self.capacity
    }
}

/// Lets [`AuthenticatedSender`] run on the sender session routes.
impl FromRef<SenderSessions> for PgPool {
    fn from_ref(sessions: &SenderSessions) -> Self {
        sessions.db.clone()
    }
}
