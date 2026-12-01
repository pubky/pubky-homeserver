//! Homeserver-wide cap on the replay records that sender sign-ins create.
//!
//! Sender sessions have no homeserver-wide cap: anyone who fills it would lock
//! every sender out of signing in. The sign-in limit per IP and the idle
//! expiry bound them instead.

use sqlx::PgPool;
use tokio_util::sync::CancellationToken;

use super::limits::MAX_REPLAY_RECORDS;
use crate::client_server::inbox::approximate_capacity::ApproximateCapacity;

const COUNT_REPLAY_RECORDS: &str =
    "SELECT count(*) FROM inbox_replay_records WHERE expires_at > now()";

/// Approximate cap on replay records. Expired rows don't count, so a full
/// table never needs an unexpired row evicted. Cloning is cheap.
#[derive(Clone)]
pub(crate) struct SenderSessionCapacity {
    replay_records: ApproximateCapacity,
}

impl SenderSessionCapacity {
    /// Counts the replay records, and keeps the count up to date until
    /// `shutdown` is cancelled.
    ///
    /// # Errors
    /// Fails if the table can't be counted.
    pub(crate) async fn start(
        db: &PgPool,
        shutdown: CancellationToken,
    ) -> Result<Self, sqlx::Error> {
        Ok(Self {
            replay_records: ApproximateCapacity::start(
                db,
                COUNT_REPLAY_RECORDS,
                MAX_REPLAY_RECORDS,
                shutdown,
            )
            .await?,
        })
    }

    /// Whether a sign-in can record its proof. Check it before consuming the
    /// proof, so a full homeserver doesn't waste it.
    pub(crate) fn has_room_for_exchange(&self) -> bool {
        !self.replay_records.is_exhausted()
    }

    /// The estimate of the unexpired replay records that the cap is checked
    /// against.
    pub(crate) fn estimated_replay_records(&self) -> u64 {
        self.replay_records.estimated_rows()
    }

    /// The limit on unexpired replay records.
    pub(crate) fn replay_records_limit(&self) -> u64 {
        self.replay_records.limit()
    }

    /// Counts a committed replay record until the next refresh.
    pub(crate) fn record_consumed_proof(&self) {
        self.replay_records.record_allocation();
    }
}
