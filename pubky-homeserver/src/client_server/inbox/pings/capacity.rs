//! How many pings can be pending at once.
//!
//! Only creating a ping counts against the limits. Replacing the pending ping
//! at a path doesn't, so it succeeds even when an inbox is full.
//!
//! The limits count the pending rows themselves, not separate counters.
//! Acknowledgment, expiry, and cleanup therefore free capacity without any
//! bookkeeping, and nothing can be released twice. An expired ping stops
//! counting at once, even before cleanup deletes it.

use sqlx::PgPool;
use tokio_util::sync::CancellationToken;

use crate::{
    client_server::inbox::{
        approximate_capacity::ApproximateCapacity, client_ip_hash::SITE_ALLOWANCE_MULTIPLIER,
    },
    InboxToml,
};

const COUNT_PENDING_PINGS: &str = "SELECT count(*) FROM inbox_pings WHERE expires_at > now()";

/// The configured limits on pending pings. Cloning is cheap.
#[derive(Clone)]
pub(crate) struct PingCapacity {
    limits: PendingPingLimits,
    /// The homeserver-wide limit, checked approximately.
    total: ApproximateCapacity,
}

/// The exact limits, checked against [`PendingCounts`] under the sender's and
/// the recipient's capacity locks.
#[derive(Clone, Copy, Debug)]
struct PendingPingLimits {
    per_pair: u32,
    per_sender: u32,
    per_origin_network: u32,
    per_origin_site: u32,
    /// What one origin site can hold in an inbox that holds no other origin's
    /// pings. Its allowance shrinks as other origins fill the inbox; see
    /// [`PendingPingLimits::origin_has_room_in_inbox`].
    per_origin_to_recipient: u32,
    per_recipient: u32,
}

/// The unexpired pending pings a new ping from a sender to a recipient would
/// add to.
#[derive(Debug)]
pub(crate) struct PendingCounts {
    /// From the sender to the recipient.
    pub pair: u64,
    /// From the sender to anyone.
    pub sender: u64,
    /// Sent from the origin network of this send.
    pub origin_network: u64,
    /// Sent from the origin site of this send.
    pub origin_site: u64,
    /// Sent from the origin site of this send to the recipient. The site
    /// contains the origin network, and both share one allowance per inbox, so
    /// counting the site covers the network too.
    pub origin_site_to_recipient: u64,
    /// From anyone to the recipient.
    pub recipient: u64,
}

/// The limit a new ping would exceed.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub(crate) enum CapacityExceeded {
    #[error("the sender has the maximum number of pending pings to this recipient")]
    Pair,
    #[error("the sender has the maximum number of pending pings")]
    Sender,
    #[error("the sender's origin network has the maximum number of pending pings")]
    OriginNetwork,
    #[error("the sender's origin site has the maximum number of pending pings")]
    OriginSite,
    #[error(
        "the sender's origin has the maximum number of pending pings in the recipient's inbox"
    )]
    OriginToRecipient,
    #[error("the recipient's inbox is full")]
    Recipient,
    #[error("the service holds the maximum number of pending pings")]
    Service,
}

impl PingCapacity {
    /// Reads the limits from the configuration, counts the pending pings, and
    /// keeps that count up to date until `shutdown` is cancelled.
    ///
    /// # Errors
    /// Fails if the pending pings can't be counted.
    pub(crate) async fn start(
        db: &PgPool,
        config: &InboxToml,
        shutdown: CancellationToken,
    ) -> Result<Self, sqlx::Error> {
        let total =
            ApproximateCapacity::start(db, COUNT_PENDING_PINGS, config.max_pending_total, shutdown)
                .await?;
        Ok(Self {
            limits: PendingPingLimits {
                per_pair: config.max_pending_per_pair,
                per_sender: config.max_pending_per_sender,
                per_origin_network: config.max_pending_per_origin_ip,
                per_origin_site: config
                    .max_pending_per_origin_ip
                    .saturating_mul(SITE_ALLOWANCE_MULTIPLIER),
                // Not multiplied for the site: a free /48 would otherwise
                // nearly fill an inbox alone.
                per_origin_to_recipient: config.max_pending_per_origin_ip_per_recipient,
                per_recipient: config.max_pending_per_recipient,
            },
            total,
        })
    }

    /// Checks that a new ping fits, given the pending pings it would add to.
    /// Call it under the sender's and the recipient's capacity locks, so their
    /// counts can't change before the ping is created. The origin counts
    /// aren't locked; see [`count_pending_pings`](super::ping_repository::count_pending_pings).
    ///
    /// A full service is reported before the exact limits.
    pub(crate) fn check_room_for_new_ping(
        &self,
        counts: &PendingCounts,
    ) -> Result<(), CapacityExceeded> {
        if self.total.is_exhausted() {
            return Err(CapacityExceeded::Service);
        }
        self.limits.check_room_for_one_more(counts)
    }

    /// The estimate of the service's pending pings that the service-wide
    /// limit is checked against.
    pub(crate) fn estimated_pending_pings(&self) -> u64 {
        self.total.estimated_rows()
    }

    /// The homeserver-wide limit on pending pings.
    pub(crate) fn pending_pings_limit(&self) -> u64 {
        self.total.limit()
    }

    /// Counts a committed new ping against the service-wide limit until its
    /// next refresh. Replacements aren't new pings.
    pub(crate) fn record_new_ping(&self) {
        self.total.record_allocation();
    }
}

impl PendingPingLimits {
    /// Checks that one more ping fits. When several limits are reached, the
    /// one closest to the sender is reported: the pair, then the sender, then
    /// its origin network and site, then the recipient, then its origin in the
    /// recipient's inbox.
    ///
    /// A full inbox is reported before the origin's share of it, because no
    /// origin has room in a full inbox: senders then learn that the inbox is
    /// full, not that their network is, and the full-inbox metrics see it.
    fn check_room_for_one_more(&self, counts: &PendingCounts) -> Result<(), CapacityExceeded> {
        if counts.pair >= u64::from(self.per_pair) {
            return Err(CapacityExceeded::Pair);
        }
        if counts.sender >= u64::from(self.per_sender) {
            return Err(CapacityExceeded::Sender);
        }
        if counts.origin_network >= u64::from(self.per_origin_network) {
            return Err(CapacityExceeded::OriginNetwork);
        }
        if counts.origin_site >= u64::from(self.per_origin_site) {
            return Err(CapacityExceeded::OriginSite);
        }
        if counts.recipient >= u64::from(self.per_recipient) {
            return Err(CapacityExceeded::Recipient);
        }
        if !self.origin_has_room_in_inbox(counts) {
            return Err(CapacityExceeded::OriginToRecipient);
        }
        Ok(())
    }

    /// Whether the origin site can add one more ping to the recipient's
    /// inbox. Alone in an inbox, an origin can hold `per_origin_to_recipient`
    /// pings. Its allowance shrinks with the square of the share of the inbox
    /// that other origins leave free: once they hold a quarter, it can only
    /// grow to 9/16 as many; once they hold half, to a quarter.
    ///
    /// So an attacker's first addresses fill an inbox quickly, but each next
    /// one adds much less, while an origin that holds nothing in the inbox
    /// gets in as long as one slot is free. With the defaults, filling an
    /// inbox takes about 240 addresses, not the 20 a fixed allowance of 50
    /// would.
    ///
    /// At or above the inbox's own limit, the allowance never applies.
    fn origin_has_room_in_inbox(&self, counts: &PendingCounts) -> bool {
        let inbox_size = u128::from(self.per_recipient);
        let allowance_alone = u128::from(self.per_origin_to_recipient);
        if allowance_alone >= inbox_size {
            return true;
        }
        let origin_pings = u128::from(counts.origin_site_to_recipient);
        // Never more than alone. Also keeps the products below from
        // overflowing, because both sides are then below the allowance times
        // the inbox size squared.
        if origin_pings >= allowance_alone {
            return false;
        }
        let other_origins_pings = u128::from(counts.recipient).saturating_sub(origin_pings);
        let slots_left_by_others = inbox_size.saturating_sub(other_origins_pings);
        // origin_pings < allowance_alone * (slots_left_by_others / inbox_size)²,
        // multiplied out so nothing is rounded.
        origin_pings * inbox_size.pow(2) < allowance_alone * slots_left_by_others.pow(2)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMITS: PendingPingLimits = PendingPingLimits {
        per_pair: 5,
        per_sender: 100,
        per_origin_network: 2_000,
        per_origin_site: 32_000,
        per_origin_to_recipient: 50,
        per_recipient: 1_000,
    };

    const NONE_PENDING: PendingCounts = PendingCounts {
        pair: 0,
        sender: 0,
        origin_network: 0,
        origin_site: 0,
        origin_site_to_recipient: 0,
        recipient: 0,
    };

    #[test]
    fn a_ping_fits_below_every_limit() {
        let counts = PendingCounts {
            pair: 4,
            sender: 99,
            origin_network: 1_999,
            origin_site: 31_999,
            origin_site_to_recipient: 0,
            recipient: 999,
        };

        assert_eq!(LIMITS.check_room_for_one_more(&counts), Ok(()));
    }

    #[test]
    fn an_origin_alone_in_an_inbox_gets_its_whole_allowance() {
        let below = PendingCounts {
            origin_site_to_recipient: 49,
            recipient: 49,
            ..NONE_PENDING
        };
        let at = PendingCounts {
            origin_site_to_recipient: 50,
            recipient: 50,
            ..NONE_PENDING
        };

        assert_eq!(LIMITS.check_room_for_one_more(&below), Ok(()));
        assert_eq!(
            LIMITS.check_room_for_one_more(&at),
            Err(CapacityExceeded::OriginToRecipient)
        );
    }

    #[test]
    fn an_origins_allowance_shrinks_with_the_square_of_the_space_others_leave() {
        // (other origins' pings, the origin's pings that still fit, the first
        // that doesn't). With 250 of 1,000 slots taken by others, the allowance
        // is 50 * (3/4)² = 28.1; with 500, 50 * (1/2)² = 12.5.
        let cases = [(250, 28, 29), (500, 12, 13)];

        for (other_origins_pings, fits, too_many) in cases {
            let counts_with = |origin_pings: u64| PendingCounts {
                origin_site_to_recipient: origin_pings,
                recipient: other_origins_pings + origin_pings,
                ..NONE_PENDING
            };

            assert_eq!(
                LIMITS.check_room_for_one_more(&counts_with(fits)),
                Ok(()),
                "{fits} pings with {other_origins_pings} of others"
            );
            assert_eq!(
                LIMITS.check_room_for_one_more(&counts_with(too_many)),
                Err(CapacityExceeded::OriginToRecipient),
                "{too_many} pings with {other_origins_pings} of others"
            );
        }
    }

    #[test]
    fn an_origin_without_pings_in_the_inbox_gets_the_last_free_slot() {
        let last_slot = PendingCounts {
            origin_site_to_recipient: 0,
            recipient: 999,
            ..NONE_PENDING
        };
        let second_ping_for_the_last_slot = PendingCounts {
            origin_site_to_recipient: 1,
            recipient: 999,
            ..NONE_PENDING
        };

        assert_eq!(LIMITS.check_room_for_one_more(&last_slot), Ok(()));
        assert_eq!(
            LIMITS.check_room_for_one_more(&second_ping_for_the_last_slot),
            Err(CapacityExceeded::OriginToRecipient)
        );
    }

    #[test]
    fn a_full_inbox_is_reported_before_the_origins_share_of_it() {
        let full_inbox = PendingCounts {
            origin_site_to_recipient: 50,
            recipient: 1_000,
            ..NONE_PENDING
        };

        assert_eq!(
            LIMITS.check_room_for_one_more(&full_inbox),
            Err(CapacityExceeded::Recipient)
        );
    }

    #[test]
    fn an_allowance_as_large_as_the_inbox_never_applies() {
        let limits = PendingPingLimits {
            per_origin_to_recipient: 1_000,
            ..LIMITS
        };
        let one_origin_holds_almost_everything = PendingCounts {
            origin_site_to_recipient: 998,
            recipient: 999,
            ..NONE_PENDING
        };

        assert_eq!(
            limits.check_room_for_one_more(&one_origin_holds_almost_everything),
            Ok(())
        );
    }

    #[test]
    fn each_limit_is_reached_at_its_value() {
        let cases = [
            (
                PendingCounts {
                    pair: 5,
                    ..NONE_PENDING
                },
                CapacityExceeded::Pair,
            ),
            (
                PendingCounts {
                    sender: 100,
                    ..NONE_PENDING
                },
                CapacityExceeded::Sender,
            ),
            (
                PendingCounts {
                    origin_network: 2_000,
                    ..NONE_PENDING
                },
                CapacityExceeded::OriginNetwork,
            ),
            (
                PendingCounts {
                    origin_site: 32_000,
                    ..NONE_PENDING
                },
                CapacityExceeded::OriginSite,
            ),
            (
                PendingCounts {
                    origin_site_to_recipient: 50,
                    recipient: 50,
                    ..NONE_PENDING
                },
                CapacityExceeded::OriginToRecipient,
            ),
            (
                PendingCounts {
                    recipient: 1_000,
                    ..NONE_PENDING
                },
                CapacityExceeded::Recipient,
            ),
        ];

        for (counts, expected) in cases {
            assert_eq!(LIMITS.check_room_for_one_more(&counts), Err(expected));
        }
    }

    #[test]
    fn the_limit_closest_to_the_sender_is_reported_first() {
        let everything_full = PendingCounts {
            pair: 5,
            sender: 100,
            origin_network: 2_000,
            origin_site: 32_000,
            origin_site_to_recipient: 50,
            recipient: 1_000,
        };

        assert_eq!(
            LIMITS.check_room_for_one_more(&everything_full),
            Err(CapacityExceeded::Pair)
        );
        assert_eq!(
            LIMITS.check_room_for_one_more(&PendingCounts {
                pair: 0,
                ..everything_full
            }),
            Err(CapacityExceeded::Sender)
        );
        assert_eq!(
            LIMITS.check_room_for_one_more(&PendingCounts {
                pair: 0,
                sender: 0,
                ..everything_full
            }),
            Err(CapacityExceeded::OriginNetwork)
        );
    }
}
