//! How many pings can be pending at once.
//!
//! Only creating a ping counts against the limits. Replacing the pending ping
//! at a path doesn't, so it succeeds even when an inbox is full.
//!
//! The limits count the stored rows themselves, not separate counters.
//! Acknowledgment and cleanup therefore free capacity without any
//! bookkeeping, and nothing can be released twice. An expired ping counts
//! until cleanup deletes it, so the rows a sender can leave behind are
//! bounded by the limits, not by how fast it sends pings that expire at
//! once; see [`count_pending_pings`](super::repository::count_pending_pings).
//!
//! Counting reads every row it counts, so a new ping that is known not to
//! fit is rejected without a count: every limit that a count finds reached
//! is remembered for a few seconds; see
//! [`PingCapacity::check_before_counting`]. So whoever is at a limit can stay
//! rejected for those seconds after it has room again.

use std::time::Instant;

use pubky_common::crypto::PublicKey;
use sqlx::PgPool;
use tokio_util::sync::CancellationToken;

use super::{
    client_ip_hash::{ClientIpHash, SITE_ALLOWANCE_MULTIPLIER},
    pending_ping_total::PendingPingTotal,
    short_memory::ShortMemory,
    types::{InboxPath, PingSubmission},
};
use crate::InboxToml;

/// The configured limits on pending pings. Cloning is cheap.
#[derive(Clone)]
pub(crate) struct PingCapacity {
    limits: PendingPingLimits,
    /// The homeserver-wide limit, checked approximately.
    total: PendingPingTotal,
    /// The limits that a count found reached a moment ago.
    reached_limits: ShortMemory<ReachedLimit>,
}

/// A limit on pending pings that a count found reached: which limit, and
/// whose.
#[derive(Clone, PartialEq, Eq, Hash)]
enum ReachedLimit {
    Sender(PublicKey),
    OriginNetwork(ClientIpHash),
    OriginSite(ClientIpHash),
    Recipient(PublicKey),
    Inbox(PublicKey, InboxPath),
    /// The share of one origin site in one inbox.
    OriginInInbox(ClientIpHash, PublicKey, InboxPath),
}

impl ReachedLimit {
    /// Every limit a new `ping` can reach, in the order they're reported in;
    /// see [`PendingPingLimits::check_room_for_one_more`].
    fn each_of(ping: &PingSubmission) -> [Self; 6] {
        let recipient = || ping.recipient.clone();
        let inbox = || ping.inbox.clone();
        let origin_site = || ping.sender_origin.site.clone();
        [
            Self::Sender(ping.sender.clone()),
            Self::OriginNetwork(ping.sender_origin.network.clone()),
            Self::OriginSite(origin_site()),
            Self::Recipient(recipient()),
            Self::Inbox(recipient(), inbox()),
            Self::OriginInInbox(origin_site(), recipient(), inbox()),
        ]
    }

    /// The error that reports this limit.
    fn error(&self) -> CapacityExceeded {
        match self {
            Self::Sender(_) => CapacityExceeded::Sender,
            Self::OriginNetwork(_) => CapacityExceeded::OriginNetwork,
            Self::OriginSite(_) => CapacityExceeded::OriginSite,
            Self::Recipient(_) => CapacityExceeded::Recipient,
            Self::Inbox(..) => CapacityExceeded::Inbox,
            Self::OriginInInbox(..) => CapacityExceeded::OriginInInbox,
        }
    }
}

/// The exact limits, checked against [`PendingCounts`] under the sender's and
/// the recipient's capacity locks.
#[derive(Clone, Copy, Debug)]
struct PendingPingLimits {
    per_sender: u32,
    per_origin_network: u32,
    per_origin_site: u32,
    /// All of a recipient's inboxes together. A plain count that isn't shared
    /// out among origins: `per_origin_in_inbox` applies to each inbox on its
    /// own, so the same origins can add to this total in every inbox. That's
    /// an accepted risk; see `docs/inbox-spam-resistance.md`.
    per_recipient: u32,
    per_inbox: u32,
    /// What one origin site can hold in an inbox that holds no other origin's
    /// pings. Its allowance shrinks as other origins fill the inbox; see
    /// [`PendingPingLimits::origin_has_room_in_inbox`].
    per_origin_in_inbox: u32,
}

/// The stored pings a new ping from a sender to an inbox would add to, as
/// [`count_pending_pings`](super::repository::count_pending_pings) reads
/// them: the pending ones, and the expired ones not yet deleted.
#[derive(Debug, sqlx::FromRow)]
pub(crate) struct PendingCounts {
    /// From the sender to anyone.
    #[sqlx(try_from = "i64")]
    pub sender: u64,
    /// Sent from the origin network of this send.
    #[sqlx(try_from = "i64")]
    pub origin_network: u64,
    /// Sent from the origin site of this send.
    #[sqlx(try_from = "i64")]
    pub origin_site: u64,
    /// In all of the recipient's inboxes.
    #[sqlx(try_from = "i64")]
    pub recipient: u64,
    /// In the inbox the ping goes to.
    #[sqlx(try_from = "i64")]
    pub inbox: u64,
    /// Sent from the origin site of this send to the inbox. The site contains
    /// the origin network, and both share one allowance per inbox, so counting
    /// the site covers the network too.
    #[sqlx(try_from = "i64")]
    pub origin_site_in_inbox: u64,
}

/// The limit a new ping would exceed.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub(crate) enum CapacityExceeded {
    #[error("the sender has the maximum number of pending pings")]
    Sender,
    #[error("the sender's origin network has the maximum number of pending pings")]
    OriginNetwork,
    #[error("the sender's origin site has the maximum number of pending pings")]
    OriginSite,
    #[error("the recipient's inboxes hold the maximum number of pending pings together")]
    Recipient,
    #[error("the inbox is full")]
    Inbox,
    #[error("the sender's origin has the maximum number of pending pings in the inbox")]
    OriginInInbox,
    #[error("the service holds the maximum number of pending pings")]
    Service,
}

impl PingCapacity {
    /// Reads the limits from the configuration, and keeps counting the
    /// pending pings in the background until `shutdown` is cancelled.
    pub(crate) fn start(db: &PgPool, config: &InboxToml, shutdown: CancellationToken) -> Self {
        Self {
            limits: PendingPingLimits {
                per_sender: config.max_pending_per_sender,
                per_origin_network: config.max_pending_per_origin_ip,
                per_origin_site: config
                    .max_pending_per_origin_ip
                    .saturating_mul(SITE_ALLOWANCE_MULTIPLIER),
                per_recipient: config.max_pending_per_recipient,
                per_inbox: config.max_pending_per_inbox,
                // Not multiplied for the site: a free /48 would otherwise
                // nearly fill an inbox alone.
                per_origin_in_inbox: config.max_pending_per_origin_ip_per_inbox,
            },
            total: PendingPingTotal::start(db, config.max_pending_total, shutdown),
            reached_limits: ShortMemory::default(),
        }
    }

    /// Checks what is known at `now` without a query: that the homeserver as
    /// a whole has room for the new `ping`, and that no count found a limit
    /// of `ping` reached a moment ago. Call it before counting the pending
    /// pings, so a ping that can't fit anyway doesn't pay for the count.
    ///
    /// A full homeserver is reported first, then the remembered limits in
    /// the order of [`PendingPingLimits::check_room_for_one_more`]. A limit
    /// that is reached but not remembered isn't reported here, so the
    /// reported limit can be another than a count would report.
    pub(crate) fn check_before_counting(
        &self,
        ping: &PingSubmission,
        now: Instant,
    ) -> Result<(), CapacityExceeded> {
        if self.total.is_at_limit() {
            return Err(CapacityExceeded::Service);
        }
        let remembered = ReachedLimit::each_of(ping)
            .into_iter()
            .find(|limit| self.reached_limits.remembers(limit, now));
        match remembered {
            Some(limit) => Err(limit.error()),
            None => Ok(()),
        }
    }

    /// Checks that the new `ping` fits, given the pending pings counted at
    /// `now` that it would add to. Call it under the sender's and the
    /// recipient's capacity locks, so their counts can't change before the
    /// ping is created. The counts per origin across inboxes aren't locked;
    /// see [`count_pending_pings`](super::repository::count_pending_pings).
    ///
    /// Remembers every limit that the counts show reached, not only the one
    /// it reports, so that [`Self::check_before_counting`] rejects the next
    /// new pings that would exceed one of them. Remembering only the reported
    /// limit would let a sender at its own limit, which is reported first,
    /// have a full recipient or origin counted again with every ping.
    pub(crate) fn check_room_for_new_ping(
        &self,
        counts: &PendingCounts,
        ping: &PingSubmission,
        now: Instant,
    ) -> Result<(), CapacityExceeded> {
        for limit in ReachedLimit::each_of(ping) {
            if self.limits.is_reached(&limit, counts) {
                self.reached_limits.remember(limit, now);
            }
        }
        self.limits.check_room_for_one_more(counts)
    }

    /// The estimate of the homeserver's pending pings that the homeserver-wide
    /// limit is checked against.
    pub(crate) fn total(&self) -> &PendingPingTotal {
        &self.total
    }

    /// Counts a committed new ping against the service-wide limit until the
    /// pending pings are counted again. Replacements aren't new pings.
    pub(crate) fn record_new_ping(&self) {
        self.total.record_new_ping();
    }
}

impl PendingPingLimits {
    /// Checks that one more ping fits. When several limits are reached, the
    /// one closest to the sender is reported: the sender, then its origin
    /// network and site, then the recipient's inboxes together, then the
    /// inbox, then the origin's share of the inbox.
    ///
    /// A full inbox is reported before the origin's share of it, because no
    /// origin has room in a full inbox: senders then learn that the inbox is
    /// full, not that their network is, and the full-inbox metrics see it.
    fn check_room_for_one_more(&self, counts: &PendingCounts) -> Result<(), CapacityExceeded> {
        if self.sender_is_full(counts) {
            return Err(CapacityExceeded::Sender);
        }
        if self.origin_network_is_full(counts) {
            return Err(CapacityExceeded::OriginNetwork);
        }
        if self.origin_site_is_full(counts) {
            return Err(CapacityExceeded::OriginSite);
        }
        if self.recipient_is_full(counts) {
            return Err(CapacityExceeded::Recipient);
        }
        if self.inbox_is_full(counts) {
            return Err(CapacityExceeded::Inbox);
        }
        if !self.origin_has_room_in_inbox(counts) {
            return Err(CapacityExceeded::OriginInInbox);
        }
        Ok(())
    }

    /// Whether `counts` show `limit` reached.
    fn is_reached(&self, limit: &ReachedLimit, counts: &PendingCounts) -> bool {
        match limit {
            ReachedLimit::Sender(_) => self.sender_is_full(counts),
            ReachedLimit::OriginNetwork(_) => self.origin_network_is_full(counts),
            ReachedLimit::OriginSite(_) => self.origin_site_is_full(counts),
            ReachedLimit::Recipient(_) => self.recipient_is_full(counts),
            ReachedLimit::Inbox(..) => self.inbox_is_full(counts),
            ReachedLimit::OriginInInbox(..) => !self.origin_has_room_in_inbox(counts),
        }
    }

    fn sender_is_full(&self, counts: &PendingCounts) -> bool {
        counts.sender >= u64::from(self.per_sender)
    }

    fn origin_network_is_full(&self, counts: &PendingCounts) -> bool {
        counts.origin_network >= u64::from(self.per_origin_network)
    }

    fn origin_site_is_full(&self, counts: &PendingCounts) -> bool {
        counts.origin_site >= u64::from(self.per_origin_site)
    }

    fn recipient_is_full(&self, counts: &PendingCounts) -> bool {
        counts.recipient >= u64::from(self.per_recipient)
    }

    fn inbox_is_full(&self, counts: &PendingCounts) -> bool {
        counts.inbox >= u64::from(self.per_inbox)
    }

    /// Whether the origin site can add one more ping to the inbox. Alone in an
    /// inbox, an origin can hold `per_origin_in_inbox` pings. Its allowance
    /// shrinks with the square of the share of the inbox that other origins
    /// leave free: once they hold a quarter, it can only grow to 9/16 as many;
    /// once they hold half, to a quarter.
    ///
    /// So an attacker's first addresses fill an inbox quickly, but each next
    /// one adds much less, while an origin that holds nothing in the inbox
    /// gets in as long as one place is free. With the defaults, filling an
    /// inbox takes about 240 addresses, not the 20 a fixed allowance of 50
    /// would.
    ///
    /// At or above the inbox's own limit, the allowance never applies.
    fn origin_has_room_in_inbox(&self, counts: &PendingCounts) -> bool {
        let inbox_size = u128::from(self.per_inbox);
        let allowance_alone = u128::from(self.per_origin_in_inbox);
        if allowance_alone >= inbox_size {
            return true;
        }
        let origin_pings = u128::from(counts.origin_site_in_inbox);
        // Never more than alone. Also keeps the products below from
        // overflowing, because both sides are then below the allowance times
        // the inbox size squared.
        if origin_pings >= allowance_alone {
            return false;
        }
        let other_origins_pings = u128::from(counts.inbox).saturating_sub(origin_pings);
        let places_left_by_others = inbox_size.saturating_sub(other_origins_pings);
        // origin_pings < allowance_alone * (places_left_by_others / inbox_size)²,
        // multiplied out so nothing is rounded.
        origin_pings * inbox_size.pow(2) < allowance_alone * places_left_by_others.pow(2)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMITS: PendingPingLimits = PendingPingLimits {
        per_sender: 100,
        per_origin_network: 2_000,
        per_origin_site: 32_000,
        per_recipient: 5_000,
        per_inbox: 1_000,
        per_origin_in_inbox: 50,
    };

    const NONE_PENDING: PendingCounts = PendingCounts {
        sender: 0,
        origin_network: 0,
        origin_site: 0,
        recipient: 0,
        inbox: 0,
        origin_site_in_inbox: 0,
    };

    #[test]
    fn a_ping_fits_below_every_limit() {
        let counts = PendingCounts {
            sender: 99,
            origin_network: 1_999,
            origin_site: 31_999,
            recipient: 4_999,
            inbox: 999,
            origin_site_in_inbox: 0,
        };

        assert_eq!(LIMITS.check_room_for_one_more(&counts), Ok(()));
    }

    #[test]
    fn an_origin_alone_in_an_inbox_gets_its_whole_allowance() {
        let below = PendingCounts {
            origin_site_in_inbox: 49,
            inbox: 49,
            ..NONE_PENDING
        };
        let at = PendingCounts {
            origin_site_in_inbox: 50,
            inbox: 50,
            ..NONE_PENDING
        };

        assert_eq!(LIMITS.check_room_for_one_more(&below), Ok(()));
        assert_eq!(
            LIMITS.check_room_for_one_more(&at),
            Err(CapacityExceeded::OriginInInbox)
        );
    }

    #[test]
    fn an_origins_allowance_shrinks_with_the_square_of_the_space_others_leave() {
        // (other origins' pings, the origin's pings that still fit, the first
        // that doesn't). With 250 of 1,000 places taken by others, the
        // allowance is 50 * (3/4)² = 28.1; with 500, 50 * (1/2)² = 12.5.
        let cases = [(250, 28, 29), (500, 12, 13)];

        for (other_origins_pings, fits, too_many) in cases {
            let counts_with = |origin_pings: u64| PendingCounts {
                origin_site_in_inbox: origin_pings,
                inbox: other_origins_pings + origin_pings,
                ..NONE_PENDING
            };

            assert_eq!(
                LIMITS.check_room_for_one_more(&counts_with(fits)),
                Ok(()),
                "{fits} pings with {other_origins_pings} of others"
            );
            assert_eq!(
                LIMITS.check_room_for_one_more(&counts_with(too_many)),
                Err(CapacityExceeded::OriginInInbox),
                "{too_many} pings with {other_origins_pings} of others"
            );
        }
    }

    #[test]
    fn an_origin_without_pings_in_the_inbox_gets_the_last_free_place() {
        let last_place = PendingCounts {
            origin_site_in_inbox: 0,
            inbox: 999,
            ..NONE_PENDING
        };
        let second_ping_for_the_last_place = PendingCounts {
            origin_site_in_inbox: 1,
            inbox: 999,
            ..NONE_PENDING
        };

        assert_eq!(LIMITS.check_room_for_one_more(&last_place), Ok(()));
        assert_eq!(
            LIMITS.check_room_for_one_more(&second_ping_for_the_last_place),
            Err(CapacityExceeded::OriginInInbox)
        );
    }

    #[test]
    fn a_full_inbox_is_reported_before_the_origins_share_of_it() {
        let full_inbox = PendingCounts {
            origin_site_in_inbox: 50,
            inbox: 1_000,
            ..NONE_PENDING
        };

        assert_eq!(
            LIMITS.check_room_for_one_more(&full_inbox),
            Err(CapacityExceeded::Inbox)
        );
    }

    #[test]
    fn an_allowance_as_large_as_the_inbox_never_applies() {
        let limits = PendingPingLimits {
            per_origin_in_inbox: 1_000,
            ..LIMITS
        };
        let one_origin_holds_almost_everything = PendingCounts {
            origin_site_in_inbox: 998,
            inbox: 999,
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
                    recipient: 5_000,
                    ..NONE_PENDING
                },
                CapacityExceeded::Recipient,
            ),
            (
                PendingCounts {
                    inbox: 1_000,
                    ..NONE_PENDING
                },
                CapacityExceeded::Inbox,
            ),
            (
                PendingCounts {
                    origin_site_in_inbox: 50,
                    inbox: 50,
                    ..NONE_PENDING
                },
                CapacityExceeded::OriginInInbox,
            ),
        ];

        for (counts, expected) in cases {
            assert_eq!(LIMITS.check_room_for_one_more(&counts), Err(expected));
        }
    }

    #[test]
    fn the_limit_closest_to_the_sender_is_reported_first() {
        let everything_full = PendingCounts {
            sender: 100,
            origin_network: 2_000,
            origin_site: 32_000,
            recipient: 5_000,
            inbox: 1_000,
            origin_site_in_inbox: 50,
        };

        assert_eq!(
            LIMITS.check_room_for_one_more(&everything_full),
            Err(CapacityExceeded::Sender)
        );
        assert_eq!(
            LIMITS.check_room_for_one_more(&PendingCounts {
                sender: 0,
                ..everything_full
            }),
            Err(CapacityExceeded::OriginNetwork)
        );
        assert_eq!(
            LIMITS.check_room_for_one_more(&PendingCounts {
                sender: 0,
                origin_network: 0,
                origin_site: 0,
                ..everything_full
            }),
            Err(CapacityExceeded::Recipient)
        );
    }
}
