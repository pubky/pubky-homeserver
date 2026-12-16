//! The inbox's metrics, registered with the homeserver's Prometheus registry.
//!
//! No label value comes from a client: labels are fixed strings, so metrics
//! can't reveal identities, paths, or addresses, and clients can't create
//! unbounded series.

use opentelemetry::{
    metrics::{Counter, Histogram, UpDownCounter},
    KeyValue,
};

use super::{pending_ping_total::PendingPingTotal, types::SendOutcome};
use crate::observability::Metrics;

/// Bucket bounds of how long a full inbox's pings piled up: a minute, 10
/// minutes, an hour, 6 hours, a day, 3 days, a week, 30 days.
const FULL_INBOX_OLDEST_PING_AGE_BUCKETS: [f64; 8] = [
    60.0,
    600.0,
    3_600.0,
    21_600.0,
    86_400.0,
    259_200.0,
    604_800.0,
    2_592_000.0,
];

/// Bucket bounds of counts in a full inbox: 1, 2, 4, up to 1,024.
const FULL_INBOX_COUNT_BUCKETS: [f64; 11] = [
    1.0, 2.0, 4.0, 8.0, 16.0, 32.0, 64.0, 128.0, 256.0, 512.0, 1_024.0,
];

impl SendOutcome {
    const fn label(self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::Replaced => "replaced",
        }
    }
}

/// A failure of the listener connection that wakes waiting fetches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ListenerError {
    /// The connection dropped. The listener reconnects at once.
    ConnectionLost,
    /// Reconnecting failed. The listener retries after a delay.
    ReconnectFailed,
}

impl ListenerError {
    const fn label(self) -> &'static str {
        match self {
            Self::ConnectionLost => "connection_lost",
            Self::ReconnectFailed => "reconnect_failed",
        }
    }
}

/// The inbox's instruments. Cloning is cheap; clones record into the same
/// series.
#[derive(Clone)]
pub(crate) struct InboxMetrics {
    pings_sent: Counter<u64>,
    ping_acknowledgments: Counter<u64>,
    pings_expired: Counter<u64>,
    full_inbox_origins: Histogram<f64>,
    full_inbox_largest_origin_pings: Histogram<f64>,
    full_inbox_oldest_ping_age: Histogram<f64>,
    long_polls_waiting: UpDownCounter<i64>,
    cleanup_failures: Counter<u64>,
    ping_listener_errors: Counter<u64>,
}

impl InboxMetrics {
    /// Registers the inbox's instruments with the homeserver's metrics.
    ///
    /// The failure counters are exported as 0 from the start. A counter that
    /// first appears with its first failure shows no increase to an alert
    /// that watches for one.
    pub(crate) fn new(metrics: &Metrics) -> Self {
        let meter = metrics.meter();
        let inbox_metrics = Self {
            pings_sent: meter
                .u64_counter("inbox_pings_sent")
                .with_description("Accepted sends, by whether they created a ping or replaced one")
                .build(),
            ping_acknowledgments: meter
                .u64_counter("inbox_ping_acknowledgments")
                .with_description(
                    "Acknowledgment entries, by whether they removed a ping or were ignored \
                     as unknown, outdated, repeated, or outside the grant's write scope",
                )
                .build(),
            pings_expired: meter
                .u64_counter("inbox_pings_expired")
                .with_description("Expired pings that cleanup deleted")
                .build(),
            full_inbox_origins: meter
                .f64_histogram("inbox_full_inbox_origins")
                .with_description(
                    "Origin sites holding pings in an inbox that rejected a new ping as full",
                )
                .with_boundaries(FULL_INBOX_COUNT_BUCKETS.to_vec())
                .build(),
            full_inbox_largest_origin_pings: meter
                .f64_histogram("inbox_full_inbox_largest_origin_pings")
                .with_description(
                    "Pings of the origin site holding the most in an inbox that rejected a \
                     new ping as full",
                )
                .with_boundaries(FULL_INBOX_COUNT_BUCKETS.to_vec())
                .build(),
            full_inbox_oldest_ping_age: meter
                .f64_histogram("inbox_full_inbox_oldest_ping_age")
                .with_description(
                    "Age of the oldest ping in an inbox that rejected a new ping as full: \
                     how long its pings have piled up",
                )
                .with_unit("s")
                .with_boundaries(FULL_INBOX_OLDEST_PING_AGE_BUCKETS.to_vec())
                .build(),
            long_polls_waiting: meter
                .i64_up_down_counter("inbox_long_polls_waiting")
                .with_description("Fetches waiting for a ping")
                .build(),
            cleanup_failures: meter
                .u64_counter("inbox_cleanup_failures")
                .with_description("Failed runs of the cleanup of expired pings")
                .build(),
            ping_listener_errors: meter
                .u64_counter("inbox_ping_listener_errors")
                .with_description("Failures of the connection that wakes waiting fetches")
                .build(),
        };
        inbox_metrics.cleanup_failures.add(0, &[]);
        for error in [
            ListenerError::ConnectionLost,
            ListenerError::ReconnectFailed,
        ] {
            inbox_metrics
                .ping_listener_errors
                .add(0, &[KeyValue::new("error", error.label())]);
        }
        inbox_metrics
    }

    /// Reports the estimate of the pending pings and its limit at every
    /// scrape, for as long as the homeserver's metrics exist. Reading them is
    /// free: the count in the background keeps the estimate current, so
    /// scraping never queries the database.
    pub(crate) fn observe_pending_pings(metrics: &Metrics, total: PendingPingTotal) {
        let meter = metrics.meter();
        let limit = total.limit();
        // The meter keeps the callbacks; the returned instruments are only
        // markers.
        let _ = meter
            .u64_observable_gauge("inbox_pending_pings")
            .with_description("Unexpired pending pings, as estimated for the homeserver-wide limit")
            .with_callback(move |observer| observer.observe(total.estimate(), &[]))
            .build();
        let _ = meter
            .u64_observable_gauge("inbox_pending_pings_limit")
            .with_description("The homeserver-wide limit on pending pings")
            .with_callback(move |observer| observer.observe(limit, &[]))
            .build();
    }

    pub(crate) fn record_ping_sent(&self, outcome: SendOutcome) {
        self.pings_sent
            .add(1, &[KeyValue::new("outcome", outcome.label())]);
    }

    /// Records one acknowledgment request: `removed` of its `entries` removed
    /// a ping, the others were ignored.
    pub(crate) fn record_acknowledgment(&self, entries: u64, removed: u64) {
        self.ping_acknowledgments
            .add(removed, &[KeyValue::new("result", "removed")]);
        self.ping_acknowledgments.add(
            entries.saturating_sub(removed),
            &[KeyValue::new("result", "ignored")],
        );
    }

    pub(crate) fn record_expired_pings_deleted(&self, count: u64) {
        self.pings_expired.add(count, &[]);
    }

    /// Records how the pings of an inbox that rejected a new ping as full
    /// spread across origin sites, and how long they've piled up.
    pub(crate) fn record_full_inbox(
        &self,
        origins: i64,
        largest_origin_pings: i64,
        oldest_ping_age_seconds: f64,
    ) {
        // Counts fit an f64 exactly far beyond any inbox limit.
        self.full_inbox_origins.record(origins as f64, &[]);
        self.full_inbox_largest_origin_pings
            .record(largest_origin_pings as f64, &[]);
        self.full_inbox_oldest_ping_age
            .record(oldest_ping_age_seconds, &[]);
    }

    pub(crate) fn record_long_poll_started(&self) {
        self.long_polls_waiting.add(1, &[]);
    }

    pub(crate) fn record_long_poll_stopped(&self) {
        self.long_polls_waiting.add(-1, &[]);
    }

    pub(crate) fn record_cleanup_failure(&self) {
        self.cleanup_failures.add(1, &[]);
    }

    pub(crate) fn record_ping_listener_error(&self, error: ListenerError) {
        self.ping_listener_errors
            .add(1, &[KeyValue::new("error", error.label())]);
    }
}

/// The homeserver's metrics with the inbox's instruments registered, for
/// tests that check what was recorded.
#[cfg(test)]
pub(crate) struct TestMetrics {
    homeserver: Metrics,
    pub inbox: InboxMetrics,
}

#[cfg(test)]
impl TestMetrics {
    pub(crate) fn new() -> Self {
        let homeserver = Metrics::default();
        let inbox = InboxMetrics::new(&homeserver);
        Self { homeserver, inbox }
    }

    /// The value of the series whose rendered name and labels start with
    /// `series`, for example `inbox_pings_expired_total`, or 0 if it wasn't
    /// recorded yet.
    pub(crate) fn sample(&self, series: &str) -> f64 {
        self.exported_sample(series).unwrap_or(0.0)
    }

    /// Like [`Self::sample`], but `None` if the series isn't exported.
    pub(crate) fn exported_sample(&self, series: &str) -> Option<f64> {
        let text = self.homeserver.render().expect("metrics render");
        text.lines()
            .filter(|line| !line.starts_with('#'))
            .find(|line| {
                line.strip_prefix(series)
                    .is_some_and(|rest| rest.starts_with(['{', ' ', ',']))
            })
            .and_then(|line| line.rsplit(' ').next())
            .map(|value| value.parse().expect("a metric value is a number"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_failure_counters_are_exported_before_the_first_failure() {
        let metrics = TestMetrics::new();

        for series in [
            "inbox_cleanup_failures_total",
            r#"inbox_ping_listener_errors_total{error="connection_lost""#,
            r#"inbox_ping_listener_errors_total{error="reconnect_failed""#,
        ] {
            assert_eq!(metrics.exported_sample(series), Some(0.0), "{series}");
        }
    }
}
