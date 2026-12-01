//! HTTP conventions shared by the inbox routes: the JSON error envelope,
//! extractors that reject with it, and timestamp formatting.

mod error;
mod extract;

pub(crate) use error::ApiError;
pub(crate) use extract::{ApiJson, ApiQuery, ClientIp};

use time::{format_description::well_known::Rfc3339, OffsetDateTime};

/// Formats a timestamp for API responses: RFC 3339 in UTC with whole seconds,
/// for example `2026-10-07T12:00:00Z`. Sub-second precision is truncated, so a
/// reported expiry is never later than the real one.
pub(crate) fn format_timestamp(timestamp: OffsetDateTime) -> String {
    timestamp
        .to_offset(time::UtcOffset::UTC)
        .replace_nanosecond(0)
        .expect("zero nanoseconds are always valid")
        .format(&Rfc3339)
        .expect("a UTC timestamp within PostgreSQL's range formats as RFC 3339")
}

#[cfg(test)]
mod tests {
    use time::macros::datetime;

    use super::*;

    #[test]
    fn timestamps_are_utc_with_whole_seconds() {
        let timestamp = datetime!(2026-10-07 14:00:00.999 +2);

        assert_eq!(format_timestamp(timestamp), "2026-10-07T12:00:00Z");
    }
}
