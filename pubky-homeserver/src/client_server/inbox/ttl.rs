//! How long a ping stays pending.

use crate::InboxToml;

/// The configured expiry policy: a default for senders that don't request a
/// TTL, and a maximum that caps the ones that do.
#[derive(Clone, Copy, Debug)]
pub(crate) struct TtlPolicy {
    default_seconds: u32,
    max_seconds: u32,
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[error("the TTL must be at least one second")]
pub(crate) struct InvalidTtl;

impl TtlPolicy {
    pub(crate) fn new(config: &InboxToml) -> Self {
        Self {
            default_seconds: config.default_ttl_seconds,
            max_seconds: config.max_ttl_seconds,
        }
    }

    /// The TTL to apply to a ping: the default if the sender requested none,
    /// otherwise the requested TTL capped at the maximum.
    ///
    /// Capping instead of rejecting keeps clients working when an operator
    /// lowers the maximum. The response's `expires_at` shows the result.
    pub(crate) fn resolve(&self, requested_seconds: Option<i64>) -> Result<u32, InvalidTtl> {
        let Some(requested_seconds) = requested_seconds else {
            return Ok(self.default_seconds);
        };
        if requested_seconds < 1 {
            return Err(InvalidTtl);
        }
        let capped_seconds = requested_seconds.min(i64::from(self.max_seconds));
        Ok(u32::try_from(capped_seconds).expect("capped at a u32 maximum"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY_SECONDS: u32 = 24 * 60 * 60;

    fn policy() -> TtlPolicy {
        TtlPolicy::new(&InboxToml {
            default_ttl_seconds: 7 * DAY_SECONDS,
            max_ttl_seconds: 30 * DAY_SECONDS,
            ..InboxToml::default()
        })
    }

    #[test]
    fn omitted_ttl_uses_the_default() {
        assert_eq!(policy().resolve(None), Ok(7 * DAY_SECONDS));
    }

    #[test]
    fn requested_ttl_is_honored_up_to_the_maximum() {
        assert_eq!(policy().resolve(Some(60)), Ok(60));
        assert_eq!(
            policy().resolve(Some(i64::from(30 * DAY_SECONDS))),
            Ok(30 * DAY_SECONDS)
        );
    }

    #[test]
    fn requested_ttl_above_the_maximum_is_capped() {
        assert_eq!(
            policy().resolve(Some(i64::from(90 * DAY_SECONDS))),
            Ok(30 * DAY_SECONDS)
        );
        assert_eq!(policy().resolve(Some(i64::MAX)), Ok(30 * DAY_SECONDS));
    }

    #[test]
    fn zero_or_negative_ttl_is_invalid() {
        assert_eq!(policy().resolve(Some(0)), Err(InvalidTtl));
        assert_eq!(policy().resolve(Some(-1)), Err(InvalidTtl));
    }
}
