//! The `[inbox]` section: whether the inbox runs, and the policy values an
//! operator can tune. Protocol and security limits are constants in the inbox
//! module, because changing them changes the contract with clients.

use serde::{Deserialize, Serialize};

use crate::client_server::inbox::pings::limits::{
    SENDS_PER_IDENTITY_PER_MINUTE, SEND_BURST_PER_IDENTITY,
};

/// Shortest TTL an operator can configure, as default or maximum.
const MIN_TTL_SECONDS: u32 = 60 * 60;
/// Longest TTL an operator can configure, as default or maximum.
const MAX_TTL_SECONDS: u32 = 365 * 24 * 60 * 60;

/// Inbox configuration. Defaults live in `config.default.toml`.
///
/// Every value is checked against the others when the config is parsed; see
/// [`InboxToml::validate`].
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct InboxToml {
    /// Serve the inbox routes and run its background tasks.
    pub enabled: bool,
    /// Sender sign-ins one client network can make per day.
    pub sign_ins_per_ip_per_day: u32,
    /// Sender sign-ins one client network can make at once.
    pub sign_in_burst_per_ip: u32,
    /// Expiry of a ping whose sender doesn't set `ttl_seconds`.
    pub default_ttl_seconds: u32,
    /// Longest expiry a sender can request; longer requests are capped.
    pub max_ttl_seconds: u32,
    /// Pings one recipient's inbox can hold.
    pub max_pending_per_recipient: u32,
    /// Pings one sender can have pending, to all recipients together.
    pub max_pending_per_sender: u32,
    /// Pings sent from one client network that can be pending together.
    pub max_pending_per_origin_ip: u32,
    /// Pings from one client site an otherwise empty inbox can hold.
    pub max_pending_per_origin_ip_per_recipient: u32,
    /// Pings one sender can have pending to one recipient.
    pub max_pending_per_pair: u32,
    /// Pings on the whole homeserver, checked approximately.
    pub max_pending_total: u64,
    /// Sends from one client network per minute.
    pub sends_per_origin_ip_per_minute: u32,
    /// Sends from one client network at once.
    pub send_burst_per_origin_ip: u32,
}

impl Default for InboxToml {
    fn default() -> Self {
        crate::ConfigToml::default().inbox
    }
}

/// An `[inbox]` value outside its range, or inconsistent with another value.
#[derive(Debug, thiserror::Error)]
#[error("invalid [inbox] configuration: {0}")]
pub struct InvalidInboxToml(String);

/// Fails with `message` unless `condition` holds.
fn require(condition: bool, message: impl Into<String>) -> Result<(), InvalidInboxToml> {
    if condition {
        Ok(())
    } else {
        Err(InvalidInboxToml(message.into()))
    }
}

impl InboxToml {
    /// Checks every value against its range and the values it depends on, so
    /// a limit that could never be reached, or one that blocks a legitimate
    /// sender, fails at startup instead of in production.
    ///
    /// # Errors
    /// Returns [`InvalidInboxToml`] naming the first violated rule.
    pub fn validate(&self) -> Result<(), InvalidInboxToml> {
        require(
            self.sign_ins_per_ip_per_day >= 1,
            "sign_ins_per_ip_per_day must be at least 1",
        )?;
        require(
            self.sign_in_burst_per_ip >= 1,
            "sign_in_burst_per_ip must be at least 1",
        )?;
        // A larger burst would hand out more than a day's sign-ins at once.
        require(
            self.sign_in_burst_per_ip <= self.sign_ins_per_ip_per_day,
            "sign_in_burst_per_ip must not exceed sign_ins_per_ip_per_day",
        )?;

        let ttl_range = MIN_TTL_SECONDS..=MAX_TTL_SECONDS;
        require(
            ttl_range.contains(&self.default_ttl_seconds),
            format!(
                "default_ttl_seconds must be between {MIN_TTL_SECONDS} (1 hour) and \
                 {MAX_TTL_SECONDS} (365 days)"
            ),
        )?;
        require(
            ttl_range.contains(&self.max_ttl_seconds),
            format!(
                "max_ttl_seconds must be between {MIN_TTL_SECONDS} (1 hour) and \
                 {MAX_TTL_SECONDS} (365 days)"
            ),
        )?;
        require(
            self.default_ttl_seconds <= self.max_ttl_seconds,
            "default_ttl_seconds must not exceed max_ttl_seconds",
        )?;

        require(
            self.max_pending_per_pair >= 1,
            "max_pending_per_pair must be at least 1",
        )?;
        // A pair limit above the recipient or sender limit could never be reached.
        require(
            self.max_pending_per_pair <= self.max_pending_per_recipient,
            "max_pending_per_pair must not exceed max_pending_per_recipient",
        )?;
        require(
            self.max_pending_per_pair <= self.max_pending_per_sender,
            "max_pending_per_pair must not exceed max_pending_per_sender",
        )?;
        require(
            u64::from(self.max_pending_per_recipient) <= self.max_pending_total,
            "max_pending_per_recipient must not exceed max_pending_total",
        )?;
        // One identity alone could never reach a sender limit above the origin limit.
        require(
            self.max_pending_per_sender <= self.max_pending_per_origin_ip,
            "max_pending_per_sender must not exceed max_pending_per_origin_ip",
        )?;
        require(
            u64::from(self.max_pending_per_origin_ip) <= self.max_pending_total,
            "max_pending_per_origin_ip must not exceed max_pending_total",
        )?;
        // A lower value would keep one identity alone from using its slots in an inbox.
        require(
            self.max_pending_per_origin_ip_per_recipient >= self.max_pending_per_pair,
            "max_pending_per_origin_ip_per_recipient must be at least max_pending_per_pair",
        )?;

        // Lower values would hold one identity below its own fixed limit.
        require(
            self.sends_per_origin_ip_per_minute >= SENDS_PER_IDENTITY_PER_MINUTE,
            format!(
                "sends_per_origin_ip_per_minute must be at least \
                 {SENDS_PER_IDENTITY_PER_MINUTE}, the rate of one identity"
            ),
        )?;
        require(
            self.send_burst_per_origin_ip >= SEND_BURST_PER_IDENTITY,
            format!(
                "send_burst_per_origin_ip must be at least {SEND_BURST_PER_IDENTITY}, \
                 the burst of one identity"
            ),
        )?;
        // A larger burst would hand out more than a minute's sends at once.
        require(
            self.send_burst_per_origin_ip <= self.sends_per_origin_ip_per_minute,
            "send_burst_per_origin_ip must not exceed sends_per_origin_ip_per_minute",
        )
    }
}

/// Deserializes `[inbox]` and validates it, so an invalid section fails at
/// config parse time like every other invalid setting.
pub(super) fn deserialize_inbox<'de, D>(deserializer: D) -> Result<InboxToml, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let inbox = InboxToml::deserialize(deserializer)?;
    inbox.validate().map_err(serde::de::Error::custom)?;
    Ok(inbox)
}

#[cfg(test)]
mod tests {
    use crate::ConfigToml;

    fn parse(inbox_overrides: &str) -> Result<ConfigToml, String> {
        ConfigToml::from_str_with_defaults(&format!("[inbox]\n{inbox_overrides}"))
            .map_err(|error| error.to_string())
    }

    #[test]
    fn the_defaults_are_valid() {
        ConfigToml::default().inbox.validate().unwrap();
    }

    #[test]
    fn a_ttl_outside_one_hour_to_a_year_is_rejected() {
        for overrides in [
            "default_ttl_seconds = 3599",
            "max_ttl_seconds = 31536001",
            "default_ttl_seconds = 7200\nmax_ttl_seconds = 3600",
        ] {
            assert!(parse(overrides).is_err(), "{overrides}");
        }
    }

    #[test]
    fn limits_that_could_never_be_reached_are_rejected() {
        let error = parse("max_pending_per_pair = 2000").unwrap_err();

        assert!(
            error.contains("max_pending_per_pair must not exceed max_pending_per_recipient"),
            "{error}"
        );
    }

    #[test]
    fn a_send_rate_per_ip_below_one_identitys_rate_is_rejected() {
        let error = parse("sends_per_origin_ip_per_minute = 29").unwrap_err();

        assert!(error.contains("sends_per_origin_ip_per_minute"), "{error}");
    }

    #[test]
    fn unknown_keys_are_rejected() {
        assert!(parse("audience = \"x\"").is_err());
    }
}
