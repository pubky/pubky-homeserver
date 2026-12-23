//! Configuration file for the homeserver.
//!
//! All default values live exclusively in `config.default.toml`.
//! This module embeds that file at compile-time, parses it once,
//! and lets callers optionally layer their own TOML on top.

use super::inbox_toml::{deserialize_inbox, InboxToml};
#[cfg(any(test, feature = "testing"))]
use super::storage_config::StorageConfigToml;
use super::storage_config::StorageToml;
use crate::shared::quota::{DefaultQuotasToml, PathLimit};
use crate::shared::{Domain, DomainPort, SignupMode};

use crate::{
    data_directory::log_level::{LogLevel, TargetLevel},
    persistence::sql::ConnectionString,
    shared::toml_merge,
};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::{
    fmt::Debug,
    fs,
    net::{IpAddr, SocketAddr},
    num::NonZeroU64,
    path::Path,
    str::FromStr,
};
use tcp_client_addr::{ConfigError, IdentityMode, ProxyProtocol};
use url::Url;

/// Embedded copy of the default configuration (single source of truth for defaults)
pub const DEFAULT_CONFIG: &str = include_str!("config.default.toml");

/// Example configuration file
pub const SAMPLE_CONFIG: &str = include_str!("../../config.sample.toml");

/// Error that can occur when reading a configuration file.
#[derive(Debug, thiserror::Error)]
pub enum ConfigReadError {
    /// The file did not exist or could not be read.
    #[error("config file not found: {0}")]
    ConfigFileNotFound(#[from] std::io::Error),
    /// The TOML was syntactically invalid.
    #[error("config file is not valid TOML: {0}")]
    ConfigFileNotValid(#[from] toml::de::Error),
    /// Failed to merge defaults with overrides.
    #[error("failed to merge embedded and user TOML: {0}")]
    ConfigMergeError(String),
}

/// Config structs

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct PkdnsToml {
    /// Advertise the direct Pubky TLS endpoint independently of its listener.
    #[serde(default = "PkdnsToml::default_publish_pubky_tls")]
    pub publish_pubky_tls: bool,
    pub public_ip: IpAddr,
    pub public_pubky_tls_port: Option<u16>,
    pub public_icann_http_port: Option<u16>,
    /// Host for HTTPS clients. Its last label must not be a PKARR public key.
    pub icann_domain: Option<Domain>,
    pub user_keys_republisher_interval: u64,
    pub dht_bootstrap_nodes: Option<Vec<DomainPort>>,
    pub dht_relay_nodes: Option<Vec<Url>>,
    /// Timeout for individual DHT peer requests; omitted uses Pkarr's default.
    pub dht_request_timeout_ms: Option<NonZeroU64>,
    /// Timeout for relay HTTP requests; omitted uses Pkarr's default.
    pub relay_request_timeout_ms: Option<NonZeroU64>,
}

impl PkdnsToml {
    // Older, complete configs can also be deserialized without the TOML overlay.
    fn default_publish_pubky_tls() -> bool {
        Self::default().publish_pubky_tls
    }

    pub(crate) fn advertised_pubky_tls_port(&self, listener_port: u16) -> Option<u16> {
        if !self.publish_pubky_tls {
            return None;
        }
        Some(self.public_pubky_tls_port.unwrap_or(listener_port))
    }

    /// A domain-only route terminates HTTPS upstream of the local HTTP listener.
    pub(crate) fn icann_port(&self, local_http_port: u16) -> u16 {
        let default_port = if self.publish_pubky_tls {
            local_http_port
        } else {
            443
        };
        self.public_icann_http_port.unwrap_or(default_port)
    }

    pub(crate) fn validate(&self) -> anyhow::Result<()> {
        if !self.publish_pubky_tls {
            anyhow::ensure!(
                self.public_icann_http_port != Some(0),
                "pkdns.public_icann_http_port must be nonzero when pkdns.publish_pubky_tls = false"
            );
            anyhow::ensure!(
                self.icann_domain.as_ref().is_some_and(is_public_hostname),
                "pkdns.publish_pubky_tls = false requires a public hostname in \
                 pkdns.icann_domain (for example hs.example.com). The default localhost \
                 is only for local use."
            );
        }

        let Some(Domain(host)) = &self.icann_domain else {
            return Ok(());
        };

        // PKARR treats a public key in the last label as another lookup.
        if pkarr::PublicKey::try_from(host.to_ascii_lowercase()).is_ok() {
            anyhow::bail!(
                "pkdns.icann_domain cannot be a PKARR public key or a subdomain of one. \
                 Use your HTTPS hostname."
            );
        }
        Ok(())
    }
}

fn is_public_hostname(Domain(name): &Domain) -> bool {
    // Match the SDK's case normalization and recognition of IPs such as 127.1.
    let Ok(url::Host::Domain(host)) = url::Host::parse(name) else {
        return false;
    };
    Domain::is_valid_domain(name).is_ok() && host.contains('.') && !host.ends_with(".localhost")
}

fn deserialize_pkdns<'de, D>(deserializer: D) -> Result<PkdnsToml, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let pkdns = PkdnsToml::deserialize(deserializer)?;
    pkdns.validate().map_err(serde::de::Error::custom)?;
    Ok(pkdns)
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct DriveToml {
    pub pubky_listen_socket: SocketAddr,
    pub icann_listen_socket: SocketAddr,
    /// How the ICANN HTTP listener determines the client address.
    pub icann_client_identity: ClientIdentityToml,
    /// How the Pubky TLS listener determines the client address.
    pub pubky_client_identity: ClientIdentityToml,
    /// Serve every user's public folder as a read-only WebDAV share under `/dav`.
    pub webdav: bool,
    /// Per-path request-count rate limits, validated during deserialization.
    #[serde(deserialize_with = "deserialize_path_limits")]
    pub rate_limits: Vec<PathLimit>,
    /// Serve users' static websites from `/pub/website/` by `Host`.
    pub websites: bool,
    /// Answer CORS preflights and add CORS headers to responses. Disable it
    /// when a reverse proxy handles CORS, so browsers don't receive the
    /// headers twice.
    pub cors_headers: bool,
    /// Limits of the batch read, `QUERY /storage`.
    pub batch_read: BatchReadToml,
}

/// Limits of one batch read. An item over a limit is reported, not served.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct BatchReadToml {
    /// How many files one request looks up.
    #[serde(deserialize_with = "deserialize_batch_read_max_items")]
    pub max_items: usize,
    /// The largest file a batch returns, in bytes.
    pub max_item_bytes: u64,
}

/// The entries of a batch are looked up in one query that binds two
/// parameters per file, and Postgres takes at most 65535.
const MAX_BATCH_READ_ITEMS: usize = 65_535 / 2;

fn deserialize_batch_read_max_items<'de, D>(deserializer: D) -> Result<usize, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let max_items = usize::deserialize(deserializer)?;
    if !(1..=MAX_BATCH_READ_ITEMS).contains(&max_items) {
        return Err(serde::de::Error::custom(format!(
            "batch_read max_items must be between 1 and {MAX_BATCH_READ_ITEMS}"
        )));
    }
    Ok(max_items)
}

fn deserialize_path_limits<'de, D>(deserializer: D) -> Result<Vec<PathLimit>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let limits = Vec::<PathLimit>::deserialize(deserializer)?;
    for limit in &limits {
        limit.validate().map_err(serde::de::Error::custom)?;
    }
    Ok(limits)
}

/// The `drive.rate_limits` array of a raw config, if it has one.
fn rate_limits(config: &toml::Value) -> Option<&Vec<toml::Value>> {
    config.get("drive")?.get("rate_limits")?.as_array()
}

/// Merge the operator's `drive.rate_limits` with the built-in ones.
///
/// An operator's rule replaces every built-in rule with the same method and
/// path, and any other rule is added, so that declaring one limit doesn't drop
/// the built-in ones. A built-in rule can be replaced but not removed, so an
/// empty list keeps them all.
fn merge_rate_limits(built_in: Vec<toml::Value>, operator: Vec<toml::Value>) -> Vec<toml::Value> {
    let is_replaced = |built_in: &toml::Value| {
        let route = rate_limit_route(built_in);
        operator.iter().any(|rule| rate_limit_route(rule) == route)
    };
    let mut merged: Vec<_> = built_in
        .into_iter()
        .filter(|rule| !is_replaced(rule))
        .collect();
    merged.extend(operator);
    merged
}

/// The method and path that identify a rate limit when merging. The method is
/// upper-cased because [`HttpMethod`] parses it case-insensitively.
///
/// [`HttpMethod`]: crate::shared::quota::HttpMethod
fn rate_limit_route(limit: &toml::Value) -> Option<(String, &str)> {
    let method = limit.get("method")?.as_str()?.to_uppercase();
    let path = limit.get("path")?.as_str()?;
    Some((method, path))
}

/// Client address source for one TCP listener.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum ClientIdentityToml {
    /// Use the direct TCP peer address.
    // An empty struct variant makes Serde reject fields intended for proxy mode.
    Direct {},
    /// Require a single-IP HTTP header from a trusted immediate peer.
    HttpHeader {
        /// Single-IP header overwritten by the trusted proxy.
        header: String,
        /// Networks permitted to supply a client address.
        #[serde(deserialize_with = "deserialize_trusted_proxies")]
        trusted_proxies: Vec<IpNet>,
    },
    /// Require a PROXY preface from a trusted immediate peer.
    ProxyProtocol {
        /// Networks permitted to supply a client address.
        #[serde(deserialize_with = "deserialize_trusted_proxies")]
        trusted_proxies: Vec<IpNet>,
    },
}

fn deserialize_trusted_proxies<'de, D>(deserializer: D) -> Result<Vec<IpNet>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let trusted_proxies = Vec::<IpNet>::deserialize(deserializer)?;
    if trusted_proxies.is_empty() {
        return Err(serde::de::Error::custom(
            "trusted_proxies must not be empty",
        ));
    }
    Ok(trusted_proxies)
}

impl ClientIdentityToml {
    pub(crate) fn to_identity_mode(&self) -> Result<IdentityMode, ConfigError> {
        match self {
            Self::Direct {} => Ok(IdentityMode::Direct),
            Self::HttpHeader {
                trusted_proxies, ..
            } => {
                if trusted_proxies.is_empty() {
                    return Err(ConfigError::NoTrustedProxies);
                }
                Ok(IdentityMode::Direct)
            }
            Self::ProxyProtocol { trusted_proxies } => {
                let proxy = ProxyProtocol::new(trusted_proxies.iter().copied())?;
                Ok(IdentityMode::ProxyProtocol(proxy))
            }
        }
    }
}

/// Admin server configuration
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct AdminToml {
    /// Enable or disable the admin server
    pub enabled: bool,
    /// Socket address for the admin HTTP server
    pub listen_socket: SocketAddr,
    /// Password for admin authentication
    pub admin_password: String,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Default)]
pub struct GeneralToml {
    pub signup_mode: SignupMode,
    /// Deprecated: use `[storage].default_quota_mb` instead.
    /// Kept for backwards compatibility: `0` means unlimited.
    /// Ignored when `[storage].default_quota_mb` is set.
    #[deprecated(
        since = "0.7.0",
        note = "use `storage.default_quota_mb` instead; this field is only resolved at TOML parse time"
    )]
    #[serde(default)]
    pub user_storage_quota_mb: u64,
    #[serde(default)]
    pub database_url: Option<ConnectionString>,
}

/// A config for Homeserver tracing subscriber configuration
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Default)]
pub struct LoggingToml {
    /// Main log level for global tracing_subscriber
    pub level: LogLevel,
    /// Per-module target log filters for global tracing_subscriber
    pub module_levels: Vec<TargetLevel>,
}

/// Metrics server configuration
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct MetricsToml {
    /// Enable or disable the metrics server
    pub enabled: bool,
    /// Socket address for Prometheus metrics endpoint. Should be isolated from public network.
    pub listen_socket: SocketAddr,
}

/// The overall application configuration, composed of several subsections.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct ConfigToml {
    /// General application settings (signup mode, quotas, backups).
    pub general: GeneralToml,
    /// File‐drive API settings (listen sockets for Pubky TLS and HTTP).
    pub drive: DriveToml,
    /// Storage configuration: backend selection and default storage quota.
    pub storage: StorageToml,
    /// Default bandwidth limits for the rate limiter. Overridable per-user via admin API.
    pub default_quotas: DefaultQuotasToml,
    /// Administrative API configuration.
    pub admin: AdminToml,
    /// Metrics server configuration.
    pub metrics: MetricsToml,
    /// Peer‐to‐peer DHT / PKDNS settings (public endpoints, bootstrap, relays).
    #[serde(deserialize_with = "deserialize_pkdns")]
    pub pkdns: PkdnsToml,
    /// Inbox settings: whether it runs, ping expiry, and its limits.
    /// Validated during deserialization.
    #[serde(default, deserialize_with = "deserialize_inbox")]
    pub inbox: InboxToml,
    /// Logging configuration. If provided, the homeserver instance attempts to init
    /// global tracing:Subscriber. If environment variables are set, they override config settings
    pub logging: Option<LoggingToml>,
}

impl Default for ConfigToml {
    fn default() -> Self {
        ConfigToml::from_str(DEFAULT_CONFIG).expect("Embedded config.default.toml must be valid")
    }
}

impl Default for DriveToml {
    fn default() -> Self {
        ConfigToml::default().drive
    }
}

impl Default for AdminToml {
    fn default() -> Self {
        ConfigToml::default().admin
    }
}

impl Default for PkdnsToml {
    fn default() -> Self {
        ConfigToml::default().pkdns
    }
}

impl ConfigToml {
    /// Read and parse a configuration file, overlaying it on top of the embedded defaults.
    ///
    /// # Arguments
    /// * `path` - The path to the TOML configuration file
    ///
    /// # Returns
    /// * `Result<ConfigToml>` - The parsed configuration or an error if reading/parsing fails
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, ConfigReadError> {
        let raw = fs::read_to_string(path)?;
        Self::from_str_with_defaults(&raw)
    }

    /// Parse a raw TOML string, overlaying it on top of the embedded defaults.
    ///
    /// Arrays in `raw` replace the default array, except `drive.rate_limits`,
    /// which is merged per rule so that the built-in limits stay in place.
    pub fn from_str_with_defaults(raw: &str) -> Result<Self, ConfigReadError> {
        // 1. Parse the embedded defaults
        let default_val: toml::Value =
            toml::from_str(DEFAULT_CONFIG).expect("embedded defaults invalid TOML");
        let default_rate_limits = rate_limits(&default_val).cloned().unwrap_or_default();
        // 2. Parse the user's overrides
        let user_val: toml::Value = toml::from_str(raw)?;
        let operator_rate_limits = rate_limits(&user_val).cloned();
        // 3. Deep‐merge
        let mut merged_val = toml_merge::merge_with_options(default_val, user_val, true)
            .map_err(|e| ConfigReadError::ConfigMergeError(e.to_string()))?;
        if let Some(operator_rate_limits) = operator_rate_limits {
            let merged = merge_rate_limits(default_rate_limits, operator_rate_limits);
            merged_val["drive"]["rate_limits"] = toml::Value::Array(merged);
        }

        // 4. Deserialize into our strongly typed struct (can fail with toml::de::Error)
        let mut config: Self = merged_val.try_into()?;
        config.resolve_legacy_quotas();
        Ok(config)
    }

    /// Render the embedded sample config but comment out every value,
    /// producing a handy template for end-users.
    pub fn sample_string() -> String {
        SAMPLE_CONFIG
            .lines()
            .map(|line| {
                let trimmed = line.trim_start();
                let is_comment = trimmed.starts_with('#');
                if !is_comment && !trimmed.is_empty() {
                    format!("# {}", line)
                } else {
                    line.to_string()
                }
            })
            .collect::<Vec<String>>()
            .join("\n")
    }

    /// Returns a default config tuned for unit tests with full features enabled.
    /// Note: Admin server is enabled, Metrics server is disabled, and there are
    /// no rate limits.
    /// Use this for backward compatibility with external codebases using `EphemeralTestnet::start()`.
    #[cfg(any(test, feature = "testing"))]
    pub fn default_test_config() -> Self {
        let mut config = Self::default();
        config.general.database_url = None; // Ephemeral mode does not read it; see `AppContext::new_ephemeral`.
        config.general.signup_mode = SignupMode::Open;
        // Tests send every request from one address, which the built-in limits would throttle.
        config.drive.rate_limits.clear();
        // Use ephemeral ports (0) so parallel tests don't collide.
        config.drive.icann_listen_socket = SocketAddr::from(([127, 0, 0, 1], 0));
        config.drive.pubky_listen_socket = SocketAddr::from(([127, 0, 0, 1], 0));
        config.admin.enabled = true; // Enabled for backward compat
        config.admin.listen_socket = SocketAddr::from(([127, 0, 0, 1], 0));
        config.pkdns.icann_domain =
            Some(Domain::from_str("localhost").expect("localhost is a valid domain"));
        // Keep tests off the public DHT: custom bootstrap nodes replace the mainnet ones
        // and disable the default relays. Nothing listens on this address; a testnet
        // overwrites it with its own bootstrap nodes.
        config.pkdns.dht_bootstrap_nodes = Some(vec![
            DomainPort::from_str("127.0.0.1:9").expect("127.0.0.1:9 is a valid domain:port")
        ]);
        config.pkdns.dht_relay_nodes = None;
        config.storage.backend = StorageConfigToml::InMemory;
        config.logging = None;
        config
    }

    /// Returns a minimal test config with admin/metrics disabled.
    /// Use for fast internal tests that don't need extra servers.
    #[cfg(any(test, feature = "testing"))]
    pub fn minimal_test_config() -> Self {
        let mut config = Self::default_test_config();
        config.admin.enabled = false;
        config.metrics.enabled = false;
        config
    }

    /// Returns the default test configuration for backward compatibility.
    ///
    /// # Deprecated
    /// Use [`Self::default_test_config()`] for full-featured config (admin enabled),
    /// or [`Self::minimal_test_config()`] for lightweight tests (admin/metrics disabled).
    #[cfg(any(test, feature = "testing"))]
    #[deprecated(
        since = "0.5.0",
        note = "Use default_test_config() or minimal_test_config() directly for explicit behavior"
    )]
    pub fn test() -> Self {
        Self::default_test_config()
    }

    /// Migrate deprecated `[general].user_storage_quota_mb` into
    /// `[storage].default_quota_mb`. Called once at parse time so
    /// downstream code only checks one place.
    fn resolve_legacy_quotas(&mut self) {
        if self.storage.default_quota_mb.is_none() {
            #[allow(deprecated)]
            let legacy = self.general.user_storage_quota_mb;
            self.storage.default_quota_mb = match legacy {
                0 => None,
                n => Some(n),
            };
        }
    }
}

impl FromStr for ConfigToml {
    type Err = toml::de::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let mut config: Self = toml::from_str(s)?;
        config.resolve_legacy_quotas();
        Ok(config)
    }
}

#[cfg(test)]
mod tests {
    use crate::data_directory::log_level::LogLevel;
    #[cfg(feature = "storage-gcs")]
    use crate::data_directory::storage_config::{
        GoogleBucketConfig, GoogleServiceAccountKeyConfig,
    };
    use crate::shared::quota::{LimitKey, LimitKeyType};

    use super::*;
    use pubky_common::crypto::Keypair;
    use std::{
        net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4},
        str::FromStr,
    };

    #[cfg(feature = "storage-gcs")]
    fn google_bucket_config_toml(bucket_name: &str) -> String {
        let mut config = ConfigToml::default();
        config.storage.backend = StorageConfigToml::GoogleBucket(GoogleBucketConfig {
            bucket_name: bucket_name.to_owned(),
            credential: GoogleServiceAccountKeyConfig::Inline(
                r#"{"type":"service_account","auth_provider_x509_cert_url":"https://example.com"}"#
                    .to_owned(),
            ),
        });
        toml::to_string(&config).unwrap()
    }

    #[cfg(feature = "storage-gcs")]
    #[test]
    fn google_bucket_config_rejects_empty_names() {
        let raw = google_bucket_config_toml("");

        let error = ConfigToml::from_str(&raw).unwrap_err();
        assert!(error.to_string().contains("string must not be empty"));

        let error = ConfigToml::from_str_with_defaults(&raw).unwrap_err();
        assert!(error.to_string().contains("string must not be empty"));
    }

    #[cfg(feature = "storage-gcs")]
    #[test]
    fn google_bucket_config_preserves_nonempty_names() {
        // This check only rejects empty strings; it does not trim or enforce GCS naming rules.
        for bucket_name in ["test-bucket", " "] {
            let raw = google_bucket_config_toml(bucket_name);
            let configs = [
                ConfigToml::from_str(&raw).unwrap(),
                ConfigToml::from_str_with_defaults(&raw).unwrap(),
            ];
            for config in configs {
                let StorageConfigToml::GoogleBucket(bucket) = config.storage.backend else {
                    panic!("expected Google bucket storage");
                };
                assert_eq!(bucket.bucket_name, bucket_name);
            }
        }
    }

    #[test]
    fn path_limit_config_rejects_mismatched_whitelist_keys() {
        for key in [LimitKeyType::Ip, LimitKeyType::User] {
            let mut config = ConfigToml::default();
            let limit = &mut config.drive.rate_limits[0];
            limit.key = key;
            limit.whitelist = vec![
                LimitKey::Ip(Ipv4Addr::LOCALHOST.into()),
                LimitKey::User(Keypair::random().public_key()),
            ];
            let raw = toml::to_string(&config).unwrap();

            let error = ConfigToml::from_str(&raw).unwrap_err();
            assert!(error.to_string().contains("Whitelist key type mismatch"));

            let error = ConfigToml::from_str_with_defaults(&raw).unwrap_err();
            assert!(error.to_string().contains("Whitelist key type mismatch"));
        }
    }

    #[test]
    fn path_limit_config_preserves_matching_whitelist_keys() {
        for whitelist_key in [
            LimitKey::Ip(Ipv4Addr::LOCALHOST.into()),
            LimitKey::User(Keypair::random().public_key()),
        ] {
            let mut config = ConfigToml::default();
            let limit = &mut config.drive.rate_limits[0];
            limit.key = whitelist_key.get_type();
            limit.whitelist = vec![whitelist_key];
            let raw = toml::to_string(&config).unwrap();

            assert_eq!(
                ConfigToml::from_str(&raw).unwrap().drive.rate_limits,
                config.drive.rate_limits
            );
            assert_eq!(
                ConfigToml::from_str_with_defaults(&raw)
                    .unwrap()
                    .drive
                    .rate_limits,
                config.drive.rate_limits
            );
        }
    }

    fn config_with_icann_domain(host: &str) -> Result<ConfigToml, ConfigReadError> {
        ConfigToml::from_str_with_defaults(&format!("[pkdns]\nicann_domain = '{host}'"))
    }

    #[test]
    fn icann_domain_rejects_pkarr_keys_and_their_subdomains() {
        let key = Keypair::random().public_key().z32();
        for host in [&key, &key.to_ascii_uppercase(), &format!("hs.{key}")] {
            let error = config_with_icann_domain(host).unwrap_err();
            assert!(error.to_string().contains("pkdns.icann_domain"), "{error}");
        }
    }

    #[test]
    fn icann_domain_accepts_hostnames_and_ipv4_addresses() {
        let key = Keypair::random().public_key().z32();
        for host in [
            "localhost",
            "203.0.113.1",
            "hs.example.com",
            &format!("{key}.example.com"),
        ] {
            let config = config_with_icann_domain(host).unwrap();
            assert_eq!(config.pkdns.icann_domain, Some(Domain(host.to_owned())));
        }
    }

    #[test]
    fn pkarr_request_timeouts_reject_zero() {
        for setting in ["dht_request_timeout_ms", "relay_request_timeout_ms"] {
            let raw = format!("[pkdns]\n{setting} = 0");
            assert!(ConfigToml::from_str_with_defaults(&raw).is_err());
        }
    }

    #[test]
    fn domain_only_rejects_zero_https_port() {
        let error = ConfigToml::from_str_with_defaults(
            r#"[pkdns]
            publish_pubky_tls = false
            icann_domain = "hs.example.com"
            public_icann_http_port = 0"#,
        )
        .unwrap_err();
        assert!(error.to_string().contains("pkdns.public_icann_http_port"));
    }

    #[test]
    fn domain_only_requires_a_hostname_after_merging_defaults() {
        let disabled = "[pkdns]\npublish_pubky_tls = false";
        for domain in [
            "",
            "localhost",
            "LOCALHOST",
            "hs.localhost",
            "127.0.0.1",
            "127.1",
            "0.0.0.0",
            &format!("hs.{}", Keypair::random().public_key().z32()),
        ] {
            let raw = format!("{disabled}\nicann_domain = \"{domain}\"");
            assert!(
                ConfigToml::from_str_with_defaults(&raw).is_err(),
                "{domain}"
            );
        }
        let error = ConfigToml::from_str_with_defaults(disabled)
            .unwrap_err()
            .to_string();
        assert!(error.contains("pkdns.publish_pubky_tls"));
        assert!(error.contains("pkdns.icann_domain"));

        let raw = format!("{disabled}\nicann_domain = \"hs.example.com\"");
        let config = ConfigToml::from_str_with_defaults(&raw).unwrap();
        assert!(!config.pkdns.publish_pubky_tls);
        assert_eq!(
            config.drive.pubky_listen_socket,
            ConfigToml::default().drive.pubky_listen_socket
        );
    }

    #[test]
    fn older_configs_keep_publishing_pubky_tls() {
        let raw = DEFAULT_CONFIG.replace("publish_pubky_tls = true", "");
        assert!(ConfigToml::from_str(&raw).unwrap().pkdns.publish_pubky_tls);
        assert!(
            ConfigToml::from_str_with_defaults(&raw)
                .unwrap()
                .pkdns
                .publish_pubky_tls
        );
    }

    #[test]
    fn batch_read_max_items_is_bounded() {
        for max_items in [0, MAX_BATCH_READ_ITEMS + 1] {
            let raw = format!("[drive.batch_read]\nmax_items = {max_items}");
            let error = ConfigToml::from_str_with_defaults(&raw).unwrap_err();
            assert!(error.to_string().contains("max_items must be between"));
        }
        let raw = format!("[drive.batch_read]\nmax_items = {MAX_BATCH_READ_ITEMS}");
        assert!(ConfigToml::from_str_with_defaults(&raw).is_ok());
    }

    #[test]
    fn test_default_config() {
        let c = ConfigToml::default();
        assert_eq!(c.general.signup_mode, SignupMode::TokenRequired);
        #[allow(deprecated)]
        {
            assert_eq!(c.general.user_storage_quota_mb, 0);
        }
        assert_eq!(
            c.drive.icann_listen_socket,
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 1), 6286))
        );
        assert_eq!(
            c.pkdns.icann_domain,
            Some(Domain::from_str("localhost").unwrap())
        );
        assert_eq!(
            c.drive.pubky_listen_socket,
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 1), 6287))
        );
        assert_eq!(c.drive.icann_client_identity, ClientIdentityToml::Direct {});
        assert_eq!(c.drive.pubky_client_identity, ClientIdentityToml::Direct {});
        assert_eq!(
            c.admin.listen_socket,
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 1), 6288))
        );
        assert!(c.drive.cors_headers);
        assert_eq!(c.admin.admin_password, "admin");
        assert_eq!(c.pkdns.public_ip, IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)));
        assert_eq!(c.pkdns.public_pubky_tls_port, None);
        assert_eq!(c.pkdns.public_icann_http_port, None);
        assert_eq!(c.pkdns.user_keys_republisher_interval, 14400);
        assert_eq!(c.pkdns.dht_bootstrap_nodes, None);
        assert_eq!(c.pkdns.dht_request_timeout_ms, None);
        assert_eq!(c.pkdns.relay_request_timeout_ms, None);
        assert!(!c.drive.webdav);
        assert!(c
            .drive
            .rate_limits
            .iter()
            .all(|limit| limit.key == LimitKeyType::Ip));
        assert_eq!(
            c.drive.batch_read,
            BatchReadToml {
                max_items: 100,
                max_item_bytes: 4096,
            }
        );
        assert_eq!(c.default_quotas, DefaultQuotasToml::default());
        assert_eq!(c.storage.default_quota_mb, None);
        assert_eq!(c.storage.backend, StorageConfigToml::FileSystem);
        assert_eq!(
            c.logging,
            Some(LoggingToml {
                level: LogLevel::from_str("info").unwrap(),
                module_levels: vec![
                    TargetLevel::from_str("pubky_homeserver=debug").unwrap(),
                    TargetLevel::from_str("tower_http=debug").unwrap()
                ],
            })
        );
    }

    #[test]
    fn last_built_in_rate_limit_covers_every_request() {
        let limits = ConfigToml::default().drive.rate_limits;
        let catch_all = limits.last().unwrap();
        for path in ["/", "/signup", "/events-stream", "/pub/app/file.txt"] {
            assert!(catch_all.path.is_match(path), "{path}");
        }
        assert_eq!(catch_all.method.to_string(), "*");
        assert_eq!(catch_all.burst.map(|burst| burst.get()), Some(1000));
    }

    #[test]
    fn test_sample_config() {
        // Validate that the sample config can be parsed
        ConfigToml::from_str(SAMPLE_CONFIG).expect("Embedded config.sample.toml must be valid");
    }

    #[test]
    fn test_sample_config_commented_out() {
        // Sanity check that the sample config is valid even when the variables are commented out.
        // An empty or fully commented out .toml should still be equal to the default ConfigToml
        let s = ConfigToml::sample_string();
        let parsed: ConfigToml =
            ConfigToml::from_str_with_defaults(&s).expect("Should be valid config file");
        assert_eq!(parsed, ConfigToml::default());
    }

    #[test]
    fn test_empty_config() {
        // Test that a minimal config with only the general section works
        let s = "[general]\nsignup_mode = \"open\"\n";
        let parsed: ConfigToml = ConfigToml::from_str_with_defaults(s).unwrap();
        // Check that explicitly set values are preserved
        assert_eq!(parsed.general.signup_mode, SignupMode::Open);
        // Other fields that were not set (left empty) should still match the default.
        assert_eq!(parsed.admin, ConfigToml::default().admin);
        assert_eq!(parsed.logging, ConfigToml::default().logging);
        // Existing configs keep the built-in CORS layer.
        assert!(parsed.drive.cors_headers);
    }

    #[test]
    fn http_header_configuration_requires_header_and_trusted_peers() {
        let config: ClientIdentityToml = toml::from_str(
            r#"mode = "http_header"
header = "X-Real-IP"
trusted_proxies = ["127.0.0.1/32"]"#,
        )
        .unwrap();
        assert!(matches!(
            config.to_identity_mode().unwrap(),
            IdentityMode::Direct
        ));
        let encoded = toml::to_string(&config).unwrap();
        assert_eq!(
            toml::from_str::<ClientIdentityToml>(&encoded).unwrap(),
            config
        );
        for invalid in [
            "mode = 'http_header'\nheader = 'X-Real-IP'",
            "mode = 'http_header'\ntrusted_proxies = ['127.0.0.1/32']",
            "mode = 'http_header'\nheader = 'X-Real-IP'\ntrusted_proxies = []",
        ] {
            assert!(toml::from_str::<ClientIdentityToml>(invalid).is_err());
        }
        let empty = ClientIdentityToml::HttpHeader {
            header: "X-Real-IP".into(),
            trusted_proxies: vec![],
        };
        assert!(empty.to_identity_mode().is_err());
    }

    #[test]
    fn client_identity_modes_are_independent() {
        let config = ConfigToml::from_str_with_defaults(
            r#"
            [drive]
            icann_client_identity = { mode = "proxy_protocol", trusted_proxies = ["127.0.0.1/32"] }
            "#,
        )
        .unwrap();

        assert_eq!(
            config.drive.icann_client_identity,
            ClientIdentityToml::ProxyProtocol {
                trusted_proxies: vec!["127.0.0.1/32".parse().unwrap()],
            }
        );
        assert_eq!(
            config.drive.pubky_client_identity,
            ClientIdentityToml::Direct {}
        );
        assert!(config
            .drive
            .icann_client_identity
            .to_identity_mode()
            .is_ok());
    }

    #[test]
    fn unknown_drive_settings_are_ignored() {
        let config = r#"
            [drive]
            icann_client_identitiy = { mode = "proxy_protocol", trusted_proxies = ["127.0.0.1/32"] }
            "#;

        let parsed = ConfigToml::from_str_with_defaults(config).unwrap();
        assert_eq!(parsed.drive, ConfigToml::default().drive);
    }

    #[test]
    fn direct_identity_rejects_proxy_settings() {
        for identity in [
            r#"{ trusted_proxies = ["127.0.0.1/32"] }"#,
            r#"{ mode = "direct", trusted_proxies = ["127.0.0.1/32"] }"#,
        ] {
            let config = format!("[drive]\nicann_client_identity = {identity}");
            assert!(
                ConfigToml::from_str_with_defaults(&config).is_err(),
                "accepted invalid identity: {identity}"
            );
        }
    }

    #[test]
    fn proxy_identity_requires_trusted_peers() {
        let error = ConfigToml::from_str_with_defaults(
            r#"
            [drive]
            pubky_client_identity = { mode = "proxy_protocol", trusted_proxies = [] }
            "#,
        )
        .unwrap_err();

        assert!(error.to_string().contains("trusted"), "{error}");
    }

    #[test]
    fn test_merged_config() {
        // Test that a minimal config with optional logging section with empty module_levels
        let s = "[logging]\nlevel=\"trace\"\nmodule_levels = [ ]";
        let merged: ConfigToml = ConfigToml::from_str_with_defaults(s).unwrap();
        // Default rate limits should be preserved from defaults
        assert_eq!(
            merged.drive.rate_limits,
            ConfigToml::default().drive.rate_limits
        );
        let expected_logging = Some(LoggingToml {
            level: LogLevel::from_str("trace").unwrap(),
            module_levels: vec![],
        });
        assert_eq!(merged.logging, expected_logging);
    }

    /// The `(method, path, quota)` of each merged rate limit.
    fn merged_rate_limits(raw: &str) -> Vec<(String, String, String)> {
        ConfigToml::from_str_with_defaults(raw)
            .unwrap()
            .drive
            .rate_limits
            .iter()
            .map(|limit| {
                (
                    limit.method.to_string(),
                    limit.path.0.clone(),
                    limit.quota.to_string(),
                )
            })
            .collect()
    }

    fn rate_limit(method: &str, path: &str, quota: &str) -> (String, String, String) {
        (method.to_owned(), path.to_owned(), quota.to_owned())
    }

    #[test]
    fn built_in_rate_limits() {
        assert_eq!(
            merged_rate_limits(""),
            [
                rate_limit("GET", "/signup_tokens/*", "10r/m"),
                rate_limit("GET", "/account", "60r/m"),
                rate_limit("PROPFIND", "/pub/**", "120r/m"),
                rate_limit("QUERY", "/storage", "10r/s"),
                rate_limit("POST", "/signup", "10r/m"),
                rate_limit("POST", "/auth/grant/signup", "10r/m"),
                rate_limit("POST", "/session", "20r/m"),
                rate_limit("POST", "/auth/grant/session", "20r/m"),
                rate_limit("POST", "/auth/grant/reconnect", "20r/m"),
                rate_limit("*", "/**", "6000r/m"),
            ]
        );
    }

    #[test]
    fn added_rate_limit_keeps_the_built_in_ones() {
        let raw = r#"
            [[drive.rate_limits]]
            path = "/pub/**"
            method = "PUT"
            quota = "30r/m"
            key = "ip"
            "#;
        let mut expected = merged_rate_limits("");
        expected.push(rate_limit("PUT", "/pub/**", "30r/m"));
        assert_eq!(merged_rate_limits(raw), expected);
    }

    #[test]
    fn rate_limit_with_the_same_method_and_path_replaces_the_built_in_one() {
        // Two rules for one route, and a lower-case method, still count as that route.
        let raw = r#"
            [[drive.rate_limits]]
            path = "/account"
            method = "get"
            quota = "120r/m"
            key = "ip"

            [[drive.rate_limits]]
            path = "/account"
            method = "GET"
            quota = "5r/s"
            key = "user"

            [[drive.rate_limits]]
            path = "/account"
            method = "DELETE"
            quota = "1r/m"
            key = "ip"
            "#;
        let mut expected = merged_rate_limits("");
        expected.retain(|limit| *limit != rate_limit("GET", "/account", "60r/m"));
        expected.extend([
            rate_limit("GET", "/account", "120r/m"),
            rate_limit("GET", "/account", "5r/s"),
            rate_limit("DELETE", "/account", "1r/m"),
        ]);
        assert_eq!(merged_rate_limits(raw), expected);
    }

    #[test]
    fn empty_rate_limits_keep_the_built_in_ones() {
        assert_eq!(
            merged_rate_limits("[drive]\nrate_limits = []"),
            merged_rate_limits("")
        );
    }

    #[test]
    fn other_arrays_replace_the_default() {
        let raw = "[pkdns]\ndht_relay_nodes = [\"https://relay.example\"]";
        let parsed = ConfigToml::from_str_with_defaults(raw).unwrap();
        assert_eq!(
            parsed.pkdns.dht_relay_nodes,
            Some(vec![Url::parse("https://relay.example").unwrap()])
        );
    }

    #[test]
    fn sample_config_lists_every_built_in_rate_limit() {
        for limit in ConfigToml::default().drive.rate_limits {
            let row = [
                limit.method.to_string(),
                limit.path.0.clone(),
                limit.quota.to_string(),
                limit
                    .burst
                    .map_or("-".to_owned(), |burst| burst.to_string()),
                limit.key.to_string(),
            ];
            let is_listed = SAMPLE_CONFIG.lines().any(|line| {
                line.starts_with('#') && line.split_whitespace().skip(1).take(5).eq(row.iter())
            });
            assert!(is_listed, "config.sample.toml does not list {limit}");
        }
    }

    #[test]
    fn test_legacy_general_storage_quota_migrated() {
        // general.user_storage_quota_mb should migrate to storage.default_quota_mb
        let s = "[general]\nuser_storage_quota_mb = 500\n";
        let parsed = ConfigToml::from_str_with_defaults(s).unwrap();
        assert_eq!(parsed.storage.default_quota_mb, Some(500));
    }

    #[test]
    fn test_cors_headers_can_be_disabled() {
        let s = "[drive]\ncors_headers = false\n";
        let parsed = ConfigToml::from_str_with_defaults(s).unwrap();
        assert!(!parsed.drive.cors_headers);
    }
}
