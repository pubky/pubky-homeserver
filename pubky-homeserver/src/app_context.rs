//!
//! The application context shared between all components.
//! Think of it as a simple Dependency Injection container.
//!
//! Build it with [`AppContext::from_persistent_dir`] or [`AppContext::new`],
//! or in tests with `AppContext::new_ephemeral`.
//!

use crate::services::lock_service::LockService;
use crate::services::signup_service::SignupService;
use crate::services::user_service::UserService;
#[cfg(any(test, feature = "testing"))]
use crate::ConnectionString;
use crate::{
    client_server::{auth::RevocationListener, inbox::Inbox},
    observability::{Metrics, MetricsInitError},
    persistence::{
        files::{FileIoError, FileService},
        sql::{DatabaseMode, Migrator, PgEventListener, SqlDb},
    },
    services::events_service::EventsService,
    ConfigToml, InvalidInboxToml, PersistentDataDir,
};
use pubky_common::crypto::Keypair;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

/// Errors that can occur when building an `AppContext`.
#[derive(Debug, thiserror::Error)]
pub enum AppContextBuildError {
    /// Failed to ensure data directory exists and is writable.
    #[error("Failed to ensure data directory exists and is writable: {0}")]
    DataDir(anyhow::Error),
    /// Failed to read or create config file.
    #[error("Failed to read or create config file: {0}")]
    Config(anyhow::Error),
    /// Failed to read or create keypair.
    #[error("Failed to read or create keypair: {0}")]
    Keypair(anyhow::Error),
    /// Failed to open SQL DB.
    #[error("Failed to open SQL DB: {0}")]
    SqlDb(sqlx::Error),
    /// Failed to resolve the database mode (e.g. missing URL or an invalid environment variable).
    #[error("Failed to resolve database mode: {0}")]
    DatabaseResolution(anyhow::Error),
    /// Failed to run migrations.
    #[error("Failed to run migrations: {0}")]
    Migrations(anyhow::Error),
    /// Failed to build storage operator.
    #[error("Failed to build storage operator: {0}")]
    Storage(FileIoError),
    /// Failed to build pkarr client.
    #[error("Failed to build pkarr client: {0}")]
    Pkarr(pkarr::errors::BuildError),
    /// A `pkdns.dht_relay_nodes` entry in the config is not a valid relay URL.
    #[error("Invalid relay URL in config key `pkdns.dht_relay_nodes`: {0}")]
    RelayNodes(pkarr::errors::InvalidRelayUrl),
    /// Failed to start the Postgres event listener.
    #[error("Failed to start Postgres event listener: {0}")]
    PgEventListener(sqlx::Error),
    /// Failed to start the auth revocation listener.
    #[error("Failed to start the auth revocation listener: {0}")]
    RevocationListener(sqlx::Error),
    /// Failed to initialize metrics.
    #[error("Failed to initialize metrics: {0}")]
    Metrics(MetricsInitError),
    /// The `[inbox]` configuration is invalid.
    #[error(transparent)]
    InboxConfig(InvalidInboxToml),
    /// Failed to start the inbox.
    #[error("Failed to start the inbox: {0}")]
    Inbox(sqlx::Error),
}

/// The application context shared between all components.
/// Think of it as a simple Dependency Injection container.
///
/// Build with [`AppContext::from_persistent_dir`] or [`AppContext::new`].
///
/// Implements `Clone` but prefer wrapping in `Arc<AppContext>` for
/// hot paths like axum state (avoids deep-copying config strings).
#[derive(Clone)]
pub struct AppContext {
    /// The SQL database connection.
    pub(crate) sql_db: SqlDb,
    /// The storage operator to store files.
    pub(crate) file_service: FileService,
    pub(crate) config_toml: ConfigToml,
    /// The directory on-disk state such as file storage lives in.
    pub(crate) data_path: PathBuf,
    /// Keeps an ephemeral context's temporary data directory alive.
    /// The directory is removed when the last clone is dropped.
    #[cfg(any(test, feature = "testing"))]
    _temp_dir: Option<Arc<tempfile::TempDir>>,
    pub(crate) keypair: Keypair,
    /// Main pkarr instance. This will automatically turn into a DHT server after 15 minutes after startup.
    /// We need to keep this alive.
    pub(crate) pkarr_client: pkarr::Client,
    /// pkarr client builder in case we need to create a more instances.
    /// Comes ready with the correct bootstrap nodes and relays.
    pub(crate) pkarr_builder: pkarr::ClientBuilder,
    /// Events service for managing event creation and broadcasting.
    pub(crate) events_service: EventsService,
    /// Metrics for all endpoints.
    pub(crate) metrics: Metrics,
    /// Background listener for Postgres event notifications.
    /// Enables cross-instance event propagation for /events-stream's SSE functionality.
    /// Kept alive for the background task, not for direct access.
    _pg_event_listener: Arc<PgEventListener>,
    /// Auth revocations are forwarded to private SSE streams on this instance.
    /// Its Postgres listener stops once the last clone is dropped.
    pub(crate) revocation_listener: RevocationListener,
    /// User service for quota resolution and user creation with defaults.
    pub(crate) user_service: UserService,
    /// Signup service for the signup policy, signup tokens and user creation on signup.
    pub(crate) signup_service: SignupService,
    /// Lock service for the write locks on storage paths.
    pub(crate) lock_service: LockService,
    /// The inbox, if `[inbox].enabled`. Its background tasks stop once the
    /// last clone is dropped.
    pub(crate) inbox: Option<Inbox>,
}

impl AppContext {
    /// Replace the pkarr client and builder (e.g. to point at a test DHT).
    #[cfg(test)]
    pub(crate) fn with_pkarr(
        mut self,
        client: pkarr::Client,
        builder: pkarr::ClientBuilder,
    ) -> Self {
        self.pkarr_client = client;
        self.pkarr_builder = builder;
        self
    }

    /// Replace the keypair (e.g. to test with a specific identity).
    #[cfg(test)]
    pub(crate) fn with_keypair(mut self, keypair: Keypair) -> Self {
        self.keypair = keypair;
        self
    }

    /// Create a new AppContext for testing, wrapped in Arc for use in AppState.
    ///
    /// Uses [`ConfigToml::default_test_config()`] and a fixed keypair.
    #[cfg(any(test, feature = "testing"))]
    pub async fn test() -> Arc<Self> {
        let keypair = Keypair::from_secret(&[0; 32]);
        Arc::new(
            Self::new_ephemeral(ConfigToml::default_test_config(), keypair, None)
                .await
                .expect("failed to build ephemeral AppContext"),
        )
    }

    /// Create a new AppContext for testing with custom config overrides, wrapped in Arc.
    #[cfg(any(test, feature = "testing"))]
    pub async fn test_with_config(f: impl FnOnce(&mut ConfigToml)) -> Arc<Self> {
        let mut config = ConfigToml::default_test_config();
        f(&mut config);
        Arc::new(
            Self::new_ephemeral(config, Keypair::random(), None)
                .await
                .expect("failed to build ephemeral AppContext"),
        )
    }

    /// Build an AppContext from a data directory on disk, as the homeserver binary does.
    ///
    /// Creates the directory, a sample `config.toml` and a keypair if they are
    /// missing, and connects to the configured `database_url`.
    pub async fn from_persistent_dir(path: PathBuf) -> Result<Self, AppContextBuildError> {
        let dir = PersistentDataDir::new(path);
        dir.ensure_data_dir_exists_and_is_writable()
            .map_err(AppContextBuildError::DataDir)?;
        let config = dir
            .read_or_create_config_file()
            .map_err(AppContextBuildError::Config)?;
        let keypair = dir
            .read_or_create_keypair()
            .map_err(AppContextBuildError::Keypair)?;
        let db_mode =
            DatabaseMode::from_config(&config).map_err(AppContextBuildError::DatabaseResolution)?;
        Self::new(dir.path().to_path_buf(), config, keypair, db_mode).await
    }

    /// Build an AppContext with a temporary data directory and a throwaway
    /// database, both removed after use.
    ///
    /// `db_server` is the Postgres server to create the database on; see
    /// [`DatabaseMode::ephemeral`] for the fallbacks.
    ///
    /// # Errors
    ///
    /// Returns [`AppContextBuildError::DatabaseResolution`] if
    /// `config.general.database_url` is set to anything other than the
    /// built-in default, because ephemeral mode does not read it.
    #[cfg(any(test, feature = "testing"))]
    pub async fn new_ephemeral(
        config: ConfigToml,
        keypair: Keypair,
        db_server: Option<ConnectionString>,
    ) -> Result<Self, AppContextBuildError> {
        // Every config built from `config.default.toml` carries the default URL,
        // so only a different value shows the caller expected it to be used.
        if let Some(url) = &config.general.database_url {
            if Some(url) != ConfigToml::default().general.database_url.as_ref() {
                return Err(AppContextBuildError::DatabaseResolution(anyhow::anyhow!(
                    "ephemeral mode does not read `general.database_url`; pass the Postgres server as `db_server` or set {}",
                    DatabaseMode::EPHEMERAL_SERVER_ENV
                )));
            }
        }
        let temp_dir =
            tempfile::TempDir::new().map_err(|e| AppContextBuildError::DataDir(e.into()))?;
        let db_mode =
            DatabaseMode::ephemeral(db_server).map_err(AppContextBuildError::DatabaseResolution)?;
        let mut context =
            Self::new(temp_dir.path().to_path_buf(), config, keypair, db_mode).await?;
        context._temp_dir = Some(Arc::new(temp_dir));
        Ok(context)
    }

    /// Build an AppContext from explicit parts.
    ///
    /// `data_path` holds on-disk state such as file storage. The pkarr network
    /// is decided by `[pkdns]` in `config`.
    pub async fn new(
        data_path: PathBuf,
        config: ConfigToml,
        keypair: Keypair,
        db_mode: DatabaseMode,
    ) -> Result<Self, AppContextBuildError> {
        // Configs built in code bypass validation during deserialization.
        config
            .pkdns
            .validate()
            .map_err(AppContextBuildError::Config)?;
        config
            .inbox
            .validate()
            .map_err(AppContextBuildError::InboxConfig)?;

        let sql_db = SqlDb::connect(db_mode)
            .await
            .map_err(AppContextBuildError::SqlDb)?;
        Migrator::new(&sql_db)
            .run()
            .await
            .map_err(AppContextBuildError::Migrations)?;

        let metrics = Metrics::new().map_err(AppContextBuildError::Metrics)?;
        let events_service = EventsService::new(sql_db.clone(), metrics.clone(), 1000);

        let pg_event_listener = PgEventListener::start(sql_db.pool(), events_service.clone())
            .await
            .map_err(AppContextBuildError::PgEventListener)?;
        let revocation_listener = RevocationListener::start(sql_db.pool())
            .await
            .map_err(AppContextBuildError::RevocationListener)?;

        let user_service = UserService::new(sql_db.clone());
        let lock_service = LockService::new(sql_db.clone());
        let signup_service = SignupService::new(
            sql_db.clone(),
            config.general.signup_mode.clone(),
            user_service.clone(),
            metrics.clone(),
        );

        let file_service = FileService::new_from_config(
            &config,
            &data_path,
            sql_db.clone(),
            events_service.clone(),
            user_service.clone(),
        )
        .map_err(AppContextBuildError::Storage)?;
        let pkarr_builder = Self::build_pkarr_builder_from_config(&config)?;
        let inbox = if config.inbox.enabled {
            let inbox = Inbox::start(sql_db.pool(), &keypair, &config.inbox, &metrics)
                .await
                .map_err(AppContextBuildError::Inbox)?;
            Some(inbox)
        } else {
            None
        };

        Ok(Self {
            sql_db,
            pkarr_client: pkarr_builder
                .clone()
                .build()
                .map_err(AppContextBuildError::Pkarr)?,
            file_service,
            pkarr_builder,
            config_toml: config,
            data_path,
            #[cfg(any(test, feature = "testing"))]
            _temp_dir: None,
            keypair,
            events_service,
            metrics,
            _pg_event_listener: Arc::new(pg_event_listener),
            revocation_listener,
            user_service,
            signup_service,
            lock_service,
            inbox,
        })
    }
}

impl AppContext {
    /// Build the pkarr client builder based on the config.
    fn build_pkarr_builder_from_config(
        config_toml: &ConfigToml,
    ) -> Result<pkarr::ClientBuilder, AppContextBuildError> {
        let mut builder = pkarr::ClientBuilder::default();
        if let Some(bootstrap_nodes) = &config_toml.pkdns.dht_bootstrap_nodes {
            let nodes = bootstrap_nodes
                .iter()
                .map(|node| node.to_string())
                .collect::<Vec<String>>();
            builder.bootstrap(&nodes);

            // If we set custom bootstrap nodes, we don't want to use the default pkarr relay nodes.
            // Otherwise, we could end up with a DHT with testnet boostrap nodes and mainnet relays
            // which would give very weird results.
            builder.no_relays();
        }

        if let Some(relays) = &config_toml.pkdns.dht_relay_nodes {
            builder
                .relays(relays)
                .map_err(AppContextBuildError::RelayNodes)?;
        }
        if let Some(timeout_ms) = config_toml.pkdns.dht_request_timeout_ms {
            builder.dht_request_timeout(Duration::from_millis(timeout_ms.get()));
        }
        if let Some(timeout_ms) = config_toml.pkdns.relay_request_timeout_ms {
            builder.relay_request_timeout(Duration::from_millis(timeout_ms.get()));
        }
        Ok(builder)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkarr_request_timeouts_are_configured_independently() {
        let cases = [
            (
                "",
                pkarr::DEFAULT_DHT_REQUEST_TIMEOUT,
                pkarr::DEFAULT_RELAY_REQUEST_TIMEOUT,
            ),
            (
                "dht_request_timeout_ms = 750",
                Duration::from_millis(750),
                pkarr::DEFAULT_RELAY_REQUEST_TIMEOUT,
            ),
            (
                "relay_request_timeout_ms = 1500",
                pkarr::DEFAULT_DHT_REQUEST_TIMEOUT,
                Duration::from_millis(1500),
            ),
            (
                "dht_request_timeout_ms = 750\nrelay_request_timeout_ms = 1500",
                Duration::from_millis(750),
                Duration::from_millis(1500),
            ),
        ];

        for (overrides, dht_timeout, relay_timeout) in cases {
            let config = ConfigToml::from_str_with_defaults(&format!("[pkdns]\n{overrides}"))
                .expect("timeout configuration should parse");
            let builder = AppContext::build_pkarr_builder_from_config(&config)
                .expect("pkarr builder should build from a valid config");
            let builder_debug = format!("{builder:?}");

            assert!(
                builder_debug.contains(&format!("dht_request_timeout: {dht_timeout:?}")),
                "expected DHT timeout {dht_timeout:?} for overrides {overrides:?}: {builder_debug}"
            );
            assert!(
                builder_debug.contains(&format!("relay_request_timeout: {relay_timeout:?}")),
                "expected relay timeout {relay_timeout:?} for overrides {overrides:?}: {builder_debug}"
            );
        }
    }

    #[test]
    fn invalid_relay_node_is_an_error() {
        let config = ConfigToml::from_str_with_defaults(
            "[pkdns]\ndht_relay_nodes = [\"ftp://relay.example.com\"]",
        )
        .expect("a non-http URL is still a valid URL for the config parser");

        let result = AppContext::build_pkarr_builder_from_config(&config);

        assert!(
            matches!(result, Err(AppContextBuildError::RelayNodes(_))),
            "expected RelayNodes error, got {result:?}"
        );
    }

    /// The default test config must keep the pkarr client off the public network.
    #[test]
    fn default_test_config_does_not_use_default_network() {
        let config = ConfigToml::default_test_config();
        let builder = AppContext::build_pkarr_builder_from_config(&config)
            .expect("pkarr builder should build from a valid config");
        let builder_debug = format!("{builder:?}");

        let bootstrap_nodes = config
            .pkdns
            .dht_bootstrap_nodes
            .expect("default_test_config should set bootstrap nodes");
        for node in bootstrap_nodes {
            assert!(
                builder_debug.contains(&node.to_string()),
                "expected bootstrap node {node} in builder: {builder_debug}"
            );
        }
        for relay in pkarr::DEFAULT_RELAYS {
            assert!(
                !builder_debug.contains(relay),
                "default relay {relay} should not appear in test builder: {builder_debug}"
            );
        }
        builder.build().expect("isolated pkarr client should build");
    }

    /// An ephemeral context's data directory must outlive `new_ephemeral` and
    /// every clone of the context, and be removed once the last one is dropped.
    #[tokio::test]
    #[pubky_test_utils::test]
    async fn ephemeral_data_dir_lives_as_long_as_the_context() {
        let context =
            AppContext::new_ephemeral(ConfigToml::minimal_test_config(), Keypair::random(), None)
                .await
                .expect("ephemeral context should build");
        let data_path = context.data_path.clone();
        let clone = context.clone();

        drop(context);
        assert!(data_path.exists(), "a live clone should keep the data dir");

        drop(clone);
        assert!(
            !data_path.exists(),
            "the data dir should be removed with the last clone"
        );
    }

    /// A custom `database_url` would be ignored, so it is rejected before any
    /// connection is made. The error must not echo the URL's password.
    #[tokio::test]
    async fn new_ephemeral_rejects_a_custom_database_url() {
        let mut config = ConfigToml::minimal_test_config();
        config.general.database_url = Some(
            ConnectionString::new("postgres://user:secret-password@127.0.0.1:1/postgres").unwrap(),
        );

        let error = AppContext::new_ephemeral(config, Keypair::random(), None)
            .await
            .err()
            .expect("a custom database_url should be rejected");

        assert!(matches!(error, AppContextBuildError::DatabaseResolution(_)));
        let message = error.to_string();
        assert!(message.contains("db_server"), "{message}");
        assert!(!message.contains("secret-password"), "{message}");
    }

    #[tokio::test]
    async fn icann_domain_rejects_a_pkarr_subdomain_set_in_code() {
        let keypair = Keypair::random();
        let mut config = ConfigToml::minimal_test_config();
        let host = format!("hs.{}", keypair.public_key().z32());
        config.pkdns.icann_domain = Some(host.parse().unwrap());

        let result = AppContext::new_ephemeral(config, keypair, None).await;
        let Err(AppContextBuildError::Config(error)) = result else {
            panic!("expected a configuration error for {host}");
        };
        assert!(error.to_string().contains("pkdns.icann_domain"), "{error}");
    }

    #[tokio::test]
    async fn domain_only_config_built_in_code_cannot_omit_the_domain() {
        let mut config = ConfigToml::minimal_test_config();
        config.pkdns.publish_pubky_tls = false;
        config.pkdns.icann_domain = None;

        let result = AppContext::new_ephemeral(config, Keypair::random(), None).await;
        let Err(AppContextBuildError::Config(error)) = result else {
            panic!("expected a configuration error for the missing domain");
        };
        assert!(error.to_string().contains("pkdns.icann_domain"), "{error}");
    }

    /// A config built in code skips the validation that parsing a file runs.
    /// The inbox divides by this rate, so it must not start with it.
    #[tokio::test]
    async fn an_invalid_inbox_config_built_in_code_is_rejected() {
        let mut config = ConfigToml::minimal_test_config();
        config.inbox.sends_per_origin_ip_per_minute = 0;

        let error = AppContext::new_ephemeral(config, Keypair::random(), None)
            .await
            .err()
            .expect("an invalid inbox config should be rejected");

        assert!(matches!(error, AppContextBuildError::InboxConfig(_)));
        let message = error.to_string();
        assert!(
            message.contains("sends_per_origin_ip_per_minute"),
            "{message}"
        );
    }

    /// Configs built from the embedded defaults carry the default
    /// `database_url`, so it must not be rejected.
    #[tokio::test]
    #[pubky_test_utils::test]
    async fn new_ephemeral_accepts_the_default_database_url() {
        let mut config = ConfigToml::minimal_test_config();
        config.general.database_url = ConfigToml::default().general.database_url;
        assert!(config.general.database_url.is_some());

        AppContext::new_ephemeral(config, Keypair::random(), None)
            .await
            .expect("the default database_url should be accepted");
    }
}
