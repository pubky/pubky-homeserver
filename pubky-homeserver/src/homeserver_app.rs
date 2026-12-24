//! Top-level application orchestrator.
//!
//! [`HomeserverApp`] owns and coordinates the three HTTP servers
//! ([`ClientServer`], [`AdminServer`], [`MetricsServer`]) and the background
//! DHT republishers and the [`StorageRepair`] the storage backend needs.
//! It handles startup (config loading, database connection,
//! migration) and graceful shutdown.

use crate::admin_server::{AdminServer, AdminServerBuildError};
use crate::app_context::AppContext;
use crate::client_server::{ClientServer, ClientServerBuildError};
use crate::metrics_server::{MetricsServer, MetricsServerBuildError};
use crate::persistence::files::StorageRepair;
use crate::republishers::{
    HomeserverKeyRepublisher, KeyRepublisherBuildError, UserKeysRepublisherJob,
};
use crate::tracing::init_tracing_logs_with_config_if_set;
use anyhow::Result;
use pubky_common::crypto::PublicKey;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

/// Errors that can occur when building a `HomeserverApp`.
#[derive(thiserror::Error, Debug)]
pub enum HomeserverAppBuildError {
    /// Failed to build the homeserver.
    #[error("Failed to build homeserver: {0}")]
    Homeserver(ClientServerBuildError),
    /// Failed to build the admin server.
    #[error("Failed to build admin server: {0}")]
    Admin(AdminServerBuildError),
    /// Failed to build the metrics server.
    #[error("Failed to build metrics server: {0}")]
    Metrics(MetricsServerBuildError),
}

/// Homeserver with all bells and whistles.
/// Core + Admin + Metrics servers.
///
/// When dropped, the homeserver stops without waiting for requests in flight.
/// To wait for them, call [`HomeserverApp::shutdown`] instead.
pub struct HomeserverApp {
    context: Arc<AppContext>,

    #[allow(dead_code)] // Keep this alive. When dropped, the homeserver will stop.
    client_server: ClientServer,

    // Republishing is stopped when the UserKeysRepublisherJob is dropped.
    _user_keys_republisher_job: Option<UserKeysRepublisherJob>,

    // Republishing is stopped when the HomeserverKeyRepublisher is dropped.
    _key_republisher: HomeserverKeyRepublisher,

    // The repairs are stopped when the StorageRepair is dropped.
    _storage_repair: StorageRepair,

    #[allow(dead_code)] // Keep this alive. When dropped, the admin server will stop.
    admin_server: Option<AdminServer>,

    #[allow(dead_code)] // Keep this alive. When dropped, the metrics server will stop.
    metrics_server: Option<MetricsServer>,
}

impl HomeserverApp {
    /// How long [`shutdown`](Self::shutdown) lets requests in flight finish.
    ///
    /// It stays below the 30 seconds Kubernetes waits by default before it
    /// kills a container that is told to stop.
    pub const SHUTDOWN_GRACE_PERIOD: Duration = Duration::from_secs(25);

    /// Run the homeserver with configurations from a data directory.
    pub async fn start_with_persistent_data_dir_path(dir_path: PathBuf) -> Result<Self> {
        let context = AppContext::from_persistent_dir(dir_path).await?;
        Self::start(context).await
    }

    /// Run a Homeserver
    pub async fn start(context: AppContext) -> Result<Self> {
        // Tracing Subscriber initialization based on the config file.
        let _ = init_tracing_logs_with_config_if_set(&context.config_toml);
        let context = Arc::new(context);

        tracing::debug!("Homeserver data dir: {}", context.data_path.display());

        let republish_interval =
            Duration::from_secs(context.config_toml.pkdns.user_keys_republisher_interval);
        let user_keys_republisher_job = UserKeysRepublisherJob::start(
            context.user_service.clone(),
            context.pkarr_builder.clone(),
            context.keypair.public_key(),
            republish_interval,
        );

        let storage_repair = StorageRepair::start(&context.config_toml.storage, &context.sql_db);

        let admin_server = if context.config_toml.admin.enabled {
            Some(AdminServer::start(Arc::clone(&context)).await?)
        } else {
            None
        };
        let metrics_server = if context.config_toml.metrics.enabled {
            Some(MetricsServer::start(&context).await?)
        } else {
            None
        };
        let client_server = ClientServer::start(Arc::clone(&context)).await?;

        let key_republisher = HomeserverKeyRepublisher::start(
            &context,
            client_server.icann_http_socket.port(),
            client_server.pubky_tls_socket.port(),
        )
        .await
        .map_err(KeyRepublisherBuildError::KeyRepublisher)?;

        Ok(Self {
            context,
            client_server,
            admin_server,
            metrics_server,
            _user_keys_republisher_job: user_keys_republisher_job,
            _key_republisher: key_republisher,
            _storage_repair: storage_repair,
        })
    }

    /// Stop the homeserver and let the requests in flight finish.
    ///
    /// The servers stop accepting connections at once. Requests in flight get
    /// [`SHUTDOWN_GRACE_PERIOD`](Self::SHUTDOWN_GRACE_PERIOD) to finish,
    /// after which their connections are closed. Live event streams are ended
    /// at once, because they never finish on their own. Returns once every
    /// server has stopped.
    pub async fn shutdown(self) {
        self.context.events_service.close_live_streams();

        let grace = Self::SHUTDOWN_GRACE_PERIOD;
        tokio::join!(
            self.client_server.drain(grace),
            async {
                if let Some(admin_server) = self.admin_server {
                    admin_server.drain(grace).await;
                }
            },
            async {
                if let Some(metrics_server) = self.metrics_server {
                    metrics_server.drain(grace).await;
                }
            },
        );
    }

    /// Get the core of the homeserver app.
    pub fn client_server(&self) -> &ClientServer {
        &self.client_server
    }

    /// Get the admin server of the homeserver app.
    pub fn admin_server(&self) -> Option<&AdminServer> {
        self.admin_server.as_ref()
    }

    /// Get the metrics server of the homeserver app.
    pub fn metrics_server(&self) -> Option<&MetricsServer> {
        self.metrics_server.as_ref()
    }

    /// The pkarr client builder this homeserver uses, for tests that check
    /// which network it joins.
    #[cfg(any(test, feature = "testing"))]
    pub fn pkarr_builder(&self) -> &pkarr::ClientBuilder {
        &self.context.pkarr_builder
    }

    /// Returns the public_key of this server.
    pub fn public_key(&self) -> PublicKey {
        self.context.keypair.public_key()
    }

    /// Returns the `https://<server public key>` url
    pub fn pubky_url(&self) -> url::Url {
        url::Url::parse(&format!("https://{}", self.public_key().z32())).expect("valid url")
    }

    /// Returns the `https://<server public key>` url
    pub fn icann_http_url(&self) -> url::Url {
        url::Url::parse(&self.client_server.icann_http_url_string()).expect("valid url")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ConfigToml;
    use pubky_common::crypto::Keypair;
    use std::fs;
    use std::net::{SocketAddr, TcpListener};

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn warns_only_for_unpublished_pubky_tls_on_non_loopback_addresses() {
        let dht = mainline::Testnet::builder(2).build().unwrap();
        let mut config = ConfigToml::minimal_test_config();
        config.pkdns.dht_bootstrap_nodes = Some(
            dht.bootstrap
                .iter()
                .map(|node| node.parse().unwrap())
                .collect(),
        );
        config.pkdns.icann_domain = Some("hs.example.com".parse().unwrap());

        for (publish, socket, expect_warning) in [
            (false, "0.0.0.0:0", true),
            (false, "[::]:0", true),
            (false, "127.0.0.1:0", false),
            (false, "[::1]:0", false),
            (true, "0.0.0.0:0", false),
        ] {
            let socket: SocketAddr = socket.parse().unwrap();
            if socket.is_ipv6() && TcpListener::bind(socket).is_err() {
                continue;
            }
            config.pkdns.publish_pubky_tls = publish;
            config.drive.pubky_listen_socket = socket;

            let context = AppContext::new_ephemeral(config.clone(), Keypair::random(), None)
                .await
                .unwrap();

            // Persistent startup builds the context before it initializes tracing.
            let log = tempfile::NamedTempFile::new().unwrap();
            let subscriber = tracing_subscriber::fmt()
                .with_max_level(tracing::Level::WARN)
                .with_writer(log.reopen().unwrap())
                .finish();
            let _guard = tracing::subscriber::set_default(subscriber);
            let app = HomeserverApp::start(context).await.unwrap();

            let warnings = fs::read_to_string(log.path()).unwrap();
            assert_eq!(
                warnings.matches("drive.pubky_listen_socket").count(),
                usize::from(expect_warning),
                "publish={publish}, socket={socket}, log={warnings}"
            );
            if expect_warning {
                assert!(warnings.contains(&app.client_server().pubky_tls_socket.to_string()));
            }
            app.shutdown().await;
        }
    }
}
