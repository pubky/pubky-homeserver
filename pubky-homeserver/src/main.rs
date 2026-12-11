use std::io;
use std::path::PathBuf;

use anyhow::Result;
use clap::{Parser, Subcommand};
use pubky_homeserver::{tracing::init_tracing_logs_if_set, HomeserverApp, PersistentDataDir};
#[cfg(unix)]
use tokio::signal::unix::{signal, Signal, SignalKind};

fn default_config_dir_path() -> PathBuf {
    dirs::home_dir().unwrap_or_default().join(".pubky")
}

/// Validate that the data_dir path is a directory.
/// It doesnt need to exist, but if it does, it needs to be a directory.
fn validate_config_dir_path(path: &str) -> Result<PathBuf, String> {
    let path = PathBuf::from(path);
    if path.exists() && path.is_file() {
        return Err(format!("Given path is not a directory: {}", path.display()));
    }
    Ok(path)
}

#[derive(Parser, Debug)]
#[command(version = env!("CARGO_PKG_VERSION"))]
struct Cli {
    /// Path to data directory. Defaults to ~/.pubky
    #[clap(short, long, default_value_os_t = default_config_dir_path(), value_parser = validate_config_dir_path)]
    data_dir: PathBuf,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Initialize the data directory (config and keypair) without starting the server.
    Init,
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Cli::parse();

    match args.command {
        Some(Command::Init) => {
            let data_dir = PersistentDataDir::new(args.data_dir);
            data_dir.init()?;
            println!(
                "Data directory initialized at {}.",
                data_dir.path().display()
            );
        }
        None => {
            init_tracing_logs_if_set(&args.data_dir)?;
            // Listen before startup. A signal that arrives while nothing
            // listens for it kills the process, or is ignored when the
            // homeserver runs as PID 1 of a container.
            let mut stop_signals = StopSignals::listen()?;

            tracing::info!("Pubky Homeserver version {}", env!("CARGO_PKG_VERSION"));
            tracing::info!("Use data directory: {}", args.data_dir.display());
            let server = tokio::select! {
                server = HomeserverApp::start_with_persistent_data_dir_path(args.data_dir) => server?,
                signal = stop_signals.next() => {
                    tracing::info!("Received {}. Stopping the Homeserver during startup", signal?);
                    return Ok(());
                }
            };

            tracing::info!(
                "Homeserver HTTP listening on {}",
                server.client_server().icann_http_url_string()
            );

            tracing::info!(
                "Homeserver Pubky TLS listening on {}",
                server.client_server().pubky_tls_dns_url_string(),
            );
            tracing::info!(
                "Homeserver Pubky TLS listening on {}",
                server.client_server().pubky_tls_ip_url_ring()
            );
            if let Some(admin_server) = server.admin_server() {
                tracing::info!(
                    "Admin server listening on http://{}",
                    admin_server.listen_socket()
                );
            }
            if let Some(metrics_server) = server.metrics_server() {
                tracing::info!(
                    "Metrics server listening on http://{}",
                    metrics_server.listen_socket()
                );
            }

            tracing::info!("Press Ctrl+C to stop the Homeserver");
            let signal = stop_signals.next().await?;

            tracing::info!(
                "Received {signal}. Shutting down Homeserver, waiting up to {} seconds for \
                 requests in flight. Send the signal again to stop without waiting",
                HomeserverApp::SHUTDOWN_GRACE_PERIOD.as_secs()
            );
            tokio::select! {
                () = server.shutdown() => tracing::info!("Homeserver stopped"),
                signal = stop_signals.next() => {
                    tracing::warn!(
                        "Received {}. Stopping without waiting for requests in flight",
                        signal?
                    );
                }
            }
        }
    }

    Ok(())
}

/// Listens for the signals that ask the homeserver to stop.
///
/// Ctrl+C sends `SIGINT`. `systemd`, Docker, and Kubernetes send `SIGTERM` to
/// stop a service. Signals count from [`StopSignals::listen`] on, so none is
/// lost between two calls of [`StopSignals::next`].
#[cfg(unix)]
struct StopSignals {
    interrupt: Signal,
    terminate: Signal,
}

#[cfg(unix)]
impl StopSignals {
    fn listen() -> io::Result<Self> {
        Ok(Self {
            interrupt: signal(SignalKind::interrupt())?,
            terminate: signal(SignalKind::terminate())?,
        })
    }

    /// Wait for the next signal and return its name.
    async fn next(&mut self) -> io::Result<&'static str> {
        tokio::select! {
            _ = self.interrupt.recv() => Ok("SIGINT"),
            _ = self.terminate.recv() => Ok("SIGTERM"),
        }
    }
}

/// Listens for Ctrl+C, the only request to stop that exists on every platform.
///
/// Listening starts with the first call of [`StopSignals::next`].
#[cfg(not(unix))]
struct StopSignals;

#[cfg(not(unix))]
impl StopSignals {
    fn listen() -> io::Result<Self> {
        Ok(Self)
    }

    /// Wait for the next Ctrl+C and return its name.
    async fn next(&mut self) -> io::Result<&'static str> {
        tokio::signal::ctrl_c().await?;
        Ok("Ctrl+C")
    }
}
