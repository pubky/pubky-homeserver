use std::io;
use std::path::PathBuf;

use anyhow::Result;
use clap::{Parser, Subcommand};
use pubky_homeserver::{tracing::init_tracing_logs_if_set, HomeserverApp, PersistentDataDir};
#[cfg(unix)]
use tokio::signal::unix::{signal, SignalKind};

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

            tracing::info!("Pubky Homeserver version {}", env!("CARGO_PKG_VERSION"));
            tracing::info!("Use data directory: {}", args.data_dir.display());
            let server = HomeserverApp::start_with_persistent_data_dir_path(args.data_dir).await?;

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
            let signal = stop_signal().await?;

            tracing::info!("Received {signal}. Shutting down Homeserver");
            tokio::select! {
                () = server.shutdown() => tracing::info!("Homeserver stopped"),
                signal = stop_signal() => {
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

/// Wait for a signal that asks the homeserver to stop, and return its name.
///
/// Ctrl+C sends `SIGINT`. `systemd`, Docker, and Kubernetes send `SIGTERM` to
/// stop a service.
#[cfg(unix)]
async fn stop_signal() -> io::Result<&'static str> {
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminate = signal(SignalKind::terminate())?;
    tokio::select! {
        _ = interrupt.recv() => Ok("SIGINT"),
        _ = terminate.recv() => Ok("SIGTERM"),
    }
}

/// Wait for Ctrl+C, the only request to stop that exists on every platform.
#[cfg(not(unix))]
async fn stop_signal() -> io::Result<&'static str> {
    tokio::signal::ctrl_c().await?;
    Ok("Ctrl+C")
}
