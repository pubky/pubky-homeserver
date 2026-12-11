//! Graceful shutdown of a listener that `axum_server` serves on its own task.

use std::net::SocketAddr;
use std::time::Duration;

use axum_server::Handle;
use tokio::task::JoinHandle;

/// Stop the listener behind `handle` from accepting connections and wait for
/// `serve_task`, the task that serves it, to end.
///
/// Requests in flight get `grace` to finish. Idle connections close at once,
/// and connections still open after `grace` are closed with their requests
/// unfinished. Call this at most once for each listener.
pub(crate) async fn drain_listener(
    handle: &Handle<SocketAddr>,
    serve_task: &mut JoinHandle<()>,
    grace: Duration,
) {
    handle.graceful_shutdown(Some(grace));
    if let Err(error) = serve_task.await {
        tracing::error!(?error, "Listener task failed while shutting down");
    }
}
