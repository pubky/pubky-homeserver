# Pubky Homeserver

A homeserver for Pubky. Stores and serves user data via HTTP APIs with public-key authentication.

For standalone deployment, see the [install guide](../docs/INSTALL.md).

## Development

Run the homeserver directly from the source tree:

```bash
cargo run -p pubky-homeserver -- --data-dir ~/.pubky
```

See [config.sample.toml](config.sample.toml) for all configuration options.

### Client compatibility

When an SDK change requires homeserver behavior that older versions do not
support, such as a new endpoint, add a stable feature identifier to the client
`GET /info` response. SDKs must check it before using the new behavior and
ignore unknown identifiers.

## API Specifications

- [Client API](openapi-client.yml) — user authentication, tenant storage, and event feeds.
- [Admin API](openapi-admin.yml) — homeserver administration and WebDAV operations.

## Architecture

- [PKARR republishing](../docs/REPUBLISHING.md) — cache-first resolution, network fallback, and retry behavior.
- [Storage-addressing migration](../docs/STORAGE_ADDRESSING_MIGRATION.md) — adoption metrics, migration clock, and legacy-removal review.
- [Websites](../docs/WEBSITES.md) — static sites served from `/pub/website/` by `Host`.
- [Inbox](../docs/INBOX.md) — small pings to this homeserver's users; see also
  [its spam and abuse resistance](../docs/inbox-spam-resistance.md).
- [CORS](../docs/deploy/cors.md) — CORS headers from the homeserver or a reverse proxy.
- [WebDAV](../docs/WEBDAV.md) — read-only WebDAV share of each user's public folder.

## Library Usage

Use the homeserver as a library in other crates or for testing.

```toml
[dependencies]
pubky-homeserver = "0.x"  # replace with the latest version
```

`HomeserverApp` starts the full server stack (client server, admin server, metrics server, DHT republishers):

```rust
use pubky_homeserver::HomeserverApp;
use std::path::PathBuf;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let app = HomeserverApp::start_with_persistent_data_dir_path(
        PathBuf::from("~/.pubky")
    ).await?;

    println!("Homeserver HTTP: {}", app.icann_http_url());
    println!("Homeserver Pubky TLS: {}", app.pubky_url());

    if let Some(admin) = app.admin_server() {
        println!("Admin server: http://{}", admin.listen_socket());
    }

    tokio::signal::ctrl_c().await?;
    // Let the requests in flight finish before the process exits.
    app.shutdown().await;
    Ok(())
}
```

For testing, use `AppContext::new_ephemeral` to run on a temporary data directory and a throwaway database, both cleaned up after use. The database is created on the Postgres server given as the third argument, else the one in `TEST_PUBKY_CONNECTION_STRING`, else `localhost:5432`. Enable the `testing` feature:

```toml
[dev-dependencies]
pubky-homeserver = { version = "0.x", features = ["testing"] }
pubky-common = "0.x"
```

```rust,ignore
use pubky_homeserver::{AppContext, ConfigToml, HomeserverApp};
use pubky_common::crypto::Keypair;

let config = ConfigToml::default_test_config();
let context = AppContext::new_ephemeral(config, Keypair::random(), None).await.unwrap();
let app = HomeserverApp::start(context).await.unwrap();
```

### Binary

See [Install and Run Pubky Homeserver](../docs/INSTALL.md) for full setup instructions.

```bash
pubky-homeserver --data-dir ~/.pubky
```

## Storage

`/pub/` is public; `/priv/` requires an authenticated session and a covering
capability. See [Private Storage](../docs/PRIVATE_STORAGE.md) for the full contract.
Files can be locked for read-modify-write cycles with WebDAV `LOCK`/`UNLOCK`.

`QUERY /storage`, with one `pubky://` URI per line of the body, reads many
small public files in one request, for any users on the homeserver. Each file
reports its own status, and `[drive.batch_read]` sets the limits. See the
[Client API](openapi-client.yml).

## Caching and Proxies

Private file reads (`GET`/`HEAD` with a `200` or `304`) are sent with
`Cache-Control: private, no-cache`: the caller's own browser may keep the file
but must revalidate it with the `ETag` before reusing it, so an unchanged file
is not downloaded again. Every other private response (errors, directory
listings, `/events-stream`) is `no-store`. Shared caches never store either:

- `/storage/{user_z32}/priv/...` responses vary on `Authorization` and
  `Cookie`. The owner is part of the URL, so `pubky-host` is not part of the
  cache key.
- Deprecated `/priv/...` responses and `/events-stream` vary on
  `pubky-host`, `Authorization`, and `Cookie`.

Public files remain cacheable. `/storage/{user_z32}/pub/...` responses do not
vary on `pubky-host`; deprecated `/pub/...` responses still do.

This is a deliberate tradeoff. `no-cache` keeps private file bodies on the
browser's disk, where `no-store` never put them, and nothing clears them at
sign-out: the homeserver does not send `Clear-Site-Data`, because it would
evict the browser's whole cache for the homeserver origin, public files of
every user included. The retained copy is only useful within the session that
fetched it. The response varies on `Cookie`, so a later session cannot select
the entry and downloads the file again, and the revalidation itself fails
without a session. After sign-out the copy is pure exposure on a shared
machine until the browser evicts it. Clients that care can clear the browser
cache themselves, or read private files with `cache: 'no-store'` and forgo
the saving.

Note: CORS preflight `OPTIONS` is handled upstream by the CORS layer or the
reverse proxy (see [CORS](../docs/deploy/cors.md)) and carries no private body.
