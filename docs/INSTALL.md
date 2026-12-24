# Install and Run Pubky Homeserver

How to install, configure, and run a Pubky homeserver on Linux. Once it's running, see the [Deployment Guide](./DEPLOY.md) to make it publicly reachable via Pubky TLS and HTTPS.

Commands and package names assume a Debian-based system (Ubuntu, Debian, etc.), adapt as needed for other distributions.

> **Looking for something else?**
> See [Pubky Testnet](../pubky-testnet/README.md) for running a local development testnet and [Testing](./TESTING.md) for test databases and CI setup.

## Contents

- [Install the Homeserver](#install-the-homeserver)
    - [Debian Package](#debian-package) | [Release Binary](#release-binary) | [Build From Source](#build-from-source) ([Cargo](#build-a-binary-with-cargo) | [Docker](#build-a-docker-image))
  - [Initialise the Data Directory](#initialise-the-data-directory)
  - [Set Up PostgreSQL](#set-up-postgresql)
    - [Docker](#docker) | [Native](#native) | [Existing](#existing-instance)
  - [Configure the Homeserver with PostgreSQL](#configure-the-homeserver-with-postgresql)
  - [Run](#run)
    - [Docker](#docker-1) | [Native](#native-1) | [systemd Service](#systemd-service)
- [Next Steps](#next-steps)
- [Configuration](#configuration)
- [Troubleshooting](#troubleshooting)


## Install the Homeserver

Pick a version and platform from the [releases page](https://github.com/pubky/pubky-homeserver/releases). The commands below use these variables, so set them first:

```bash
PUBKY_VERSION=0.17.0
PUBKY_PLATFORM=linux-amd64  # or linux-arm64. Alternatively: osx-arm64, osx-amd64, windows-amd64
```

### Debian Package

The quickest way on Debian (12 or later) and Ubuntu (24.04 or later), for releases after v0.20.0 (set `PUBKY_VERSION` to one of those). It installs the homeserver as a systemd service with a PostgreSQL database, so you can skip the rest of the setup and continue with [Next Steps](#next-steps).

```bash
PUBKY_ARCH=$(dpkg --print-architecture)  # amd64 or arm64
PUBKY_RELEASE=https://github.com/pubky/pubky-homeserver/releases/download/v${PUBKY_VERSION}
curl -fLO ${PUBKY_RELEASE}/pubky-homeserver_${PUBKY_VERSION}_${PUBKY_ARCH}.deb
curl -fLO ${PUBKY_RELEASE}/pubky-homeserver-postgres_${PUBKY_VERSION}_all.deb
sudo apt install ./pubky-homeserver_${PUBKY_VERSION}_${PUBKY_ARCH}.deb ./pubky-homeserver-postgres_${PUBKY_VERSION}_all.deb
```

To upgrade, do the same with the new version.

The service runs as the system user `pubky-homeserver`. Where other guides say `~/.pubky`, the package uses:

| Path | Contents |
| --- | --- |
| `/etc/pubky-homeserver/config.toml` | The configuration. Run `sudo systemctl restart pubky-homeserver` after editing it. |
| `/var/lib/pubky-homeserver` | The server keypair (`secret`) and the users' files. |

Removing the packages, even with `apt purge`, keeps both directories and the database. Without `secret`, the homeserver's identity cannot be recovered.

#### Use your own database

Install only the first of the two packages. The homeserver then does not start until you set `database_url` in `/etc/pubky-homeserver/config.toml` (see [Set Up PostgreSQL](#set-up-postgresql)) and run:

```bash
sudo systemctl enable --now pubky-homeserver
```

#### Move an existing homeserver to the package

If you already run a homeserver with your own [systemd service](#systemd-service), installing the package leaves it alone. To switch to the package, keeping your identity, files and database:

1. Install only the `pubky-homeserver` package.

2. Stop your homeserver and remove its service file and binary:

   ```bash
   sudo systemctl disable --now pubky-homeserver
   sudo rm /etc/systemd/system/pubky-homeserver.service /usr/local/bin/pubky-homeserver
   sudo systemctl daemon-reload
   ```

3. Copy your data and configuration over:

   ```bash
   sudo cp -a ~/.pubky/. /var/lib/pubky-homeserver/
   sudo mv /var/lib/pubky-homeserver/config.toml /etc/pubky-homeserver/config.toml
   sudo ln -s /etc/pubky-homeserver/config.toml /var/lib/pubky-homeserver/config.toml
   sudo chown -R pubky-homeserver:pubky-homeserver /var/lib/pubky-homeserver /etc/pubky-homeserver/config.toml
   sudo chmod 700 /var/lib/pubky-homeserver
   sudo chmod 660 /etc/pubky-homeserver/config.toml
   ```

4. Start it, and check that the admin API reports the same public key as before:

   ```bash
   sudo systemctl enable --now pubky-homeserver
   curl -s "http://127.0.0.1:6288/info" -H "X-Admin-Password: admin"
   ```

Keep `~/.pubky` until you have checked that everything works.

### Release Binary

Download and extract the archive (requires `curl`; `sudo apt install curl`):

```bash
curl -LO https://github.com/pubky/pubky-homeserver/releases/download/v${PUBKY_VERSION}/pubky-homeserver-v${PUBKY_VERSION}-${PUBKY_PLATFORM}.tar.gz
tar -xf pubky-homeserver-v${PUBKY_VERSION}-${PUBKY_PLATFORM}.tar.gz
```

Place the binary on your `PATH`:

```bash
cp pubky-homeserver-v${PUBKY_VERSION}-${PUBKY_PLATFORM}/pubky-homeserver /usr/local/bin
```

Verify the install:

```bash
pubky-homeserver --version
```

### Build From Source

Install build dependencies:

```bash
sudo apt update && sudo apt install -y build-essential pkg-config libssl-dev git curl
```

Clone the repository:

```bash
git clone https://github.com/pubky/pubky-homeserver.git
cd pubky-homeserver
git checkout v${PUBKY_VERSION}
```

#### Build a binary with Cargo

Make sure you have the Rust toolchain installed and working.

<details>
<summary>How to Install the Rust Toolchain</summary>

Quick setup using [rustup](https://rustup.rs/) (recommended):

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
source ~/.cargo/env
```

For other methods, see the [Rust Install Guide](https://rust-lang.org/tools/install/).

</details>

Build and place the binary on your `PATH`:

```bash
cargo build --release -p pubky-homeserver
cp ./target/release/pubky-homeserver /usr/local/bin
```

Verify the install:

```bash
pubky-homeserver --version
```

#### Build a Docker image

Requires [Docker Engine](https://docs.docker.com/engine/install/).

Build the homeserver image using the [Dockerfile](../Dockerfile):

```bash
docker build -t pubky-homeserver .
```

Verify the image built correctly:

```bash
docker run --rm pubky-homeserver homeserver --version
```

For debug builds and testnet images, see [Docker build options](./TESTING.md#docker-build-options).

## Initialise the Data Directory

Create the data directory, default `config.toml`, and server keypair without starting the server or connecting to PostgreSQL:

```bash
pubky-homeserver init
```

With Docker:

```bash
docker run -it -v ~/.pubky:/root/.pubky pubky-homeserver homeserver init
```

> **Note:** The `init` subcommand is available from v0.10 onwards. On v0.9 or earlier, the data directory is created automatically on first run. Start the homeserver once (it will fail if PostgreSQL is not yet configured, but the directory, sample config, and keypair will already be written to `~/.pubky/`).

This creates `~/.pubky/` with a sample config and a fresh server keypair. To use a different path:

```bash
pubky-homeserver --data-dir /path/to/pubky-data init
```

## Set Up PostgreSQL

The homeserver requires a running PostgreSQL instance with an empty database.

> **Note:** The examples below use a simple password for quick local setup. If your server is public-facing then you may wish to use a strong password and review the [Docker security best practices](https://docs.docker.com/build/building/best-practices/#security).

### Docker

Requires [Docker Engine](https://docs.docker.com/engine/install/ubuntu/).

Start a PostgreSQL container with the `pubky_homeserver` database:

```bash
docker run --name pubky-postgres \
  --restart unless-stopped \
  -e POSTGRES_USER=postgres \
  -e POSTGRES_PASSWORD=postgres \
  -e POSTGRES_DB=pubky_homeserver \
  -p 127.0.0.1:5432:5432 \
  -v postgres-data:/var/lib/postgresql \
  -d postgres:18
```

### Native

Install PostgreSQL:

```bash
sudo apt update && sudo apt install -y postgresql
```

Start the server (not needed on systems with `systemd`, where PostgreSQL starts automatically):

```bash
pg_ctlcluster $(pg_lsclusters -h | awk '{print $1, $2}') start
```

Set a password and create the database:

```bash
sudo -u postgres psql -c "ALTER USER postgres PASSWORD 'postgres';"
sudo -u postgres createdb pubky_homeserver
```

Verify the connection:

```bash
psql "postgres://postgres:postgres@localhost:5432/pubky_homeserver" -c '\conninfo'
```

### Existing instance

Create a database on your existing PostgreSQL instance:

```bash
createdb -h <HOST> -U <USER> pubky_homeserver
```

Verify the connection:

```bash
psql "postgres://<USER>:<PASSWORD>@<HOST>:5432/pubky_homeserver" -c '\conninfo'
```

## Configure the Homeserver with PostgreSQL

Uncomment and set `database_url` in `~/.pubky/config.toml`. For the Docker and Native example setup above, it should look like:

```toml
[general]
database_url = "postgres://postgres:postgres@localhost:5432/pubky_homeserver"
```

Here's a handy sed command to edit as above:

```bash
sed -i 's|^# \[general\]|[general]|; s|^# database_url = .*|database_url = "postgres://postgres:postgres@localhost:5432/pubky_homeserver"|' ~/.pubky/config.toml
```

## Run

### Docker

```bash
docker run -d --name pubky-homeserver --restart unless-stopped --stop-timeout 30 --network=host -v ~/.pubky:/root/.pubky pubky-homeserver homeserver
```

`--network=host` lets the container reach PostgreSQL on the host and expose its endpoints. The volume mount shares the data directory (config and keypair) with the container. `--restart unless-stopped` ensures the homeserver starts automatically after a reboot. `--stop-timeout 30` gives the homeserver time to [finish requests in flight](#stopping-the-homeserver) when you stop the container. By default, Docker kills a container after 10 seconds.

Managing the container:

```bash
docker logs -f pubky-homeserver        # view logs
docker restart pubky-homeserver        # restart (e.g. after editing config.toml)
docker stop pubky-homeserver           # stop
```

### Native (foreground)

Start the homeserver in the foreground (useful for testing, does not survive reboots):

```bash
pubky-homeserver
```

Press `Ctrl+C` to stop. For production use, set up a [systemd service](#systemd-service) instead.

### systemd Service

systemd is available on most Linux distributions. It runs the homeserver in the background, starts it on boot, and restarts it automatically on failure.

Create a service file:

```bash
sudo nano /etc/systemd/system/pubky-homeserver.service
```

Paste the following, replacing `YOUR_USER` in both lines with your Linux username (the output of `whoami`):

```ini
[Unit]
Description=Pubky Homeserver
# Use postgresql.service if you installed Postgres natively,
# or docker.service if you run Postgres in Docker.
After=network-online.target postgresql.service
Wants=network-online.target

[Service]
# Path to the pubky-homeserver binary. The --data-dir flag tells it where
# to find config.toml and the keypair (defaults to ~/.pubky).
ExecStart=/usr/local/bin/pubky-homeserver --data-dir /home/YOUR_USER/.pubky
# The OS user that the homeserver process runs as
User=YOUR_USER
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
```

Enable and start the service:

```bash
sudo systemctl daemon-reload
sudo systemctl enable pubky-homeserver
sudo systemctl start pubky-homeserver
```

Managing the service:

```bash
systemctl status pubky-homeserver              # check status
sudo systemctl restart pubky-homeserver        # restart (e.g. after editing config.toml)
journalctl -u pubky-homeserver -f              # view logs
sudo systemctl stop pubky-homeserver           # stop
```

### Stopping the homeserver

`docker stop`, `systemctl stop`, and `Ctrl+C` all stop the homeserver the same way. When the homeserver receives `SIGTERM` or `SIGINT`, it:

1. Stops accepting new connections.
2. Gives requests in flight up to 25 seconds to finish. Live event streams end at once.
3. Closes the connections that are still open, and exits with status 0.

To stop the homeserver without waiting, send the signal a second time, for example by pressing `Ctrl+C` again. A signal that arrives while the homeserver is still starting also stops it without waiting.

If another tool supervises the homeserver, let it wait at least 30 seconds before it kills the process. systemd waits 90 seconds and Kubernetes 30 seconds by default, so they need no change.
 
## Next Steps

Once the homeserver is running, the default endpoints are:

| Endpoint | Default |
| --- | --- |
| Public HTTP API | `http://127.0.0.1:6286` |
| Pubky TLS API | `127.0.0.1:6287` |
| Admin API | `http://127.0.0.1:6288` |

- **Generate a signup token** — standalone homeservers require signup tokens by default. Use the admin API to generate one:

  ```bash
  curl -X GET "http://127.0.0.1:6288/generate_signup_token" \
    -H "X-Admin-Password: admin"
  ```

- **Try the examples** — the [`examples/`](../examples/) directory contains runnable examples for key generation, signup, storage, auth flows, and more. When running against your own homeserver (rather than a local testnet), omit the `--testnet` flag.
- **Tweak the configuration** — see [Configuration](#configuration) below for settings you may want to adjust.
- **Deploy publicly** — to make your homeserver reachable from the internet, see the [Deployment Guide](./DEPLOY.md).

## Configuration

The generated `config.toml` works out of the box for local use. Here are a few settings you may want to adjust:

| Setting | Purpose | Default |
| --- | --- | --- |
| `general.database_url` | PostgreSQL connection string. | `postgres://localhost:5432/pubky_homeserver` |
| `general.signup_mode` | `"open"` or `"token_required"`. | `"token_required"` |
| `storage.type` | Storage backend: `file_system`, `google_bucket`, or `in_memory`. | `file_system` |
| `admin.admin_password` | Password for the admin API. | `"admin"` |

The full list of options is documented in [`pubky-homeserver/config.sample.toml`](../pubky-homeserver/config.sample.toml).

## Troubleshooting

### `database "pubky_homeserver" does not exist`

Create the database. With a native PostgreSQL install:

```bash
createdb -h <HOST> -U <USER> pubky_homeserver
```

Or if PostgreSQL is running in Docker:

```bash
docker exec pubky-postgres createdb -U postgres pubky_homeserver
```

Or update `[general].database_url` in `~/.pubky/config.toml` to point at an existing database.

### PostgreSQL Connection Refused

Check that the `host` and `port` in `general.database_url` match where PostgreSQL is actually listening.

**1. Is PostgreSQL running?**

Native install:

```bash
pg_isready
```

Docker:

```bash
docker exec pubky-postgres pg_isready
```

If it reports "no response" then start or restart PostgreSQL.

**2. Can you connect with the configured credentials?**

Test the exact connection string from your `config.toml`. With a native install:

```bash
psql "postgres://postgres:postgres@localhost:5432/pubky_homeserver" -c '\conninfo'
```

If PostgreSQL is running in Docker:

```bash
docker exec pubky-postgres psql -U postgres -d pubky_homeserver -c '\conninfo'
```

If this fails with "password authentication failed", check the username and password. If it fails with "connection refused", PostgreSQL may be listening on a different address or port - check `listen_addresses` and `port` in `postgresql.conf`.

### Invalid Configuration

Compare your config with [`pubky-homeserver/config.sample.toml`](../pubky-homeserver/config.sample.toml). If the config was generated on first run, the file is safe to edit in place.
