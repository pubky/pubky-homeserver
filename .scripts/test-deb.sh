#!/bin/bash
# -------------------------------------------------------------------------------------------------
# Installs the Debian packages that build-deb.sh made on this machine, and checks that the
# homeserver runs and keeps its identity over a restart.
#
# For CI runners and other disposable machines: it installs system packages and does not remove
# them. Needs systemd and sudo.
# -------------------------------------------------------------------------------------------------

set -euo pipefail

cd "$(dirname "$0")/.."

if [ -e /var/lib/pubky-homeserver ] || [ -e /etc/systemd/system/pubky-homeserver.service ]; then
    echo "This machine already has a homeserver. Run this on a disposable machine." >&2
    exit 1
fi

# Waits for the homeserver to answer and prints its public key.
public_key() {
    curl -sSf --retry 30 --retry-delay 1 --retry-connrefused \
        http://127.0.0.1:6288/info -H "X-Admin-Password: admin" | jq -er .public_key
}

trap 'echo "FAILED. The homeserver log:" >&2; sudo journalctl -u pubky-homeserver --no-pager | tail -50 >&2' ERR

# GitHub's runners come with PostgreSQL installed but stopped.
sudo systemctl start postgresql 2>/dev/null || true
sudo apt-get update -qq
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y \
    ./target/github-release/pubky-homeserver_*_"$(dpkg --print-architecture)".deb \
    ./target/github-release/pubky-homeserver-postgres_*_all.deb
BEFORE=$(public_key)

sudo systemctl restart pubky-homeserver
AFTER=$(public_key)
[ "$BEFORE" = "$AFTER" ]

echo "The packages work. Homeserver: $AFTER"
