# Post-Setup

Common verification, production, and troubleshooting steps that apply to all deployment methods.

## Verification

### Find Your Public Key

The remaining checks need your homeserver's public key. The admin API binds to localhost, so run this from the server itself:

```bash
# Use your configured admin password. Default is "admin".
curl -s "http://127.0.0.1:6288/info" -H "X-Admin-Password: admin"
```

The response is JSON — look for the `public_key` field.

### Check PKARR Record

Look up your public key on [pkdns.net](https://pkdns.net/).
Check for the configured `icann_domain` and, when `publish_pubky_tls` is
enabled, the server's public IP address.

For a more thorough check, resolve the record from the DHT directly using the `resolve` example from the [pkarr](https://github.com/pubky/pkarr) repository:

```bash
cargo run --example resolve <homeserver-public-key>
```

This prints the records and timings for cold, cached and network-only lookups.
With direct publication enabled, look for a priority-1 `HTTPS` record and
an `A` or `AAAA` record for the server's public address. A configured domain
has a priority-10 `HTTPS` record. For a tunnel-only setup, follow the
[domain-only packet check](cloudflare-tunnel.md#check-the-signed-packet).

### Check Pubky TLS

> **Note:** This only applies if your deployment supports Pubky TLS (port 6287 is publicly reachable). If you deployed with a [Cloudflare Tunnel](cloudflare-tunnel.md), skip this step.

From a separate machine with the [pkarr](https://github.com/pubky/pkarr) repository cloned:

```bash
cargo run --features=reqwest-builder --example http-get https://<homeserver-public-key>
```

A successful response prints `Pubky Homeserver`.

## Production Notes

- Back up the homeserver's state regularly:
  - The keypair at `~/.pubky/secret` — this is the homeserver's identity. If lost, the server cannot be recovered.
  - User data — by default stored in `~/.pubky/data/files` (depends on `storage.type`).
    Uploads in progress are staged in `~/.pubky/data/files-tmp`, which needs no backup.
    If you keep user data on its own volume, mount `~/.pubky/data`, not `data/files`.
  - The PostgreSQL database.
- Change the default admin password in `[admin].admin_password`.

## Troubleshooting

### PKARR record missing or incorrect

Verify `icann_domain` (and `public_ip` if set) in `~/.pubky/config.toml`. After updating, restart the homeserver and allow a few minutes for the DHT record to propagate.

### Pubky TLS connections time out

Verify that port 6287 is open in your firewall and that the homeserver is listening on `0.0.0.0:6287`, not `127.0.0.1:6287`. Check with:

```bash
sudo ss -tlnp | grep 6287
```

### Proxy requests fail or return 502

Check that Caddy sends `proxy_protocol v2` and the homeserver's
`icann_client_identity` uses `proxy_protocol` mode with the proxy's TCP address
in `trusted_proxies` (`127.0.0.1/32` for these guides). A missing preface or
untrusted peer causes `Rejected connection during client identification`.
HTTP requests without a PROXY preface also fail on this listener.

Cloudflare Tunnel requires
[HTTP header mode](../DEPLOY.md#client-addresses-and-rate-limits) with
`CF-Connecting-IP` and the connector's TCP source address in `trusted_proxies`,
as set up in the [Cloudflare Tunnel guide](cloudflare-tunnel.md#configure-the-homeserver).
In header mode, an untrusted peer is disconnected before HTTP processing;
missing, duplicate, or invalid header values return `400 Bad Request`.
