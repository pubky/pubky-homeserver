# CORS

Browser apps call the homeserver from their own origin, so every response
they read needs CORS headers. By default, the homeserver sends them and
allows browser apps on every origin. The [deployment guides](../DEPLOY.md)
rely on this default, so their reverse proxies add no CORS headers.

Only one layer can send the headers. If your reverse proxy adds them too,
browsers receive each header twice and reject the response. To fix this,
do one of the following:

- Remove the CORS headers from the reverse proxy. The homeserver needs no
  change.
- Turn off the homeserver's CORS headers and
  [handle CORS in the reverse proxy](#handle-cors-in-the-reverse-proxy).

## Handle CORS in the reverse proxy

The reverse proxy takes over everything the homeserver did. The steps say
what the proxy must send, not how, because the configuration depends on your
proxy.

1. In the homeserver's `config.toml`, turn off the built-in CORS headers:

   ```toml
   [drive]
   cors_headers = false
   ```

1. Restart the homeserver. See [Run](../INSTALL.md#run) in the install guide.
   The homeserver now sends no CORS headers and doesn't answer preflights.

1. Configure the proxy to answer every `OPTIONS` request itself with
   `204 No Content`, without passing the request on.

1. Configure the proxy to add these headers:

   | Header | Value | Add to |
   | --- | --- | --- |
   | `Access-Control-Allow-Origin` | The request's `Origin` | Every response |
   | `Access-Control-Allow-Credentials` | `true` | Every response |
   | `Access-Control-Expose-Headers` | `Retry-After, Pubky-Next-Cursor, Pubky-Page-Limit, Lock-Token, Timeout` | Every response |
   | `Vary` | `Origin, Access-Control-Request-Method, Access-Control-Request-Headers` | Every response |
   | `Access-Control-Allow-Methods` | The request's `Access-Control-Request-Method` | Preflights |
   | `Access-Control-Allow-Headers` | The request's `Access-Control-Request-Headers` | Preflights |

   - Include error responses, which some proxies skip by default.
   - Keep any `Vary` header from the homeserver. Add the values to it or
     send them as a second `Vary` header.
   - Mirror the request's values instead of sending `*`. Apps on SDK 0.16
     and earlier, and apps that use the deprecated cookie session, send
     credentials, and browsers don't accept `*` together with
     `Access-Control-Allow-Credentials: true`.
   - Name every exposed header. Without this list, the browser SDK can't
     read the wait time on a `429 Too Many Requests`, reads only the first
     page of the grant list, and fails to lock files.

1. Check a preflight and a normal request. Replace `YOUR_DOMAIN` with your
   homeserver's domain:

   ```bash
   # Preflight
   curl -si -X OPTIONS https://YOUR_DOMAIN/info \
     -H "Origin: https://app.example" \
     -H "Access-Control-Request-Method: PUT" \
     -H "Access-Control-Request-Headers: authorization"

   # Normal request
   curl -si https://YOUR_DOMAIN/info -H "Origin: https://app.example"
   ```

   Both responses carry each `Access-Control-*` header from the table
   exactly once, with `Access-Control-Allow-Origin: https://app.example`.
   The preflight is a `204 No Content` with
   `Access-Control-Allow-Methods: PUT` and
   `Access-Control-Allow-Headers: authorization`. If one of these headers
   appears twice, the homeserver still runs with `cors_headers = true`.
