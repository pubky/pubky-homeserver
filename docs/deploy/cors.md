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

1. In the homeserver's `config.toml`, turn off the built-in CORS headers:

   ```toml
   [drive]
   cors_headers = false
   ```

1. Restart the homeserver. See [Run](../INSTALL.md#run) in the install guide.
   The homeserver now sends no CORS headers and doesn't answer preflights.

1. Configure the proxy to answer preflights and to allow every origin,
   method, and request header. Two requirements are specific to the
   homeserver:

   - Send `Access-Control-Allow-Credentials: true`. Apps on SDK 0.16 and
     earlier, and apps that use the deprecated cookie session, send
     credentials. Browsers don't accept `*` together with credentials, so
     mirror the request's origin, method, and headers instead.
   - Send `Access-Control-Expose-Headers` with `Retry-After`,
     `Pubky-Next-Cursor`, `Pubky-Page-Limit`, `Lock-Token`, and `Timeout`.
     The browser SDK reads these headers.

   If the [WebDAV share](../WEBDAV.md) is on, two more apply to `/dav`:

   - Answer only real preflights, which carry
     `Access-Control-Request-Method`. Pass every other `OPTIONS` request to
     the homeserver. File managers send one to detect WebDAV and need the
     `DAV` header from its answer.
   - Add `DAV`, `Allow`, `ETag`, `Last-Modified`, `Content-Length`,
     `Content-Type`, `Content-Range`, `Accept-Ranges`, and `MS-Author-Via`
     to `Access-Control-Expose-Headers`. Browser WebDAV clients read these
     headers.

1. Check that responses carry each CORS header once. If a header appears
   twice, the homeserver still runs with `cors_headers = true`.

## WebDAV

The built-in CORS headers on `/dav` differ from the other routes: they allow
every origin with `Access-Control-Allow-Origin: *` and never allow
credentials, because the share is anonymous. The `cors_headers` setting
turns them off together with the others.
