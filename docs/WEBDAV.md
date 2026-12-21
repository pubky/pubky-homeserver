# WebDAV

A homeserver can serve each user's public folder as a read-only WebDAV share:

```text
https://<homeserver>/dav/<user-key>/pub/
```

The share holds the same files as `/storage/<user-key>/pub/`. Anyone can read
and list them without signing in, from a file manager, a sync tool such as
rclone, or a browser.

The share is off by default. Turn it on with `[drive] webdav = true`.
`/info` doesn't list it, so a client can't discover whether a homeserver
serves it.

The share is experimental. It can't list a folder with more than 1,000
entries, it hasn't been run against a Google Cloud Storage bucket yet, and of
the common WebDAV clients only rclone has been tested.

The admin server has a separate, read-write `/dav` share of every drive behind
the admin password. See the [Admin API](../pubky-homeserver/openapi-admin.yml).

## What the share serves

- Only `/pub/` and the paths inside it. Any other path under a user, including
  the drive root and `/priv/`, returns `404`.
- A path that names no user, or that climbs out of the user's drive with `..`,
  returns `400`.
- Only what `/storage` serves. A file or folder the homeserver has no record
  of returns `404`, even if a leftover copy remains in the storage backend.
- A user's `/pub/` always exists. With no public files yet, it mounts as an
  empty folder. For a key the homeserver has no user for, it returns `404`.
- The share ignores sessions. A signed-in owner sees the same files as everyone
  else.

## Methods

| Method | Result |
| --- | --- |
| `OPTIONS` | `DAV: 1` and the methods the path takes in `Allow`. Answered for any path under a valid user. |
| `GET`, `HEAD` | A file. A single byte range and conditional requests are supported. |
| `PROPFIND` | A file's properties, or a folder listing. |
| Other WebDAV methods | `405` with `Allow: OPTIONS, GET, HEAD, PROPFIND`. |
| Unknown methods | `501`. |

- A folder has no index page. `GET` or `HEAD` on a folder returns `405` with
  `Allow: OPTIONS, PROPFIND`.
- `PROPFIND` lists one level. A request without `Depth` is treated as
  `Depth: 1`, and `Depth: infinity` returns `501`.
- `PROPFIND` on a folder with more than 1,000 entries returns `507` and lists
  nothing. See [Limitations](#limitations).
- A request body is limited to 8 KiB (`413` beyond that) and must arrive within
  30 seconds (`408` after that). A `PROPFIND` body returns `400`
  if it contains a `DOCTYPE`, nests elements more than 8 deep, holds more than
  128 elements, or has more than 16 namespaces in scope on one element. File
  managers and sync clients send far less.
- A `Range` header that names more than one range is ignored, and the whole
  file is returned with `200`.
- The WebDAV `If` header is ignored. `If-None-Match` and `If-Modified-Since`
  are not affected.
- `DAV: 1` means the share takes no locks, which is how a file manager knows to
  mount it read-only.

## Differences from `/storage`

- The content type is guessed from the file name's extension, not the one
  stored at upload. A file without an extension is served as
  `application/octet-stream`.
- `ETag` and `Last-Modified` come from the storage backend, not from the
  homeserver's record of the file. Don't reuse a validator from one route in a
  conditional request on the other.
- A download whose file is replaced before its first byte is read breaks off
  rather than mixing two versions. Retry it. The filesystem backend reports no
  `ETag`, so there this is caught only when the new file is too short to fill
  the response. A range that the new file still covers is served from the new
  file, so check `Last-Modified`, or send it as `If-Range`, before you resume a
  download.
- Range requests work on `/dav`, one range at a time.
- `/dav` never lists a folder in response to `GET`.

## Browsers

Every response allows any origin and never allows credentials, so a web app can
read the share with `fetch` but can't send the session cookie. A CORS preflight
is answered with `204` and allows whichever request headers it asks for.

With `cors_headers = false`, `/dav` sends no CORS headers and doesn't answer
preflights, like the other routes. See [CORS](deploy/cors.md) for what the
reverse proxy must then do.

## Rate limits

Path rate limits match the storage path a request reads, as they do for
`/storage`. A rule for `/pub/**` covers the same files on both routes, and a
`/dav/<user-key>/pub/a%20b` request matches `/pub/a b`.

One `PROPFIND` lists a whole folder, however large, so the default
configuration limits listings to 120 requests per minute per IP:

```toml
[[drive.rate_limits]]
path = "/pub/**"
method = "PROPFIND"
quota = "120r/m"
key = "ip"
```

Declaring any `[[drive.rate_limits]]` in your configuration replaces the
defaults. If you declare your own, add this rule to them. The homeserver logs
a warning at startup when WebDAV is enabled and no `PROPFIND` rule covers
`/pub/` and the folders beneath it.

The bandwidth limits in `[default_quotas]` also apply. A client's read
allowance on `/dav` is counted separately from its allowance on `/storage`.
No bandwidth limit is set by default. To bound what an anonymous client can
download, set `unauthenticated_ip_rate_read` in `[default_quotas]`.

## Limitations

- A folder with more than 1,000 entries can't be listed: `PROPFIND` on it
  returns `507`. Its files are still served by name, and `/storage` lists it
  in pages. Listings aren't paginated, and anyone can ask for one, so the
  limit keeps the cost of a listing to a few requests to the storage backend,
  however large the folder. The listing is refused whole, not cut short,
  because a sync client deletes its copies of files a listing leaves out.
  If the storage backend fails while the folder is counted, the answer is
  `500`.
  [Issue #656](https://github.com/pubky/pubky-homeserver/issues/656) tracks
  lifting the limit.
- A listing can still come back short or empty with a `207`: when the storage
  backend fails partway through it, or when a folder grows past 1,000 entries
  while it is being listed.
- The share hasn't been run against a Google Cloud Storage bucket yet. Check
  what a listing costs there before you rely on it: every request to the
  bucket is billed.
- A folder listing comes from the storage backend. After a failed delete it
  can still name a file or an empty folder that is gone; reading that entry
  returns `404`.
- Under a [website](WEBSITES.md) `Host`, `/dav/...` reaches the share, not the
  site, so a site can't use `dav` as a top-level folder.
