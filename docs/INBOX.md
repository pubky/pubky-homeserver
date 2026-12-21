# Inbox

> [!WARNING]
> The inbox is experimental. Expect breaking changes to the HTTP API, the SDK,
> and the `[inbox]` configuration in any release, without a migration path.
> Pending pings might not survive an upgrade.

Apps create inboxes in their users' storage on the homeserver. Other users send
small pings to an inbox, and the recipient's apps fetch and acknowledge them.
This guide is for application developers who send and receive pings. For exact
request and response formats, see the `Inbox` routes in
[`openapi-client.yml`](../pubky-homeserver/openapi-client.yml). For how the
limits protect recipients and the homeserver, see
[inbox-spam-resistance.md](inbox-spam-resistance.md). For a runnable example
web app, see [pubky-inbox-demo](https://github.com/pubky/pubky-inbox-demo).

A homeserver advertises the inbox as `inbox` in `GET /info`. Operators can
turn it off with `[inbox] enabled = false`. A homeserver without the inbox has
no inbox routes: requests to them fail with other errors than the ones in
[Handle errors](#handle-errors).

## What a ping is

A ping is a small signal that tells the recipient the sender has something new
for them. It usually points to where the new content is, for example a file on
the sender's homeserver. One ping can announce many new items.

Every ping goes to an **inbox**, a directory in the recipient's storage such as
`/pub/example.com/chat/`, and has an optional **payload** of at most 512 bytes.
The homeserver never interprets the payload or fetches what it points to. It
stores the payload as you send it, so encrypt it if it's private; see
[Encrypt private payloads](#encrypt-private-payloads).

The inbox keeps a ping until one of these happens:

- The recipient acknowledges it.
- The sender replaces it with a newer ping to the same inbox.
- The recipient deletes the inbox.
- It expires. The sender chooses when; see [Choose an expiry](#choose-an-expiry).

Keep these delivery rules in mind:

- **Pings aren't part of the user's data yet.** For now they stay on the
  homeserver that received them: they aren't in the events stream, so backups
  and mirrors don't include them, and they don't move with the user to another
  homeserver. The `.inbox` file does. How pings sync between homeservers will
  be decided later. Until then, write what must last to the user's storage
  when your app handles a ping.
- **A successful send means the ping is stored**, not that the recipient read it.
- **Delivery is at least once.** Reading doesn't remove pings, so your
  application can receive the same ping more than once.
- **Each sender has at most one pending ping per inbox.** A newer ping replaces
  the pending one, so the recipient gets the latest version and might never see
  the replaced one.
- **Acknowledging removes a ping for every device** of the recipient; see
  [Run one receiver at a time](#run-one-receiver-at-a-time).

## Create an inbox

An inbox is a directory in the user's storage that contains a file named
`.inbox`. The file is a marker: while it exists, the inbox exists, and the
homeserver accepts pings for that directory. Its content is ignored.

```text
/pub/example.com/chat/.inbox    makes /pub/example.com/chat/ an inbox
```

Creating an inbox writes the marker file. Your app needs `w` on the directory,
as for any other file it writes there:

```js
await session.inbox.create("/pub/example.com/chat/");
```

In Rust, use `session.inbox().create("/pub/example.com/chat/")`. The directory
must be under `/pub/` or `/priv/` and end in `/`.

An inbox stays until you delete it, also while your app isn't running, and
keeps receiving pings. Create it once, for example when the user first signs
in. Creating an inbox that exists keeps its pings.

Pings aren't files. They don't appear in the directory or in the events
stream, and you read them through the inbox API; see
[Receive pings](#receive-pings).

### Delete an inbox

Delete an inbox only when your app won't receive there anymore. Deleting
removes the marker file, and the homeserver deletes the inbox's pending pings
with it. Senders then get `404 inbox_not_found`.

```js
await session.inbox.delete("/pub/example.com/chat/");
```

Don't delete an inbox when your app stops or the user signs out: the pings
that would have waited for the next start are lost.

Deleting the `.inbox` file any other way, for example with a storage `DELETE`,
deletes the inbox in the same way.

### Use several inboxes

An app can create several inboxes, one per purpose, for example one for chat
messages and one for follow requests. The path of each `.inbox` file can be at
most 255 bytes. The SDKs refuse to create an inbox with a longer one, because
it could never receive a ping.

### Who can use an inbox

The homeserver checks every inbox action as if it were a read or write of the
inbox's `.inbox` file. A capability on a directory covers the files in it, so
`/pub/example.com/:rw` covers every inbox under `/pub/example.com/`.

| Action | Whose grant | Capability on the `.inbox` file |
| --- | --- | --- |
| Create or delete the inbox | Recipient's | `w` |
| Send a ping to it | Sender's | `w` |
| Fetch its pings | Recipient's | `r` |
| Acknowledge its pings | Recipient's | `w` |

So an app sees only the pings in inboxes its grant covers, never another
app's. An app with only `r` can fetch but not acknowledge, so it can't drop
pings another app still has to process. Run your receive loop with `rw`, or its
pings stay pending until they expire.

### Keep an inbox private

Anyone can tell whether an inbox exists by sending a ping to it: an inbox
accepts it, any other directory returns `404 inbox_not_found`. This holds for
`/priv/` as well. Under `/pub/`, the `.inbox` file is also publicly listed, like
every other file there.

For an inbox that only your contacts should know about, create it in a directory
with a random name, such as `/priv/example.com/inbox-k3j9x2/`, and share the
directory with them privately.

## Who talks to which homeserver

Pings live on the **recipient's** homeserver:

- **Receiving** uses your own homeserver and your normal grant session from the
  Pubky sign-in flow. Signing out or revoking the grant also ends inbox access.
- **Sending** uses the recipient's homeserver, which usually isn't yours. You
  need no account or session there: your app signs each ping with its grant,
  and the recipient's homeserver verifies the signature.

A homeserver accepts pings only for its own users' inboxes. Sending to
anyone else, to a directory without an inbox, or to a disabled user fails
with `404 inbox_not_found`. Disabled users can still fetch and acknowledge the
pings they have, and delete inboxes, but can't create new ones.

## Receive pings

Receive with your grant session. A fetch reads one inbox: pass the inbox's
directory, and get its pending pings, oldest first, at most 100 at a time:

```js
const pings = await session.inbox.fetch("/pub/example.com/chat/", { waitSeconds: 25 });
```

With `waitSeconds`, a fetch that has no ping to return waits up to that long
for one, and returns an empty list if none arrives. The maximum is 25 seconds:
in the SDKs, `Inbox.maxWaitSeconds()` in JavaScript and `MAX_INBOX_FETCH_WAIT`
in Rust.

A fetch that has a ping to return never waits. Pings you haven't acknowledged
count, so a waiting fetch doesn't wait for new pings while old ones are
pending; see [Run a receive loop](#run-a-receive-loop).

A fetch that waits needs a client that lets it:

- **Request timeout:** the SDKs give a waiting fetch at least its wait plus 10
  seconds, even if your client's request timeout is shorter. A longer client
  timeout, or none, stays as it is.
- **Read timeout, Rust only:** a client's read timeout also runs while the
  homeserver waits, and a fetch can't extend it. Set it to at least the wait
  plus 10 seconds, or wait less. Otherwise the fetch fails at once with a
  validation error that says so.
- **Your own HTTP client:** set its timeouts above the wait.

If your app has several inboxes, fetch each one on its own; see
[Receive from several inboxes](#receive-from-several-inboxes).

A received ping looks like this:

```js
{
  sender: "8pinxxgqs41n4aididenw5apqp1urfmzdztr8jt4abrkdn435ewo",
  inbox: "/pub/example.com/chat/",
  payload: "<the sender's payload>", // null if the ping has none
  revision: "1b4e28ba-2fa1-4d3b-a3f5-ef19b5a7633b",
  cursor: "1796207400123456:42",
  receivedAt: "2026-12-02T10:30:00Z",
  expiresAt: "2026-12-09T10:30:00Z",
}
```

- `sender` is the sender's public key in z-base-32.
- `revision` identifies this version of the ping. When the sender replaces the
  ping, the new one has another revision.
- `cursor` is the ping's position in the order its inbox returns pings in; see
  [Read past unacknowledged pings](#read-past-unacknowledged-pings).
- `expiresAt` is rounded down to the second, so a fetch can still return a
  ping for up to a second after it.

Fetching doesn't remove pings. Until you acknowledge them, the next fetch
returns the same pings.

### Run a receive loop

Fetch the pings after the last one you received, handle each, and acknowledge
the ones you're done with:

```js
async function receivePings(session, inbox, handle) {
  let after; // Undefined starts at the oldest pending ping.
  while (true) {
    const pings = await session.inbox.fetch(inbox, {
      waitSeconds: Inbox.maxWaitSeconds(),
      after,
    });
    const done = [];
    for (const ping of pings) {
      if (await handle(ping)) done.push(ping);
    }
    if (done.length > 0) await session.inbox.acknowledge(done);
    if (pings.length > 0) after = pings.at(-1).cursor;
  }
}
```

`handle` is your application's code. Typically, it fetches the content the ping
points to. It returns whether the ping can be acknowledged; see
[When to acknowledge](#when-to-acknowledge). It must be safe to repeat, because
a ping can arrive more than once, for example when your app stops between
handling a ping and acknowledging it.

Pass `after`, even if you acknowledge every ping today. Without it, one ping
that stays unacknowledged makes every fetch return at once with the same
pings, and the loop repeats without a pause until the homeserver answers
`429 rate_limited`.

Two things this loop leaves to you:

- **A ping that `handle` declines isn't fetched again by this loop,** because
  `after` has moved past it. To retry such pings, fetch without `after` from
  time to time, for example every few minutes, or when the reason for
  declining is gone.
- **If `handle` or a request throws, the loop ends.** The pings it handled in
  that round aren't acknowledged, so they arrive again. Catch errors, wait as
  [Handle errors](#handle-errors) describes, and continue.

In Rust:

```rust
let mut after = None;
loop {
    let options = InboxFetchOptions {
        wait: Some(MAX_INBOX_FETCH_WAIT),
        after: after.clone(),
        ..Default::default()
    };
    let pings = session.inbox().fetch("/pub/example.com/chat/", options).await?;
    // Handle the pings. This example is done with all of them.
    session.inbox().acknowledge(&pings).await?;
    if let Some(last) = pings.last() {
        after = Some(last.cursor.clone());
    }
}
```

In a real client, also handle errors as described in
[Handle errors](#handle-errors).

A request acknowledges at most 100 pings. If you pass more, the SDKs send them
in several requests, one after the other.

### Receive from several inboxes

Run one receive loop for each inbox, at the same time. A ping to one inbox
doesn't end a fetch that waits on another.

An app can have 16 fetches waiting at once, so it can wait on up to 16 inboxes
per device; see [Limits on waiting fetches](#limits-on-waiting-fetches). If
your app needs more inboxes than that, wait on the ones in use and fetch the
others without `waitSeconds` from time to time.

A 17th loop doesn't break the other 16. Each of its fetches checks its inbox
once, returns the pings it finds, and otherwise gets `429 rate_limited`
instead of waiting. A loop that waits for the `Retry-After` delay, as every
loop should, then checks that inbox every 5 seconds.

### When to acknowledge

Acknowledging deletes a ping from its inbox. None of the user's devices or
apps receives it again, and its sender isn't told. So acknowledge a ping once
you no longer need the homeserver to keep it.

- **You handled it:** acknowledge it.
- **You can never handle it**, for example because its payload is malformed:
  acknowledge it anyway. Otherwise it stays pending until it expires.
- **You can't handle it right now**, for example because the sender's
  homeserver is unreachable: leave it unacknowledged and retry later; see
  [Read past unacknowledged pings](#read-past-unacknowledged-pings).

If handling is slow or can fail for a long time, you can also save each ping
durably in your application, acknowledge it, and handle it from your copy.

An acknowledgment needs only a ping's `sender`, `inbox`, and `revision`. To
acknowledge a ping later, it's enough to keep those three: pass them as an
object in JavaScript, and as a `PingAcknowledgment` in Rust.

If the sender replaced a ping after you received it, your acknowledgment
doesn't remove the newer version. You receive it on your next fetch.

### Read past unacknowledged pings

Unacknowledged pings stay at the front of their inbox's order, so a fetch
without `after` keeps returning them. The loop in
[Run a receive loop](#run-a-receive-loop) gets the pings after them, because it
passes the last ping's `cursor` as `after`.

A fetch without `after` starts at the oldest pending ping again. Fetch that way
when your app starts, and whenever you retry the pings you left behind; the
loop doesn't do that by itself. A ping
that its sender replaces moves to the end of the order, so you receive the new
version after any cursor.

An app whose grant has only `r` can't acknowledge, so it reads every ping this
way.

### Run one receiver at a time

Acknowledging removes a ping for all of the user's devices, and two receivers
of one inbox handle every ping twice. So run one receive loop per inbox and
account:

- **In a browser**, coordinate tabs so that only one runs the loop.
- **Across devices**, have each client take a storage lock (WebDAV `LOCK`) on a
  file your app agrees on, such as `/pub/example.com/chat/receiver.lock`,
  before it starts its loop, and refresh the lock while the loop runs. The file
  doesn't need to exist. Don't lock the `.inbox` file itself, or deleting the
  inbox needs the lock token.

The device that handles a ping must leave the result where the user's other
devices find it, for example in the user's storage.

### Keep your inbox from filling up

Each inbox holds a limited number of pending pings, 1,000 by default, and all
of an account's inboxes together hold 5,000. Unknown senders can fill an inbox
while you're offline, which delays pings from people you know. So don't leave
pings unacknowledged for longer than you need to, including pings from senders
you don't recognize. Delete inboxes your app no longer reads: their pings count
toward the account's total until the homeserver deletes them, shortly after
they expire.

Create only the inboxes you need. Every sender network gets a share of each
inbox, so the more inboxes an account has, the fewer networks it takes to
reach the account's total and keep new senders out of all its inboxes. With
the default limits, that takes about 240 networks for an account with up to 5
inboxes, about 20 for one with 10, and 7 for one with 20; see
[Inbox spam and abuse resistance](inbox-spam-resistance.md#a-few-addresses-can-fill-the-total-of-a-recipient-with-many-inboxes).

### Limits on waiting fetches

Each app, that is each grant, can have 16 waiting fetches at once, and an
account 64 across all its apps and devices. A fetch beyond either limit
doesn't wait, and never ends a fetch that is waiting:

- If pings are pending in its inbox, it returns them, like a fetch without
  `waitSeconds`.
- Otherwise it gets `429 rate_limited` with a `Retry-After` delay of 5
  seconds. Wait for the delay before you retry.

A waiting fetch frees its place when it returns, and when your client closes
its connection.

### Limits on how often you fetch and acknowledge

A request over one of these limits gets `429 rate_limited`. Wait for the
`Retry-After` delay, then send it again:

| Per | Fetches | Acknowledgments |
| --- | --- | --- |
| App, that is each grant | 150 a minute, 60 at once | 150 a minute, 60 at once |
| Account, across all its apps and devices | 300 a minute, 120 at once | 300 a minute, 120 at once |

A fetch that waits counts once, when it starts. A receive loop that waits 25
seconds starts 2.4 fetches a minute, so receive loops stay far below these
limits. You can reach them in two ways:

- **You fetch in a loop without `waitSeconds`.** Use `waitSeconds` instead.
- **Pings arrive faster than the limit allows.** Wait for the `Retry-After`
  delay. The next fetch returns the pings that arrived meanwhile, up to 100.

These limits are fixed. An operator can add limits per network on top; see
[Handle errors](#handle-errors).

## Send pings

Send with your grant session. The SDK finds the recipient's homeserver, signs
the ping with your grant, and sends it there.

A ping replaces the one you have pending in the same inbox. The recipient gets
your latest ping to an inbox, not every one you sent. So don't send each
message as a ping: write the messages to your storage, and send a ping that
says there's something new.

```js
await session.inbox.send({
  recipient: recipient.z32(),
  inbox: "/pub/example.com/chat/",
  payload: "<your payload>", // Optional.
  ttlSeconds: 604800, // Optional.
});
```

In Rust, use `session.inbox().send(&OutgoingPing { .. })`.

- `inbox` is a directory where the recipient's app created an inbox, ending in
  `/`. Agree on it in your app, or learn it from the recipient. Your own grant
  needs `w` on the same path, the inbox's `.inbox` file, although the file is
  in the recipient's storage. Otherwise the send fails with
  `403 path_not_permitted`.
- `payload` is optional: an opaque string of 1 to 512 bytes in UTF-8, without
  NUL characters. The homeserver stores and delivers it unchanged, so your
  application chooses the encoding. With Base64, a payload carries at most 384
  bytes of binary data. Without one, the inbox alone says what's new.
- `recipient` is the recipient's public key in z-base-32. The JavaScript SDK
  takes it with or without the `pubky` prefix; the HTTP API takes it only
  without. Neither takes a URL or a host name that contains the key.

The homeserver responds the same way whether it created a new ping or replaced
a pending one.

Sessions backed by a child grant can't send yet, because they can't sign the
proof a ping needs
([#887](https://github.com/pubky/pubky-homeserver/issues/887)). They can still
receive.

When a session can't sign a ping, the SDKs report an authentication error and
send no ping:

- **The grant expired, or its signing key is gone:** sign the user in again.
- **The grant is a child grant:** it can't send yet, as described above.
- **Signing failed,** which a browser's key store can cause: try again.

The SDKs find an expired grant and a child grant before they look up the
recipient's homeserver.

A session without a grant, such as a deprecated cookie session, can't send,
fetch, or acknowledge. The SDKs report that as an authentication error too,
before they send a request.

Revoking a grant, or signing out, doesn't stop the grant from sending. A
homeserver verifies a send from the grant and the proof alone: other
homeservers can't see a revocation, and your own doesn't look it up for a
send. A client that still holds the grant and its key can send pings until the
grant expires.

### Send without the SDK

A send is one request to the recipient's homeserver, with your grant and a
proof that contains the ping:

```http
POST /inbox/pings
Content-Type: application/json

{ "grant": "<grant JWS>", "pop": "<proof JWS>" }
```

Send the request to the recipient's homeserver. To find it, resolve the
recipient's public key with Pkarr; in the SDK, `pubky.getHomeserverOf(recipient)`
returns the homeserver's public key. The SDK's client reaches the homeserver
at `https://<homeserver's public key in z-base-32>/inbox/pings`. Without the
SDK, use the HTTPS endpoint that the homeserver's Pkarr record publishes.

Create the proof with your grant's `createCustomPop` from this data, with no
other fields:

```json
{
  "type": "pubky-inbox-ping-v1",
  "audience": "<recipient's homeserver public key in z-base-32>",
  "ping": {
    "recipient": "<recipient's public key in z-base-32>",
    "path": "/pub/example.com/chat/.inbox",
    "payload": "<your payload>",
    "ttl_seconds": 604800
  }
}
```

- `audience` is the public key of the recipient's homeserver, without the
  `pubky` prefix. The homeserver compares it byte for byte, so a proof for one
  homeserver can't send at another.
- `path` is the path of the inbox's `.inbox` file. The HTTP API names an inbox
  by this file, and the SDK by its directory.
- `payload` and `ttl_seconds` are optional.

The response is JSON with `accepted_at` and `expires_at`; the SDKs return them
as `acceptedAt` and `expiresAt`.

Sign a new proof for each ping, right before you send it. The homeserver
accepts a proof for 120 seconds, and rejects one dated more than 30 seconds in
the future, so the device's clock must be roughly right. Within the 120
seconds, you can send the same request again, for example after a timeout.

Don't send an older request again after a newer ping to the same inbox: the
homeserver keeps no record of the proofs it has seen, so the older ping would
replace the newer one. Sign the latest ping again instead.

### Choose an expiry

Each homeserver has a default expiry, 7 days unless the operator changed it,
and a maximum, 365 days unless changed. Omit `ttlSeconds` to use the default; a
longer one is capped at the maximum, so check `expiresAt` in the response. The
shortest expiry is 1 second. The homeserver combines wake-ups for up to one
second, so a ping with a one-second expiry can expire before a waiting fetch
reads it, even while the recipient's app is online. Choose a longer expiry when
the recipient must receive the ping, and an even longer one when their app may
stay offline for long and must still process the ping when it returns.

No expiry covers every absence. Pings are wake-up signals, not the record of
what happened, so let your application catch up when it starts, for example by
checking its contacts' homeservers for content it hasn't seen.

### Send reliably

1. Publish the content the ping announces first, so it's there when the
   recipient wakes up.
2. Store the inbox, recipient, and payload in a local outgoing queue.
   A newer payload for the same inbox and recipient replaces a queued one.
3. Send it, and mark it as sent after it succeeds.
4. If the request fails with a timeout, a network error, or a `5xx` response,
   retry with the latest payload, with exponential backoff and jitter. If the
   response has a `Retry-After` delay, wait at least that long.

Retries are safe because a resend to the same inbox replaces the pending ping.

### Design pings that reveal little

The recipient's homeserver sees who sends to whom, when, to which inbox, and the
payload sizes. The fewer pings you send, the less it learns.

- **Point to content** rather than carrying it in the payload. If the content
  is private, encrypt it for the recipient.
- **Throttle per recipient.** Send a ping for the first new item right away,
  then no more to that recipient for 10 to 30 seconds. If more items arrived
  meanwhile, send one ping when the window ends.
- **Keep inbox names opaque.** The app directory reveals which app a ping is
  for. A directory such as `/pub/example.com/chat-alice/` also reveals what
  it's about; use a random name instead.
- **Pad every payload to exactly 512 bytes**, so payload sizes reveal nothing.
- **Use unguessable content paths.** Everything under `/pub/` on a homeserver
  is publicly readable, so use one unguessable path per relationship.

## Handle errors

Inbox errors are JSON with a stable `code`:

```json
{ "error": { "code": "inbox_full", "message": "The recipient inbox has reached its capacity." } }
```

The SDKs report them as request errors with the status, the `code`, and the
`Retry-After` delay:

```js
try {
  await session.inbox.send(ping);
} catch (error) {
  if (error.name !== "RequestError") throw error;
  const { statusCode, code, retryAfter } = error.data;
  if (code === "inbox_full") {
    // Keep the ping queued, and retry after `retryAfter` seconds.
  }
}
```

In Rust, a `RequestError::Server` has the status, and its `error_code()` and
`retry_after()` return the other two.

The SDKs read the code from the response body. A client that you configure to
capture no error bodies, with `maxErrorBodyBytes: 0` in JavaScript or
`max_error_body_bytes(0)` in Rust, reports no code.

One response isn't in this format: if the operator limits how often a network
fetches or acknowledges, a request over that limit gets a `429` with a
`Retry-After` delay and a plain-text body, like a rate-limited storage
request. Wait for the delay before you retry.

These responses depend on the state of the inbox, the limits, or your session:

| Response | Meaning and what to do |
| --- | --- |
| `401 unauthenticated` | For a fetch or acknowledgment: the grant session ended. Refresh it, or sign the user in again. The SDKs have tried to refresh it by then, and report this as a credential-refresh error with status 401, not as a server error. |
| `401 invalid_authentication` | For a send: the homeserver rejected the ping's proof. The grant expired, the device's clock is off by more than the homeserver accepts, the proof names another homeserver, or the proof is malformed. |
| `413 credential_too_large` | For a send: your grant is larger than 16 KiB. Request fewer capabilities. |
| `403 path_not_permitted` | Your grant doesn't cover the path of the inbox's `.inbox` file: it needs `w` to send, and `r` to fetch from that inbox. A sender's own grant must cover the path too, although the inbox is the recipient's. |
| `404 inbox_not_found` | The recipient has no inbox in that directory on this homeserver. Check the directory, or look up their homeserver again. |
| `429 sender_limit` | You have 100 pending pings to all recipients together. A ping counts until the recipient acknowledges it, or until shortly after it expires. Pings to a recipient who was disabled since count that long too. |
| `429 inbox_full` | The inbox holds 1,000 pending pings, or the recipient's inboxes hold 5,000 together. |
| `429 ip_limit` | Pings sent from your network have reached their limit; see [Switch networks](#switch-networks). |
| `429 rate_limited` | You send more than 30 pings a minute or 10 at once, the homeserver is busy with other sends to this recipient, your app or account has too many waiting fetches, or it fetches or acknowledges too often; see [Limits on how often you fetch and acknowledge](#limits-on-how-often-you-fetch-and-acknowledge). |
| `429 ip_rate_limited` | Your network sends too often, counting rejected sends too; see [Switch networks](#switch-networks). |
| `503 service_capacity_exceeded` | The homeserver holds its maximum number of pings. |
| `503 storage_unavailable` | The homeserver's database is busy or unavailable. Wait for the `Retry-After` delay, then retry. Wait longer each time it fails again, and add a random part to the wait, so that clients don't all retry at the same moment. |

Every `429` and `503` has a `Retry-After` delay. Keep the ping queued and retry
after it. A receive loop waits for it too before it fetches or acknowledges
again. For the capacity errors, the delay is a hint: capacity frees up when
recipients acknowledge pings, and within about 30 seconds after pings expire,
when the homeserver deletes them. A rejected new ping also tells
you that your earlier ping to that inbox is no longer pending, because a
replacement would have succeeded.

Limits are the defaults; each homeserver can change them. When a ping exceeds
several limits, the homeserver reports one of them, so the next attempt can
fail for another.

These responses mean that the request itself is wrong. Fix it; retrying the
same request fails again:

| Response | Meaning |
| --- | --- |
| `400 invalid_request` | The body isn't the JSON object the route expects, a field is missing or unknown, or a parameter is out of range. |
| `400 invalid_path` | The path isn't a `.inbox` file under `/pub/` or `/priv/`, or is longer than 255 bytes. |
| `400 invalid_recipient` | The recipient isn't a public key in z-base-32, without prefix. |
| `400 invalid_payload` | The payload is empty or contains a NUL character. |
| `400 invalid_ttl` | The expiry is below 1 second. |
| `405 method_not_allowed` | The route doesn't support the HTTP method. |
| `413 payload_too_large` | The payload is longer than 512 bytes. |
| `413 request_too_large` | The request body is too large. |
| `415 unsupported_media_type` | The request's `Content-Type` isn't `application/json`. |

### Switch networks

Some limits apply to the network a ping is sent from: an IPv4 address or an
IPv6 `/64`. Everyone who sends from one network shares its pending pings and
its send rate. A busy shared network, such as a conference Wi-Fi, can use them
up, and then sends from it fail with `429 ip_limit` or `429 ip_rate_limited`.

A ping counts against the network it was sent from, so sending from another
network, for example mobile data, avoids a full one at once. Replacing a
pending ping keeps the network it was first sent from.

## Encrypt private payloads

The recipient's homeserver stores each payload as the sender submitted it, so
its operator can read it. A payload that reveals nothing private, such as a
pointer to public content, doesn't need encryption. Encrypt any other payload
before you send it. The inbox doesn't define how: your application decides on
the scheme, key discovery, key rotation, and recovery.

The `sender` field is the identity whose grant signed the ping, as the
recipient's homeserver verified it. The homeserver doesn't pass the signature
on, so the field doesn't protect against a malicious homeserver operator. If
your application needs that protection, authenticate the sender inside the
encrypted payload.

## What the homeserver records

Each pending ping records its sender and recipient, its inbox, its payload,
and keyed hashes of the network it was sent from, for the limits per network.
The hashes are keyed with a secret derived from the homeserver's key, so the
database alone doesn't reveal any address. The homeserver doesn't store the
grants and proofs that sign pings.
