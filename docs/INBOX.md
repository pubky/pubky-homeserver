# Inbox

> [!WARNING]
> The inbox is experimental. Expect breaking changes to the HTTP API, the SDK,
> and the `[inbox]` configuration in any release, without a migration path.
> Pending pings might not survive an upgrade.

Apps open inboxes in their users' storage on the homeserver. Other users send
small pings to an inbox, and the recipient's apps fetch and acknowledge them.
This guide is for application developers who send and receive pings. For exact
request and response formats, see the `Inbox` routes in
[`openapi-client.yml`](../pubky-homeserver/openapi-client.yml). For how the
limits protect recipients and the homeserver, see
[inbox-spam-resistance.md](inbox-spam-resistance.md).

A homeserver advertises the inbox as `inbox` in `GET /info`. Operators can
turn it off with `[inbox] enabled = false`.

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
- The recipient closes the inbox.
- It expires. The sender chooses when; see [Choose an expiry](#choose-an-expiry).

Keep these delivery rules in mind:

- **A successful send means the ping is stored**, not that the recipient read it.
- **Delivery is at least once.** Reading doesn't remove pings, so your
  application can receive the same ping more than once.
- **Each sender has at most one pending ping per inbox.** A newer ping replaces
  the pending one, so the recipient gets the latest version and might never see
  the replaced one.
- **Acknowledging removes a ping for every device** of the recipient; see
  [Run one receiver at a time](#run-one-receiver-at-a-time).

## Open an inbox

An inbox is a directory in the user's storage that contains a file named
`.inbox`. The file is a marker: while it exists, the homeserver accepts pings
for that directory. Its content is ignored.

```text
/pub/example.com/chat/.inbox    makes /pub/example.com/chat/ an inbox
```

Opening an inbox writes the marker file. Your app needs `w` on the directory,
as for any other file it writes there:

```js
await session.inbox.open("/pub/example.com/chat/");
```

In Rust, use `session.inbox().open("/pub/example.com/chat/")`. The directory
must be under `/pub/` or `/priv/` and end in `/`. Opening an inbox that is
already open keeps its pings.

Pings aren't files. They don't appear in the directory, and you read them only
through the inbox API; see [Receive pings](#receive-pings).

Close an inbox when your app no longer receives there. Closing deletes the
marker file, and the homeserver deletes the inbox's pending pings with it.
Senders then get `404 inbox_not_found`.

```js
await session.inbox.close("/pub/example.com/chat/");
```

Deleting the `.inbox` file any other way, for example with a storage `DELETE`,
closes the inbox in the same way.

An app can open several inboxes, one per purpose, for example one for chat
messages and one for follow requests. The path of each `.inbox` file can be at
most 255 bytes.

### Who can use an inbox

The homeserver checks every inbox action as if it were a read or write of the
inbox's `.inbox` file. A capability on a directory covers the files in it, so
`/pub/example.com/:rw` covers every inbox under `/pub/example.com/`.

| Action | Whose grant | Capability on the `.inbox` file |
| --- | --- | --- |
| Open or close the inbox | Recipient's | `w` |
| Send a ping to it | Sender's | `w` |
| Fetch its pings | Recipient's | `r` |
| Acknowledge its pings | Recipient's | `w` |

So an app sees only the pings in inboxes its grant covers, never another
app's. An app with only `r` can fetch but not acknowledge, so it can't drop
pings another app still has to process. Run your receive loop with `rw`, or its
pings stay pending until they expire.

### Keep an inbox private

Anyone can tell whether an inbox exists by sending a ping to it: an open inbox
accepts it, any other directory returns `404 inbox_not_found`. This holds for
`/priv/` as well. Under `/pub/`, the `.inbox` file is also publicly listed, like
every other file there.

For an inbox that only your contacts should know about, open it in a directory
with a random name, such as `/priv/example.com/inbox-k3j9x2/`, and share the
directory with them privately.

## Who talks to which homeserver

Pings live on the **recipient's** homeserver:

- **Receiving** uses your own homeserver and your normal grant session from the
  Pubky sign-in flow. Signing out or revoking the grant also ends inbox access.
- **Sending** uses the recipient's homeserver, which usually isn't yours. The
  SDK signs in there as a *sender*: your app signs a proof with its grant, and
  the recipient's homeserver exchanges it for a sender session. You don't need
  an account there.

A homeserver accepts pings only for its own users' open inboxes. Sending to
anyone else, to a directory without an open inbox, or to a disabled user fails
with `404 inbox_not_found`. Disabled users can still fetch and acknowledge the
pings they have, and close inboxes, but can't open new ones.

## Receive pings

Receive with your grant session. A fetch returns the pending pings in every
inbox your grant may read, oldest first, at most 100 at a time:

```js
const pings = await session.inbox.fetch({ waitSeconds: 25 });
```

With `waitSeconds`, the fetch returns as soon as a ping is pending, or after
that time with an empty list. The maximum is 25 seconds; set your HTTP client
timeout above it. To fetch from one inbox only, add
`inbox: "/pub/example.com/chat/"`.

A received ping looks like this:

```js
{
  sender: "8pinxxgqs41n4aididenw5apqp1urfmzdztr8jt4abrkdn435ewo",
  inbox: "/pub/example.com/chat/",
  payload: "<the sender's payload>", // null if the ping has none
  revision: "1b4e28ba-2fa1-4d3b-a3f5-ef19b5a7633b",
  cursor: "1796207400123456",
  receivedAt: "2026-12-02T10:30:00Z",
  expiresAt: "2026-12-09T10:30:00Z",
}
```

- `sender` is the sender's public key in z-base-32.
- `revision` identifies this version of the ping. When the sender replaces the
  ping, the new one has another revision.
- `cursor` is the ping's position in the order you receive pings in; see
  [Read past unacknowledged pings](#read-past-unacknowledged-pings).

Fetching doesn't remove pings. Until you acknowledge them, the next fetch
returns the same pings.

### Run a receive loop

Handle each ping, then acknowledge it:

```js
async function receivePings(session, handle) {
  while (true) {
    const pings = await session.inbox.fetch({ waitSeconds: 25 });
    for (const ping of pings) {
      await handle(ping);
    }
    if (pings.length > 0) await session.inbox.acknowledge(pings);
  }
}
```

`handle` is your application's code. Typically, it fetches the content the ping
points to. It must be safe to repeat, because a ping can arrive more than once,
for example when your app stops between handling a ping and acknowledging it.

In Rust:

```rust
let options = FetchOptions { wait: Some(MAX_FETCH_WAIT), ..Default::default() };
let pings = session.inbox().fetch(options).await?;
// Handle the pings.
session.inbox().acknowledge(&pings).await?;
```

In a real client, also handle errors as described in
[Handle errors](#handle-errors).

### When to acknowledge

Acknowledge a ping once you no longer need the homeserver to keep it. An
acknowledged ping is gone from the inbox.

- **You handled it:** acknowledge it, as in the loop above.
- **You can never handle it**, for example because its payload is malformed:
  acknowledge it anyway. Otherwise it stays pending until it expires.
- **You can't handle it right now**, for example because the sender's
  homeserver is unreachable: leave it unacknowledged and retry later; see
  [Read past unacknowledged pings](#read-past-unacknowledged-pings).

If handling is slow or can fail for a long time, you can also save each ping
durably in your application, acknowledge it, and handle it from your copy.

If the sender replaced a ping after you received it, your acknowledgment
doesn't remove the newer version. You receive it on your next fetch.

### Read past unacknowledged pings

Unacknowledged pings stay at the front of the order, so a fetch keeps returning
them. To get the pings after them, pass the last ping's `cursor` as `after`:

```js
let after; // Undefined starts at the oldest pending ping.
while (true) {
  const pings = await session.inbox.fetch({ waitSeconds: 25, after });
  // Handle the pings, and acknowledge the ones you handled.
  if (pings.length > 0) after = pings.at(-1).cursor;
}
```

A fetch without `after` starts at the oldest pending ping again. Fetch that way
when your app starts, and whenever you retry the pings you left behind. A ping
that its sender replaces moves to the end of the order, so you receive the new
version after any cursor.

An app whose grant has only `r` can't acknowledge, so it reads every ping this
way.

### Run one receiver at a time

Acknowledging removes a ping for all of the user's devices, and two receivers
of one app handle every ping twice. So run one receive loop per app and
account:

- **In a browser**, coordinate tabs so that only one runs the loop.
- **Across devices**, have each client take a storage lock (WebDAV `LOCK`) on a
  file your app agrees on, such as `/pub/example.com/chat/receiver.lock`,
  before it starts its loop, and refresh the lock while the loop runs. The file
  doesn't need to exist. Don't lock the `.inbox` file itself, or closing the
  inbox needs the lock token.

The device that handles a ping must leave the result where the user's other
devices find it, for example in the user's storage.

### Keep your inbox from filling up

Each inbox holds a limited number of pending pings, 1,000 by default, and all
of an account's inboxes together hold 5,000. Unknown senders can fill an inbox
while you're offline, which delays pings from people you know. So don't leave
pings unacknowledged for longer than you need to, including pings from senders
you don't recognize. Close inboxes your app no longer reads: their pings count
toward the account's total until they expire.

### Limits on waiting fetches

Each app, that is each grant, can have 16 waiting fetches at once. Another one
ends the app's oldest, which returns at once with what's pending, usually an
empty list, once the oldest has waited 5 seconds. Until then, the new one gets
`429 rate_limited`; wait for the `Retry-After` delay before you retry. An
account can have 64 waiting fetches across all its apps and devices; beyond
that, new ones get `429 rate_limited` and never end another app's fetch.

## Send pings

Send with your grant session. The SDK finds the recipient's homeserver, signs
in there as a sender the first time, and keeps that sender session in memory
for later sends to every user of that homeserver. If the sender session has
ended, it signs in again and retries once.

```js
await session.inbox.send({
  recipient: recipient.z32(),
  inbox: "/pub/example.com/chat/",
  payload: "<your payload>", // Optional.
  ttlSeconds: 604800, // Optional.
});
```

In Rust, use `session.inbox().send(&OutgoingPing { .. })`.

- `inbox` is a directory where the recipient's app opened an inbox, ending in
  `/`. Agree on it in your app, or learn it from the recipient. Your grant needs
  `w` on its `.inbox` file, or the send fails with `403 path_not_permitted`.
  Each sender has at most one pending ping per inbox, so a new one replaces it.
- `payload` is optional: an opaque string of 1 to 512 bytes in UTF-8, without
  NUL characters. The homeserver stores and delivers it unchanged, so your
  application chooses the encoding. With Base64, a payload carries at most 384
  bytes of binary data. Without one, the inbox alone says what's new.
- `recipient` is the recipient's public key in z-base-32, without the `pubky`
  prefix.

The homeserver responds the same way whether it created a new ping or replaced
a pending one.

Sessions backed by a child grant can't send yet, because they can't sign the
proof a sender session needs
([#887](https://github.com/pubky/pubky-homeserver/issues/887)). They can still
receive.

### Manage sender sessions yourself

`InboxSender` is the sender session the SDK uses. Use it directly to persist
sender sessions across restarts:

```js
import { InboxSender } from "@synonymdev/pubky";

const homeserver = await pubky.getHomeserverOf(recipient);
const sender = await InboxSender.signIn(session, homeserver);
localStorage.setItem(`inbox:${homeserver.z32()}`, sender.token);
const restored = InboxSender.restore(pubky.client, homeserver, sender.token);
```

A sender session can send to inboxes whose `.inbox` file its grant may write.
It lasts up to a year, never longer than the grant, and ends after 30 days
without use. An identity
holds at most 10 sender sessions on one homeserver; creating another ends the
oldest. Store the token as you would a password: anyone who holds it can send
as you. Revoking the grant doesn't end sender sessions, so sign out of them when
the user signs out of your app or removes a device.

#### Sign in without the SDK

Sign this JSON with your grant's `createCustomPop`, with no other fields:

```json
{ "type": "pubky-inbox-session-v1", "audience": "<recipient's homeserver public key in z-base-32>" }
```

The audience has no `pubky` prefix, and the homeserver compares both values
byte for byte, so a proof for one homeserver can't sign in at another. Send the
resulting `grant` and `pop` to `POST /inbox/session` and use the returned
`access_token` as `Authorization: Bearer <token>`.

Create the proof right before you send it: the homeserver rejects proofs that
are 120 seconds old or older, and accepts each proof once. Sign a new proof for
every attempt, including after a timeout or a lost response.

### Choose an expiry

Each homeserver has a default expiry, 7 days unless the operator changed it,
and a maximum, 365 days unless changed. Omit `ttlSeconds` to use the default; a
longer one is capped at the maximum, so check `expiresAt` in the response.
Choose a longer expiry when the recipient's app may stay offline for long and
must still process the ping when it returns.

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
   retry with the latest payload, with exponential backoff and jitter.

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

The SDKs report them as server errors with the status, the body as the message,
and the `Retry-After` delay.

| Response | Meaning and what to do |
| --- | --- |
| `401 unauthenticated`, `401 session_expired` | For a fetch or acknowledgment: the grant session ended; refresh or sign the user in again. `Inbox.send` handles it for sends. |
| `401 invalid_authentication` | A sender sign-in proof was rejected. Check the proof data and audience; don't retry with the same proof. |
| `403 path_not_permitted` | Your grant doesn't cover the inbox's `.inbox` file: it needs `w` to send, and `r` to fetch from that inbox. |
| `404 inbox_not_found` | The recipient has no open inbox in that directory on this homeserver. Check the directory, or look up their homeserver again. |
| `429 sender_limit` | You have 100 pending pings to all recipients together. |
| `429 inbox_full` | The inbox holds 1,000 pending pings, or the recipient's inboxes hold 5,000 together. |
| `429 ip_limit` | Pings sent from your network have reached their limit; see [Switch networks](#switch-networks). |
| `429 rate_limited` | You send more than 30 pings a minute or 10 at once, your network signs in too often, or your app or account has too many waiting fetches. |
| `429 ip_rate_limited` | Your network sends too often; see [Switch networks](#switch-networks). |
| `503 service_capacity_exceeded` | The homeserver holds its maximum number of pings. |
| `503 storage_unavailable` | Retry with backoff. |

For every `429` and for `503 service_capacity_exceeded`, keep the ping queued
and retry after the `Retry-After` delay. For the capacity errors, the delay is a
hint: capacity frees up when recipients acknowledge pings or pings expire. A
rejected new ping also tells you that your earlier ping to that inbox is no
longer pending, because a replacement would have succeeded.

Limits are the defaults; each homeserver can change them.

### Switch networks

Some limits apply to the network a ping is sent from: an IPv4 address or an
IPv6 `/64`. Everyone who sends from one network shares its pending pings and
its send rate. A busy shared network, such as a conference Wi-Fi, can use them
up, and then sends from it fail with `429 ip_limit` or `429 ip_rate_limited`.

A ping counts against the network it was sent from, so sending from another
network, for example mobile data, avoids a full one at once. It needs no new
sign-in. Replacing a pending ping keeps the network it was first sent from.

## Encrypt private payloads

The recipient's homeserver stores each payload as the sender submitted it, so
its operator can read it. A payload that reveals nothing private, such as a
pointer to public content, doesn't need encryption. Encrypt any other payload
before you send it. The inbox doesn't define how: your application decides on
the scheme, key discovery, key rotation, and recovery.

The `sender` field comes from the sender's authenticated session, but it doesn't
protect against a malicious homeserver operator. If your application needs that
protection, authenticate the sender inside the encrypted payload.

## What the homeserver records

Each sender session records the sender's identity, its grant's capabilities,
when the session was created and expires, and keyed hashes of the client
network it signed in from. Each pending ping records keyed hashes of the
network it was sent from, for the limits per network. The hashes are keyed with
a secret derived from the homeserver's key, so the database alone doesn't
reveal any address.
