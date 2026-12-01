# Inbox

Every homeserver keeps an inbox for its users. Other users send small pings to
it, and the recipient's apps fetch and acknowledge them. This guide is for
application developers who send and receive pings. For exact request and
response formats, see the `Inbox` routes in
[`openapi-client.yml`](../pubky-homeserver/openapi-client.yml). For how the
limits protect recipients and the homeserver, see
[inbox-spam-resistance.md](inbox-spam-resistance.md).

A homeserver advertises the inbox as `inbox` in `GET /info`. Operators can
turn it off with `[inbox] enabled = false`.

## What a ping is

A ping is a small signal that tells the recipient the sender has something new
for them. It usually points to where the new content is, for example an
encrypted file on the sender's homeserver. One ping can announce many new
items.

Every ping has a **path** in the recipient's namespace, such as
`/pub/example.com/inbox/chat`, and an optional **payload** of at most 512 bytes.
The homeserver never reads the payload or fetches what it points to, so encrypt
payloads before you send them.

The inbox keeps a ping until one of these happens:

- The recipient acknowledges it.
- The sender replaces it with a newer ping at the same path.
- It expires. The sender chooses when; see [Choose an expiry](#choose-an-expiry).

Keep these delivery rules in mind:

- **A successful send means the ping is stored**, not that the recipient read it
  or could decrypt it.
- **Delivery is at least once.** Reading doesn't remove pings, so your
  application can receive the same ping more than once.
- **A newer ping replaces a pending one at the same path.** The recipient gets
  the latest version, and might never see the replaced one.
- **Acknowledging removes a ping for every device** of the recipient. Run one
  receiving client per app and account, and keep received history in your
  application.

## Paths scope pings to apps

A ping's path works like a file path for permissions, but no file exists there.
It decides which apps may handle the ping:

| To | The app's grant needs |
| --- | --- |
| Send a ping to the path | `w` on the path, from the sender's grant |
| Fetch the ping | `r` on the path, from the recipient's grant |
| Acknowledge the ping | `w` on the path, from the recipient's grant |

So an app that holds `/pub/example.com/:rw` sends, receives, and acknowledges
pings under `/pub/example.com/`, and never sees another app's pings. A
receive-only app with `r` can fetch but not acknowledge, so it can't drop pings
another app still has to process. Run your receive loop with `rw` on its scope,
or its pings stay pending until they expire.

A path is a canonical file path under `/pub/` or `/priv/` of at most 255 bytes:
no trailing `/`, no `//`, `.`, or `..` segments. Both roots behave the same for
pings; `/pub/` doesn't make a ping public.

## Who talks to which homeserver

Pings live on the **recipient's** homeserver:

- **Receiving** uses your own homeserver and your normal grant session from the
  Pubky sign-in flow. Signing out or revoking the grant also ends inbox access.
- **Sending** uses the recipient's homeserver, which usually isn't yours. The
  SDK signs in there as a *sender*: your app signs a proof with its grant, and
  the recipient's homeserver exchanges it for a sender session. You don't need
  an account there.

A homeserver accepts pings only for its own users. Sending to anyone else, or
to a disabled user, fails with `404 inbox_not_found`. Disabled users can still
fetch and acknowledge the pings they have.

## Receive pings

Run one receive loop per app. In a browser, coordinate tabs so that normally
only one runs.

1. **Wait for pings.** Fetch with a wait of 25 seconds. The request returns as
   soon as pings are pending, or after 25 seconds with an empty list. Set your
   HTTP client timeout above 25 seconds.
2. **Store each ping durably**, deduplicated by `(sender, path, revision)`.
3. **Acknowledge the stored pings.**
4. **Process the stored pings**: decrypt them and fetch the content they point
   to.
5. Repeat.

Each fetch returns at most 100 pings your grant may read, oldest first.
Acknowledge a batch before you fetch the next one; until you do, the next fetch
returns the same pings.

```js
async function receivePings(session, store) {
  while (true) {
    const pings = await session.inbox.fetch({ waitSeconds: 25 });
    if (pings.length === 0) continue;
    await store.saveIncoming(pings); // Must be durable before acknowledging.
    await session.inbox.acknowledge(pings);
    store.processIncoming(); // Decrypt and fetch the announced content.
  }
}
```

In Rust, use `session.inbox().fetch(FetchOptions { wait: Some(MAX_FETCH_WAIT), ..Default::default() })`
and `session.inbox().acknowledge(&pings)`. In a real client, also handle errors
as described in [Handle errors](#handle-errors).

Each app, that is each grant, can have 4 waiting fetches at once. A fifth ends
the app's oldest, which returns at once with what's pending, usually an empty
list, once the oldest has waited 5 seconds. Until then, the fifth gets
`429 rate_limited`; wait for the `Retry-After` delay before you retry. An
account can have 16 waiting fetches across all its apps; beyond that, new ones
get `429 rate_limited` and never end another app's fetch.

### Acknowledge only what you stored

An acknowledged ping is gone from the inbox. If your application crashes after
acknowledging but before processing, it must resume from its own stored copy.

If the sender replaced a ping after you received it, your acknowledgment
doesn't remove the newer version. You receive it on your next fetch.

If a payload doesn't decrypt, keep the ciphertext and a local failure record,
and acknowledge the ping anyway. A malformed ping must not block the queue.

### Keep your inbox from filling up

Your inbox holds a limited number of pending pings, 1,000 by default, across
all your apps. Unknown senders can fill it while you're offline, which delays
pings from people you know. Acknowledge every ping promptly, including pings
from senders you don't recognize, so the inbox has room again.

## Send pings

Send with your grant session. The SDK finds the recipient's homeserver, signs
in there as a sender the first time, and keeps that sender session in memory
for later sends to every user of that homeserver. If the sender session has
ended, it signs in again and retries once.

```js
await session.inbox.send({
  recipient: recipient.z32(),
  path: "/pub/example.com/inbox/chat",
  payload: "<encoded ciphertext>", // Optional.
  ttlSeconds: 604800, // Optional.
});
```

In Rust, use `session.inbox().send(&OutgoingPing { .. })`.

- `path` decides which app handles the ping and which pending ping a new one
  replaces: each sender, recipient, and path holds at most one pending ping.
  Your grant needs `w` on it, or the send fails with `403 path_not_permitted`.
- `payload` is optional: an opaque string of 1 to 512 bytes in UTF-8, without
  NUL characters. The homeserver stores and delivers it unchanged, so your
  application chooses the encoding. With Base64, a payload carries at most 384
  bytes of ciphertext. Without one, the path alone says what's new.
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

A sender session can send to paths its grant may write. It lasts up to a year,
never longer than the grant, and ends after 30 days without use. An identity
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
2. Store the path, recipient, and encrypted payload in a local outgoing queue.
   A newer payload for the same path and recipient replaces a queued one.
3. Send it, and mark it as sent after it succeeds.
4. If the request fails with a timeout, a network error, or a `5xx` response,
   retry with the same path and the latest payload, with exponential backoff
   and jitter.

Retries are safe because a resend to the same path replaces the pending ping.

### Design pings that reveal little

The recipient's homeserver sees who sends to whom, when, the paths, and the
payload sizes. The fewer pings you send, the less it learns.

- **Point to content.** Store the new content encrypted for the recipient, and
  make the ping point to it.
- **Throttle per recipient.** Send a ping for the first new item right away,
  then no more to that recipient for 10 to 30 seconds. If more items arrived
  meanwhile, send one ping when the window ends.
- **Reuse paths.** Use one path per sender, recipient, and purpose, so each
  new ping replaces the pending one.
- **Keep the last segment opaque.** The app directory reveals which app a ping
  is for. A last segment such as `chat-alice-bob` also reveals what it's
  about; derive it from a secret you share with the recipient, or use a random
  value.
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
| `403 path_not_permitted` | Your grant can't write to the ping's path. Send under a path your grant covers. |
| `404 inbox_not_found` | The recipient has no inbox on this homeserver. Look up their homeserver again. |
| `429 sender_recipient_limit` | You have 5 pending pings to this recipient, each at its own path. Reuse a path. |
| `429 sender_limit` | You have 100 pending pings to all recipients together. |
| `429 inbox_full` | The recipient's inbox is full. |
| `429 ip_limit` | Pings sent from your network have reached their limit; see [Switch networks](#switch-networks). |
| `429 rate_limited` | You send more than 30 pings a minute or 10 at once, your network signs in too often, or your app or account has too many waiting fetches. |
| `429 ip_rate_limited` | Your network sends too often; see [Switch networks](#switch-networks). |
| `503 service_capacity_exceeded` | The homeserver holds its maximum number of pings. |
| `503 storage_unavailable` | Retry with backoff. |

For every `429` and for `503 service_capacity_exceeded`, keep the ping queued
and retry after the `Retry-After` delay. For the capacity errors, the delay is a
hint: capacity frees up when recipients acknowledge pings or pings expire. A
rejected new ping also tells you that your earlier ping at that path is no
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

## Encryption is your application's responsibility

The inbox stores and delivers ciphertext; it doesn't define how you encrypt.
Your application decides on payload versioning, key discovery, sender
authentication, key rotation, and recovery.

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
