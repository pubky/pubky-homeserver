# Inbox

Every homeserver keeps an inbox for its users. Other users send small encrypted
pings to it, and the recipient fetches and acknowledges them. This guide is for
application developers who send and receive pings. For exact request and
response formats, see the `Inbox` routes in
[`openapi-client.yml`](../pubky-homeserver/openapi-client.yml). For how the
limits protect recipients and the homeserver, see
[inbox-spam-resistance.md](inbox-spam-resistance.md).

A homeserver advertises the inbox as `inbox` in `GET /info`. Operators can
turn it off with `[inbox] enabled = false`.

## What a ping is

A ping is a small signal, at most 512 bytes, that tells the recipient the
sender has something new for them. It usually points to where the new content
is, for example an encrypted file on the sender's homeserver. One ping can
announce many new items. The homeserver never reads the payload or fetches what
it points to, so encrypt payloads before you send them.

The inbox keeps a ping until one of these happens:

- The recipient acknowledges it.
- The sender replaces it with a newer ping in the same slot.
- It expires. The sender chooses when; see [Choose an expiry](#choose-an-expiry).

Keep these delivery rules in mind:

- **A successful send means the ping is stored**, not that the recipient read it
  or could decrypt it.
- **Delivery is at least once.** Reading doesn't remove pings, so your
  application can receive the same ping more than once.
- **A newer ping replaces a pending one in the same slot.** The recipient gets
  the latest version, and might never see the replaced one.
- **Acknowledging removes a ping for every device** of the recipient. Run one
  receiving client per account, and keep received history in your application.

## Who talks to which homeserver

Pings live on the **recipient's** homeserver:

- **Receiving** uses your own homeserver and your normal grant session from the
  Pubky sign-in flow. Signing out or revoking the grant also ends inbox access.
- **Sending** uses the recipient's homeserver, which usually isn't yours. You
  sign in there as a *sender*: your app signs a proof with its grant, and the
  recipient's homeserver exchanges it for a sender token. You don't need an
  account there. A sender token can only send pings.

A homeserver accepts pings only for its own users. Sending to anyone else, or
to a disabled user, fails with `404 inbox_not_found`. Disabled users can still
fetch and acknowledge the pings they have.

## Receive pings

Run one receive loop per account. In a browser, coordinate tabs so that normally
only one runs.

1. **Wait for pings.** Fetch with a wait of 25 seconds. The request returns as
   soon as pings are pending, or after 25 seconds with an empty list. Set your
   HTTP client timeout above 25 seconds.
2. **Store each ping durably**, deduplicated by `(sender, slot, revision)`.
3. **Acknowledge the stored pings.**
4. **Process the stored pings**: decrypt them and fetch the content they point
   to.
5. Repeat.

Each fetch returns at most 100 pings, oldest first. Acknowledge a batch before
you fetch the next one; until you do, the next fetch returns the same pings.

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

An account can have 4 waiting fetches at once. A fifth ends the oldest, which
returns at once with what's pending, usually an empty list, once the oldest has
waited 5 seconds. Until then, the fifth gets `429 rate_limited`; wait for the
`Retry-After` delay before you retry. A client that runs one receive loop never
notices.

### Acknowledge only what you stored

An acknowledged ping is gone from the inbox. If your application crashes after
acknowledging but before processing, it must resume from its own stored copy.

If the sender replaced a ping after you received it, your acknowledgment
doesn't remove the newer version. You receive it on your next fetch.

If a payload doesn't decrypt, keep the ciphertext and a local failure record,
and acknowledge the ping anyway. A malformed ping must not block the queue.

### Keep your inbox from filling up

Your inbox holds a limited number of pending pings, 1,000 by default. Unknown
senders can fill it while you're offline, which delays pings from people you
know. Acknowledge every ping promptly, including pings from senders you don't
recognize, so the inbox has room again.

## Send pings

### Sign in at the recipient's homeserver

1. Look up the recipient's homeserver, for example with
   `pubky.getHomeserverOf(recipient)`.
2. Sign in there as a sender. The SDK signs a proof with your grant and sends it
   to `POST /inbox/v1/session` on that homeserver.
3. Keep the sender session for later sends to every user of that homeserver.

```js
import { InboxSender } from "@synonymdev/pubky";

const homeserver = await pubky.getHomeserverOf(recipient);
const sender = await InboxSender.signIn(session, homeserver);

// Persist the session, and restore it later.
localStorage.setItem(`inbox:${homeserver.z32()}`, sender.token);
const restored = InboxSender.restore(pubky.client, homeserver, sender.token);
```

In Rust, use `InboxSender::sign_in(&session, &homeserver)`,
`sender.token()`, and `InboxSender::restore(client, homeserver, token)`.

A sender session lasts up to a year, never longer than the grant, and ends
after 30 days without use. An identity holds at most 10 sender sessions on one
homeserver; creating another ends the oldest. Store the token as you would a
password: anyone who holds it can send as you. Revoking the grant doesn't end
sender sessions, so sign out of them when the user signs out of your app or
removes a device.

Sessions backed by a child grant can't sign in as senders yet, because they
can't sign custom proofs
([#887](https://github.com/pubky/pubky-homeserver/issues/887)). They can still
receive.

#### Sign in without the SDK

Sign this JSON with your grant's `createCustomPop`, with no other fields:

```json
{ "type": "pubky-inbox-session-v1", "audience": "<recipient's homeserver public key in z-base-32>" }
```

The audience has no `pubky` prefix, and the homeserver compares both values
byte for byte. Send the resulting `grant` and `pop` to `POST /inbox/v1/session`
and use the returned `access_token` as `Authorization: Bearer <token>`.

Create the proof right before you send it: the homeserver rejects proofs that
are 120 seconds old or older, and accepts each proof once. Sign a new proof for
every attempt, including after a timeout or a lost response.

### Send a ping

```js
await sender.send({
  recipient: recipient.z32(),
  slot: "<slot>",
  payload: "<encoded ciphertext>",
  ttlSeconds: 604800, // Optional.
});
```

- `payload` is an opaque string of 1 to 512 bytes in UTF-8, without NUL
  characters. The homeserver stores and delivers it unchanged, so your
  application chooses the encoding. With Base64, a payload carries at most 384
  bytes of ciphertext.
- `slot` decides which pending ping a new one replaces. Each sender, recipient,
  and slot holds at most one pending ping. A slot is any 1 to 64 characters
  from `A`–`Z`, `a`–`z`, `0`–`9`, `-`, and `_`.
- `recipient` is the recipient's public key in z-base-32, without the `pubky`
  prefix.

The homeserver responds the same way whether it created a new ping or replaced
a pending one.

### Choose an expiry

Each homeserver has a default expiry, 7 days unless the operator changed it,
and a maximum, 30 days unless changed. Omit `ttlSeconds` to use the default; a
longer one is capped at the maximum, so check `expiresAt` in the response.

No expiry covers every absence. Pings are wake-up signals, not the record of
what happened, so let your application catch up when it starts, for example by
checking its contacts' homeservers for content it hasn't seen.

### Send reliably

1. Publish the content the ping announces first, so it's there when the
   recipient wakes up.
2. Store the slot, recipient, and encrypted payload in a local outgoing queue. A
   newer payload for the same slot and recipient replaces a queued one.
3. Send it, and mark it as sent after it succeeds.
4. If the request fails with a timeout, a network error, or a `5xx` response,
   retry with the same slot and the latest payload, with exponential backoff
   and jitter.

Retries are safe because a resend to the same slot replaces the pending ping.

### Design pings that reveal little

The recipient's homeserver sees who sends to whom, when, the slots, and the
payload sizes. The fewer pings you send, the less it learns.

- **Point to content.** Store the new content encrypted for the recipient, and
  make the ping point to it.
- **Throttle per recipient.** Send a ping for the first new item right away,
  then no more to that recipient for 10 to 30 seconds. If more items arrived
  meanwhile, send one ping when the window ends.
- **Reuse slots.** Use one slot per sender, recipient, and application, so each
  new ping replaces the pending one.
- **Use opaque slots.** A slot such as `chat-alice-bob` reveals what the ping is
  about. Derive slots from a secret you share with the recipient, or use a
  random value.
- **Pad every payload to exactly 512 bytes**, so payload sizes reveal nothing.
- **Use unguessable content paths.** Everything under `/pub/` is publicly
  readable, so use one unguessable path per relationship.

## Handle errors

Inbox errors are JSON with a stable `code`:

```json
{ "error": { "code": "inbox_full", "message": "The recipient inbox has reached its capacity." } }
```

The SDKs report them as server errors with the status, the body as the message,
and the `Retry-After` delay.

| Response | Meaning and what to do |
| --- | --- |
| `401 unauthenticated`, `401 session_expired` | For a send: sign in again with a fresh proof. For a fetch: the grant session ended; refresh or sign the user in again. |
| `401 invalid_authentication` | The sign-in proof was rejected. Check the proof data and audience; don't retry with the same proof. |
| `404 inbox_not_found` | The recipient has no inbox on this homeserver. Look up their homeserver again. |
| `429 sender_recipient_limit` | You have 5 pending pings to this recipient, each in its own slot. Reuse a slot. |
| `429 sender_limit` | You have 100 pending pings to all recipients together. |
| `429 inbox_full` | The recipient's inbox is full. |
| `429 ip_limit` | Pings sent from your network have reached their limit; see [Switch networks](#switch-networks). |
| `429 rate_limited` | You send more than 30 pings a minute or 10 at once, your network signs in too often, or the account has 4 waiting fetches. |
| `429 ip_rate_limited` | Your network sends too often; see [Switch networks](#switch-networks). |
| `503 service_capacity_exceeded` | The homeserver holds its maximum number of pings. |
| `503 storage_unavailable` | Retry with backoff. |

For every `429` and for `503 service_capacity_exceeded`, keep the ping queued
and retry after the `Retry-After` delay. For the capacity errors, the delay is a
hint: capacity frees up when recipients acknowledge pings or pings expire. A
rejected new ping also tells you that your earlier ping in that slot is no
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

Each sender session records the sender's identity, when the session was created
and expires, and keyed hashes of the client network it signed in from. Each
pending ping records keyed hashes of the network it was sent from, for the
limits per network. The hashes are keyed with a secret derived from the
homeserver's key, so the database alone doesn't reveal any address.
