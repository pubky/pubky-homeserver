# Inbox spam and abuse resistance

This document explains how the inbox keeps spam from overwhelming recipients
and the homeserver. It's for contributors who change the inbox's pings or
limits. Read it before you add an inbox route or change a limit, so
the change keeps the protections described here.

The defenses are sized for the attackers described in
[Threat model](#threat-model). For the limits as clients see them, see
[INBOX.md](INBOX.md). The code is in
[`client_server/inbox`](../pubky-homeserver/src/client_server/inbox/mod.rs).

## The problem: senders are free

Anyone can make a Pubky identity by generating a key pair, and senders don't
need an account on the recipient's homeserver: a sender signs each ping with
their own grant. A spammer can use a new identity for every ping as easily as
one for all. This is a *Sybil attack*: one actor pretends to be
many.

So limits per sender don't stop a determined attacker on their own. The inbox
therefore ties its limits to something the attacker has to pay for: the client
IP address.

Recipients are different: they must be users of the homeserver, so the
homeserver's signup policy bounds how many recipients exist.

## Goals

The inbox protects two things:

- **Recipients.** Junk pings must not crowd out pings from people the
  recipient knows. The inbox can't read payloads, so it can't tell spam from
  real pings. It can only limit how much any sender can put in front of a
  recipient.
- **The homeserver.** No client or group of clients may exhaust storage,
  memory, database connections, or CPU, because that would also deny storage
  to every user of the homeserver.

The inbox doesn't try to stop every spam ping. The aim is to make spam
expensive, keep the damage bounded, and let recipients recover.

## Threat model

The defenses target attackers who act alone or in small groups, such as a
spammer with a script, an abusive user, or a misbehaving client. Such an
attacker controls at most a handful of addresses: a home connection, a few
rented servers, or one free IPv6 `/48` from a tunnel broker. Against them, the
goals hold: they can't take the homeserver down, and they can't keep a
recipient from hearing from their contacts for long.

Distributed attacks from thousands of addresses, such as botnets, are out of
scope. The homeserver-wide caps keep such an attack from corrupting the
homeserver, but it can still exhaust them. Stopping it is a job for
network-level protection in front of the homeserver and for the operator.

Revisit this threat model when the number of users grows about tenfold, or the
observed attacks come from many more addresses than the model assumes.

## Strategy

The defenses form layers. Each layer bounds what the layer above it lets
through.

| Layer | What it limits | Where |
| --- | --- | --- |
| 1. Limits per IP | How many of the pings one IP sends can wait at once, in total and in one inbox, and how fast it can send | `send_rate.rs`, `capacity.rs`, `rate_limit.rs` |
| 2. Limits per identity | What one sender or recipient can hold and do: pending pings, waiting long polls, and sends per minute | `limits.rs`, `capacity.rs`, `long_polls.rs`, `send_rate.rs` |
| 3. Limits per recipient | How many pings can wait in one inbox, and in all of a recipient's inboxes together | `capacity.rs` |
| 4. Homeserver-wide backstops | Total storage and memory, when everything else fails | `pending_ping_total.rs`, `rate_limit.rs` |
| 5. Request size and cost | The work one request can cause, and the connections requests can hold | `limits.rs`, `ping_proof.rs`, `http/extract.rs`, `send_queue.rs`, `query_slots.rs`, the reverse proxy |

### 1. Limits per IP

The client IP of a request comes from the listener's client identity settings,
`drive.icann_client_identity` and `drive.pubky_client_identity`. Behind a
reverse proxy in `direct` mode, every client shares the proxy's IP, and these
limits apply to all senders together. See
[Client addresses and rate limits](DEPLOY.md#client-addresses-and-rate-limits).

#### Two-level IPv6 limits

Every limit per IP applies to an IPv6 client at two levels: its `/64` and the
`/48` that contains it. A request must fit within both, and the `/48` allows 16
times as much as a `/64` (`SITE_ALLOWANCE_MULTIPLIER` in `client_ip_hash.rs`).

- **The `/48` level** stops one actor with a free `/48`, which contains 65,536
  `/64`s, from getting 65,536 allowances.
- **The `/64` level** stops one client from using up the allowance of its
  neighbors, such as phones in a mobile carrier's pool.

IPv4 limits stay per address: a `/24` would mix too many unrelated users.

The order of the checks keeps both levels from hurting each other; see
`PerIpRateLimiter::try_take` in `rate_limit.rs`:

1. Check the `/48` without taking a token, so a large prefix can't fill the
   limiter's cap on tracked keys with attempts that never count.
2. Take from the `/64`.
3. Take from the `/48`. Because the `/64` went first, a `/64` that keeps trying
   past its limit doesn't use up the allowance its neighbors share.

#### Pending pings per origin IP

Every ping is charged to its *origin*: the client IP of the request that sent
it. All pings sent from one IP share one allowance of pending pings, 2,000 by
default (`inbox.max_pending_per_origin_ip`), and 16 times that per `/48`. A new
ping beyond it gets `429 ip_limit`.

- **It breaks the multiplication of identities and pings.** Without it, one IP
  could use a new identity for every send, each with 100 pending pings.
- **A replacement keeps the charge of the ping it replaces.** A replacement
  passes no capacity check. If it moved the charge to its own origin, new pings
  from one address and replacements from another would free the first
  address's allowance without end. A ping sent to an inbox where the sender's
  last ping expired is a new ping, so it's checked and charged to its own origin.
- **It charges the address each ping is sent from.** A user who leaves a busy
  shared network is charged to their new network with their next new ping.
- **It counts rows without a lock.** A lock per origin would make all users
  behind one shared address send one at a time. Sends from one address at the
  same moment can therefore exceed the limit by a few pings.
- **An origin found at its limit isn't counted again for 10 seconds;** see
  [A reached limit isn't counted again for 10 seconds](#a-reached-limit-isnt-counted-again-for-10-seconds).

#### Pending pings per origin IP in one inbox

Pings sent from one origin can make up at most 50 of one inbox's pending pings
by default (`inbox.max_pending_per_origin_ip_per_inbox`), while no
other origin has pings in the inbox. The more of the inbox other origins hold,
the less an origin can add: its allowance shrinks with the square of the share
of the inbox they leave free. Once they hold a quarter, it can only grow to 29;
once they hold half, to 13. A new ping beyond the allowance gets `429 ip_limit`.

- **It keeps a few addresses from filling an inbox.** With a fixed allowance of
  50, filling an inbox of 1,000 would take 20 addresses. Because the allowance
  shrinks, it takes about 240.
- **A new contact gets in while one slot is free.** An origin without pings in
  the inbox can always add one until the inbox is full, or until the
  recipient's inboxes together reach their limit.
- **An IPv6 `/48` gets the same allowance, not 16 times as much.** Otherwise a
  free `/48` could hold 800 of an inbox's 1,000 slots.
- **It's exact when it's counted.** Every send to a recipient holds the
  recipient's lock, which covers all their inboxes. A share found reached
  isn't counted again for 10 seconds.

#### Send rate per origin IP

All sends from one origin share a send rate, 300 a minute and 100 at once by
default (`inbox.sends_per_origin_ip_per_minute`,
`inbox.send_burst_per_origin_ip`), at both levels. Each sender also has its own
rate of 30 a minute and 10 at once. Sends beyond the origin's rate get
`429 ip_rate_limited`; sends beyond the sender's get `429 rate_limited`.

- **Every send counts, replacements and sends to unknown recipients included.**
  Replacing costs a database write and a notification, and probing for users
  costs a lookup.
- **Rejected requests count too.** Each send carries a proof whose signatures
  the homeserver must check, and until they're checked, no sender is known. A
  request with an invalid proof or an invalid ping therefore takes a send from
  its origin. Otherwise a flood of invalid requests would cost the homeserver
  two signature checks each and the attacker nothing.
- **An origin without sends left is rejected before its body is read**, so it
  costs neither parsing nor a signature check.
- **A sender over its own rate uses up its origin's rate too.** The homeserver
  has checked both signatures by the time it knows the sender. If those sends
  were free for the origin, one sender could repeat one signed request for as
  long as its proof is accepted, and every repeat would cost the homeserver
  two signature checks. So a client that keeps sending past its own rate also
  slows down the other senders behind its address.
- **Its minimums are one sender's rate.** The homeserver refuses to start with
  lower values.

### 2. Limits per identity

- At most 100 pending pings per sender to all recipients together
  (`inbox.max_pending_per_sender`), and one per inbox: a new ping to the same
  inbox replaces the pending one. Pings to a recipient who was disabled since
  count until they expire and are deleted, or the recipient acknowledges
  them, and their sender can't replace them.
- At most 30 sends a minute and 10 at once per sender.
- At most 16 waiting long polls per grant, that is per app on one device.
  Another one gets `429 rate_limited` with a `Retry-After` of 5 seconds, after
  it checked its inbox once. It never ends a waiting poll: a fetch reads one
  inbox, so an app runs one receive loop per inbox, and loops beyond the limit
  that ended each other would all poll again at once and use up the app's
  fetch rate.
- At most 64 waiting long polls per recipient across all their apps and
  devices. Beyond that, a new poll is rejected in the same way. Each waiting
  poll checks the database when it starts, when a ping to the recipient is
  created or replaced, and when its wait ends. If a check is still running when
  the wait ends, the poll checks once more after it finishes. It doesn't
  check in between, so an idle poll costs two queries however long it waits.
- A recipient's polls that a ping woke check the database one at a time. A
  woken poll that finds nothing waits again, and that costs the recipient
  nothing: the ping went to another of their inboxes, or the poll's cursor is
  ahead of it. Senders need no account, so they decide how often that
  happens. One account therefore has at most one such check in line, however
  many polls it has waiting and however many pings arrive. Without this, an
  account had up to 64 in line, and the accounts it takes to keep every
  recipient's fetches waiting were that much fewer.
- Pings wake a recipient's waiting fetches at most once a second. A ping or
  replacement inside that second is remembered, and the fetches wake once more
  when it ends. A sender replacing its pending ping five times a second
  therefore makes a waiting fetch check the database once a second, not five
  times. The second is measured from the last wake-up, not from the start of a
  fetch, so a receive loop that fetches again after a wake-up stays in the same
  window. The ping is stored at once; only the wake-up is combined, and a fetch
  that already finds a ping in the database isn't delayed. Each replica keeps
  its own wake windows.

### Inboxes keep apps apart

An inbox is a `.inbox` file that the recipient's app writes in a directory of
their storage, and a ping's path is that file's path. Sends to any other path
get `404 inbox_not_found`, so strangers can only reach inboxes that the
recipient's apps created. Deleting the file deletes the inbox and its
pending pings, in the same transaction. A send locks the file's row while it
stores its ping, so the delete waits for it and can't leave a ping behind.

The file scopes the inbox's pings: sending needs `w` on it, fetching `r`, and
acknowledging `w`. A send has the capabilities of the grant that signed it. So
a sender can only put pings into the namespaces its grant may write, a recipient's app only sees the pings its grant
may read, and an app that can only read can't drop pings another app still has
to process. Acknowledgments outside the scope are ignored like unknown ones, so
they reveal nothing.

Capabilities don't limit what an attacker can store: an attacker signs its own
grants with any capabilities. They protect apps of one recipient from each other, not
the recipient from strangers.

### 3. Limits per recipient

An inbox holds at most 1,000 pending pings by default
(`inbox.max_pending_per_inbox`), and all of a recipient's inboxes together at
most 5,000 (`inbox.max_pending_per_recipient`). These limits protect the
homeserver, not the recipient: they stop one account from growing without end,
however many inboxes its apps create. When either is reached, new pings get
`429 inbox_full`.

The total isn't shared out among origins. An origin's share is counted in each
inbox on its own, so the same origins get a full share in every inbox of a
recipient; see
[A few addresses can fill the total of a recipient with many inboxes](#a-few-addresses-can-fill-the-total-of-a-recipient-with-many-inboxes).

- **Replacing a pending ping never counts.** A known contact who already has a
  pending ping is never locked out.
- **Accepted pings are never evicted** to make room for new ones. Evicting
  would let an attacker push out real pings.

A recipient recovers by acknowledging pings, including junk ones, or by
deleting an inbox, which deletes its pings.

### Which limit a sender is told

A new ping that exceeds several limits on pending pings is told one of them,
in this order:

1. The homeserver's cap: `503 service_capacity_exceeded`.
2. The sender's limit: `429 sender_limit`.
3. The origin's limit, per `/64` and then per `/48`: `429 ip_limit`.
4. The recipient's limit, and then the inbox's: `429 inbox_full`.
5. The origin's share of the inbox: `429 ip_limit`.

The limits closest to the sender come first, because the sender can act on
them. A full inbox comes before the origin's share of it: no origin has room
in a full inbox, and the sender should learn that switching networks won't
help. A sender who clears one limit can therefore run into the next.

### A reached limit isn't counted again for 10 seconds

The homeserver finds out whether a new ping fits by counting pending pings:
those of its sender, of its origin, and of its recipient. The count reads
every one of them, up to 32,000 for an origin `/48` and 5,000 for a recipient.
Whoever is at a limit could keep sending new pings, and each would be counted
only to be rejected. The sends that can't succeed would then cost the most.

So the homeserver remembers each limit that a count finds reached for 10
seconds, and rejects new pings that would exceed it without counting:

- **It covers every limit on pending pings:** per sender, per origin, per
  recipient, per inbox, and an origin's share of an inbox.
- **Replacements aren't affected.** They never count against a limit.
- **Room that opens up shows after at most 10 seconds.** A new ping can be
  rejected for that long after the recipient acknowledged pings, or expired
  pings were deleted. These responses have a `Retry-After` of 60 seconds, so
  a client that waits for it doesn't notice.
- **An expired ping counts until cleanup deletes it,** which takes up to
  about 30 seconds. A sender can ask for an expiry of one second. If such
  pings stopped counting at once, senders with free identities could store
  them faster than cleanup deletes them, limited only by their send rate: an
  IPv6 `/48` could leave about 1,500 expired rows in one inbox between two
  cleanup runs. Every fetch of that inbox without a cursor, and every count
  for a new ping to that recipient, would read them. Counted, the expired
  rows in an inbox never exceed the inbox's limit, however short the pings
  live and even while cleanup fails.
- **The limit a sender is told can differ from the order above.** A
  remembered limit is reported without a count. A limit that is reached but
  not remembered yet is reported by the next count only, also if it comes
  earlier in the order.
- **It's kept in memory, per replica**, like the send rates.

A send to a deleted inbox gets `404 inbox_not_found` before any of them, and
the send rates are checked before the inbox is looked up.

### 4. Homeserver-wide backstops

| Cap | Default | When reached |
| --- | --- | --- |
| Pending pings | 10,000,000, `inbox.max_pending_total` | `503 service_capacity_exceeded` for new pings |
| Senders tracked by the send-rate limiter | 1,000,000 | `429 rate_limited` for senders not yet tracked |
| IPs tracked by the send-rate limiter | 1,000,000 per level | `429 ip_rate_limited` for IPs not yet tracked |

A cap decides how the homeserver fails when an attacker gets past the other
layers. Without the ping cap, the disk fills up and PostgreSQL stops writing,
which stops file storage for every user too. With it, only new pings fail.
Recipients still fetch and acknowledge, senders still replace pending pings,
and capacity returns by itself as pings are acknowledged, or expire and are
deleted.

The ping cap is checked against a count that the homeserver refreshes in the
background, so it can be overshot slightly. Between two counts the homeserver
only adds the pings it creates, so the cap can also reject new pings until the
next count although pings were acknowledged or expired meanwhile. Set it far
above normal use, sized to the disk you provision.

- **The count never delays the homeserver.** Start-up doesn't wait for it.
  Until the first count finishes, the cap counts only the pings received since
  the start, so a homeserver that restarts near its cap can overshoot it for
  that long.
- **The count refreshes every 10 seconds while it's fast.** It reads every
  pending ping, so it slows down as the table grows. A count is followed by a
  pause 20 times as long as it took, if that is more than 10 seconds: a count
  of 3 seconds refreshes every minute. The time a count waits for a database
  connection isn't part of that, so after an outage the next count comes 10
  seconds later. A count that PostgreSQL cancels after 30 seconds, for example
  while the table is locked, is followed by a pause of 10 minutes.

Senders hold no other state on the homeserver. A send is authenticated by the
proof it carries, so there are no sender sessions to cap, store, or clean up.

### 5. Request size and cost

- Request bodies are limited before they're parsed: about 24 KiB for a send,
  which carries a grant of up to 16 KiB and a proof of up to 8 KiB, and 64 KiB
  for an acknowledgment.
- Payloads are at most 512 bytes, so a count of pings also bounds storage.
- A fetch returns at most 100 pings, and an acknowledgment takes at most 100
  entries.
- A fetch reads one inbox, and finds its pings through an index. So it reads
  the pings it returns, and the expired pings before them that cleanup hasn't
  deleted yet, of which an inbox holds at most its limit. It reads nothing of
  the recipient's other inboxes. A fetch across inboxes would have to pass
  over every ping the session can't read.
- A long poll waits at most 25 seconds and doesn't hold a database connection
  while waiting. If the connection that wakes waiting polls fails, the
  homeserver wakes them all once it is connected again, 200 per second, so
  they don't all query the database at once. A poll it hasn't reached yet
  finds its pings when its wait ends, at the latest.
- A send checks credential sizes before verifying signatures, and verifies
  them without a database query.

#### A send's proof is accepted for 120 seconds, and not recorded

A sender signs each ping with a proof that names this homeserver and contains
the ping. The homeserver accepts it for 120 seconds, as often as it arrives,
and keeps no record of the proofs it has seen.

- **A captured request can only send its own ping again.** That replaces the
  sender's pending ping in that inbox with the captured one, also if the
  sender sent a newer one meanwhile. If the recipient acknowledged the ping
  meanwhile, or deleted the inbox and created it again, it stores the ping
  again.
- **Capturing a request takes whoever ends its TLS connection:** the
  homeserver or its reverse proxy, which can drop or delay pings anyway.
- **Recording proofs would cost a database write per send**, and a table that
  free identities could fill.

#### Inbox requests can't take the homeserver's connections

The inbox runs its queries in a connection pool of its own, with 4
connections. File storage and sign-in use the homeserver's pool, so they keep
their connections however slow the pings table is.

Every send takes the advisory locks of its sender and its recipient. A request
that waited for one in the database would hold a pooled connection while
waiting, so a burst could take every connection the inbox has. Sends wait
for their turn in memory first:

- One send at a time runs per sender and per recipient. The others wait
  without a connection, in arrival order.
- At most 32 sends per sender and per recipient can be in progress. The next
  one gets `429 rate_limited` right away.
- All sends together use at most half the inbox's pool.
- A request that doesn't get its turn within 5 seconds fails with
  `503 storage_unavailable` instead of piling up. The response has a
  `Retry-After` of 5 seconds, so that clients don't retry at once and keep a
  busy database busy.

The advisory locks stay, for correctness across replicas.

Fetches and acknowledgments take no locks and run one short query each. While
the database is slow, each query still holds a connection for as long as it
takes, so their queries share a quarter of the inbox's pool. A query that
gets no share within 5 seconds fails with `503 storage_unavailable`, with the
same `Retry-After`. A waiting fetch holds a connection only while it checks
for pings, not while it waits.

A send that a full inbox rejects runs one more query, which measures the inbox
for the metrics. That query takes one of the connections of fetches and
acknowledgments only if one is free at that moment, and never waits for one.
Otherwise the inbox goes unmeasured. Sends need no account, so if they waited
in line there, a flood of them could keep recipients from fetching and
acknowledging. An inbox is measured at most once in 10 seconds, however many
pings it rejects in that time, so the metrics count full inboxes, not rejected
pings.

So sends use up to 2 connections and these queries 1. The fourth is for the
inbox's background tasks, which count the pending pings and delete the
expired ones. Inbox statements take milliseconds, so few connections carry
many requests.

These shares hold only while requests run to their end. A request that is
cancelled, for example because its client disconnects, frees its turn or its
slot at once, but its connection stays busy until its statement ends. Clients
that retry while a lock stalls the pings table can therefore take every
connection of the inbox's pool. Two things bound that:

- The pool is the inbox's own, so only inbox requests wait. One that gets no
  connection within 5 seconds fails with `503 storage_unavailable`.
- PostgreSQL cancels every statement on the inbox's pool after 30 seconds,
  lock waits included, so the connections come back.

Each replica opens up to 5 PostgreSQL connections for the inbox: the 4 of its
pool, and one that listens for new pings.

#### Fetches and acknowledgments are limited per account and per app

All fetches and acknowledgments of a homeserver share one connection of the
inbox's pool, and a request that waits 5 seconds for it fails. An account
that sent requests faster than that connection serves them would make every
other recipient's fetches and acknowledgments fail. So the inbox limits how
often an account sends them:

| Per | Fetches | Acknowledgments |
| --- | --- | --- |
| Grant, that is one app on one device | 150 a minute, 60 at once | 150 a minute, 60 at once |
| Recipient, across all their grants | 300 a minute, 120 at once | 300 a minute, 120 at once |

A request over a limit gets `429 rate_limited` with `Retry-After`.

- **The limit is keyed by the signed-in session**, so it can't be passed to
  another user or avoided by changing a header.
- **A grant gets half its recipient's rate.** One app that sends too often
  then can't use up what the user's other apps need.
- **Fetches and acknowledgments have rates of their own**, so an app that
  fetches too often can still acknowledge.
- **A request without a session takes nothing from a rate**, and a rejected
  acknowledgment's body isn't read.
- **The rates are far above what receive loops need.** A fetch that waits
  counts once, when it starts, so the 64 fetches a recipient can have waiting
  start 154 times a minute. Reading all 5,000 pings a recipient can hold
  takes 50 fetches and 50 acknowledgments.

The rates are fixed, and each replica keeps its own.

#### Fetches and acknowledgments per network are up to the operator

The inbox doesn't limit fetches or acknowledgments per network. Each costs a
session lookup before its own query, like any other request with a grant
session, and that lookup uses the homeserver's pool, not the inbox's. So one
network that floods them could still take the homeserver's connections, as it
could with requests to any other route
([#927](https://github.com/pubky/pubky-homeserver/issues/927)).

These two routes therefore pass the same middleware as the rest of the
homeserver, and the operator limits them in the same two ways: with the
reverse proxy, or with `drive.rate_limits` rules for `GET /inbox/pings` and
`POST /inbox/pings/ack`. A rule is checked before the session lookup. Sends
keep the inbox's own limits, and no rule applies to them.

Use `key = "ip"` for these rules, not `key = "user"`. A rule with
`key = "user"` takes the user from the request's host or `pubky-host` header,
not from the session:

- Whoever sends requests can name any user there, so the rule limits nobody
  who changes the name.
- Anyone can send requests under another user's name without a session, and
  use up that user's allowance.
- A request without the name is rejected.

## Design rules

- **Reject cheaply and early.** Put the check before the expensive work, such
  as reading the body, verifying a signature, or opening a transaction.
- **Tie limits to something that costs the attacker.** A limit per identity
  slows down only honest clients. Combine it with a limit on something scarce.
- **Reject at a cap; don't evict what belongs to someone else.** Evicting
  within one identity's own resources is fine, as with long polls.
- **Bound every in-memory structure.** Attackers choose keys freely.
- **Count what exists, not what was allocated.** Capacity counts stored rows,
  so acknowledgment and cleanup free capacity without bookkeeping. An expired
  row counts until it's deleted, so the limits bound what is stored, not
  only what is pending.
- **Make limits configuration only when clients can't tell.** Otherwise, keep
  them constants.

## Accepted risks

### Many addresses can fill an offline recipient's inbox

Filling an inbox of 1,000 takes about 240 addresses or `/48`s, far more than
the threat model assumes. Real senders who have a pending ping in the inbox can
always replace it. Others get `429 inbox_full` until the recipient returns or
the junk expires, so their wake-up is delayed, but nothing is lost: pings point
to content on the sender's homeserver, and a returning client catches up from
there. Senders choose expiries of up to a year by default, so junk can stay
that long unless the recipient's apps acknowledge it.

For each new ping rejected because an inbox reached its own limit, the metrics
record how many origin sites hold pings in it, how many the largest one holds,
and how long its pings have piled up, without identifying the recipient, the
senders, or their addresses. A ping rejected for the recipient's total across
inboxes isn't measured, and neither is one rejected while fetches and
acknowledgments use all their database connections. Pings that piled up over
days belong to a recipient who has been offline. If inboxes fill up within
hours with many origins, attackers have more addresses than the limit stops.

### A few addresses can fill the total of a recipient with many inboxes

An origin's share is counted in each inbox on its own, and the recipient's
total of 5,000 isn't shared out among origins. The same addresses can therefore
hold a share in every inbox a recipient has.

With more than five inboxes, the total is reached before the inboxes are full.
The more inboxes there are, the fewer pings each one needs by then, and the
fewer addresses that takes. With the default limits, keeping new senders out
of all of a recipient's inboxes takes:

| Inboxes the recipient has | Addresses or `/48`s |
| --- | --- |
| 5 or fewer | About 240, which fill every inbox |
| 10 | About 20 |
| 20 | 7 |

From about ten inboxes on, a handful of addresses is enough, so the goal of
the threat model no longer holds for that recipient. New senders are then kept
out of inboxes that aren't full, too.

The effect is the same as for a full inbox. Senders with a pending ping can
still replace it, others get `429 inbox_full`, and the recipient recovers by
acknowledging pings or deleting inboxes.

The total stays a plain count because it protects the homeserver, not the
recipient. How many inboxes a user has is up to their apps, so
[docs/INBOX.md](INBOX.md#keep-your-inbox-from-filling-up) tells app developers
to create only the inboxes they need.

### Many addresses can fill the homeserver-wide ping cap

An IPv4 address or an IPv6 `/64` holds at most 2,000 pending pings, and an IPv6
`/48` at most 32,000. Filling the cap of 10,000,000 takes about 5,000 IPv4
addresses or about 300 `/48`s, a distributed attack. If it happens, tighten the
limits per IP; raising the cap only raises the number of addresses needed.

### Many addresses can lock new senders out

Each limiter tracks at most 1,000,000 keys. At the cap, keys that aren't
tracked yet are rejected until tracked buckets fill up again.

Identities are free, so the limiter of the send rate per sender is the easiest
to fill: an attacker can use a new identity for every send. A new sender that
finds the limiter full first drops the buckets that have filled up again, at
most once a second, so an identity that sent once holds its place for 2 to 3
seconds. Sends are limited per origin, so keeping the limiter full takes more
than 4,000 `/48`s or 60,000 IPv4 addresses that all send at their full rate.

### Limits are per replica

Rate-limit buckets, queues, and long-poll counts live in memory. A restart
refills them, and each replica keeps its own, so N replicas allow N times the
sends. The limits on pending pings count rows in PostgreSQL, so
they hold across replicas.

### Invalid bearer tokens cost a database query

A fetch or an acknowledgment looks up its bearer token as a grant session. A
client can send random tokens without signing in. Each lookup is a single
query on a unique index; the per-network limit at the reverse proxy stops a
flood. Sends carry no bearer token.

### A revoked grant can send until it expires

A send is verified from its grant and proof alone. The sender's grant usually
belongs to another homeserver, so this homeserver can't see whether it was
revoked. A client that still holds the grant and its key can send until the
grant expires, within the same limits as any sender.

This also holds for a grant of one of this homeserver's own users, which the
homeserver could look up. A send is verified without a database query, and
whether a revoked grant can send shouldn't depend on where the sender's
account is. Signing out doesn't stop a client from sending either.
