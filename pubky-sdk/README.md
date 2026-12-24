# Pubky SDK

The homeserver SDK: everything a user or app needs to manage an account and its data on a Pubky homeserver. One facade (`Pubky`) plus focused actors for sessions, storage API, signer helpers, and QR auth flow for keyless apps.

Rust implementation of [Pubky](https://github.com/pubky/pubky-homeserver) SDK.

## Install

```toml
# Cargo.toml
[dependencies]
pubky = "0.x"            # this crate
# Optional helpers used in examples:
# pubky-testnet = "0.x"
```

## Quick start

```rust no_run
use pubky::prelude::*;
use pubky::ClientId;

# async fn run() -> pubky::Result<()> {

let pubky = Pubky::new()?; // or Pubky::testnet() for local testnet.

// 1) Create a new random key user and bound to a Signer
let keypair = Keypair::random();
let signer = pubky.signer(keypair);

// 2) Sign up on a homeserver (identified by its public key)
let homeserver = PublicKey::try_from("o4dksf...uyy").unwrap();
signer.signup(&homeserver, None).await?;
let session = signer.signin(ClientId::new("my-cool-app").unwrap()).await?;

// 3) Read/Write as the signed-in user
session.storage().put("/pub/my-cool-app/hello.txt", "hello").await?;
let body = session.storage().get("/pub/my-cool-app/hello.txt").await?.text().await?;
assert_eq!(&body, "hello");

// 4) Public read of another user’s file
let txt = pubky
    .public_storage()
    .get(format!(
        "{}/pub/my-cool-app/hello.txt",
        session.info().public_key()
    ))
    .await?
    .text().await?;
assert_eq!(txt, "hello");

// 5) Keyless app flow (QR/deeplink)
let caps = Capabilities::builder()
    .write("/pub/example.com/")
    .expect("static scope is canonical")
    .finish();
let flow = pubky.start_grant_auth_flow(
    &caps,
    AuthFlowKind::signin(),
    ClientId::new("my-cool-app").unwrap(),
)?;
println!("Scan to sign in: {}", flow.authorization_url());
let app_session = flow.await_approval().await?;

// 6) Optional (advanced): publish or resolve PKDNS (_pubky) records
signer.pkdns().publish_homeserver_if_stale(None).await?;
let resolved = signer.pkdns().get_homeserver().await;
println!("Your current homeserver: {:?}", resolved);

# Ok(()) }
```

## Error-body limits

HTTP status checking leaves successful response bodies unread. For HTTP errors,
the client captures up to 4096 body bytes for the error message. Change this limit when creating the client:

```rust,no_run
use pubky::{Pubky, PubkyHttpClient};

let client = PubkyHttpClient::builder()
    .max_error_body_bytes(1024)
    .build()?;
let pubky = Pubky::with_client(client);
# Ok::<_, pubky::BuildError>(())
```

The setting applies to checked requests made through that client except
credential refresh. Refresh HTTP failures always skip and cancel response
bodies regardless of `max_error_body_bytes`. Refresh request failures surface
as `Error::CredentialRefresh(CredentialRefreshError)`; a refresh response over
the client's byte limit is its `Oversized` variant. Other error categories
keep their original variants. The refresh request error retains an optional
HTTP status and the `Retry-After` delay, which `retry_after()` returns, but
redacts HTTP response bodies and request URLs from `Display` and `Debug`.
Other checked request errors use the captured message. Set the limit to `0`
to skip error-body reads and use the HTTP status reason as that message.
Positive limits preserve short messages and mark longer ones with
`\n[response body truncated at N bytes]`.

The limit caps captured response bytes. Invalid UTF-8 can expand the message to
three times that size, plus the truncation marker. Transport buffers and
allocations add memory overhead.

In JavaScript, use `Pubky.withClient(new Client({ maxErrorBodyBytes: 1024 }))`.

## Event-stream limits

Event subscriptions use `sse-core` with a default limit of `usize::MAX`,
which is effectively unbounded.
Set a client-side limit per subscription to reject oversized or unterminated
SSE payloads in historical and live streams:

```rust,no_run
# async fn example(pubky: pubky::Pubky, user: pubky::PublicKey) -> pubky::Result<()> {
let stream = pubky.event_stream_for_user(&user, None)
    .max_event_bytes(8192)
    .live()
    .subscribe()
    .await?;
# Ok(()) }
```

In JavaScript, use `.maxEventBytes(8192)` on the event-stream builder.
Rust rejects zero at subscription time; JavaScript requires an integer in
`1..=4294967295` when setting the limit.

The limit applies separately to accumulated event data, each event name, and
each ID. Data includes the newlines joining
`data` fields; repeated `event` and `id` fields replace their previous values.
Comments and unknown fields are skipped without buffering their contents.
Field prefixes, framing line endings and a leading UTF-8 BOM do not count.
There is no total block or stream byte limit. This setting is independent of
`.limit()` (event count) and `max_error_body_bytes`.

On overflow, the SDK closes the response and yields one validation error, then
ends the Rust stream or errors the JavaScript `ReadableStream`. It still skips
malformed Pubky events and unknown event types within the limit.

All subscriptions replace invalid UTF-8 and discard incomplete events at EOF.
Transport errors release the response and end the stream. This changes the
previous default parser's behavior, which reported UTF-8 errors and could
continue after a transport error.

Parser memory is a multiple of the limit because data, event names and IDs have
separate buffers, with additional UTF-8 replacement and URL encoding overhead.
Transport buffers and events retained by the application are outside this limit.

## Key formats (display vs transport)

`PublicKey` has two string representations:

- **Display format**: `pubky<z32>` (used for logs/UI and human-facing identifiers).
- **Transport/storage format**: raw `z32` (used for hostnames, storage owner path segments, legacy headers, query params, serde/JSON, and database storage).

Use `.z32()` whenever you are building hostnames or transport values (for example `_pubky.<z32>`, `/storage/<z32>/...`, or the legacy `pubky-host` header). Use `Display`/`.to_string()` when you want the prefixed identifier for people.

### Reuse a single facade across your app

Use a shared `Pubky` (via cloning it, passing down as argument or behind `OnceCell`) instead of constructing one per request. This avoids reinitializing transports and keeps the same client available for repeated usage.

## Mental model

- `Pubky` - facade, always start here! Owns the transport and constructs actors.
- `PubkySigner` - local key holder. Can `signup`, `signin`, approve QR auth, publish PKDNS.
- `PubkySession` - authenticated “as me” handle. Exposes session-scoped storage. `session.as_grant()` adds grant-only calls such as `account()` for storage use and quota (sessions with read permission on `/`).
- `GrantManager` - account-level grant listing and revocation using an authenticated root session.
- `PublicStorage` - unauthenticated reads of others’ public data.
- `Pkdns` - resolve/publish `_pubky` records.

#### Transport:

- **`PubkyHttpClient`** : handles requests to pubky public-key hosts.

## Examples

### Storage API (session & public)

Session (authenticated):

```rust no_run
use pubky::{ClientId, Keypair, Pubky};

# async fn run(keypair: Keypair) -> pubky::Result<()> {

let pubky = Pubky::new()?;
let session = pubky
    .signer(keypair)
    .signin(ClientId::new("my-cool-app").unwrap())
    .await?;

let storage = session.storage();
storage.put("/pub/my-cool-app/data.txt", "hi").await?;
let text = storage.get("/pub/my-cool-app/data.txt").await?.text().await?;

# Ok(()) }
```

Public (read-only):

```rust no_run
use pubky::{Pubky, PublicKey};

# async fn run(user_id: PublicKey) -> pubky::Result<()> {

let pubky = Pubky::new()?;
let public = pubky.public_storage();

let file = public
    .get(format!("{user_id}/pub/example.com/file.bin"))
    .await?
    .bytes()
    .await?;

let entries = public
    .list(format!("{user_id}/pub/example.com/"))?
    .limit(10)
    .send()
    .await?;
for entry in entries {
    println!("{}", entry.to_pubky_url());
}

# Ok(()) }
```

See the [Public Storage example](https://github.com/pubky/pubky-homeserver/tree/main/examples/rust/3-storage).

Batch read (many small public files from one homeserver in one request):

```rust no_run
use pubky::{BatchReadItem, FeatureSupport, Pubky, PublicKey};

# async fn run(homeserver: PublicKey, user_id: PublicKey) -> pubky::Result<()> {

let public = Pubky::new()?.public_storage();

if public.batch_read_support(&homeserver).await == FeatureSupport::Supported {
    let addresses = [
        (&user_id, "/pub/example.com/a.json"),
        (&user_id, "/pub/example.com/b.json"),
    ];
    // One item per address, in the same order.
    for item in public.get_many_from(&homeserver, addresses).await? {
        match item {
            BatchReadItem::Found { content, .. } => println!("{} bytes", content.len()),
            BatchReadItem::NotFound => println!("no such file"),
            // Too large for a batch, past the homeserver's item limit, not public, or failed.
            other => println!("not returned: {other:?}"),
        }
    }
}

# Ok(()) }
```

`get_many_from` sends one request to the homeserver you name, which can differ from the one a user's record points to. It does not split long lists, retry, or fall back to `get`: a refused request, such as a `429` with its `Retry-After`, is returned as an error for the caller to pace.

Path rules:

- Session storage uses **absolute** paths under `/pub/` or `/priv/`.
- Public storage uses **addressed** form `pubky<user>/pub/app/file.txt` (preferred) or `pubky://<user>/...`.
- A path is the file's plain name, such as `/pub/app/My File.txt`; the SDK percent-encodes it when it builds the HTTP URL.
- Listings and events return `pubky://<user><path>` with the same plain name, which is also the form a listing cursor takes.
- A storage path cannot be both an exact file and an implicit folder prefix. For example:
  - if `/pub/app/foo` exists, writing `/pub/app/foo/bar.json` returns `409 Conflict`.
  - if descendants under `/pub/app/foo/` exist, writing `/pub/app/foo` returns `409 Conflict`.

**Convention:** put your app’s public data under a domain-like folder in `/pub`, e.g. `/pub/my-new-app/`.

See [Private Storage](../docs/PRIVATE_STORAGE.md) for `/priv/` access and events.

### Resolve identifiers into transport URLs

Use [`resolve_pubky`] to turn a public resource identifier into its canonical HTTPS homeserver URL. `PubkyHttpClient::request_async` resolves the transport and falls back to legacy storage addressing when needed:

```rust no_run
# use pubky::{PubkyHttpClient, resolve_pubky};
# use reqwest::Method;
# async fn run() -> pubky::Result<()> {
let client = PubkyHttpClient::new()?;
let url = resolve_pubky("pubkyoperrr8wsbpr3ue9d4qj41ge1kcc6r7fdiy6o3ugjrrhi4y77rdo/pub/pubky.app/posts/0033X02JAN0SG")?;
assert_eq!(
    url.as_str(),
    "https://_pubky.operrr8wsbpr3ue9d4qj41ge1kcc6r7fdiy6o3ugjrrhi4y77rdo/storage/operrr8wsbpr3ue9d4qj41ge1kcc6r7fdiy6o3ugjrrhi4y77rdo/pub/pubky.app/posts/0033X02JAN0SG"
);

let response = client.request_async(Method::GET, url).await?.send().await?;
# Ok(())
# }
```

The high-level Rust storage APIs and JavaScript `Client.fetch` do this automatically, so their storage requests remain compatible with older homeservers. Other HTTP clients can send the canonical `/storage/{owner}/...` URL only to homeservers that advertise `path-addressed-storage`.

## Inbox

Send small pings to other users, and receive your own. An app creates an inbox
in a directory of its user's storage, and senders ping that directory.
Sending and acknowledging need write capability on the inbox, fetching read
capability. `Inbox::send` finds the recipient's homeserver and sends the ping
there, signed with your grant. See [the inbox guide](../docs/INBOX.md).

A ping says that something is new; it isn't a message queue. A sender's newer
ping to an inbox replaces their pending one, and an inbox stays, with its
pings, until you delete it.

> [!WARNING]
> The inbox is experimental. Expect breaking changes in any release.

```rust no_run
use pubky::{InboxFetchOptions, MAX_INBOX_FETCH_WAIT, OutgoingPing, PubkySession, PublicKey};
# async fn run(session: PubkySession, recipient: PublicKey) -> pubky::Result<()> {
// Create an inbox once, so others can ping you there. It stays until you
// delete it.
session.inbox().create("/pub/my-app/chat/").await?;

// Send to another user's inbox. This replaces your pending ping there.
session
    .inbox()
    .send(&OutgoingPing {
        recipient,
        inbox: "/pub/my-app/chat/".into(),
        payload: Some("<your payload>".into()),
        ttl: None,
    })
    .await?;

// Receive from that inbox: wait for a ping as long as the homeserver allows,
// handle the pings, then acknowledge them, which deletes them.
let pings = session
    .inbox()
    .fetch(
        "/pub/my-app/chat/",
        InboxFetchOptions { wait: Some(MAX_INBOX_FETCH_WAIT), ..InboxFetchOptions::default() },
    )
    .await?;
session.inbox().acknowledge(&pings).await?;
# Ok(()) }
```

## PKDNS (Pkarr)

Resolve another user’s homeserver (`_pubky` record), or publish your own via the signer.

```rust no_run
use pubky::{Pubky, PublicKey, Keypair};
# async fn run(other: PublicKey, new_homeserver_id: PublicKey) -> pubky::Result<()> {
let pubky = Pubky::new()?;

// read-only homeserver resolver
let host: Option<PublicKey> = pubky.get_homeserver_of(&other).await?;

// publish with your key
let signer = pubky.signer(Keypair::random());
signer.pkdns().publish_homeserver_if_stale(None).await?;
// or force republish (e.g. homeserver migration)
signer.pkdns().publish_homeserver_force(Some(&new_homeserver_id)).await?;
// resolve your own homeserver
signer.pkdns().get_homeserver().await?;

# Ok(()) }
```

If you already have the user's signed Pkarr packet, use
`homeserver_key_from_packet` to get the homeserver's public key. The SDK
applies Pubky's delegation rules to the `_pubky` record, so you can pick up
protocol changes by updating the SDK without maintaining your own parser.

```rust no_run
# use pubky::{InvalidHomeserverTarget, pkarr::SignedPacket};
# fn example(packet: &SignedPacket) -> Result<(), InvalidHomeserverTarget> {
let host = pubky::homeserver_key_from_packet(packet)?;
# Ok(()) }
```

### Pubky QR auth for third-party and keyless apps

Request an authorization URL and await approval.

**Typical usage:**

1. Start a flow with `pubky.start_grant_auth_flow(&caps, ..)`. To set a custom
   relay, use `PubkyGrantAuthFlow::builder()`.
2. Show `authorization_url()` (QR/deeplink) to the signing device (e.g., [Pubky Ring](https://github.com/pubky/pubky-ring) — [iOS](https://apps.apple.com/om/app/pubky-ring/id6739356756) / [Android](https://play.google.com/store/apps/details?id=to.pubky.ring)).
3. Call `await_approval()` to get a `PubkySession`. To work with the grant
   credential directly, call `await_credential()`. You can build a session
   from it later with `PubkySession::from_grant_credential`.

Grant sign-up and sign-in require homeserver v0.10.0 or later. If your app
uses cookie requests for QR or deep-link login, confirm that the signing apps
your users rely on support grant links before upgrading the requesting app.

Start a grant sign-in if the signer has already registered the account. Use
grant sign-up if the account still needs to be created. Signers can still
approve legacy requests from older apps.

You can use a restored cookie session until signout or expiry. Choose the
restore method that matches what your app saved.

- For a `<pubkey>:<cookie_secret>` string, use `pubky.restore_session(&secret)`.
- For a browser WASM snapshot from `PubkySession::export()`, use
  `PubkySession::import(&snapshot, Some(pubky.client().clone()))`. The
  snapshot holds base64-encoded metadata. The original browser cookie jar
  must still contain the session cookie.

```rust
# use pubky::{AuthFlowKind, Capabilities, ClientId, Keypair, Pubky};
# async fn auth() -> pubky::Result<()> {

let pubky = Pubky::new()?;
// Read/Write capabilities for acme.app route
let caps = Capabilities::builder()
    .read_write("/pub/example.com/")
    .expect("static scope is canonical")
    .finish();

// Start the flow using the default relay (see “Relay & reliability” below)
let flow = pubky.start_grant_auth_flow(
    &caps,
    AuthFlowKind::signin(),
    ClientId::new("example.com").expect("static client id is valid"),
)?;
println!("Scan to sign in: {}", flow.authorization_url());

// On the signing device, approve with: signer.approve_auth(flow.authorization_url()).await?;
# pubky.signer(Keypair::random()).approve_auth(flow.authorization_url()).await?;

let session = flow.await_approval().await?;

# Ok(()) }
```

Optional x-callback parameters let the authenticator return control to the
requesting app after it has handled the deep link.

```rust
# use pubky::{AuthFlowKind, Capabilities, ClientId, PubkyGrantAuthFlow};
# use pubky::deep_links::XCallbackParams;
# fn callback_flow() -> pubky::Result<()> {
let caps = Capabilities::builder()
    .read_write("/pub/example.com/")
    .expect("static scope is canonical")
    .finish();
let callbacks = XCallbackParams {
    x_source: Some("Example App".into()),
    x_success: Some("example://auth/success?nonce=unique".into()),
    x_error: Some("example://auth/error?nonce=unique".into()),
    x_cancel: Some("example://auth/cancel?nonce=unique".into()),
};

let flow = PubkyGrantAuthFlow::builder(
    &caps,
    AuthFlowKind::signin(),
    ClientId::new("example.com").expect("static client id is valid"),
)
.x_callback(callbacks)
.start()?;
# drop(flow);
# Ok(()) }
```

Approve an auth request

```rust ignore
let approval = signer.approve_auth(authorization_url).await?;
```

Both methods return the approved capabilities after relay delivery. Grant approvals also
include `grant_id` and `client_id`. To confirm a direct grant exchange, look for its ID
in `GrantManager::new(&root_session).list().await?`.

`handle_deeplink()` returns `Some(approval)` for auth links and `None` after direct
signup. Wrappers returning `Result<()>` can discard the result with `.await.map(|_| ())`.

`approve_auth()` approves every requested capability. To approve fewer scopes
or actions, use `approve_auth_with_capabilities()`:

```rust ignore
// The request includes `/pub/example.app/:rwe`; the user approves only read.
let approved = Capabilities::builder().read("/pub/example.app/")?.finish();
signer
    .approve_auth_with_capabilities(authorization_url, &approved)
    .await?;
```

See [selecting capabilities on the signing device][select-capabilities] for
validation rules, empty approvals, and encryption key delivery.

[select-capabilities]:
  ../docs/scoped-encryption-keys.md#select-capabilities-on-the-signing-device

See the fully functional [**Auth Flow Example**](https://github.com/pubky/pubky-homeserver/tree/main/examples/rust/2-auth_flow).

#### Relay & reliability

- If you don’t specify a relay, the auth flow defaults to a Synonym-hosted relay. If that relay is down, logins won’t complete.
- For production and larger apps, run **your own relay** (MIT, Docker): [https://httprelay.io](https://httprelay.io).
  The channel is derived as `base64url(hash(secret))`; the token is end-to-end encrypted with the `secret` and cannot be decrypted by the relay.

**Custom relay example**

```rust
# use pubky::{Pubky, PubkyGrantAuthFlow, Capabilities, AuthFlowKind, ClientId};
# async fn custom_relay() -> pubky::Result<()> {
let pubky = Pubky::new()?;
let caps = Capabilities::builder()
    .read("/pub/example.com/")
    .expect("static scope is canonical")
    .finish();
let client_id = ClientId::new("my.app").unwrap();
let auth_flow = PubkyGrantAuthFlow::builder(&caps, AuthFlowKind::signin(), client_id)
    .client(pubky.client().clone())
    .relay(url::Url::parse("http://localhost:8080/inbox/")?) // your relay
    .start()?;
# Ok(()) }
```

> Tip: reuse `pubky.client()` when customising the relay so the flow shares
> TLS and pkarr configuration with the rest of your application.

#### Request encryption keys

Apps can also ask the signer for encryption keys scoped to storage paths. Add
the `e` action to each scope that needs keys and select the signed approval
format. Storage actions `r` and `w` don't deliver keys.

```rust no_run
# use pubky::{AuthFlowKind, Capabilities, ClientId, PubkyGrantAuthFlow, StoragePath};
# use pubky::deep_links::GrantApprovalFormat;
# async fn keys() -> Result<(), Box<dyn std::error::Error>> {
let caps = Capabilities::builder()
    .read_write("/pub/chat/")?
    .encryption_keys("/pub/chat/")?
    .finish();
let flow = PubkyGrantAuthFlow::builder(
    &caps,
    AuthFlowKind::signin(),
    ClientId::new("chat.example").expect("static client id is valid"),
)
.approval_format(GrantApprovalFormat::SignedApprovalV1)
.start()?;

let session = flow.await_approval().await?;
let grant = session.as_grant().expect("grant flows create grant sessions");
if let Some(keys) = grant.encryption_keys() {
    let key = keys.derive_for_path(&StoragePath::new("/pub/chat/message")?)?;
}
# Ok(()) }
```

Keys stay usable after the grant expires or is revoked, and older homeservers
reject grants containing `e`. Read the
[scoped encryption keys guide](../docs/scoped-encryption-keys.md) before you
use them. For details and offline key recovery, see the rustdoc of
`GrantSessionView::encryption_keys` and `GrantCredential::restore_encryption_keys`.
When you recover keys from saved material, check that they belong to the user
and grant you expect.

#### Issue child grants through a parent grant

With one Ring approval, a parent app such as Pubky Suite can sign in multiple
first-party apps. It issues each app a child grant with keys for only that app's
`e` scopes. The parent app can decrypt everything under its approved scopes,
so read [parent and child grants](../docs/delegated-grants.md) first.

```rust no_run
# use pubky::{AuthFlowKind, Capabilities, ClientId, Pubky, PubkyGrantAuthFlow};
# use pubky::deep_links::ChildGrantRequest;
# use pubky::errors::RedirectDenial;
# async fn parent_grants(
#     pubky: Pubky,
#     app_request: url::Url,
# ) -> Result<url::Url, Box<dyn std::error::Error>> {
// Get the parent grant from Ring. This opens no session.
let caps: Capabilities = "/pub/:rwe,/priv/:rwe".parse()?;
let flow = PubkyGrantAuthFlow::builder(
    &caps,
    AuthFlowKind::signin(),
    ClientId::new("suite")?,
)
.parent_grant()
.client(pubky.client().clone())
.start()?;
println!("Scan to approve: {}", flow.authorization_url());
let parent = flow.await_parent_credential().await?;

// For the "chat" catalog entry, check the ID, callback and allowed capabilities.
let request = ChildGrantRequest::parse(&app_request, "chat", "https://chat.example/auth/callback")?;
if request.capabilities() != &"/pub/chat/:rw".parse::<Capabilities>()? {
    return Ok(request.declined_url(RedirectDenial::AccessDenied));
}
Ok(parent.issue_child(&request, None).await?)
# }
```

If the request exceeds the parent, such as keys the user declined to share,
`issue_child` returns `AuthError::RedirectDeclined`. Redirect to
`request.declined_url(reason)` so the app can tell the user. Redirect only to
callbacks in your catalog, and show an error for an unknown one.

To keep a parent across restarts, start the flow with your own `client_keypair`,
store that key and `parent.signed_approval()` securely, and restore with
`ParentGrantCredential::from_signed_approval`.

- Before Ring approves a parent, check
  `pubky.grant_delegation_support(&user)`. `Unsupported` means the homeserver
  needs an upgrade, and `Unknown` means the check can be retried.
- After the user confirms, `parent.reconnect_app(&client, &client_id)` lets an
  app they removed sign in again.
- `parent.signout(&client)` revokes the parent and all its children. Delivered
  keys stay usable. To retry after a restart, keep `parent.parent_grant()` and
  the key, and call `ParentGrantCredential::revoke_with_keypair`.

#### Sign in through a parent app

Pass the registered client ID, exact HTTPS callback and parent app's authorization URL
to `pubky.start_redirect_auth_flow(&caps, client_id, callback, parent_app_url)`.
Save the flow before navigating, then accept and exchange the callback.
See [redirect sign-in](../docs/delegated-grants.md#sign-in-an-app) for persistence,
retries, and sign-out.

## Features

- `json`: enable `Storage` helpers (`.get_json()` / `.put_json()`) and serde on certain types.

```toml
# Cargo.toml
[dependencies]
pubky = { version = "x.y.z", features = ["json"] }
```

## Testing locally

Spin up an ephemeral testnet (DHT + homeserver + relay) and run your tests fully offline:

```rust no_run
# use pubky_testnet::{EphemeralTestnet, pubky::{ClientId, Keypair}};
# async fn test() -> pubky_testnet::pubky::Result<()> {

let testnet = EphemeralTestnet::builder().build().await.unwrap();
let homeserver  = testnet.homeserver_app();
let pubky = testnet.sdk()?;

let signer = pubky.signer(Keypair::random());
signer.signup(&homeserver.public_key().into(), None).await?;
let session = signer
    .signin(ClientId::new("my-cool-app").unwrap())
    .await?;

session.storage().put("/pub/my-cool-app/hello.txt", "hi").await?;
let s = session.storage().get("/pub/my-cool-app/hello.txt").await?.text().await?;
assert_eq!(s, "hi");

# Ok(()) }
```

## Keypair and Session persistence

Encrypted Keypair secrets (`.pkarr`):

```rust no_run
use pubky::Pubky;
# fn run() -> pubky::Result<()> {
let pubky = Pubky::new()?;
let signer = pubky.signer_from_recovery_file("/path/to/alice.pkarr", "passphrase")?;
# Ok(()) }
```

Grant session secrets:

`signin` creates a grant-backed session. Export its secret with
[`GrantSessionView::export_local_secret`] and restore it with [`Pubky::restore_session`].
This example loads the keypair of an account that has already signed up.

```rust no_run
use pubky::{ClientId, Pubky};
# async fn run() -> pubky::Result<()> {
let pubky = Pubky::new()?;
let signer = pubky.signer_from_recovery_file("/path/to/alice.pkarr", "passphrase")?;
let session = signer
    .signin(ClientId::new("my-cool-app").unwrap())
    .await?;
let grant = session
    .as_grant()
    .expect("signin creates a grant-backed session");
let secret = grant
    .export_local_secret()
    .await
    .expect("signin creates an exportable local PoP key");

// Store `secret` securely, then load it when the application restarts.
let restored = pubky.restore_session(&secret).await?;

# Ok(()) }
```

The deprecated `.sess` helpers are cookie-only; [`write_secret_file`](PubkySession::write_secret_file)
panics on grant sessions.

> Security: the exported secret is unencrypted and contains the grant, its
> private proof-of-possession key, and, for signed approvals, the approval with
> its encryption keys. Anyone holding it can authenticate within the granted
> capabilities until the grant expires or is revoked. The encryption keys stay
> usable after that. Store it securely and never log it.

## Request errors

[`errors::RequestError::kind`] classifies a failure as an HTTP status, timeout,
connection, body, decoding, invalid-request or oversized-response error, or
`Other` when the transport gives no more detail (browser Fetch exposes less
than native). `Oversized` means a response body or event exceeded a client-side
byte limit, not that the homeserver rejected the session. The
category carries no URL, body or credentials; the original error keeps the
diagnostics. A category describes what was observed, not whether a retry is
safe: a timeout does not prove a write was not committed.

## Example code

Check more [examples](https://github.com/pubky/pubky-homeserver/tree/main/examples) using the Pubky SDK.

## JS bindings

Find a wrapper of this crate using `wasm_bindgen` in [npmjs.com](https://www.npmjs.com/package/@synonymdev/pubky). Or build on `pubky-sdk` codebase under `pubky-sdk/bindings/js`.

---

**License:** MIT
**Relay:** [https://httprelay.io](https://httprelay.io) (open source; run your own for production)
