# Pubky

JS/WASM SDK for [Pubky](https://github.com/pubky/pubky-homeserver).

Works in browsers and Node 20+.

## Install

```bash
npm install @synonymdev/pubky
```

> **Node**: requires Node v20+ (undici fetch, WebCrypto).

Module system + TS types: ESM and CommonJS both supported; TypeScript typings generated via tsify are included. Use `import { Pubky } from "@synonymdev/pubky"` (ESM) or `const { Pubky } = require("@synonymdev/pubky")` (CJS).

## Getting Started

```js
import { Pubky, PublicKey, Keypair, AuthFlowKind } from "@synonymdev/pubky";

// Initiate a Pubky SDK facade wired for default mainnet Pkarr relays.
const pubky = new Pubky(); // or: const pubky = Pubky.testnet(); for localhost testnet.

// 1) Create random user keys and bind to a new Signer.
const keypair = Keypair.random();
const signer = pubky.signer(keypair);

// 2) Sign up at a homeserver (optionally with an invite)
const homeserver = PublicKey.from(
  "8pinxxgqs41n4aididenw5apqp1urfmzdztr8jt4abrkdn435ewo"
);
const signupToken = "<your-invite-code-or-null>";
await signer.signup(homeserver, signupToken);

// 3a) Signin with the signer directly.
let session = await signer.signin("example.com");

// 3b) Or, if you do not have the keypair available, authenticate on a 3rd-party app
// by delegating the authentication to a signer with a QR code.
const authFlow = await pubky.startGrantAuthFlow(
  "/pub/my-cool-app/:rw",
  AuthFlowKind.signin(),
  { clientId: "my-cool-app.example" },
);
renderQr(authFlow.authorizationUrl); // Show to user the signin deeplink via a QR code
session = await authFlow.awaitApproval();

// 4) Write a public JSON file
const path = "/pub/my-cool-app/hello.json";
await session.storage.putJson(path, { hello: "world" });

// 5) Read it publicly (no auth needed)
const userPk = session.info.publicKey.toString();
const addr = `${userPk}/pub/my-cool-app/hello.json`;
const json = await pubky.publicStorage.getJson(addr); // -> { hello: "world" }
```

Find here [**ready-to-run examples**](https://github.com/pubky/pubky-homeserver/tree/main/examples).

### Key formats (display vs transport)

`PublicKey` has two string forms:

- **Display format**: `pubky<z32>` (for logs/UI/human-facing identifiers).
- **Transport/storage format**: raw `z32` (for hostnames, headers, query params, serde/JSON, DB storage).

Use `publicKey.z32()` for transport/storage. Use `publicKey.toString()` for display.

### Initialization & events

The npm package bundles the WebAssembly module and **initializes it before exposing any APIs**. This avoids the common wasm-pack pitfall where events fire before the module finishes instantiating. Long-polling flows such as `authFlow.awaitApproval()` or `authFlow.tryPollOnce()` only start their relay calls after the underlying module is ready, so you won't miss approvals while the bundle is loading.

### Reuse a single facade across your app

Use a shared `Pubky` (e.g, via context or prop drilling) instead of constructing one per request. This avoids reinitializing transports and keeps the same client available for repeated usage.

## API Overview

Use `new Pubky()` to quickly get any flow started:

```js
import { Pubky, Keypair, AuthFlowKind } from "@synonymdev/pubky";

// Mainnet (default relays)
const pubky = new Pubky();

// Local testnet wiring (Pkarr + HTTP mapping).
// Omit the argument for "localhost".
const pubkyLocal = Pubky.testnet("localhost");

// Signer (bind your keypair to a new Signer actor)
const signer = pubky.signer(Keypair.random());

// Grant Pubky Auth flow (with capabilities)
const authFlow = await pubky.startGrantAuthFlow(
  "/pub/my-cool-app/:rw",
  AuthFlowKind.signin(),
  { clientId: "my-cool-app.example" },
);

// Public storage (read-only)
const publicStorage = pubky.publicStorage;

// Pkdns resolver
const pkdns = pubky.getHomeserverOf(publicKey);

// Optional: raw HTTP client for advanced use
const client = pubky.client;
```

### Client (HTTP bridge)

```js
import { Client, PublicKey, resolvePubky } from "@synonymdev/pubky";

const client = new Client(); // or: pubky.client.fetch(); instead of constructing a client manually

// Convert the identifier into a transport URL before fetching.
const userId = PublicKey.from("pubky<z32>").toString();
const url = resolvePubky(`${userId}/pub/my-cool-app/file.txt`);
const res = await client.fetch(url);
```

By default SDK requests have no deadline, so a server that accepts the connection but never answers holds the request open. Set `requestTimeout` (milliseconds, `1` to `2147483647`) to bound each request:

```js
const pubky = Pubky.withClient(new Client({ requestTimeout: 30_000 }));
```

The deadline runs from sending and covers the wait for a response, the response body, event streams and each auth relay long-poll:

- A request with no response, a stalled storage body or a stalled event stream rejects with `RequestError` reason `Timeout`. `putBlob` reports the HTTP error it already received if its error body stalls.
- A `live()` event stream ends every time the deadline passes. Resubscribe when it ends, or use a client without `requestTimeout` for live subscriptions.
- An auth flow polls the relay again when a poll times out.
- In browsers, read a storage body through `response.body` to get that error: `text()` and `json()` reject with a generic `TypeError` instead.
- In Node the deadline is best effort once the response arrives: it may not end a body that stalls, including an idle event stream, because Node can garbage-collect the abort signal on a `Request`. A request that follows a redirect in Node also loses its deadline. `putBlob` is not affected by either.
- `client.fetch` does not apply `requestTimeout`. Pass your own `signal`, such as `AbortSignal.timeout(30_000)`, in its `init`; in Node it has the same limits.
- `pkarr.requestTimeout` is separate and only bounds pkarr relay lookups.

---

### Keys

```js
import { Keypair, PublicKey } from "@synonymdev/pubky";

const keypair = Keypair.random();
const pubkey = keypair.publicKey;

// z-base-32 roundtrip
const parsed = PublicKey.from(pubkey.z32());
const displayId = pubkey.toString(); // pubky<z32> (display only)
```

#### Recovery file (encrypt/decrypt root secret)

```js
// Encrypt to recovery file (Uint8Array)
const recoveryFile = keypair.createRecoveryFile("strong passphrase");

// Decrypt back into a Keypair
const restored = Keypair.fromRecoveryFile(recoveryFile, "strong passphrase");

// Build a Signer from a recovered key
const signer = pubky.signer(restored);
```

- keypair: An instance of [Keypair](#keypair).
- passphrase: A utf-8 string [passphrase](https://www.useapassphrase.com/).
- Returns: A recovery file with a spec line and an encrypted secret key.

---

### Signer & Session

```js
import { Pubky, PublicKey, Keypair } from "@synonymdev/pubky";

const pubky = new Pubky();

const keypair = Keypair.random();
const signer = pubky.signer(keypair);

const homeserver = PublicKey.from("8pinxxgq…");
await signer.signup(homeserver); // Add optional signup code here if required

const session1 = await signer.signin("example.com"); // fast, prefer this; publishes PKDNS in background
const session2 = await signer.signinBlocking("example.com"); // slower but safer; waits for PKDNS publish

await session1.signout(); // invalidates server session
```

**Session details**

```js
const userPk = session.info.publicKey.toString(); // -> pubky<z32> identifier
const caps = session.info.capabilities; // -> string[] permissions and paths

const storage = session.storage; // -> This User's storage API (absolute paths)

// With a grant session that has read permission on `/` (`/:r`, `/:rw`, ...):
// storage used and the quota that applies.
const account = await session.grant.account();
console.log(account.usedBytes, account.quota.effective.storageQuotaMb);
```

**Persist a grant session**

```js
// Persist explicitly when your app wants reload/returning-user restore.
// In browsers, this uses IndexedDB and supports multiple accounts.
const stored = await pubky.browserSessionStore.save(session);

const accounts = await pubky.browserSessionStore.list();
const restored = await pubky.browserSessionStore.restore(stored.id);
```

`pubky.startGrantAuthFlow(...)` chooses delegated browser PoP keys
when the runtime supports them, then falls back to local PoP keys. Delegated
sessions keep the private PoP key non-extractable in browser storage; local
sessions store bearer-equivalent secret material in IndexedDB.

```js
const flow = await pubky.startGrantAuthFlow(
  "/pub/example.com/:rw",
  AuthFlowKind.signin(),
  { clientId: "example.com" },
);
const session = await flow.awaitApproval();
await pubky.browserSessionStore.save(session);
```

For advanced/manual storage, local grant sessions still expose
`exportLocalSecret()` and `pubky.restoreSession(secret)`. Treat that string
like a bearer token. Delegated browser grant sessions should use
`browserSessionStore` because their PoP keys are non-extractable.

> `session.export()` is still available for legacy cookie sessions, but new
> applications should use grant auth plus `browserSessionStore` or
> `exportLocalSecret()`.

**Multiple browser tabs**

`browserSessionStore.restore(id)` shares one bearer per grant across tabs on the
same origin, including after reloads. It uses the existing single-session protocol.
Browser persistence requires IndexedDB and Web Locks in a secure context.

Signout revokes the grant for every tab. Separate applications should obtain
their own grants: restoring the same exported grant outside browser coordination
replaces its current bearer.
See [grant session lifecycle](../../../../docs/grant-session-lifecycle.md)
for compatibility and expiry behavior.

**Approve a pubkyauth request URL**

```js
const { grantId, clientId, capabilities } = await signer.approveAuthRequest(authUrl);
```

Both methods resolve after relay delivery. Cookie approvals have `undefined` IDs.
To confirm a direct grant exchange, look for `grantId` in `await new GrantManager(rootSession).list()`.

`approveAuthRequest()` approves every requested capability. To approve fewer
scopes or actions, pass a capabilities string to `approveAuthWithCapabilities()`:

```js
// The request includes `/pub/example.app/:rwe`; the user approves only read.
await signer.approveAuthWithCapabilities(authUrl, "/pub/example.app/:r");
```

See [selecting capabilities on the signing device][select-capabilities] for
validation rules, empty approvals, and encryption key delivery.

[select-capabilities]:
  ../../../../docs/scoped-encryption-keys.md#select-capabilities-on-the-signing-device

**Handle a pubkyauth deep link**

General entry point for any supported `pubkyauth://` link. Auth request links
are approved through their relay (like `approveAuthRequest`), while a
`direct_signup` link creates the account directly on its target homeserver:

```js
await signer.handleDeepLink("pubkyauth://direct_signup?hs=...");
```

Auth links resolve to the delivered approval. Direct signup resolves to `undefined`.
In `Promise<void>` wrappers, await the signer call as a statement.

---

### GrantAuthFlow (pubkyauth)

End-to-end auth (3rd-party app asks a user to approve via QR/deeplink, E.g. Pubky Ring).

```js
import { Pubky, AuthFlowKind } from "@synonymdev/pubky";
const pubky = new Pubky();

// Comma-separated capabilities string
const caps = "/pub/my-cool-app/:rw,/pub/another-app/folder/:w";

// Optional relay; defaults to Synonym-hosted relay if omitted
const relay = "https://httprelay.pubky.app/inbox/"; // optional (defaults to this)

// Start grant auth polling
const flow = await pubky.startGrantAuthFlow(
  caps,
  AuthFlowKind.signin(),
  {
    clientId: "my-cool-app.example",
    relay,
    xCallback: {
      xSource: "My Cool App",
      xSuccess: "my-cool-app://auth/success?nonce=unique",
      xError: "my-cool-app://auth/error?nonce=unique",
      xCancel: "my-cool-app://auth/cancel?nonce=unique",
    },
  },
);

renderQr(flow.authorizationUrl); // show to user

// Blocks until the signer approves; returns a ready Session
const session = await flow.awaitApproval();
```

The SDK emits
`x-source`, `x-success`, `x-error`, and `x-cancel` using the encoding expected
by Pubky Ring. Parsed deep-link objects expose them through `xCallback`; the
legacy `callback` parameter is accepted as an `xSuccess` fallback.

#### Resume an auth flow after page refresh

Save pending grant auth state before a refresh, then restore it afterwards.
The browser example below uses a delegated signing key stored in IndexedDB.
It requires a secure context with WebCrypto Ed25519 support and IndexedDB.
All browser operations that use delegated signing keys have a 10-second timeout
when opening the key store. If another tab blocks an upgrade, close or reload
that tab and retry from the same page.

For signed approvals, saved flow state includes a temporary HPKE private key
that decrypts the signer's response. The authorization URL carries the matching
public key in `epk`; a domain-separated hash of that key identifies the relay
channel. Keep the saved state confidential and delete it when the flow
completes or is abandoned.

```js
import { GrantAuthFlow } from "@synonymdev/pubky";

// Before refreshing:
const flow = await GrantAuthFlow.startDelegated(caps, AuthFlowKind.signin(), {
  clientId: "my-cool-app.example",
  relay,
});
sessionStorage.setItem("pubky-grant-auth", flow.saveDelegated());

// After reloading:
const saved = sessionStorage.getItem("pubky-grant-auth");
if (saved) {
  try {
    const resumed = await pubky.resumeDelegatedGrantAuthFlow(saved);
    const session = await resumed.awaitApproval();
  } finally {
    sessionStorage.removeItem("pubky-grant-auth");
  }
}
```

For local signing keys, use `GrantAuthFlow.start()`, `flow.saveLocal()`, and
`pubky.resumeGrantAuthFlow(saved)`.

Grant sign-up and sign-in require homeserver v0.10.0 or later. If your app
uses cookie requests for QR or deep-link login, confirm that the signing apps
your users rely on support grant links before upgrading the requesting app.

After upgrading, restart a pending cookie request with `startGrantAuthFlow`.
Use `AuthFlowKind.signin()` for an existing account, including a pending
sign-up where the signer already registered the user and redeemed their invite.
Use `AuthFlowKind.signup(homeserver, signupToken)` if the signer has yet to
register the account.

You can restore a completed cookie session with `restoreSession` and use it
until signout or expiry. Signers can still approve requests from older apps.

#### Require the signed-in identity

When the app already knows who is signed in, for example to re-authorize or to
request more capabilities, pass that user's public key as `expectedSigner`.
The link gains `spk=<z32>`, an expected-identity constraint: a signer such as
Pubky Ring opens that key or refuses the request, and `awaitApproval()`
rejects an approval issued by any other key. Switching accounts takes a fresh
sign-in without `expectedSigner`. Leave it out for a first sign-in. Sign-up
flows reject it.

```js
const flow = await pubky.startGrantAuthFlow(caps, AuthFlowKind.signin(), {
  clientId: "my-cool-app.example",
  expectedSigner: session.info.publicKey.z32(),
});
```

Signers that predate `spk` ignore it and show their usual key picker; an
approval from another key picked there is rejected. Any app can name any
public key, so signers should show prominently that the app chose the
identity; see [AUTH.md](../../../../docs/AUTH.md) for the accepted tradeoffs.

#### Request encryption keys

Apps can also ask the signer for encryption keys scoped to storage paths. Set
`approvalFormat: "signedApprovalV1"` and add the `e` action to each scope that
needs keys. Storage actions `r` and `w` don't deliver keys.

Keys stay usable after the grant expires or is revoked, and older homeservers
reject grants containing `e`. Read the
[scoped encryption keys guide](../../../../docs/scoped-encryption-keys.md)
before you use them.

```js
const flow = await pubky.startGrantAuthFlow("/pub/chat/:rwe", AuthFlowKind.signin(), {
  clientId: "chat.example",
  approvalFormat: "signedApprovalV1",
});
renderQr(flow.authorizationUrl);
const session = await flow.awaitApproval();

const keys = session.grant.encryptionKeys; // undefined for bare grants
let key;
try {
  // The signer may narrow scopes or decline `e`.
  if (!keys.scopes.includes("/pub/chat/")) {
    throw new Error("The signer didn't approve chat keys.");
  }
  key = await keys.deriveCryptoKeyForPath("/pub/chat/message");
} finally {
  keys.free(); // The CryptoKey stays usable.
}

const iv = crypto.getRandomValues(new Uint8Array(12)); // Fresh IV every time.
const ciphertext = await crypto.subtle.encrypt(
  { name: "AES-GCM", iv }, key, new TextEncoder().encode("Hello"),
);
```

`EncryptionKeys` has these members:

| API | Returns |
| --- | --- |
| `keys.scopes` | Approved scope paths as `string[]` |
| `keys.deriveForPath(path)` | Raw key bytes as `Uint8Array`. Clear them after use. |
| `await keys.deriveCryptoKeyForPath(path)` | Non-extractable AES-GCM-256 `CryptoKey`. Requires WebCrypto in a secure context. |

Both derivation methods take a canonical file path and reject directories and
paths outside the approved scopes. Each read of `session.grant.encryptionKeys`
returns a separate copy; call `free()` when you're done with it. Signed
approvals without `e` scopes return an object with empty scopes.

`exportLocalSecret()` and `browserSessionStore.save()` keep the keys. The
browser store saves them as plaintext in IndexedDB, readable by any script on
the same origin. You can recover keys offline, even after the grant expires or
is revoked. Recovery creates no session:

```js
import { EncryptionKeys } from "@synonymdev/pubky";

const recovered = EncryptionKeys.fromLocalSecret(savedToken);
if (recovered) {
  try {
    if (recovered.publicKey !== expectedUser.z32() ||
        recovered.grantId !== expectedGrantId) {
      throw new Error("This backup belongs to a different account or grant");
    }
    const key = await recovered.keys.deriveCryptoKeyForPath("/pub/chat/message");
    // Use key with WebCrypto for locally saved ciphertext.
  } finally {
    recovered.keys.free();
  }
}
```

`fromLocalSecret()` returns `{ publicKey, grantId, keys }`, or `undefined` for
bare-grant tokens. `publicKey` is the authenticated account's z-base-32 key.
Compare it with the account you expect; also check `grantId` when restoring a
specific grant. Callers that previously received keys directly must now read
`recovered.keys` after checking the identity.

For a browser record, use
`await pubky.browserSessionStore.restoreEncryptionKeys(storedId)`. It checks
the account and grant against the record ID and returns the keys directly.

#### Issue child grants through a parent grant

With one Ring approval, a parent app such as Pubky Suite can sign in multiple
first-party apps. It issues each app a child grant with keys for only that app's
`e` scopes. The parent app can decrypt everything under its approved scopes,
so read
[parent and child grants](../../../../docs/delegated-grants.md) first.

```js
// Get the parent grant from Ring. This opens no session.
const flow = await pubky.startGrantAuthFlow("/pub/:rwe,/priv/:rwe", AuthFlowKind.signin(), {
  clientId: "suite",
  parentGrant: true,
});
renderQr(flow.authorizationUrl);
const { id } = await pubky.parentGrantStore.save(await flow.awaitParentGrant());

// Look up the app by cid. Keep unknown apps and invalid requests on this page.
const app = catalog.get(new URL(location.href).searchParams.get("cid"));
if (!app) throw new Error("Unknown app");
const request = ChildGrantRequest.parse(location.href, app.clientId, app.callbackUrl);
if (app.allows(request.capabilities)) {
  const parent = await pubky.parentGrantStore.restore(id);
  location.replace(await parent.issueChild(request));
} else {
  location.replace(request.declinedUrl("access_denied"));
}
```

`save()` encrypts the approval in IndexedDB. A copied parent record alone won't
reveal its scoped keys. Scripts on the parent app's origin can still decrypt it.

`issueChild()` rejects requests that exceed the parent, such as keys the user
declined to share. The error has `data.denial === "insufficient_permissions"`:
send the user to `request.declinedUrl(error.data.denial)`. Redirect only to
callbacks in your catalog, and show an error for an unknown one.

- Before Ring approves a parent, check
  `await pubky.grantDelegationSupport(user)`. It returns `supported`,
  `unsupported` (the homeserver needs an upgrade) or `unknown` (retry the check).
- After the user confirms, `pubky.parentGrantStore.reconnectApp(id, clientId)`
  lets an app they removed sign in again.
- `pubky.parentGrantStore.signOut(id)` revokes the parent and all its children.
  Delivered keys stay usable. `browserSessionStore.clearAll()` leaves saved
  parents in place.

#### Sign in through a parent app

Call `startRedirectAuthFlow(caps, { clientId, parentAppUrl, callbackUrl })`,
then navigate to its `authorizationUrl`. On the callback page, call `completeRedirectAuthFlow()`
before routing or analytics. The SDK saves the session and deletes its stored
keys on sign-out.
See [redirect sign-in](../../../../docs/delegated-grants.md#sign-in-an-app).

#### Validate and normalize capabilities

If you accept capability strings from user input (forms, CLI arguments, etc.),
use `validateCapabilities` before calling `startGrantAuthFlow`. The helper returns a
normalized string (ordering actions like `:rw`) and throws a structured error
when the input is malformed.

```js
import { Pubky, validateCapabilities, AuthFlowKind } from "@synonymdev/pubky";

const pubky = new Pubky();

const rawCaps = formData.get("caps");

try {
  const caps = validateCapabilities(rawCaps ?? "");
  const flow = await pubky.startGrantAuthFlow(caps, AuthFlowKind.signin(), {
    clientId: "my-cool-app.example",
  });
  renderQr(flow.authorizationUrl);
  const session = await flow.awaitApproval();
  // ...
} catch (error) {
  if (error.name === "InvalidInput") {
    surfaceValidationError(error.message);
    return;
  }
  throw error;
}
```

On invalid input, `validateCapabilities` throws a `PubkyError` identifying the
first malformed entry and its position. Its `data.invalidEntries` array contains
that entry so applications can surface precise feedback to the user.

Capability scopes must be canonical absolute paths. Repeated separators and
`.` or `..` segments are rejected rather than normalized. Percent sequences are
literal scope characters; URL encoding is handled by the enclosing deep link.

#### Http Relay & reliability

- If you don’t specify a relay, the auth flow defaults to a Synonym-hosted relay. If that relay is down, logins won’t complete.
- For production and larger apps, run **your own http relay** (MIT, Docker): [https://github.com/pubky/http-relay](https://github.com/pubky/http-relay).

---

### Storage

#### PublicStorage (read-only)

```js
const pub = pubky.publicStorage;

// Reads
const response = await pub.get(
  `${userPk}/pub/example.com/data.json`
); // -> Response (stream it)
await pub.getJson(`${userPk}/pub/example.com/data.json`);
await pub.getText(`${userPk}/pub/example.com/readme.txt`);
await pub.getBytes(`${userPk}/pub/example.com/icon.png`); // Uint8Array

// Metadata
await pub.exists(`${userPk}/pub/example.com/foo`); // boolean
await pub.stats(`${userPk}/pub/example.com/foo`); // { content_length, content_type, etag, last_modified } | null

// List directory (addressed path "<pubky>/pub/.../") must include trailing `/`.
// list(addr, cursor=null|suffix|fullUrl, reverse=false, limit?, shallow=false)
await pub.list(
  `${userPk}/pub/example.com/`,
  null,
  false,
  100,
  false
);
```

Use `get()` when you need the raw `Response` for streaming or custom parsing.

Batch read: many small public files from one homeserver in one request.

```js
// `homeserver` is the PublicKey of the homeserver to read from, which can
// differ from the one a user's record points to.
if ((await pub.batchReadSupport(homeserver)) === "supported") {
  const items = await pub.getManyFrom(
    homeserver,
    [`pubky://${userPk}/pub/example.com/a.json`, `pubky://${userPk}/pub/example.com/b.json`],
    { signal, priority: "low" } // optional fetch options
  );
  // One item per address, in the same order.
  for (const item of items) {
    if (item.status === "ok") console.log(item.contentType, item.content); // Uint8Array
    // other statuses: "not_found" | "too_large" | "deferred" | "forbidden" | "error"
  }
}
```

`getManyFrom` sends one request. It does not split long lists, retry, or fall back to `get`: a refused request, such as a `429` (see `error.data.retryAfter`), rejects the call for the caller to pace.

#### SessionStorage (read/write)

```js
const s = session.storage;

// Writes
await s.putJson("/pub/example.com/data.json", { ok: true });
await s.putText("/pub/example.com/note.txt", "hello");
await s.putBytes("/pub/example.com/img.bin", new Uint8Array([1, 2, 3]));
await s.putBlob("/pub/example.com/file.bin", new Blob(["file contents"]));

// Reads
const response = await s.get("/pub/example.com/data.json"); // -> Response (stream it)
await s.getJson("/pub/example.com/data.json");
await s.getText("/pub/example.com/note.txt");
await s.getBytes("/pub/example.com/img.bin");

// Metadata
await s.exists("/pub/example.com/data.json");
await s.stats("/pub/example.com/data.json");

// Listing (session-scoped absolute dir)
await s.list("/pub/example.com/", null, false, 100, false);

// Delete
await s.delete("/pub/example.com/data.json");

// Locked writes (WebDAV LOCK/UNLOCK)
const lock = await s.lock("/pub/example.com/state.json", 30); // seconds
lock.path; // -> "/pub/example.com/state.json"
lock.token; // -> "opaquelocktoken:<uuid>"
lock.timeoutSeconds; // -> what the homeserver granted (it caps the lifetime)
await s.putTextLocked(lock, JSON.stringify({ count: 1 })); // only the holder can write; no putJsonLocked
await s.putBytesLocked(lock, new Uint8Array([1, 2, 3]));
await s.putBlobLocked(lock, new Blob(["updated contents"]));
await s.deleteLocked(lock);
await s.refreshLock(lock, 30); // restart the lifetime
await s.unlock(lock);
```

`putBlob()` and `putBlobLocked()` accept a `Blob` or `File` without copying its contents into WASM memory.

While a lock lives, a plain `putJson`/`putText`/`putBytes`/`putBlob`/`delete` on that path rejects with `423 Locked`, and so does a second `lock()`. Once the lock is gone, the old value is refused with `412` (write, delete, refresh) and `409` on `unlock()`; take a new lock and read the file again. A homeserver without lock support answers `405`.

`timeoutSeconds` is rounded down to whole seconds, with a minimum of 1. If `lock()` rejects without a status code (a lost connection, say), the homeserver may still have granted the lock; nothing can release it, so the path answers `423` until it times out.

`get()` exposes the underlying `Response`, which is handy for streaming bodies or inspecting headers before consuming content.

Path rules:

- Session storage uses **absolute** paths under `/pub/` or `/priv/`.
- Public storage uses **addressed** form `pubky<user>/pub/app/file.txt` (preferred) or `pubky://<user>/...`.
- A path is the file's plain name, such as `/pub/app/My File.txt`; the SDK percent-encodes it when it builds the HTTP URL.
- `list()` entries and `event.resource.path` carry the same plain name, which is also the form a `list()` cursor takes.

**Convention:** put your app’s public data under a domain-like folder in `/pub`, e.g. `/pub/my-new-app/`.

See [Private Storage](https://github.com/pubky/pubky-homeserver/blob/main/docs/PRIVATE_STORAGE.md) for `/priv/` access and events.

---

### PKDNS (Pkarr)

Resolve or publish `_pubky` records.

```js
import { Pubky, PublicKey, Keypair } from "@synonymdev/pubky";

const pubky = new Pubky();

// Read-only resolver
const homeserver = await pubky.getHomeserverOf(PublicKey.from("pubky<z32>")); // PublicKey | undefined
// Rejects if PKARR resolution fails or the `_pubky` target is malformed.

// With keys (signer-bound)
const signer = pubky.signer(Keypair.random());

// Republish if missing or stale (reuses current host unless overridden)
await signer.pkdns.publishHomeserverIfStale();
// Or force an override now:
await signer.pkdns.publishHomeserverForce(/* optional override homeserver*/);
// Resolve your own homeserver:
await signer.pkdns.getHomeserver();
```

### Custom proofs

Use `session.grant.createCustomPop(data)` to sign JSON and return both the proof
and its root-signed grant. Use `verifyCustomGrantPop(credentials)` to verify the bundle
offline.

See [Sign and verify custom data](https://github.com/pubky/pubky-homeserver/blob/main/docs/CUSTOM_POP.md) for Rust and
JavaScript examples and the verification contract.

### Inbox

> [!WARNING]
> The inbox is experimental. Expect breaking changes in any release.

Send small pings to other users, and receive your own. An app creates an inbox
in a directory of its user's storage, and senders ping that directory. Sending
and acknowledging need write capability on the inbox, fetching read capability.

A ping says that something is new; it isn't a message queue. A sender's newer
ping to an inbox replaces their pending one, and an inbox stays, with its
pings, until you delete it.

```js
// Create an inbox once, so others can ping you there. It stays until you
// delete it.
await session.inbox.create("/pub/my-app/chat/");

// Send to another user's inbox. This replaces your pending ping there. The SDK
// finds the recipient's homeserver and sends the ping there, signed with your
// grant.
await session.inbox.send({
  recipient: recipient.z32(),
  inbox: "/pub/my-app/chat/",
  payload: "<your payload>", // Optional.
});

// Receive from that inbox: wait as long as the homeserver allows, handle the
// pings, then acknowledge them, which deletes them.
const pings = await session.inbox.fetch("/pub/my-app/chat/", {
  waitSeconds: Inbox.maxWaitSeconds(),
});
await session.inbox.acknowledge(pings);
```

See [the inbox guide](https://github.com/pubky/pubky-homeserver/blob/main/docs/INBOX.md)
for the receive loop, acknowledging, cursors, and errors.

## Logging

The SDK ships with a WASM logger that bridges Rust `log` output into the browser or Node console. Call `setLogLevel` **once at application start**, before constructing `Pubky` or other SDK actors, to choose how verbose the logs should be.

```js
import { setLogLevel } from "@synonymdev/pubky";

setLogLevel("debug"); // "error" | "warn" | "info" | "debug" | "trace"
```

If the logger is already initialized, calling `setLogLevel` again will throw. Pick the most verbose level (`"debug"` or `"trace"`) while developing to see pkarr resolution, network requests and storage operations in the console.

#### Resolve `pubky` identifiers into transport URLs

Use `resolvePubky()` when you need to feed an addressed resource into a raw HTTP client:

```js
import { resolvePubky } from "@synonymdev/pubky";

const identifier =
  "pubkyoperrr8wsbpr3ue9d4qj41ge1kcc6r7fdiy6o3ugjrrhi4y77rdo/pub/pubky.app/posts/0033X02JAN0SG";
const url = resolvePubky(identifier);
// -> "https://_pubky.operrr8wsbpr3ue9d4qj41ge1kcc6r7fdiy6o3ugjrrhi4y77rdo/storage/operrr8wsbpr3ue9d4qj41ge1kcc6r7fdiy6o3ugjrrhi4y77rdo/pub/pubky.app/posts/0033X02JAN0SG"
```

Both `pubky<pk>/…` (preferred) and `pubky://<pk>/…` resolve to the same HTTPS endpoint.

---

## WASM memory (`free()` helpers)

`wasm-bindgen` generates `free()` methods on exported classes such as `Pubky`,
`GrantAuthFlow`, and `PublicKey`. JavaScript's garbage collector eventually
releases the underlying Rust structs. Call `free()` to release them immediately
when creating many short-lived instances, for example in a long-running worker.
Typical browser and Node apps can rely on garbage collection.

---

## Errors

All async methods throw a structured `PubkyError`:

```ts
interface PubkyError extends Error {
  name:
    | "RequestError" // network/server/validation/JSON
    | "CredentialRefreshError" // grant refresh request failed
    | "InvalidInput"
    | "AuthenticationError"
    | "PkarrError"
    | "InternalError";
  message: string;
  data?: unknown; // structured context when available; RequestErrorData for RequestError
}
```

`RequestError` carries a `RequestErrorData`: `reason` (`Http`, `Timeout`,
`Connection`, `TlsVerification`, `Body`, `Decode`, `InvalidRequest`, `Oversized`
or `Other`) and, for HTTP failures, `statusCode`. Browser Fetch may only report
`Other`. `Oversized` means a response body or event exceeded a client-side byte
limit; it does not mean the homeserver rejected the session.
`TlsVerification` means the server certificate was rejected; after a legitimate
key rotation a stale pkarr cache looks the same, so it does not prove
interception on its own. A reason describes the failure, not whether retrying a
write is safe.

```ts
import type { PubkyError, RequestErrorData } from "@synonymdev/pubky";

if (error.name === "RequestError") {
  const { reason, statusCode } = error.data as RequestErrorData;
}
```

`CredentialRefreshError` represents secret-safe refresh request failures. It
includes `data: { statusCode: number }` when the refresh endpoint responded and
`data: { reason: "Oversized" }` when its response exceeded the client's byte
limit, while transport failures omit `data`. Local authentication, resolution,
parsing, and build failures keep their normal error names. This distinguishes
unavailable grant refresh from a failure returned by the requested storage
operation.

Example:

```js
try {
  await publicStorage.getJson(`${pk}/pub/example.com/missing.json`);
} catch (e) {
  const error = e as PubkyError;
  if (
    error.name === "RequestError" &&
    typeof error.data === "object" &&
    error.data !== null &&
    "statusCode" in error.data &&
    typeof (error.data as { statusCode?: number }).statusCode === "number" &&
    (error.data as { statusCode?: number }).statusCode === 404
  ) {
    // handle not found
  }
}
```

---

## Local Test & Development

For test and development, you can run a local homeserver in a test network.

1. Install Rust (for wasm and testnet builds):

```bash
curl https://sh.rustup.rs -sSf | sh
```

2. Install and run the local testnet:

```bash
cargo install pubky-testnet
pubky-testnet
```

3. Point the SDK at testnet:

```js
import { Pubky } from "@synonymdev/pubky";

const pubky = Pubky.testnet(); // defaults to localhost
// or: const pubky = Pubky.testnet("testnet-host");  // custom host (e.g. Docker bridge)
```

---

MIT © Synonym
