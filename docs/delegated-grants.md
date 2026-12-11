# Parent and child grants

A parent grant lets a trusted parent app, such as Pubky Suite, sign in
first-party apps without asking the user to approve each one in Ring. The same
approval can give the parent app encryption keys, which it narrows for each app.
This guide covers sign-in, key delivery, the token format, the homeserver API
and the grant lifecycle for parent apps, Ring and SDK integrations.

Existing direct grants don't change. Check that `GET /info` lists
`grant-delegation` before you use this API, or use the SDK's
[support check](#check-homeserver-support). Older homeservers reject the new token
types.

## Sign in apps

One Ring approval works for every first-party app while the parent is valid:

1. The parent app asks Ring for a parent grant, and the user approves it once.
2. An app redirects the user to the parent app.
3. The parent app checks the app against its catalog, issues a child grant
   and redirects back with an encrypted approval.
4. The app verifies the approval and exchanges the child grant for its own session.

The SDK supports both Ring and the parent app in steps 1 and 3. Apps build the
request and read the response using the [approval formats](#approval-formats).

> [!WARNING]
> Approving `e` gives the parent app the user's scoped keys. It can decrypt existing
> and future data under the approved scopes, and it can give narrower keys to apps.
> Signing out or revoking a grant doesn't take back delivered keys, and there's no
> key rotation. Serve the parent app from its own origin, without third-party scripts,
> and read the [scoped encryption keys guide](scoped-encryption-keys.md).

The examples below use the JS SDK. For Rust, see
[Issue child grants through a parent grant](../pubky-sdk/README.md#issue-child-grants-through-a-parent-grant).

### Check homeserver support

Ring should check the user's homeserver before it shows a parent-grant approval:

```js
const support = await pubky.grantDelegationSupport(userPublicKey);
```

The result is `supported`, `unsupported` or `unknown`. For `unsupported`, tell the
user that their homeserver needs an upgrade. For `unknown`, the check couldn't
finish, for example because the homeserver was unreachable or the user has no
homeserver record, so offer a retry. `pubky.getHomeserverOf(userPublicKey)`
returns nothing for a user without a homeserver.
The check covers only the homeserver: Ring must also support `parent_grant` links.

### Get a parent grant

Request the parent with `parentGrant: true` and the client ID.
The browser must support non-extractable signing keys. Saving
or removing a parent also requires Web Locks.

```js
const flow = await pubky.startGrantAuthFlow(
  "/pub/:rwe,/priv/:rwe",
  AuthFlowKind.signin(),
  { clientId: "suite", parentGrant: true },
);
renderQr(flow.authorizationUrl);

const parent = await flow.awaitParentGrant();
const { id } = await pubky.parentGrantStore.save(parent);
```

`save()` encrypts the signed approval with a non-extractable AES-GCM key in
a separate IndexedDB store. Copying the parent record alone won't reveal its
scoped keys. Scripts on the parent app's origin can still decrypt it.

To finish a pending sign-in after a reload, use `flow.saveDelegated()` and
`pubky.resumeDelegatedGrantAuthFlow()`.

### Approve the parent in Ring

The request is a `pubkyauth://parent_grant` link. `approve_auth_with_capabilities`
approves it like any other request and can remove actions. Ask for encryption
consent separately from storage consent, and explain that the parent app can decrypt
existing and future data under those scopes and share narrower keys with suite
apps. If the user declines, approve the capabilities without `e`, such as
`/pub/:rw,/priv/:rw`. The parent app then holds no keys.

### Issue a child grant

In the `/authorize` handler, look up the requested `cid` in your catalog. Each
entry has a unique client ID, an exact HTTPS callback and the capabilities the
app may request. Check the ID and callback before issuing a grant or returning
a denial or cancellation.

```js
const app = catalog.get(new URL(location.href).searchParams.get("cid"));
if (!app) {
  showUnknownAppError();
  return;
}
let request;
try {
  request = ChildGrantRequest.parse(location.href, app.clientId, app.callbackUrl);
} catch {
  showInvalidRequestError();
  return;
}
if (!app.allows(request.capabilities)) {
  location.replace(request.declinedUrl("access_denied"));
  return;
}

const parent = await pubky.parentGrantStore.restore(id);
try {
  location.replace(await parent.issueChild(request));
} catch (error) {
  if (error.data?.denial !== "insufficient_permissions") throw error;
  location.replace(request.declinedUrl(error.data.denial));
}
```

Restore the parent for each request instead of keeping it in memory, so a sign-out
in another tab takes effect. Don't log the callback URL. Its fragment carries the
encrypted approval.

A request that exceeds the parent, such as keys the user declined to share, gets
`insufficient_permissions`. Tell the user what's missing rather than starting
another Ring approval automatically.

### Sign in an app

Pass the app's registered ID and HTTPS callback, and the parent app's authorization
URL. The callback must be on the app's origin.

```js
const request = await pubky.startRedirectAuthFlow(capabilities, { clientId: "chat", parentAppUrl, callbackUrl });
location.assign(request.authorizationUrl);
```

On the callback page, before routing or analytics:

```js
const { session, storedSession } = await pubky.completeRedirectAuthFlow();
```

The SDK saves the request before navigation and removes the callback fragment
synchronously. It verifies the approval, exchanges the child grant, and saves
the session before returning it. Invalid callbacks leave the request open.

- Requests expire after 10 minutes by default; `lifetimeSeconds` allows up to an hour.
- Each callback has one pending request. Read it with `redirectAuthFlow(callbackUrl)`.
- Starting again replaces an unanswered request, including one started in another tab.
  Its old callback is rejected. An accepted exchange must be resumed or cancelled.
- Retry an interrupted exchange with `resumeRedirectAuthFlow(callbackUrl)`.
  It reuses the accepted child without asking the parent app for another approval.
  A network error or a `5xx` keeps the request pending for a resume.
- A final refusal, a `4xx` other than `408` and `429`, ends the request as
  cancelled and starts revoking the child in the background.
  This covers a blocked app (`403`, see [Reconnect a blocked app](#reconnect-a-blocked-app))
  and a revoked or expired parent (`401`).
  If saving the cancellation to IndexedDB fails, the SDK reports a
  `ClientStateError` and the pending request can be resumed. Once cancellation
  is saved, the caller receives the refusal and can start a new sign-in.
  With SDK logging enabled, a warning identifies a failed cancellation write
  or a child sign-out that needs a retry.
- `cancelRedirectAuthFlow(callbackUrl)` deletes the request's secrets and revokes
  the child if an exchange may have reached the homeserver.
  Failed revocation keeps a logout-only session without blocking new sign-ins.
  Find its ID with `browserSessionStore.list()` and retry with `restore(id)`.
- After completion, restore with `browserSessionStore.restore(storedSession.id)`.
- Denials use `data.denial`: `access_denied`, `cancelled`, or
  `insufficient_permissions`. Show the error; don't start another Ring approval automatically.

Rust apps use `PubkyRedirectAuthFlow`: save the flow before navigation, then
`accept()` the callback, save `signed_approval()`, and `exchange()` it. Resume a
saved approval with `accept_signed_approval()`. Treat saved state as secret.
After a final refusal from `exchange()`, discard the saved flow and start again.

Child exchanges, refreshes, and proof-based sign-out include the public parent.
`createCustomPop()` supports direct grants only.

### Sign out of an app

`session.signout()` deletes the stored child approval and encryption keys before
revoking the child. On the same browser origin, it cancels accepted sign-ins
with the same app ID and signed parent grant, even if the callback or the
parent's authorization URL changed.
For requests still awaiting approval, it matches the app ID and parent
authorization URL. At the session's own callback, the parent URL can differ
in its query, such as `?lang=en` and `?lang=es`.

Sign-out attempts every pending revocation. If any fail, it returns the first
error and keeps the failed logout records for retry. Call `signout()` again or
`browserSessionStore.restore(id)` on a pending record. Signing in again returns
the same keys for the same scopes.

The SDK cannot delete keys the app copied elsewhere.

### Reconnect an app

When the user removes an app, for example in Ring, the homeserver blocks new
children for that app under this parent. Once the user confirms in the parent
app, clear the block and issue a new child:

```js
await pubky.parentGrantStore.reconnectApp(id, "chat");
```

Reconnecting doesn't need Ring. Clearing a block that doesn't exist succeeds, so
you can retry the call.

### Sign out of the parent app

`pubky.parentGrantStore.signOut(id)` stops issuance and deletes the saved keys,
then revokes the parent, all its children and their sessions. If the request fails,
only what's needed to retry remains. Call `signOut` or `restore` to retry.

`browserSessionStore.clearAll()` doesn't delete saved parents or their signing
keys. Sign them out with `parentGrantStore.signOut`.

## Approval formats

Each approval is a signed JWS encrypted with HPKE to the recipient's temporary
public key (`epk`). Only the public grants ever reach the homeserver. It never
receives keys or approvals.

| Approval | JWS `typ` | Signed by | Payload fields |
| --- | --- | --- | --- |
| Parent | `pubky-parent-approval` | The user's identity key | `parent`, `recipient`, `encryption_keys` |
| Child | `pubky-child-approval` | The key in the parent's `cnf` | `parent`, `child`, `recipient`, `state`, `encryption_keys` |

`parent` and `child` are the grant JWS values, and `recipient` is `epk` in unpadded
base64url. `encryption_keys` has the [scoped key bundle](scoped-encryption-keys.md#approval-delivery)
format, with keys for exactly the grant's `e` scopes. A child's bundle holds keys
derived from the parent's, so it never exposes a wider seed or the parent's approval.

These approvals have no version number. A new format gets a new type name, and
older software rejects names it doesn't know, so it can't misread a new approval.

The requests and responses look like this:

| Step | URL |
| --- | --- |
| Parent app to Ring | `pubkyauth://parent_grant?caps=…&relay=…&cid=…&cpk=…&epk=…` |
| App to parent app | `<parent app authorization URL>?cid=…&redirect_uri=…&caps=…&cpk=…&epk=…&state=…` |
| Parent app to app, approved | `<callback>#approval=<base64url HPKE message>&state=…` |
| Parent app to app, declined | `<callback>#error=<code>&state=…` |

`cid` is the registered app ID and `redirect_uri` is its exact registered callback.
The error code is `access_denied`, `cancelled` or `insufficient_permissions`.

The receiver rejects an approval unless all of these are true:

- Every signature and JWS type is correct, and the chain meets the
  [homeserver's rules](#tokens), except expiry, which the homeserver checks.
- The recipient, client key and client ID match the pending request. For a child,
  so does the signed `state`.
- The approved capabilities stay within the request.
- The bundle has keys for exactly the grant's `e` scopes, with none missing or extra.

An app also rejects a callback whose fragment repeats a parameter, holds both
`approval` and `error`, has any other parameter, an unknown error code or more
than 16 KiB, or arrives at another URL than the request's exact callback. Errors
never include the fragment.

## Tokens

All tokens are Ed25519 JWS values with `alg: EdDSA`.

| Token | `typ` | Signed by | Can do |
| --- | --- | --- | --- |
| Direct grant | `pubky-grant` | The user's identity key | Create storage sessions |
| Parent grant | `pubky-parent-grant` | The user's identity key | Authorize child grants |
| Child grant | `pubky-child-grant` | The key in the parent's `cnf` | Create storage sessions |

A chain has two levels: a parent can sign many children, and a child can't sign
further grants. A parent can't create storage sessions.

Decoded parent, signed by `<user-key>`:

```json
{
  "iss": "<user-key>",
  "client_id": "suite",
  "caps": ["/pub/:rwe", "/priv/:rwe"],
  "cnf": "<parent-app-key>",
  "jti": "parent_a",
  "iat": 1793664000,
  "exp": 1856736000
}
```

Decoded child, signed by `<parent-app-key>`:

```json
{
  "iss": "<user-key>",
  "client_id": "chat",
  "caps": ["/pub/chat/v1/:rw", "/priv/chat/v1/:rwe"],
  "cnf": "<chat-key>",
  "jti": "chat_a",
  "parent_jti": "parent_a",
  "iat": 1793664100,
  "exp": 1856736000
}
```

The homeserver accepts a chain only when all of these are true:

- The user's key signed the parent, and the parent's `cnf` key signed the child.
- `child.iss` equals `parent.iss`, and `child.parent_jti` equals `parent.jti`.
- `parent.iat <= child.iat < child.exp <= parent.exp`.
- `parent.exp - parent.iat` is at most 730 days (`63,072,000` seconds).
- Neither grant has expired.
- `parent.exp` is at most 730 days and one hour after the homeserver's current
  time. `iat` comes from the signer's clock, so a grant issued ahead of the
  homeserver's clock is accepted.
- The parent stays within `/pub/:rwe` and `/priv/:rwe`, so it can't grant `/:rw`.
- Each child scope and action is within the parent, compared by path rather than
  by string prefix.
- Each grant names at least one capability, and its `caps` joined with commas is
  at most 4,096 bytes. The SDK checks this before signing either grant.
- Each `client_id` is a non-empty string of at most 253 UTF-8 bytes and excludes NUL (U+0000).

Revocation skips the lifetime, clock and capability-list checks, so any chain
the user signed can still be revoked.

If the signed lifetime exceeds 730 days, request a new parent grant. If only
the expiry is too far ahead of the homeserver's clock, exchange and reconnect
return `400` with a `Retry-After` header in seconds. After that delay the same
parent can be used again. In a browser redirect, start a fresh sign-in.

The `e` action only covers encryption keys. It gives no storage access. The
parent app uses its catalog to decide which apps and permissions to allow.
The homeserver enforces the parent grant's limits.

## App identity

The parent app signs the registered ID into child grants and reconnect proofs.
Changing the registered callback while keeping the same ID preserves grant
replacement and blocks under the same parent. The callback must match the
registration exactly, including the path and query. The SDK accepts canonical
HTTPS callback URLs of at most 253 bytes, without credentials or a fragment.

## Exchange a child grant for a session

Send the parent, the child and a proof-of-possession (PoP) signed by the child's
`cnf` key to `POST /auth/grant/session`. The PoP's `gid` is the child's `jti`.

```json
{
  "parent": "<parent JWS>",
  "grant": "<child JWS>",
  "pop": "<PoP JWS>"
}
```

The response has the same format as a direct grant exchange, with the child's
identity, capabilities and grant ID. The bearer lasts at most one hour and never
outlives the child or the parent.

| Status | Meaning |
| --- | --- |
| `400` | The format, grant type, parent reference or timestamps are invalid, the parent lifetime exceeds 730 days, or a capability list is empty or longer than 4,096 bytes |
| `401` | A signature or PoP is invalid, a nonce was replayed, or a grant has expired or been revoked |
| `403` | The capabilities exceed the limit, the app is blocked and must be reconnected, the parent already has 64 active apps, or a grant ID is already stored for another user or with different claims |
| `404` | The user doesn't exist on this homeserver |

Grant signatures are checked before `typ`. If both are invalid, the response is
`401`; an invalid type returns `400` only after the signature passes.

`POST /auth/grant/signup` accepts direct grants only.

## One active child per app

Each `(user, parent, client_id)` has at most one active child. Devices with
separate parents don't affect each other.

- The first exchange of a new child records it, revokes the app's previous child
  and deletes that child's sessions.
- Repeating the exchange of the active child only replaces its bearer.
- A revoked or replaced child never becomes active again.
- A registered grant ID always refers to the same claims. Reusing an ID with any changed
  claim returns `403`. This also applies to direct grants.
- A new app's first exchange returns `403` when the parent already has 64 or
  more active apps. Only unexpired, unrevoked children count. Existing apps can
  replace or refresh their child, including on parents that predate the limit.

## Revoke grants

The operation you use states your intent, so the effects differ.

| Operation | Request | Effect |
| --- | --- | --- |
| App signs out | `DELETE /auth/grant/session` with the child's bearer, or with `parent`, `grant` and `pop` from the child's key | Revokes the child and its sessions. The parent and other apps keep working, and a new child can sign in. |
| User removes an app | `DELETE /auth/grant/session/{gid}` with the child's ID and a root session | Revokes the app's current child and sessions, and blocks the app under that parent. |
| The parent app signs out | `DELETE /auth/grant/session` with the parent JWS in `grant` and `pop` from the parent's key | Revokes the parent and all its children, and deletes their sessions. |
| User removes a parent | `DELETE /auth/grant/session/{gid}` with the parent's ID and a root session | Same as signing out of the parent app. |

Revoking a parent also stops children that were never exchanged. Other parents
aren't affected. To sign in again after that, the user needs a new parent from
Ring.

`DELETE /auth/grant/session/{gid}` also accepts an ID the homeserver hasn't seen,
such as a parent that hasn't signed in an app yet. The homeserver records the ID
as revoked for that user and refuses the grant when it's first used, so Ring
doesn't need to register parents. Revoking an unseen child ID revokes only that
ID and blocks no app, because the homeserver doesn't know which app it belongs
to. The response is `200`, so a mistyped ID also succeeds. Recorded IDs are kept,
because the homeserver can't know when an unseen grant expires.

Proof-based signout accepts expired grants and parents above the 730-day limit.
It can be retried with a fresh nonce. Before first use, the homeserver records
the revoked ID for that user without storing the grant's capabilities. For an
unseen child, it also records the parent ID and leaves the app's current child in place.
If a grant ID conflicts with the verified child chain, signout returns `204`.
The browser then removes the rejected flow's saved session and signing key.

Revocation closes the private event streams of every affected child, across
homeserver instances. A child's bearer stops working as soon as the child or its
parent is revoked, or its app is blocked.

## Reconnect a blocked app

After the user removes an app, its exchanges return `403`. To clear the block,
ask the user to confirm in the parent app, then call
`POST /auth/grant/reconnect`:

```json
{
  "parent": "<parent JWS>",
  "proof": "<reconnect proof JWS>"
}
```

The proof has `typ: pubky-reconnect` and is signed by the parent's `cnf` key. An
ordinary PoP or a child's key can't authorize it.

```json
{
  "aud": "<homeserver-key>",
  "gid": "parent_a",
  "nonce": "<random nonce>",
  "iat": 1793665000,
  "client_id": "chat"
}
```

A successful call returns `204`, including when the app wasn't blocked. It doesn't
restore the old child, so issue a new child for the app. It returns `401` if the
parent has been revoked or expired, or `400` if its lifetime exceeds 730 days.

## List grants

`GET /auth/grant/sessions` requires a root session and includes active parents
and children, so Ring can group apps under their parent. `kind` is `direct`,
`parent` or `child`. Children also have `parent_id`. A child doesn't appear
once its parent is inactive.

A parent appears after a successful child exchange or reconnect. Signing out an
unseen child records its revocation under that parent without registering either grant.

HTTP clients can request a page of 1 to 64 grants in ascending grant ID order,
for example with `?limit=64`. If the response
includes `Pubky-Next-Cursor`, pass its value as `cursor` on the next request.
Each page includes `Pubky-Page-Limit`, even the last. Requests without pagination
return the full array. The SDK collects up to 1 MiB per page and 16 MiB in total.
For larger lists, read pages directly from the HTTP endpoint.

The SDK exposes these fields through `GrantManager.list()`: `kind` and `parent_id`
in Rust, and `kind` and `parentId` in JavaScript.

## Upgrade a homeserver

The `m20261103_add_grant_delegation` migration runs automatically at startup. It
marks existing grants as `direct` and doesn't rewrite them, so existing grants and
sessions keep working. The `m20261201_create_grant_revocations` migration adds the
table of grant IDs revoked before first use. It doesn't change existing rows.

`DELETE /auth/grant/session/{gid}` now returns `200` instead of `404` for an ID
the homeserver hasn't seen.

Parents with lifetimes above 730 days can no longer exchange or reconnect.
Revoke them and obtain new parents from Ring. Existing bearers remain valid
until expiry or revocation.

Upgrade every homeserver node before relying on revocation of unused grant IDs
or `grant-delegation`. Older nodes reject the new token types and won't enforce
blocks. Older SDKs ignore the new listing fields, and newer SDKs treat a missing
`kind` as `direct`.

## Roll out key delivery

Key delivery adds no homeserver endpoint or migration. Roll out support in this
order:

1. Upgrade homeservers.
2. Release the SDK and native bindings, then Ring. Older signers reject
   `parent_grant` links with an error instead of signing anything.
3. Enable key delivery in the parent app, and release apps that request `e`.

A parent approval for `/pub/:rwe,/priv/:rwe` fits the relay's default 2 KiB body
limit. If you add more or longer scopes, check the
[relay limits](scoped-encryption-keys.md#relay-limits).
