import test from "tape";
import {
  type AuthApproval,
  SigninDeepLink,
  SigninGrantDeepLink,
  SignupGrantDeepLink,
  GrantAuthFlow,
  Keypair,
  Pubky,
  PublicKey,
  SessionInfo,
  AuthFlowKind
} from "../index.js";
import {
  Assert,
  IsExact,
  assertPubkyError,
  createSignupToken,
} from "./utils.js";

const HOMESERVER_PUBLICKEY = PublicKey.from(
  "8pinxxgqs41n4aididenw5apqp1urfmzdztr8jt4abrkdn435ewo",
);

// relay base (no trailing slash is fine; the flow will append the channel id)
const TESTNET_HTTP_RELAY = "http://localhost:15412/inbox";

test("Auth: 3rd party signup", async (t) => {
  const sdk = Pubky.testnet();

  const signer = sdk.signer(Keypair.random());
  const pubky = signer.publicKey.z32();
  const signupToken = await createSignupToken();

  const capabilities = "/pub/pubky.app/:rw,/pub/foo.bar/file:r";
  const flow = sdk.startCookieAuthFlow(capabilities, AuthFlowKind.signup(HOMESERVER_PUBLICKEY, signupToken), TESTNET_HTTP_RELAY);

  type Flow = typeof flow;
  type SessionPromise = ReturnType<Flow["awaitApproval"]>;
  type Session = Awaited<SessionPromise>;

  const _flowUrl: Assert<IsExact<Flow["authorizationUrl"], string>> = true;
  const _sessionInfo: Assert<IsExact<Session["info"], SessionInfo>> = true;

  {

    await signer.signup(HOMESERVER_PUBLICKEY, signupToken);
    const approval = await signer.handleDeepLink(flow.authorizationUrl);
    const _approval: Assert<IsExact<typeof approval, AuthApproval | undefined>> = true;
    t.deepEqual(approval?.capabilities, capabilities.split(","), "cookie approval includes selected capabilities");
    t.equal(approval?.grantId, undefined, "cookie approval has no grant ID");
    t.equal(approval?.clientId, undefined, "cookie approval has no client ID");
  }

  const session = await flow.awaitApproval();

  t.equal(
    session.info.publicKey.z32(),
    pubky,
    "session belongs to expected user",
  );
  t.deepEqual(
    session.info.capabilities,
    capabilities.split(","),
    "session capabilities match",
  );

  t.end();
});

test("Auth: direct signup deeplink", async (t) => {
  const sdk = Pubky.testnet();

  const signer = sdk.signer(Keypair.random());
  const signupToken = await createSignupToken();
  // A direct signup link carries only the homeserver (+ token).
  const deeplink = `pubkyauth://direct_signup?hs=${HOMESERVER_PUBLICKEY.z32()}&st=${encodeURIComponent(
    signupToken,
  )}`;

  t.equal(await signer.handleDeepLink(deeplink), undefined, "direct signup returns no relay approval");

  const session = await signer.signin("direct-signup-js.test");
  t.equal(
    session.info.publicKey.z32(),
    signer.publicKey.z32(),
    "session belongs to expected user",
  );

  t.end();
});

test("Auth: 3rd party signin", async (t) => {
  const sdk = Pubky.testnet();

  const signer = sdk.signer(Keypair.random());
  const pubky = signer.publicKey.z32();

  const capabilities = "/pub/pubky.app/:rw,/pub/foo.bar/file:r";
  const flow = sdk.startCookieAuthFlow(capabilities, AuthFlowKind.signin(), TESTNET_HTTP_RELAY);

  type Flow = typeof flow;
  type SessionPromise = ReturnType<Flow["awaitApproval"]>;
  type Session = Awaited<SessionPromise>;

  const _flowUrl: Assert<IsExact<Flow["authorizationUrl"], string>> = true;
  const _sessionInfo: Assert<IsExact<Session["info"], SessionInfo>> = true;

  {
    const signupToken = await createSignupToken();
    await signer.signup(HOMESERVER_PUBLICKEY, signupToken);
    await signer.approveAuthRequest(flow.authorizationUrl);
  }

  const session = await flow.awaitApproval();

  t.equal(
    session.info.publicKey.z32(),
    pubky,
    "session belongs to expected user",
  );
  t.deepEqual(
    session.info.capabilities,
    capabilities.split(","),
    "session capabilities match",
  );

  t.end();
});

test("Grant auth: 3rd party signin", async (t) => {
  const sdk = Pubky.testnet();

  const signer = sdk.signer(Keypair.random());
  const pubky = signer.publicKey.z32();
  const signupToken = await createSignupToken();
  await signer.signup(HOMESERVER_PUBLICKEY, signupToken);

  const capabilities = "/pub/pubky.app/:rw,/pub/foo.bar/file:r";
  const clientId = "grant-js.test";
  const flow = await sdk.startGrantAuthFlow(
    capabilities,
    AuthFlowKind.signin(),
    { clientId, relay: TESTNET_HTTP_RELAY },
  );

  type Flow = typeof flow;
  type SessionPromise = ReturnType<Flow["awaitApproval"]>;
  type Session = Awaited<SessionPromise>;

  const _flowUrl: Assert<IsExact<Flow["authorizationUrl"], string>> = true;
  const _sessionInfo: Assert<IsExact<Session["info"], SessionInfo>> = true;

  const deepLink = SigninGrantDeepLink.parse(flow.authorizationUrl);
  t.equal(deepLink.clientId, clientId, "grant deep link includes client id");
  t.ok(deepLink.clientPublicKey.z32(), "grant deep link includes client public key");

  const approval = await signer.approveAuthRequest(flow.authorizationUrl);
  const _approval: Assert<IsExact<typeof approval, AuthApproval>> = true;
  const session = await flow.awaitApproval();

  t.equal(approval.grantId, await session.grant!.grantId(), "exchanged the grant returned by the signer");
  t.equal(approval.clientId, clientId, "approval identifies the requesting client");
  t.deepEqual(approval.capabilities, capabilities.split(","), "approval includes all requested capabilities");
  t.equal(
    session.info.publicKey.z32(),
    pubky,
    "grant session belongs to expected user",
  );
  t.deepEqual(
    session.info.capabilities,
    capabilities.split(","),
    "grant session capabilities match",
  );

  await session.storage.putText("/pub/pubky.app/grant-js.txt", "hello");

  t.end();
});

test("Grant auth: 3rd party signup", async (t) => {
  const sdk = Pubky.testnet();

  const signer = sdk.signer(Keypair.random());
  const pubky = signer.publicKey.z32();
  const signupToken = await createSignupToken();

  const capabilities = "/pub/pubky.app/:rw,/pub/foo.bar/file:r";
  const clientId = "grant-signup-js.test";
  const flow = await sdk.startGrantAuthFlow(
    capabilities,
    AuthFlowKind.signup(HOMESERVER_PUBLICKEY, signupToken),
    { clientId, relay: TESTNET_HTTP_RELAY },
  );

  type Flow = typeof flow;
  type SessionPromise = ReturnType<Flow["awaitApproval"]>;
  type Session = Awaited<SessionPromise>;

  const _flowUrl: Assert<IsExact<Flow["authorizationUrl"], string>> = true;
  const _sessionInfo: Assert<IsExact<Session["info"], SessionInfo>> = true;

  const deepLink = SignupGrantDeepLink.parse(flow.authorizationUrl);
  t.equal(deepLink.clientId, clientId, "grant signup deep link includes client id");
  t.equal(
    deepLink.homeserver.z32(),
    HOMESERVER_PUBLICKEY.z32(),
    "grant signup deep link includes homeserver",
  );
  t.equal(deepLink.signupToken, signupToken, "grant signup deep link includes signup token");
  t.ok(deepLink.clientPublicKey.z32(), "grant signup deep link includes client public key");

  await signer.signup(HOMESERVER_PUBLICKEY, signupToken);
  await signer.approveAuthRequest(flow.authorizationUrl);
  const session = await flow.awaitApproval();

  t.equal(
    session.info.publicKey.z32(),
    pubky,
    "grant signup session belongs to expected user",
  );
  t.deepEqual(
    session.info.capabilities,
    capabilities.split(","),
    "grant signup session capabilities match",
  );

  await session.storage.putText("/pub/pubky.app/grant-signup-js.txt", "hello");

  t.end();
});

test("startCookieAuthFlow validates capabilities", (t) => {
  const sdk = Pubky.testnet();

  try {
    // @ts-ignore: malformed capability string for runtime validation.
    sdk.startCookieAuthFlow("/ok/:rw,not/a/cap", AuthFlowKind.signin(), TESTNET_HTTP_RELAY);
    t.fail("startCookieAuthFlow() should reject malformed capabilities");
  } catch (error) {
    assertPubkyError(t, error);
    t.equal(error.name, "InvalidInput", "invalid capabilities -> InvalidInput");
  }

  // @ts-ignore: unordered actions are accepted and normalized at runtime.
  const flow = sdk.startCookieAuthFlow("/pub/example/:wr", AuthFlowKind.signin(), TESTNET_HTTP_RELAY);
  const url = new URL(flow.authorizationUrl);
  t.equal(url.searchParams.get("caps"), "/pub/example/:rw", "normalizes capabilities");

  const emptyFlow = sdk.startCookieAuthFlow("", AuthFlowKind.signin(), TESTNET_HTTP_RELAY);
  const emptyUrl = new URL(emptyFlow.authorizationUrl);
  t.equal(emptyUrl.searchParams.get("caps"), "", "allows empty capabilities");

  t.end();
});

test("auth flow builders add Ring-compatible x-callback parameters", async (t) => {
  const sdk = Pubky.testnet();
  const xCallback = {
    xSource: "Bitkit Wallet",
    xSuccess: "bitkit://auth/success?nonce=builder&state=ready",
    xError: "bitkit://auth/error?nonce=builder",
    xCancel: "bitkit://auth/cancel?nonce=builder",
  };

  const cookieFlow = sdk.startCookieAuthFlow(
    "/pub/example/:rw",
    AuthFlowKind.signin(),
    TESTNET_HTTP_RELAY,
    xCallback,
  );
  const cookieLink = SigninDeepLink.parse(cookieFlow.authorizationUrl);
  t.deepEqual(cookieLink.xCallback, xCallback, "cookie flow carries callbacks");

  const grantFlow = await sdk.startGrantAuthFlow(
    "/pub/example/:rw",
    AuthFlowKind.signin(),
    {
      clientId: "grant-x-callback-js.test",
      relay: TESTNET_HTTP_RELAY,
      xCallback,
    },
  );
  const grantLink = SigninGrantDeepLink.parse(grantFlow.authorizationUrl);
  t.deepEqual(grantLink.xCallback, xCallback, "grant flow carries callbacks");

  cookieFlow.free();
  grantFlow.free();
  t.end();
});

test("startGrantAuthFlow validates capabilities and options", async (t) => {
  const sdk = Pubky.testnet();
  const clientId = "grant-validation-js.test";

  try {
    await sdk.startGrantAuthFlow(
      "/ok/:rw,not/a/cap" as any,
      AuthFlowKind.signin(),
      { clientId, relay: TESTNET_HTTP_RELAY },
    );
    t.fail("startGrantAuthFlow() should reject malformed capabilities");
  } catch (error) {
    assertPubkyError(t, error);
    t.equal(error.name, "InvalidInput", "invalid capabilities -> InvalidInput");
  }

  const normalizedFlow = await sdk.startGrantAuthFlow(
    "/pub/example/:wr" as any,
    AuthFlowKind.signin(),
    { clientId, relay: TESTNET_HTTP_RELAY },
  );
  const normalizedLink = SigninGrantDeepLink.parse(normalizedFlow.authorizationUrl);
  t.equal(normalizedLink.capabilities, "/pub/example/:rw", "normalizes capabilities");

  const emptyFlow = await sdk.startGrantAuthFlow("", AuthFlowKind.signin(), {
    clientId,
    relay: TESTNET_HTTP_RELAY,
  });
  const emptyLink = SigninGrantDeepLink.parse(emptyFlow.authorizationUrl);
  t.equal(emptyLink.capabilities, "", "allows empty capabilities");

  {
    const flow = GrantAuthFlow.start("/pub/standalone/:rw", AuthFlowKind.signin(), {
      clientId,
      relay: TESTNET_HTTP_RELAY,
    });
    const deepLink = SigninGrantDeepLink.parse(flow.authorizationUrl);
    t.equal(deepLink.clientId, clientId, "standalone grant start accepts options object");
    flow.free();
  }

  try {
    await sdk.startGrantAuthFlow("", AuthFlowKind.signin(), {
      clientId: "",
      relay: TESTNET_HTTP_RELAY,
    });
    t.fail("startGrantAuthFlow() should throw on invalid client id");
  } catch (error) {
    assertPubkyError(t, error);
    t.equal(error.name, "AuthenticationError", "invalid client id -> AuthenticationError");
    t.ok(/ClientId must not be empty/i.test(error.message), "error explains invalid client id");
  }

  try {
    await sdk.startGrantAuthFlow("", AuthFlowKind.signin(), {
      clientId,
      relay: "not a url",
    });
    t.fail("startGrantAuthFlow() should throw on invalid relay URL");
  } catch (error) {
    assertPubkyError(t, error);
    t.equal(error.name, "InvalidInput", "invalid relay URL -> InvalidInput");
  }

  t.end();
});

test("Grant auth: selective approval narrows access and delivered keys", async (t) => {
  const sdk = Pubky.testnet();
  const signer = sdk.signer(Keypair.random());
  await signer.signup(HOMESERVER_PUBLICKEY, await createSignupToken());

  for (const approved of ["/pub/pubky.app/file:r", "/pub/pubky.app/selected/:re", ""]) {
    const flow = await sdk.startGrantAuthFlow(
      "/pub/pubky.app/:rwe",
      AuthFlowKind.signin(),
      { clientId: "selective-js.test", relay: TESTNET_HTTP_RELAY, approvalFormat: "signedApprovalV1" },
    );
    for (const [invalid, expectedError] of [
      ["/pub/other/:r", "AuthenticationError"],
      ["not-a-capability", "InvalidInput"],
    ]) {
      try {
        await signer.approveAuthWithCapabilities(flow.authorizationUrl, invalid);
        t.fail("invalid approval should fail");
      } catch (error) {
        assertPubkyError(t, error);
        t.equal(error.name, expectedError, "invalid approval returns a structured error");
      }
    }
    const approval = await signer.approveAuthWithCapabilities(flow.authorizationUrl, approved);
    const session = await flow.awaitApproval();
    t.deepEqual(session.info.capabilities, approved ? [approved] : [], "session has only approved capabilities");
    t.deepEqual(approval.capabilities, session.info.capabilities, "signer reports exactly the capabilities delivered");
    const keys = session.grant!.encryptionKeys!;
    t.deepEqual(keys.scopes, approved.endsWith(":re") ? ["/pub/pubky.app/selected/"] : [], "only approved e scopes deliver keys");
    keys.free();
    await session.signout();
  }
  t.end();
});

test("Grant auth: resume signin flow from saved state", async (t) => {
  const sdk = Pubky.testnet();

  const signer = sdk.signer(Keypair.random());
  const pubky = signer.publicKey.z32();
  const signupToken = await createSignupToken();
  await signer.signup(HOMESERVER_PUBLICKEY, signupToken);

  const capabilities = "/pub/pubky.app/:rwe";
  const originalFlow = await sdk.startGrantAuthFlow(
    capabilities,
    AuthFlowKind.signin(),
    { clientId: "grant-resume-js.test", relay: TESTNET_HTTP_RELAY, approvalFormat: "signedApprovalV1" },
  );
  const savedUrl = originalFlow.authorizationUrl;
  let savedState: string;
  let delegated = false;
  try {
    savedState = originalFlow.saveDelegated();
    delegated = true;
  } catch (_error) {
    savedState = originalFlow.saveLocal();
  }
  t.ok(new URL(savedUrl).searchParams.has("epk"), "signed approval includes its HPKE recipient key");
  t.equal(
    SigninGrantDeepLink.parse(savedUrl).ephemeralPublicKey?.length,
    32,
    "parsed link exposes the 32-byte HPKE public key",
  );
  t.notOk(new URL(savedUrl).searchParams.has("secret"), "signed approval omits the shared relay secret");
  originalFlow.free();

  await signer.approveAuthRequest(savedUrl);

  const resumedFlow = delegated
    ? await sdk.resumeDelegatedGrantAuthFlow(savedState)
    : sdk.resumeGrantAuthFlow(savedState);
  t.equal(
    resumedFlow.authorizationUrl,
    savedUrl,
    "resumed grant flow produces the same authorization URL",
  );

  const session = await resumedFlow.awaitApproval();
  t.equal(
    session.info.publicKey.z32(),
    pubky,
    "resumed grant session belongs to expected user",
  );
  t.deepEqual(
    session.info.capabilities,
    capabilities.split(","),
    "resumed grant session capabilities match",
  );
  const keys = session.grant!.encryptionKeys!;
  t.deepEqual(keys.scopes, ["/pub/pubky.app/"], "resumed signed approval flow decrypts scoped keys");
  keys.free();

  t.end();
});

test("Auth: resume signin flow reconnects to same channel", async (t) => {
  const sdk = Pubky.testnet();

  const signer = sdk.signer(Keypair.random());
  const pubky = signer.publicKey.z32();

  const capabilities = "/pub/pubky.app/:rw,/pub/foo.bar/file:r";

  // 1) Start a flow and save the URL (as the app would before a refresh).
  const originalFlow = sdk.startCookieAuthFlow(capabilities, AuthFlowKind.signin(), TESTNET_HTTP_RELAY);
  const savedUrl = originalFlow.authorizationUrl;
  // Explicitly free the WASM handle — simulates page refresh killing WASM memory.
  // JS block scoping does NOT trigger WASM destructors; .free() does.
  originalFlow.free();

  // 2) Signer approves while the original flow is gone (token waits in the relay inbox).
  {
    const signupToken = await createSignupToken();
    await signer.signup(HOMESERVER_PUBLICKEY, signupToken);
    await signer.approveAuthRequest(savedUrl);
  }

  // 3) Resume from the saved URL — reconnects to the same relay channel.
  const resumedFlow = sdk.resumeCookieAuthFlow(savedUrl);

  t.equal(
    resumedFlow.authorizationUrl,
    savedUrl,
    "resumed flow produces the same authorization URL",
  );

  const session = await resumedFlow.awaitApproval();

  t.equal(
    session.info.publicKey.z32(),
    pubky,
    "resumed flow session belongs to expected user",
  );
  t.deepEqual(
    session.info.capabilities,
    capabilities.split(","),
    "resumed flow session capabilities match",
  );

  t.end();
});

test("Auth: resume signup flow preserves signup params and channel", async (t) => {
  const sdk = Pubky.testnet();

  const signer = sdk.signer(Keypair.random());
  const pubky = signer.publicKey.z32();
  const signupToken = await createSignupToken();

  const capabilities = "/pub/pubky.app/:rw,/pub/foo.bar/file:r";

  // 1) Start a signup flow and save URL before refresh.
  const originalFlow = sdk.startCookieAuthFlow(
    capabilities,
    AuthFlowKind.signup(HOMESERVER_PUBLICKEY, signupToken),
    TESTNET_HTTP_RELAY,
  );
  const savedUrl = originalFlow.authorizationUrl;

  // Signup-specific params are present in the persisted URL.
  const savedParsed = new URL(savedUrl);
  t.equal(
    savedParsed.searchParams.get("hs"),
    HOMESERVER_PUBLICKEY.z32(),
    "saved URL keeps homeserver parameter",
  );
  t.equal(
    savedParsed.searchParams.get("st"),
    signupToken,
    "saved URL keeps signup token parameter",
  );

  // Simulate page refresh destroying the in-memory flow handle.
  originalFlow.free();

  // 2) Signer approves while original flow is gone.
  await signer.signup(HOMESERVER_PUBLICKEY, signupToken);
  await signer.approveAuthRequest(savedUrl);

  // 3) Resume from persisted URL.
  const resumedFlow = sdk.resumeCookieAuthFlow(savedUrl);

  t.equal(
    resumedFlow.authorizationUrl,
    savedUrl,
    "resumed signup flow produces the same authorization URL",
  );

  const resumedParsed = new URL(resumedFlow.authorizationUrl);
  t.equal(
    resumedParsed.searchParams.get("hs"),
    HOMESERVER_PUBLICKEY.z32(),
    "resumed URL keeps homeserver parameter",
  );
  t.equal(
    resumedParsed.searchParams.get("st"),
    signupToken,
    "resumed URL keeps signup token parameter",
  );

  const session = await resumedFlow.awaitApproval();

  t.equal(
    session.info.publicKey.z32(),
    pubky,
    "resumed signup flow session belongs to expected user",
  );
  t.deepEqual(
    session.info.capabilities,
    capabilities.split(","),
    "resumed signup flow session capabilities match",
  );

  t.end();
});

test("resumeCookieAuthFlow: rejects invalid URL", async (t) => {
  const sdk = Pubky.testnet();

  try {
    sdk.resumeCookieAuthFlow("https://not-a-pubkyauth-url.com");
    t.fail("resumeCookieAuthFlow() should throw on non-pubkyauth URL");
  } catch (error) {
    assertPubkyError(t, error);
    t.equal(error.name, "AuthenticationError", "invalid URL -> AuthenticationError");
    t.ok(
      /Failed to parse/i.test(error.message),
      "error message explains parse failure",
    );
  }

  try {
    sdk.resumeCookieAuthFlow("pubkyauth://secret_export?secret=kqnceEMgrNQM_xi06oQXjA3cJHX_RQmw1BY6JE1bse8");
    t.fail("resumeCookieAuthFlow() should reject seed export URLs");
  } catch (error) {
    assertPubkyError(t, error);
    t.equal(error.name, "AuthenticationError", "seed export URL -> AuthenticationError");
    t.ok(
      /Only signin and signup/i.test(error.message),
      "error message explains only auth URLs are valid",
    );
  }

  t.end();
});
