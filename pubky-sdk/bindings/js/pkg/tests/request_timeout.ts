import test, { type Test } from "tape";
import { AuthFlowKind, Client, Keypair, Pubky, PublicKey, type Address } from "../index.js";
import { IS_BROWSER, assertPubkyError, createSignupToken, getStatusCode, serve, sleep } from "./utils.js";

const HOMESERVER = PublicKey.from("8pinxxgqs41n4aididenw5apqp1urfmzdztr8jt4abrkdn435ewo");
const TESTNET_HTTP_RELAY = "http://localhost:15412/inbox";
const PATH = "/pub/request-timeout.test/value";
const REQUEST_TIMEOUT_MS = 500;
// Timers can fire a millisecond or two early as measured by `Date.now()`.
const CLOCK_SLACK_MS = 5;

function clientWithRequestTimeout(requestTimeout = REQUEST_TIMEOUT_MS) {
  return new Client({ requestTimeout, pkarr: { relays: ["http://localhost:15411/"] } });
}

function sdkWithRequestTimeout(requestTimeout = REQUEST_TIMEOUT_MS) {
  return Pubky.withClient(clientWithRequestTimeout(requestTimeout));
}

/**
 * Answer requests with `handler` until the test ends, even when it ends by timing out.
 * Requests the handler returns `undefined` for go to the real `fetch`.
 *
 * Like Node's `fetch`, the handler only gets the signal the call holds strongly: the
 * init's own signal for `fetch(request, { signal })`, but the `Request`'s derived signal
 * for `fetch(request)`. Node holds that one weakly once the response arrives; this mock
 * holds it weakly throughout, so `putBlob` must not set its deadline on a `Request`.
 */
function mockFetch(
  t: Test,
  handler: (request: Request, signal: AbortSignal) => Promise<Response> | Response | undefined,
) {
  const originalFetch = globalThis.fetch;
  globalThis.fetch = (input, init) => {
    const request = input instanceof Request ? input : new Request(input, init);
    const signal = init?.signal ?? request.signal;
    return Promise.resolve(handler(request, signal)).then(
      (response) => response ?? originalFetch(input, init),
    );
  };
  t.teardown(() => { globalThis.fetch = originalFetch; });
}

/** Reject with the signal's reason once it aborts, or at once if it already has. */
function onAbort(signal: AbortSignal, reject: (reason: unknown) => void) {
  if (signal.aborted) reject(signal.reason);
  signal.addEventListener("abort", () => reject(signal.reason));
}

/**
 * Stand in for a server that accepts matching requests and never answers:
 * the response only ends when the request's signal aborts.
 */
function mockUnansweredFetch(t: Test, matches: (request: Request) => boolean) {
  mockFetch(t, (request, signal) => {
    if (!matches(request)) return undefined;
    return new Promise<Response>((_, reject) => onAbort(signal, reject));
  });
}

/** Sign up and in through a client with a deadline a slow runner can meet. */
async function sessionWithRequestTimeout(deadlineMs: number) {
  const signer = sdkWithRequestTimeout(deadlineMs).signer(Keypair.random());
  await signer.signup(HOMESERVER, await createSignupToken());
  const session = await signer.signin("request-timeout.test");
  await session.storage.exists(PATH);
  return session;
}

async function assertTimeout(
  t: Test,
  request: Promise<unknown>,
  deadlineMs: number,
  started = Date.now(),
) {
  try {
    await request;
    t.fail("request must reject at the deadline");
  } catch (error) {
    assertPubkyError(t, error);
    t.equal(error.name, "RequestError", "timeout is a RequestError");
    t.deepEqual(error.data, { reason: "Timeout" }, "reason is Timeout");
    t.ok(Date.now() - started >= deadlineMs - CLOCK_SLACK_MS, "rejects once the deadline passes");
  }
}

test("requestTimeout rejects a request the server never answers", async (t) => {
  // Fail rather than hang if the deadline is not applied.
  t.timeoutAfter(REQUEST_TIMEOUT_MS * 20);
  // Set up without a deadline so a slow runner cannot fail before the request under test.
  const signer = Pubky.testnet().signer(Keypair.random());
  await signer.signup(HOMESERVER, await createSignupToken());
  const address: Address = `pubky${signer.publicKey.z32()}${PATH}`;
  const publicStorage = sdkWithRequestTimeout().publicStorage;

  mockUnansweredFetch(t, (request) => new URL(request.url).pathname.endsWith(PATH));
  await assertTimeout(t, publicStorage.get(address), REQUEST_TIMEOUT_MS);
  t.end();
});

test("requestTimeout rejects a stalled response body as a Timeout", async (t) => {
  t.timeoutAfter(REQUEST_TIMEOUT_MS * 20);
  const signer = Pubky.testnet().signer(Keypair.random());
  await signer.signup(HOMESERVER, await createSignupToken());
  const address: Address = `pubky${signer.publicKey.z32()}${PATH}`;
  const publicStorage = sdkWithRequestTimeout().publicStorage;

  // The headers arrive at once; the body never finishes until the request aborts.
  mockFetch(t, (request, signal) => {
    if (!new URL(request.url).pathname.endsWith(PATH)) return undefined;
    const body = new ReadableStream<Uint8Array>({
      start(controller) {
        onAbort(signal, (reason) => controller.error(reason));
      },
    });
    const response = new Response(body);
    // The HTTP layer parses the response URL, which a constructed `Response` leaves empty.
    Object.defineProperty(response, "url", { value: request.url });
    return response;
  });
  // The deadline runs from sending, not from the body read.
  const started = Date.now();
  const response = await publicStorage.get(address);
  t.equal(response.status, 200, "the response arrives before the deadline");
  await assertTimeout(t, response.text(), REQUEST_TIMEOUT_MS, started);
  t.end();
});

// The mocked case above hands the abort reason to the body unchanged; this one checks
// that Node's own fetch delivers it in the form the SDK recognises.
test("requestTimeout rejects a body a real server stalls as a Timeout", { skip: IS_BROWSER }, async (t) => {
  t.timeoutAfter(REQUEST_TIMEOUT_MS * 20);
  const signer = Pubky.testnet().signer(Keypair.random());
  await signer.signup(HOMESERVER, await createSignupToken());
  const address: Address = `pubky${signer.publicKey.z32()}${PATH}`;
  const publicStorage = sdkWithRequestTimeout().publicStorage;

  const server = await serve(t, (_request, response) => {
    response.writeHead(200);
    response.write("partial"); // Never ended.
  });
  // Send the read to the stalling server. Keep each request alive and pass its signal in
  // `init`, so garbage collection cannot drop the deadline (see `mockFetch`).
  const requests: Request[] = [];
  mockFetch(t, (request) => {
    if (!new URL(request.url).pathname.endsWith(PATH)) return undefined;
    requests.push(request);
    return fetch(server, { signal: request.signal });
  });
  const started = Date.now();
  const response = await publicStorage.get(address);
  await assertTimeout(t, response.text(), REQUEST_TIMEOUT_MS, started);
  t.end();
});

test("requestTimeout bounds putBlob", async (t) => {
  const deadlineMs = 3000;
  t.timeoutAfter(deadlineMs * 5);
  const session = await sessionWithRequestTimeout(deadlineMs);

  mockUnansweredFetch(t, (request) => request.method === "PUT");
  await assertTimeout(t, session.storage.putBlob(PATH, new Blob(["contents"])), deadlineMs);
  t.end();
});

test("requestTimeout bounds the putBlob error-body read", async (t) => {
  const deadlineMs = 3000;
  t.timeoutAfter(deadlineMs * 5);
  const session = await sessionWithRequestTimeout(deadlineMs);

  // The error status arrives at once; its body never finishes until the request aborts.
  mockFetch(t, (request, signal) => {
    if (request.method !== "PUT") return undefined;
    const body = new ReadableStream<Uint8Array>({
      start(controller) {
        onAbort(signal, (reason) => controller.error(reason));
      },
    });
    return new Response(body, { status: 500 });
  });
  const put = session.storage.putBlob(PATH, new Blob(["contents"]));
  // With `--expose-gc`, check the deadline survives collection during the body read.
  const { gc } = globalThis as { gc?: () => void };
  for (let round = 0; gc && round < 5; round++) {
    gc();
    await sleep(20); // Weak references clear between turns.
  }
  try {
    await put;
    t.fail("stalled error body must reject");
  } catch (error) {
    assertPubkyError(t, error);
    t.equal(error.name, "RequestError", "the PUT still reports its HTTP error");
    t.equal(getStatusCode(error), 500, "with the status it received, not a Timeout");
  }
  t.end();
});

test("requestTimeout ends a live event stream", async (t) => {
  t.timeoutAfter(REQUEST_TIMEOUT_MS * 20);
  const signer = Pubky.testnet().signer(Keypair.random());
  await signer.signup(HOMESERVER, await createSignupToken());
  const stream = await sdkWithRequestTimeout()
    .eventStreamForUser(signer.publicKey, null)
    .live()
    .subscribe();

  const started = Date.now();
  const reader = stream.getReader();
  let error: unknown;
  try {
    while (!(await reader.read()).done);
  } catch (caught) {
    error = caught;
  }
  // Without a forced GC, Node keeps the deadline alive too (see the README caveat).
  t.ok(Date.now() - started < REQUEST_TIMEOUT_MS * 10, "the deadline ends the stream");
  assertPubkyError(t, error);
  t.deepEqual(error.data, { reason: "Timeout" }, "the stream ends with a Timeout");
  t.end();
});

test("Client.fetch does not apply requestTimeout", async (t) => {
  t.timeoutAfter(REQUEST_TIMEOUT_MS * 20);
  mockFetch(t, (request, signal) => {
    if (new URL(request.url).pathname !== "/slow") return undefined;
    return new Promise<Response>((resolve, reject) => {
      onAbort(signal, reject);
      setTimeout(() => resolve(new Response("late")), REQUEST_TIMEOUT_MS * 2);
    });
  });
  const response = await clientWithRequestTimeout().fetch("http://localhost:6286/slow");
  t.equal(await response.text(), "late", "a response slower than requestTimeout arrives");
  t.end();
});

test("Client.fetch reports a caller's AbortSignal.timeout as a Timeout", async (t) => {
  t.timeoutAfter(REQUEST_TIMEOUT_MS * 20);
  mockUnansweredFetch(t, (request) => new URL(request.url).pathname === "/unanswered");
  await assertTimeout(
    t,
    new Client().fetch("http://localhost:6286/unanswered", {
      signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
    }),
    REQUEST_TIMEOUT_MS,
  );
  t.end();
});

test("auth flow completes when requestTimeout is shorter than the relay long-poll", async (t) => {
  const signer = Pubky.testnet().signer(Keypair.random());
  await signer.signup(HOMESERVER, await createSignupToken());

  let polls = 0;
  mockFetch(t, (request) => {
    if (request.method === "GET" && request.url.startsWith(TESTNET_HTTP_RELAY)) polls += 1;
    return undefined;
  });
  const flow = sdkWithRequestTimeout().startCookieAuthFlow(
    "/pub/request-timeout.test/:rw",
    AuthFlowKind.signin(),
    TESTNET_HTTP_RELAY,
  );
  const approval = flow.awaitApproval();
  // A fourth poll means three polls timed out without the flow giving up, which it does
  // after three consecutive failures, so this fails if a poll timeout counts as one.
  const deadline = Date.now() + REQUEST_TIMEOUT_MS * 20;
  while (polls < 4 && Date.now() < deadline) await sleep(50);
  t.ok(polls >= 4, "the flow polls again after each poll timeout");
  await signer.approveAuthRequest(flow.authorizationUrl);

  const session = await approval;
  t.equal(session.info.publicKey.z32(), signer.publicKey.z32(), "session belongs to the signer");
  t.end();
});
