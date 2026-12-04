/**
 * Request a signup token from the homeserver admin endpoint.
 *
 * @param {string} [homeserverAddress="127.0.0.1:6288"]
 *   Host:port of the homeserver admin HTTP endpoint (testnet default).
 * @param {string} [adminPassword="admin"]
 *   Admin password sent as `X-Admin-Password`.
 * @returns {Promise<string>} The signup token.
 */
import type { PubkyError } from "../index.js";
import type { RequestListener } from "node:http";
import type { AddressInfo } from "node:net";
import type { Test } from "tape";

export type PubkyErrorInstance = Error & PubkyError;

export type Assert<T extends true> = T;
export type IsExact<A, B> =
  (<T>() => T extends A ? 1 : 2) extends <T>() => T extends B ? 1 : 2
    ? true
    : false;

export async function createSignupToken(
  homeserverAddress = "127.0.0.1:6288",
  adminPassword = "admin",
): Promise<string> {
  const url = `http://${homeserverAddress}/generate_signup_token`;

  const res = await fetch(url, {
    method: "GET",
    headers: { "X-Admin-Password": adminPassword },
  });

  const body = await res.text().catch(() => "");
  if (!res.ok) {
    throw new Error(
      `Failed to get signup token: ${res.status} ${res.statusText}${
        body ? ` - ${body}` : ""
      }`,
    );
  }

  return body;
}

// Quick probe to avoid failing when offline in CI/dev
export async function hasNetwork() {
  try {
    // Use native fetch directly for the probe
    const res = await fetch("https://example.com/", { method: "HEAD" });
    return res.ok;
  } catch (_) {
    return false;
  }
}

export function assertPubkyError(
  t: Test,
  error: unknown,
  message = "expected a PubkyError instance",
): asserts error is PubkyErrorInstance {
  if (
    typeof error === "object" &&
    error !== null &&
    error instanceof Error &&
    "name" in error &&
    typeof (error as { name: unknown }).name === "string" &&
    "message" in error &&
    typeof (error as { message: unknown }).message === "string"
  ) {
    return;
  }

  t.fail(message);
  throw error;
}

export function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export const IS_BROWSER = typeof window !== "undefined";

/**
 * Serve `handler` on a random local port until the test ends, and return its base URL.
 * Node only: skip tests that use it when `IS_BROWSER`.
 */
export async function serve(t: Test, handler: RequestListener): Promise<string> {
  const server = process.getBuiltinModule("node:http").createServer(handler);
  await new Promise<void>((resolve) => server.listen(0, resolve));
  t.teardown(() => {
    server.closeAllConnections();
    server.close();
  });
  return `http://localhost:${(server.address() as AddressInfo).port}`;
}

/**
 * Answer requests with `handler` until the test ends, even when it ends by timing out.
 * Requests the handler returns `undefined` for go to the real `fetch`, which the handler
 * also gets so it can send a request elsewhere.
 *
 * Like Node's `fetch`, the handler only gets the signal the call holds strongly: the
 * init's own signal for `fetch(request, { signal })`, but the `Request`'s derived signal
 * for `fetch(request)`. Node holds that one weakly once the response arrives; this mock
 * holds it weakly throughout, so `putBlob` must not set its deadline on a `Request`.
 */
export function mockFetch(
  t: Test,
  handler: (
    request: Request,
    signal: AbortSignal,
    realFetch: typeof fetch,
  ) => Promise<Response | undefined> | Response | undefined,
) {
  const originalFetch = globalThis.fetch;
  globalThis.fetch = (input, init) => {
    const request = input instanceof Request ? input : new Request(input, init);
    const signal = init?.signal ?? request.signal;
    return Promise.resolve(handler(request, signal, originalFetch)).then(
      (response) => response ?? originalFetch(input, init),
    );
  };
  t.teardown(() => { globalThis.fetch = originalFetch; });
}

export function mockStreamingResponse(
  chunks: Uint8Array[],
  options: {
    matches: (request: Request) => boolean;
    response?: ResponseInit;
    onRequest?: (request: Request) => void;
  },
) {
  const originalFetch = globalThis.fetch;
  const state = {
    pulls: 0,
    cancelled: false,
    restore() { globalThis.fetch = originalFetch; },
  };
  globalThis.fetch = async (input, init) => {
    const request = input instanceof Request ? input : new Request(input, init);
    if (!options.matches(request)) return originalFetch(input, init);
    options.onRequest?.(request);
    const body = new ReadableStream<Uint8Array>({
      pull(controller) {
        const chunk = chunks[state.pulls++];
        if (chunk !== undefined) controller.enqueue(chunk);
        // Withhold EOF to catch readers that wait for the response to close.
      },
      cancel() { state.cancelled = true; },
    }, { highWaterMark: 0 });
    const response = new Response(body, options.response);
    Object.defineProperty(response, "url", { value: request.url });
    return response;
  };
  return state;
}

export function getStatusCode(error: PubkyError): number | undefined {
  if (
    typeof error.data === "object" &&
    error.data !== null &&
    "statusCode" in error.data
  ) {
    const status = (error.data as { statusCode?: unknown }).statusCode;
    if (typeof status === "number") {
      return status;
    }
  }

  return undefined;
}
