import test from "tape";

import {
  Keypair,
  Pubky,
  PublicKey,
  type Address,
  type BatchReadItem,
  type BatchReadOptions,
  type Path,
} from "../index.js";
import { Assert, IsExact, assertPubkyError, getStatusCode } from "./utils.js";

const HOMESERVER_PUBLICKEY = PublicKey.from(
  "8pinxxgqs41n4aididenw5apqp1urfmzdztr8jt4abrkdn435ewo",
);

type PublicStorageType = ReturnType<typeof Pubky.testnet>["publicStorage"];

type _GetManyFromParams = Assert<
  IsExact<
    Parameters<PublicStorageType["getManyFrom"]>,
    [PublicKey, Address[], (BatchReadOptions | null)?]
  >
>;
type _GetManyFromReturn = Assert<
  IsExact<ReturnType<PublicStorageType["getManyFrom"]>, Promise<BatchReadItem[]>>
>;
type _BatchReadSupport = Assert<
  IsExact<
    ReturnType<PublicStorageType["batchReadSupport"]>,
    Promise<"supported" | "unsupported" | "unknown">
  >
>;

const toAddress = (user: string, path: Path): Address =>
  `pubky://${user}${path}` as Address;

async function signedUpUser(sdk: ReturnType<typeof Pubky.testnet>) {
  const signer = sdk.signer(Keypair.random());
  await signer.signup(HOMESERVER_PUBLICKEY);
  return signer.signin("batch-read.test");
}

test("getManyFrom: one item per address, in the order asked", async (t) => {
  const sdk = Pubky.testnet();
  const session = await signedUpUser(sdk);
  const user = session.info.publicKey.z32();
  await session.storage.putText("/pub/example.com/a.txt", "alice");
  await session.storage.putBytes("/pub/example.com/large.bin", new Uint8Array(5000));
  await session.storage.putText("/priv/example.com/secret.txt", "secret");
  const small = toAddress(user, "/pub/example.com/a.txt");

  const items = await sdk.publicStorage.getManyFrom(
    HOMESERVER_PUBLICKEY,
    [
      toAddress(user, "/pub/example.com/missing.txt"),
      small,
      toAddress(user, "/pub/example.com/large.bin"),
      toAddress(user, "/priv/example.com/secret.txt" as Path),
      small,
    ],
    { priority: "low", signal: new AbortController().signal },
  );

  t.deepEqual(
    items.map((item) => item.status),
    ["not_found", "ok", "too_large", "forbidden", "ok"],
    "statuses follow the addresses",
  );
  const [, found, tooLarge] = items;
  if (found.status === "ok" && tooLarge.status === "too_large") {
    t.ok(found.content instanceof Uint8Array, "content is bytes");
    t.equal(new TextDecoder().decode(found.content), "alice", "content");
    t.ok(found.contentType.startsWith("text/plain"), "content type");
    t.equal(atob(found.contentHash).length, 32, "content hash is a base64 digest");
    t.equal(tooLarge.size, 5000, "size of the file that was not returned");
    t.equal(typeof tooLarge.contentHash, "string", "hash of the large file");
  }

  t.deepEqual(
    await sdk.publicStorage.getManyFrom(HOMESERVER_PUBLICKEY, []),
    [],
    "no addresses, no items",
  );
  t.end();
});

test("getManyFrom: an aborted signal rejects the call", async (t) => {
  const sdk = Pubky.testnet();
  const user = Keypair.random().publicKey.z32();
  const controller = new AbortController();
  controller.abort();

  try {
    await sdk.publicStorage.getManyFrom(
      HOMESERVER_PUBLICKEY,
      [toAddress(user, "/pub/example.com/a.txt")],
      { signal: controller.signal },
    );
    t.fail("an aborted read should reject");
  } catch (error) {
    assertPubkyError(t, error);
    t.equal(error.name, "RequestError", "aborting is a request error");
  }
  t.end();
});

test("getManyFrom: what cannot be sent is refused", async (t) => {
  const sdk = Pubky.testnet();
  const user = Keypair.random().publicKey.z32();
  const file = toAddress(user, "/pub/example.com/a.txt");

  for (const [name, expected, call] of [
    [
      "a directory",
      "RequestError",
      () =>
        sdk.publicStorage.getManyFrom(HOMESERVER_PUBLICKEY, [
          toAddress(user, "/pub/example.com/"),
        ]),
    ],
    [
      "a signal that is not an AbortSignal",
      "InvalidInput",
      () =>
        sdk.publicStorage.getManyFrom(HOMESERVER_PUBLICKEY, [file], {
          signal: "now" as unknown as AbortSignal,
        }),
    ],
    [
      "an unknown priority",
      "InvalidInput",
      () =>
        sdk.publicStorage.getManyFrom(HOMESERVER_PUBLICKEY, [file], {
          priority: "urgent" as unknown as "high",
        }),
    ],
  ] as const) {
    try {
      await call();
      t.fail(`${name} should be refused`);
    } catch (error) {
      assertPubkyError(t, error);
      t.equal(error.name, expected, `${name} is refused`);
      t.equal(getStatusCode(error), undefined, `${name} is not sent`);
    }
  }
  t.end();
});

test("getManyFrom: a request the homeserver refuses rejects with its status", async (t) => {
  const sdk = Pubky.testnet();
  const user = Keypair.random().publicKey.z32();

  try {
    // A path the SDK accepts and the homeserver does not.
    await sdk.publicStorage.getManyFrom(HOMESERVER_PUBLICKEY, [
      toAddress(user, "/pub/example.com/back\\slash.txt"),
    ]);
    t.fail("a refused request should reject");
  } catch (error) {
    assertPubkyError(t, error);
    t.equal(error.name, "RequestError", "a refusal is a request error");
    t.equal(getStatusCode(error), 400, "with the homeserver's status");
  }
  t.end();
});

test("batchReadSupport: the testnet homeserver serves batch reads", async (t) => {
  const sdk = Pubky.testnet();

  t.equal(
    await sdk.publicStorage.batchReadSupport(HOMESERVER_PUBLICKEY),
    "supported",
  );
  t.end();
});
