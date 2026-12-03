import test from "tape";
import { Keypair, PublicKey, Pubky, type ReceivedPing } from "../index.js";
import { assertPubkyError, createSignupToken, getStatusCode } from "./utils.js";

const HOMESERVER = PublicKey.from("8pinxxgqs41n4aididenw5apqp1urfmzdztr8jt4abrkdn435ewo");

const CHAT = "/pub/inbox.test/chat/";
const NEWS = "/pub/inbox.test/news/";

/** Signs up a new user and opens their chat and news inboxes. */
async function signUp(sdk: Pubky) {
  const signer = sdk.signer(Keypair.random());
  await signer.signup(HOMESERVER, await createSignupToken());
  const session = await signer.signin("inbox.test");
  await session.inbox.open(CHAT);
  await session.inbox.open(NEWS);
  return session;
}

test("inbox: a sender pings a recipient who fetches and acknowledges it", async t => {
  const sdk = Pubky.testnet();
  const sender = await signUp(sdk);
  const recipient = await signUp(sdk);

  const accepted = await sender.inbox.send({
    recipient: recipient.info.publicKey.z32(),
    inbox: CHAT,
    payload: "ciphertext",
  });
  t.ok(accepted.expiresAt, "the homeserver reports the expiry");
  await sender.inbox.send({ recipient: recipient.info.publicKey.z32(), inbox: NEWS });

  const pings: ReceivedPing[] = await recipient.inbox.fetch({ waitSeconds: 5 });
  t.deepEqual(pings.map(ping => ping.inbox), [CHAT, NEWS]);
  t.equal(pings[0].sender, sender.info.publicKey.z32());
  t.equal(pings[0].payload, "ciphertext");
  t.equal(pings[1].payload, null, "a ping can have no payload");

  const afterFirst = await recipient.inbox.fetch({ after: pings[0].cursor });
  t.deepEqual(afterFirst.map(ping => ping.inbox), [NEWS], "a cursor reads past unacknowledged pings");
  const news = await recipient.inbox.fetch({ inbox: NEWS });
  t.deepEqual(news.map(ping => ping.inbox), [NEWS], "a fetch can be limited to one inbox");

  await recipient.inbox.acknowledge(pings);
  t.deepEqual(await recipient.inbox.fetch(), [], "acknowledged pings are gone");
  t.end();
});

test("inbox: a closed inbox loses its pings and rejects new ones", async t => {
  const sdk = Pubky.testnet();
  const sender = await signUp(sdk);
  const recipient = await signUp(sdk);
  const ping = { recipient: recipient.info.publicKey.z32(), inbox: CHAT };
  await sender.inbox.send(ping);

  await recipient.inbox.close(CHAT);

  t.deepEqual(await recipient.inbox.fetch(), [], "closing deletes the pings");
  try {
    await sender.inbox.send(ping);
    t.fail("sending to a closed inbox must fail");
  } catch (error) {
    assertPubkyError(t, error);
    t.equal(getStatusCode(error), 404);
  }
  t.end();
});

test("inbox: waiting fetches run at the same time", async t => {
  const sdk = Pubky.testnet();
  const recipient = await signUp(sdk);
  const waitSeconds = 2;

  // The requests are identical. A browser that looked them up in its HTTP
  // cache would run them one after the other.
  const started = Date.now();
  await Promise.all([1, 2, 3].map(() => recipient.inbox.fetch({ waitSeconds })));
  const elapsedSeconds = (Date.now() - started) / 1000;

  t.ok(elapsedSeconds < 2 * waitSeconds, `three waits of ${waitSeconds} s took ${elapsedSeconds} s`);
  t.end();
});
