import test from "tape";
import { InboxSender, Keypair, PublicKey, Pubky, type ReceivedPing } from "../index.js";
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

test("inbox: a restored sender session sends until it's signed out", async t => {
  const sdk = Pubky.testnet();
  const recipient = await signUp(sdk);
  const sender = await InboxSender.signIn(await signUp(sdk), HOMESERVER);
  const restored = InboxSender.restore(sdk.client, sender.homeserver, sender.token);
  const ping = { recipient: recipient.info.publicKey.z32(), inbox: CHAT };

  await restored.send(ping);
  await sender.signOut();
  try {
    await restored.send(ping);
    t.fail("a signed-out sender session can't send");
  } catch (error) {
    assertPubkyError(t, error);
    t.equal(getStatusCode(error), 401);
  }
  t.end();
});

test("inbox: a recipient without an account on the homeserver has no inbox", async t => {
  const sdk = Pubky.testnet();
  const sender = await InboxSender.signIn(await signUp(sdk), HOMESERVER);

  try {
    await sender.send({ recipient: Keypair.random().publicKey.z32(), inbox: CHAT });
    t.fail("sending to a stranger must fail");
  } catch (error) {
    assertPubkyError(t, error);
    t.equal(getStatusCode(error), 404);
  }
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
