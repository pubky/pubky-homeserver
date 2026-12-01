import test from "tape";
import { InboxSender, Keypair, PublicKey, Pubky, type ReceivedPing } from "../index.js";
import { assertPubkyError, createSignupToken, getStatusCode } from "./utils.js";

const HOMESERVER = PublicKey.from("8pinxxgqs41n4aididenw5apqp1urfmzdztr8jt4abrkdn435ewo");

async function signUp(sdk: Pubky) {
  const signer = sdk.signer(Keypair.random());
  await signer.signup(HOMESERVER, await createSignupToken());
  return signer.signin("inbox.test");
}

test("inbox: a sender pings a recipient who fetches and acknowledges it", async t => {
  const sdk = Pubky.testnet();
  const sender = await signUp(sdk);
  const recipient = await signUp(sdk);

  const accepted = await sender.inbox.send({
    recipient: recipient.info.publicKey.z32(),
    path: "/pub/inbox.test/chat",
    payload: "ciphertext",
  });
  t.ok(accepted.expiresAt, "the homeserver reports the expiry");
  await sender.inbox.send({ recipient: recipient.info.publicKey.z32(), path: "/pub/inbox.test/news" });

  const pings: ReceivedPing[] = await recipient.inbox.fetch({ waitSeconds: 5 });
  t.deepEqual(pings.map(ping => ping.path), ["/pub/inbox.test/chat", "/pub/inbox.test/news"]);
  t.equal(pings[0].sender, sender.info.publicKey.z32());
  t.equal(pings[0].payload, "ciphertext");
  t.equal(pings[1].payload, null, "a ping can have no payload");

  await recipient.inbox.acknowledge(pings);
  t.deepEqual(await recipient.inbox.fetch(), [], "acknowledged pings are gone");
  t.end();
});

test("inbox: a restored sender session sends until it's signed out", async t => {
  const sdk = Pubky.testnet();
  const recipient = await signUp(sdk);
  const sender = await InboxSender.signIn(await signUp(sdk), HOMESERVER);
  const restored = InboxSender.restore(sdk.client, sender.homeserver, sender.token);
  const ping = { recipient: recipient.info.publicKey.z32(), path: "/pub/inbox.test/chat" };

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
    await sender.send({ recipient: Keypair.random().publicKey.z32(), path: "/pub/inbox.test/chat" });
    t.fail("sending to a stranger must fail");
  } catch (error) {
    assertPubkyError(t, error);
    t.equal(getStatusCode(error), 404);
  }
  t.end();
});
