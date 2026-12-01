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

  const homeserver = await sdk.getHomeserverOf(recipient.info.publicKey);
  t.ok(homeserver, "the recipient's homeserver resolves");
  const inboxSender = await InboxSender.signIn(sender, homeserver!);
  const restored = InboxSender.restore(sdk.client, inboxSender.homeserver, inboxSender.token);

  const accepted = await restored.send({
    recipient: recipient.info.publicKey.z32(),
    slot: "chat",
    payload: "ciphertext",
  });
  t.ok(accepted.expiresAt, "the homeserver reports the expiry");

  const pings: ReceivedPing[] = await recipient.inbox.fetch({ waitSeconds: 5 });
  t.equal(pings.length, 1);
  t.equal(pings[0].sender, sender.info.publicKey.z32());
  t.equal(pings[0].payload, "ciphertext");

  await recipient.inbox.acknowledge(pings);
  t.deepEqual(await recipient.inbox.fetch(), [], "acknowledged pings are gone");

  await inboxSender.signOut();
  try {
    await restored.send({ recipient: recipient.info.publicKey.z32(), slot: "chat", payload: "x" });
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
    await sender.send({ recipient: Keypair.random().publicKey.z32(), slot: "chat", payload: "x" });
    t.fail("sending to a stranger must fail");
  } catch (error) {
    assertPubkyError(t, error);
    t.equal(getStatusCode(error), 404);
  }
  t.end();
});
