import test from "tape";
import {
  Client,
  Inbox,
  Keypair,
  PublicKey,
  Pubky,
  type ReceivedPing,
  type RequestErrorData,
} from "../index.js";
import { assertPubkyError, getStatusCode } from "./utils.js";

const HOMESERVER = PublicKey.from("8pinxxgqs41n4aididenw5apqp1urfmzdztr8jt4abrkdn435ewo");

const CHAT = "/pub/inbox.test/chat/";
const NEWS = "/pub/inbox.test/news/";

/** Signs up a new user and creates their chat and news inboxes. */
async function signUp(sdk: Pubky) {
  const signer = sdk.signer(Keypair.random());
  await signer.signup(HOMESERVER);
  const session = await signer.signin("inbox.test");
  await session.inbox.create(CHAT);
  await session.inbox.create(NEWS);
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
  // The recipient can also have the `pubky` prefix that `toString()` adds.
  await sender.inbox.send({ recipient: recipient.info.publicKey.toString(), inbox: NEWS });

  const chat: ReceivedPing[] = await recipient.inbox.fetch(CHAT, { waitSeconds: 5 });
  t.deepEqual(chat.map(ping => ping.inbox), [CHAT], "a fetch reads one inbox");
  t.equal(chat[0].sender, sender.info.publicKey.z32());
  t.equal(chat[0].payload, "ciphertext");
  const news: ReceivedPing[] = await recipient.inbox.fetch(NEWS);
  t.deepEqual(news.map(ping => ping.inbox), [NEWS]);
  t.equal(news[0].payload, null, "a ping can have no payload");

  const afterFirst = await recipient.inbox.fetch(CHAT, { after: chat[0].cursor });
  t.deepEqual(afterFirst, [], "a cursor reads past unacknowledged pings");

  // A received ping is acknowledged as it is, or by three of its fields.
  const { sender: newsSender, inbox: newsInbox, revision } = news[0];
  await recipient.inbox.acknowledge([
    ...chat,
    { sender: newsSender, inbox: newsInbox, revision },
  ]);
  t.deepEqual(await recipient.inbox.fetch(CHAT), [], "acknowledged pings are gone");
  t.deepEqual(await recipient.inbox.fetch(NEWS), [], "in both inboxes");
  t.end();
});

test("inbox: a deleted inbox loses its pings and rejects new ones", async t => {
  const sdk = Pubky.testnet();
  const sender = await signUp(sdk);
  const recipient = await signUp(sdk);
  const ping = { recipient: recipient.info.publicKey.z32(), inbox: CHAT };
  await sender.inbox.send(ping);

  await recipient.inbox.delete(CHAT);

  t.deepEqual(await recipient.inbox.fetch(CHAT), [], "deleting the inbox deletes its pings");
  try {
    await sender.inbox.send(ping);
    t.fail("sending to a deleted inbox must fail");
  } catch (error) {
    assertPubkyError(t, error);
    t.equal(getStatusCode(error), 404);
    t.equal((error.data as RequestErrorData).code, "inbox_not_found", "the error has its code");
  }
  t.end();
});

test("inbox: a recipient is one key, not a URL or a host name", async t => {
  const sdk = Pubky.testnet();
  const sender = await signUp(sdk);
  const shown = Keypair.random().publicKey.z32();
  const other = Keypair.random().publicKey.z32();

  // A lenient parser would read the last label and ping the other key.
  for (const recipient of [`${shown}.${other}`, `https://${shown}.${other}/x`, shown.toUpperCase()]) {
    try {
      await sender.inbox.send({ recipient, inbox: CHAT });
      t.fail(`sending to ${recipient} must fail`);
    } catch (error) {
      assertPubkyError(t, error);
      t.equal(error.name, "InvalidInput", recipient);
    }
  }
  t.end();
});

test("inbox: a waiting fetch outlasts a shorter request timeout of its client", async t => {
  const waitSeconds = 3;
  // Signed up with the default client, so that only the fetch has to fit
  // the short timeout.
  const signedUp = await signUp(Pubky.testnet());
  const client = new Client({
    requestTimeout: (waitSeconds - 1) * 1000,
    pkarr: { relays: ["http://localhost:15411/"] },
  });
  const recipient = await Pubky.withClient(client).restoreSession(
    await signedUp.grant!.exportLocalSecret(),
  );

  const started = Date.now();
  const pings = await recipient.inbox.fetch(CHAT, { waitSeconds });

  t.deepEqual(pings, [], "the fetch found nothing");
  t.ok(Date.now() - started >= waitSeconds * 1000, "and waited its 3 s");
  t.end();
});

test("inbox: the SDK names the longest wait of a fetch", t => {
  t.equal(Inbox.maxWaitSeconds(), 25);
  t.end();
});

test("inbox: waiting fetches run at the same time", async t => {
  const sdk = Pubky.testnet();
  const recipient = await signUp(sdk);
  const waitSeconds = 2;

  // The requests are identical. A browser that looked them up in its HTTP
  // cache would run them one after the other.
  const started = Date.now();
  await Promise.all([1, 2, 3].map(() => recipient.inbox.fetch(CHAT, { waitSeconds })));
  const elapsedSeconds = (Date.now() - started) / 1000;

  t.ok(elapsedSeconds < 2 * waitSeconds, `three waits of ${waitSeconds} s took ${elapsedSeconds} s`);
  t.end();
});
