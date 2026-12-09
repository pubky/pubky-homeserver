// Real browser contexts share IndexedDB but have separate JS memory.
const { app, BrowserWindow } = require("electron");
const { createServer } = require("node:http");
const { readFileSync } = require("node:fs");
const { join } = require("node:path");
const assert = require("node:assert/strict");
const { once } = require("node:events");

const bundle = readFileSync(join(__dirname, "../dist/session-tabs.bundle.js"));
const windows = [];
const server = createServer((req, res) => {
  res.setHeader("Content-Type", req.url === "/bundle.js" ? "text/javascript" : "text/html");
  res.end(req.url === "/bundle.js" ? bundle : '<!doctype html><script src="/bundle.js"></script>');
});
let base;
function call(window, method, ...args) {
  return window.webContents.executeJavaScript(`(async () => {
    try { return { ok: true, value: await tabs.${method}(...${JSON.stringify(args)}) }; }
    catch (error) { return { ok: false, error: {
      name: error.name,
      message: error.message || String(error),
      statusCode: error.data?.statusCode,
    } }; }
  })()`, true).then(result => {
    if (!result.ok) {
      const error = new Error(`${method}: ${result.error.message}`);
      error.name = result.error.name;
      error.statusCode = result.error.statusCode;
      throw error;
    }
    return result.value;
  });
}
async function windowAtOrigin() {
  const window = new BrowserWindow({ show: false, webPreferences: {
    nodeIntegration: false, contextIsolation: true, partition: "pubky-session-tabs-test",
  }});
  windows.push(window);
  window.webContents.on("console-message", event => {
    if (event.level === "error") console.error(String(event.message).slice(0, 1200));
  });
  await window.loadURL(base);
  return window;
}
async function reload(window) {
  const loaded = once(window.webContents, "did-finish-load");
  window.reload();
  await loaded;
}
async function until(check) {
  for (let i = 0; i < 100; i++) {
    if (await check()) return;
    await new Promise(resolve => setTimeout(resolve, 20));
  }
  throw new Error("Browser condition did not settle");
}
async function scenario(delegated) {
  let a = await windowAtOrigin();
  const { id, grant } = await call(a, "create", delegated);
  const b = await windowAtOrigin();
  assert.equal(await call(b, "restore", id), grant);
  assert.equal(await call(b, "exchangeCount"), 0, "restore reuses a valid bearer");
  assert.equal(await call(b, "restoreWithoutFeatures"), grant);
  assert.equal(await call(b, "exchangeCount"), 0, "restore works without slot or proof-logout support");
  assert.equal((await call(a, "shared")).bearer, (await call(b, "shared")).bearer);
  await Promise.all([call(a, "write"), call(b, "write")]);
  assert.equal(await call(a, "restoreTogether", id), grant);

  // Revalidation distinguishes rejected credentials from transient refresh failures.
  for (const status of [0, 429, 500, 401, 404]) {
    await call(a, "expire");
    await call(a, "failExchange", status);
    await assert.rejects(call(a, "restore", id), error => {
      if (status === 401 || status === 404) {
        assert.equal(error.name, "ClientStateError");
        assert.equal(error.statusCode, undefined);
        assert.match(error.message, /Browser session is no longer valid/);
      } else {
        assert.equal(error.name, "CredentialRefreshError");
        assert.equal(error.statusCode, status || undefined);
        assert.match(error.message, /Grant credential refresh request failed/);
      }
      assert.doesNotMatch(error.message, /Simulated exchange failure/);
      assert.doesNotMatch(error.message, /auth\/grant\/session/);
      return true;
    });
    assert.equal(await call(a, "restore", id), grant);
  }

  // Reopening tabs and reloading never exchange a still-valid shared bearer.
  for (let i = 0; i < 3; i++) {
    const tab = await windowAtOrigin();
    assert.equal(await call(tab, "restore", id), grant);
    assert.equal(await call(tab, "exchangeCount"), 0);
    await call(tab, "write");
    tab.destroy();
  }
  await reload(a);
  assert.equal(await call(a, "restore", id), grant);
  assert.equal(await call(a, "exchangeCount"), 0);

  // A text or Blob write in flight holds no lock: another tab restores and
  // refreshes meanwhile. The write then arrives with a replaced bearer and
  // recovers by adopting the other tab's bearer.
  for (const method of ["write", "writeBlob"]) {
    await call(a, "holdWrite");
    const write = call(a, method);
    await until(() => call(a, "held"));
    assert.deepEqual(await call(a, "sessionLocks"), { held: [], pending: [] });
    assert.equal(await call(b, "restore", id), grant);
    await call(b, "expire");
    const before = await Promise.all([call(a, "exchangeCount"), call(b, "exchangeCount")]);
    await call(b, method);
    assert.equal(await call(b, "exchangeCount"), before[1] + 1);
    await call(a, "release");
    await write;
    assert.equal(await call(a, "exchangeCount"), before[0]);
  }

  // Tabs competing to refresh send just one exchange.
  await call(a, "expire");
  const counts = await Promise.all([call(a, "exchangeCount"), call(b, "exchangeCount")]);
  await Promise.all([call(a, "write"), call(b, "write")]);
  assert.equal((await call(a, "exchangeCount")) + (await call(b, "exchangeCount")), counts[0] + counts[1] + 1);

  for (const failure of ["loseNext", "failNextPersist"]) {
    await call(a, "expire");
    await call(a, failure);
    await assert.rejects(call(a, "write"));
    assert.equal((await call(b, "shared")).pending, true);
    await call(b, "write");
    assert.equal((await call(b, "shared")).pending, false);
    assert.equal((await call(b, "shared")).grant, grant);
    await call(a, "write");
  }

  // An open session stream holds no lock, so a rejected bearer still recovers.
  await call(a, "openStream");
  assert.deepEqual(await call(a, "sessionLocks"), { held: [], pending: [] });
  for (const method of ["write", "writeBlob"]) {
    await call(a, "staleBearer");
    const before = await call(b, "exchangeCount");
    await call(b, method);
    assert.equal(await call(b, "exchangeCount"), before + 1);
    await call(a, method);
  }
  await call(a, "closeStream");

  // The server accepted a refresh, but its tab disappears before persisting it.
  await call(a, "expire");
  await call(a, "holdExchange");
  call(a, "write").catch(() => {});
  await until(() => call(a, "held"));
  a.destroy();
  await call(b, "write");
  assert.equal((await call(b, "shared")).pending, false);
  a = await windowAtOrigin();
  assert.equal(await call(a, "restore", id), grant);

  // Upgrade a record saved before shared bearers existed: concurrent restores
  // perform one exchange, then every handle adopts the persisted bearer.
  await call(a, "forgetSharedBearer");
  const upgradeCounts = await Promise.all([call(a, "exchangeCount"), call(b, "exchangeCount")]);
  await Promise.all([call(a, "restore", id), call(b, "restore", id)]);
  assert.equal((await call(a, "exchangeCount")) + (await call(b, "exchangeCount")), upgradeCounts[0] + upgradeCounts[1] + 1);
  await Promise.all([call(a, "write"), call(b, "write")]);

  // Other origins have their own storage and authenticate with a separate grant.
  if (!delegated) {
    const other = await windowAtOrigin();
    await other.loadURL(base.replace("127.0.0.1", "localhost"));
    assert.equal(await call(other, "hasRecord", id), false);
    const otherGrant = await call(other, "create");
    assert.notEqual(otherGrant.id, id);
    await Promise.all([call(other, "write"), call(a, "write")]);
    await call(other, "logout");
    other.destroy();
  }

  // A lost logout response blocks restoration, then retries revocation on reload.
  await call(a, "expire");
  await call(a, "loseLogout");
  await assert.rejects(call(a, "logout"));
  assert.equal((await call(b, "shared")).logout, true);
  await assert.rejects(call(b, "write"));
  await reload(a);
  await assert.rejects(call(a, "restore", id));
  assert.equal(await call(b, "shared"), undefined);
  await until(async () => (await call(b, "changes")).some(change => change.id === id && change.action === "removed"));
  await assert.rejects(call(b, "write"));

  // Forgetting persistence stops saved handles without revoking unrelated grants.
  const second = await call(a, "create", delegated);
  await call(b, "restore", second.id);
  await call(a, "remove");
  await assert.rejects(call(b, "write"));
  await assert.rejects(call(b, "restore", second.id));
  assert.equal(await call(b, "shared"), undefined);
  await call(b, "logout");
  const third = await call(a, "create", delegated);
  await call(b, "restore", third.id);
  await call(a, "forgetAll");
  await assert.rejects(call(b, "write"));
  await assert.rejects(call(b, "restore", third.id));
  await call(b, "logout");

  const revoked = await call(a, "create", delegated);
  await call(b, "restore", revoked.id);
  await call(a, "revoke");
  await assert.rejects(call(b, "restore", revoked.id), /Browser session is no longer valid/);
  await call(a, "expire");
  await assert.rejects(call(b, "restore", revoked.id), /Browser session is no longer valid/);
  await call(a, "logout");
  await call(b, "logout");
  await call(a, "logout");

  const concurrent = await call(a, "create", delegated);
  await call(b, "restore", concurrent.id);
  await Promise.all([call(a, "logout"), call(b, "logout")]);
  assert.equal(await call(b, "shared"), undefined);
  await Promise.all([call(a, "logout"), call(b, "logout")]);
  await assert.rejects(call(a, "write"));
  await assert.rejects(call(b, "write"));
  // Sign-out doesn't wait for a write in flight. The write then arrives revoked.
  const busy = await call(a, "create", delegated);
  await call(b, "restore", busy.id);
  await call(a, "holdWrite");
  const revokedWrite = assert.rejects(call(a, "write"));
  await until(() => call(a, "held"));
  await call(b, "logout");
  await call(a, "release");
  await revokedWrite;
  // Bearer-only logout must use the shared token after another tab rotates it.
  const legacy = await call(a, "create", delegated);
  await call(b, "restoreLegacy", legacy.id);
  await call(a, "expire");
  await call(a, "write");
  assert.ok((await call(a, "activeGrants")).includes(legacy.grant));
  await call(b, "logout");
  assert.equal((await call(a, "activeGrants")).includes(legacy.grant), false);
  a.destroy(); b.destroy();
  console.log(`PASS ${delegated ? "delegated" : "local secret"}: shared bearer, tab reopen/reload, concurrent writes/refresh, requests in flight, interrupted exchanges, logout, removal`);
}

const timeout = setTimeout(() => { console.error("Browser session tests timed out"); app.exit(1); }, 300000);
app.on("window-all-closed", () => {});
app.whenReady().then(async () => {
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  base = `http://127.0.0.1:${server.address().port}`;
  await scenario(false);
  await scenario(true);
}).then(() => {
  clearTimeout(timeout); server.close(); app.exit(0);
}).catch(error => {
  console.error(error); clearTimeout(timeout);
  for (const window of windows) if (!window.isDestroyed()) window.destroy();
  server.close(); app.exit(1);
});
