// AoN Sign-In 2.2.0: a try is counted before the slow check (S-RATE-5), so requests that arrive together get 10
// guesses, not one each. A try that says nothing about the password or code is given back.
import test from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { loadConfig } from "../src/config.js";
import { Store } from "../src/store.js";
import { Upstream } from "../src/upstream.js";
import { Engine } from "../src/engine.js";
import { createServer } from "../src/server.js";
import { startFakeSab } from "./fakeSab.js";

const BURST = 30;
const burst = (send) => Promise.all(Array.from({ length: BURST }, (_, i) => send(i)));
const random = () => randomBytes(12).toString("base64url"); // long enough for the password rule (S-PASS-4)

// At most 10 answers `wrong`, at least one, and every other answer "too many tries".
function assertLimited(results, wrong) {
  const n = (status) => results.filter((r) => r.status === status).length;
  assert.ok(n(wrong) > 0 && n(wrong) <= 10, `${n(wrong)} of ${results.length} tries were checked, at most 10 may be`);
  assert.equal(n(429), results.length - n(wrong), results.map((r) => r.status).join(","));
}

test("tries that arrive together (S-RATE-5)", async (t) => {
  const fake = await startFakeSab();
  const lines = [];
  const dir = mkdtempSync(join(tmpdir(), "thr-burst-"));
  const cfg = loadConfig({ UPSTREAM_URL: fake.url, UPSTREAM_API_KEY: fake.apiKey, API_KEY: "front", CONFIG_DIR: dir, TICK_SECONDS: "3600", TRUSTED_PROXIES: "127.0.0.1" });
  const store = new Store(dir);
  const upstream = new Upstream({ url: cfg.upstreamUrl, apiKey: cfg.upstreamKey, timeoutMs: 2000 });
  const engine = new Engine({ cfg, store, upstream });
  const server = createServer({ cfg, store, engine, upstream, version: "test", log: (...a) => lines.push(a.join(" ")) });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  await server.auth.ready;
  t.after(async () => {
    engine.stop();
    await new Promise((r) => { server.closeAllConnections(); server.close(r); });
    store.close();
    await fake.close();
  });
  const base = `http://127.0.0.1:${server.address().port}`;
  let cookie = "";
  // Each check has its own client address behind the trusted proxy, so the address cap (S-RATE-4) never decides.
  const from = (client) => async (path, body) => {
    const r = await fetch(`${base}/_/auth/${path}`, {
      method: "POST",
      headers: { "content-type": "application/json", origin: base, "x-forwarded-for": client, ...(cookie ? { cookie } : {}) },
      body: JSON.stringify(body),
    });
    return { status: r.status, text: await r.text(), setCookie: r.headers.get("set-cookie") };
  };
  const newestCode = () => lines.map((l) => /setup code ([0-9A-Z]{4}(?:-[0-9A-Z]{4}){3})/.exec(l)?.[1]).filter(Boolean).at(-1);
  const first = random();

  await t.test("first sign-in: at most 10 of 30 wrong codes are checked; refused new passwords are not counted", async () => {
    const wrong = from("192.168.50.1");
    assertLimited(await burst(() => wrong("setup", { code: "AAAA-AAAA-AAAA-AAAA", password: first, repeat: first })), 400);
    const ok = from("192.168.50.2");
    for (let i = 0; i < 12; i++) {
      const r = await ok("setup", { code: newestCode(), password: "short", repeat: "short" });
      assert.equal(r.status, 400, `try ${i + 1}: ${r.text}`);
    }
    const claimed = await ok("setup", { code: newestCode(), password: first, repeat: first });
    assert.equal(claimed.status, 200, claimed.text);
    cookie = claimed.setCookie.split(";")[0];
  });

  await t.test("sign-in: at most 10 of 30 wrong passwords are checked", async () => {
    const req = from("203.0.113.1");
    assertLimited(await burst(() => req("signin", { username: "aon0829", password: random() })), 401);
    assert.equal((await req("signin", { username: "aon0829", password: first })).status, 429);
  });

  await t.test("password change: a refused new password is not counted; at most 10 of 30 wrong ones are checked", async () => {
    const right = from("203.0.113.2");
    for (let i = 0; i < 12; i++) {
      const r = await right("password", { current: first, password: "short", repeat: "short" });
      assert.equal(r.status, 400, `try ${i + 1}: ${r.text}`);
      assert.match(r.text, /New password/);
    }
    const next = random();
    const changed = await right("password", { current: first, password: next, repeat: next });
    assert.equal(changed.status, 200, changed.text);
    const wrong = from("203.0.113.3");
    assertLimited(await burst(() => wrong("password", { current: random(), password: next, repeat: next })), 400);
  });
});
