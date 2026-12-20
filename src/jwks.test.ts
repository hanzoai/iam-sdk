import { test, before, after, beforeEach, afterEach, mock } from "node:test";
import assert from "node:assert/strict";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";

import { validateToken, clearJwksCache } from "./auth.js";
import { newKey, sign, type TestKey } from "./mldsa.testing.js";

// The JWKS cache: an unknown kid refetches at most once per 10 s with one fetch in
// flight, and a held set older than max(4 x TTL, 1 h) is not served. Date is faked, so
// no test sleeps.

const CLIENT_ID = "my-app";
const SECOND = 1000;
const MINUTE = 60 * SECOND;

let server: Server;
let origin: string;
let jwks: TestKey[] = [];
let down = false;
let hits = 0;

before(async () => {
  server = createServer((req, res) => {
    if (req.url === "/jwks") {
      hits++;
      if (down) {
        res.statusCode = 500;
        res.end("down");
        return;
      }
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ keys: jwks.map((k) => k.jwk) }));
      return;
    }
    res.statusCode = 404;
    res.end("not found");
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});

after(() => {
  server.close();
});

beforeEach(() => {
  clearJwksCache();
  hits = 0;
  down = false;
  jwks = [];
  mock.timers.enable({ apis: ["Date"], now: 1_800_000_000_000 });
});

afterEach(() => {
  mock.timers.reset();
});

/** A token that outlives every clock step below, so only the key decides. */
function mint(key: TestKey, kid = key.kid): string {
  const iat = Math.floor(Date.now() / 1000);
  return sign(
    key,
    { iss: origin, sub: "u-1", aud: CLIENT_ID, orgs: [{ org: "acme" }], iat, exp: iat + 10 * 3600 },
    { kid },
  );
}

const config = () => ({ serverUrl: origin, clientId: CLIENT_ID, issuer: origin, jwksUri: `${origin}/jwks` });
const check = (token: string) => validateToken(token, config());
const reason = async (token: string) => {
  const r = await check(token);
  return r.ok ? "ok" : r.reason;
};

test("a set older than max(4 x TTL, 1 h) is not served, even while the publisher is down", async () => {
  const key = newKey("a");
  jwks = [key];
  assert.equal(await reason(mint(key)), "ok");
  assert.equal(hits, 1);

  down = true;
  mock.timers.tick(59 * MINUTE);
  assert.equal(await reason(mint(key)), "ok", "a set under an hour old is served when the refresh fails");
  assert.equal(hits, 2);

  mock.timers.tick(2 * MINUTE);
  assert.equal(await reason(mint(key)), "iam_signature_invalid", "a set over an hour old is refused");
  assert.equal(hits, 3);

  down = false;
  mock.timers.tick(11 * SECOND);
  assert.equal(await reason(mint(key)), "ok", "the publisher is asked again once the floor passes");
});

test("a key the publisher removed stops verifying when the set expires", async () => {
  const key = newKey("old");
  jwks = [key];
  const token = mint(key);
  assert.equal(await reason(token), "ok");

  jwks = [newKey("new")];
  mock.timers.tick(11 * MINUTE);
  assert.equal(await reason(token), "iam_signature_invalid");
});

test("unknown kids refetch at most once per 10 s", async () => {
  const key = newKey("a");
  const stranger = newKey("stranger");
  jwks = [key];
  assert.equal(await reason(mint(key)), "ok");
  assert.equal(hits, 1);

  for (let i = 0; i < 25; i++) {
    assert.equal(await reason(mint(stranger, `ghost-${i}`)), "iam_signature_invalid");
  }
  assert.equal(hits, 1, "the floor holds inside the first 10 s");

  mock.timers.tick(11 * SECOND);
  for (let i = 0; i < 25; i++) {
    assert.equal(await reason(mint(stranger, `ghost-${i}`)), "iam_signature_invalid");
  }
  assert.equal(hits, 2, "one refetch for 25 unknown kids");
});

test("concurrent unknown kids share one fetch", async () => {
  const key = newKey("a");
  const stranger = newKey("stranger");
  jwks = [key];
  assert.equal(await reason(mint(key)), "ok");
  mock.timers.tick(11 * SECOND);
  hits = 0;

  const out = await Promise.all(Array.from({ length: 20 }, (_, i) => reason(mint(stranger, `ghost-${i}`))));
  assert.deepEqual(new Set(out), new Set(["iam_signature_invalid"]));
  assert.equal(hits, 1);
});

test("with no set held, concurrent callers wait for the one fetch in flight", async () => {
  const key = newKey("a");
  jwks = [key];
  const out = await Promise.all(Array.from({ length: 10 }, () => reason(mint(key))));
  assert.deepEqual(new Set(out), new Set(["ok"]));
  assert.equal(hits, 1);
});

test("a kid published after the last fetch is found once the floor passes", async () => {
  const a = newKey("a");
  const b = newKey("b");
  jwks = [a];
  assert.equal(await reason(mint(a)), "ok");

  jwks = [a, b];
  assert.equal(await reason(mint(b)), "iam_signature_invalid", "inside the floor the set is not refetched");
  assert.equal(hits, 1);

  mock.timers.tick(11 * SECOND);
  assert.equal(await reason(mint(b)), "ok");
  assert.equal(hits, 2);
  assert.equal(await reason(mint(a)), "ok", "the old key still verifies");
});

test("a failing publisher is asked once per floor, not once per request", async () => {
  const key = newKey("a");
  jwks = [key];
  down = true;
  for (let i = 0; i < 10; i++) assert.equal(await reason(mint(key)), "iam_signature_invalid");
  assert.equal(hits, 1);

  down = false;
  mock.timers.tick(11 * SECOND);
  assert.equal(await reason(mint(key)), "ok");
  assert.equal(hits, 2);
});
