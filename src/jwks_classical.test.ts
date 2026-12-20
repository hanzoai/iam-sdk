import { test, before, after, beforeEach, afterEach, mock } from "node:test";
import assert from "node:assert/strict";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";

import { exportJWK, generateKeyPair, SignJWT, type JWK } from "jose";

import { validateToken, clearJwksCache } from "./auth.js";

// The classical (S1b) path: a JWKS that lists a kid twice is read through a deduped
// local set. That set is held for one TTL, so a key the publisher replaced stops
// verifying; it is not held for the life of the process.

const CLIENT_ID = "my-app";
const MINUTE = 60 * 1000;

let server: Server;
let origin: string;
let published: JWK[] = [];

before(async () => {
  server = createServer((req, res) => {
    if (req.url === "/jwks") {
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ keys: published }));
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
  mock.timers.enable({ apis: ["Date"], now: 1_800_000_000_000 });
});

afterEach(() => {
  mock.timers.reset();
});

async function rsaKey() {
  const kp = await generateKeyPair("RS256");
  return { privateKey: kp.privateKey, jwk: { ...(await exportJWK(kp.publicKey)), kid: "rsa-1", alg: "RS256", use: "sig" } };
}

async function mint(privateKey: Awaited<ReturnType<typeof rsaKey>>["privateKey"]): Promise<string> {
  const now = Math.floor(Date.now() / 1000);
  return new SignJWT({ orgs: [{ org: "acme" }] })
    .setProtectedHeader({ alg: "RS256", kid: "rsa-1" })
    .setIssuer(origin)
    .setSubject("u-1")
    .setAudience(CLIENT_ID)
    .setIssuedAt(now)
    .setExpirationTime(now + 10 * 3600)
    .sign(privateKey);
}

const check = (token: string) => validateToken(token, { serverUrl: origin, clientId: CLIENT_ID, issuer: origin, jwksUri: `${origin}/jwks` });

test("a replaced key stops verifying through the deduped set once the TTL passes", async () => {
  const [old, next] = [await rsaKey(), await rsaKey()];
  published = [old.jwk, old.jwk];
  const oldToken = await mint(old.privateKey);
  assert.equal((await check(oldToken)).ok, true);

  published = [next.jwk, next.jwk];
  mock.timers.tick(11 * MINUTE);
  assert.deepEqual(await check(oldToken), { ok: false, reason: "iam_signature_invalid" });
  assert.equal((await check(await mint(next.privateKey))).ok, true);
});
