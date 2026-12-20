import { test } from "node:test";
import assert from "node:assert/strict";

import { ALG, indexKeys, publicKey, verify, JwsError } from "./mldsa.js";
import { newKey, sign } from "./mldsa.testing.js";

const key = newKey("k1");
const other = newKey("k1");
const claims = { sub: "u", exp: Math.floor(Date.now() / 1000) + 600 };
const keys = (...pubs: Uint8Array[]) => async () => pubs;

async function refused(token: string, k = keys(key.publicKey)) {
  await assert.rejects(verify(token, k), JwsError);
}

test("a signed token verifies through a published AKP key", async () => {
  const published = indexKeys({ keys: [key.jwk] });
  const payload = await verify(sign(key, claims), async (kid) => published.get(kid) ?? []);
  assert.equal(payload.sub, "u");
});

test("the alg is the registered name", () => {
  assert.equal(ALG, "ML-DSA-65");
});

test("a signature under another key is refused", async () => {
  await refused(sign(other, claims));
});

test("a tampered payload, header or signature is refused", async () => {
  const [h, p, s] = sign(key, claims).split(".") as [string, string, string];
  const forged = Buffer.from(JSON.stringify({ ...claims, sub: "admin" })).toString("base64url");
  await refused(`${h}.${forged}.${s}`);
  await refused(`${h}.${p}.${s.slice(0, -4)}AAAA`);
  const head = Buffer.from(JSON.stringify({ alg: "ML-DSA-65", kid: "k1", typ: "at+jwt" })).toString("base64url");
  await refused(`${head}.${p}.${s}`);
});

test("a signature that is not exactly 3309 bytes is refused", async () => {
  const [h, p, s] = sign(key, claims).split(".") as [string, string, string];
  await refused(`${h}.${p}.${s.slice(0, -4)}`);
  await refused(`${h}.${p}.${s}AAAA`);
  await refused(`${h}.${p}.`);
});

test("a signature made under a non-empty context is refused", async () => {
  await refused(sign(key, claims, {}, new Uint8Array([1, 2, 3])));
});

test("only the exact alg is read: retired name, none, HS256, RS256 are refused", async () => {
  for (const alg of ["MLDSA65", "mldsa65", "ML-DSA-44", "ML-DSA-87", "none", "HS256", "RS256", "ES256", "EdDSA"]) {
    await refused(sign(key, claims, { alg }));
  }
});

test("a token with no kid is refused, never tried against every key", async () => {
  await refused(sign(key, claims, { kid: undefined }));
  await refused(sign(key, claims, { kid: "" }));
});

test("an unknown kid resolves no key and is refused", async () => {
  await refused(sign(key, claims, { kid: "k2" }), async () => []);
});

test("not a compact JWS, or not a JSON object, is refused", async () => {
  await refused("");
  await refused("a.b");
  await refused("a.b.c.d");
  const [h, , s] = sign(key, claims).split(".") as [string, string, string];
  await refused(`${h}.${Buffer.from("[1]").toString("base64url")}.${s}`);
  await refused(`${h}.${Buffer.from("nope").toString("base64url")}.${s}`);
});

test("publicKey: only an AKP ML-DSA-65 signing key with a 1952-byte pub is a key", () => {
  assert.ok(publicKey(key.jwk));
  const bad: Array<Record<string, unknown>> = [
    { ...key.jwk, kty: "RSA" },
    { ...key.jwk, kty: "MLDSA" },
    { ...key.jwk, kty: "OKP" },
    { ...key.jwk, alg: undefined },
    { ...key.jwk, alg: "MLDSA65" },
    { ...key.jwk, alg: "ML-DSA-87" },
    { ...key.jwk, use: "enc" },
    { ...key.jwk, pub: undefined },
    { ...key.jwk, pub: "" },
    { ...key.jwk, pub: key.jwk.pub.slice(4) },
    { ...key.jwk, pub: key.jwk.pub + "AAAA" },
    { ...key.jwk, pub: key.jwk.pub + "=" },
    { ...key.jwk, pub: key.jwk.pub.replace(/[A-Za-z]/, "*") },
    { kty: "AKP", alg: "ML-DSA-65", kid: "k1", x: key.jwk.pub },
  ];
  for (const jwk of bad) assert.equal(publicKey(jwk), null, JSON.stringify(Object.keys(jwk)));
  assert.ok(publicKey({ ...key.jwk, use: undefined }));
  assert.ok(publicKey({ ...key.jwk, use: "" }));
});

test("indexKeys skips unusable entries without denying the set", () => {
  const index = indexKeys({
    keys: [{ kty: "RSA", kid: "r", n: "x", e: "AQAB" }, { ...key.jwk, kid: "" }, { ...key.jwk, kid: undefined }, key.jwk, null, 7],
  });
  assert.deepEqual([...index.keys()], ["k1"]);
  assert.equal(indexKeys(null).size, 0);
  assert.equal(indexKeys({ keys: "x" }).size, 0);
});
