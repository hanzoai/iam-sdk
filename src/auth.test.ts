import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";

import { generateKeyPairSync, sign as nodeSign } from "node:crypto";

import { validateToken, clearJwksCache } from "./auth.js";
import { newKey, sign } from "./mldsa.testing.js";
import { getBearerToken, getServerSession, SESSION_COOKIE } from "./server.js";

// The one signing key. Every token below is ML-DSA-65.
const pq = newKey("pq-key");

// ---------------------------------------------------------------------------
// A minimal IAM that serves OIDC discovery + JWKS and signs ML-DSA-65 tokens.
// jwks_uri is pinned to the canonical /v1/iam/.well-known/jwks path so the
// happy-path test also proves the SDK follows discovery to that endpoint.
// ---------------------------------------------------------------------------

const CLIENT_ID = "my-app";
const ISSUER_PATH = ""; // server root is the issuer
const JWKS_PATH = "/v1/iam/.well-known/jwks";

let server: Server;
let origin: string;
let jwksHits = 0;
// When true the JWKS serves the SAME key twice under one kid — a malformed but
// real-world JWKS (identical cert collected from two owners). A duplicate kid
// must never hard-fail verification.
let duplicateJwksKey = false;
// Controls what the discovery endpoint returns, to exercise the canonical
// JWKS fallback when discovery is unusable (the JWKS endpoint stays up):
//   "ok"   — normal discovery doc (default)
//   "500"  — discovery 5xx
//   "html" — 200 text/html SPA catch-all (IAM's behavior for unknown paths)
let discoveryMode: "ok" | "500" | "html" = "ok";

// A classical key IAM would once have signed with, published beside the ML-DSA-65 key. No
// token signed with it is accepted.
const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 });
const rsaJwk = { ...rsa.publicKey.export({ format: "jwk" }), kid: "rsa-key", alg: "RS256", use: "sig" };

before(async () => {
  server = createServer((req, res) => {
    const url = new URL(req.url ?? "/", origin);
    if (url.pathname === "/.well-known/openid-configuration") {
      if (discoveryMode === "500") {
        res.statusCode = 500;
        res.end("upstream error");
        return;
      }
      if (discoveryMode === "html") {
        // IAM's SPA catch-all: 200 text/html for any unregistered path.
        res.setHeader("Content-Type", "text/html");
        res.end("<!doctype html><title>IAM</title>");
        return;
      }
      res.setHeader("Content-Type", "application/json");
      res.end(
        JSON.stringify({
          issuer: origin + ISSUER_PATH,
          authorization_endpoint: `${origin}/v1/iam/oauth/authorize`,
          token_endpoint: `${origin}/v1/iam/oauth/token`,
          userinfo_endpoint: `${origin}/v1/iam/oauth/userinfo`,
          jwks_uri: `${origin}${JWKS_PATH}`,
        }),
      );
      return;
    }
    if (url.pathname === JWKS_PATH) {
      jwksHits++;
      res.setHeader("Content-Type", "application/json");
      const keys = [rsaJwk, ...(duplicateJwksKey ? [pq.jwk, pq.jwk] : [pq.jwk])];
      res.end(JSON.stringify({ keys }));
      return;
    }
    res.statusCode = 404;
    res.end("not found");
  });

  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = (server.address() as AddressInfo).port;
  origin = `http://127.0.0.1:${port}`;
});

after(() => {
  server.close();
});

async function mint(opts: {
  sub?: string;
  aud?: string | string[];
  email?: string;
  owner?: string;
  expSecondsFromNow?: number;
}): Promise<string> {
  const now = Math.floor(Date.now() / 1000);
  return sign(pq, {
    iss: origin + ISSUER_PATH,
    sub: opts.sub ?? "acme/alice",
    iat: now,
    exp: now + (opts.expSecondsFromNow ?? 3600),
    email: opts.email,
    owner: opts.owner,
    aud: opts.aud,
  });
}

function cfg(extra?: Record<string, unknown>) {
  return { serverUrl: origin, clientId: CLIENT_ID, ...extra };
}

test("happy path: valid token verifies, follows discovery to /v1/iam jwks", async () => {
  clearJwksCache();
  const before = jwksHits;
  const token = await mint({ aud: CLIENT_ID, email: "alice@acme.com", sub: "acme/alice" });
  const result = await validateToken(token, cfg());
  assert.equal(result.ok, true);
  if (result.ok) {
    assert.equal(result.userId, "acme/alice");
    assert.equal(result.owner, "acme");
    assert.equal(result.email, "alice@acme.com");
  }
  assert.ok(jwksHits > before, "JWKS endpoint (/v1/iam/.well-known/jwks) was fetched");
});

test("missing token fails closed", async () => {
  const result = await validateToken("", cfg());
  assert.equal(result.ok, false);
  if (!result.ok) assert.equal(result.reason, "iam_token_missing");
});

test("expired token fails with iam_token_expired", async () => {
  clearJwksCache();
  const token = await mint({ aud: CLIENT_ID, expSecondsFromNow: -120 });
  const result = await validateToken(token, cfg());
  assert.equal(result.ok, false);
  if (!result.ok) assert.equal(result.reason, "iam_token_expired");
});

test("wrong audience FAILS by default (no silent retry)", async () => {
  clearJwksCache();
  const token = await mint({ aud: "some-other-client" });
  const result = await validateToken(token, cfg());
  assert.equal(result.ok, false);
  if (!result.ok) assert.equal(result.reason, "iam_audience_invalid");
});

test("missing-aud token FAILS by default", async () => {
  clearJwksCache();
  const token = await mint({}); // no aud claim
  const result = await validateToken(token, cfg());
  assert.equal(result.ok, false);
  if (!result.ok) assert.equal(result.reason, "iam_audience_invalid");
});

test("allowMissingAudience=true accepts a token without aud", async () => {
  clearJwksCache();
  const token = await mint({ sub: "acme/bob", owner: "acme" });
  const result = await validateToken(token, cfg({ allowMissingAudience: true }));
  assert.equal(result.ok, true);
  if (result.ok) assert.equal(result.owner, "acme");
});

test("allowMissingAudience=true still verifies signature (tampered token fails)", async () => {
  clearJwksCache();
  const token = await mint({ sub: "acme/bob" });
  const tampered = token.slice(0, -3) + "AAA";
  const result = await validateToken(tampered, cfg({ allowMissingAudience: true }));
  assert.equal(result.ok, false);
  if (!result.ok) assert.equal(result.reason, "iam_signature_invalid");
});

test("duplicate kid in JWKS still verifies", async () => {
  clearJwksCache();
  duplicateJwksKey = true;
  try {
    const token = await mint({ aud: CLIENT_ID, email: "alice@acme.com", sub: "acme/alice" });
    const result = await validateToken(token, cfg());
    // Both entries share the kid; the signature verifies against one of them.
    assert.equal(result.ok, true);
    if (result.ok) assert.equal(result.userId, "acme/alice");
  } finally {
    duplicateJwksKey = false;
    clearJwksCache();
  }
});

test("duplicate kid + tampered token still FAILS", async () => {
  clearJwksCache();
  duplicateJwksKey = true;
  try {
    const token = await mint({ aud: CLIENT_ID, sub: "acme/bob" });
    const tampered = token.slice(0, -3) + "AAA";
    const result = await validateToken(tampered, cfg());
    assert.equal(result.ok, false);
    if (!result.ok) assert.equal(result.reason, "iam_signature_invalid");
  } finally {
    duplicateJwksKey = false;
    clearJwksCache();
  }
});

test("discovery 5xx → degrades to canonical /v1/iam jwks, token still verifies", async () => {
  clearJwksCache();
  discoveryMode = "500";
  const before = jwksHits;
  try {
    const token = await mint({ aud: CLIENT_ID, sub: "acme/alice", email: "alice@acme.com" });
    const result = await validateToken(token, cfg());
    // Without the fallback this would return iam_discovery_failed.
    assert.equal(result.ok, true);
    if (result.ok) assert.equal(result.owner, "acme");
    assert.ok(jwksHits > before, "canonical JWKS endpoint was hit despite discovery 5xx");
  } finally {
    discoveryMode = "ok";
    clearJwksCache();
  }
});

test("discovery 200-HTML SPA catch-all → degrades to canonical jwks (no silent outage)", async () => {
  clearJwksCache();
  discoveryMode = "html";
  const before = jwksHits;
  try {
    const token = await mint({ aud: CLIENT_ID, sub: "acme/bob" });
    const result = await validateToken(token, cfg());
    assert.equal(result.ok, true);
    if (result.ok) assert.equal(result.userId, "acme/bob");
    assert.ok(jwksHits > before, "canonical JWKS endpoint was hit despite HTML discovery body");
  } finally {
    discoveryMode = "ok";
    clearJwksCache();
  }
});

test("fallback still verifies signature — tampered token FAILS even via canonical jwks", async () => {
  clearJwksCache();
  discoveryMode = "html";
  try {
    const token = await mint({ aud: CLIENT_ID, sub: "acme/bob" });
    const tampered = token.slice(0, -3) + "AAA";
    const result = await validateToken(tampered, cfg());
    assert.equal(result.ok, false);
    if (!result.ok) assert.equal(result.reason, "iam_signature_invalid");
  } finally {
    discoveryMode = "ok";
    clearJwksCache();
  }
});

// ---------------------------------------------------------------------------
// ML-DSA-65: the signature IAM issues
// ---------------------------------------------------------------------------

function pqClaims(extra: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    iss: origin + ISSUER_PATH,
    sub: "acme/alice",
    aud: CLIENT_ID,
    email: "alice@acme.com",
    exp: Math.floor(Date.now() / 1000) + 3600,
    ...extra,
  };
}

async function reason(token: string, extra?: Record<string, unknown>): Promise<string> {
  clearJwksCache();
  const result = await validateToken(token, cfg(extra));
  return result.ok ? "accepted" : result.reason;
}

test("ML-DSA-65 token verifies through the published AKP key", async () => {
  clearJwksCache();
  const result = await validateToken(sign(pq, pqClaims()), cfg());
  assert.equal(result.ok, true);
  if (result.ok) {
    assert.equal(result.userId, "acme/alice");
    assert.equal(result.owner, "acme");
    assert.equal(result.email, "alice@acme.com");
  }
});

test("ML-DSA-65 claims are enforced: exp, iss, aud", async () => {
  const past = Math.floor(Date.now() / 1000) - 120;
  assert.equal(await reason(sign(pq, pqClaims({ exp: past }))), "iam_token_expired");
  assert.equal(await reason(sign(pq, pqClaims({ exp: undefined }))), "iam_signature_invalid");
  assert.equal(await reason(sign(pq, pqClaims({ iss: "https://evil.example" }))), "iam_signature_invalid");
  assert.equal(await reason(sign(pq, pqClaims({ aud: "some-other-client" }))), "iam_audience_invalid");
  assert.equal(await reason(sign(pq, pqClaims({ aud: undefined }))), "iam_audience_invalid");
  assert.equal(await reason(sign(pq, pqClaims({ aud: undefined })), { allowMissingAudience: true }), "accepted");
});

test("ML-DSA-65 token from another key, tampered, or mis-sized FAILS", async () => {
  const good = sign(pq, pqClaims());
  const [head, body, sig] = good.split(".") as [string, string, string];
  const forged = `${head}.${Buffer.from(JSON.stringify(pqClaims({ sub: "admin/root" }))).toString("base64url")}.${sig}`;
  for (const token of [
    sign(newKey("pq-key"), pqClaims()),
    forged,
    `${head}.${body}.${sig.slice(0, -4)}`,
    `${head}.${body}.${sig}AAAA`,
    sign(pq, pqClaims(), {}, new TextEncoder().encode("x")),
    sign(pq, pqClaims(), { kid: undefined }),
    sign(pq, pqClaims(), { kid: "unpublished" }),
    sign(pq, pqClaims(), { alg: "MLDSA65" }),
    sign(pq, pqClaims(), { alg: "none" }),
  ]) {
    assert.equal(await reason(token), "iam_signature_invalid");
  }
});

test("RS256, ES256 and EdDSA tokens are refused, even with the RSA JWK published", async () => {
  const b64u = (v: Buffer | object) =>
    (Buffer.isBuffer(v) ? v : Buffer.from(JSON.stringify(v))).toString("base64url");
  const classical = (alg: string, kid: string, signer: (input: Buffer) => Buffer) => {
    const input = `${b64u({ alg, kid, typ: "JWT" })}.${b64u(pqClaims())}`;
    return `${input}.${b64u(signer(Buffer.from(input)))}`;
  };
  const ec = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const ed = generateKeyPairSync("ed25519");
  for (const token of [
    classical("RS256", "rsa-key", (i) => nodeSign("sha256", i, rsa.privateKey)),
    classical("ES256", "ec-key", (i) => nodeSign("sha256", i, { key: ec.privateKey, dsaEncoding: "ieee-p1363" })),
    classical("EdDSA", "ed-key", (i) => nodeSign(null, i, ed.privateKey)),
  ]) {
    assert.equal(await reason(token), "iam_signature_invalid");
  }
});

// --- a ~5.3 KB token rides in __Host- cookie pieces, and verifies whole -----

// The pieces a server writes for a token too long for one cookie: 3600 bytes
// each under name, name.1, name.2 ... (hanzo.ai/authz edge.Cookies).
function cookiePieces(name: string, token: string): string[] {
  const out: string[] = [];
  for (let i = 0; i * 3600 < token.length; i++) {
    out.push(`${i === 0 ? name : `${name}.${i}`}=${token.slice(i * 3600, (i + 1) * 3600)}`);
  }
  return out;
}

test("getServerSession: a 5.3 KB token stored in cookie pieces is joined whole and verified", async () => {
  clearJwksCache();
  const now = Math.floor(Date.now() / 1000);
  const token = sign(pq, {
    iss: origin + ISSUER_PATH,
    sub: "acme/alice",
    aud: CLIENT_ID,
    iat: now,
    exp: now + 3600,
    note: "x".repeat(600),
  });
  assert.ok(token.length >= 5300 && token.length < 5900, `token is ${token.length} bytes`);
  const pieces = cookiePieces(SESSION_COOKIE, token);
  assert.equal(pieces.length, 2);
  const req = (jar: string[]) => new Request("https://app/x", { headers: { cookie: jar.join("; ") } });

  assert.equal(getBearerToken(req(pieces)), token);
  assert.equal((await getServerSession(req([...pieces].reverse()), cfg()))?.userId, "acme/alice");
  assert.equal(await getServerSession(req(pieces.slice(0, 1)), cfg()), null, "the head alone is no session");
});
