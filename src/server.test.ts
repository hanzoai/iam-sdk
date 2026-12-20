import { test } from "node:test";
import assert from "node:assert/strict";

import { getBearerToken, getServerSession, SESSION_COOKIE } from "./server.js";

const CFG = { serverUrl: "https://iam.hanzo.ai", clientId: "my-app" };

// --- getBearerToken: the framework-agnostic header extraction ---

test("reads Bearer token from a Web Request (Headers.get)", () => {
  const req = new Request("https://app/x", { headers: { authorization: "Bearer abc.def.ghi" } });
  assert.equal(getBearerToken(req), "abc.def.ghi");
});

test("reads Bearer token from a Node-style headers record", () => {
  const req = { headers: { authorization: "Bearer node.token.xyz" } };
  assert.equal(getBearerToken(req), "node.token.xyz");
});

test("Bearer scheme is case-insensitive and trims", () => {
  const req = { headers: { authorization: "  bearer   spaced.tok  " } };
  assert.equal(getBearerToken(req), "spaced.tok");
});

test("falls back to the session cookie when no Authorization header", () => {
  const req = new Request("https://app/x", {
    headers: { cookie: `theme=dark; ${SESSION_COOKIE}=cookie.tok.val; other=1` },
  });
  assert.equal(getBearerToken(req), "cookie.tok.val");
});

test("Authorization header wins over the cookie", () => {
  const req = new Request("https://app/x", {
    headers: { authorization: "Bearer header.tok", cookie: `${SESSION_COOKIE}=cookie.tok` },
  });
  assert.equal(getBearerToken(req), "header.tok");
});

test("custom cookie name is honored", () => {
  const req = { headers: { cookie: "my_session=xyz.tok" } };
  assert.equal(getBearerToken(req, { cookieName: "my_session" }), "xyz.tok");
});

// --- an ML-DSA-65 token spans cookies: name, name.1, name.2 ... joined in order ---

const PIECES = (name: string, parts: string[]) =>
  parts.map((v, i) => `${i === 0 ? name : `${name}.${i}`}=${v}`);

test("joins the pieces of a __Host- cookie in name order, whatever the header order", () => {
  const jar = PIECES(SESSION_COOKIE, ["aaa", "bbb", "ccc"]).reverse().join("; ");
  assert.equal(getBearerToken({ headers: { cookie: jar } }), "aaabbbccc");
});

test("the first value of a duplicate name wins, for the head and for a piece", () => {
  const jar = [
    `${SESSION_COOKIE}=real`,
    `${SESSION_COOKIE}.1=tail`,
    `${SESSION_COOKIE}=attacker`,
    `${SESSION_COOKIE}.1=attacker`,
  ].join("; ");
  assert.equal(getBearerToken({ headers: { cookie: jar } }), "realtail");
});

test("stops at the first missing piece", () => {
  const jar = [`${SESSION_COOKIE}=a`, `${SESSION_COOKIE}.1=b`, `${SESSION_COOKIE}.3=d`].join("; ");
  assert.equal(getBearerToken({ headers: { cookie: jar } }), "ab");
});

test("joins at most eight pieces", () => {
  const jar = PIECES(SESSION_COOKIE, ["0", "1", "2", "3", "4", "5", "6", "7", "8", "9"]).join("; ");
  assert.equal(getBearerToken({ headers: { cookie: jar } }), "01234567");
});

test("a piece with no head is no token", () => {
  assert.equal(getBearerToken({ headers: { cookie: `${SESSION_COOKIE}.1=b` } }), undefined);
});

test("a name without the __Host- prefix is read as one piece", () => {
  const jar = ["my_session=a", "my_session.1=b"].join("; ");
  assert.equal(getBearerToken({ headers: { cookie: jar } }, { cookieName: "my_session" }), "a");
});

test("the retired cookie name is not read", () => {
  assert.equal(getBearerToken({ headers: { cookie: "hanzo_iam_access_token=old.tok.val" } }), undefined);
});

test("returns undefined when neither header nor cookie present", () => {
  assert.equal(getBearerToken(new Request("https://app/x")), undefined);
  assert.equal(getBearerToken({ headers: {} }), undefined);
});

// --- getServerSession: fail-closed when no/invalid token ---

test("getServerSession returns null when no token is present", async () => {
  const session = await getServerSession(new Request("https://app/x"), CFG);
  assert.equal(session, null);
});

test("getServerSession returns null for a malformed token (cannot verify)", async () => {
  // Points at a non-resolving origin → discovery fails → null, never throws.
  const req = new Request("https://app/x", { headers: { authorization: "Bearer not-a-jwt" } });
  const session = await getServerSession(req, {
    serverUrl: "https://127.0.0.1:0",
    clientId: "x",
  });
  assert.equal(session, null);
});

// --- lookalike spaces: only ASCII space and tab are trimmed around a pair ---

const LOOKALIKES = ["\u0085", "\u00a0", "\u2000", "\u3000", "\u205f", "\ufeff"];
const jarOf = (...pairs: string[]) => ({ headers: { cookie: pairs.join("; ") } });

test("a cookie name led or trailed by a Unicode space is not the session cookie", () => {
  for (const l of LOOKALIKES) {
    const at = JSON.stringify(l);
    assert.equal(getBearerToken(jarOf(`${l}${SESSION_COOKIE}=evil`)), undefined, at);
    assert.equal(getBearerToken(jarOf(`${SESSION_COOKIE}${l}=evil`)), undefined, at);
    assert.equal(getBearerToken(jarOf(`${SESSION_COOKIE}=real`, `${l}${SESSION_COOKIE}=evil`)), "real", at);
    assert.equal(getBearerToken(jarOf(`${l}${SESSION_COOKIE}=evil`, `${SESSION_COOKIE}=real`)), "real", at);
  }
});

test("a lookalike piece is not spliced onto the real token", () => {
  for (const l of LOOKALIKES) {
    const at = JSON.stringify(l);
    assert.equal(getBearerToken(jarOf(`${SESSION_COOKIE}=real`, `${l}${SESSION_COOKIE}.1=evil`)), "real", at);
    assert.equal(
      getBearerToken(jarOf(`${SESSION_COOKIE}=real`, `${SESSION_COOKIE}.1=more`, `${l}${SESSION_COOKIE}.2=evil`)),
      "realmore",
      at,
    );
  }
});

test("space and tab around a pair are trimmed", () => {
  assert.equal(getBearerToken(jarOf("x=1", `  ${SESSION_COOKIE}=real\t`, "y=2")), "real");
});
