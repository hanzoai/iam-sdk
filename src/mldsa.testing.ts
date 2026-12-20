/**
 * ML-DSA-65 key and token fixtures for tests. Keys are generated per run; no
 * key, seed or token is written down anywhere.
 */

import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";

const b64u = (bytes: Uint8Array): string => Buffer.from(bytes).toString("base64url");
const part = (value: unknown): string => Buffer.from(JSON.stringify(value)).toString("base64url");

export interface TestKey {
  kid: string;
  /** The published AKP JWK. */
  jwk: { kty: string; alg: string; use: string; kid: string; pub: string };
  publicKey: Uint8Array;
  secretKey: Uint8Array;
}

/** A fresh ML-DSA-65 key published under `kid`. */
export function newKey(kid = "test-key"): TestKey {
  const { publicKey, secretKey } = ml_dsa65.keygen(crypto.getRandomValues(new Uint8Array(32)));
  return { kid, jwk: { kty: "AKP", alg: "ML-DSA-65", use: "sig", kid, pub: b64u(publicKey) }, publicKey, secretKey };
}

/**
 * Sign `claims` as IAM does: header {alg, kid, typ}, pure ML-DSA-65, empty
 * context. `header` overrides header fields (use `{ kid: undefined }` to drop
 * one); `context` signs under a non-empty context, which a verifier must refuse.
 */
export function sign(
  key: TestKey,
  claims: Record<string, unknown>,
  header: Record<string, unknown> = {},
  context?: Uint8Array,
): string {
  const head = part({ alg: "ML-DSA-65", kid: key.kid, typ: "JWT", ...header });
  const input = new TextEncoder().encode(`${head}.${part(claims)}`);
  const sig = ml_dsa65.sign(input, key.secretKey, context ? { context } : undefined);
  return `${head}.${part(claims)}.${b64u(sig)}`;
}
