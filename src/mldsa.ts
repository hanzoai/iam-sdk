/**
 * ML-DSA-65 as the JOSE signature of every token IAM issues
 * (draft-ietf-cose-dilithium, "ML-DSA for JOSE and COSE").
 *
 * The JWS `alg` is "ML-DSA-65"; the signature is pure FIPS 204 ML-DSA-65 over
 * ASCII(b64url(header) "." b64url(payload)) with the EMPTY context, exactly
 * 3309 bytes. The key is an AKP JWK: `kty` "AKP", `alg` "ML-DSA-65", base64url
 * `pub` of 1952 bytes. A token names its key by `kid`; a token with no `kid`
 * is refused rather than tried against every key in the set.
 */

import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";

/** The JOSE `alg` of FIPS 204 ML-DSA-65. */
export const ALG = "ML-DSA-65";

const KTY_AKP = "AKP";
const PUBLIC_KEY_BYTES = 1952;
const SIGNATURE_BYTES = 3309;

/** Why a token was refused, before any claim is looked at. */
export class JwsError extends Error {}

function decode(segment: string): Uint8Array | null {
  if (!/^[A-Za-z0-9_-]*$/.test(segment) || segment.length % 4 === 1) return null;
  const bin = atob(segment.replace(/-/g, "+").replace(/_/g, "/"));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function json(segment: string): Record<string, unknown> | null {
  const bytes = decode(segment);
  if (!bytes) return null;
  try {
    const value: unknown = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
    return value !== null && typeof value === "object" && !Array.isArray(value)
      ? (value as Record<string, unknown>)
      : null;
  } catch {
    return null;
  }
}

/** The `alg` a token's protected header names, or undefined when unreadable. */
export function headerAlg(token: string): unknown {
  return json(token.split(".", 1)[0] ?? "")?.alg;
}

/**
 * The verification key of one JWK, or null. Only an AKP key whose `alg` is
 * exactly ML-DSA-65, whose `use` is absent or "sig", and whose `pub` is
 * 1952 base64url bytes is a key; every other entry resolves to no key.
 */
export function publicKey(jwk: unknown): Uint8Array | null {
  if (jwk === null || typeof jwk !== "object") return null;
  const k = jwk as Record<string, unknown>;
  if (k.kty !== KTY_AKP || k.alg !== ALG) return null;
  if (k.use !== undefined && k.use !== "" && k.use !== "sig") return null;
  if (typeof k.pub !== "string") return null;
  const pub = decode(k.pub);
  return pub && pub.length === PUBLIC_KEY_BYTES ? pub : null;
}

/** A published JWKS indexed by `kid`; unusable entries are skipped, never fatal. */
export function indexKeys(doc: unknown): Map<string, Uint8Array[]> {
  const out = new Map<string, Uint8Array[]>();
  const keys = (doc as { keys?: unknown } | null)?.keys;
  if (!Array.isArray(keys)) return out;
  for (const entry of keys) {
    const kid = (entry as { kid?: unknown } | null)?.kid;
    const pub = publicKey(entry);
    if (typeof kid !== "string" || kid === "" || !pub) continue;
    out.set(kid, [...(out.get(kid) ?? []), pub]);
  }
  return out;
}

/** Resolves the keys published under a `kid`. */
export type Keys = (kid: string) => Promise<Uint8Array[]>;

/**
 * Verify a compact JWS signed with ML-DSA-65 and return its payload.
 *
 * The header `alg` must be exactly "ML-DSA-65" before any key is read, `kid`
 * is required, and the signature must be exactly 3309 bytes. Claims are the
 * caller's to check.
 */
export async function verify(token: string, keys: Keys): Promise<Record<string, unknown>> {
  const parts = token.split(".");
  if (parts.length !== 3) throw new JwsError("not a compact JWS");
  const [head, body, sig] = parts as [string, string, string];
  const header = json(head);
  if (!header || header.alg !== ALG) throw new JwsError("alg is not ML-DSA-65");
  if (typeof header.kid !== "string" || header.kid === "") throw new JwsError("token names no key id");
  const signature = decode(sig);
  if (!signature || signature.length !== SIGNATURE_BYTES) throw new JwsError("bad signature length");
  const payload = json(body);
  if (!payload) throw new JwsError("payload is not a JSON object");
  const candidates = await keys(header.kid);
  if (candidates.length === 0) throw new JwsError("no key for kid");
  const input = new TextEncoder().encode(`${head}.${body}`);
  if (!candidates.some((pub) => ml_dsa65.verify(signature, input, pub))) {
    throw new JwsError("signature does not verify");
  }
  return payload;
}
