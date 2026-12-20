/**
 * JWT validation using jose library + OIDC JWKS discovery.
 *
 * Validates access/ID tokens issued by Hanzo IAM. The JWKS URI is taken
 * from the live OIDC discovery document when reachable; if discovery
 * fails or returns no usable `jwks_uri`, it DEGRADES to the canonical
 * `/v1/iam/.well-known/jwks` endpoint ({@link OIDC_PATHS.jwks}) — never
 * leaving token verification dead because a discovery round-trip blipped.
 * This mirrors the SDK-wide contract in `paths.ts`: a failed discovery
 * resolves to the same canonical paths, not to a wrong path or a 200-HTML
 * SPA catch-all. The issuer is verified.
 *
 * Audience is verified against `config.clientId` by default. A token
 * whose `aud` does not match is REJECTED — unless the caller explicitly
 * opts out with `allowMissingAudience: true` (for IAM deployments that
 * issue access tokens without an `aud` claim). There is no silent
 * fall-through.
 */

import {
  createLocalJWKSet,
  createRemoteJWKSet,
  jwtVerify,
  type JSONWebKeySet,
  type JWTPayload,
} from "jose";
import type { Config, AuthResult, JwtClaims } from "./types.js";
import { ALG, headerAlg, indexKeys, verify, type Keys } from "./mldsa.js";
import { OIDC_PATHS, iamUrl, trimServerUrl } from "./paths.js";

// ---------------------------------------------------------------------------
// JWKS key set cache (per issuer)
// ---------------------------------------------------------------------------

const jwksSets = new Map<string, ReturnType<typeof createRemoteJWKSet>>();

function getJwksKeySet(jwksUri: string): ReturnType<typeof createRemoteJWKSet> {
  let keySet = jwksSets.get(jwksUri);
  if (!keySet) {
    keySet = createRemoteJWKSet(new URL(jwksUri));
    jwksSets.set(jwksUri, keySet);
  }
  return keySet;
}

// Fallback local key sets, deduped by kid. A spec-compliant JWKS has one key
// per `kid` (RFC 7517 §4.5), but some issuers publish the SAME key twice under
// one kid (e.g. an identical cert collected from a global + an org-scoped
// owner). jose's remote set then can't pick one and throws
// `JWKSMultipleMatchingKeys`, which would hard-fail verification of EVERY token
// signed with that kid. We dedupe by kid and verify against a local set so a
// malformed-but-harmless JWKS never breaks login. Cached per jwksUri.
const localJwksSets = new Map<
  string,
  { keySet: ReturnType<typeof createLocalJWKSet>; fetchedAt: number }
>();

async function getDedupedLocalKeySet(
  jwksUri: string,
): Promise<ReturnType<typeof createLocalJWKSet>> {
  const cached = localJwksSets.get(jwksUri);
  // Held for one TTL, never longer, and never served past a failed refetch: a key
  // the publisher removed must stop verifying.
  if (cached && Date.now() - cached.fetchedAt < KEYS_TTL_MS) return cached.keySet;

  const res = await fetch(jwksUri, { headers: { Accept: "application/json" } });
  if (!res.ok) throw new Error(`JWKS fetch failed: ${res.status}`);
  const jwks = (await res.json()) as JSONWebKeySet;

  const seen = new Set<string>();
  const keys = (jwks.keys ?? []).filter((k) => {
    const id = `${k.kid ?? ""}:${k.alg ?? ""}`;
    if (seen.has(id)) return false;
    seen.add(id);
    return true;
  });

  const keySet = createLocalJWKSet({ keys });
  localJwksSets.set(jwksUri, { keySet, fetchedAt: Date.now() });
  return keySet;
}

// The ML-DSA-65 keys a JWKS publishes, by kid. The set is refetched past the TTL and
// when it does not hold the kid asked for (a rotation), each at most once per
// refetch floor whether the last fetch succeeded or failed, and one fetch at a
// time: a caller that finds a fetch running serves the set it holds, or waits for
// the fetch when it holds none. A failed fetch keeps the set already held, but a
// set older than max(4 x TTL, 1 h) is not served, so a key the publisher removed
// stops verifying even while the publisher is down.
const KEYS_TTL_MS = 10 * 60 * 1000;
const KEYS_REFETCH_FLOOR_MS = 10 * 1000;
const KEYS_MAX_STALE_MS = Math.max(4 * KEYS_TTL_MS, 60 * 60 * 1000);

interface Published {
  keys?: Map<string, Uint8Array[]>;
  /** The last fetch that succeeded. */
  fetchedAt: number;
  /** The last fetch that finished, whether or not it succeeded. */
  triedAt: number;
  inflight?: Promise<void>;
}

const published = new Map<string, Published>();

async function fetchKeys(jwksUri: string): Promise<Map<string, Uint8Array[]>> {
  const res = await fetch(jwksUri, {
    headers: { Accept: "application/json" },
    signal: AbortSignal.timeout(8_000),
  });
  if (!res.ok) throw new Error(`JWKS fetch failed: ${res.status}`);
  return indexKeys(await res.json());
}

function keysOf(jwksUri: string): Keys {
  return async (kid) => {
    if (!kid) return [];
    let held = published.get(jwksUri);
    if (!held) {
      held = { fetchedAt: 0, triedAt: -Infinity };
      published.set(jwksUri, held);
    }
    const entry = held;
    const now = Date.now();
    const due = !entry.keys || now - entry.fetchedAt >= KEYS_TTL_MS || !entry.keys.has(kid);
    let started = false;
    if (due && !entry.inflight && now - entry.triedAt >= KEYS_REFETCH_FLOOR_MS) {
      started = true;
      // A failed fetch keeps the set held; the floor still starts.
      entry.inflight = fetchKeys(jwksUri)
        .then((keys) => {
          entry.keys = keys;
          entry.fetchedAt = Date.now();
        })
        .catch(() => undefined)
        .finally(() => {
          entry.triedAt = Date.now();
          entry.inflight = undefined;
        });
    }
    if (entry.inflight && (started || !entry.keys)) await entry.inflight;
    if (!entry.keys || Date.now() - entry.fetchedAt >= KEYS_MAX_STALE_MS) return [];
    return entry.keys.get(kid) ?? [];
  };
}

const CLOCK_TOLERANCE_S = 30;

/** The reason an ML-DSA-65 token's claims are refused, or undefined when they hold. */
function refusal(
  payload: Record<string, unknown>,
  issuer: string,
  audience: string | undefined,
): string | undefined {
  const now = Date.now() / 1000;
  const { exp, nbf, iss, aud } = payload;
  if (typeof exp !== "number") return "iam_signature_invalid";
  if (exp <= now - CLOCK_TOLERANCE_S) return "iam_token_expired";
  if (nbf !== undefined && (typeof nbf !== "number" || nbf > now + CLOCK_TOLERANCE_S)) {
    return "iam_signature_invalid";
  }
  if (iss !== issuer) return "iam_signature_invalid";
  if (audience !== undefined && !(aud === audience || (Array.isArray(aud) && aud.includes(audience)))) {
    return "iam_audience_invalid";
  }
  return undefined;
}

/** Clear cached JWKS key sets (useful for testing or key rotation). */
export function clearJwksCache(): void {
  jwksSets.clear();
  localJwksSets.clear();
  published.clear();
}

// ---------------------------------------------------------------------------
// OIDC discovery cache (lightweight, no full client needed)
// ---------------------------------------------------------------------------

type CachedDiscovery = { jwksUri: string; issuer: string; fetchedAt: number };
const discoveryCache = new Map<string, CachedDiscovery>();
const DISCOVERY_TTL_MS = 5 * 60 * 1000;

/**
 * Resolve the JWKS URI (and issuer) for an IAM origin.
 *
 * Tries OIDC discovery first; on ANY failure — non-2xx, network error,
 * timeout, or a body with no `jwks_uri` (e.g. the IAM SPA HTML catch-all
 * parsed as JSON) — it degrades to the canonical {@link OIDC_PATHS.jwks}
 * endpoint with a host-relative issuer. This never throws for a reachable
 * IAM host: the canonical JWKS path is always a valid fallback, so a
 * discovery blip can't take down token verification across every service
 * that sits on `@hanzo/iam/server`.
 */
async function resolveJwksUri(serverUrl: string): Promise<{ jwksUri: string; issuer: string }> {
  const baseUrl = trimServerUrl(serverUrl);
  const cached = discoveryCache.get(baseUrl);
  if (cached && Date.now() - cached.fetchedAt < DISCOVERY_TTL_MS) {
    return { jwksUri: cached.jwksUri, issuer: cached.issuer };
  }

  // Canonical fallback — used verbatim when discovery is unusable.
  const fallback = { jwksUri: iamUrl(baseUrl, "jwks"), issuer: baseUrl };

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 8_000);
  let resolved = fallback;
  try {
    const res = await fetch(`${baseUrl}${OIDC_PATHS.discovery}`, {
      signal: controller.signal,
      headers: { Accept: "application/json" },
    });
    if (res.ok) {
      const body = (await res.json().catch(() => null)) as
        | { jwks_uri?: string; issuer?: string }
        | null;
      if (body?.jwks_uri) {
        resolved = { jwksUri: body.jwks_uri, issuer: body.issuer ?? baseUrl };
      }
    }
  } catch {
    // Discovery unreachable/timed out — keep the canonical fallback.
  } finally {
    clearTimeout(timer);
  }

  discoveryCache.set(baseUrl, { ...resolved, fetchedAt: Date.now() });
  return resolved;
}

// ---------------------------------------------------------------------------
// Token validation
// ---------------------------------------------------------------------------

/**
 * Validate a JWT access token against IAM's JWKS.
 *
 * Uses OIDC discovery to find the JWKS URI, then verifies the token
 * signature, issuer, audience, and expiry using the `jose` library.
 *
 * The audience MUST equal `config.clientId`. A mismatch fails with
 * `iam_audience_invalid` unless `config.allowMissingAudience === true`,
 * in which case the audience check is skipped entirely (for IAM
 * deployments that issue access tokens without an `aud` claim). There is
 * no automatic, silent retry.
 */
export async function validateToken(
  token: string,
  config: Config,
): Promise<AuthResult> {
  if (!token || typeof token !== "string") {
    return { ok: false, reason: "iam_token_missing" };
  }

  // resolveJwksUri degrades to the canonical JWKS path on discovery
  // failure, so this only throws if the serverUrl itself is unusable.
  let jwksUri: string;
  let issuer: string;
  if (config.jwksUri && config.issuer) {
    // Explicit overrides — bypass OIDC discovery entirely. This is the
    // in-cluster / split-horizon path: the pod can't reach the public IAM
    // origin (LB hairpin / WAF 403) and discovery would advertise an
    // unreachable public jwks_uri + a mismatched issuer, so the caller pins
    // a reachable in-cluster JWKS endpoint and the real public issuer.
    jwksUri = config.jwksUri;
    issuer = config.issuer;
  } else {
    // resolveJwksUri degrades to the canonical JWKS path on discovery failure,
    // so this only throws if the serverUrl itself is unusable.
    try {
      const resolved = await resolveJwksUri(config.serverUrl);
      jwksUri = resolved.jwksUri;
      issuer = resolved.issuer;
    } catch {
      return { ok: false, reason: "iam_discovery_failed" };
    }
  }

  const audience = config.allowMissingAudience ? undefined : config.clientId;

  let payload: JWTPayload;
  if (headerAlg(token) === ALG) {
    try {
      payload = (await verify(token, keysOf(jwksUri))) as JWTPayload;
    } catch {
      return { ok: false, reason: "iam_signature_invalid" };
    }
    const refused = refusal(payload, issuer, audience);
    if (refused) return { ok: false, reason: refused };
  } else {
    const keySet = getJwksKeySet(jwksUri);
    const verifyOptions = {
      issuer,
      // Skip aud verification only when explicitly allowed; otherwise
      // pin to the client id. No silent fall-through on mismatch.
      ...(audience === undefined ? {} : { audience }),
      clockTolerance: CLOCK_TOLERANCE_S,
    };

    try {
      let result;
      try {
        result = await jwtVerify(token, keySet, verifyOptions);
      } catch (err) {
        // A JWKS that lists the token's kid more than once makes jose's remote
        // set ambiguous (`JWKSMultipleMatchingKeys`). Retry ONCE against a local
        // set deduped by kid — the only key for that kid then verifies cleanly.
        // Any other error propagates to the mapping below unchanged.
        if ((err as { code?: string }).code === "ERR_JWKS_MULTIPLE_MATCHING_KEYS") {
          const localSet = await getDedupedLocalKeySet(jwksUri);
          result = await jwtVerify(token, localSet, verifyOptions);
        } else {
          throw err;
        }
      }
      payload = result.payload;
    } catch (err) {
      // Branch on jose's typed error codes, not message strings.
      // jose v6: ERR_JWT_EXPIRED for `exp`; ERR_JWT_CLAIM_VALIDATION_FAILED
      // with `claim === "aud"` for an audience mismatch.
      const code = (err as { code?: string }).code;
      const claim = (err as { claim?: string }).claim;
      if (code === "ERR_JWT_EXPIRED") {
        return { ok: false, reason: "iam_token_expired" };
      }
      if (code === "ERR_JWT_CLAIM_VALIDATION_FAILED" && claim === "aud") {
        return { ok: false, reason: "iam_audience_invalid" };
      }
      return { ok: false, reason: "iam_signature_invalid" };
    }
  }

  const claims = payload as unknown as JwtClaims;

  // Hanzo IAM tokens may use owner/name instead of sub claim
  const sub =
    claims.sub ||
    (typeof claims.owner === "string" && typeof claims.name === "string"
      ? `${claims.owner}/${claims.name}`
      : undefined);

  if (!sub) {
    return { ok: false, reason: "iam_subject_missing" };
  }

  // IAM sub format is "org/username" - extract owner
  const parts = sub.split("/");
  const owner = parts.length > 1 ? parts[0] : config.orgName ?? "unknown";

  return {
    ok: true,
    userId: sub,
    email: typeof claims.email === "string" ? claims.email : undefined,
    name:
      typeof claims.name === "string"
        ? claims.name
        : typeof claims.preferred_username === "string"
          ? claims.preferred_username
          : undefined,
    avatar: typeof claims.picture === "string" ? claims.picture : undefined,
    owner,
    claims,
  };
}
