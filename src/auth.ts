/**
 * JWT validation: ML-DSA-65 (FIPS 204) signatures only, against the JWKS the
 * IAM publishes. RS256, ES256, EdDSA, `none` and RSA/EC JWKs are refused.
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

import type { Config, AuthResult, JwtClaims } from "./types.js";
import { indexKeys, verify, type Keys } from "./mldsa.js";
import { OIDC_PATHS, iamUrl, trimServerUrl } from "./paths.js";

// ---------------------------------------------------------------------------
// JWKS key cache (per JWKS URL)
// ---------------------------------------------------------------------------

// ML-DSA-65 keys the JWKS publishes, by kid. Refetched past the TTL, and once per
// cooldown for a kid it does not hold (a rotation). A failed refresh keeps serving
// the keys already held; with none held it throws.
const KEYS_TTL_MS = 10 * 60 * 1000;
const KEYS_COOLDOWN_MS = 30 * 1000;
const published = new Map<string, { keys: Map<string, Uint8Array[]>; fetchedAt: number }>();

function keysOf(jwksUri: string): Keys {
  return async (kid) => {
    let held = published.get(jwksUri);
    const age = held ? Date.now() - held.fetchedAt : Infinity;
    if (!held || age >= KEYS_TTL_MS || (!held.keys.has(kid) && age >= KEYS_COOLDOWN_MS)) {
      try {
        const res = await fetch(jwksUri, {
          headers: { Accept: "application/json" },
          signal: AbortSignal.timeout(8_000),
        });
        if (!res.ok) throw new Error(`JWKS fetch failed: ${res.status}`);
        held = { keys: indexKeys(await res.json()), fetchedAt: Date.now() };
        published.set(jwksUri, held);
      } catch (err) {
        if (!held) throw err;
      }
    }
    return held.keys.get(kid) ?? [];
  };
}

const CLOCK_TOLERANCE_S = 30;

/** The reason a verified token's claims are refused, or undefined when they hold. */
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

/** Clear cached JWKS keys (useful for testing or key rotation). */
export function clearJwksCache(): void {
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
 * signature (ML-DSA-65), issuer, audience, and expiry.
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

  let payload: Record<string, unknown>;
  try {
    payload = await verify(token, keysOf(jwksUri));
  } catch {
    return { ok: false, reason: "iam_signature_invalid" };
  }
  const refused = refusal(payload, issuer, audience);
  if (refused) return { ok: false, reason: refused };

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
