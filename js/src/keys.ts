import { createLocalJWKSet, decodeProtectedHeader, errors, jwtVerify, type JSONWebKeySet, type JWK, type JWTPayload } from 'jose';

import { OneAuthError } from './error.ts';
import { sameSecret } from './oidc/callback.ts';
import { getJson, type Fetch } from './fetch.ts';
import { Attempts } from './retry.ts';

const FRESH_MS = 5 * 60 * 1000;
const STALE_LIMIT_MS = 24 * 60 * 60 * 1000;

/** Tolerance on the times of a token, in seconds. */
export const CLOCK_SKEW_S = 60;

export const ALLOWED_ALGORITHMS: readonly string[] = [
  'RS256',
  'RS384',
  'RS512',
  'PS256',
  'PS384',
  'PS512',
  'ES256',
  'ES384',
  'EdDSA',
];

/**
 * The signing keys of a provider. They are fetched again after five minutes, and on demand for an
 * unknown key ID, at most once a minute; while that fails, the last good keys keep serving until
 * they are a day old. Concurrent callers share a fetch in flight.
 */
export class KeyCache {
  readonly url: string;
  readonly #fetch: Fetch;
  readonly #attempts = new Attempts();
  #fetched: { keys: JSONWebKeySet; at: number } | undefined;
  #inFlight: Promise<JSONWebKeySet> | undefined;

  constructor(url: string, fetch: Fetch) {
    this.url = url;
    this.#fetch = fetch;
  }

  async current(): Promise<JSONWebKeySet> {
    const now = Date.now();
    if (this.#fetched !== undefined && now - this.#fetched.at >= STALE_LIMIT_MS) {
      this.#fetched = undefined;
    }
    const fetched = this.#fetched;
    if (fetched !== undefined) {
      if (now - fetched.at < FRESH_MS || this.#inFlight !== undefined || !this.#attempts.startRefresh(now)) {
        return fetched.keys;
      }
      return this.#load(now).catch(() => fetched.keys);
    }
    if (this.#inFlight !== undefined) {
      return this.#inFlight;
    }
    this.#attempts.startFirst(now, 'keys');
    return this.#load(now);
  }

  /** Fetches the keys again, unless that happened less than a minute ago. */
  async refresh(): Promise<JSONWebKeySet | undefined> {
    if (this.#inFlight !== undefined) {
      return this.#inFlight;
    }
    const now = Date.now();
    if (!this.#attempts.startRefresh(now)) {
      return undefined;
    }
    return this.#load(now);
  }

  /** Pretends the keys were fetched, and every attempt made, `ms` earlier. For tests. */
  backdate(ms: number): void {
    if (this.#fetched !== undefined) this.#fetched.at -= ms;
    this.#attempts.backdate(ms);
  }

  #load(now: number): Promise<JSONWebKeySet> {
    this.#inFlight = this.#fetchKeys(now).finally(() => {
      this.#inFlight = undefined;
    });
    return this.#inFlight;
  }

  async #fetchKeys(now: number): Promise<JSONWebKeySet> {
    try {
      const body = await getJson(this.#fetch, 'keys', this.url, { accept: 'application/json' });
      if (!isKeySet(body)) {
        throw new OneAuthError('unreadable', { step: 'keys' });
      }
      const keys = { ...body, keys: body.keys.filter(hasAcceptedSize) };
      this.#fetched = { keys, at: now };
      return keys;
    } catch (error) {
      this.#attempts.failed(now);
      throw error;
    }
  }
}

export interface Expected {
  issuer: string;
  /** The one audience the token must name. */
  audience: string;
  nonce?: string;
  /** Claims the token must have: `exp` and `iat` unless told otherwise, as for signed userinfo. */
  required?: string[];
}

// RFC 7515, section 4.1.9: a media type without `/` is under `application/`.
const ALLOWED_TYPES = new Set(['application/jwt', 'application/jose']);

/**
 * Verifies the signature, issuer, audience, expiry and, when given, nonce of a token shaped like
 * an ID token, fetching the keys again once when it names an unknown key. A refused token
 * throws `refusal` with the reason.
 */
export async function verifyJwt(
  token: string,
  keys: KeyCache,
  expected: Expected,
  refusal: 'invalid_id_token' | 'invalid_access_token',
): Promise<JWTPayload> {
  const invalid = (reason: string) => new OneAuthError(refusal, { reason });
  checkHeader(token, invalid);
  const verify = (keySet: JSONWebKeySet) =>
    jwtVerify(token, createLocalJWKSet(keySet), {
      algorithms: [...ALLOWED_ALGORITHMS],
      issuer: expected.issuer,
      clockTolerance: CLOCK_SKEW_S,
      requiredClaims: expected.required ?? ['exp', 'iat'],
    });
  let payload: JWTPayload;
  try {
    payload = (await verify(await keys.current())).payload;
  } catch (error) {
    if (error instanceof OneAuthError) throw error;
    if (!(error instanceof errors.JWKSNoMatchingKey)) throw invalid(reason(error));
    const refreshed = await keys.refresh();
    if (refreshed === undefined) throw invalid(reason(error));
    try {
      payload = (await verify(refreshed)).payload;
    } catch (retried) {
      throw invalid(reason(retried));
    }
  }
  const audience = payload.aud;
  if (!(audience === expected.audience || (Array.isArray(audience) && audience.length === 1 && audience[0] === expected.audience))) {
    throw invalid('issued for another audience');
  }
  if (expected.nonce !== undefined && (typeof payload.nonce !== 'string' || !sameSecret(payload.nonce, expected.nonce))) {
    throw invalid('the nonce does not match');
  }
  return payload;
}

/**
 * Refuses an unsigned token, and what openidconnect refuses in a header: a `typ` other than a
 * JWT, a `cty` (nested or other content), a `crit`.
 */
export function checkHeader(token: string, invalid: (reason: string) => OneAuthError): void {
  let header: Record<string, unknown>;
  try {
    header = decodeProtectedHeader(token);
  } catch {
    throw invalid('malformed');
  }
  if (header.alg === 'none') {
    throw invalid('unsigned');
  }
  const type = header.typ;
  const normalizedType = typeof type === 'string' ? (type.includes('/') ? type : `application/${type}`).toLowerCase() : undefined;
  if ((type !== undefined && (normalizedType === undefined || !ALLOWED_TYPES.has(normalizedType))) || header.cty !== undefined || header.crit !== undefined) {
    throw invalid('malformed');
  }
}

function reason(error: unknown): string {
  if (error instanceof errors.JWTExpired) return 'expired';
  if (error instanceof errors.JWTClaimValidationFailed) {
    if (error.claim === 'iss') return 'issued by another issuer';
    if (error.claim === 'aud') return 'issued for another audience';
    return 'malformed';
  }
  if (error instanceof errors.JWKSNoMatchingKey) return 'signed with an unknown key';
  if (error instanceof errors.JOSEAlgNotAllowed || error instanceof errors.JOSENotSupported) return 'signed with a refused algorithm';
  if (error instanceof errors.JWSSignatureVerificationFailed) return 'bad signature';
  return 'malformed';
}

const RSA_MIN_BITS = 2048;
const RSA_MAX_BITS = 4096;

/** An RSA key outside 2048 to 4096 bits is no candidate, as in the crate. */
function hasAcceptedSize(key: JWK): boolean {
  if (key.kty !== 'RSA') return true;
  if (typeof key.n !== 'string') return false;
  const modulus = Buffer.from(key.n, 'base64url');
  const start = modulus.findIndex((byte) => byte !== 0);
  if (start === -1) return false;
  const bits = (modulus.length - start - 1) * 8 + (32 - Math.clz32(modulus[start]!));
  return bits >= RSA_MIN_BITS && bits <= RSA_MAX_BITS;
}

function isKeySet(value: unknown): value is JSONWebKeySet {
  return (
    typeof value === 'object' &&
    value !== null &&
    Array.isArray((value as { keys?: unknown }).keys) &&
    (value as { keys: unknown[] }).keys.every((key) => typeof key === 'object' && key !== null)
  );
}
