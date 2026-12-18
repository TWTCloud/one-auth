import { exportJWK, generateKeyPair, SignJWT, type JWK } from 'jose';

type PrivateKey = Awaited<ReturnType<typeof generateKeyPair>>['privateKey'];

/** A provider's signing key, with the public half it publishes. */
export interface SigningKey {
  kid: string;
  alg: string;
  privateKey: PrivateKey;
  publicJwk: JWK;
}

export async function generateSigningKey(kid: string, alg = 'RS256'): Promise<SigningKey> {
  const { privateKey, publicKey } = await generateKeyPair(alg, { extractable: true });
  return { kid, alg, privateKey, publicJwk: { ...(await exportJWK(publicKey)), kid, alg, use: 'sig' } };
}

let signing: Promise<SigningKey> | undefined;
let forged: Promise<SigningKey> | undefined;
let other: Promise<SigningKey> | undefined;

/** The provider's key, `test-key`, generated once per process. */
export function signingKey(): Promise<SigningKey> {
  signing ??= generateSigningKey('test-key');
  return signing;
}

/** Another key with the same ID, as a forger would use. */
export function forgedKey(): Promise<SigningKey> {
  forged ??= generateSigningKey('test-key');
  return forged;
}

/** A key the provider rotates to, `rotated-key`. */
export function otherSigningKey(): Promise<SigningKey> {
  other ??= generateSigningKey('rotated-key');
  return other;
}

/** The JSON key set publishing the public half of `keys`. */
export function jwks(keys: SigningKey[]): string {
  return JSON.stringify({ keys: keys.map((key) => key.publicJwk) });
}

/** Claims valid for ten minutes, with an email. */
export function claims(issuer: string, audience: string, subject: string): Record<string, unknown> {
  const now = Math.floor(Date.now() / 1000);
  return { iss: issuer, aud: audience, sub: subject, iat: now, exp: now + 600, email: 'Jane.Doe@Example.test' };
}

/** Signs `claims` with the key's algorithm, RS256 by default. */
export async function sign(claims: Record<string, unknown>, key: SigningKey): Promise<string> {
  return new SignJWT(claims).setProtectedHeader({ alg: key.alg, kid: key.kid, typ: 'JWT' }).sign(key.privateKey);
}

/** The same claims with `"alg": "none"` and no signature. */
export function unsigned(claims: Record<string, unknown>): string {
  const encode = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url');
  return `${encode({ alg: 'none', typ: 'JWT' })}.${encode(claims)}.`;
}
