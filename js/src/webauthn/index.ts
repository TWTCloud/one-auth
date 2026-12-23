/**
 * Security keys and passkeys: the server side of WebAuthn registration and sign-in. Accounts,
 * storage of credentials and pending ceremonies, and sessions stay in the application.
 */
import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
  type AuthenticationResponseJSON,
  type AuthenticatorTransport,
  type PublicKeyCredentialCreationOptionsJSON,
  type PublicKeyCredentialRequestOptionsJSON,
  type RegistrationResponseJSON,
} from '@simplewebauthn/server';
import {
  cose,
  decodeAttestationObject,
  decodeCredentialPublicKey,
  parseAuthenticatorData,
} from '@simplewebauthn/server/helpers';
import { createHash } from 'node:crypto';
import { isIP } from 'node:net';

import { OneAuthError } from '../error.ts';
import type { WebAuthnSettings } from '../settings.ts';

export interface WebAuthnUser {
  /**
   * Base64url of up to 64 random bytes, the same for all the account's credentials. Never an
   * email address or a readable identifier: authenticators keep it.
   */
  handle: string;
  /** Shown by the authenticator to tell accounts apart, such as the email address. */
  name: string;
  displayName: string;
}

/**
 * A credential to store with the account, as it is. It is opaque: only `id`, the credential ID,
 * and `userVerified`, whether it may sign in without a password, are meant to be read.
 */
export interface CredentialRecord {
  version: 1;
  id: string;
  publicKey: string;
  signCount: number;
  userHandle: string;
  userVerified: boolean;
  transports: string[];
}

/**
 * A ceremony waiting for its response. It is a secret: keep it server-side, under a key only this
 * browser's `__Host-` cookie carries, and delete it in the same step that reads it. Sealed in the
 * cookie itself, it could be replayed.
 */
export interface PendingCeremony {
  ceremony: 'registration' | 'second_factor' | 'passwordless';
  challenge: string;
  /** Seconds since the epoch. */
  started_at: number;
  /** The account's, except in a passwordless ceremony, which does not know it yet. */
  user_handle?: string;
  /** Registration refuses these; a second factor accepts only these. */
  credentials?: string[];
}

export interface Ceremony<Options> {
  /** For `navigator.credentials.create()` or `get()`, as JSON. */
  options: Options;
  pending: PendingCeremony;
}

// ES256 and RS256.
const ALGORITHMS = [-7, -257];
const SECONDS = 300;
// The most a credential ID may take, in bytes (WebAuthn, registration).
const MAX_ID_BYTES = 1023;

export class WebAuthn {
  readonly #settings: Required<WebAuthnSettings>;
  readonly #rpIdHash: Buffer;

  private constructor(settings: Required<WebAuthnSettings>) {
    this.#settings = settings;
    this.#rpIdHash = createHash('sha256').update(settings.rpId).digest();
  }

  /** Checks the settings. */
  static create(settings: WebAuthnSettings): WebAuthn {
    if (!isDomain(settings.rpId)) {
      fail('auth.local.webauthn.rp_id', 'must be a domain name, such as example.com');
    }
    if (settings.origins.length === 0) {
      fail('auth.local.webauthn.origins', 'is missing');
    }
    if (!settings.origins.every(isOrigin)) {
      fail('auth.local.webauthn.origins', 'must only hold HTTPS origins, or HTTP to localhost, without a path');
    }
    return new WebAuthn({ ...settings, rpName: settings.rpName ?? settings.rpId });
  }

  /** Asks for a new credential. `existing`, the account's records, are not registered twice. */
  async startRegistration(
    user: WebAuthnUser,
    existing: readonly CredentialRecord[] = [],
  ): Promise<Ceremony<PublicKeyCredentialCreationOptionsJSON>> {
    const options = await generateRegistrationOptions({
      rpID: this.#settings.rpId,
      rpName: this.#settings.rpName,
      userID: new Uint8Array(Buffer.from(user.handle, 'base64url')),
      userName: user.name,
      userDisplayName: user.displayName,
      timeout: SECONDS * 1000,
      attestationType: 'none',
      authenticatorSelection: { residentKey: 'preferred', userVerification: 'preferred' },
      supportedAlgorithmIDs: ALGORITHMS,
      excludeCredentials: existing.map(descriptor),
    });
    const bound = { user_handle: user.handle, credentials: existing.map((record) => record.id) };
    return { options, pending: this.#pending('registration', options.challenge, bound) };
  }

  /** Verifies the new credential, and returns the record to store. */
  async finishRegistration(pending: PendingCeremony, response: unknown): Promise<CredentialRecord> {
    if (pending.ceremony !== 'registration' || pending.user_handle === undefined) {
      refuse('the response is for another ceremony');
    }
    checkAge(pending);
    const { id, data } = credential(response, ['clientDataJSON', 'attestationObject']);
    this.#checkClientData(data.clientDataJSON!, 'webauthn.create', pending);

    const authData = decoding(() => {
      const attestation = decodeAttestationObject(bytes(data.attestationObject!));
      const parsed = parseAuthenticatorData(attestation.get('authData'));
      return { parsed, algorithm: decodeCredentialPublicKey(parsed.credentialPublicKey!).get(cose.COSEKEYS.alg) };
    });
    this.#checkAuthenticatorData(authData.parsed, false);
    if (!ALGORITHMS.includes(authData.algorithm as number)) {
      refuse('the algorithm is not allowed');
    }

    const verification = await verifyRegistrationResponse({
      response: response as RegistrationResponseJSON,
      expectedChallenge: pending.challenge,
      expectedOrigin: this.#settings.origins,
      expectedRPID: this.#settings.rpId,
      requireUserVerification: false,
      supportedAlgorithmIDs: ALGORITHMS,
    }).catch(() => refuse('the response is malformed'));
    if (!verification.verified) {
      refuse('the response is malformed');
    }
    const info = verification.registrationInfo;
    // The library takes the ID the response announces; only the one the key attested is stored.
    if (info.credential.id !== id || bytes(id).length > MAX_ID_BYTES) {
      refuse('the response is malformed');
    }
    if (pending.credentials?.includes(id)) {
      refuse('the credential is already registered');
    }
    const transports: unknown = info.credential.transports ?? [];
    if (!Array.isArray(transports) || !transports.every((transport) => typeof transport === 'string')) {
      refuse('the response is malformed');
    }
    return {
      version: 1,
      id,
      publicKey: Buffer.from(info.credential.publicKey).toString('base64url'),
      signCount: info.credential.counter,
      userHandle: pending.user_handle,
      userVerified: info.userVerified,
      transports: transports as string[],
    };
  }

  /** Asks for one of these credentials, as a second factor of a known account. */
  async startAuthentication(
    records: readonly CredentialRecord[],
  ): Promise<Ceremony<PublicKeyCredentialRequestOptionsJSON>> {
    const userHandle = records[0]?.userHandle;
    if (userHandle === undefined || records.some((record) => record.userHandle !== userHandle)) {
      refuse("the credential is not one of the account's");
    }
    const options = await generateAuthenticationOptions({
      rpID: this.#settings.rpId,
      allowCredentials: records.map(descriptor),
      userVerification: 'preferred',
      timeout: SECONDS * 1000,
    });
    const bound = { user_handle: userHandle, credentials: records.map((record) => record.id) };
    return { options, pending: this.#pending('second_factor', options.challenge, bound) };
  }

  /** Asks for any discoverable credential, to sign in without a password. */
  async startPasswordless(): Promise<Ceremony<PublicKeyCredentialRequestOptionsJSON>> {
    const options = await generateAuthenticationOptions({
      rpID: this.#settings.rpId,
      userVerification: 'required',
      timeout: SECONDS * 1000,
    });
    return { options, pending: this.#pending('passwordless', options.challenge, {}) };
  }

  /**
   * The credential a sign-in response claims, to find its record before `finishAuthentication`.
   * Nothing is verified yet.
   */
  identify(response: unknown): { credentialId: string; userHandle?: string } {
    const { id, data } = credential(response, ['clientDataJSON', 'authenticatorData', 'signature']);
    return data.userHandle === undefined ? { credentialId: id } : { credentialId: id, userHandle: data.userHandle };
  }

  /**
   * Verifies a sign-in with the stored record of the credential it names, and returns the record
   * to store instead.
   */
  async finishAuthentication(
    pending: PendingCeremony,
    response: unknown,
    record: CredentialRecord,
  ): Promise<CredentialRecord> {
    if (pending.ceremony !== 'second_factor' && pending.ceremony !== 'passwordless') {
      refuse('the response is for another ceremony');
    }
    checkAge(pending);
    if (record.version !== 1) {
      refuse('the stored credential cannot be read');
    }
    const passwordless = pending.ceremony === 'passwordless';
    const { id, data } = credential(response, ['clientDataJSON', 'authenticatorData', 'signature']);
    // The record comes from the application's lookup: an ID stored twice must not let another
    // account's key answer for this one.
    const listed = pending.credentials?.includes(id) === true && record.userHandle === pending.user_handle;
    if (id !== record.id || (!passwordless && !listed)) {
      refuse("the credential is not one of the account's");
    }
    // Whoever steals a key without a PIN could set one: only a credential whose owner was
    // verified when registering it may replace the password.
    if (passwordless && !record.userVerified) {
      refuse('the credential was registered without verification');
    }
    if (data.userHandle === undefined ? passwordless : data.userHandle !== record.userHandle) {
      refuse("the credential is not one of the account's");
    }
    this.#checkClientData(data.clientDataJSON!, 'webauthn.get', pending);
    const parsed = decoding(() => parseAuthenticatorData(bytes(data.authenticatorData!)));
    this.#checkAuthenticatorData(parsed, passwordless);

    const verification = await verifyAuthenticationResponse({
      response: response as AuthenticationResponseJSON,
      expectedChallenge: pending.challenge,
      expectedOrigin: this.#settings.origins,
      expectedRPID: this.#settings.rpId,
      requireUserVerification: passwordless,
      // The counter is judged below: an unsigned response must not look like a cloned key.
      credential: { id: record.id, publicKey: bytes(record.publicKey), counter: 0 },
    }).catch(() => refuse('the signature is invalid'));
    if (!verification.verified) {
      refuse('the signature is invalid');
    }
    const counter = verification.authenticationInfo.newCounter;
    if ((counter > 0 || record.signCount > 0) && counter <= record.signCount) {
      refuse('the signature counter did not increase');
    }
    return { ...record, signCount: counter };
  }

  #pending(
    ceremony: PendingCeremony['ceremony'],
    challenge: string,
    bound: Pick<PendingCeremony, 'user_handle' | 'credentials'>,
  ): PendingCeremony {
    return { ceremony, challenge, started_at: now(), ...bound };
  }

  // The same checks as the libraries', made first so that the crate and the package give the same
  // reason for the same response.
  #checkClientData(encoded: string, type: string, pending: PendingCeremony): void {
    const data = decoding(() => object(JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8'))));
    if (data.type !== type) refuse('the response is for another ceremony');
    if (data.challenge !== pending.challenge) refuse('the challenge does not match');
    if (data.crossOrigin !== undefined && typeof data.crossOrigin !== 'boolean') refuse('the response is malformed');
    if (data.crossOrigin === true || data.topOrigin !== undefined) refuse('cross-origin use is refused');
    if (!this.#settings.origins.includes(data.origin as string)) refuse('the origin is not allowed');
  }

  #checkAuthenticatorData(data: ReturnType<typeof parseAuthenticatorData>, verified: boolean): void {
    if (!this.#rpIdHash.equals(data.rpIdHash)) refuse('the relying party ID does not match');
    if (!data.flags.up) refuse('the person was not present');
    if (verified && !data.flags.uv) refuse('the person was not verified');
  }
}

function descriptor(record: CredentialRecord): { id: string; transports: AuthenticatorTransport[] } {
  return { id: record.id, transports: record.transports as AuthenticatorTransport[] };
}

/** The credential ID and the string fields of a response, or a refusal. */
function credential(
  response: unknown,
  required: readonly string[],
): { id: string; data: Record<string, string | undefined> } {
  const root = object(response);
  const data = object(root.response);
  const { id, rawId, type } = root;
  if (typeof id !== 'string' || id === '' || rawId !== id || type !== 'public-key') {
    refuse('the response is malformed');
  }
  if (!required.every((name) => typeof data[name] === 'string')) {
    refuse('the response is malformed');
  }
  if (data.userHandle !== undefined && data.userHandle !== null && typeof data.userHandle !== 'string') {
    refuse('the response is malformed');
  }
  return { id, data: { ...data, userHandle: data.userHandle ?? undefined } as Record<string, string | undefined> };
}

function object(value: unknown): Record<string, unknown> {
  if (typeof value !== 'object' || value === null) refuse('the response is malformed');
  return value as Record<string, unknown>;
}

function decoding<T>(decode: () => T): T {
  try {
    return decode();
  } catch {
    return refuse('the response is malformed');
  }
}

function bytes(encoded: string): Uint8Array<ArrayBuffer> {
  return new Uint8Array(Buffer.from(encoded, 'base64url'));
}

function checkAge(pending: PendingCeremony): void {
  if (now() - pending.started_at > SECONDS) throw new OneAuthError('ceremony_expired');
}

function now(): number {
  return Math.floor(Date.now() / 1000);
}

function isDomain(value: string): boolean {
  return URL.parse(`https://${value}`)?.hostname === value && isIP(value) === 0;
}

function isOrigin(value: string): boolean {
  const url = URL.parse(value);
  if (url === null || url.origin !== value) return false;
  return url.protocol === 'https:' || (url.protocol === 'http:' && url.hostname === 'localhost');
}

function refuse(reason: string): never {
  throw new OneAuthError('invalid_credential', { reason });
}

function fail(setting: string, problem: string): never {
  throw new OneAuthError('settings', { setting, problem });
}
