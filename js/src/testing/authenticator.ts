/**
 * A software authenticator: it answers the options of a ceremony as a browser and its security
 * key would, so that an application can test its sign-in without either.
 */
import { createHash, generateKeyPairSync, randomBytes, sign, type KeyObject } from 'node:crypto';
import type {
  AuthenticationResponseJSON,
  AuthenticatorTransport,
  PublicKeyCredentialCreationOptionsJSON,
  PublicKeyCredentialRequestOptionsJSON,
  RegistrationResponseJSON,
} from '@simplewebauthn/server';
import { isoCBOR } from '@simplewebauthn/server/helpers';

/** What one response does differently from a correct one, to test refusals. */
export interface CeremonyChange {
  origin?: string;
  rpId?: string;
  challenge?: string;
  type?: string;
  crossOrigin?: boolean | string;
  topOrigin?: string;
  /** The transports a registration announces, instead of `['internal']`. */
  transports?: unknown;
  /** The length in bytes of a new credential ID, instead of 32. */
  idLength?: number;
  userPresent?: boolean;
  userVerified?: boolean;
  /** The signature counter to send, instead of the next one. */
  counter?: number;
  badSignature?: boolean;
  /** `null` sends none. */
  userHandle?: string | null;
  /** Answer with this credential, instead of one the options allow, or create it under this ID. */
  credentialId?: string;
}

export interface MockAuthenticatorOptions {
  /** The origin of the page that asks, such as `https://app.example.test`. */
  origin: string;
  /** Whether the person is verified, by PIN or biometry. `true` by default. */
  userVerification?: boolean;
  algorithm?: 'ES256' | 'RS256' | 'ES384';
}

interface Held {
  privateKey: KeyObject;
  publicKey: Uint8Array;
  userHandle: string;
  rpId: string;
  counter: number;
}

const ALGORITHMS = { ES256: -7, ES384: -35, RS256: -257 } as const;

export class MockAuthenticator {
  readonly #options: MockAuthenticatorOptions;
  readonly #held = new Map<string, Held>();

  constructor(options: MockAuthenticatorOptions) {
    this.#options = options;
  }

  create(options: PublicKeyCredentialCreationOptionsJSON, change: CeremonyChange = {}): RegistrationResponseJSON {
    const id =
      change.credentialId === undefined
        ? randomBytes(change.idLength ?? 32)
        : Buffer.from(change.credentialId, 'base64url');
    const { privateKey, publicKey } = keyPair(this.#options.algorithm ?? 'ES256');
    const rpId = change.rpId ?? options.rp.id ?? '';
    const counter = change.counter ?? 0;
    this.#held.set(id.toString('base64url'), { privateKey, publicKey, userHandle: options.user.id, rpId, counter });

    const authData = Buffer.concat([
      this.#authenticatorData(rpId, counter, change, 0x40),
      Buffer.alloc(16),
      uint16(id.length),
      id,
      publicKey,
    ]);
    const attestationObject = isoCBOR.encode(
      new Map<string, unknown>([
        ['fmt', 'none'],
        ['attStmt', new Map()],
        ['authData', new Uint8Array(authData)],
      ]) as never,
    );
    return {
      id: id.toString('base64url'),
      rawId: id.toString('base64url'),
      type: 'public-key',
      clientExtensionResults: {},
      response: {
        clientDataJSON: this.#clientData('webauthn.create', options.challenge, change).toString('base64url'),
        attestationObject: Buffer.from(attestationObject).toString('base64url'),
        transports: (change.transports ?? ['internal']) as AuthenticatorTransport[],
      },
    };
  }

  get(options: PublicKeyCredentialRequestOptionsJSON, change: CeremonyChange = {}): AuthenticationResponseJSON {
    const allowed = options.allowCredentials?.map((credential) => credential.id);
    const id = change.credentialId ?? (allowed?.length ? allowed.find((one) => this.#held.has(one)) : [...this.#held.keys()][0]);
    const held = id === undefined ? undefined : this.#held.get(id);
    if (id === undefined || held === undefined) {
      throw new Error('the mock authenticator holds no credential these options allow');
    }
    held.counter = change.counter ?? held.counter + 1;
    const authData = this.#authenticatorData(change.rpId ?? options.rpId ?? held.rpId, held.counter, change, 0);
    const clientData = this.#clientData('webauthn.get', options.challenge, change);
    const signed = Buffer.concat([authData, createHash('sha256').update(clientData).digest()]);
    const signature = sign(this.#options.algorithm === 'ES384' ? 'sha384' : 'sha256', signed, held.privateKey);
    if (change.badSignature) {
      signature[signature.length - 1]! ^= 0xff;
    }
    const userHandle = change.userHandle === undefined ? held.userHandle : change.userHandle;
    return {
      id,
      rawId: id,
      type: 'public-key',
      clientExtensionResults: {},
      response: {
        clientDataJSON: clientData.toString('base64url'),
        authenticatorData: authData.toString('base64url'),
        signature: signature.toString('base64url'),
        ...(userHandle === null ? {} : { userHandle }),
      },
    };
  }

  #clientData(type: string, challenge: string, change: CeremonyChange): Buffer {
    return Buffer.from(
      JSON.stringify({
        type: change.type ?? type,
        challenge: change.challenge ?? challenge,
        origin: change.origin ?? this.#options.origin,
        crossOrigin: change.crossOrigin ?? false,
        topOrigin: change.topOrigin,
      }),
    );
  }

  // rpIdHash, flags, signature counter: the first 37 bytes of every authenticator data.
  #authenticatorData(rpId: string, counter: number, change: CeremonyChange, extraFlags: number): Buffer {
    const present = change.userPresent ?? true;
    const verified = change.userVerified ?? this.#options.userVerification ?? true;
    const flags = (present ? 0x01 : 0) | (verified ? 0x04 : 0) | extraFlags;
    const count = Buffer.alloc(4);
    count.writeUInt32BE(counter);
    return Buffer.concat([createHash('sha256').update(rpId).digest(), Buffer.from([flags]), count]);
  }
}

function uint16(value: number): Buffer {
  const bytes = Buffer.alloc(2);
  bytes.writeUInt16BE(value);
  return bytes;
}

/** The key pair, its public half as the COSE key a security key sends. */
function keyPair(algorithm: keyof typeof ALGORITHMS): { privateKey: KeyObject; publicKey: Uint8Array } {
  const { privateKey, publicKey } =
    algorithm === 'RS256'
      ? generateKeyPairSync('rsa', { modulusLength: 2048 })
      : generateKeyPairSync('ec', { namedCurve: algorithm === 'ES256' ? 'P-256' : 'P-384' });
  const jwk = publicKey.export({ format: 'jwk' });
  const bytes = (value: string | undefined) => new Uint8Array(Buffer.from(value ?? '', 'base64url'));
  const cose = new Map<number, number | Uint8Array>(
    algorithm === 'RS256'
      ? [
          [1, 3],
          [3, ALGORITHMS[algorithm]],
          [-1, bytes(jwk.n)],
          [-2, bytes(jwk.e)],
        ]
      : [
          [1, 2],
          [3, ALGORITHMS[algorithm]],
          [-1, algorithm === 'ES256' ? 1 : 2],
          [-2, bytes(jwk.x)],
          [-3, bytes(jwk.y)],
        ],
  );
  return { privateKey, publicKey: new Uint8Array(isoCBOR.encode(cose as never)) };
}
