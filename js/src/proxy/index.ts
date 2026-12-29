import { OneAuthError } from '../error.ts';
import type { Fetch } from '../fetch.ts';
import type { Identity } from '../identity.ts';
import type { KeyCache } from '../keys.ts';
import { parseAddress, type Network } from '../networks.ts';
import type { ProxySettings } from '../settings.ts';
import { CloudflareAccess } from './cloudflare.ts';
import { headerValues, type HeadersInput } from './headers.ts';

export type { HeadersInput } from './headers.ts';

/** The issuer of identities a trusted proxy declares in a header. */
export const PROXY_ISSUER = 'proxy';

const MAX_HEADER_LENGTH = 256;
const NETWORKS = 'auth.proxy.trusted_networks';
const HEADER_NAME = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
// Control characters, as Rust's char::is_control, and the comma that joins repeated values.
const FORBIDDEN_IN_VALUE = /[\u0000-\u001f\u007f-\u009f,]/;
const ONE_CHARACTER_PER_BYTE = /^[\u0000-\u00ff]*$/;
const UTF8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

interface TrustedNetwork {
  family: 4 | 6;
  value: bigint;
  prefix: number;
}

let cloudflareOf: (proxy: Proxy) => CloudflareAccess | undefined;

/** Proxy mode: the identity a trusted proxy declares, or Cloudflare Access's signed token. */
export class Proxy {
  readonly #networks: TrustedNetwork[];
  readonly #userHeader: string | undefined;
  readonly #emailHeader: string | undefined;
  readonly #assumeEmailVerified: boolean;
  readonly #cloudflareAccess: CloudflareAccess | undefined;

  static {
    cloudflareOf = (proxy) => proxy.#cloudflareAccess;
  }

  private constructor(
    networks: TrustedNetwork[],
    userHeader: string | undefined,
    emailHeader: string | undefined,
    assumeEmailVerified: boolean,
    cloudflareAccess: CloudflareAccess | undefined,
  ) {
    this.#networks = networks;
    this.#userHeader = userHeader;
    this.#emailHeader = emailHeader;
    this.#assumeEmailVerified = assumeEmailVerified;
    this.#cloudflareAccess = cloudflareAccess;
  }

  /** Checks the settings. `fetch` replaces the global `fetch` for Cloudflare's keys. */
  static create(settings: ProxySettings, options: { fetch?: Fetch } = {}): Proxy {
    const networks = settings.trustedNetworks.map(checkedNetwork);
    const userHeader = headerName(settings.userHeader, 'auth.proxy.user_header');
    const emailHeader = headerName(settings.emailHeader, 'auth.proxy.email_header');
    if (networks.length > 0 && userHeader === undefined) {
      throw new OneAuthError('settings', { setting: 'auth.proxy.user_header', problem: 'is required with trusted_networks' });
    }
    if (networks.length === 0 && userHeader !== undefined) {
      throw new OneAuthError('settings', { setting: NETWORKS, problem: 'is required with user_header' });
    }
    if (emailHeader !== undefined && userHeader === undefined) {
      throw new OneAuthError('settings', { setting: 'auth.proxy.user_header', problem: 'is required with email_header' });
    }
    const cloudflareAccess =
      settings.cloudflareAccess === undefined
        ? undefined
        : new CloudflareAccess(settings.cloudflareAccess, options.fetch ?? globalThis.fetch);
    return new Proxy(networks, userHeader, emailHeader, settings.assumeEmailVerified, cloudflareAccess);
  }

  isEnabled(): boolean {
    return this.#userHeader !== undefined || this.#cloudflareAccess !== undefined;
  }

  /**
   * The identity of a request: Cloudflare Access's token when there is one, otherwise the header
   * of a trusted peer. `peer` is the address of the TCP peer, such as `req.socket.remoteAddress`,
   * never a forwarded address.
   */
  async authenticate(peer: string | undefined, headers: HeadersInput): Promise<Identity | null> {
    const identity = await this.#cloudflareAccess?.identity(headers, this.#assumeEmailVerified);
    return identity ?? this.headerIdentity(peer, headers);
  }

  /** The identity in the user header, when the peer is in a trusted network; `null` otherwise. */
  headerIdentity(peer: string | undefined, headers: HeadersInput): Identity | null {
    if (this.#userHeader === undefined || peer === undefined) {
      return null;
    }
    const address = canonicalAddress(peer);
    if (address === undefined || !this.#networks.some((network) => contains(network, address))) {
      return null;
    }
    const subject = headerValue(headers, this.#userHeader);
    if (subject === undefined) {
      return null;
    }
    const email = this.#emailHeader === undefined ? undefined : headerValue(headers, this.#emailHeader)?.toLowerCase();
    const identity: Identity = {
      issuer: PROXY_ISSUER,
      subject,
      emailVerified: email !== undefined && this.#assumeEmailVerified,
    };
    if (email !== undefined) identity.email = email;
    return identity;
  }
}

/** The key cache of Cloudflare Access, for tests. Not exported by the package. */
export function cloudflareKeysOf(proxy: Proxy): KeyCache {
  const access = cloudflareOf(proxy);
  if (access === undefined) {
    throw new Error('this proxy has no Cloudflare Access');
  }
  return access.keys;
}

function checkedNetwork(network: Network): TrustedNetwork {
  const address = parseAddress(network.address);
  const bits = network.family === 4 ? 32 : 128;
  if (
    address === undefined || address.family !== network.family ||
    !Number.isInteger(network.prefix) || network.prefix < 0 || network.prefix > bits
  ) {
    throw new OneAuthError('settings', { setting: NETWORKS, problem: 'has an invalid network' });
  }
  if (network.prefix === 0) {
    throw new OneAuthError('settings', {
      setting: NETWORKS,
      problem: 'must not contain a /0 network, which would trust every address',
    });
  }
  // 192.0.2.7/24 trusts the whole /24: more likely a typo for /32 than a wish.
  if (address.value & ((1n << BigInt(bits - network.prefix)) - 1n)) {
    throw new OneAuthError('settings', {
      setting: NETWORKS,
      problem: 'must not set host bits, as in 192.0.2.7/24: write the network or a single address',
    });
  }
  // Peers are compared in IPv4 form, which an IPv4-mapped network never matches.
  if (network.family === 6 && address.value >> 32n === 0xffffn) {
    throw new OneAuthError('settings', { setting: NETWORKS, problem: 'must write IPv4 networks in IPv4 form' });
  }
  return { family: network.family, value: address.value, prefix: network.prefix };
}

/** The peer's address, an IPv4-mapped IPv6 address in IPv4 form; `undefined` when it is not an address. */
function canonicalAddress(peer: string): { family: 4 | 6; value: bigint } | undefined {
  const address = parseAddress(peer);
  if (address === undefined) return undefined;
  if (address.family === 6 && address.value >> 32n === 0xffffn) {
    return { family: 4, value: address.value & 0xffff_ffffn };
  }
  return { family: address.family, value: address.value };
}

function contains(network: TrustedNetwork, address: { family: 4 | 6; value: bigint }): boolean {
  if (network.family !== address.family) return false;
  const shift = BigInt((network.family === 4 ? 32 : 128) - network.prefix);
  return network.value >> shift === address.value >> shift;
}

function headerName(name: string | undefined, setting: string): string | undefined {
  if (name === undefined) return undefined;
  if (!HEADER_NAME.test(name)) {
    throw new OneAuthError('settings', { setting, problem: 'is not a valid header name' });
  }
  return name.toLowerCase();
}

function headerValue(headers: HeadersInput, name: string): string | undefined {
  const values = headerValues(headers, name);
  const [text] = values;
  if (text === undefined) {
    return undefined;
  }
  if (values.length > 1) {
    throw new OneAuthError('malformed_header');
  }
  if (text === '') {
    return undefined;
  }
  // Node and Web headers give one character per byte received; the crate reads these bytes as UTF-8.
  if (text.length > MAX_HEADER_LENGTH || !ONE_CHARACTER_PER_BYTE.test(text)) {
    throw new OneAuthError('malformed_header');
  }
  let decoded: string;
  try {
    decoded = UTF8.decode(Buffer.from(text, 'latin1'));
  } catch {
    throw new OneAuthError('malformed_header');
  }
  if (decoded.trim() !== decoded || FORBIDDEN_IN_VALUE.test(decoded)) {
    throw new OneAuthError('malformed_header');
  }
  return decoded;
}
