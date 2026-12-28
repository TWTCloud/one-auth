import { OneAuthError } from '../error.ts';
import { getJson, isAcceptable, isLoopback, type Fetch } from '../fetch.ts';
import { KeyCache } from '../keys.ts';
import { Attempts } from '../retry.ts';
import { DEFAULT_MICROSOFT_ISSUER, discoveryIssuer, microsoftAuthority, type Authority } from './microsoft.ts';

const MAX_AGE_MS = 24 * 60 * 60 * 1000;

/** What the package uses of a provider's discovery document, checked, with the cache of the keys it names. */
export interface Discovered {
  /** The document's `issuer`, which may differ from the configured one by a trailing slash. */
  issuer: string;
  microsoft: Authority | undefined;
  authorizationEndpoint: string;
  tokenEndpoint: string;
  userinfoEndpoint?: string;
  /** `token_endpoint_auth_methods_supported`, when the document has it. */
  tokenAuthMethods?: string[];
  /** The provider announces RFC 9207: the callback must name it in `iss`. */
  requiresIssuer: boolean;
  keys: KeyCache;
  at: number;
}

/**
 * Reads `{issuer}/.well-known/openid-configuration`, keeps it for a day, and keeps the last good
 * document serving while the provider fails. Concurrent callers share a fetch in flight.
 */
export class Discovery {
  readonly issuer: string;
  readonly microsoft: Authority | undefined;
  readonly #loopback: boolean;
  readonly #fetch: Fetch;
  readonly #attempts = new Attempts();
  #discovered: Discovered | undefined;
  #inFlight: Promise<Discovered> | undefined;

  constructor(issuer: string, setting: string, fetch: Fetch, microsoft?: Authority) {
    const trimmed = issuer.trim();
    const url = URL.parse(trimmed);
    if (
      url === null ||
      !isAcceptable(url, true) ||
      url.username !== '' ||
      url.password !== '' ||
      url.search !== '' ||
      url.hash !== '' ||
      trimmed.includes('?') ||
      trimmed.includes('#')
    ) {
      throw new OneAuthError('settings', { setting, problem: 'must be an HTTPS URL' });
    }
    this.issuer = trimmed;
    this.microsoft = microsoft;
    this.#loopback = isLoopback(url);
    this.#fetch = fetch;
  }

  static microsoft(issuer: string | undefined, setting: string, fetch: Fetch): Discovery {
    const url = issuer?.trim() ?? DEFAULT_MICROSOFT_ISSUER;
    return new Discovery(url, setting, fetch, microsoftAuthority(url, setting));
  }

  async get(): Promise<Discovered> {
    const now = Date.now();
    const stale = this.#discovered;
    if (stale !== undefined) {
      if (now - stale.at < MAX_AGE_MS || this.#inFlight !== undefined || !this.#attempts.startRefresh(now)) {
        return stale;
      }
      return this.#load(now, stale).catch(() => stale);
    }
    if (this.#inFlight !== undefined) {
      return this.#inFlight;
    }
    this.#attempts.startFirst(now, 'discovery');
    return this.#load(now, undefined);
  }

  /** Pretends the document was read, and every attempt made, `ms` earlier. For tests. */
  backdate(ms: number): void {
    if (this.#discovered !== undefined) this.#discovered.at -= ms;
    this.#attempts.backdate(ms);
  }

  #load(now: number, previous: Discovered | undefined): Promise<Discovered> {
    this.#inFlight = this.#read(previous)
      .then(
        (discovered) => {
          this.#discovered = discovered;
          return discovered;
        },
        (error: unknown) => {
          this.#attempts.failed(now);
          throw error;
        },
      )
      .finally(() => {
        this.#inFlight = undefined;
      });
    return this.#inFlight;
  }

  async #read(previous: Discovered | undefined): Promise<Discovered> {
    const unreadable = () => new OneAuthError('unreadable', { step: 'discovery' });
    const base = this.issuer.endsWith('/') ? this.issuer : `${this.issuer}/`;
    const document = await getJson(this.#fetch, 'discovery', `${base}.well-known/openid-configuration`, {
      accept: 'application/json',
    });
    if (typeof document !== 'object' || document === null || Array.isArray(document)) {
      throw unreadable();
    }
    const metadata = document as Record<string, unknown>;
    const issuer = metadata.issuer;
    if (typeof issuer !== 'string') {
      throw unreadable();
    }
    const matches = this.microsoft === undefined
      ? sameIssuer(issuer, this.issuer)
      : issuer === discoveryIssuer(this.microsoft);
    if (!matches) {
      throw new OneAuthError('issuer_mismatch');
    }
    const endpoint = (value: unknown): string => {
      if (typeof value !== 'string' || URL.parse(value) === null) throw unreadable();
      return value;
    };
    const authorizationEndpoint = endpoint(metadata.authorization_endpoint);
    const tokenEndpoint = endpoint(metadata.token_endpoint);
    const keysUrl = endpoint(metadata.jwks_uri);
    // `null` is absent, as for every optional field of the crate.
    const userinfoEndpoint = metadata.userinfo_endpoint == null ? undefined : endpoint(metadata.userinfo_endpoint);
    const methods = metadata.token_endpoint_auth_methods_supported ?? undefined;
    if (methods !== undefined && !(Array.isArray(methods) && methods.every((method) => typeof method === 'string'))) {
      throw unreadable();
    }
    const urls = [authorizationEndpoint, tokenEndpoint, keysUrl, userinfoEndpoint];
    if (urls.some((url) => url !== undefined && !isAcceptable(new URL(url), this.#loopback))) {
      throw new OneAuthError('insecure_url', { step: 'discovery' });
    }
    const discovered: Discovered = {
      issuer,
      microsoft: this.microsoft,
      authorizationEndpoint,
      tokenEndpoint,
      requiresIssuer: metadata.authorization_response_iss_parameter_supported === true,
      keys: previous?.keys.url === keysUrl ? previous.keys : new KeyCache(keysUrl, this.#fetch),
      at: Date.now(),
    };
    if (userinfoEndpoint !== undefined) discovered.userinfoEndpoint = userinfoEndpoint;
    if (methods !== undefined) discovered.tokenAuthMethods = methods;
    return discovered;
  }
}

export function sameIssuer(discovered: string, configured: string): boolean {
  return discovered === configured || discovered === `${configured}/` || configured === `${discovered}/`;
}
