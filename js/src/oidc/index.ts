import { readFile } from 'node:fs/promises';

import * as client from 'openid-client';

import { OneAuthError } from '../error.ts';
import { guardedFetch, isAcceptable, type Fetch } from '../fetch.ts';
import type { Identity } from '../identity.ts';
import type { OidcSettings, ProviderSettings } from '../settings.ts';
import { Discovery, type Discovered } from './discovery.ts';
import { Github } from './github.ts';

const MAX_NAME_LENGTH = 32;
const REAUTHENTICATION_MAX_AGE_S = 60;

export interface ProviderInfo {
  name: string;
  /** Text of the sign-in button. */
  label: string;
}

export interface BeginOptions {
  /** The subject of the person signed in, to make them sign in again before a sensitive change. */
  reauthenticate?: string;
  /** A value of the application's, carried through the round trip and given back in `Login.data`. */
  data?: string;
}

export interface Begin {
  authorizationUrl: string;
  pending: PendingLogin;
}

/**
 * A sign-in waiting for its callback. It is a secret: keep it where only this browser's
 * `__Host-` cookie finds it, for 10 minutes, and use it once. It is plain JSON, in the same shape
 * as the crate's, so either can read what the other stored.
 */
export interface PendingLogin {
  provider: string;
  state: string;
  nonce?: string;
  pkce_verifier: string;
  redirect_url: string;
  /** Seconds since the epoch. */
  started_at: number;
  reauthenticate?: string;
  data?: string;
}

export interface Login {
  identity: Identity;
  /** `auth_time` of the ID token, in seconds since the epoch. */
  authTime?: number;
  /** The provider proved a new sign-in by the person `BeginOptions.reauthenticate` named. */
  reauthenticated: boolean;
  data?: string;
  /** As the provider sent them, when `groups_claim` is set; otherwise empty. */
  groups: string[];
}

type Protocol = { kind: 'oidc'; discovery: Discovery } | { kind: 'github'; github: Github };

export interface Provider {
  name: string;
  label: string;
  clientId: string;
  clientSecret: string;
  /** Without `openid`, which an OpenID Connect sign-in always asks for. */
  scopes: string[];
  assumeEmailVerified: boolean;
  groupsClaim: string | undefined;
  protocol: Protocol;
  fetch: Fetch;
}

let providersOf: (oidc: Oidc) => Provider[];

/** OIDC mode: sign-in by redirection through OpenID Connect providers, and GitHub. */
export class Oidc {
  readonly #providers: Provider[];

  static {
    providersOf = (oidc) => oidc.#providers;
  }

  private constructor(providers: Provider[]) {
    this.#providers = providers;
  }

  /**
   * Checks the settings and reads the client secret files, without contacting any provider.
   * `fetch` replaces the global `fetch`, for tests or an outgoing proxy.
   */
  static async create(settings: OidcSettings, options: { fetch?: Fetch } = {}): Promise<Oidc> {
    const fetch = options.fetch ?? globalThis.fetch;
    const providers: Provider[] = [];
    for (const entry of settings.providers) {
      const provider = await createProvider(entry, fetch);
      if (providers.some((known) => known.name === provider.name)) {
        throw new OneAuthError('settings', { setting: `auth.oidc.providers[${provider.name}].name`, problem: 'is used twice' });
      }
      providers.push(provider);
    }
    return new Oidc(providers);
  }

  isEnabled(): boolean {
    return this.#providers.length > 0;
  }

  /** The providers, in the order of the sign-in buttons. */
  providers(): ProviderInfo[] {
    return this.#providers.map(({ name, label }) => ({ name, label }));
  }

  /** Starts a sign-in: keep `pending` behind the browser's cookie, then redirect to `authorizationUrl`. */
  async begin(provider: string, redirectUrl: string, options: BeginOptions = {}): Promise<Begin> {
    const chosen = this.#provider(provider);
    checkedRedirectUrl(redirectUrl);
    const state = client.randomState();
    const verifier = client.randomPKCECodeVerifier();
    const challenge = await client.calculatePKCECodeChallenge(verifier);
    let authorizationUrl: string;
    let nonce: string | undefined;
    if (chosen.protocol.kind === 'oidc') {
      const discovered = await chosen.protocol.discovery.get();
      nonce = client.randomNonce();
      const parameters: Record<string, string> = {
        redirect_uri: redirectUrl,
        scope: ['openid', ...chosen.scopes].join(' '),
        state,
        nonce,
        code_challenge: challenge,
        code_challenge_method: 'S256',
      };
      if (options.reauthenticate !== undefined) {
        parameters.prompt = 'login';
        parameters.max_age = String(REAUTHENTICATION_MAX_AGE_S);
      }
      authorizationUrl = client.buildAuthorizationUrl(configuration(chosen, discovered), parameters).href;
    } else {
      throw new Error('GitHub sign-in comes with task 7');
    }
    const pending: PendingLogin = {
      provider: chosen.name,
      state,
      pkce_verifier: verifier,
      redirect_url: redirectUrl,
      started_at: Math.floor(Date.now() / 1000),
    };
    if (nonce !== undefined) pending.nonce = nonce;
    if (options.reauthenticate !== undefined) pending.reauthenticate = options.reauthenticate;
    if (options.data !== undefined) pending.data = options.data;
    return { authorizationUrl, pending };
  }

  #provider(name: string): Provider {
    const provider = this.#providers.find((candidate) => candidate.name === name);
    if (provider === undefined) {
      throw new OneAuthError('unknown_provider');
    }
    return provider;
  }
}

/** The discovery of an OpenID Connect provider, for tests. Not exported by the package. */
export function discoveryOf(oidc: Oidc, name: string): Discovery {
  const provider = providersOf(oidc).find((candidate) => candidate.name === name);
  if (provider?.protocol.kind !== 'oidc') {
    throw new Error(`no OpenID Connect provider is named ${name}`);
  }
  return provider.protocol.discovery;
}

async function createProvider(entry: ProviderSettings, fetch: Fetch): Promise<Provider> {
  const setting = (key: string) => `auth.oidc.providers[${entry.name}].${key}`;
  const fail = (key: string, problem: string): never => {
    throw new OneAuthError('settings', { setting: setting(key), problem });
  };
  if (!isValidName(entry.name)) {
    fail('name', 'must have 1 to 32 characters among a-z, 0-9 and -, starting with a letter or a digit');
  }
  const clientId = entry.clientId.trim();
  if (clientId === '') {
    fail('client_id', 'is missing');
  }
  let secret: string;
  let secretSetting: string;
  if (entry.clientSecret !== undefined && entry.clientSecretFile !== undefined) {
    return fail('client_secret', 'and client_secret_file cannot both be set');
  } else if (entry.clientSecret !== undefined) {
    secret = entry.clientSecret.expose().trim();
    secretSetting = 'client_secret';
  } else if (entry.clientSecretFile !== undefined) {
    try {
      secret = (await readFile(entry.clientSecretFile, 'utf8')).trim();
    } catch {
      return fail('client_secret_file', 'cannot be read');
    }
    secretSetting = 'client_secret_file';
  } else {
    return fail('client_secret', 'is missing, as is client_secret_file');
  }
  if (secret === '') {
    fail(secretSetting, 'is empty');
  }
  const scopes = entry.scopes ?? (entry.kind === 'github' ? ['user:email'] : ['openid', 'email']);
  if (scopes.some((scope) => scope === '' || /\s/.test(scope))) {
    fail('scopes', 'must not hold an empty scope or a space');
  }
  let groupsClaim: string | undefined;
  if (entry.groupsClaim !== undefined) {
    const claim = entry.groupsClaim.trim();
    if (entry.kind === 'github') fail('groups_claim', 'does not apply to GitHub');
    if (claim === '') fail('groups_claim', 'is empty');
    groupsClaim = claim;
  }
  let protocol: Protocol;
  if (entry.kind === 'github') {
    protocol = { kind: 'github', github: new Github(entry.issuer, setting('issuer')) };
  } else {
    if (entry.issuer === undefined) fail('issuer', 'is missing');
    protocol = { kind: 'oidc', discovery: new Discovery(entry.issuer as string, setting('issuer'), fetch) };
  }
  return {
    name: entry.name,
    label: entry.label ?? entry.name,
    clientId,
    clientSecret: secret,
    scopes: entry.kind === 'github' ? scopes : scopes.filter((scope) => scope !== 'openid'),
    assumeEmailVerified: entry.assumeEmailVerified,
    groupsClaim,
    protocol,
    fetch,
  };
}

/** The openid-client configuration of an OpenID Connect provider, from its checked discovery. */
export function configuration(provider: Provider, discovered: Discovered): client.Configuration {
  const methods = discovered.metadata.token_endpoint_auth_methods_supported;
  const offers = (method: string) => methods === undefined || methods.includes(method);
  const authentication =
    !offers('client_secret_basic') && offers('client_secret_post')
      ? client.ClientSecretPost(provider.clientSecret)
      : client.ClientSecretBasic(provider.clientSecret);
  const config = new client.Configuration(discovered.metadata, provider.clientId, undefined, authentication);
  const userinfo = discovered.metadata.userinfo_endpoint;
  config[client.customFetch] = (url, options) =>
    guardedFetch(provider.fetch, url === userinfo ? 'userinfo' : 'token')(url, options as RequestInit);
  if (discovered.loopback) {
    client.allowInsecureRequests(config);
  }
  return config;
}

function isValidName(name: string): boolean {
  return name.length <= MAX_NAME_LENGTH && /^[a-z0-9][a-z0-9-]*$/.test(name);
}

function checkedRedirectUrl(redirectUrl: string): URL {
  const url = URL.parse(redirectUrl);
  if (url === null || !isAcceptable(url, true) || url.hash !== '' || redirectUrl.includes('#')) {
    throw new OneAuthError('invalid_redirect_url');
  }
  return url;
}
