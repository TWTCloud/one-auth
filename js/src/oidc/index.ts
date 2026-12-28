import { createHash, randomBytes } from 'node:crypto';
import { readFile } from 'node:fs/promises';

import { isObject } from '../claims.ts';
import { OneAuthError } from '../error.ts';
import { isAcceptable, type Fetch } from '../fetch.ts';
import type { Identity } from '../identity.ts';
import type { OidcSettings, ProviderSettings } from '../settings.ts';
import { checkIssuer, parseCallback } from './callback.ts';
import { finishOidc, type Verified } from './connect.ts';
import { Discovery } from './discovery.ts';
import { Github } from './github.ts';

const MAX_NAME_LENGTH = 32;
const REAUTHENTICATION_MAX_AGE_S = 60;
const LIFETIME_S = 10 * 60;
const CLOCK_SKEW_S = 60;
const INSPECT = Symbol.for('nodejs.util.inspect.custom');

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
    // Sent and stored as parsed, as the crate does.
    const callbackUrl = checkedRedirectUrl(redirectUrl).href;
    const state = randomToken();
    const verifier = randomToken();
    let url: URL;
    let nonce: string | undefined;
    if (chosen.protocol.kind === 'oidc') {
      checkReauthentication(chosen.protocol.discovery, options.reauthenticate);
      const discovered = await chosen.protocol.discovery.get();
      nonce = randomToken();
      url = new URL(discovered.authorizationEndpoint);
      url.searchParams.set('scope', ['openid', ...chosen.scopes].join(' '));
      url.searchParams.set('nonce', nonce);
      if (options.reauthenticate !== undefined) {
        url.searchParams.set('prompt', 'login');
        url.searchParams.set('max_age', String(REAUTHENTICATION_MAX_AGE_S));
      }
    } else {
      if (options.reauthenticate !== undefined) {
        throw new OneAuthError('reauthentication_unsupported');
      }
      url = new URL(chosen.protocol.github.authorizeUrl);
      if (chosen.scopes.length > 0) url.searchParams.set('scope', chosen.scopes.join(' '));
    }
    url.searchParams.set('response_type', 'code');
    url.searchParams.set('client_id', chosen.clientId);
    url.searchParams.set('redirect_uri', callbackUrl);
    url.searchParams.set('state', state);
    url.searchParams.set('code_challenge', createHash('sha256').update(verifier).digest('base64url'));
    url.searchParams.set('code_challenge_method', 'S256');
    const pending: PendingLogin = {
      provider: chosen.name,
      state,
      pkce_verifier: verifier,
      redirect_url: callbackUrl,
      started_at: Math.floor(Date.now() / 1000),
    };
    if (nonce !== undefined) pending.nonce = nonce;
    if (options.reauthenticate !== undefined) pending.reauthenticate = options.reauthenticate;
    if (options.data !== undefined) pending.data = options.data;
    hiddenWhenInspected(pending, () => `PendingLogin { provider: '${pending.provider}', started_at: ${pending.started_at}, .. }`);
    return hiddenWhenInspected({ authorizationUrl: url.href, pending }, () => `Begin { provider: '${pending.provider}', .. }`);
  }

  /**
   * Finishes a sign-in with the query string of the callback, with or without its `?`. `pending`
   * is the one `begin` gave, as stored: call this once per pending login, and delete it first.
   */
  async finish(provider: string, pending: PendingLogin, callbackQuery: string): Promise<Login> {
    const stored = checkedPendingLogin(pending);
    if (provider !== stored.provider) {
      throw new OneAuthError('provider_mismatch');
    }
    const chosen = this.#provider(provider);
    const startedAt = checkedAge(stored.started_at);
    const callback = parseCallback(callbackQuery, stored.state);
    checkedRedirectUrl(stored.redirect_url);
    let verified: Verified;
    if (chosen.protocol.kind === 'oidc') {
      checkReauthentication(chosen.protocol.discovery, stored.reauthenticate);
      const discovered = await chosen.protocol.discovery.get();
      checkIssuer(callback, discovered.issuer, discovered.requiresIssuer);
      if (stored.nonce === undefined) {
        throw new OneAuthError('invalid_id_token', { reason: 'the pending login has no nonce' });
      }
      verified = await finishOidc(chosen, discovered, {
        code: callback.code,
        verifier: stored.pkce_verifier,
        redirectUrl: stored.redirect_url,
        nonce: stored.nonce,
        ...(stored.reauthenticate !== undefined && {
          reauthentication: { subject: stored.reauthenticate, since: startedAt },
        }),
      });
    } else {
      if (stored.reauthenticate !== undefined) {
        throw new OneAuthError('reauthentication_unsupported');
      }
      const github = chosen.protocol.github;
      // GitHub announces RFC 9207 but has not deployed it everywhere: checked when sent.
      checkIssuer(callback, github.authorizationServer(), false);
      const exchange = { code: callback.code, verifier: stored.pkce_verifier, redirectUrl: stored.redirect_url };
      verified = { identity: await github.finish(chosen, exchange), groups: [] };
    }
    const login: Login = {
      identity: verified.identity,
      reauthenticated: stored.reauthenticate !== undefined,
      groups: verified.groups,
    };
    if (verified.authTime !== undefined) login.authTime = verified.authTime;
    if (stored.data !== undefined) login.data = stored.data;
    const { issuer, emailVerified } = login.identity;
    return hiddenWhenInspected(
      login,
      () =>
        `Login { identity: Identity { issuer: '${issuer}', email_verified: ${emailVerified}, .. }, ` +
        `auth_time: ${login.authTime}, reauthenticated: ${login.reauthenticated}, .. }`,
    );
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
  } else if (entry.kind === 'microsoft') {
    if (entry.assumeEmailVerified) fail('assume_email_verified', 'does not apply to Microsoft');
    protocol = { kind: 'oidc', discovery: Discovery.microsoft(entry.issuer, setting('issuer'), fetch) };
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

function checkReauthentication(discovery: Discovery, subject: string | undefined): void {
  if (subject !== undefined && discovery.microsoft !== undefined && discovery.microsoft !== 'consumers') {
    throw new OneAuthError('reauthentication_unsupported');
  }
}

function isValidName(name: string): boolean {
  return name.length <= MAX_NAME_LENGTH && /^[a-z0-9][a-z0-9-]*$/.test(name);
}

function checkedRedirectUrl(redirectUrl: string): URL {
  const url = typeof redirectUrl === 'string' ? URL.parse(redirectUrl) : null;
  // openid-client sends the callback URL without its query at the code exchange, so a query
  // would not match the redirect URL sent at the start of the sign-in.
  if (url === null || !isAcceptable(url, true) || url.hash !== '' || redirectUrl.includes('#') || redirectUrl.includes('?')) {
    throw new OneAuthError('invalid_redirect_url');
  }
  return url;
}

const REQUIRED_TEXTS = ['provider', 'state', 'pkce_verifier', 'redirect_url'] as const;
const OPTIONAL_TEXTS = ['nonce', 'reauthenticate', 'data'] as const;

/**
 * A pending login comes back from storage, where it may have been damaged: anything but the
 * shape `begin` gave is refused with an error of the package, never a `TypeError`. `null` stands
 * for an absent optional value, as the crate reads it.
 */
function checkedPendingLogin(pending: unknown): PendingLogin {
  if (!isObject(pending) || REQUIRED_TEXTS.some((key) => typeof pending[key] !== 'string')) {
    throw new OneAuthError('malformed_callback');
  }
  const checked: Record<string, unknown> = {};
  for (const key of REQUIRED_TEXTS) checked[key] = pending[key];
  for (const key of OPTIONAL_TEXTS) {
    const value = pending[key];
    if (value === undefined || value === null) continue;
    if (typeof value !== 'string') throw new OneAuthError('malformed_callback');
    checked[key] = value;
  }
  if (!Number.isSafeInteger(pending.started_at)) {
    throw new OneAuthError('login_expired');
  }
  checked.started_at = pending.started_at;
  return checked as unknown as PendingLogin;
}

/** Returns when the sign-in started, in seconds, if that was less than 10 minutes ago. */
function checkedAge(startedAt: number): number {
  const now = Date.now() / 1000;
  if (now - startedAt > LIFETIME_S || startedAt - now > CLOCK_SKEW_S) {
    throw new OneAuthError('login_expired');
  }
  return startedAt;
}

function randomToken(): string {
  return randomBytes(32).toString('base64url');
}

/** Keeps secrets and personal data out of logs: `util.inspect` shows only `shown()`. */
function hiddenWhenInspected<T extends object>(value: T, shown: () => string): T {
  Object.defineProperty(value, INSPECT, { value: shown, enumerable: false });
  return value;
}
