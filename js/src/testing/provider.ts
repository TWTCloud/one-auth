import type { Fetch } from '../fetch.ts';
import { MockHttp } from './http.ts';
import { generateSigningKey, jwks, sign, type SigningKey } from './keys.ts';

/** The person who signs in at the mock provider. */
export interface MockPerson {
  subject: string;
  email?: string;
  emailVerified?: boolean;
  /** Sent under the provider's `groupsClaim`. */
  groups?: string[];
  /** `auth_time`, in seconds since the epoch, as a reauthentication needs. */
  authTime?: number;
  /** More claims for the ID token, which replace the ones above: to test a refusal. */
  claims?: Record<string, unknown>;
}

const CLIENT_SECRET = 'mock-client-secret';

/**
 * An OpenID Connect provider for an application's tests, with no network: give its `fetch` to
 * `Oidc.create`, then turn each authorization URL into the callback's query string with
 * `callback`. It signs its ID tokens with a key generated for it, and checks nothing a real
 * provider would check, such as PKCE: the package's own tests cover that.
 */
export class MockProvider {
  readonly http: MockHttp;
  readonly fetch: Fetch;
  readonly issuer: string;
  readonly clientId: string;
  readonly #groupsClaim: string | undefined;
  readonly #key: SigningKey;

  static async create(options: { issuer?: string; clientId?: string; groupsClaim?: string } = {}): Promise<MockProvider> {
    const key = await generateSigningKey('mock-provider-key');
    return new MockProvider(options.issuer ?? 'https://idp.example.test', options.clientId ?? 'app', options.groupsClaim, key);
  }

  private constructor(issuer: string, clientId: string, groupsClaim: string | undefined, key: SigningKey) {
    this.issuer = issuer;
    this.clientId = clientId;
    this.#groupsClaim = groupsClaim;
    this.#key = key;
    const document = {
      issuer,
      authorization_endpoint: `${issuer}/authorize`,
      token_endpoint: `${issuer}/token`,
      userinfo_endpoint: `${issuer}/userinfo`,
      jwks_uri: `${issuer}/keys`,
      response_types_supported: ['code'],
      subject_types_supported: ['public'],
      id_token_signing_alg_values_supported: [key.alg],
    };
    this.http = new MockHttp()
      .reply('GET', `${issuer}/.well-known/openid-configuration`, 200, JSON.stringify(document))
      .reply('GET', `${issuer}/keys`, 200, jwks([key]));
    this.fetch = this.http.fetch;
  }

  /** The `AUTH_OIDC_*` variables of a provider named `name`, test secret included. */
  env(name: string): Record<string, string> {
    const prefix = `AUTH_OIDC_${name.toUpperCase().replaceAll('-', '_')}_`;
    const env: Record<string, string> = {
      AUTH_OIDC_PROVIDERS: name,
      [`${prefix}ISSUER`]: this.issuer,
      [`${prefix}CLIENT_ID`]: this.clientId,
      [`${prefix}CLIENT_SECRET`]: CLIENT_SECRET,
    };
    if (this.#groupsClaim !== undefined) env[`${prefix}GROUPS_CLAIM`] = this.#groupsClaim;
    return env;
  }

  /**
   * Signs `person` in: prepares the token and userinfo answers of the sign-in that
   * `authorizationUrl` starts, and returns the query string of its callback.
   */
  async callback(authorizationUrl: string, person: MockPerson): Promise<string> {
    const url = new URL(authorizationUrl);
    const state = url.searchParams.get('state');
    const nonce = url.searchParams.get('nonce');
    if (`${url.origin}${url.pathname}` !== `${this.issuer}/authorize` || state === null || nonce === null) {
      throw new Error(`${authorizationUrl} is not an authorization URL of ${this.issuer}`);
    }
    const now = Math.floor(Date.now() / 1000);
    const about: Record<string, unknown> = { sub: person.subject };
    if (person.email !== undefined) about.email = person.email;
    if (person.emailVerified !== undefined) about.email_verified = person.emailVerified;
    if (person.groups !== undefined) about[this.#groupsClaim ?? 'groups'] = person.groups;
    const claims: Record<string, unknown> = { iss: this.issuer, aud: this.clientId, iat: now, exp: now + 600, nonce, ...about };
    if (person.authTime !== undefined) claims.auth_time = person.authTime;
    const idToken = await sign({ ...claims, ...person.claims }, this.#key);
    const tokens = { access_token: 'mock-access-token', token_type: 'Bearer', expires_in: 300, id_token: idToken };
    this.http.set('POST', `${this.issuer}/token`, 200, JSON.stringify(tokens));
    this.http.set('GET', `${this.issuer}/userinfo`, 200, JSON.stringify(about));
    return new URLSearchParams({ state, code: 'mock-authorization-code' }).toString();
  }
}
