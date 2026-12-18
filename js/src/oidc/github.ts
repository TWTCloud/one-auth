import { isObject } from '../claims.ts';
import { OneAuthError } from '../error.ts';
import { getJson } from '../fetch.ts';
import { normalizeEmail, type Identity } from '../identity.ts';
import { requestTokens, type Exchange } from './connect.ts';
import type { Provider } from './index.ts';

const GITHUB = 'https://github.com';

/** GitHub, which offers OAuth2 but not OpenID Connect: the identity comes from its user API. */
export class Github {
  readonly issuer: string;
  readonly api: string;
  readonly authorizeUrl: string;
  readonly tokenUrl: string;
  readonly #authorizationServer: string;

  constructor(issuer: string | undefined, setting: string) {
    const trimmed = (issuer?.trim() ?? GITHUB).replace(/\/+$/, '');
    const url = URL.parse(trimmed);
    if (
      url === null ||
      url.protocol !== 'https:' ||
      url.hostname === '' ||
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
    if (trimmed === GITHUB) {
      this.api = 'https://api.github.com';
    } else if (url.hostname.endsWith('.ghe.com')) {
      // GitHub Enterprise Cloud with data residency.
      this.api = `https://api.${url.hostname}`;
    } else {
      // GitHub Enterprise Server.
      this.api = `${trimmed}/api/v3`;
    }
    this.authorizeUrl = `${trimmed}/login/oauth/authorize`;
    this.tokenUrl = `${trimmed}/login/oauth/access_token`;
    this.#authorizationServer = `${trimmed}/login/oauth`;
  }

  /** What GitHub names itself in the callback's `iss`. */
  authorizationServer(): string {
    return this.#authorizationServer;
  }

  /** Exchanges the code, then reads the numeric user ID and the primary email from the API. */
  async finish(provider: Provider, exchange: Pick<Exchange, 'code' | 'verifier' | 'redirectUrl'>): Promise<Identity> {
    const tokens = await requestTokens(provider, this.tokenUrl, 'post', exchange);
    const headers = {
      accept: 'application/vnd.github+json',
      authorization: `Bearer ${tokens.access_token}`,
      'user-agent': 'one-auth',
      'x-github-api-version': '2022-11-28',
    };
    const user = await getJson(provider.fetch, 'github_user', `${this.api}/user`, headers);
    if (!isObject(user) || !Number.isSafeInteger(user.id) || (user.id as number) < 0) {
      throw new OneAuthError('unreadable', { step: 'github_user' });
    }
    let emails: unknown;
    try {
      emails = await getJson(provider.fetch, 'github_emails', `${this.api}/user/emails`, headers);
    } catch (error) {
      // Without the `user:email` scope or permission, there is no email to read.
      if (!(error instanceof OneAuthError && error.code === 'status' && (error.status === 403 || error.status === 404))) {
        throw error;
      }
      emails = [];
    }
    if (!Array.isArray(emails) || !emails.every(isEmail)) {
      throw new OneAuthError('unreadable', { step: 'github_emails' });
    }
    const primary = emails.find((candidate) => candidate.primary);
    const email = primary === undefined ? undefined : normalizeEmail(primary.email);
    const identity: Identity = {
      issuer: this.issuer,
      subject: String(user.id),
      emailVerified: email !== undefined && primary?.verified === true,
    };
    if (email !== undefined) identity.email = email;
    return identity;
  }
}

interface Email {
  email: string;
  primary: boolean;
  verified: boolean;
}

function isEmail(value: unknown): value is Email {
  return (
    isObject(value) &&
    typeof value.email === 'string' &&
    typeof value.primary === 'boolean' &&
    typeof value.verified === 'boolean'
  );
}
