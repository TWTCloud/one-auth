import { OneAuthError } from '../error.ts';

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
}
