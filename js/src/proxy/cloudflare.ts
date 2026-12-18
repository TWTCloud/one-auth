import { optionalBoolean, optionalString } from '../claims.ts';
import { OneAuthError } from '../error.ts';
import type { Fetch } from '../fetch.ts';
import { normalizeEmail, type Identity } from '../identity.ts';
import { KeyCache, verifyJwt } from '../keys.ts';
import type { CloudflareAccessSettings } from '../settings.ts';
import { headerValues, type HeadersInput } from './headers.ts';

const HEADER = 'cf-access-jwt-assertion';

/** Cloudflare Access, whose token proves the identity by a signature, whatever the peer. */
export class CloudflareAccess {
  readonly teamDomain: string;
  readonly audience: string;
  readonly keys: KeyCache;

  constructor(settings: CloudflareAccessSettings, fetch: Fetch) {
    const trimmed = settings.teamDomain.trim();
    const url = URL.parse(trimmed);
    if (
      url === null ||
      url.protocol !== 'https:' ||
      url.hostname === '' ||
      url.username !== '' ||
      url.password !== '' ||
      url.pathname !== '/' ||
      url.search !== '' ||
      url.hash !== '' ||
      trimmed.includes('?') ||
      trimmed.includes('#')
    ) {
      throw new OneAuthError('settings', {
        setting: 'auth.proxy.cloudflare_access.team_domain',
        problem: 'must be an HTTPS origin, such as https://<team>.cloudflareaccess.com',
      });
    }
    const audience = settings.audience.trim();
    if (audience === '') {
      throw new OneAuthError('settings', { setting: 'auth.proxy.cloudflare_access.audience', problem: 'is missing' });
    }
    this.teamDomain = url.origin;
    this.audience = audience;
    this.keys = new KeyCache(`${url.origin}/cdn-cgi/access/certs`, fetch);
  }

  async identity(headers: HeadersInput, assumeEmailVerified: boolean): Promise<Identity | null> {
    const invalid = (reason: string) => new OneAuthError('invalid_access_token', { reason });
    const values = headerValues(headers, HEADER);
    const [token] = values;
    if (token === undefined) {
      return null;
    }
    if (values.length > 1) {
      throw invalid('the header appears more than once');
    }
    // Access tokens carry no nonce: they are not the answer to a request of ours.
    const claims = await verifyJwt(token, this.keys, { issuer: this.teamDomain, audience: this.audience }, 'invalid_access_token');
    const subject = claims.sub;
    if (typeof subject !== 'string' || subject === '') {
      throw invalid('it has no subject, as service tokens do');
    }
    const malformed = () => invalid('malformed');
    const raw = optionalString(claims.email, malformed);
    const email = raw === undefined ? undefined : normalizeEmail(raw);
    const verified = optionalBoolean(claims.email_verified, malformed);
    const identity: Identity = {
      issuer: this.teamDomain,
      subject,
      emailVerified: email !== undefined && (verified ?? assumeEmailVerified),
    };
    if (email !== undefined) identity.email = email;
    return identity;
  }
}
