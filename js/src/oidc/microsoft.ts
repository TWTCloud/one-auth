import { decodeJwt, type JSONWebKeySet } from 'jose';

import { OneAuthError } from '../error.ts';

const BASE = 'https://login.microsoftonline.com';
const PERSONAL_TENANT = '9188040d-6c67-4c5b-b112-36a304b66dad';
const TEMPLATE = `${BASE}/{tenantid}/v2.0`;
const PERSONAL_ISSUER = `${BASE}/${PERSONAL_TENANT}/v2.0`;

export type Authority = 'common' | 'organizations' | 'consumers';

export function microsoftAuthority(issuer: string, setting: string): Authority {
  for (const authority of ['common', 'organizations', 'consumers'] as const) {
    if (issuer === `${BASE}/${authority}/v2.0`) return authority;
  }
  throw new OneAuthError('settings', {
    setting,
    problem: 'must be https://login.microsoftonline.com/{common,organizations,consumers}/v2.0 for kind microsoft',
  });
}

export const DEFAULT_MICROSOFT_ISSUER = `${BASE}/common/v2.0`;

export function discoveryIssuer(authority: Authority): string {
  return authority === 'consumers' ? PERSONAL_ISSUER : TEMPLATE;
}

/** Gets the exact expected issuer from untrusted claims, before signature verification. */
export function tokenIssuer(token: string, authority: Authority, discovered: string): string {
  const invalid = (reason: string) => new OneAuthError('invalid_id_token', { reason });
  let claims: ReturnType<typeof decodeJwt>;
  try {
    claims = decodeJwt(token);
  } catch {
    throw invalid('malformed');
  }
  if (typeof claims.iss !== 'string') throw invalid('malformed');
  const tenant = claims.tid;
  if (typeof tenant !== 'string' || tenant.length !== 36 ||
      !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(tenant)) {
    throw invalid('missing or malformed tenant ID');
  }
  const issuer = discovered.replace('{tenantid}', tenant);
  if (claims.iss !== issuer ||
      (authority === 'organizations' && tenant.toLowerCase() === PERSONAL_TENANT) ||
      (authority === 'consumers' && tenant !== PERSONAL_TENANT)) {
    throw invalid('issued by another issuer');
  }
  return issuer;
}

/** Leaves the shared cache intact and scopes candidate keys to the checked token issuer. */
export function microsoftKeys(jwks: JSONWebKeySet, issuer: string): JSONWebKeySet {
  return { keys: jwks.keys.filter((key) => 'issuer' in key && (key.issuer === TEMPLATE || key.issuer === issuer)) };
}
