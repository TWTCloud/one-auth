import { isObject, optionalBoolean, optionalString } from '../claims.ts';
import { OneAuthError } from '../error.ts';
import { discard, guardedFetch, readBody, sendRequest } from '../fetch.ts';
import { normalizeEmail, type Identity } from '../identity.ts';
import { CLOCK_SKEW_S, verifyJwt } from '../keys.ts';
import { errorCode } from './callback.ts';
import type { Discovered } from './discovery.ts';
import type { Provider } from './index.ts';

type Claims = Record<string, unknown>;

/** What the callback brings to the token request. */
export interface Exchange {
  code: string;
  verifier: string;
  redirectUrl: string;
  nonce: string;
  reauthentication?: { subject: string; since: number };
}

export interface Verified {
  identity: Identity;
  authTime?: number;
  groups: string[];
}

/**
 * Exchanges the code, then verifies the ID token once, under the standard's rules, and reads
 * userinfo when the ID token lacks the email, its verification or the groups.
 */
export async function finishOidc(provider: Provider, discovered: Discovered, exchange: Exchange): Promise<Verified> {
  const methods = discovered.tokenAuthMethods;
  const offers = (method: string) => methods === undefined || methods.includes(method);
  const tokens = await requestTokens(
    provider,
    discovered.tokenEndpoint,
    !offers('client_secret_basic') && offers('client_secret_post') ? 'post' : 'basic',
    exchange,
  );
  const invalid = (reason: string) => new OneAuthError('invalid_id_token', { reason });
  if (typeof tokens.id_token !== 'string') {
    throw invalid('missing');
  }
  const claims: Claims = await verifyJwt(
    tokens.id_token,
    discovered.keys,
    { issuer: discovered.issuer, audience: provider.clientId, nonce: exchange.nonce },
    'invalid_id_token',
  );
  const subject = claims.sub;
  if (typeof subject !== 'string' || subject === '') {
    throw invalid('it has no subject');
  }
  const malformedToken = () => invalid('malformed');
  const party = optionalString(claims.azp, malformedToken);
  if (party !== undefined && party !== provider.clientId) {
    throw invalid('issued to another party');
  }
  const authTime = claims.auth_time ?? undefined;
  if (authTime !== undefined && !Number.isFinite(authTime)) {
    throw malformedToken();
  }
  const reauthentication = exchange.reauthentication;
  if (reauthentication !== undefined) {
    // The form behind `prompt=login` lets anyone sign in: it must be the same person.
    if (subject !== reauthentication.subject) {
      throw new OneAuthError('wrong_account');
    }
    if (typeof authTime !== 'number' || authTime < reauthentication.since - CLOCK_SKEW_S) {
      throw new OneAuthError('reauthentication_not_proven');
    }
  }

  let email = optionalString(claims.email, malformedToken);
  let emailVerified = optionalBoolean(claims.email_verified, malformedToken);
  const groupsClaim = provider.groupsClaim;
  let groups = groupsClaim === undefined ? undefined : readGroups(claims, groupsClaim);
  const needsEmail = email === undefined || emailVerified === undefined;
  const needsGroups = groupsClaim !== undefined && groups === undefined;
  if ((needsEmail || needsGroups) && discovered.userinfoEndpoint !== undefined) {
    const unreadable = () => new OneAuthError('unreadable', { step: 'userinfo' });
    const userinfo = await readUserinfo(provider, discovered, discovered.userinfoEndpoint, tokens.access_token);
    if (!isObject(userinfo) || typeof userinfo.sub !== 'string') {
      throw unreadable();
    }
    if (userinfo.sub !== subject) {
      throw new OneAuthError('subject_mismatch');
    }
    const found = optionalString(userinfo.email, unreadable);
    if (needsEmail && found !== undefined) {
      email = found;
      // An explicit `false` in the ID token stands unless userinfo says otherwise.
      emailVerified = optionalBoolean(userinfo.email_verified, unreadable) ?? emailVerified;
    }
    if (needsGroups) {
      groups = readGroups(userinfo, groupsClaim);
    }
  }
  const normalized = email === undefined ? undefined : normalizeEmail(email);
  const identity: Identity = {
    issuer: discovered.issuer,
    subject,
    emailVerified: normalized !== undefined && (emailVerified ?? provider.assumeEmailVerified),
  };
  if (normalized !== undefined) identity.email = normalized;
  const verified: Verified = { identity, groups: groups ?? [] };
  if (typeof authTime === 'number') verified.authTime = authTime;
  return verified;
}

/**
 * Reads userinfo as JSON, or as a JWT signed by the provider for this client when the provider
 * signs it, as openidconnect does. Another content type is refused with the response's status.
 */
async function readUserinfo(provider: Provider, discovered: Discovered, url: string, accessToken: string): Promise<unknown> {
  const response = await guardedFetch(provider.fetch, 'userinfo')(url, {
    headers: { accept: 'application/json', authorization: `Bearer ${accessToken}` },
  });
  if (response.status !== 200) {
    await discard(response);
    throw new OneAuthError('status', { step: 'userinfo', status: response.status });
  }
  const unreadable = () => new OneAuthError('unreadable', { step: 'userinfo' });
  const type = (response.headers.get('content-type') ?? 'application/json').split(';')[0]!.toLowerCase();
  if (type === 'application/json') {
    try {
      return JSON.parse(await readBody(response, 'userinfo'));
    } catch (error) {
      if (error instanceof OneAuthError) throw error;
      throw unreadable();
    }
  }
  if (type === 'application/jwt') {
    try {
      return await verifyJwt(
        await readBody(response, 'userinfo'),
        discovered.keys,
        { issuer: discovered.issuer, audience: provider.clientId, required: [] },
        'invalid_id_token',
      );
    } catch (error) {
      if (error instanceof OneAuthError && error.code === 'invalid_id_token') throw unreadable();
      throw error;
    }
  }
  await discard(response);
  throw new OneAuthError('status', { step: 'userinfo', status: response.status });
}

/**
 * Sends the authorization code to the token endpoint, and reads the answer as oauth2 does: an
 * OAuth error in the body is a refusal, even with a success status, as GitHub sends them, and so
 * is an empty error, a redirection or a success that is not JSON.
 */
export async function requestTokens(
  provider: Provider,
  tokenUrl: string,
  authentication: 'basic' | 'post',
  exchange: Pick<Exchange, 'code' | 'verifier' | 'redirectUrl'>,
): Promise<Claims & { access_token: string }> {
  const body = new URLSearchParams({
    grant_type: 'authorization_code',
    code: exchange.code,
    redirect_uri: exchange.redirectUrl,
    code_verifier: exchange.verifier,
  });
  const headers: Record<string, string> = {
    accept: 'application/json',
    'content-type': 'application/x-www-form-urlencoded',
  };
  if (authentication === 'basic') {
    // RFC 6749, section 2.3.1: both values are form-encoded before they are joined.
    const credentials = `${formEncoded(provider.clientId)}:${formEncoded(provider.clientSecret)}`;
    headers.authorization = `Basic ${Buffer.from(credentials).toString('base64')}`;
  } else {
    body.set('client_id', provider.clientId);
    body.set('client_secret', provider.clientSecret);
  }
  const response = await sendRequest(provider.fetch, 'token')(tokenUrl, {
    method: 'POST',
    headers,
    body: body.toString(),
  });
  const text = await readBody(response, 'token');
  const refused = (error?: string) => new OneAuthError('token_refused', error === undefined ? {} : { error: errorCode(error) });
  const unreadable = () => new OneAuthError('unreadable', { step: 'token' });
  const oauthError = () => {
    const json = parsed(text);
    return isObject(json) && typeof json.error === 'string' ? json.error : undefined;
  };
  if (response.status !== 200) {
    if (text === '') throw refused();
    const error = oauthError();
    throw error === undefined ? unreadable() : refused(error);
  }
  const type = response.headers.get('content-type');
  if ((type !== null && !type.toLowerCase().startsWith('application/json')) || text === '') {
    throw refused();
  }
  const json = parsed(text);
  if (isObject(json) && typeof json.access_token === 'string' && typeof json.token_type === 'string') {
    return json as Claims & { access_token: string };
  }
  const error = oauthError();
  throw error === undefined ? unreadable() : refused(error);
}

function parsed(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}

function readGroups(claims: Claims, name: string): string[] | undefined {
  // A distributed claim (OpenID Connect Core 5.6.2) holds the groups at another endpoint, as
  // Entra ID does above 200 groups. The package fetches nothing more.
  const names = claims._claim_names;
  if (isObject(names) && Object.hasOwn(names, name)) {
    throw new OneAuthError('invalid_groups');
  }
  const value = Object.hasOwn(claims, name) ? claims[name] : undefined;
  if (value === undefined || value === null) {
    return undefined;
  }
  if (Array.isArray(value) && value.every((item) => typeof item === 'string')) {
    return value;
  }
  throw new OneAuthError('invalid_groups');
}

function formEncoded(value: string): string {
  return new URLSearchParams({ v: value }).toString().slice(2);
}
