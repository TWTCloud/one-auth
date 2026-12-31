import { decodeJwt } from 'jose';
import * as oauth from 'oauth4webapi';
import * as client from 'openid-client';

import { isObject, optionalBoolean, optionalString } from '../claims.ts';
import { OneAuthError } from '../error.ts';
import { discard, guardedFetch, isLoopback, readBody, REQUEST_TIMEOUT_MS, sendRequest } from '../fetch.ts';
import { normalizeEmail, type Identity } from '../identity.ts';
import { ALLOWED_ALGORITHMS, CLOCK_SKEW_S, checkHeader, type KeyCache } from '../keys.ts';
import { errorCode } from './callback.ts';
import type { Discovered } from './discovery.ts';
import type { Provider } from './index.ts';
import { microsoftKeys, tokenIssuer, type Authority } from './microsoft.ts';

type Claims = Record<string, unknown>;
type Refusal = (reason: string) => OneAuthError;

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

interface Endpoints {
  issuer: string;
  tokenUrl: string;
  authentication: 'basic' | 'post';
  userinfoUrl?: string;
  keys?: KeyCache;
  microsoftIssuer?: string;
}

/**
 * Exchanges the code and verifies the ID token with openid-client, then applies the checks the
 * crate makes itself, and reads userinfo when the ID token lacks the email, its verification or
 * the groups.
 */
export async function finishOidc(provider: Provider, discovered: Discovered, exchange: Exchange): Promise<Verified> {
  const methods = discovered.tokenAuthMethods;
  const offers = (method: string) => methods === undefined || methods.includes(method);
  const invalid: Refusal = (reason) => new OneAuthError('invalid_id_token', { reason });
  const endpoints: Endpoints = {
    issuer: discovered.issuer,
    tokenUrl: discovered.tokenEndpoint,
    authentication: !offers('client_secret_basic') && offers('client_secret_post') ? 'post' : 'basic',
    keys: discovered.keys,
  };
  if (discovered.userinfoEndpoint !== undefined) endpoints.userinfoUrl = discovered.userinfoEndpoint;
  const checkIdToken = (tokens: Claims): string => {
    if (typeof tokens.id_token !== 'string') {
      throw invalid('missing');
    }
    checkHeader(tokens.id_token, invalid);
    return tokens.id_token;
  };
  const microsoft = discovered.microsoft;
  let config: client.Configuration | undefined;
  let claims: Claims;
  let accessToken: string;
  try {
    if (microsoft === undefined) {
      config = await configure(provider, endpoints, checkIdToken);
      const tokens = await client.authorizationCodeGrant(config, callbackUrl(exchange), {
        pkceCodeVerifier: exchange.verifier,
        expectedNonce: exchange.nonce,
        idTokenExpected: true,
      });
      claims = tokens.claims() as Claims;
      accessToken = tokens.access_token;
    } else {
      const verified = await microsoftGrant(provider, endpoints, microsoft, discovered.keys, exchange, checkIdToken);
      claims = verified.claims;
      accessToken = verified.accessToken;
      endpoints.issuer = verified.issuer;
      endpoints.microsoftIssuer = verified.issuer;
    }
  } catch (error) {
    throw translated(error, invalid);
  }

  const audience = claims.aud;
  if (!(audience === provider.clientId || (Array.isArray(audience) && audience.length === 1 && audience[0] === provider.clientId))) {
    throw invalid('issued for another audience');
  }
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
  const needsEmail = email === undefined || (microsoft === undefined && emailVerified === undefined);
  const needsGroups = groupsClaim !== undefined && groups === undefined;
  if ((needsEmail || needsGroups) && discovered.userinfoEndpoint !== undefined) {
    config ??= await configure(provider, endpoints, checkIdToken);
    const unreadable = () => new OneAuthError('unreadable', { step: 'userinfo' });
    let userinfo: Claims;
    try {
      userinfo = await client.fetchUserInfo(config, accessToken, subject);
    } catch (error) {
      const known = wrapped(error);
      if (known !== undefined) throw known;
      if (error instanceof client.ClientError && error.code === 'OAUTH_JSON_ATTRIBUTE_COMPARISON_FAILED') {
        throw new OneAuthError('subject_mismatch');
      }
      if (error instanceof client.ClientError) throw unreadable();
      throw error;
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
    issuer: endpoints.issuer,
    subject,
    emailVerified: microsoft === undefined && normalized !== undefined && (emailVerified ?? provider.assumeEmailVerified),
  };
  if (normalized !== undefined) identity.email = normalized;
  const verified: Verified = { identity, groups: groups ?? [] };
  if (typeof authTime === 'number') verified.authTime = authTime;
  return verified;
}

/**
 * Splits the grant at the token response using openid-client's underlying protocol library.
 * The response supplies a candidate tenant. From then on verification uses an exact issuer
 * and only its signing keys, including on refresh.
 */
async function microsoftGrant(
  provider: Provider,
  endpoints: Endpoints,
  authority: Authority,
  keys: KeyCache,
  exchange: Exchange,
  checkIdToken: (tokens: Claims) => string,
): Promise<{ issuer: string; claims: Claims; accessToken: string }> {
  // Fetch before spending the code, just as for generic OIDC.
  const jwks = await keys.current();
  const server = serverMetadata(endpoints);
  const metadata = { client_id: provider.clientId, [oauth.clockTolerance]: CLOCK_SKEW_S };
  const callback = oauth.validateAuthResponse(server, metadata, callbackUrl(exchange).searchParams);
  let issuer: string | undefined;
  const response = await oauth.authorizationCodeGrantRequest(
    server, metadata, authenticate(provider, endpoints.authentication), callback, exchange.redirectUrl, exchange.verifier,
    {
      [oauth.customFetch]: send(provider, undefined, (tokens) => {
        issuer = tokenIssuer(checkIdToken(tokens), authority, endpoints.issuer);
      }),
    },
  );
  if (issuer === undefined) throw new OneAuthError('invalid_id_token', { reason: 'missing' });
  const exact = { ...server, issuer };
  const tokens = await oauth.processAuthorizationCodeResponse(exact, metadata, response, {
    expectedNonce: exchange.nonce,
    requireIdToken: true,
  });
  await oauth.validateApplicationLevelSignature(exact, response, {
    [oauth.customFetch]: send(provider, keys, checkIdToken, issuer),
    [oauth.jwksCache]: { jwks: microsoftKeys(jwks, issuer) as client.JWKS, uat: jwksCacheTime() },
  });
  return { issuer, claims: oauth.getValidatedIdTokenClaims(tokens) as Claims, accessToken: tokens.access_token };
}

/** Exchanges the code at an OAuth 2 token endpoint that issues no ID token, as GitHub's. */
export async function requestTokens(
  provider: Provider,
  tokenUrl: string,
  authentication: 'basic' | 'post',
  exchange: Pick<Exchange, 'code' | 'verifier' | 'redirectUrl'>,
): Promise<Claims & { access_token: string }> {
  const config = await configure(provider, { issuer: new URL(tokenUrl).origin, tokenUrl, authentication }, () => undefined);
  try {
    return await client.authorizationCodeGrant(config, callbackUrl(exchange), { pkceCodeVerifier: exchange.verifier });
  } catch (error) {
    throw translated(error, (reason) => new OneAuthError('invalid_id_token', { reason }));
  }
}

/**
 * openid-client, set as the crate sets openidconnect: the same algorithms, clock tolerance,
 * client authentication and deadline, the ID token signature always checked, and every request
 * sent by `provider.fetch` and read as oauth2 reads it.
 */
async function configure(provider: Provider, endpoints: Endpoints, checkTokens: (tokens: Claims) => void): Promise<client.Configuration> {
  const config = new client.Configuration(
    serverMetadata(endpoints),
    provider.clientId,
    { client_secret: provider.clientSecret, [client.clockTolerance]: CLOCK_SKEW_S },
    authenticate(provider, endpoints.authentication),
  );
  config.timeout = REQUEST_TIMEOUT_MS / 1000;
  config[client.customFetch] = send(provider, endpoints.keys, checkTokens, endpoints.microsoftIssuer);
  const urls = [endpoints.tokenUrl, endpoints.userinfoUrl, endpoints.keys?.url];
  if (urls.some((url) => url !== undefined && isLoopback(new URL(url)))) {
    client.allowInsecureRequests(config);
  }
  const keys = endpoints.keys;
  if (keys !== undefined) {
    client.enableNonRepudiationChecks(config);
    const jwks = await keys.current();
    const scoped = endpoints.microsoftIssuer === undefined ? jwks : microsoftKeys(jwks, endpoints.microsoftIssuer);
    client.setJwksCache(config, { jwks: scoped as client.JWKS, uat: jwksCacheTime() });
  }
  return config;
}

function serverMetadata(endpoints: Endpoints): client.ServerMetadata {
  return {
    issuer: endpoints.issuer,
    token_endpoint: endpoints.tokenUrl,
    id_token_signing_alg_values_supported: [...ALLOWED_ALGORITHMS],
    userinfo_signing_alg_values_supported: [...ALLOWED_ALGORITHMS],
    ...(endpoints.userinfoUrl === undefined ? {} : { userinfo_endpoint: endpoints.userinfoUrl }),
    ...(endpoints.keys === undefined ? {} : { jwks_uri: endpoints.keys.url }),
  };
}

/** A missing key makes the protocol library ask again, and the shared cache decides. */
function jwksCacheTime(): number {
  return Math.floor(Date.now() / 1000) - 60;
}

function authenticate(provider: Provider, method: 'basic' | 'post'): client.ClientAuth {
  return (_server, _client, body, headers) => {
    if (method === 'basic') {
      // RFC 6749, section 2.3.1: both values are form-encoded before they are joined.
      const credentials = `${formEncoded(provider.clientId)}:${formEncoded(provider.clientSecret)}`;
      headers.set('authorization', `Basic ${Buffer.from(credentials).toString('base64')}`);
    } else {
      body.set('client_id', provider.clientId);
      body.set('client_secret', provider.clientSecret);
    }
  };
}

/**
 * Sends openid-client's requests with `provider.fetch`, serves the keys from their cache, and
 * reads each answer as the crate does before openid-client checks it.
 */
function send(
  provider: Provider,
  keys: KeyCache | undefined,
  checkTokens: (tokens: Claims) => void,
  microsoftIssuer?: string,
): client.CustomFetch {
  const keysUrl = keys === undefined ? undefined : new URL(keys.url).href;
  return async (url, options) => {
    if (keys !== undefined && url === keysUrl) {
      const jwks = (await keys.refresh()) ?? (await keys.current());
      return Response.json(microsoftIssuer === undefined ? jwks : microsoftKeys(jwks, microsoftIssuer));
    }
    const headers = new Headers(options.headers);
    headers.delete('user-agent');
    if (options.method === 'POST') {
      const response = await sendRequest(provider.fetch, 'token')(url, {
        method: 'POST',
        headers,
        body: String(options.body),
        signal: options.signal ?? null,
      });
      return tokenResponse(response, checkTokens);
    }
    return userinfoResponse(await guardedFetch(provider.fetch, 'userinfo')(url, { headers, signal: options.signal ?? null }));
  };
}

/**
 * Reads the token endpoint's answer as oauth2 does: an OAuth error in the body is a refusal, even
 * with a success status, as GitHub sends them, and so is an empty error, a redirection or a
 * success that is not JSON.
 */
async function tokenResponse(response: Response, checkTokens: (tokens: Claims) => void): Promise<Response> {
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
    checkTokens(json);
    // `null` is an absent field, as the crate reads an optional one, where oauth4webapi wants a value.
    return Response.json(Object.fromEntries(Object.entries(json).filter(([, value]) => value !== null)));
  }
  const error = oauthError();
  throw error === undefined ? unreadable() : refused(error);
}

/**
 * Accepts userinfo as JSON, or as a JWT for openid-client to verify, as openidconnect does.
 * Another content type is refused with the response's status.
 */
async function userinfoResponse(response: Response): Promise<Response> {
  if (response.status !== 200) {
    await discard(response);
    throw new OneAuthError('status', { step: 'userinfo', status: response.status });
  }
  const unreadable = () => new OneAuthError('unreadable', { step: 'userinfo' });
  const mediaType = (response.headers.get('content-type') ?? 'application/json').split(';')[0]!;
  const type = mediaType.replace(/^[ \t]+|[ \t]+$/g, '').toLowerCase();
  if (type === 'application/json') {
    const text = await readBody(response, 'userinfo');
    if (parsed(text) === undefined) throw unreadable();
    return new Response(text, { status: 200, headers: { 'content-type': 'application/json' } });
  }
  if (type === 'application/jwt') {
    const text = await readBody(response, 'userinfo');
    checkHeader(text, unreadable);
    // openidconnect requires both; openid-client compares them only when they are present.
    const claims = (() => {
      try {
        return decodeJwt(text);
      } catch {
        throw unreadable();
      }
    })();
    if (claims.iss === undefined || claims.aud === undefined) throw unreadable();
    return new Response(text, { status: 200, headers: { 'content-type': 'application/jwt' } });
  }
  await discard(response);
  throw new OneAuthError('status', { step: 'userinfo', status: response.status });
}

/** The callback as openid-client reads it: the code alone, the rest being checked already. */
function callbackUrl(exchange: Pick<Exchange, 'code' | 'redirectUrl'>): URL {
  const url = new URL(exchange.redirectUrl);
  url.searchParams.set('code', exchange.code);
  return url;
}

/** A OneAuthError thrown inside openid-client, which wraps what it does not know. */
function wrapped(error: unknown): OneAuthError | undefined {
  if (error instanceof OneAuthError) return error;
  if (error instanceof Error && error.cause instanceof OneAuthError) return error.cause;
  return undefined;
}

/**
 * The standard's error for an openid-client error of the code exchange. The code names the check
 * that failed and the cause's cause what it saw: a token response (`body`), claims, a header, a
 * signature or the candidate keys.
 */
function translated(error: unknown, invalid: Refusal): unknown {
  const known = wrapped(error);
  if (known !== undefined) return known;
  const failure = error instanceof client.ClientError ? error.cause : error;
  if (!(failure instanceof oauth.OperationProcessingError || failure instanceof oauth.UnsupportedOperationError)) return error;
  const seen: Claims = isObject(failure.cause) ? failure.cause : {};
  switch (failure.code) {
    case 'OAUTH_JWT_TIMESTAMP_CHECK_FAILED':
      return invalid(seen.claim === 'nbf' ? 'not yet valid' : 'expired');
    case 'OAUTH_JWT_CLAIM_COMPARISON_FAILED':
      switch (seen.claim) {
        case 'iss':
          return invalid('issued by another issuer');
        case 'aud':
          return invalid('issued for another audience');
        case 'nonce':
          return invalid('the nonce does not match');
        case 'azp':
          return invalid('issued to another party');
      }
      return invalid('malformed');
    case 'OAUTH_KEY_SELECTION_FAILED':
      return invalid(Array.isArray(seen.candidates) && seen.candidates.length > 1 ? 'bad signature' : 'signed with an unknown key');
    case 'OAUTH_INVALID_RESPONSE':
    case 'OAUTH_UNSUPPORTED_OPERATION':
      if ('body' in seen) return new OneAuthError('unreadable', { step: 'token' });
      // A missing claim comes with the claims only: its name is in the message alone.
      if (failure.message === 'JWT "nonce" (nonce) claim missing') return invalid('the nonce does not match');
      if ('signature' in seen) return invalid('bad signature');
      if ('alg' in seen || ('header' in seen && 'expected' in seen)) return invalid('signed with a refused algorithm');
      return invalid('malformed');
    case 'OAUTH_PARSE_ERROR':
      return invalid('malformed');
  }
  return error;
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
