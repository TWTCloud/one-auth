import assert from 'node:assert/strict';
import { test } from 'node:test';

import { OneAuthError } from '../error.ts';
import { claims, forgedKey, jwks, MockHttp, otherSigningKey, sign, signingKey, unsigned } from '../testing/index.ts';
import { CloudflareAccess } from './cloudflare.ts';
import { cloudflareKeysOf, Proxy, type HeadersInput } from './index.ts';

const TEAM = 'https://example.cloudflareaccess.com';
const CERTS = 'https://example.cloudflareaccess.com/cdn-cgi/access/certs';
const AUDIENCE = '4714c1358e65fe4b408ad6d432a5f878f08194bdb4752441fd56faefa9b2b6f2';
const PEER = '198.51.100.4';
const MINUTE = 60_000;

function access(http: MockHttp, assumeEmailVerified = false): Proxy {
  return Proxy.create(
    { trustedNetworks: [], assumeEmailVerified, cloudflareAccess: { teamDomain: `${TEAM}/`, audience: AUDIENCE } },
    { fetch: http.fetch },
  );
}

async function provider(): Promise<MockHttp> {
  return new MockHttp().reply('GET', CERTS, 200, jwks([await signingKey()]));
}

function request(token: string): Headers {
  return new Headers({ 'Cf-Access-Jwt-Assertion': token });
}

function validClaims(): Record<string, unknown> {
  return claims(TEAM, AUDIENCE, '7335d417-61da-459d-899c-0a01c76a2f94');
}

async function refusal(proxy: Proxy, headers: HeadersInput): Promise<string | undefined> {
  try {
    await proxy.authenticate(PEER, headers);
  } catch (error) {
    assert.ok(error instanceof OneAuthError && error.code === 'invalid_access_token', `expected a refused token, got ${error}`);
    return error.reason;
  }
  assert.fail('expected a refused token');
}

test('valid_access_token_gives_identity', async () => {
  const http = await provider();
  const token = await sign(validClaims(), await signingKey());
  const identity = await access(http).authenticate(PEER, request(token));
  assert.ok(identity);
  assert.equal(identity.issuer, TEAM);
  assert.equal(identity.subject, '7335d417-61da-459d-899c-0a01c76a2f94');
  assert.equal(identity.email, 'jane.doe@example.test');
  assert.ok(!identity.emailVerified);
  assert.ok((await access(http, true).authenticate(PEER, request(token)))?.emailVerified);
});

test('absent_header_gives_no_identity', async () => {
  const http = await provider();
  assert.equal(await access(http).authenticate(PEER, new Headers()), null);
  assert.equal(http.count(CERTS), 0);
});

test('unsigned_token_is_refused', async () => {
  assert.equal(await refusal(access(await provider()), request(unsigned(validClaims()))), 'unsigned');
});

test('forged_signature_is_refused', async () => {
  const token = await sign(validClaims(), await forgedKey());
  assert.equal(await refusal(access(await provider()), request(token)), 'bad signature');
});

test('expired_token_is_refused', async () => {
  const past = Math.floor(Date.now() / 1000) - 2 * 3600;
  const token = await sign({ ...validClaims(), exp: past, iat: past - 3600 }, await signingKey());
  assert.equal(await refusal(access(await provider()), request(token)), 'expired');
});

test('token_for_another_application_is_refused', async () => {
  const token = await sign(claims(TEAM, 'another-application', 'user'), await signingKey());
  assert.equal(await refusal(access(await provider()), request(token)), 'issued for another audience');
});

test('token_from_another_team_is_refused', async () => {
  const token = await sign(claims('https://other.cloudflareaccess.com', AUDIENCE, 'user'), await signingKey());
  assert.equal(await refusal(access(await provider()), request(token)), 'issued by another issuer');
});

test('service_token_without_subject_is_refused', async () => {
  const token = await sign(claims(TEAM, AUDIENCE, ''), await signingKey());
  assert.equal(await refusal(access(await provider()), request(token)), 'it has no subject, as service tokens do');
});

test('duplicated_or_malformed_header_is_refused', async () => {
  const proxy = access(await provider());
  const token = await sign(validClaims(), await signingKey());
  assert.equal(await refusal(proxy, { 'cf-access-jwt-assertion': [token, token] }), 'the header appears more than once');
  const joined = request(token);
  joined.append('cf-access-jwt-assertion', token);
  assert.equal(await refusal(proxy, joined), 'malformed');
  assert.equal(await refusal(proxy, request('not-a-token')), 'malformed');
});

test('unknown_kid_refetches_keys', async () => {
  const http = new MockHttp()
    .reply('GET', CERTS, 200, jwks([await signingKey()]))
    .reply('GET', CERTS, 200, jwks([await signingKey(), await otherSigningKey()]));
  const proxy = access(http);
  await proxy.authenticate(PEER, request(await sign(validClaims(), await signingKey())));
  const rotated = await sign(validClaims(), await otherSigningKey());
  assert.equal(await refusal(proxy, request(rotated)), 'signed with an unknown key');
  assert.equal(http.count(CERTS), 1, 'no refetch within a minute');
  cloudflareKeysOf(proxy).backdate(2 * MINUTE);
  assert.ok(await proxy.authenticate(PEER, request(rotated)));
  assert.equal(http.count(CERTS), 2);
});

test('team_domain_must_be_an_https_origin', () => {
  const fetch = new MockHttp().fetch;
  for (const teamDomain of [
    'http://example.cloudflareaccess.com',
    'https://example.cloudflareaccess.com/cdn-cgi',
    'example.cloudflareaccess.com',
  ]) {
    assert.throws(
      () => new CloudflareAccess({ teamDomain, audience: AUDIENCE }, fetch),
      (error) => error instanceof OneAuthError && error.setting === 'auth.proxy.cloudflare_access.team_domain',
      teamDomain,
    );
  }
});
