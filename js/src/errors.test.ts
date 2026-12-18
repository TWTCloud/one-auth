import assert from 'node:assert/strict';
import { test } from 'node:test';
import { inspect } from 'node:util';

import { Oidc, OneAuthError, Proxy, readSettings, type ErrorCode, type PendingLogin } from './index.ts';
import { MockHttp, MockProvider } from './testing/index.ts';

const SECRET = 'MARK-secret-7f3a';
const CODE = 'MARK-code-91b2';
const TOKEN = 'MARK-token-c4d8';
const EMAIL = 'Mark.Email@Example.test';
const MARKS = [SECRET, CODE, TOKEN, EMAIL].map((mark) => mark.toLowerCase());
const CALLBACK = 'https://app.example.test/callback';

const EVERY_CODE: ErrorCode[] = [
  'settings',
  'unreachable',
  'status',
  'unreadable',
  'insecure_url',
  'issuer_mismatch',
  'unknown_provider',
  'invalid_redirect_url',
  'provider_mismatch',
  'login_expired',
  'state_mismatch',
  'malformed_callback',
  'denied',
  'token_refused',
  'invalid_id_token',
  'subject_mismatch',
  'invalid_groups',
  'reauthentication_unsupported',
  'reauthentication_not_proven',
  'wrong_account',
  'malformed_header',
  'invalid_access_token',
];

async function caught(run: () => unknown): Promise<OneAuthError> {
  try {
    await run();
  } catch (error) {
    assert.ok(error instanceof OneAuthError, `expected a OneAuthError, got ${inspect(error)}`);
    return error;
  }
  assert.fail('expected an error');
}

function discovery(issuer: string, tokenEndpoint: string): string {
  return JSON.stringify({
    issuer,
    authorization_endpoint: `${issuer}/authorize`,
    token_endpoint: tokenEndpoint,
    jwks_uri: `${issuer}/keys`,
    response_types_supported: ['code'],
    subject_types_supported: ['public'],
    id_token_signing_alg_values_supported: ['RS256'],
  });
}

test('errors_carry_no_secret', async () => {
  const errors: OneAuthError[] = [];
  const keep = async (run: () => unknown) => errors.push(await caught(run));

  await keep(() =>
    readSettings({
      env: {
        AUTH_OIDC_PROVIDERS: 'idp',
        AUTH_OIDC_IDP_ISSUER: 'https://idp.example.test',
        AUTH_OIDC_IDP_CLIENT_ID: 'app',
        AUTH_OIDC_IDP_CLIENT_SECRET: SECRET,
        AUTH_OIDC_IDP_ASSUME_EMAIL_VERIFIED: TOKEN,
      },
    }),
  );

  const provider = await MockProvider.create({ groupsClaim: 'groups' });
  const settings = readSettings({ env: { ...provider.env('idp'), AUTH_OIDC_IDP_CLIENT_SECRET: SECRET } });
  const oidc = await Oidc.create(settings.oidc, { fetch: provider.fetch });
  const begin = (reauthenticate?: string) =>
    oidc.begin('idp', CALLBACK, reauthenticate === undefined ? { data: TOKEN } : { data: TOKEN, reauthenticate });
  const signIn = async (person: Parameters<MockProvider['callback']>[1], reauthenticate?: string) => {
    const started = await begin(reauthenticate);
    return oidc.finish('idp', started.pending, await provider.callback(started.authorizationUrl, person));
  };
  const withQuery = async (query: (state: string) => string, pending?: (stored: PendingLogin) => PendingLogin) => {
    const started = await begin();
    return oidc.finish('idp', pending?.(started.pending) ?? started.pending, query(started.pending.state));
  };

  await keep(() => oidc.begin(EMAIL, CALLBACK));
  await keep(() => oidc.begin('idp', `http://app.example.test/callback?code=${CODE}`));
  await keep(async () => oidc.finish('other', (await begin()).pending, `state=${TOKEN}&code=${CODE}`));
  await keep(() => withQuery((state) => `state=${state}&code=${CODE}`, (stored) => ({ ...stored, started_at: 0 })));
  await keep(() => withQuery(() => `state=${TOKEN}&code=${CODE}`));
  await keep(() => withQuery((state) => `state=${state}&code=${CODE}&code=${CODE}`));
  await keep(() => withQuery((state) => `state=${state}&error=access_denied&error_description=${EMAIL}+${SECRET}`));
  await keep(() => withQuery((state) => `state=${state}&code=${CODE}&iss=${TOKEN}`));
  await keep(() => {
    provider.http.set('POST', `${provider.issuer}/token`, 400, `{"error":"invalid_grant","error_description":"${CODE} ${EMAIL}"}`);
    return withQuery((state) => `state=${state}&code=${CODE}`);
  });
  await keep(() => {
    provider.http.set('POST', `${provider.issuer}/token`, 200, `not JSON: ${TOKEN} ${SECRET}`);
    return withQuery((state) => `state=${state}&code=${CODE}`);
  });
  await keep(() => signIn({ subject: 'alice', email: EMAIL, claims: { aud: TOKEN } }));
  await keep(() => signIn({ subject: 'alice', email: EMAIL, emailVerified: true, claims: { groups: EMAIL } }));
  await keep(() => signIn({ subject: 'alice', email: EMAIL, emailVerified: true, authTime: Date.now() / 1000 }, TOKEN));
  await keep(() => signIn({ subject: 'alice', email: EMAIL, emailVerified: true }, 'alice'));
  await keep(async () => {
    const started = await begin();
    const query = await provider.callback(started.authorizationUrl, { subject: 'alice' });
    provider.http.set('GET', `${provider.issuer}/userinfo`, 200, JSON.stringify({ sub: TOKEN, email: EMAIL }));
    return oidc.finish('idp', started.pending, query);
  });

  const github = await Oidc.create({
    providers: [{ name: 'github', kind: 'github', clientId: 'app', clientSecret: settings.oidc.providers[0]!.clientSecret!, assumeEmailVerified: false }],
  });
  await keep(() => github.begin('github', CALLBACK, { reauthenticate: TOKEN }));

  const issuer = 'https://idp.example.test';
  const insecure = new MockHttp().reply('GET', `${issuer}/.well-known/openid-configuration`, 200, discovery(issuer, `http://idp.example.test/token?t=${TOKEN}`));
  const failing = new MockHttp().reply('GET', `${issuer}/.well-known/openid-configuration`, 503, `{"detail":"${SECRET}"}`);
  const refused = Object.assign(new Error(`connect ECONNREFUSED ${TOKEN}`), { code: 'ECONNREFUSED' });
  const unreachable = async () => {
    throw new TypeError(`fetch failed ${TOKEN}`, { cause: refused });
  };
  for (const fetch of [insecure.fetch, failing.fetch, unreachable]) {
    const client = await Oidc.create(settings.oidc, { fetch });
    await keep(() => client.begin('idp', CALLBACK));
  }

  const trusted = Proxy.create({ trustedNetworks: [{ family: 4, address: '192.0.2.7', prefix: 32 }], userHeader: 'Remote-User', assumeEmailVerified: false });
  await keep(() => trusted.headerIdentity('192.0.2.7', { 'remote-user': `${EMAIL},${TOKEN}` }));
  const access = Proxy.create({
    trustedNetworks: [],
    assumeEmailVerified: false,
    cloudflareAccess: { teamDomain: 'https://example.cloudflareaccess.com', audience: 'app' },
  });
  await keep(() => access.authenticate(undefined, { 'cf-access-jwt-assertion': `${TOKEN}.${SECRET}` }));

  assert.deepEqual(new Set(errors.map((error) => error.code)), new Set(EVERY_CODE));
  for (const error of errors) {
    for (const text of [error.message, String(error), JSON.stringify(error), inspect(error)]) {
      for (const mark of MARKS) {
        assert.ok(!text.toLowerCase().includes(mark), `${error.code} shows ${mark}: ${text}`);
      }
    }
  }
});
