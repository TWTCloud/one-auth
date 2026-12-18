import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { test } from 'node:test';

import { OneAuthError, type ErrorCode } from '../error.ts';
import { Secret, type OidcSettings, type ProviderSettings } from '../settings.ts';
import { jwks, MockHttp, signingKey } from '../testing/index.ts';
import { discoveryOf, Oidc, type Begin, type BeginOptions } from './index.ts';

const ISSUER = 'https://sso.example.test/realms/main';
const DISCOVERY = 'https://sso.example.test/realms/main/.well-known/openid-configuration';
const AUTHORIZE = 'https://sso.example.test/realms/main/auth';
const TOKEN = 'https://sso.example.test/realms/main/token';
const USERINFO = 'https://sso.example.test/realms/main/userinfo';
const KEYS = 'https://sso.example.test/realms/main/certs';
const CALLBACK = 'https://app.example.test/login/oidc/keycloak/callback';
const CLIENT_ID = 'app';
const SECRET = 'client-s3cret';
const HOUR = 60 * 60 * 1000;

type Document = Record<string, unknown>;

function discovery(issuer: string): Document {
  return {
    issuer,
    authorization_endpoint: AUTHORIZE,
    token_endpoint: TOKEN,
    userinfo_endpoint: USERINFO,
    jwks_uri: KEYS,
    response_types_supported: ['code'],
    subject_types_supported: ['public'],
    id_token_signing_alg_values_supported: ['RS256'],
  };
}

function settings(): ProviderSettings {
  return {
    name: 'keycloak',
    kind: 'oidc',
    issuer: ISSUER,
    clientId: CLIENT_ID,
    clientSecret: new Secret(SECRET),
    label: 'Keycloak',
    assumeEmailVerified: false,
  };
}

async function providerWith(document: Document): Promise<MockHttp> {
  return new MockHttp()
    .reply('GET', DISCOVERY, 200, JSON.stringify(document))
    .reply('GET', KEYS, 200, jwks([await signingKey()]));
}

function provider(): Promise<MockHttp> {
  return providerWith(discovery(ISSUER));
}

function oidc(http: MockHttp, edit: (provider: ProviderSettings) => void = () => {}): Promise<Oidc> {
  const entry = settings();
  edit(entry);
  return Oidc.create({ providers: [entry] }, { fetch: http.fetch });
}

class Flow {
  readonly oidc: Oidc;
  readonly http: MockHttp;
  readonly begin: Begin;

  constructor(oidc: Oidc, http: MockHttp, begin: Begin) {
    this.oidc = oidc;
    this.http = http;
    this.begin = begin;
  }

  static async start(http: MockHttp, edit?: (provider: ProviderSettings) => void, options: BeginOptions = {}): Promise<Flow> {
    const client = await oidc(http, edit);
    return new Flow(client, http, await client.begin('keycloak', CALLBACK, options));
  }

  static async create(): Promise<Flow> {
    return Flow.start(await provider());
  }
}

const refusal = (code: ErrorCode) => (error: unknown) => error instanceof OneAuthError && error.code === code;

function query(url: string): Record<string, string> {
  return Object.fromEntries(new URL(url).searchParams);
}

test('authorization_url_carries_pkce_state_nonce_and_scopes', async () => {
  const flow = await Flow.create();
  const url = flow.begin.authorizationUrl;
  assert.ok(url.startsWith(AUTHORIZE));
  const pending = flow.begin.pending;
  const parameters = query(url);
  assert.equal(parameters.response_type, 'code');
  assert.equal(parameters.client_id, CLIENT_ID);
  assert.equal(parameters.redirect_uri, CALLBACK);
  assert.equal(parameters.scope, 'openid email');
  assert.equal(parameters.state, pending.state);
  assert.equal(parameters.nonce, pending.nonce);
  assert.equal(parameters.code_challenge_method, 'S256');
  assert.equal(parameters.code_challenge, createHash('sha256').update(pending.pkce_verifier).digest('base64url'));
  assert.ok(!('prompt' in parameters));
  assert.ok(!('max_age' in parameters));
  assert.equal(pending.provider, 'keycloak');
});

test('begin_checks_the_provider_and_the_callback_url', async () => {
  const client = await oidc(await provider());
  await assert.rejects(client.begin('other', CALLBACK), refusal('unknown_provider'));
  await assert.rejects(client.begin('keycloak', 'http://app.example.test/callback'), refusal('invalid_redirect_url'));
  await assert.rejects(client.begin('keycloak', '/login/callback'), refusal('invalid_redirect_url'));
  await client.begin('keycloak', 'http://localhost:8787/callback');
});

test('settings_are_checked', async () => {
  const http = new MockHttp();
  const problem = async (edit: (provider: ProviderSettings) => void): Promise<string | undefined> => {
    try {
      await oidc(http, edit);
    } catch (error) {
      assert.ok(error instanceof OneAuthError && error.code === 'settings', `expected a settings error, got ${error}`);
      return error.setting;
    }
    assert.fail('expected a settings error');
  };
  for (const name of ['', 'Keycloak', '-keycloak', 'key cloak', 'key_cloak', 'a'.repeat(33)]) {
    assert.equal(
      await problem((provider) => {
        provider.name = name;
      }),
      `auth.oidc.providers[${name}].name`,
    );
  }
  const setting = (key: string) => `auth.oidc.providers[keycloak].${key}`;
  assert.equal(await problem((provider) => delete provider.issuer), setting('issuer'));
  assert.equal(
    await problem((provider) => {
      provider.issuer = 'http://sso.example.test';
    }),
    setting('issuer'),
  );
  assert.equal(
    await problem((provider) => {
      provider.clientId = ' ';
    }),
    setting('client_id'),
  );
  assert.equal(await problem((provider) => delete provider.clientSecret), setting('client_secret'));
  assert.equal(
    await problem((provider) => {
      provider.clientSecretFile = '/run/secrets/keycloak';
    }),
    setting('client_secret'),
  );
  assert.equal(
    await problem((provider) => {
      delete provider.clientSecret;
      provider.clientSecretFile = '/nonexistent/one-auth-secret';
    }),
    setting('client_secret_file'),
  );
  assert.equal(
    await problem((provider) => {
      provider.scopes = ['openid email'];
    }),
    setting('scopes'),
  );
  assert.equal(
    await problem((provider) => {
      provider.groupsClaim = ' ';
    }),
    setting('groups_claim'),
  );
  assert.equal(
    await problem((provider) => {
      provider.kind = 'github';
      delete provider.issuer;
      provider.groupsClaim = 'groups';
    }),
    setting('groups_claim'),
  );

  await assert.rejects(
    Oidc.create({ providers: [settings(), settings()] }, { fetch: http.fetch }),
    (error) => error instanceof OneAuthError && error.code === 'settings' && error.problem === 'is used twice',
  );
});

test('providers_are_listed_in_order', async () => {
  const github: ProviderSettings = { ...settings(), name: 'github', kind: 'github' };
  delete github.issuer;
  delete github.label;
  const client = await Oidc.create({ providers: [settings(), github] });
  assert.deepEqual(client.providers(), [
    { name: 'keycloak', label: 'Keycloak' },
    { name: 'github', label: 'github' },
  ]);
  assert.ok(client.isEnabled());
  const none: OidcSettings = { providers: [] };
  assert.ok(!(await Oidc.create(none)).isEnabled());
});

test('another_issuer_in_discovery_is_refused', async () => {
  const client = await oidc(await providerWith(discovery('https://evil.example.test')));
  await assert.rejects(client.begin('keycloak', CALLBACK), refusal('issuer_mismatch'));
});

test('insecure_endpoint_is_refused', async () => {
  const document = { ...discovery(ISSUER), token_endpoint: 'http://sso.example.test/realms/main/token' };
  const client = await oidc(await providerWith(document));
  await assert.rejects(
    client.begin('keycloak', CALLBACK),
    (error) => error instanceof OneAuthError && error.code === 'insecure_url' && error.step === 'discovery',
  );
});

test('failed_discovery_is_retried_after_a_minute_only', async () => {
  const http = new MockHttp().reply('GET', DISCOVERY, 503, '{}');
  const client = await oidc(http);
  await assert.rejects(
    client.begin('keycloak', CALLBACK),
    (error) => error instanceof OneAuthError && error.code === 'status' && error.status === 503,
  );
  await assert.rejects(
    client.begin('keycloak', CALLBACK),
    (error) => error instanceof OneAuthError && error.code === 'unreachable' && error.step === 'discovery',
  );
  assert.equal(http.count(DISCOVERY), 1);
});

test('last_good_discovery_serves_while_the_provider_fails', async () => {
  const flow = await Flow.create();
  discoveryOf(flow.oidc, 'keycloak').backdate(25 * HOUR);
  flow.http.set('GET', DISCOVERY, 500, '{}');
  await flow.oidc.begin('keycloak', CALLBACK);
  await flow.oidc.begin('keycloak', CALLBACK);
  assert.equal(flow.http.count(DISCOVERY), 2, 'asked again once, not on every sign-in');
});

test('discovery_is_cached', async () => {
  const flow = await Flow.create();
  await flow.oidc.begin('keycloak', CALLBACK);
  assert.equal(flow.http.count(DISCOVERY), 1);
});
