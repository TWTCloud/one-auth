import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { inspect } from 'node:util';

import { SignJWT } from 'jose';

import { OneAuthError, type ErrorCode } from '../error.ts';
import type { Fetch } from '../fetch.ts';
import { Secret, type OidcSettings, type ProviderSettings } from '../settings.ts';
import { claims, forgedKey, jwks, MockHttp, sign, signingKey, unsigned } from '../testing/index.ts';
import { discoveryOf, Oidc, type Begin, type BeginOptions, type Login, type PendingLogin } from './index.ts';

const ISSUER = 'https://sso.example.test/realms/main';
const DISCOVERY = 'https://sso.example.test/realms/main/.well-known/openid-configuration';
const AUTHORIZE = 'https://sso.example.test/realms/main/auth';
const TOKEN = 'https://sso.example.test/realms/main/token';
const USERINFO = 'https://sso.example.test/realms/main/userinfo';
const KEYS = 'https://sso.example.test/realms/main/certs';
const CALLBACK = 'https://app.example.test/login/oidc/keycloak/callback';
const CLIENT_ID = 'app';
const SECRET = 'client-s3cret';
const SUBJECT = '248289761001';
const GROUPS = ['/Admins/PXE', 'operators'];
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

  /** A sign-in with a provider whose `groups_claim` is `groups`. */
  static async withGroups(): Promise<Flow> {
    return Flow.start(await provider(), withGroupsClaim);
  }

  /** Valid ID token claims for this sign-in, without groups. */
  claims(): Record<string, unknown> {
    return { ...claims(ISSUER, CLIENT_ID, SUBJECT), nonce: this.begin.pending.nonce, email_verified: true };
  }

  userinfoReply(body: Record<string, unknown>): void {
    this.http.push('GET', USERINFO, 200, 'application/json', JSON.stringify(body));
  }

  tokenReply(idToken: string | undefined): void {
    const body: Record<string, unknown> = { access_token: 'access-123', token_type: 'Bearer', expires_in: 300 };
    if (idToken !== undefined) body.id_token = idToken;
    this.http.push('POST', TOKEN, 200, 'application/json', JSON.stringify(body));
  }

  callback(): string {
    return `state=${this.begin.pending.state}&code=the-code&session_state=ignored`;
  }

  finishWith(pending: PendingLogin, query: string): Promise<Login> {
    return this.oidc.finish('keycloak', pending, query);
  }

  finish(): Promise<Login> {
    return this.finishWith({ ...this.begin.pending }, this.callback());
  }

  /** Signs `claims`, answers the token request with it, and finishes. */
  async finishSigned(claims: Record<string, unknown>): Promise<Login> {
    this.tokenReply(await sign(claims, await signingKey()));
    return this.finish();
  }
}

function withGroupsClaim(provider: ProviderSettings): void {
  provider.groupsClaim = 'groups';
}

function without(claims: Record<string, unknown>, ...names: string[]): Record<string, unknown> {
  const kept = { ...claims };
  for (const name of names) delete kept[name];
  return kept;
}

async function idTokenRefusal(login: Promise<Login>): Promise<string | undefined> {
  try {
    await login;
  } catch (error) {
    assert.ok(error instanceof OneAuthError && error.code === 'invalid_id_token', `expected a refused ID token, got ${error}`);
    return error.reason;
  }
  assert.fail('expected a refused ID token');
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
  await assert.rejects(client.begin('keycloak', `${CALLBACK}?tenant=a`), refusal('invalid_redirect_url'));
  await assert.rejects(client.begin('keycloak', `${CALLBACK}?`), refusal('invalid_redirect_url'));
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

test('discovery_reads_only_the_fields_it_uses', async () => {
  // Fields the package does not use may be missing or invalid, and `null` is an absent field.
  const document = without(discovery(ISSUER), 'response_types_supported', 'subject_types_supported', 'id_token_signing_alg_values_supported');
  Object.assign(document, {
    op_tos_uri: '',
    userinfo_endpoint: null,
    token_endpoint_auth_methods_supported: null,
    authorization_response_iss_parameter_supported: 'true',
  });
  const flow = await Flow.start(await providerWith(document));
  const login = await flow.finishSigned(without(flow.claims(), 'email'));
  assert.equal(login.identity.email, undefined, 'no userinfo endpoint to ask');
  assert.equal(flow.http.count(USERINFO), 0);
  assert.ok(flow.http.last(TOKEN).headers.has('authorization'));

  // A field it uses must have the right type.
  const http = await providerWith({ ...discovery(ISSUER), token_endpoint_auth_methods_supported: 'client_secret_post' });
  await assert.rejects((await oidc(http)).begin('keycloak', CALLBACK), (error) => error instanceof OneAuthError && error.code === 'unreadable' && error.step === 'discovery');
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

test('finishes_a_valid_login', async () => {
  const flow = await Flow.start(await provider(), undefined, { data: 'invitation-7f3a' });
  const login = await flow.finishSigned(flow.claims());
  assert.equal(login.identity.issuer, ISSUER);
  assert.equal(login.identity.subject, SUBJECT);
  assert.equal(login.identity.email, 'jane.doe@example.test');
  assert.ok(login.identity.emailVerified);
  assert.ok(!login.reauthenticated);
  assert.equal(login.data, 'invitation-7f3a');
  assert.deepEqual(login.groups, []);
  const request = flow.http.last(TOKEN);
  const form = new URLSearchParams(request.body);
  assert.equal(form.get('grant_type'), 'authorization_code');
  assert.equal(form.get('code'), 'the-code');
  assert.equal(form.get('redirect_uri'), CALLBACK);
  assert.equal(form.get('code_verifier'), flow.begin.pending.pkce_verifier);
  assert.ok(!form.has('client_secret'));
  assert.ok(request.headers.get('authorization')?.startsWith('Basic '));
  assert.equal(flow.http.count(USERINFO), 0, 'the ID token has the email and its verification');
});

test('client_secret_post_when_basic_is_not_offered', async () => {
  const document = { ...discovery(ISSUER), token_endpoint_auth_methods_supported: ['client_secret_post'] };
  const flow = await Flow.start(await providerWith(document));
  await flow.finishSigned(flow.claims());
  const request = flow.http.last(TOKEN);
  assert.equal(request.headers.get('authorization'), null);
  assert.ok(request.body.includes(`client_secret=${SECRET}`));
});

test('pending_login_round_trips_through_json', async () => {
  const flow = await Flow.create();
  const pending = JSON.parse(JSON.stringify(flow.begin.pending)) as PendingLogin;
  flow.tokenReply(await sign(flow.claims(), await signingKey()));
  await flow.finishWith(pending, flow.callback());
  for (const printed of [inspect(flow.begin), inspect(flow.begin.pending)]) {
    assert.ok(!printed.includes(flow.begin.pending.state), printed);
    assert.ok(!printed.includes(flow.begin.pending.pkce_verifier), printed);
  }
});

test('client_secret_is_read_from_a_file', async () => {
  const path = join(tmpdir(), `one-auth-test-secret-${process.pid}`);
  await writeFile(path, `${SECRET}\n`);
  const flow = await Flow.start(await provider(), (entry) => {
    delete entry.clientSecret;
    entry.clientSecretFile = path;
  });
  await rm(path);
  await flow.finishSigned(flow.claims());
  const expected = Buffer.from(`${CLIENT_ID}:${SECRET}`).toString('base64');
  assert.equal(flow.http.last(TOKEN).headers.get('authorization'), `Basic ${expected}`);
});

test('wrong_state_is_refused', async () => {
  const flow = await Flow.create();
  await assert.rejects(flow.finishWith({ ...flow.begin.pending }, 'state=forged&code=the-code'), refusal('state_mismatch'));
  assert.equal(flow.http.count(TOKEN), 0, 'the code is never sent');
});

test('callback_from_another_sign_in_is_refused', async () => {
  const flow = await Flow.create();
  const other = await flow.oidc.begin('keycloak', CALLBACK);
  const theirs = `state=${other.pending.state}&code=their-code`;
  await assert.rejects(flow.finishWith({ ...flow.begin.pending }, theirs), refusal('state_mismatch'));
});

test('expired_pending_login_is_refused', async () => {
  const flow = await Flow.create();
  const old = { ...flow.begin.pending, started_at: flow.begin.pending.started_at - 11 * 60 };
  await assert.rejects(flow.finishWith(old, flow.callback()), refusal('login_expired'));
  const future = { ...flow.begin.pending, started_at: flow.begin.pending.started_at + 5 * 60 };
  await assert.rejects(flow.finishWith(future, flow.callback()), refusal('login_expired'));
});

test('malformed_pending_login_is_refused', async () => {
  const flow = await Flow.create();
  const pending = flow.begin.pending as unknown as Record<string, unknown>;
  const finish = (stored: unknown) => flow.oidc.finish('keycloak', stored as PendingLogin, flow.callback());
  for (const startedAt of ['yesterday', 1.5, null, Number.NaN]) {
    await assert.rejects(finish({ ...pending, started_at: startedAt }), refusal('login_expired'), String(startedAt));
  }
  for (const stored of [null, 'pending', without(pending, 'pkce_verifier'), { ...pending, state: 7 }, { ...pending, data: {} }]) {
    await assert.rejects(finish(stored), refusal('malformed_callback'), inspect(stored));
  }
  assert.equal(flow.http.count(TOKEN), 0);
});

test('provider_mismatch_is_refused', async () => {
  const flow = await Flow.create();
  await assert.rejects(flow.oidc.finish('github', { ...flow.begin.pending }, flow.callback()), refusal('provider_mismatch'));
});

test('provider_error_is_reported', async () => {
  const flow = await Flow.create();
  const query = `error=access_denied&error_description=User+said+no&state=${flow.begin.pending.state}`;
  await assert.rejects(
    flow.finishWith({ ...flow.begin.pending }, query),
    (error) => error instanceof OneAuthError && error.code === 'denied' && error.error === 'access_denied',
  );
});

test('iss_parameter_is_required_when_announced', async () => {
  const document = { ...discovery(ISSUER), authorization_response_iss_parameter_supported: true };
  const flow = await Flow.start(await providerWith(document));
  await assert.rejects(flow.finish(), refusal('issuer_mismatch'));
  assert.equal(flow.http.count(TOKEN), 0);
  flow.tokenReply(await sign(flow.claims(), await signingKey()));
  await flow.finishWith({ ...flow.begin.pending }, `${flow.callback()}&iss=${encodeURIComponent(ISSUER)}`);
});

test('wrong_iss_parameter_is_refused', async () => {
  const flow = await Flow.create();
  const evil = `${flow.callback()}&iss=${encodeURIComponent('https://evil.example.test')}`;
  await assert.rejects(flow.finishWith({ ...flow.begin.pending }, evil), refusal('issuer_mismatch'));
  flow.tokenReply(await sign(flow.claims(), await signingKey()));
  await flow.finishWith({ ...flow.begin.pending }, `${flow.callback()}&iss=${encodeURIComponent(ISSUER)}`);
});

test('refused_code_is_reported', async () => {
  const flow = await Flow.create();
  flow.http.push('POST', TOKEN, 400, 'application/json', '{"error":"invalid_grant","error_description":"Code not valid"}');
  await assert.rejects(
    flow.finish(),
    (error) => error instanceof OneAuthError && error.code === 'token_refused' && error.error === 'invalid_grant',
  );
});

test('missing_id_token_is_refused', async () => {
  const flow = await Flow.create();
  flow.tokenReply(undefined);
  assert.equal(await idTokenRefusal(flow.finish()), 'missing');
});

test('wrong_audience_is_refused', async () => {
  const flow = await Flow.create();
  const audience = { ...claims(ISSUER, 'another-app', SUBJECT), nonce: flow.begin.pending.nonce };
  assert.equal(await idTokenRefusal(flow.finishSigned(audience)), 'issued for another audience');
});

test('foreign_authorized_party_is_refused', async () => {
  const flow = await Flow.create();
  assert.equal(await idTokenRefusal(flow.finishSigned({ ...flow.claims(), azp: 'another-app' })), 'issued to another party');
  const same = await Flow.create();
  await same.finishSigned({ ...same.claims(), azp: CLIENT_ID });
});

test('wrong_issuer_in_the_token_is_refused', async () => {
  const flow = await Flow.create();
  const evil = { ...claims('https://evil.example.test', CLIENT_ID, SUBJECT), nonce: flow.begin.pending.nonce };
  assert.equal(await idTokenRefusal(flow.finishSigned(evil)), 'issued by another issuer');
});

test('token_without_subject_is_refused', async () => {
  const flow = await Flow.create();
  const anonymous = { ...claims(ISSUER, CLIENT_ID, ''), nonce: flow.begin.pending.nonce };
  assert.equal(await idTokenRefusal(flow.finishSigned(anonymous)), 'it has no subject');
});

test('bad_signature_is_refused', async () => {
  const flow = await Flow.create();
  flow.tokenReply(await sign(flow.claims(), await forgedKey()));
  assert.equal(await idTokenRefusal(flow.finish()), 'bad signature');
});

test('unsigned_token_is_refused', async () => {
  const flow = await Flow.create();
  flow.tokenReply(unsigned(flow.claims()));
  assert.equal(await idTokenRefusal(flow.finish()), 'unsigned');
});

test('expired_token_is_refused', async () => {
  const flow = await Flow.create();
  const past = Math.floor(Date.now() / 1000) - 3600;
  assert.equal(await idTokenRefusal(flow.finishSigned({ ...flow.claims(), exp: past, iat: past - 300 })), 'expired');
});

test('wrong_nonce_is_refused', async () => {
  const flow = await Flow.create();
  assert.equal(
    await idTokenRefusal(flow.finishSigned({ ...flow.claims(), nonce: 'replayed-nonce' })),
    'the nonce does not match',
  );
});

test('transport_errors_keep_the_failing_step', async () => {
  const missingToken = await Flow.create();
  await assert.rejects(missingToken.finish(), (error) =>
    error instanceof OneAuthError && error.code === 'unreachable' && error.step === 'token');

  const missingUserinfo = await Flow.create();
  await assert.rejects(missingUserinfo.finishSigned(without(missingUserinfo.claims(), 'email', 'email_verified')), (error) =>
    error instanceof OneAuthError && error.code === 'unreachable' && error.step === 'userinfo');
});

test('email_comes_from_userinfo_when_missing', async () => {
  const flow = await Flow.create();
  flow.http.push('GET', USERINFO, 200, 'Application/JSON \t; charset=utf-8',
    JSON.stringify({ sub: SUBJECT, email: 'Jane@Example.test', email_verified: 'true' }));
  const login = await flow.finishSigned(without(flow.claims(), 'email', 'email_verified'));
  assert.equal(login.identity.email, 'jane@example.test');
  assert.ok(login.identity.emailVerified, 'a string "true" is read as true');
  assert.equal(flow.http.last(USERINFO).headers.get('authorization'), 'Bearer access-123');
});

test('userinfo_about_another_subject_is_refused', async () => {
  const flow = await Flow.create();
  flow.userinfoReply({ sub: 'someone-else', email: 'mallory@example.test', email_verified: true });
  await assert.rejects(flow.finishSigned(without(flow.claims(), 'email')), refusal('subject_mismatch'));
});

test('explicit_unverified_email_stands_when_userinfo_is_silent', async () => {
  const flow = await Flow.start(await provider(), (entry) => {
    entry.assumeEmailVerified = true;
  });
  flow.userinfoReply({ sub: SUBJECT, email: 'jane@example.test' });
  const { identity } = await flow.finishSigned({ ...without(flow.claims(), 'email'), email_verified: false });
  assert.equal(identity.email, 'jane@example.test');
  assert.ok(!identity.emailVerified);
});

test('assume_email_verified_applies_only_when_absent', async () => {
  const document = without(discovery(ISSUER), 'userinfo_endpoint');
  const assuming = (entry: ProviderSettings) => {
    entry.assumeEmailVerified = true;
  };
  let flow = await Flow.start(await providerWith(document), assuming);
  assert.ok((await flow.finishSigned(without(flow.claims(), 'email_verified'))).identity.emailVerified);

  flow = await Flow.start(await providerWith(document), assuming);
  assert.ok(!(await flow.finishSigned({ ...flow.claims(), email_verified: false })).identity.emailVerified);

  flow = await Flow.start(await providerWith(document));
  assert.ok(!(await flow.finishSigned(without(flow.claims(), 'email_verified'))).identity.emailVerified);
});

test('groups_are_read_only_when_asked_for', async () => {
  // Without `groups_claim`, groups in any shape are ignored, and userinfo is not read for them.
  const ignored = [{ groups: GROUPS }, { groups: 'admins' }, { groups: ['admins', 7] }, { _claim_names: { groups: 'src1' } }];
  for (const extra of ignored) {
    const flow = await Flow.create();
    const login = await flow.finishSigned({ ...flow.claims(), ...extra });
    assert.deepEqual(login.groups, [], inspect(extra));
    assert.equal(flow.http.count(USERINFO), 0, inspect(extra));
  }
});

test('groups_come_from_the_id_token_as_sent', async () => {
  const flow = await Flow.withGroups();
  const login = await flow.finishSigned({ ...flow.claims(), groups: GROUPS });
  assert.deepEqual(login.groups, GROUPS, 'same case, same order');
  assert.equal(flow.http.count(USERINFO), 0);
});

test('groups_are_passed_on_untouched', async () => {
  // Neither deduplicated, sorted, lowercased nor trimmed: the application decides what matches.
  const sent = ['/equipe/pxe', '/Equipe/pxe', '/equipe/pxe', ' ops '];
  let flow = await Flow.withGroups();
  assert.deepEqual((await flow.finishSigned({ ...flow.claims(), groups: sent })).groups, sent);

  flow = await Flow.withGroups();
  flow.userinfoReply({ sub: SUBJECT, groups: sent });
  assert.deepEqual((await flow.finishSigned(flow.claims())).groups, sent);
});

test('groups_come_from_userinfo_when_the_id_token_has_none', async () => {
  const flow = await Flow.withGroups();
  flow.userinfoReply({ sub: SUBJECT, email: 'other@example.test', groups: ['operators'] });
  const login = await flow.finishSigned(flow.claims());
  assert.deepEqual(login.groups, ['operators']);
  assert.equal(login.identity.email, 'jane.doe@example.test', "the ID token's email stands: it came with its verification");
  assert.equal(flow.http.last(USERINFO).headers.get('authorization'), 'Bearer access-123');
});

test('groups_claim_is_a_setting', async () => {
  const roles = (entry: ProviderSettings) => {
    entry.groupsClaim = 'roles';
  };
  let flow = await Flow.start(await provider(), roles);
  assert.deepEqual((await flow.finishSigned({ ...flow.claims(), roles: ['pxe-admin'], groups: ['ignored'] })).groups, ['pxe-admin']);
  assert.equal(flow.http.count(USERINFO), 0);

  flow = await Flow.start(await provider(), roles);
  flow.userinfoReply({ sub: SUBJECT, roles: ['pxe-operator'] });
  assert.deepEqual((await flow.finishSigned({ ...flow.claims(), groups: ['ignored'] })).groups, ['pxe-operator']);
});

test('no_groups_claim_means_no_groups', async () => {
  // Set, but absent from the ID token and from userinfo: no groups, and no error.
  let flow = await Flow.withGroups();
  flow.userinfoReply({ sub: SUBJECT });
  assert.deepEqual((await flow.finishSigned(flow.claims())).groups, []);
  assert.equal(flow.http.count(USERINFO), 1);

  // A null claim is an absent one.
  flow = await Flow.withGroups();
  flow.userinfoReply({ sub: SUBJECT, groups: ['operators'] });
  assert.deepEqual((await flow.finishSigned({ ...flow.claims(), groups: null })).groups, ['operators']);

  // An empty list is an answer: userinfo is not asked.
  flow = await Flow.withGroups();
  assert.deepEqual((await flow.finishSigned({ ...flow.claims(), groups: [] })).groups, []);
  assert.equal(flow.http.count(USERINFO), 0);

  flow = await Flow.start(await providerWith(without(discovery(ISSUER), 'userinfo_endpoint')), withGroupsClaim);
  assert.deepEqual((await flow.finishSigned(flow.claims())).groups, []);
});

test('groups_that_are_not_a_list_of_strings_are_refused', async () => {
  for (const groups of ['admins', ['admins', 7], ['admins', null], { admins: true }, true]) {
    const flow = await Flow.withGroups();
    await assert.rejects(flow.finishSigned({ ...flow.claims(), groups }), refusal('invalid_groups'), inspect(groups));
  }
  const flow = await Flow.withGroups();
  flow.userinfoReply({ sub: SUBJECT, groups: 'admins' });
  await assert.rejects(flow.finishSigned(flow.claims()), refusal('invalid_groups'));
});

test('distributed_groups_are_refused', async () => {
  // Entra ID above 200 groups: the claim moves to Microsoft Graph, which the package does not call.
  let flow = await Flow.withGroups();
  const overage = {
    ...flow.claims(),
    _claim_names: { groups: 'src1' },
    _claim_sources: { src1: { endpoint: 'https://graph.example.test/v1.0/users/1/getMemberObjects' } },
  };
  await assert.rejects(flow.finishSigned(overage), refusal('invalid_groups'));
  assert.equal(flow.http.count(USERINFO), 0);

  flow = await Flow.withGroups();
  flow.userinfoReply({ sub: SUBJECT });
  assert.deepEqual((await flow.finishSigned({ ...flow.claims(), _claim_names: { address: 'src1' } })).groups, []);
});

const now = () => Math.floor(Date.now() / 1000);

test('reauthentication_adds_prompt_and_max_age', async () => {
  const flow = await Flow.start(await provider(), undefined, { reauthenticate: SUBJECT });
  const parameters = query(flow.begin.authorizationUrl);
  assert.equal(parameters.prompt, 'login');
  assert.equal(parameters.max_age, '60');
  const login = await flow.finishSigned({ ...flow.claims(), auth_time: now() });
  assert.ok(login.reauthenticated);
  assert.notEqual(login.authTime, undefined);
});

test('reauthentication_of_another_person_is_refused', async () => {
  const flow = await Flow.start(await provider(), undefined, { reauthenticate: 'the-signed-in-person' });
  await assert.rejects(flow.finishSigned({ ...flow.claims(), auth_time: now() }), refusal('wrong_account'));
});

test('reauthentication_without_auth_time_is_refused', async () => {
  const flow = await Flow.start(await provider(), undefined, { reauthenticate: SUBJECT });
  await assert.rejects(flow.finishSigned(flow.claims()), refusal('reauthentication_not_proven'));
});

test('old_auth_time_is_refused', async () => {
  const flow = await Flow.start(await provider(), undefined, { reauthenticate: SUBJECT });
  await assert.rejects(flow.finishSigned({ ...flow.claims(), auth_time: now() - 5 * 60 }), refusal('reauthentication_not_proven'));
});

test('tolerates_a_missing_trailing_slash', async () => {
  const issuer = 'https://sso.example.test/realms/main/';
  const flow = await Flow.start(await providerWith(discovery(issuer)));
  const login = await flow.finishSigned({ ...claims(issuer, CLIENT_ID, SUBJECT), nonce: flow.begin.pending.nonce, email_verified: true });
  assert.equal(login.identity.issuer, issuer);
});

const GH_AUTHORIZE = 'https://github.com/login/oauth/authorize';
const GH_TOKEN = 'https://github.com/login/oauth/access_token';
const GH_USER = 'https://api.github.com/user';
const GH_EMAILS = 'https://api.github.com/user/emails';
const GH_CALLBACK = 'https://app.example.test/login/oidc/github/callback';

function githubOidc(http: MockHttp, issuer?: string): Promise<Oidc> {
  const github: ProviderSettings = {
    name: 'github',
    kind: 'github',
    clientId: 'Ov23liExample',
    clientSecret: new Secret('github-s3cret'),
    assumeEmailVerified: false,
  };
  if (issuer !== undefined) github.issuer = issuer;
  return Oidc.create({ providers: [github] }, { fetch: http.fetch });
}

function githubTokenReply(http: MockHttp, url: string): void {
  http.push('POST', url, 200, 'application/json', '{"access_token":"gho_example","token_type":"bearer","scope":"user:email"}');
}

test('github_identity_uses_numeric_id_and_primary_verified_email', async () => {
  const http = new MockHttp()
    .reply('GET', GH_USER, 200, '{"id": 583231, "login": "octocat"}')
    .reply(
      'GET',
      GH_EMAILS,
      200,
      '[{"email":"old@example.test","primary":false,"verified":true},{"email":"Octo.Cat@Example.test","primary":true,"verified":true}]',
    );
  const oidc = await githubOidc(http);
  const begin = await oidc.begin('github', GH_CALLBACK);
  const parameters = query(begin.authorizationUrl);
  assert.ok(begin.authorizationUrl.startsWith(GH_AUTHORIZE));
  assert.equal(parameters.scope, 'user:email');
  assert.equal(parameters.state, begin.pending.state);
  assert.equal(parameters.code_challenge_method, 'S256');
  assert.equal(begin.pending.nonce, undefined);

  githubTokenReply(http, GH_TOKEN);
  const login = await oidc.finish('github', begin.pending, `state=${begin.pending.state}&code=gh-code`);
  assert.equal(login.identity.issuer, 'https://github.com');
  assert.equal(login.identity.subject, '583231');
  assert.equal(login.identity.email, 'octo.cat@example.test');
  assert.ok(login.identity.emailVerified);
  assert.equal(login.authTime, undefined);
  assert.deepEqual(login.groups, []);

  const tokenRequest = http.last(GH_TOKEN);
  assert.ok(tokenRequest.body.includes('client_secret=github-s3cret'));
  assert.ok(tokenRequest.body.includes('code_verifier='));
  const userRequest = http.last(GH_USER);
  assert.equal(userRequest.headers.get('authorization'), 'Bearer gho_example');
  assert.equal(userRequest.headers.get('user-agent'), 'one-auth');
});

test('unverified_or_missing_email_is_not_verified', async () => {
  const http = new MockHttp().reply('GET', GH_USER, 200, '{"id": 1}').reply('GET', GH_EMAILS, 404, '{"message":"Not Found"}');
  const oidc = await githubOidc(http);
  const begin = await oidc.begin('github', GH_CALLBACK);
  githubTokenReply(http, GH_TOKEN);
  const login = await oidc.finish('github', begin.pending, `state=${begin.pending.state}&code=gh-code`);
  assert.equal(login.identity.email, undefined);
  assert.ok(!login.identity.emailVerified);
});

test('github_error_with_a_success_status_is_a_refusal', async () => {
  const http = new MockHttp();
  const oidc = await githubOidc(http);
  const begin = await oidc.begin('github', GH_CALLBACK);
  http.push(
    'POST',
    GH_TOKEN,
    200,
    'application/json',
    '{"error":"bad_verification_code","error_description":"The code passed is incorrect or expired."}',
  );
  await assert.rejects(
    oidc.finish('github', begin.pending, `state=${begin.pending.state}&code=gh-code`),
    (error) => error instanceof OneAuthError && error.code === 'token_refused' && error.error === 'bad_verification_code',
  );
});

test('github_names_its_authorization_server_in_iss', async () => {
  const http = new MockHttp().reply('GET', GH_USER, 200, '{"id": 583231}').reply('GET', GH_EMAILS, 200, '[]');
  githubTokenReply(http, GH_TOKEN);
  const oidc = await githubOidc(http);

  const identityIssuer = await oidc.begin('github', GH_CALLBACK);
  await assert.rejects(
    oidc.finish('github', identityIssuer.pending, `state=${identityIssuer.pending.state}&code=gh-code&iss=https%3A%2F%2Fgithub.com`),
    refusal('issuer_mismatch'),
  );

  const authorizationServer = await oidc.begin('github', GH_CALLBACK);
  const login = await oidc.finish(
    'github',
    authorizationServer.pending,
    `state=${authorizationServer.pending.state}&code=gh-code&iss=https%3A%2F%2Fgithub.com%2Flogin%2Foauth`,
  );
  assert.equal(login.identity.issuer, 'https://github.com');
});

test('github_refuses_reauthentication', async () => {
  const oidc = await githubOidc(new MockHttp());
  await assert.rejects(oidc.begin('github', GH_CALLBACK, { reauthenticate: '583231' }), refusal('reauthentication_unsupported'));
});

test('github_enterprise_uses_api_v3', async () => {
  const http = new MockHttp()
    .reply('GET', 'https://github.example.test/api/v3/user', 200, '{"id": 42}')
    .reply('GET', 'https://github.example.test/api/v3/user/emails', 200, '[]');
  const oidc = await githubOidc(http, 'https://github.example.test/');
  const begin = await oidc.begin('github', GH_CALLBACK);
  assert.ok(begin.authorizationUrl.startsWith('https://github.example.test/login/oauth/authorize?'));
  githubTokenReply(http, 'https://github.example.test/login/oauth/access_token');
  const login = await oidc.finish('github', begin.pending, `state=${begin.pending.state}&code=gh-code`);
  assert.equal(login.identity.issuer, 'https://github.example.test');
  assert.equal(login.identity.subject, '42');
});

// Found by the review of the TypeScript package: behaviors of the crate that no Rust test pins.

test('signed_userinfo_is_verified', async () => {
  const flow = await Flow.withGroups();
  const userinfo = { iss: ISSUER, aud: CLIENT_ID, sub: SUBJECT, email: 'Jane@Example.test', email_verified: true, groups: GROUPS };
  flow.http.push('GET', USERINFO, 200, 'Application/JWT ; charset=utf-8', await sign(userinfo, await signingKey()));
  const login = await flow.finishSigned(without(flow.claims(), 'email', 'email_verified'));
  assert.equal(login.identity.email, 'jane@example.test');
  assert.ok(login.identity.emailVerified);
  assert.deepEqual(login.groups, GROUPS);
});

test('signed_userinfo_must_come_from_the_provider_for_this_client', async () => {
  const valid = { iss: ISSUER, aud: CLIENT_ID, sub: SUBJECT, email: 'jane@example.test', email_verified: true };
  const cases: [string, Record<string, unknown>, boolean, ErrorCode][] = [
    ['forged', valid, true, 'unreadable'],
    ['without issuer', without(valid, 'iss'), false, 'unreadable'],
    ['from another issuer', { ...valid, iss: 'https://elsewhere.example.test' }, false, 'unreadable'],
    ['without audience', without(valid, 'aud'), false, 'unreadable'],
    ['for another client', { ...valid, aud: 'other-app' }, false, 'unreadable'],
    ['about another person', { ...valid, sub: 'someone-else' }, false, 'subject_mismatch'],
  ];
  for (const [name, userinfo, forged, code] of cases) {
    const flow = await Flow.create();
    flow.http.push('GET', USERINFO, 200, 'application/jwt', await sign(userinfo, forged ? await forgedKey() : await signingKey()));
    await assert.rejects(
      flow.finishSigned(without(flow.claims(), 'email')),
      (error) => error instanceof OneAuthError && error.code === code && (code !== 'unreadable' || error.step === 'userinfo'),
      name,
    );
  }
});

test('userinfo_of_another_content_type_is_refused', async () => {
  const flow = await Flow.create();
  flow.http.push('GET', USERINFO, 200, 'text/html', JSON.stringify({ sub: SUBJECT, email: 'jane@example.test' }));
  await assert.rejects(
    flow.finishSigned(without(flow.claims(), 'email')),
    (error) => error instanceof OneAuthError && error.code === 'status' && error.step === 'userinfo' && error.status === 200,
  );
});

test('null_is_absent_in_tokens_and_discovery', async () => {
  const document = { ...discovery(ISSUER), userinfo_endpoint: null, token_endpoint_auth_methods_supported: null };
  const flow = await Flow.start(await providerWith(document));
  const login = await flow.finishSigned({ ...flow.claims(), azp: null });
  assert.equal(login.identity.email, 'jane.doe@example.test');
  assert.equal(login.authTime, undefined);

  const refused = await Flow.create();
  assert.equal(await idTokenRefusal(refused.finishSigned({ ...refused.claims(), auth_time: null })), 'malformed');
});

test('callback_url_is_sent_as_parsed', async () => {
  const client = await oidc(await provider());
  const begin = await client.begin('keycloak', ' https://APP.example.test:443/login/oidc/keycloak/callback');
  assert.equal(query(begin.authorizationUrl).redirect_uri, CALLBACK);
  assert.equal(begin.pending.redirect_url, CALLBACK);
  await assert.rejects(client.begin('keycloak', new URL(CALLBACK) as unknown as string), refusal('invalid_redirect_url'));
});

test('token_endpoint_failures_are_reported_as_the_crate_does', async () => {
  const tokens = JSON.stringify({ access_token: 'access-123', token_type: 'Bearer' });
  const cases: [number, string, string, ErrorCode, string?][] = [
    [401, 'application/json', '', 'token_refused'],
    [302, 'text/html', '', 'token_refused'],
    [400, 'application/json', JSON.stringify({ error: 'invalid_grant' }), 'token_refused', 'invalid_grant'],
    [500, 'text/html', '<html>Internal error</html>', 'unreadable'],
    [200, 'text/html', tokens, 'token_refused'],
    [200, 'application/json', '', 'token_refused'],
    [200, 'application/json', JSON.stringify({ access_token: 'access-123' }), 'unreadable'],
  ];
  for (const [status, contentType, body, code, oauthError] of cases) {
    const flow = await Flow.create();
    flow.http.push('POST', TOKEN, status, contentType, body);
    await assert.rejects(
      flow.finish(),
      (error) =>
        error instanceof OneAuthError &&
        error.code === code &&
        error.error === oauthError &&
        (code !== 'unreadable' || error.step === 'token'),
      `${status} ${contentType} ${JSON.stringify(body)}`,
    );
  }
});

test('id_tokens_of_another_type_are_refused', async () => {
  const key = await signingKey();
  const signed = (claims: Record<string, unknown>, header: Record<string, unknown>, crit: Record<string, boolean> = {}) =>
    new SignJWT(claims).setProtectedHeader({ alg: key.alg, kid: key.kid, ...header }).sign(key.privateKey, { crit });
  for (const header of [{}, { typ: 'JWT' }, { typ: 'application/jwt' }]) {
    const flow = await Flow.create();
    flow.tokenReply(await signed(flow.claims(), header));
    await flow.finish();
  }
  const refused: [Record<string, unknown>, Record<string, boolean>?][] = [
    [{ typ: 'at+jwt' }],
    [{ typ: 'JWT', cty: 'JWT' }],
    [{ typ: 'JWT', crit: ['acme'], acme: true }, { acme: true }],
  ];
  for (const [header, crit] of refused) {
    const flow = await Flow.create();
    flow.tokenReply(await signed(flow.claims(), header, crit));
    assert.equal(await idTokenRefusal(flow.finish()), 'malformed', JSON.stringify(header));
  }
});

test('login_inspection_hides_the_person_and_the_data', async () => {
  const flow = await Flow.start(await provider(), undefined, { data: 'invitation-s3cret' });
  const login = await flow.finishSigned(flow.claims());
  const shown = inspect(login, { depth: 5 });
  for (const hidden of [SUBJECT, 'jane.doe@example.test', 'invitation-s3cret']) {
    assert.ok(!shown.includes(hidden), shown);
  }
  assert.equal(login.data, 'invitation-s3cret');
});

test('a_body_cut_short_is_unreachable', async () => {
  const cutShort = (status: number, contentType: string) =>
    new Response(new ReadableStream({ pull: (controller) => controller.error(new TypeError('terminated')) }), {
      status,
      headers: { 'content-type': contentType },
    });
  const cases: [string, string, number, string, string][] = [
    ['POST', TOKEN, 200, 'application/json', 'token'],
    ['POST', TOKEN, 400, 'application/json', 'token'],
    ['GET', USERINFO, 200, 'application/json', 'userinfo'],
    ['GET', USERINFO, 200, 'application/jwt', 'userinfo'],
  ];
  for (const [method, url, status, contentType, step] of cases) {
    const http = await provider();
    const fetch: Fetch = async (input, init) =>
      String(input) === url && (init?.method ?? 'GET') === method ? cutShort(status, contentType) : http.fetch(input, init);
    const client = await Oidc.create({ providers: [settings()] }, { fetch });
    const begin = await client.begin('keycloak', CALLBACK);
    const idToken = { ...without(claims(ISSUER, CLIENT_ID, SUBJECT), 'email'), nonce: begin.pending.nonce };
    http.push('POST', TOKEN, 200, 'application/json', JSON.stringify({ access_token: 'access-123', token_type: 'Bearer', id_token: await sign(idToken, await signingKey()) }));
    await assert.rejects(
      client.finish('keycloak', begin.pending, `state=${begin.pending.state}&code=the-code`),
      (error) => error instanceof OneAuthError && error.code === 'unreachable' && error.step === step,
      `${method} ${url} ${status} ${contentType}`,
    );
  }
});

test('readme_callback_query_keeps_every_question_mark', async () => {
  const flow = await Flow.create();
  flow.tokenReply(await sign(flow.claims(), await signingKey()));
  const url = `/login/oidc/keycloak/callback?${flow.callback()}&scope=openid?profile`;
  const login = await flow.finishWith({ ...flow.begin.pending }, new URL(url, 'http://localhost').search);
  assert.equal(login.identity.subject, SUBJECT);
});
