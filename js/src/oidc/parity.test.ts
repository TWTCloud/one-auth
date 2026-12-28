import assert from 'node:assert/strict';
import { constants, createHash, generateKeyPairSync, randomBytes, sign, type KeyObject } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

import { OneAuthError } from '../error.ts';
import { readSettings } from '../settings.ts';
import { MockHttp } from '../testing/index.ts';
import { Oidc } from './index.ts';

const ISSUER = 'https://sso.example.test/realms/main';
const DISCOVERY = 'https://sso.example.test/realms/main/.well-known/openid-configuration';
const TOKEN = 'https://sso.example.test/realms/main/token';
const USERINFO = 'https://sso.example.test/realms/main/userinfo';
const KEYS = 'https://sso.example.test/realms/main/certs';
const CALLBACK = 'https://app.example.test/login/oidc/keycloak/callback';
const CLIENT_ID = 'app';
const SUBJECT = '248289761001';
const EMAIL = 'jane.doe@example.test';
const MS_BASE = 'https://login.microsoftonline.com';
const MS_TEMPLATE = `${MS_BASE}/{tenantid}/v2.0`;
const MS_COMMON = `${MS_BASE}/common/v2.0`;
const MS_TENANT = '11111111-2222-3333-4444-555555555555';

type Json = Record<string, unknown>;

interface Signed {
  sign_with?: string;
  header?: Json;
  remove_header?: string[];
  raw?: string;
}

interface Reply {
  status: number;
  content_type: string;
  body: string;
}

interface Outcome {
  ok?: true;
  email?: string;
  email_verified?: boolean;
  issuer?: string;
  subject?: string;
  error?: string;
  reason?: string;
  step?: string;
  status?: number;
  oauth_error?: string;
  setting?: string;
}

interface Scenario {
  name: string;
  expect?: Outcome;
  differs?: { rust: Outcome; node: Outcome; why: string };
  publish?: (string | { key: string; jwk: Json } | { public: Json })[];
  id_token?: Signed & { claims?: Json; remove?: string[] };
  token?: { fields?: Json; remove?: string[]; reply?: Reply };
  userinfo?: { claims?: Json; remove?: string[]; signed?: Signed; reply?: Reply };
  redirect_url?: string;
  discovery?: Json;
  discovery_remove?: string[];
  microsoft?: { kind?: false; issuer?: string; tenant?: string; assume_email_verified?: boolean; settings_file?: boolean; reauthenticate?: boolean };
}

interface Key {
  alg: string;
  privateKey: KeyObject;
  jwk: Json;
}

const scenarios = (JSON.parse(readFileSync(new URL('../../../parity/scenarios.json', import.meta.url), 'utf8')) as { scenarios: Scenario[] })
  .scenarios;

function generated(kid: string, alg: string, pair: { privateKey: KeyObject; publicKey: KeyObject }): Key {
  return { alg, privateKey: pair.privateKey, jwk: { ...pair.publicKey.export({ format: 'jwk' }), kid, use: 'sig' } };
}

const keys: Record<string, Key> = {
  main: generated('main', 'RS256', generateKeyPairSync('rsa', { modulusLength: 2048 })),
  other: generated('other', 'RS256', generateKeyPairSync('rsa', { modulusLength: 2048 })),
  p256: generated('p256', 'ES256', generateKeyPairSync('ec', { namedCurve: 'P-256' })),
  p384: generated('p384', 'ES384', generateKeyPairSync('ec', { namedCurve: 'P-384' })),
  ed25519: generated('ed25519', 'EdDSA', generateKeyPairSync('ed25519')),
};

class Values {
  readonly now = Math.floor(Date.now() / 1000);
  readonly issuer: string;
  nonce = '';

  constructor(issuer: string) {
    this.issuer = issuer;
  }

  resolve<T>(value: T): T {
    if (typeof value === 'string') {
      const time = /^\$now([+-]\d+)?$/.exec(value);
      if (time !== null) return (this.now + Number(time[1] ?? 0)) as T;
      const named: Record<string, string> = { issuer: this.issuer, client: CLIENT_ID, subject: SUBJECT, nonce: this.nonce };
      return value.replace(/\$(issuer|client|subject|nonce)/g, (_, name: string) => named[name]!) as T;
    }
    if (Array.isArray(value)) return value.map((item) => this.resolve(item)) as T;
    if (value !== null && typeof value === 'object') {
      return Object.fromEntries(Object.entries(value).map(([name, item]) => [name, this.resolve(item)])) as T;
    }
    return value;
  }
}

function changed(base: Json, changes: Json | undefined, removed: string[] | undefined): Json {
  const result = { ...base, ...changes };
  for (const name of removed ?? []) delete result[name];
  return result;
}

function signature(alg: string, input: Buffer, key: KeyObject): Buffer {
  const hash = `sha${alg.slice(2)}`;
  if (alg.startsWith('RS')) return sign(hash, input, key);
  if (alg.startsWith('PS')) {
    return sign(hash, input, { key, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: constants.RSA_PSS_SALTLEN_DIGEST });
  }
  if (alg.startsWith('ES')) return sign(hash, input, { key, dsaEncoding: 'ieee-p1363' });
  if (alg === 'EdDSA') return sign(null, input, key);
  throw new Error(`no signer for ${alg}`);
}

function jwt(spec: Signed, claims: Json, values: Values): string {
  if (spec.raw !== undefined) return spec.raw;
  const signWith = spec.sign_with ?? 'main';
  const signer = keys[signWith];
  const base = signer ?? keys.main!;
  const header = changed(signWith === 'none' ? { alg: 'none' } : { alg: base.alg, kid: base.jwk.kid }, values.resolve(spec.header), spec.remove_header);
  const encode = (value: Json) => Buffer.from(JSON.stringify(value)).toString('base64url');
  const input = `${encode(header)}.${encode(claims)}`;
  if (signWith === 'none') return `${input}.`;
  const signed = signer === undefined ? randomBytes(256) : signature(String(header.alg), Buffer.from(input), signer.privateKey);
  return `${input}.${signed.toString('base64url')}`;
}

function published(scenario: Scenario): Json[] {
  const defaults = scenario.microsoft === undefined ? ['main'] : [{ key: 'main', jwk: { issuer: MS_TEMPLATE } }];
  return (scenario.publish ?? defaults).map((entry) => {
    if (typeof entry === 'string') return keys[entry]!.jwk;
    if ('public' in entry) return entry.public;
    return { ...keys[entry.key]!.jwk, ...entry.jwk };
  });
}

async function run(scenario: Scenario): Promise<Outcome> {
  const microsoft = scenario.microsoft;
  const usesMicrosoftKind = microsoft !== undefined && microsoft.kind !== false;
  const configured = microsoft === undefined ? ISSUER : microsoft.issuer;
  const tenant = microsoft === undefined ? undefined : microsoft.tenant ?? MS_TENANT;
  const values = new Values(tenant === undefined ? ISSUER : `${MS_BASE}/${tenant}/v2.0`);
  const document = changed(
    {
      issuer: microsoft === undefined ? ISSUER : MS_TEMPLATE,
      authorization_endpoint: 'https://sso.example.test/realms/main/auth',
      token_endpoint: TOKEN,
      userinfo_endpoint: USERINFO,
      jwks_uri: KEYS,
      response_types_supported: ['code'],
      subject_types_supported: ['public'],
      id_token_signing_alg_values_supported: ['RS256'],
    },
    values.resolve(scenario.discovery),
    scenario.discovery_remove,
  );
  const discoveryUrl = microsoft === undefined ? DISCOVERY : `${configured ?? MS_COMMON}/.well-known/openid-configuration`;
  const http = new MockHttp()
    .reply('GET', discoveryUrl, 200, JSON.stringify(document))
    .reply('GET', KEYS, 200, JSON.stringify({ keys: published(scenario) }));
  try {
    const settings = microsoft?.settings_file === true
      ? readSettings({ auth: { oidc: { providers: [{
          name: 'keycloak', client_id: CLIENT_ID, client_secret: 'fixture-secret',
          ...(usesMicrosoftKind && { kind: 'microsoft' }),
          ...(configured !== undefined && { issuer: configured }),
        }] } } })
      : readSettings({ env: {
          AUTH_OIDC_PROVIDERS: 'keycloak',
          AUTH_OIDC_KEYCLOAK_KIND: usesMicrosoftKind ? 'microsoft' : undefined,
          AUTH_OIDC_KEYCLOAK_ISSUER: configured,
          AUTH_OIDC_KEYCLOAK_CLIENT_ID: CLIENT_ID,
          AUTH_OIDC_KEYCLOAK_CLIENT_SECRET: 'fixture-secret',
          AUTH_OIDC_KEYCLOAK_ASSUME_EMAIL_VERIFIED: microsoft?.assume_email_verified?.toString(),
        } });
    const oidc = await Oidc.create(settings.oidc, { fetch: http.fetch });
    const begin = await oidc.begin('keycloak', scenario.redirect_url ?? CALLBACK,
      microsoft?.reauthenticate === true ? { reauthenticate: SUBJECT } : {});
    values.nonce = begin.pending.nonce ?? '';

    const idTokenSpec = scenario.id_token ?? {};
    const idClaims = changed(
      {
        iss: values.issuer, aud: CLIENT_ID, sub: SUBJECT, exp: values.now + 300, iat: values.now,
        nonce: values.nonce, email: EMAIL, email_verified: true, ...(tenant !== undefined && { tid: tenant }),
      },
      values.resolve(idTokenSpec.claims),
      idTokenSpec.remove,
    );
    const tokens = scenario.token ?? {};
    const reply = tokens.reply ?? {
      status: 200,
      content_type: 'application/json',
      body: JSON.stringify(
        changed({ access_token: 'access-123', token_type: 'Bearer', id_token: jwt(idTokenSpec, idClaims, values) }, values.resolve(tokens.fields), tokens.remove),
      ),
    };
    http.push('POST', TOKEN, reply.status, reply.content_type, values.resolve(reply.body));

    const userinfo = scenario.userinfo;
    if (userinfo !== undefined) {
      if (userinfo.reply !== undefined) {
        http.push('GET', USERINFO, userinfo.reply.status, userinfo.reply.content_type, values.resolve(userinfo.reply.body));
      } else {
        const base: Json = { sub: SUBJECT, email: EMAIL, email_verified: true };
        if (userinfo.signed !== undefined) Object.assign(base, { iss: values.issuer, aud: CLIENT_ID });
        const claims = changed(base, values.resolve(userinfo.claims), userinfo.remove);
        if (userinfo.signed === undefined) {
          http.push('GET', USERINFO, 200, 'application/json', JSON.stringify(claims));
        } else {
          http.push('GET', USERINFO, 200, 'application/jwt', jwt(userinfo.signed, claims, values));
        }
      }
    }

    const login = await oidc.finish('keycloak', { ...begin.pending }, `state=${begin.pending.state}&code=the-code`);
    if (usesMicrosoftKind) {
      const authorize = new URL(begin.authorizationUrl).searchParams;
      const verifier = begin.pending.pkce_verifier;
      assert.equal(authorize.get('code_challenge_method'), 'S256');
      assert.equal(authorize.get('code_challenge'), createHash('sha256').update(verifier).digest('base64url'));
      assert.equal(new URLSearchParams(http.last(TOKEN).body).get('code_verifier'), verifier);
    }
    return {
      ok: true, issuer: login.identity.issuer, subject: login.identity.subject, email_verified: login.identity.emailVerified,
      ...(login.identity.email === undefined ? {} : { email: login.identity.email }),
    };
  } catch (error) {
    if (!(error instanceof OneAuthError)) return { error: `thrown: ${String(error)}` };
    const outcome: Outcome = { error: error.code };
    if (error.reason !== undefined) outcome.reason = error.reason;
    if (error.step !== undefined) outcome.step = error.step;
    if (error.status !== undefined) outcome.status = error.status;
    if (error.error !== undefined) outcome.oauth_error = error.error;
    if (error.setting !== undefined) outcome.setting = error.setting;
    return outcome;
  }
}

function matches(expected: Outcome, outcome: Outcome): boolean {
  if (expected.ok === true) {
    return (['ok', 'email', 'email_verified', 'issuer', 'subject'] as const)
      .every((field) => expected[field] === undefined || expected[field] === outcome[field]);
  }
  return (['error', 'reason', 'step', 'status', 'oauth_error', 'setting'] as const).every((field) => expected[field] === outcome[field]);
}

test('parity_scenarios_behave_alike', async () => {
  const mismatches: string[] = [];
  for (const scenario of scenarios) {
    const expected = scenario.expect ?? scenario.differs!.node;
    const outcome = await run(scenario);
    if (!matches(expected, outcome)) {
      mismatches.push(`${scenario.name}: expected ${JSON.stringify(expected)}, got ${JSON.stringify(outcome)}`);
    }
  }
  assert.deepEqual(mismatches, [], `${mismatches.length} of ${scenarios.length} scenarios differ`);
});
