import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

import { OneAuthError } from '../error.ts';
import { MockAuthenticator, type CeremonyChange } from '../testing/authenticator.ts';
import { WebAuthn, type CredentialRecord, type PendingCeremony } from './index.ts';

const RP_ID = 'example.test';
const ORIGIN = 'https://app.example.test';
const SETTINGS = { rpId: RP_ID, rpName: 'Example', origins: [ORIGIN] };
const HANDLE = Buffer.alloc(32, 7).toString('base64url');
const OTHER_HANDLE = Buffer.alloc(32, 8).toString('base64url');
const USER = { handle: HANDLE, name: 'jane.doe@example.test', displayName: 'Jane Doe' };

interface Scenario {
  name: string;
  ceremony: 'registration' | 'second_factor' | 'passwordless';
  key?: { user_verification?: boolean; algorithm?: 'ES256' | 'RS256' | 'ES384' };
  stored_counter?: number;
  stored_user_handle?: 'other';
  response?: {
    origin?: string;
    rp_id?: string;
    challenge?: 'other';
    type?: string;
    cross_origin?: boolean | string;
    top_origin?: string;
    transports?: unknown;
    id_length?: number;
    claimed_id?: 'other';
    user_present?: boolean;
    user_verified?: boolean;
    counter?: number;
    bad_signature?: boolean;
    user_handle?: 'other' | null;
    unlisted?: boolean;
    raw?: string;
  };
  pending?: { age?: number; swapped?: boolean };
  expect: { ok?: true; user_verified?: boolean; sign_count?: number; error?: string; reason?: string };
}

const scenarios = (
  JSON.parse(readFileSync(new URL('../../../parity/webauthn.json', import.meta.url), 'utf8')) as {
    scenarios: Scenario[];
  }
).scenarios;

function change(scenario: Scenario): CeremonyChange {
  const response = scenario.response ?? {};
  const changes: CeremonyChange = {};
  if (response.origin !== undefined) changes.origin = response.origin;
  if (response.rp_id !== undefined) changes.rpId = response.rp_id;
  if (response.challenge !== undefined) changes.challenge = Buffer.alloc(32, 1).toString('base64url');
  if (response.type !== undefined) changes.type = response.type;
  if (response.cross_origin !== undefined) changes.crossOrigin = response.cross_origin;
  if (response.top_origin !== undefined) changes.topOrigin = response.top_origin;
  if (response.transports !== undefined) changes.transports = response.transports;
  if (response.id_length !== undefined) changes.idLength = response.id_length;
  if (response.user_present !== undefined) changes.userPresent = response.user_present;
  if (response.user_verified !== undefined) changes.userVerified = response.user_verified;
  if (response.counter !== undefined) changes.counter = response.counter;
  if (response.bad_signature !== undefined) changes.badSignature = response.bad_signature;
  if (response.user_handle !== undefined) changes.userHandle = response.user_handle === null ? null : OTHER_HANDLE;
  return changes;
}

const refusal = (reason: string) => (error: unknown) => error instanceof OneAuthError && error.reason === reason;

async function register(webauthn: WebAuthn, authenticator: MockAuthenticator): Promise<CredentialRecord> {
  const { options, pending } = await webauthn.startRegistration(USER);
  return webauthn.finishRegistration(pending, authenticator.create(options));
}

function age(pending: PendingCeremony, scenario: Scenario): PendingCeremony {
  return { ...pending, started_at: pending.started_at - (scenario.pending?.age ?? 0) };
}

async function run(scenario: Scenario): Promise<{ record: CredentialRecord; responseId: string }> {
  const webauthn = WebAuthn.create(SETTINGS);
  const authenticator = new MockAuthenticator({
    origin: ORIGIN,
    userVerification: scenario.key?.user_verification ?? true,
    algorithm: scenario.key?.algorithm ?? 'ES256',
  });
  const raw = scenario.response?.raw;

  if (scenario.ceremony === 'registration') {
    const { options, pending } = await webauthn.startRegistration(USER);
    const response = raw === undefined ? authenticator.create(options, change(scenario)) : (JSON.parse(raw) as unknown);
    if (scenario.response?.claimed_id) {
      const claimed = Buffer.alloc(32, 9).toString('base64url');
      Object.assign(response as object, { id: claimed, rawId: claimed });
    }
    const state = scenario.pending?.swapped ? (await webauthn.startPasswordless()).pending : pending;
    const record = await webauthn.finishRegistration(age(state, scenario), response);
    return { record, responseId: record.id };
  }

  const stored = await register(webauthn, authenticator);
  if (scenario.stored_counter !== undefined) stored.signCount = scenario.stored_counter;
  const changes = change(scenario);
  let listed = stored;
  if (scenario.response?.unlisted) {
    listed = await register(webauthn, authenticator);
    changes.credentialId = stored.id;
  }
  const { options, pending } =
    scenario.ceremony === 'passwordless'
      ? await webauthn.startPasswordless()
      : await webauthn.startAuthentication([listed]);
  const response = raw === undefined ? authenticator.get(options, changes) : (JSON.parse(raw) as unknown);
  const state = scenario.pending?.swapped ? (await webauthn.startRegistration(USER)).pending : pending;
  const responseId = raw === undefined ? webauthn.identify(response).credentialId : '';
  if (scenario.stored_user_handle) stored.userHandle = OTHER_HANDLE;
  const record = await webauthn.finishAuthentication(age(state, scenario), response, stored);
  return { record, responseId };
}

test('every_scenario', async () => {
  for (const scenario of scenarios) {
    const expected = scenario.expect;
    if (expected.ok) {
      const { record, responseId } = await run(scenario).catch((error: unknown) => {
        throw new Error(`${scenario.name}: ${String(error)}`);
      });
      assert.equal(record.id, responseId, scenario.name);
      assert.equal(record.userHandle, HANDLE, scenario.name);
      if (expected.user_verified !== undefined) assert.equal(record.userVerified, expected.user_verified, scenario.name);
      if (expected.sign_count !== undefined) assert.equal(record.signCount, expected.sign_count, scenario.name);
    } else {
      await assert.rejects(
        run(scenario),
        (error: unknown) => {
          assert.ok(error instanceof OneAuthError, `${scenario.name}: ${String(error)}`);
          assert.equal(error.code, expected.error, scenario.name);
          assert.equal(error.reason, expected.reason, scenario.name);
          return true;
        },
        scenario.name,
      );
    }
  }
});

test('asks_for_a_discoverable_credential_and_prefers_verification', async () => {
  const webauthn = WebAuthn.create(SETTINGS);
  const record = await register(webauthn, new MockAuthenticator({ origin: ORIGIN }));

  const registration = (await webauthn.startRegistration(USER, [record])).options;
  assert.equal(registration.rp.id, RP_ID);
  assert.equal(registration.rp.name, 'Example');
  assert.equal(registration.user.id, HANDLE);
  assert.equal(registration.attestation, 'none');
  assert.equal(registration.authenticatorSelection?.residentKey, 'preferred');
  assert.equal(registration.authenticatorSelection?.userVerification, 'preferred');
  assert.deepEqual(
    registration.pubKeyCredParams.map((param) => param.alg),
    [-7, -257],
  );
  assert.deepEqual(
    registration.excludeCredentials?.map((credential) => credential.id),
    [record.id],
  );

  const second = (await webauthn.startAuthentication([record])).options;
  assert.equal(second.rpId, RP_ID);
  assert.equal(second.userVerification, 'preferred');
  assert.deepEqual(
    second.allowCredentials?.map((credential) => credential.id),
    [record.id],
  );

  const passwordless = (await webauthn.startPasswordless()).options;
  assert.equal(passwordless.userVerification, 'required');
  assert.deepEqual(passwordless.allowCredentials ?? [], []);
});

test('refuses_a_second_factor_across_accounts', async () => {
  const webauthn = WebAuthn.create(SETTINGS);
  const authenticator = new MockAuthenticator({ origin: ORIGIN });
  const mine = await register(webauthn, authenticator);
  const theirs = { ...(await register(webauthn, authenticator)), userHandle: OTHER_HANDLE };
  await assert.rejects(webauthn.startAuthentication([mine, theirs]), refusal("the credential is not one of the account's"));
});

test('refuses_a_credential_already_registered', async () => {
  const webauthn = WebAuthn.create(SETTINGS);
  const authenticator = new MockAuthenticator({ origin: ORIGIN });
  const record = await register(webauthn, authenticator);
  const { options, pending } = await webauthn.startRegistration(USER, [record]);
  await assert.rejects(
    webauthn.finishRegistration(pending, authenticator.create(options, { credentialId: record.id })),
    refusal('the credential is already registered'),
  );
});

test('each_ceremony_has_its_own_challenge', async () => {
  const webauthn = WebAuthn.create(SETTINGS);
  const first = await webauthn.startPasswordless();
  const second = await webauthn.startPasswordless();
  assert.equal(Buffer.from(first.options.challenge, 'base64url').length, 32);
  assert.notEqual(first.options.challenge, second.options.challenge);
  assert.equal(first.pending.challenge, first.options.challenge);
});

test('refuses_bad_settings', () => {
  const refused = (settings: typeof SETTINGS, setting: string) =>
    assert.throws(
      () => WebAuthn.create(settings),
      (error: unknown) => error instanceof OneAuthError && error.code === 'settings' && error.setting === setting,
      JSON.stringify(settings),
    );
  for (const rpId of ['', 'https://example.test', 'example.test:443', 'example.test/a', '192.0.2.1', 'Example.test']) {
    refused({ ...SETTINGS, rpId }, 'auth.local.webauthn.rp_id');
  }
  for (const origins of [
    [],
    ['app.example.test'],
    ['http://app.example.test'],
    ['https://app.example.test/'],
    ['https://app.example.test/path'],
  ]) {
    refused({ ...SETTINGS, origins }, 'auth.local.webauthn.origins');
  }
  WebAuthn.create({ rpId: 'localhost', rpName: 'Example', origins: ['http://localhost:54322'] });
  // An origin outside the relying party ID works in browsers through Related Origin Requests.
  WebAuthn.create({ ...SETTINGS, origins: [ORIGIN, 'https://other.example'] });
});
