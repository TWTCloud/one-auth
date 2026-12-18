import assert from 'node:assert/strict';
import { test } from 'node:test';

import { OneAuthError, type PendingLogin } from '../src/index.ts';
import { Browser, CALLBACK, ISSUER, oidc } from './browser.ts';

// Needs Keycloak on localhost:8080, with the realm in e2e/keycloak, as in CI.

const ALICE = ['alice', 'alice-e2e-password'] as const;
const MALLORY = ['mallory', 'mallory-e2e-password'] as const;

const refusal = (code: string, details: Partial<Record<'error' | 'reason', string>> = {}) => (error: unknown) =>
  error instanceof OneAuthError &&
  error.code === code &&
  Object.entries(details).every(([key, value]) => error[key as 'error' | 'reason'] === value);

function withState(query: string, state: string): string {
  const parameters = new URLSearchParams(query);
  parameters.set('state', state);
  return parameters.toString();
}

test('signs_in_with_keycloak', async () => {
  const [client, browser] = [await oidc(), new Browser()];
  const begin = await client.begin('keycloak', CALLBACK, { data: 'invitation-token' });
  const query = await browser.signIn(begin.authorizationUrl, ...ALICE);
  assert.ok(query.includes('iss='), 'Keycloak names itself in the callback (RFC 9207)');

  const login = await client.finish('keycloak', begin.pending, query);
  assert.equal(login.identity.issuer, ISSUER);
  assert.ok(login.identity.subject !== '');
  assert.equal(login.identity.email, 'alice@example.test');
  assert.ok(login.identity.emailVerified);
  assert.notEqual(login.authTime, undefined);
  assert.ok(!login.reauthenticated);
  assert.equal(login.data, 'invitation-token');
  // The client's mapper puts them in the ID token only, with full paths.
  assert.deepEqual(login.groups.toSorted(), ['/admins/pxe', '/operators']);
});

test('a_person_in_no_group_has_no_groups', async () => {
  const client = await oidc();
  const begin = await client.begin('keycloak', CALLBACK);
  const query = await new Browser().signIn(begin.authorizationUrl, ...MALLORY);
  assert.deepEqual((await client.finish('keycloak', begin.pending, query)).groups, []);
});

test('reads_the_email_and_groups_from_userinfo', async () => {
  const client = await oidc();
  const begin = await client.begin('keycloak-userinfo', CALLBACK);
  const query = await new Browser().signIn(begin.authorizationUrl, ...ALICE);
  const login = await client.finish('keycloak-userinfo', begin.pending, query);
  assert.equal(login.identity.email, 'alice@example.test');
  assert.ok(login.identity.emailVerified);
  // This client's mapper puts them at userinfo only, with short names, under `memberOf`.
  assert.deepEqual(login.groups.toSorted(), ['operators', 'pxe']);
});

test('refuses_a_callback_from_another_browser', async () => {
  const client = await oidc();
  const victim = await client.begin('keycloak', CALLBACK);
  const attacker = await client.begin('keycloak', CALLBACK);
  const attackerCallback = await new Browser().signIn(attacker.authorizationUrl, ...MALLORY);
  // The victim's browser opens the attacker's callback link: its cookie leads to its own
  // pending login, whose state differs.
  await assert.rejects(client.finish('keycloak', victim.pending, attackerCallback), refusal('state_mismatch'));
});

test('refuses_a_forged_state', async () => {
  const client = await oidc();
  const begin = await client.begin('keycloak', CALLBACK);
  const query = await new Browser().signIn(begin.authorizationUrl, ...ALICE);
  await assert.rejects(client.finish('keycloak', begin.pending, withState(query, 'forged')), refusal('state_mismatch'));
});

test('refuses_a_replayed_callback', async () => {
  const client = await oidc();
  const begin = await client.begin('keycloak', CALLBACK);
  const stored = JSON.stringify(begin.pending);
  const query = await new Browser().signIn(begin.authorizationUrl, ...ALICE);
  await client.finish('keycloak', begin.pending, query);

  // An application that failed to delete the pending login still cannot use the code twice.
  const replayed = JSON.parse(stored) as PendingLogin;
  await assert.rejects(client.finish('keycloak', replayed, query), refusal('token_refused', { error: 'invalid_grant' }));
});

test('refuses_a_tampered_nonce', async () => {
  const client = await oidc();
  const begin = await client.begin('keycloak', CALLBACK);
  const query = await new Browser().signIn(begin.authorizationUrl, ...ALICE);
  const tampered = { ...(JSON.parse(JSON.stringify(begin.pending)) as PendingLogin), nonce: 'tampered' };
  await assert.rejects(
    client.finish('keycloak', tampered, query),
    refusal('invalid_id_token', { reason: 'the nonce does not match' }),
  );
});

test('reauthenticates_with_prompt_login', async () => {
  const [client, browser] = [await oidc(), new Browser()];
  const first = await client.begin('keycloak', CALLBACK);
  const alice = (await client.finish('keycloak', first.pending, await browser.signIn(first.authorizationUrl, ...ALICE))).identity;

  // Signed in at Keycloak, the browser comes straight back without a reauthentication request.
  const again = await client.begin('keycloak', CALLBACK);
  await client.finish('keycloak', again.pending, await browser.singleSignOn(again.authorizationUrl));

  // With one, Keycloak shows its form again, and the new auth_time proves it.
  const reauthentication = await client.begin('keycloak', CALLBACK, { reauthenticate: alice.subject });
  const query = await browser.signIn(reauthentication.authorizationUrl, ...ALICE);
  assert.ok((await client.finish('keycloak', reauthentication.pending, query)).reauthenticated);
});

test('refuses_reauthentication_by_another_person', async () => {
  const client = await oidc();
  const first = await client.begin('keycloak', CALLBACK);
  const query = await new Browser().signIn(first.authorizationUrl, ...ALICE);
  const alice = (await client.finish('keycloak', first.pending, query)).identity;

  // Someone using Alice's session asks for a sensitive change, then signs in as themselves.
  const reauthentication = await client.begin('keycloak', CALLBACK, { reauthenticate: alice.subject });
  const theirs = await new Browser().signIn(reauthentication.authorizationUrl, ...MALLORY);
  await assert.rejects(client.finish('keycloak', reauthentication.pending, theirs), refusal('wrong_account'));
});
