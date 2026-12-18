import assert from 'node:assert/strict';
import { test } from 'node:test';

import { Oidc, readSettings } from '../index.ts';
import { MockProvider } from './index.ts';

const CALLBACK = 'https://app.example.test/login/oidc/idp/callback';

test('mock_provider_completes_a_sign_in', async () => {
  const provider = await MockProvider.create({ groupsClaim: 'groups' });
  const settings = readSettings({ env: provider.env('idp') });
  const oidc = await Oidc.create(settings.oidc, { fetch: provider.fetch });
  const begin = await oidc.begin('idp', CALLBACK, { data: 'invitation-7f3a' });
  const query = await provider.callback(begin.authorizationUrl, {
    subject: 'alice',
    email: 'Alice@Example.test',
    emailVerified: true,
    groups: ['admins'],
  });
  const login = await oidc.finish('idp', begin.pending, query);
  assert.deepEqual(login.identity, {
    issuer: 'https://idp.example.test',
    subject: 'alice',
    email: 'alice@example.test',
    emailVerified: true,
  });
  assert.deepEqual(login.groups, ['admins']);
  assert.equal(login.data, 'invitation-7f3a');

  // Without an email in the ID token, the package asks userinfo, which the mock answers too.
  const second = await oidc.begin('idp', CALLBACK);
  const silent = await provider.callback(second.authorizationUrl, { subject: 'bob' });
  const bob = await oidc.finish('idp', second.pending, silent);
  assert.deepEqual(bob.identity, { issuer: 'https://idp.example.test', subject: 'bob', emailVerified: false });
});
