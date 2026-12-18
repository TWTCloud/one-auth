import assert from 'node:assert/strict';
import { test } from 'node:test';

import { OneAuthError } from '../error.ts';
import { MockHttp } from '../testing/index.ts';
import { Discovery, sameIssuer } from './discovery.ts';

test('issuers_match_but_for_one_trailing_slash', () => {
  const issuer = 'https://auth.example.test/application/o/app/';
  assert.ok(sameIssuer(issuer, issuer));
  assert.ok(sameIssuer(issuer, 'https://auth.example.test/application/o/app'));
  assert.ok(sameIssuer('https://sso.example.test', 'https://sso.example.test/'));
  assert.ok(!sameIssuer(issuer, 'https://auth.example.test/application/o/other/'));
  assert.ok(!sameIssuer('https://sso.example.test//', 'https://sso.example.test'));
});

test('issuer_must_be_https_or_loopback', () => {
  const fetch = new MockHttp().fetch;
  new Discovery('https://sso.example.test/realms/main', 'issuer', fetch);
  new Discovery('http://localhost:8080/realms/main', 'issuer', fetch);
  for (const issuer of [
    'http://sso.example.test',
    'sso.example.test',
    'https://sso.example.test/?realm=main',
    'https://user:pass@sso.example.test',
  ]) {
    assert.throws(
      () => new Discovery(issuer, 'issuer', fetch),
      (error) => error instanceof OneAuthError && error.code === 'settings' && error.setting === 'issuer',
      issuer,
    );
  }
});

test('concurrent_discoveries_share_one_fetch', async () => {
  const issuer = 'https://sso.example.test/realms/main';
  const url = `${issuer}/.well-known/openid-configuration`;
  const http = new MockHttp().reply(
    'GET',
    url,
    200,
    JSON.stringify({
      issuer,
      authorization_endpoint: `${issuer}/auth`,
      token_endpoint: `${issuer}/token`,
      jwks_uri: `${issuer}/certs`,
      response_types_supported: ['code'],
      subject_types_supported: ['public'],
      id_token_signing_alg_values_supported: ['RS256'],
    }),
  );
  const discovery = new Discovery(issuer, 'issuer', http.fetch);
  const [first, second] = await Promise.all([discovery.get(), discovery.get()]);
  assert.equal(first, second);
  assert.equal(http.count(url), 1);
});
