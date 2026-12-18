import assert from 'node:assert/strict';
import { test } from 'node:test';

import { OneAuthError } from './error.ts';
import { KeyCache, verifyJwt } from './keys.ts';
import { claims, jwks, MockHttp, otherSigningKey, sign, signingKey } from './testing/index.ts';

const KEYS_URL = 'https://sso.example.test/keys';
const MINUTE = 60_000;
const HOUR = 60 * MINUTE;

test('keys_are_fetched_once_and_cached', async () => {
  const http = new MockHttp().reply('GET', KEYS_URL, 200, jwks([await signingKey()]));
  const cache = new KeyCache(KEYS_URL, http.fetch);
  await cache.current();
  await cache.current();
  assert.equal(http.count(KEYS_URL), 1);
});

test('refetch_is_rate_limited', async () => {
  const http = new MockHttp()
    .reply('GET', KEYS_URL, 200, jwks([await signingKey()]))
    .reply('GET', KEYS_URL, 200, jwks([await otherSigningKey()]));
  const cache = new KeyCache(KEYS_URL, http.fetch);
  await cache.current();
  assert.equal(await cache.refresh(), undefined);
  assert.equal(http.count(KEYS_URL), 1);
});

test('failed_first_fetch_is_retried_after_a_minute_only', async () => {
  const http = new MockHttp().reply('GET', KEYS_URL, 503, '{}');
  const cache = new KeyCache(KEYS_URL, http.fetch);
  await assert.rejects(cache.current(), (error) => error instanceof OneAuthError && error.code === 'status' && error.status === 503);
  await assert.rejects(cache.current(), (error) => error instanceof OneAuthError && error.code === 'unreachable' && error.step === 'keys');
  assert.equal(http.count(KEYS_URL), 1);
  cache.backdate(2 * MINUTE);
  http.set('GET', KEYS_URL, 200, jwks([await signingKey()]));
  await cache.current();
  assert.equal(http.count(KEYS_URL), 2);
});

test('failed_refreshes_are_rate_limited_too', async () => {
  const http = new MockHttp().reply('GET', KEYS_URL, 200, jwks([await signingKey()]));
  const cache = new KeyCache(KEYS_URL, http.fetch);
  await cache.current();
  cache.backdate(2 * MINUTE);
  http.set('GET', KEYS_URL, 500, '{}');
  await assert.rejects(cache.refresh());
  assert.equal(await cache.refresh(), undefined);
  assert.equal(http.count(KEYS_URL), 2);
});

test('keys_are_fetched_again_after_five_minutes', async () => {
  const http = new MockHttp().reply('GET', KEYS_URL, 200, jwks([await signingKey()]));
  const cache = new KeyCache(KEYS_URL, http.fetch);
  await cache.current();
  cache.backdate(4 * MINUTE);
  await cache.current();
  assert.equal(http.count(KEYS_URL), 1, 'four minutes old, the keys serve as they are');

  cache.backdate(2 * MINUTE);
  http.set('GET', KEYS_URL, 200, jwks([await signingKey(), await otherSigningKey()]));
  assert.equal((await cache.current()).keys.length, 2);
  assert.equal(http.count(KEYS_URL), 2);
});

test('stale_keys_serve_while_the_provider_fails_for_a_day', async () => {
  const http = new MockHttp().reply('GET', KEYS_URL, 200, jwks([await signingKey()]));
  const cache = new KeyCache(KEYS_URL, http.fetch);
  await cache.current();
  http.set('GET', KEYS_URL, 500, '{}');
  cache.backdate(23 * HOUR);
  assert.equal((await cache.current()).keys.length, 1, 'the old keys keep serving');
  await cache.current();
  assert.equal(http.count(KEYS_URL), 2, 'and the provider is not asked again within a minute');
});

test('keys_a_day_old_are_dropped_when_the_provider_fails', async () => {
  const http = new MockHttp().reply('GET', KEYS_URL, 200, jwks([await signingKey()]));
  const cache = new KeyCache(KEYS_URL, http.fetch);
  await cache.current();
  http.set('GET', KEYS_URL, 500, '{}');
  cache.backdate(25 * HOUR);
  await assert.rejects(cache.current(), (error) => error instanceof OneAuthError && error.code === 'status' && error.status === 500);
  await assert.rejects(cache.current(), (error) => error instanceof OneAuthError && error.code === 'unreachable' && error.step === 'keys');
  assert.equal(http.count(KEYS_URL), 2);

  cache.backdate(2 * MINUTE);
  http.set('GET', KEYS_URL, 200, jwks([await signingKey()]));
  assert.equal((await cache.current()).keys.length, 1);
});

test('unreadable_key_set_is_an_error', async () => {
  const http = new MockHttp().reply('GET', KEYS_URL, 200, '<html>');
  await assert.rejects(
    new KeyCache(KEYS_URL, http.fetch).current(),
    (error) => error instanceof OneAuthError && error.code === 'unreadable' && error.step === 'keys',
  );
});

test('concurrent_refreshes_share_one_fetch', async () => {
  const issuer = 'https://sso.example.test';
  const http = new MockHttp().reply('GET', KEYS_URL, 200, jwks([await signingKey()]));
  const cache = new KeyCache(KEYS_URL, http.fetch);
  await cache.current();
  cache.backdate(2 * MINUTE);
  http.set('GET', KEYS_URL, 200, jwks([await signingKey(), await otherSigningKey()]));
  const token = await sign(claims(issuer, 'app', 'alice'), await otherSigningKey());
  const expected = { issuer, audience: 'app' };
  await Promise.all([
    verifyJwt(token, cache, expected, 'invalid_id_token'),
    verifyJwt(token, cache, expected, 'invalid_id_token'),
  ]);
  assert.equal(http.count(KEYS_URL), 2);
});

test('token_without_expiry_is_refused', async () => {
  const issuer = 'https://sso.example.test';
  const http = new MockHttp().reply('GET', KEYS_URL, 200, jwks([await signingKey()]));
  const cache = new KeyCache(KEYS_URL, http.fetch);
  const expected = { issuer, audience: 'app' };
  for (const missing of ['exp', 'iat']) {
    const incomplete = claims(issuer, 'app', 'alice');
    delete incomplete[missing];
    await assert.rejects(
      verifyJwt(await sign(incomplete, await signingKey()), cache, expected, 'invalid_id_token'),
      (error) => error instanceof OneAuthError && error.reason === 'malformed',
      missing,
    );
  }
});
