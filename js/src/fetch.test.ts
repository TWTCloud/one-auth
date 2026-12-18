import assert from 'node:assert/strict';
import { test } from 'node:test';

import { OneAuthError } from './error.ts';
import { getJson, isAcceptable, type Fetch } from './fetch.ts';

test('loopback_rules', () => {
  const url = (text: string) => new URL(text);
  assert.equal(isAcceptable(url('https://sso.example.test/realms/main'), false), true);
  assert.equal(isAcceptable(url('http://sso.example.test'), true), false);
  assert.equal(isAcceptable(url('http://localhost:8080'), false), false);
  assert.equal(isAcceptable(url('http://localhost:8080'), true), true);
  assert.equal(isAcceptable(url('http://127.0.0.1:8080'), true), true);
  assert.equal(isAcceptable(url('http://[::1]:8080'), true), true);
  assert.equal(isAcceptable(url('http://localhost.example.test'), true), false);
});

test('redirections_are_errors', async () => {
  let init: RequestInit | undefined;
  const fetch: Fetch = async (_input, requestInit) => {
    init = requestInit;
    return new Response(null, { status: 302, headers: { location: 'https://elsewhere.example.test/keys' } });
  };
  await assert.rejects(
    getJson(fetch, 'keys', 'https://sso.example.test/keys'),
    (error) => error instanceof OneAuthError && error.code === 'status' && error.step === 'keys' && error.status === 302,
  );
  assert.equal(init?.redirect, 'manual');
  assert.ok(init?.signal, 'every request has a deadline');
});

test('transport_errors_are_reported', async () => {
  const fetch: Fetch = async () => {
    throw new TypeError('fetch failed');
  };
  await assert.rejects(
    getJson(fetch, 'keys', 'https://sso.example.test/keys'),
    (error) => error instanceof OneAuthError && error.code === 'unreachable' && error.step === 'keys',
  );
});

/** A response whose body fails while it is read, as when the connection drops. */
function cutShort(status: number, contentType = 'application/json'): Response {
  const body = new ReadableStream({
    pull(controller) {
      controller.error(Object.assign(new TypeError('terminated'), { cause: Object.assign(new Error('other side closed'), { code: 'UND_ERR_SOCKET' }) }));
    },
  });
  return new Response(body, { status, headers: { 'content-type': contentType } });
}

test('a_body_cut_short_is_an_error_of_the_step', async () => {
  for (const [status, code] of [[200, 'unreachable'], [500, 'status'], [302, 'status']] as const) {
    await assert.rejects(
      getJson(async () => cutShort(status), 'keys', 'https://sso.example.test/keys'),
      (error) => error instanceof OneAuthError && error.code === code && error.step === 'keys',
      String(status),
    );
  }
});
