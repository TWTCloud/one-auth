import assert from 'node:assert/strict';
import { test } from 'node:test';

import { OneAuthError, type ErrorCode } from '../error.ts';
import { checkIssuer, errorCode, parseCallback } from './callback.ts';

const refusal = (code: ErrorCode, error?: string) => (thrown: unknown) =>
  thrown instanceof OneAuthError && thrown.code === code && (error === undefined || thrown.error === error);

test('reads_code_and_issuer', () => {
  const callback = parseCallback('?state=abc&code=xyz&iss=https%3A%2F%2Fsso.example.test', 'abc');
  assert.equal(callback.code, 'xyz');
  assert.equal(callback.iss, 'https://sso.example.test');
  checkIssuer(callback, 'https://sso.example.test', true);
  assert.throws(() => checkIssuer(callback, 'https://other.example.test', false), refusal('issuer_mismatch'));
  const silent = parseCallback('state=abc&code=xyz', 'abc');
  checkIssuer(silent, 'https://sso.example.test', false);
  assert.throws(() => checkIssuer(silent, 'https://sso.example.test', true), refusal('issuer_mismatch'));
});

test('refuses_bad_callbacks', () => {
  assert.throws(() => parseCallback('state=abc&code=xyz', 'abd'), refusal('state_mismatch'));
  assert.throws(() => parseCallback('code=xyz', 'abc'), refusal('state_mismatch'));
  assert.throws(() => parseCallback('state=abc', 'abc'), refusal('malformed_callback'));
  assert.throws(() => parseCallback('state=abc&code=', 'abc'), refusal('malformed_callback'));
  assert.throws(() => parseCallback('state=abc&code=xyz&code=other', 'abc'), refusal('malformed_callback'));
});

test('reports_the_provider_error_code_only', () => {
  assert.throws(
    () => parseCallback('error=account_suspended_call_us&state=forged', 'abc'),
    refusal('state_mismatch'),
    'no message without the right state',
  );
  assert.throws(
    () => parseCallback('error=access_denied&error_description=Nope&state=abc', 'abc'),
    refusal('denied', 'access_denied'),
  );
  assert.equal(errorCode('bad\ncode<script>'), 'badcodescript');
});

test('callback_query_may_start_with_a_question_mark', () => {
  assert.equal(parseCallback('?state=abc&code=xyz', 'abc').code, 'xyz');
  assert.equal(parseCallback('state=abc&code=xyz', 'abc').code, 'xyz');
});
