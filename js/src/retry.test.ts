import assert from 'node:assert/strict';
import { test } from 'node:test';

import { OneAuthError } from './error.ts';
import { Attempts } from './retry.ts';

const SECOND = 1000;

test('refreshes_at_most_once_a_minute', () => {
  const now = Date.now();
  const attempts = new Attempts();
  assert.equal(attempts.startRefresh(now), true);
  assert.equal(attempts.startRefresh(now + 59 * SECOND), false);
  assert.equal(attempts.startRefresh(now + 61 * SECOND), true);
});

test('retries_a_first_fetch_a_minute_after_a_failure', () => {
  const now = Date.now();
  const attempts = new Attempts();
  attempts.startFirst(now, 'keys');
  attempts.startFirst(now, 'keys');
  attempts.failed(now);
  assert.throws(
    () => attempts.startFirst(now + 30 * SECOND, 'keys'),
    (error) => error instanceof OneAuthError && error.code === 'unreachable' && error.step === 'keys',
  );
  attempts.startFirst(now + 61 * SECOND, 'keys');
  assert.equal(attempts.startRefresh(now + 62 * SECOND), false);
});
