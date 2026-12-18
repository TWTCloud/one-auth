import assert from 'node:assert/strict';
import { test } from 'node:test';

import { normalizeEmail } from './identity.ts';

test('emails_are_trimmed_and_lowercased', () => {
  assert.equal(normalizeEmail(' Jane.Doe@Example.TEST '), 'jane.doe@example.test');
  assert.equal(normalizeEmail('  '), undefined);
});
