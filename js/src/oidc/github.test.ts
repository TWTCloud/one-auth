import assert from 'node:assert/strict';
import { test } from 'node:test';

import { OneAuthError } from '../error.ts';
import { Github } from './github.ts';

test('api_follows_the_issuer', () => {
  assert.equal(new Github(undefined, 'issuer').api, 'https://api.github.com');
  assert.equal(new Github('https://github.example.test/', 'issuer').api, 'https://github.example.test/api/v3');
  assert.equal(new Github('https://octo.ghe.com', 'issuer').api, 'https://api.octo.ghe.com');
  assert.throws(
    () => new Github('http://github.example.test', 'issuer'),
    (error) => error instanceof OneAuthError && error.code === 'settings',
  );
});
