import assert from 'node:assert/strict';
import { test } from 'node:test';

import { OneAuthError } from '../error.ts';
import { parseNetwork } from '../networks.ts';
import type { ProxySettings } from '../settings.ts';
import { claims, jwks, MockHttp, sign, signingKey } from '../testing/index.ts';
import { Proxy, type HeadersInput } from './index.ts';

const MAX_HEADER_LENGTH = 256;

function networks(texts: string[]) {
  return texts.map((text) => {
    const network = parseNetwork(text);
    assert.ok(network, text);
    return network;
  });
}

function proxy(trusted: string[], email: boolean, assumeEmailVerified: boolean): Proxy {
  const settings: ProxySettings = { trustedNetworks: networks(trusted), userHeader: 'Remote-User', assumeEmailVerified };
  if (email) settings.emailHeader = 'Remote-Email';
  return Proxy.create(settings);
}

function headers(pairs: [string, string][]): Headers {
  const result = new Headers();
  for (const [name, value] of pairs) result.append(name, value);
  return result;
}

const malformed = (error: unknown) => error instanceof OneAuthError && error.code === 'malformed_header';

test('trusted_peer_header_gives_identity', () => {
  const trusted = proxy(['192.0.2.7', '2001:db8:a::/48'], false, false);
  const identity = trusted.headerIdentity('192.0.2.7', headers([['remote-user', 'jane']]));
  assert.ok(identity);
  assert.equal(identity.issuer, 'proxy');
  assert.equal(identity.subject, 'jane');
  assert.equal(identity.email, undefined);
  assert.ok(!identity.emailVerified);
  assert.equal(trusted.headerIdentity('2001:db8:a::5', headers([['Remote-User', 'jane']]))?.subject, 'jane');
});

test('untrusted_peer_is_ignored', () => {
  const trusted = proxy(['192.0.2.7/32'], false, false);
  const request = headers([
    ['remote-user', 'jane'],
    ['x-forwarded-for', '192.0.2.7'],
  ]);
  assert.equal(trusted.headerIdentity('192.0.2.8', request), null);
  assert.equal(trusted.headerIdentity('::1', request), null);
});

test('ipv4_mapped_peer_matches_ipv4_network', () => {
  const trusted = proxy(['192.0.2.7/32'], false, false);
  assert.equal(trusted.headerIdentity('::ffff:192.0.2.7', headers([['remote-user', 'jane']]))?.subject, 'jane');
});

test('absent_or_empty_header_gives_no_identity', () => {
  const trusted = proxy(['192.0.2.7'], false, false);
  assert.equal(trusted.headerIdentity('192.0.2.7', headers([])), null);
  assert.equal(trusted.headerIdentity('192.0.2.7', headers([['remote-user', '']])), null);
});

test('duplicated_header_is_refused', () => {
  const trusted = proxy(['192.0.2.7'], true, false);
  assert.throws(() => trusted.headerIdentity('192.0.2.7', { 'remote-user': ['jane', 'admin'] }), malformed);
  assert.throws(
    () => trusted.headerIdentity('192.0.2.7', { 'remote-user': 'jane', 'remote-email': ['a@x.test', 'b@x.test'] }),
    malformed,
  );
});

test('malformed_values_are_refused', () => {
  const trusted = proxy(['192.0.2.7'], false, false);
  for (const value of [' jane', 'jane ', 'jane\tdoe', 'jane,admin', 'a'.repeat(MAX_HEADER_LENGTH + 1)]) {
    assert.throws(() => trusted.headerIdentity('192.0.2.7', { 'remote-user': value }), malformed, JSON.stringify(value));
  }
  assert.ok(trusted.headerIdentity('192.0.2.7', { 'remote-user': 'a'.repeat(MAX_HEADER_LENGTH) }));
});

test('email_header_is_lowercased_and_trusted_only_when_assumed', () => {
  const request = headers([
    ['remote-user', 'jane'],
    ['remote-email', 'Jane@Example.test'],
  ]);
  let identity = proxy(['192.0.2.7'], true, false).headerIdentity('192.0.2.7', request);
  assert.equal(identity?.email, 'jane@example.test');
  assert.ok(!identity?.emailVerified);
  identity = proxy(['192.0.2.7'], true, true).headerIdentity('192.0.2.7', request);
  assert.ok(identity?.emailVerified);
  identity = proxy(['192.0.2.7'], true, true).headerIdentity(
    '192.0.2.7',
    headers([
      ['remote-user', 'jane'],
      ['remote-email', ''],
    ]),
  );
  assert.ok(identity);
  assert.equal(identity.email, undefined);
  assert.ok(!identity.emailVerified);
});

test('settings_are_checked', () => {
  const settings = (trusted: string[], user?: string, email?: string): ProxySettings => {
    const built: ProxySettings = { trustedNetworks: networks(trusted), assumeEmailVerified: false };
    if (user !== undefined) built.userHeader = user;
    if (email !== undefined) built.emailHeader = email;
    return built;
  };
  const problem = (built: ProxySettings): string | undefined => {
    try {
      Proxy.create(built);
    } catch (error) {
      assert.ok(error instanceof OneAuthError && error.code === 'settings', `expected a settings error, got ${error}`);
      return error.setting;
    }
    assert.fail('expected a settings error');
  };
  assert.equal(problem(settings(['0.0.0.0/0'], 'Remote-User')), 'auth.proxy.trusted_networks');
  assert.equal(problem(settings(['::/0'], 'Remote-User')), 'auth.proxy.trusted_networks');
  assert.equal(problem(settings(['192.0.2.7/24'], 'Remote-User')), 'auth.proxy.trusted_networks');
  assert.equal(problem(settings(['::ffff:192.0.2.7'], 'Remote-User')), 'auth.proxy.trusted_networks');
  Proxy.create(settings(['192.0.2.0/24', '2001:db8::/32'], 'Remote-User'));
  for (const prefix of [-1, 24.5, 33, Number.NaN]) {
    const built = settings([], 'Remote-User');
    built.trustedNetworks = [{ family: 4, address: '192.0.2.0', prefix }];
    assert.throws(
      () => Proxy.create(built),
      (error) => error instanceof OneAuthError && error.code === 'settings' &&
        error.setting === 'auth.proxy.trusted_networks' && error.problem === 'has an invalid network',
      'prefix ' + prefix,
    );
  }
  assert.equal(problem(settings(['192.0.2.7'])), 'auth.proxy.user_header');
  assert.equal(problem(settings([], 'Remote-User')), 'auth.proxy.trusted_networks');
  assert.equal(problem(settings(['192.0.2.7'], 'Remote User')), 'auth.proxy.user_header');
  assert.ok(!Proxy.create({ trustedNetworks: [], assumeEmailVerified: false }).isEnabled());
  assert.ok(Proxy.create(settings(['192.0.2.7'], 'Remote-User')).isEnabled());
});

test('headers_may_be_node_or_web_headers', () => {
  const trusted = proxy(['192.0.2.7'], false, false);
  const accepted: HeadersInput[] = [
    headers([['Remote-User', 'jane']]),
    { 'remote-user': 'jane' },
    { 'Remote-User': 'jane', host: 'app.example.test' },
    { 'remote-user': ['jane'] },
  ];
  for (const request of accepted) {
    assert.equal(trusted.headerIdentity('192.0.2.7', request)?.subject, 'jane');
  }
  const joined = headers([
    ['remote-user', 'jane'],
    ['remote-user', 'admin'],
  ]);
  assert.equal(joined.get('remote-user'), 'jane, admin', 'Web Headers join repeated values');
  for (const request of [joined, { 'remote-user': ['jane', 'admin'] }, { 'remote-user': 'jane', 'Remote-User': 'admin' }]) {
    assert.throws(() => trusted.headerIdentity('192.0.2.7', request), malformed);
  }
  assert.equal(trusted.headerIdentity('192.0.2.7', { 'remote-user': undefined }), null);
});

test('missing_peer_address_is_untrusted', async () => {
  const trusted = proxy(['192.0.2.7'], false, false);
  assert.equal(trusted.headerIdentity(undefined, { 'remote-user': 'jane' }), null);
  assert.equal(trusted.headerIdentity('not an address', { 'remote-user': 'jane' }), null);

  // Cloudflare Access proves the identity by a signature: the peer does not matter.
  const team = 'https://example.cloudflareaccess.com';
  const http = new MockHttp().reply('GET', `${team}/cdn-cgi/access/certs`, 200, jwks([await signingKey()]));
  const access = Proxy.create(
    { trustedNetworks: [], assumeEmailVerified: false, cloudflareAccess: { teamDomain: team, audience: 'app' } },
    { fetch: http.fetch },
  );
  const token = await sign(claims(team, 'app', 'jane'), await signingKey());
  assert.equal((await access.authenticate(undefined, { 'cf-access-jwt-assertion': token }))?.subject, 'jane');
});

test('header_bytes_are_read_as_utf8', () => {
  const trusted = proxy(['192.0.2.7'], false, false);
  // Node and Web headers give one character per byte received: `josé` sent in UTF-8 arrives as `josÃ©`.
  const subject = (value: string) => trusted.headerIdentity('192.0.2.7', { 'remote-user': value })?.subject;
  assert.equal(subject('jos\u00c3\u00a9'), 'jos\u00e9');
  assert.equal(subject('\u00e2\u0082\u00acuro'), '\u20acuro');
  assert.equal(subject('\u00c3\u00a9'.repeat(MAX_HEADER_LENGTH / 2)), '\u00e9'.repeat(MAX_HEADER_LENGTH / 2));
  for (const value of ['jos\u00e9', '\u00c3\u00a9'.repeat(MAX_HEADER_LENGTH / 2) + 'a', 'jos\u0100', '\u00c2\u0085jane']) {
    assert.throws(() => trusted.headerIdentity('192.0.2.7', { 'remote-user': value }), malformed, JSON.stringify(value));
  }
});
