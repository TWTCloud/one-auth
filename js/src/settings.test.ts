import assert from 'node:assert/strict';
import { test } from 'node:test';
import { inspect } from 'node:util';

import { OneAuthError } from './error.ts';
import { parseNetwork } from './networks.ts';
import { readSettings, type AuthSettings } from './settings.ts';

test('refuses_explicit_microsoft_email_verification_in_settings_file', () => {
  for (const value of [true, false]) {
    assert.throws(() => readSettings({ auth: { oidc: { providers: [{
      name: 'microsoft', kind: 'microsoft', client_id: 'app', client_secret: 'fixture-secret',
      assume_email_verified: value,
    }] } } }), (error) => error instanceof OneAuthError && error.code === 'settings' &&
      error.setting === 'auth.oidc.providers[0].assume_email_verified');
  }
});

const FILE_BLOCK = {
  oidc: {
    providers: [
      {
        name: 'keycloak',
        issuer: 'https://sso.example.test/realms/main',
        client_id: 'app',
        client_secret_file: '/run/secrets/keycloak',
        label: 'Keycloak',
        scopes: ['openid', 'email', 'profile'],
        assume_email_verified: true,
        groups_claim: 'roles',
      },
      {
        name: 'my-git',
        kind: 'github',
        client_id: 'gh-app',
        client_secret: 's3cret-value',
      },
    ],
  },
  proxy: {
    trusted_networks: ['192.0.2.0/24', '2001:db8::7'],
    user_header: 'Remote-User',
    email_header: 'Remote-Email',
    assume_email_verified: true,
    cloudflare_access: {
      team_domain: 'https://example.cloudflareaccess.com',
      audience: 'aud-tag',
    },
  },
  local: {
    enabled: false,
    webauthn: {
      rp_id: 'example.test',
      rp_name: 'Example',
      origins: ['https://app.example.test', 'https://admin.example.test'],
    },
  },
};

const VARIABLES = {
  AUTH_LOCAL_WEBAUTHN_RP_ID: 'example.test',
  AUTH_LOCAL_WEBAUTHN_RP_NAME: 'Example',
  AUTH_LOCAL_WEBAUTHN_ORIGINS: 'https://app.example.test, https://admin.example.test',
  AUTH_OIDC_PROVIDERS: 'keycloak, my-git',
  AUTH_OIDC_KEYCLOAK_ISSUER: 'https://sso.example.test/realms/main',
  AUTH_OIDC_KEYCLOAK_CLIENT_ID: 'app',
  AUTH_OIDC_KEYCLOAK_CLIENT_SECRET_FILE: '/run/secrets/keycloak',
  AUTH_OIDC_KEYCLOAK_LABEL: 'Keycloak',
  AUTH_OIDC_KEYCLOAK_SCOPES: 'openid,email,profile',
  AUTH_OIDC_KEYCLOAK_ASSUME_EMAIL_VERIFIED: 'true',
  AUTH_OIDC_KEYCLOAK_GROUPS_CLAIM: 'roles',
  AUTH_OIDC_MY_GIT_KIND: 'github',
  AUTH_OIDC_MY_GIT_CLIENT_ID: 'gh-app',
  AUTH_OIDC_MY_GIT_CLIENT_SECRET: 's3cret-value',
  AUTH_PROXY_TRUSTED_NETWORKS: '192.0.2.0/24,2001:db8::7',
  AUTH_PROXY_USER_HEADER: 'Remote-User',
  AUTH_PROXY_EMAIL_HEADER: 'Remote-Email',
  AUTH_PROXY_ASSUME_EMAIL_VERIFIED: 'true',
  AUTH_PROXY_CLOUDFLARE_ACCESS_TEAM_DOMAIN: 'https://example.cloudflareaccess.com',
  AUTH_PROXY_CLOUDFLARE_ACCESS_AUDIENCE: 'aud-tag',
  AUTH_LOCAL_ENABLED: 'false',
};

const DEFAULT: AuthSettings = {
  oidc: { providers: [] },
  proxy: { trustedNetworks: [], assumeEmailVerified: false },
  local: { enabled: true },
};

function settingsError(read: () => unknown): { setting: string | undefined; problem: string | undefined } {
  try {
    read();
  } catch (error) {
    assert.ok(error instanceof OneAuthError && error.code === 'settings', `expected a settings error, got ${error}`);
    return { setting: error.setting, problem: error.problem };
  }
  assert.fail('expected a settings error');
}

test('reads_a_full_file_block', () => {
  const settings = readSettings({ auth: FILE_BLOCK });
  const keycloak = settings.oidc.providers[0]!;
  assert.equal(keycloak.name, 'keycloak');
  assert.equal(keycloak.kind, 'oidc');
  assert.equal(keycloak.issuer, 'https://sso.example.test/realms/main');
  assert.equal(keycloak.clientSecretFile, '/run/secrets/keycloak');
  assert.deepEqual(keycloak.scopes, ['openid', 'email', 'profile']);
  assert.equal(keycloak.assumeEmailVerified, true);
  assert.equal(keycloak.groupsClaim, 'roles');
  const github = settings.oidc.providers[1]!;
  assert.equal(github.kind, 'github');
  assert.equal(github.groupsClaim, undefined);
  assert.equal(github.clientSecret?.expose(), 's3cret-value');
  assert.deepEqual(settings.proxy.trustedNetworks, [parseNetwork('192.0.2.0/24'), parseNetwork('2001:db8::7/128')]);
  assert.equal(settings.proxy.userHeader, 'Remote-User');
  assert.deepEqual(settings.proxy.cloudflareAccess, {
    teamDomain: 'https://example.cloudflareaccess.com',
    audience: 'aud-tag',
  });
  assert.equal(settings.local.enabled, false);
});

test('refuses_unknown_keys', () => {
  assert.equal(settingsError(() => readSettings({ auth: { oidc: { provider: [] } } })).setting, 'auth.oidc.provider');
  assert.equal(settingsError(() => readSettings({ auth: { proxy: { user: 'Remote-User' } } })).setting, 'auth.proxy.user');
});

test('reads_every_variable', () => {
  const fromVariables = readSettings({ env: VARIABLES });
  const fromFile = readSettings({ auth: FILE_BLOCK });
  assert.deepEqual(fromVariables, fromFile);
  // deepEqual does not see private fields: compare the secrets themselves.
  assert.deepEqual(
    fromVariables.oidc.providers.map((provider) => provider.clientSecret?.expose()),
    fromFile.oidc.providers.map((provider) => provider.clientSecret?.expose()),
  );
});

test('provider_names_map_to_variable_names', () => {
  const settings = readSettings({
    env: {
      AUTH_OIDC_PROVIDERS: 'my-idp',
      AUTH_OIDC_MY_IDP_ISSUER: 'https://idp.example.test',
      AUTH_OIDC_MY_IDP_CLIENT_ID: 'app',
    },
  });
  assert.equal(settings.oidc.providers[0]?.name, 'my-idp');
  assert.equal(settings.oidc.providers[0]?.issuer, 'https://idp.example.test');
});

test('empty_variables_are_unset', () => {
  const settings = readSettings({
    env: {
      AUTH_OIDC_PROVIDERS: '',
      AUTH_PROXY_TRUSTED_NETWORKS: ' ',
      AUTH_PROXY_EMAIL_HEADER: '',
      AUTH_LOCAL_ENABLED: '',
    },
  });
  assert.deepEqual(settings, DEFAULT);
});

test('refuses_a_bad_boolean', () => {
  assert.deepEqual(settingsError(() => readSettings({ env: { AUTH_LOCAL_ENABLED: 'yes' } })), {
    setting: 'AUTH_LOCAL_ENABLED',
    problem: 'must be true or false',
  });
});

test('refuses_an_empty_list_item', () => {
  assert.equal(settingsError(() => readSettings({ env: { AUTH_OIDC_PROVIDERS: 'a,,b' } })).setting, 'AUTH_OIDC_PROVIDERS');
});

test('refuses_an_unknown_kind', () => {
  const { setting } = settingsError(() =>
    readSettings({
      env: { AUTH_OIDC_PROVIDERS: 'corp', AUTH_OIDC_CORP_KIND: 'saml', AUTH_OIDC_CORP_CLIENT_ID: 'app' },
    }),
  );
  assert.equal(setting, 'AUTH_OIDC_CORP_KIND');
});

test('reports_a_missing_client_id', () => {
  assert.deepEqual(settingsError(() => readSettings({ env: { AUTH_OIDC_PROVIDERS: 'corp' } })), {
    setting: 'AUTH_OIDC_CORP_CLIENT_ID',
    problem: 'is missing',
  });
});

test('refuses_an_invalid_network', () => {
  const { setting } = settingsError(() => readSettings({ env: { AUTH_PROXY_TRUSTED_NETWORKS: '192.0.2.7/33' } }));
  assert.equal(setting, 'AUTH_PROXY_TRUSTED_NETWORKS');
  settingsError(() => readSettings({ auth: { proxy: { trusted_networks: ['proxy.local'] } } }));
});

test('webauthn_needs_rp_id_and_origins', () => {
  const missing = (env: Record<string, string>, setting: string) =>
    assert.throws(
      () => readSettings({ env }),
      (error: unknown) => error instanceof OneAuthError && error.setting === setting && error.problem === 'is missing',
    );
  missing({ AUTH_LOCAL_WEBAUTHN_ORIGINS: 'https://app.example.test' }, 'AUTH_LOCAL_WEBAUTHN_RP_ID');
  missing({ AUTH_LOCAL_WEBAUTHN_RP_ID: 'example.test' }, 'AUTH_LOCAL_WEBAUTHN_ORIGINS');
  const settings = readSettings({
    env: { AUTH_LOCAL_WEBAUTHN_RP_ID: 'example.test', AUTH_LOCAL_WEBAUTHN_ORIGINS: 'https://example.test' },
  });
  assert.equal(settings.local.webauthn?.rpName, undefined);
});

test('cloudflare_access_needs_both_values', () => {
  const { setting } = settingsError(() =>
    readSettings({ env: { AUTH_PROXY_CLOUDFLARE_ACCESS_TEAM_DOMAIN: 'https://example.cloudflareaccess.com' } }),
  );
  assert.equal(setting, 'AUTH_PROXY_CLOUDFLARE_ACCESS_AUDIENCE');
});

test('bare_ip_is_a_host_network', () => {
  assert.deepEqual(parseNetwork(' 192.0.2.7 '), parseNetwork('192.0.2.7/32'));
  assert.deepEqual(parseNetwork('2001:db8::1'), parseNetwork('2001:db8::1/128'));
  assert.ok(parseNetwork('192.0.2.0/24'));
  assert.equal(parseNetwork('192.0.2.0/'), undefined);
});

test('local_is_enabled_by_default', () => {
  assert.equal(readSettings({ auth: {} }).local.enabled, true);
  assert.equal(readSettings({ auth: { local: {} } }).local.enabled, true);
  assert.equal(readSettings({ env: {} }).local.enabled, true);
});

test('secret_is_redacted_in_debug', () => {
  const settings = readSettings({ env: VARIABLES });
  assert.ok(!inspect(settings, { depth: Infinity }).includes('s3cret-value'));
  assert.ok(!JSON.stringify(settings).includes('s3cret-value'));
  assert.ok(!String(settings.oidc.providers[1]?.clientSecret).includes('s3cret-value'));
});
