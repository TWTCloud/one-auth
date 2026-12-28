import { OneAuthError } from './error.ts';
import { parseNetwork, type Network } from './networks.ts';

/**
 * A secret read from the settings. It prints as `Secret(..)`, in logs, in JSON and in
 * `util.inspect`, so that printing the settings never shows it.
 */
export class Secret {
  #value: string;

  constructor(value: string) {
    this.#value = value;
  }

  expose(): string {
    return this.#value;
  }

  toJSON(): string {
    return 'Secret(..)';
  }

  toString(): string {
    return 'Secret(..)';
  }

  [Symbol.for('nodejs.util.inspect.custom')](): string {
    return 'Secret(..)';
  }
}

export interface AuthSettings {
  oidc: OidcSettings;
  proxy: ProxySettings;
  local: LocalSettings;
}

export interface OidcSettings {
  /** In the order of the sign-in buttons. */
  providers: ProviderSettings[];
}

export interface ProviderSettings {
  name: string;
  kind: 'oidc' | 'github' | 'microsoft';
  issuer?: string;
  clientId: string;
  clientSecret?: Secret;
  clientSecretFile?: string;
  label?: string;
  scopes?: string[];
  assumeEmailVerified: boolean;
  groupsClaim?: string;
}

export interface ProxySettings {
  trustedNetworks: Network[];
  userHeader?: string;
  emailHeader?: string;
  assumeEmailVerified: boolean;
  cloudflareAccess?: CloudflareAccessSettings;
}

export interface CloudflareAccessSettings {
  teamDomain: string;
  audience: string;
}

export interface LocalSettings {
  enabled: boolean;
  /** Security keys and passkeys, on when set. */
  webauthn?: WebAuthnSettings;
}

export interface WebAuthnSettings {
  /** The domain the credentials are bound to: changing it loses them all. */
  rpId: string;
  /** The name shown by the browser. The relying party ID by default. */
  rpName?: string;
  /** The exact origins of the pages that may use the credentials. */
  origins: string[];
}

export type SettingsSource = { env: Record<string, string | undefined> } | { auth: unknown };

/**
 * Reads the settings of `docs/standard.md`: the `AUTH_*` environment variables, or the `auth`
 * block of a settings file. Only their shape is checked here; `Oidc.create` and `Proxy.create`
 * check their values.
 */
export function readSettings(source: SettingsSource): AuthSettings {
  return 'env' in source ? fromVariables(source.env) : fromBlock(source.auth);
}

function fromVariables(env: Record<string, string | undefined>): AuthSettings {
  const get = (name: string): string | undefined => {
    const value = env[name]?.trim();
    return value === undefined || value === '' ? undefined : value;
  };
  const required = (name: string): string => get(name) ?? fail(name, 'is missing');
  const boolean = (name: string): boolean | undefined => {
    const value = get(name);
    if (value === undefined) return undefined;
    if (value === 'true' || value === 'false') return value === 'true';
    return fail(name, 'must be true or false');
  };
  const list = (name: string): string[] | undefined =>
    get(name)
      ?.split(',')
      .map((item) => item.trim() || fail(name, 'has an empty item'));

  const providers = (list('AUTH_OIDC_PROVIDERS') ?? []).map((name): ProviderSettings => {
    const key = (suffix: string) => `AUTH_OIDC_${name.toUpperCase().replaceAll('-', '_')}_${suffix}`;
    const kind = get(key('KIND')) ?? 'oidc';
    if (kind !== 'oidc' && kind !== 'github' && kind !== 'microsoft') {
      fail(key('KIND'), 'must be oidc, github or microsoft');
    }
    const emailSetting = key('ASSUME_EMAIL_VERIFIED');
    const assumeEmailVerified = boolean(emailSetting);
    if (kind === 'microsoft' && assumeEmailVerified !== undefined) {
      fail(emailSetting, 'does not apply to Microsoft');
    }
    const secret = get(key('CLIENT_SECRET'));
    return compact({
      name,
      kind,
      issuer: get(key('ISSUER')),
      clientId: required(key('CLIENT_ID')),
      clientSecret: secret === undefined ? undefined : new Secret(secret),
      clientSecretFile: get(key('CLIENT_SECRET_FILE')),
      label: get(key('LABEL')),
      scopes: list(key('SCOPES')),
      assumeEmailVerified: assumeEmailVerified ?? false,
      groupsClaim: get(key('GROUPS_CLAIM')),
    });
  });

  const trustedNetworks = (list('AUTH_PROXY_TRUSTED_NETWORKS') ?? []).map(
    (item) => parseNetwork(item) ?? fail('AUTH_PROXY_TRUSTED_NETWORKS', 'has an invalid network'),
  );
  const TEAM_DOMAIN = 'AUTH_PROXY_CLOUDFLARE_ACCESS_TEAM_DOMAIN';
  const AUDIENCE = 'AUTH_PROXY_CLOUDFLARE_ACCESS_AUDIENCE';
  const teamDomain = get(TEAM_DOMAIN);
  const audience = get(AUDIENCE);
  if (teamDomain === undefined && audience !== undefined) fail(TEAM_DOMAIN, 'is missing');
  if (teamDomain !== undefined && audience === undefined) fail(AUDIENCE, 'is missing');

  const rpId = get('AUTH_LOCAL_WEBAUTHN_RP_ID');
  const rpName = get('AUTH_LOCAL_WEBAUTHN_RP_NAME');
  const origins = list('AUTH_LOCAL_WEBAUTHN_ORIGINS');
  let webauthn: WebAuthnSettings | undefined;
  if (rpId !== undefined || rpName !== undefined || origins !== undefined) {
    const id = rpId ?? fail('AUTH_LOCAL_WEBAUTHN_RP_ID', 'is missing');
    webauthn = compact({
      rpId: id,
      rpName,
      origins: origins ?? fail('AUTH_LOCAL_WEBAUTHN_ORIGINS', 'is missing'),
    });
  }

  return {
    oidc: { providers },
    proxy: compact({
      trustedNetworks,
      userHeader: get('AUTH_PROXY_USER_HEADER'),
      emailHeader: get('AUTH_PROXY_EMAIL_HEADER'),
      assumeEmailVerified: boolean('AUTH_PROXY_ASSUME_EMAIL_VERIFIED') ?? false,
      cloudflareAccess:
        teamDomain !== undefined && audience !== undefined ? { teamDomain, audience } : undefined,
    }),
    local: compact({ enabled: boolean('AUTH_LOCAL_ENABLED') ?? true, webauthn }),
  };
}

function fromBlock(auth: unknown): AuthSettings {
  const root = block(auth ?? {}, 'auth', ['oidc', 'proxy', 'local']);
  const oidc = block(root.oidc ?? {}, 'auth.oidc', ['providers']);
  const providerEntries = root.oidc === undefined || oidc.providers === undefined ? [] : array(oidc.providers, 'auth.oidc.providers');
  const providers = providerEntries.map((entry, index): ProviderSettings => {
    const path = `auth.oidc.providers[${index}]`;
    const provider = block(entry, path, [
      'name',
      'kind',
      'issuer',
      'client_id',
      'client_secret',
      'client_secret_file',
      'label',
      'scopes',
      'assume_email_verified',
      'groups_claim',
    ]);
    const kind = optionalString(provider.kind, `${path}.kind`) ?? 'oidc';
    if (kind !== 'oidc' && kind !== 'github' && kind !== 'microsoft') {
      fail(`${path}.kind`, 'must be oidc, github or microsoft');
    }
    const emailSetting = `${path}.assume_email_verified`;
    if (kind === 'microsoft' && Object.hasOwn(provider, 'assume_email_verified')) {
      fail(emailSetting, 'does not apply to Microsoft');
    }
    const secret = optionalString(provider.client_secret, `${path}.client_secret`);
    return compact({
      name: requiredString(provider.name, `${path}.name`),
      kind,
      issuer: optionalString(provider.issuer, `${path}.issuer`),
      clientId: requiredString(provider.client_id, `${path}.client_id`),
      clientSecret: secret === undefined ? undefined : new Secret(secret),
      clientSecretFile: optionalString(provider.client_secret_file, `${path}.client_secret_file`),
      label: optionalString(provider.label, `${path}.label`),
      scopes: provider.scopes === undefined ? undefined : stringList(provider.scopes, `${path}.scopes`),
      assumeEmailVerified: optionalBoolean(provider.assume_email_verified, emailSetting) ?? false,
      groupsClaim: optionalString(provider.groups_claim, `${path}.groups_claim`),
    });
  });

  const proxy = block(root.proxy ?? {}, 'auth.proxy', [
    'trusted_networks',
    'user_header',
    'email_header',
    'assume_email_verified',
    'cloudflare_access',
  ]);
  const trustedNetworks =
    proxy.trusted_networks === undefined
      ? []
      : stringList(proxy.trusted_networks, 'auth.proxy.trusted_networks').map(
          (item) => parseNetwork(item) ?? fail('auth.proxy.trusted_networks', 'has an invalid network'),
        );
  let cloudflareAccess: CloudflareAccessSettings | undefined;
  if (proxy.cloudflare_access !== undefined) {
    const access = block(proxy.cloudflare_access, 'auth.proxy.cloudflare_access', ['team_domain', 'audience']);
    cloudflareAccess = {
      teamDomain: requiredString(access.team_domain, 'auth.proxy.cloudflare_access.team_domain'),
      audience: requiredString(access.audience, 'auth.proxy.cloudflare_access.audience'),
    };
  }

  const local = block(root.local ?? {}, 'auth.local', ['enabled', 'webauthn']);
  let webauthn: WebAuthnSettings | undefined;
  if (local.webauthn !== undefined) {
    const keys = block(local.webauthn, 'auth.local.webauthn', ['rp_id', 'rp_name', 'origins']);
    const rpId = requiredString(keys.rp_id, 'auth.local.webauthn.rp_id');
    if (keys.origins === undefined) fail('auth.local.webauthn.origins', 'is missing');
    webauthn = compact({
      rpId,
      rpName: optionalString(keys.rp_name, 'auth.local.webauthn.rp_name'),
      origins: stringList(keys.origins, 'auth.local.webauthn.origins'),
    });
  }
  return {
    oidc: { providers },
    proxy: compact({
      trustedNetworks,
      userHeader: optionalString(proxy.user_header, 'auth.proxy.user_header'),
      emailHeader: optionalString(proxy.email_header, 'auth.proxy.email_header'),
      assumeEmailVerified: optionalBoolean(proxy.assume_email_verified, 'auth.proxy.assume_email_verified') ?? false,
      cloudflareAccess,
    }),
    local: compact({ enabled: optionalBoolean(local.enabled, 'auth.local.enabled') ?? true, webauthn }),
  };
}

function block(value: unknown, path: string, keys: readonly string[]): Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return fail(path, 'must be an object');
  }
  for (const key of Object.keys(value)) {
    if (!keys.includes(key)) {
      fail(`${path}.${key}`, 'is not a known setting');
    }
  }
  return value as Record<string, unknown>;
}

function array(value: unknown, path: string): unknown[] {
  return Array.isArray(value) ? value : fail(path, 'must be a list');
}

function requiredString(value: unknown, path: string): string {
  return optionalString(value, path) ?? fail(path, 'is missing');
}

function optionalString(value: unknown, path: string): string | undefined {
  if (value === undefined || value === null) return undefined;
  return typeof value === 'string' ? value : fail(path, 'must be a string');
}

function optionalBoolean(value: unknown, path: string): boolean | undefined {
  if (value === undefined || value === null) return undefined;
  return typeof value === 'boolean' ? value : fail(path, 'must be true or false');
}

function stringList(value: unknown, path: string): string[] {
  return array(value, path).map((item) => (typeof item === 'string' ? item : fail(path, 'must be a list of strings')));
}

function fail(setting: string, problem: string): never {
  throw new OneAuthError('settings', { setting, problem });
}

// Optional settings that are absent are left out, rather than set to `undefined`, so that the
// same settings read from a file and from variables compare equal.
function compact<T extends object>(value: T): { [K in keyof T]: Exclude<T[K], undefined> } {
  return Object.fromEntries(Object.entries(value).filter(([, item]) => item !== undefined)) as {
    [K in keyof T]: Exclude<T[K], undefined>;
  };
}
