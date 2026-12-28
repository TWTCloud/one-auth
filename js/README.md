# one-auth for Node

The [one-auth standard](https://github.com/TWTCloud/one-auth/blob/main/docs/standard.md) for Node back-ends: choosing an identity provider becomes a configuration choice, never a code change. It follows the standard as the Rust crate does at version 0.3.0-beta.2, with the same settings and the same checks: both run the same scenarios, in `parity/scenarios.json` and `parity/webauthn.json`, and reach the same outcomes.

- **OIDC**: sign in through any OpenID Connect provider (Keycloak, Authentik, Authelia, Google, Microsoft Entra ID, GitLab…), plus GitHub, which uses OAuth2.
- **Proxy**: trust the identity set by a declared reverse proxy, and verify the signed token of Cloudflare Access.
- **Local accounts** stay in the application: the package reads the `local.enabled` switch, and verifies [security keys and passkeys](#security-keys-and-passkeys).

It returns a verified identity, `{ issuer, subject, email?, emailVerified }`, and the provider's groups when asked. Accounts, sessions, rights and storage stay in the application. It works with any framework. The protocol itself, from the code exchange to the ID token and userinfo, is left to [`openid-client`](https://github.com/panva/openid-client), set as the Rust crate sets `openidconnect`; [`jose`](https://github.com/panva/jose) verifies Cloudflare Access tokens.

## Installation

```sh
npm install @twtcloud/one-auth
```

Node 24 or later. The package is ESM, with types for the `node16`, `nodenext` and `bundler` module resolutions. Once npm trusted publishing is configured, CI publishes versions from `js-v*` tags with npm provenance.

[Trying a pre-release / Tester une pré-version](https://github.com/TWTCloud/one-auth/blob/main/docs/pre-releases.md).

## Settings

The same names as every other application of the standard, as `AUTH_*` environment variables or as the `auth` block of a settings file:

```ts
import { Oidc, Proxy, readSettings } from '@twtcloud/one-auth';

const settings = readSettings({ env: process.env }); // or readSettings({ auth: config.auth })
const oidc = await Oidc.create(settings.oidc);       // reads the secret files, checks every setting
const proxy = Proxy.create(settings.proxy);
```

A wrong setting stops the application there, with a `OneAuthError` whose message names the setting, never its value. The variables, and what each mode checks, are in [the standard](https://github.com/TWTCloud/one-auth/blob/main/docs/standard.md); each provider's settings are in [docs/providers.md](https://github.com/TWTCloud/one-auth/blob/main/docs/providers.md).

Set `AUTH_OIDC_<NAME>_KIND=microsoft` for work, school and personal Microsoft accounts. The default `common` authority accepts all three, and `ISSUER` can select `organizations` or `consumers`. The identity carries the actual tenant's issuer and has `emailVerified: false`. Leave `ASSUME_EMAIL_VERIFIED` unset. See the [Microsoft Entra ID setup](https://github.com/TWTCloud/one-auth/blob/main/docs/providers.md#microsoft-entra-id).

## Sign-in with Fastify

`begin` gives the provider's URL and a pending login; `finish` checks the callback against it. With `@fastify/cookie`:

```ts
import { randomUUID } from 'node:crypto';
import type { PendingLogin } from '@twtcloud/one-auth';

const pendingLogins = new Map<string, PendingLogin>(); // the application's store, 10 minutes, in production
const cookie = { secure: true, httpOnly: true, sameSite: 'lax', path: '/' } as const;

app.get<{ Params: { provider: string } }>('/login/oidc/:provider', async (request, reply) => {
  const { provider } = request.params;
  const begin = await oidc.begin(provider, `${ORIGIN}/login/oidc/${provider}/callback`);
  const id = randomUUID();
  pendingLogins.set(id, begin.pending);
  reply.setCookie('__Host-one-auth', id, { ...cookie, maxAge: 600 });
  return reply.redirect(begin.authorizationUrl);
});

app.get<{ Params: { provider: string } }>('/login/oidc/:provider/callback', async (request, reply) => {
  const id = request.cookies['__Host-one-auth'];
  const pending = id === undefined ? undefined : pendingLogins.get(id);
  if (id !== undefined) pendingLogins.delete(id); // used once, whatever happens next
  reply.clearCookie('__Host-one-auth', cookie); // a `__Host-` cookie is cleared only with `Secure`
  if (pending === undefined) return reply.code(400).send('This sign-in has expired: start again.');
  const login = await oidc.finish(request.params.provider, pending, new URL(request.url, ORIGIN).search);
  // Link (login.identity.issuer, login.identity.subject) to an account, then open a session.
});
```

`oidc.providers()` lists the sign-in buttons, `{ name, label }`, in the order of the settings.

## Proxy with Hono

On every request, with the address of the TCP peer, never `X-Forwarded-For`:

```ts
import { getConnInfo } from '@hono/node-server/conninfo';

app.use(async (c, next) => {
  const identity = await proxy.authenticate(getConnInfo(c).remote.address, c.req.raw.headers);
  if (identity !== null) {
    // Find the account linked to (identity.issuer, identity.subject).
  }
  await next();
});
```

With Fastify, the peer is `request.socket.remoteAddress`, not `request.ip`. Headers may be Web `Headers` or Node's `request.headers`; a header sent twice is refused.

## The pending login and its cookie

A pending login is a secret, plain JSON in the crate's shape, so either can read what the other stored:

- keep it on the server, found through a cookie named with the `__Host-` prefix: `Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age=600`, without `Domain`. `Lax`, because the provider brings the browser back by a cross-site navigation, which `Strict` would send without the cookie;
- find it through the cookie, never through the `state` parameter, and delete it before calling `finish`: a pending login is used once;
- `BeginOptions.data` carries a value of the application's through the round trip, such as an invitation token; it comes back in `login.data`.

`BeginOptions.reauthenticate`, given the subject of the person signed in, asks the provider to authenticate them again before a sensitive change: `login.reauthenticated` proves it, and anyone else is refused. GitHub and Microsoft's `common` and `organizations` authorities return `reauthentication_unsupported`.

Groups arrive in `login.groups`, unchanged, when the provider's `groups_claim` setting names the claim that carries them.

## Security keys and passkeys

On when `AUTH_LOCAL_WEBAUTHN_RP_ID` and `_ORIGINS` are set. The package verifies; the application stores the records and the pending ceremonies. In the browser, [`@simplewebauthn/browser`](https://simplewebauthn.dev) or `PublicKeyCredential.parseCreationOptionsFromJSON` takes the `options` as they are.

```ts
import { WebAuthn } from '@twtcloud/one-auth';

const webauthn = WebAuthn.create(settings.local.webauthn!);

// Registration. `handle`: base64url of random bytes, stored with the account.
const { options, pending } = await webauthn.startRegistration({ handle, name: email, displayName }, records);
// Keep `pending` server-side for 5 minutes, under a key a `__Host-` cookie carries;
// delete it as you read it, then:
const record = await webauthn.finishRegistration(pending, request.body);
// Store `record` as it is, indexed by `record.id`. Refuse an ID any account already has.

// As a second factor, after the password:
const second = await webauthn.startAuthentication(records);
// Without a password: `record.userVerified` must be true.
const passwordless = await webauthn.startPasswordless();
const { credentialId } = webauthn.identify(request.body); // find the record by its ID

const updated = await webauthn.finishAuthentication(pending, request.body, record);
// Store `updated`, then open a session.
```

The rules, and what stays the application's job, are in [the standard](https://github.com/TWTCloud/one-auth/blob/main/docs/standard.md#security-keys-and-passkeys). `MockAuthenticator`, from `@twtcloud/one-auth/testing`, answers ceremonies in tests:

```ts
const authenticator = new MockAuthenticator({ origin: 'https://app.example.test' });
const response = authenticator.create(options); // or authenticator.get(options)
```

## Errors

Every error is a `OneAuthError`, whose `code` says what to do. Errors never contain a secret, a token, an authorization code or an email address, and the package logs nothing: log them as they are.

| Codes | What the application does |
| --- | --- |
| `settings` | Stop at startup: the message names the setting. |
| `ceremony_expired` | Offer to start again with the security key. |
| `invalid_credential` | Refuse the security key or passkey. `error.reason` says why. |
| `login_expired`, `state_mismatch`, `malformed_callback` | Offer to start the sign-in again. |
| `denied` | The person or the provider declined; `error.error` holds the OAuth code. |
| `unknown_provider`, `provider_mismatch`, `invalid_redirect_url` | A wrong link or a bug: 404 or 400. |
| `token_refused`, `invalid_id_token`, `issuer_mismatch`, `subject_mismatch`, `invalid_groups` | Refuse the sign-in. `error.error` holds the provider's OAuth code of `token_refused`, and `error.reason` says why an ID token is invalid. |
| `unreachable`, `status`, `unreadable`, `insecure_url` | The provider is down or misconfigured: 502 or 503, try again later. |
| `reauthentication_unsupported`, `reauthentication_not_proven`, `wrong_account` | Refuse the sensitive change, or fall back to a local factor. |
| `malformed_header`, `invalid_access_token` | Refuse the request: 400 or 401. |

Requests to providers use the global `fetch`, follow no redirection and time out after 10 seconds. `Oidc.create` and `Proxy.create` take `{ fetch }` to replace it, for tests or an outgoing proxy.

## Tests of the application

`@twtcloud/one-auth/testing` gives a mock OpenID Connect provider, with no network:

```ts
import { MockProvider } from '@twtcloud/one-auth/testing';

const provider = await MockProvider.create({ groupsClaim: 'groups' });
const oidc = await Oidc.create(readSettings({ env: provider.env('idp') }).oidc, { fetch: provider.fetch });
const begin = await oidc.begin('idp', 'https://app.example.test/login/oidc/idp/callback');
const query = await provider.callback(begin.authorizationUrl, { subject: 'alice', email: 'alice@example.test', emailVerified: true });
const login = await oidc.finish('idp', begin.pending, query);
```

`callback` prepares the provider's answers for that sign-in: run one sign-in at a time per `MockProvider`. `MockHttp`, `generateSigningKey`, `jwks`, `claims`, `sign` and `unsigned` script any other answer, such as a forged or expired token.

## License

Licensed under either of the Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE)) or the MIT license ([LICENSE-MIT](LICENSE-MIT)), at your option.
