# one-auth

One authentication standard for Rust web applications: choosing an identity provider becomes a configuration choice, never a code change.

[![crates.io](https://img.shields.io/crates/v/one-auth.svg)](https://crates.io/crates/one-auth) [![docs.rs](https://img.shields.io/docsrs/one-auth)](https://docs.rs/one-auth)

The standard is written down in [docs/standard.md](docs/standard.md); the scope and the decisions are in [#1](https://github.com/TWTCloud/one-auth/issues/1).

## Three modes, the same settings in every application

- **OIDC**: sign in through any OpenID Connect provider (Keycloak, Authentik, Authelia, Cloudflare Access, Google, Microsoft Entra ID, GitLab…), plus GitHub, which uses OAuth2.
- **Proxy**: trust the identity set by a declared reverse proxy (Authelia, Authentik, oauth2-proxy), and verify the signed token of Cloudflare Access.
- **Local accounts**: password and TOTP, for installs without an identity provider and as a break-glass account. The settings switch exists; the module comes later. **Security keys and passkeys** are already there, behind the `webauthn` feature.

The library returns a verified identity: issuer, subject, email, and whether the email is verified. An OIDC sign-in can also pass on the person's groups, as the provider sends them; granting rights from them stays in the application, as do accounts, sessions and storage. It depends on no web framework and no async runtime, and builds for Cloudflare Workers (`wasm32-unknown-unknown`).

Built on [`openidconnect`](https://crates.io/crates/openidconnect) and [`oauth2`](https://crates.io/crates/oauth2).

## Installation

```sh
cargo add one-auth
```

CI publishes the crate to crates.io and then creates a GitHub release from its `v*` tag. To release both packages, use matching `vX.Y.Z` and `js-vX.Y.Z` tags on the same commit on `main`, or append `-beta.N` to both tags for a pre-release. Both manifests must use the same version, and its `X.Y.Z` must match [the planned final version](https://github.com/TWTCloud/one-auth/blob/main/scripts/release-target.txt).

[Trying a pre-release / Tester une pré-version](https://github.com/TWTCloud/one-auth/blob/main/docs/pre-releases.md).

## Settings

The same names in every application, in a settings file under `auth` or as `AUTH_*` environment variables:

```sh
AUTH_OIDC_PROVIDERS=keycloak,github
AUTH_OIDC_KEYCLOAK_ISSUER=https://sso.example.com/realms/main
AUTH_OIDC_KEYCLOAK_CLIENT_ID=my-app
AUTH_OIDC_KEYCLOAK_CLIENT_SECRET_FILE=/run/secrets/keycloak-client-secret
AUTH_OIDC_GITHUB_KIND=github
AUTH_OIDC_GITHUB_CLIENT_ID=Ov23liExampleClientId
AUTH_OIDC_GITHUB_CLIENT_SECRET_FILE=/run/secrets/github-client-secret
AUTH_PROXY_TRUSTED_NETWORKS=192.0.2.7/32
AUTH_PROXY_USER_HEADER=Remote-User
AUTH_LOCAL_ENABLED=true
```

The full table, and what each mode checks, is in [docs/standard.md](docs/standard.md). Settings for each provider are in [docs/providers.md](docs/providers.md).

Set `AUTH_OIDC_<NAME>_KIND=microsoft` to sign in with work, school and personal Microsoft accounts. The default `common` authority accepts all three, and `ISSUER` can select `organizations` or `consumers`. Link accounts by the issuer and subject returned by the library. Microsoft email addresses are always unverified in this mode. See the [Microsoft Entra ID setup](docs/providers.md#microsoft-entra-id).

## Usage

Read the settings and build the modes once, when the application starts:

```rust
use one_auth::AuthSettings;
use one_auth::oidc::{BeginOptions, Oidc, PendingLogin};
use one_auth::proxy::Proxy;

let settings = AuthSettings::from_env()?; // or deserialize the `auth` block of a settings file
let oidc = Oidc::new(&settings.oidc)?;    // reads the secret files, checks every setting
let proxy = Proxy::new(&settings.proxy)?;
```

**OIDC.** The sign-in link (`GET /login/oidc/{provider}`) starts the round trip; the callback (`GET /login/oidc/{provider}/callback`) finishes it:

```rust
// Sign-in link: one per entry of `oidc.providers()`, which gives names and button labels.
let begin = oidc.begin(&http, provider, &callback_url, BeginOptions::default()).await?;
// Keep `begin.pending` where only this browser's `__Host-` cookie finds it
// (`Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age=600`), then redirect to
// `begin.authorization_url`.

// Callback: find the pending login through the cookie (never through `state`), delete it,
// and finish with the query string.
let login = oidc.finish(&http, provider, pending, query).await?;
// Link `(login.identity.issuer, login.identity.subject)` to an account, grant rights from
// `login.groups` if the application uses them, then open a session.
```

`login.groups` holds the provider's groups, unchanged, when its `groups_claim` setting names the claim that carries them, such as `AUTH_OIDC_KEYCLOAK_GROUPS_CLAIM=groups`: from the ID token, or else from userinfo. A claim that is not a list of strings then refuses the sign-in. Without the setting, groups are not read and `login.groups` is empty. How each provider sends them is in [docs/providers.md](docs/providers.md#groups).

`BeginOptions` carries a value through the round trip, such as an invitation token. Before a sensitive change, `BeginOptions::reauthenticate`, given the subject of the person signed in, asks the provider to authenticate them again; `login.reauthenticated` then proves it, and anyone else is refused. Support depends on the provider: see [docs/providers.md](docs/providers.md#reauthentication).

**Proxy.** On every request, with the TCP peer address, never `X-Forwarded-For`:

```rust
if let Some(identity) = proxy.authenticate(&http, peer, &headers).await? {
    // Find the account linked to (identity.issuer, identity.subject).
}
```

**Security keys and passkeys**, with `cargo add one-auth --features webauthn` and `AUTH_LOCAL_WEBAUTHN_RP_ID`, `_ORIGINS`:

```rust
use one_auth::webauthn::{User, WebAuthn};

let webauthn = WebAuthn::new(settings.local.webauthn.as_ref().expect("configured"))?;

// Registration. Keep `ceremony.pending` for 5 minutes under a `__Host-` cookie, send
// `ceremony.options` to `navigator.credentials.create()`, then store the record.
let ceremony = webauthn.start_registration(&User { handle, name: email, display_name }, &records)?;
let record = webauthn.finish_registration(pending, &posted_json)?;

// Sign-in: `start_authentication(&records)` after the password, or `start_passwordless()`,
// then `identify` the response to find the record by its credential ID.
let record = webauthn.finish_authentication(pending, &posted_json, record)?;
```

Not available on `wasm32-unknown-unknown`. The rules are in [the standard](docs/standard.md#security-keys-and-passkeys).

**HTTP client.** Requests to providers go through a client the application provides, as `oauth2`'s `AsyncHttpClient` (re-exported). It must not follow redirections, and must give up on a request after 10 seconds: the library has no timer of its own (it brings no runtime and also builds for `wasm32-unknown-unknown`), so a provider that never answers would otherwise hold the sign-in for as long as the client waits. With `oauth2 = { version = "5", features = ["reqwest"] }`, a `reqwest::Client` (0.12) built with `.redirect(reqwest::redirect::Policy::none())` and `.timeout(Duration::from_secs(10))` is one; any other client fits in a closure `Fn(HttpRequest) -> impl Future<Output = Result<HttpResponse, E>>`.

**Errors** never contain a secret, a token, an authorization code or an email address, and the library logs nothing: an `Error` can be logged as it is.

## Tests

`cargo test` runs the unit tests, against a mock provider that signs tokens with a test key: forged, unsigned, expired, foreign or replayed tokens and callbacks are refused. CI also signs in against a real Keycloak (`e2e/`), and checks formatting, lints, the minimum supported Rust version, the `wasm32-unknown-unknown` build and the dependencies (`cargo deny`).

## Node back-ends

The same standard, with the same settings and the same tests, for TypeScript and JavaScript back-ends on Node 24 or later: the npm package `@twtcloud/one-auth`, in [`js/`](js/README.md), which works with any framework, such as Fastify or Hono.

## Minimum supported Rust version

Rust 1.95. It is raised only in a minor version, and never above the oldest toolchain of an application that uses the library.

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in the work by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.
