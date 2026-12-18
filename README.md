# twt-auth

Sign in with OpenID Connect and OAuth2 providers from Rust web applications.

> **Status: design.** There is no code yet. The scope and the open decisions are in [#1](https://github.com/TWTCloud/twt-auth/issues/1).

## What it will do

- One implementation for any OpenID Connect provider: Keycloak, Authentik, Authelia, Cloudflare Access, Google, Microsoft Entra ID, GitLab.
- Sign-in with GitHub, which uses OAuth2.
- The round trip with the provider: authorization URL, PKCE, a login bound to the browser that started it, checks on the callback, and a normalized identity (issuer, subject, email, and whether the email is verified).
- No web framework dependency: the application provides the HTTP client.

## What it will not do

Sessions, account storage, roles, SAML, SCIM, or acting as an identity provider. Those stay in the application.

Built on [`openidconnect`](https://crates.io/crates/openidconnect) and [`oauth2`](https://crates.io/crates/oauth2).

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in the work by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.
