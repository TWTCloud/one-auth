# one-auth

One authentication standard for Rust web applications: choosing an identity provider becomes a configuration choice, never a code change.

> **Status: in development, not yet published.** The settings and the `oidc` and `proxy` modules are implemented; the Keycloak end-to-end test and the provider guides come next. The standard is written down in [docs/standard.md](docs/standard.md); the scope and the decisions are in [#1](https://github.com/TWTCloud/one-auth/issues/1).

## Three modes, the same settings in every application

- **OIDC**: sign in through any OpenID Connect provider (Authentik, Keycloak, Authelia, Cloudflare Access, Google, Microsoft Entra ID, GitLab…), plus GitHub, which uses OAuth2.
- **Proxy**: trust the identity set by a declared reverse proxy (Authelia, Authentik, oauth2-proxy), and verify the signed token of Cloudflare Access.
- **Local accounts**: password and TOTP, for installs without an identity provider and as a break-glass account (later).

The library returns a verified identity: issuer, subject, email, and whether the email is verified. Accounts, sessions and storage stay in the application. It does not depend on a web framework or on a specific async runtime, and targets Cloudflare Workers too.

Built on [`openidconnect`](https://crates.io/crates/openidconnect) and [`oauth2`](https://crates.io/crates/oauth2).

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in the work by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.
