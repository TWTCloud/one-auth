# The one-auth authentication standard

This document is the reference for every application that follows the one-auth standard, whether it uses the Rust library or implements the same rules in another language. The library implements this document; where they disagree, one of them has a bug.

## Scope

An application authenticates people in one or more of three modes:

1. **OIDC**: sign-in through one or more providers, by redirection. OpenID Connect, plus GitHub, which only offers OAuth2.
2. **Proxy**: trust the identity set by a declared reverse proxy, or verify the signed token of Cloudflare Access.
3. **Local accounts**: password and TOTP, managed by the application, with security keys and passkeys.

A sign-in produces an **identity**: issuer, subject, email, and whether the email is verified. An OIDC sign-in can also pass on the person's **groups**, as the provider sends them, when the application asks for them. The application links the identity to its own account, grants rights from the groups, opens its own session and keeps its own records. The standard covers none of that.

## Settings

The same settings exist in every application. In a settings file they live under an `auth` key. As environment variables they are named after their path, in capitals, with the `AUTH_` prefix and no application prefix, so the same block works in every application.

```json
{
  "auth": {
    "oidc": {
      "providers": [
        {
          "name": "keycloak",
          "issuer": "https://sso.example.com/realms/main",
          "client_id": "my-app",
          "client_secret_file": "/run/secrets/keycloak-client-secret"
        },
        {
          "name": "github",
          "kind": "github",
          "client_id": "Ov23liExampleClientId",
          "client_secret_file": "/run/secrets/github-client-secret",
          "label": "GitHub"
        }
      ]
    },
    "proxy": {
      "trusted_networks": ["192.0.2.7/32"],
      "user_header": "Remote-User",
      "email_header": "Remote-Email"
    },
    "local": {
      "enabled": true
    }
  }
}
```

The same settings as environment variables:

```sh
AUTH_OIDC_PROVIDERS=keycloak,github
AUTH_OIDC_KEYCLOAK_ISSUER=https://sso.example.com/realms/main
AUTH_OIDC_KEYCLOAK_CLIENT_ID=my-app
AUTH_OIDC_KEYCLOAK_CLIENT_SECRET_FILE=/run/secrets/keycloak-client-secret
AUTH_OIDC_GITHUB_KIND=github
AUTH_OIDC_GITHUB_CLIENT_ID=Ov23liExampleClientId
AUTH_OIDC_GITHUB_CLIENT_SECRET_FILE=/run/secrets/github-client-secret
AUTH_OIDC_GITHUB_LABEL=GitHub
AUTH_PROXY_TRUSTED_NETWORKS=192.0.2.7/32
AUTH_PROXY_USER_HEADER=Remote-User
AUTH_PROXY_EMAIL_HEADER=Remote-Email
AUTH_LOCAL_ENABLED=true
```

| File | Environment variable | Meaning |
|---|---|---|
| `auth.oidc.providers[].name` | `AUTH_OIDC_PROVIDERS` (names, comma-separated) | Provider name. The order is the order of the sign-in buttons. |
| `auth.oidc.providers[].issuer` | `AUTH_OIDC_<NAME>_ISSUER` | Issuer URL, HTTPS. Defaults to `https://github.com` for GitHub and `https://login.microsoftonline.com/common/v2.0` for Microsoft. |
| `auth.oidc.providers[].client_id` | `AUTH_OIDC_<NAME>_CLIENT_ID` | Client ID |
| `auth.oidc.providers[].client_secret_file` | `AUTH_OIDC_<NAME>_CLIENT_SECRET_FILE` | File holding the client secret |
| `auth.oidc.providers[].client_secret` | `AUTH_OIDC_<NAME>_CLIENT_SECRET` | The client secret itself, for platforms without files (Cloudflare Workers) |
| `auth.oidc.providers[].kind` | `AUTH_OIDC_<NAME>_KIND` | `oidc` (default), `github` or `microsoft` |
| `auth.oidc.providers[].label` | `AUTH_OIDC_<NAME>_LABEL` | Text of the sign-in button; defaults to the name |
| `auth.oidc.providers[].scopes` | `AUTH_OIDC_<NAME>_SCOPES` (comma-separated) | Defaults to `openid,email`, or `user:email` for GitHub |
| `auth.oidc.providers[].assume_email_verified` | `AUTH_OIDC_<NAME>_ASSUME_EMAIL_VERIFIED` | Defaults to `false`. Leave unset for `microsoft`. |
| `auth.oidc.providers[].groups_claim` | `AUTH_OIDC_<NAME>_GROUPS_CLAIM` | Top-level claim holding the groups, often `groups`. No default: groups are read only when this is set. Not for GitHub |
| `auth.proxy.trusted_networks` | `AUTH_PROXY_TRUSTED_NETWORKS` (comma-separated) | Networks of the proxies allowed to assert an identity |
| `auth.proxy.user_header` | `AUTH_PROXY_USER_HEADER` | Header carrying the user name; required with `trusted_networks`, no default |
| `auth.proxy.email_header` | `AUTH_PROXY_EMAIL_HEADER` | Header carrying the email; optional |
| `auth.proxy.assume_email_verified` | `AUTH_PROXY_ASSUME_EMAIL_VERIFIED` | Defaults to `false` |
| `auth.proxy.cloudflare_access.team_domain` | `AUTH_PROXY_CLOUDFLARE_ACCESS_TEAM_DOMAIN` | `https://<team>.cloudflareaccess.com` |
| `auth.proxy.cloudflare_access.audience` | `AUTH_PROXY_CLOUDFLARE_ACCESS_AUDIENCE` | The application's AUD tag |
| `auth.local.enabled` | `AUTH_LOCAL_ENABLED` | Defaults to `true` |
| `auth.local.webauthn.rp_id` | `AUTH_LOCAL_WEBAUTHN_RP_ID` | Domain the security keys and passkeys are bound to; turns them on |
| `auth.local.webauthn.rp_name` | `AUTH_LOCAL_WEBAUTHN_RP_NAME` | Name shown by the browser; defaults to the domain |
| `auth.local.webauthn.origins` | `AUTH_LOCAL_WEBAUTHN_ORIGINS` (comma-separated) | Exact origins of the pages that may use them |

Rules:

- A provider name has 1 to 32 characters among `a-z`, `0-9` and `-`, starts with a letter or a digit, and is unique. It appears in the callback path chosen by the application, such as `/login/oidc/keycloak/callback`, and in the variable names, in capitals with `-` replaced by `_`: `my-idp` gives `AUTH_OIDC_MY_IDP_ISSUER`.
- An empty variable is the same as an unset one, so that a `.env` file can list every variable.
- Lists are comma-separated. Spaces around items are ignored; empty items are refused.
- Booleans are `true` or `false`.
- A provider needs exactly one of `client_secret` and `client_secret_file`. The file holds the secret alone; surrounding whitespace, such as a trailing newline, is ignored.
- `groups_claim` is the name of a top-level claim, taken as written: a dot does not reach into an object, so a namespaced name such as `https://example.com/groups` works. It is refused on a GitHub provider, which has no groups.
- Unknown keys in a settings file are refused.
- A mode is on as soon as it is configured: OIDC with at least one provider, proxy with `trusted_networks` or `cloudflare_access`. Local accounts are on unless `auth.local.enabled` is `false`. There is no `AUTH_MODE`.
- Security keys and passkeys are on when `rp_id` is set, which then requires `origins`. `rp_id` is a domain name, not an IP address; each origin is HTTPS, or HTTP on `localhost`, without a path. Changing `rp_id` loses every registered credential.
- The callback URL is not a setting: the application builds it from its public origin and its route.
- Trusting a proxy for the identity is separate from trusting it for the client's address: an application's list of proxies allowed to set `X-Forwarded-For` is never reused here.

## Identity

| Mode | Issuer | Subject |
|---|---|---|
| OIDC | `iss` of the ID token | `sub` |
| GitHub | `https://github.com`, or the GitHub Enterprise Server URL | Numeric user ID |
| Proxy, trusted header | `proxy` | Value of `user_header` |
| Proxy, Cloudflare Access | Team domain, such as `https://example.cloudflareaccess.com` | `sub` |

- An account is linked to the pair (issuer, subject), never to an email alone. Changing provider, or the issuer URL, changes the pair: people then link their account again. The trusted header is the exception: its issuer is always `proxy`, so after a change of proxy, or of the directory behind it, the same user names attach to the same accounts. Check that they still designate the same people, or unlink the identities first.
- The email is trimmed and lowercased. It may be absent.
- With `kind: microsoft`, the email is always unverified. For other OIDC providers, it is verified only when the provider says so (`email_verified: true`, also accepted as the string `"true"`), or when the provider says nothing and `assume_email_verified` is `true`. An explicit `false` stays false.
- A verified email is good enough to accept an invitation sent to that address. It is never enough to link an existing account automatically: with a provider that does not check addresses, anyone could take an account.

## OIDC mode

### Sign-in

1. The application asks to sign in with a provider name and its callback URL. It may ask for reauthentication, and give a value to carry through the round trip, such as an invitation token or a page to return to. The callback URL has no query and no fragment: the sign-in is refused before any redirection otherwise.
2. Discovery reads `{issuer}/.well-known/openid-configuration`. The document's `issuer` must equal the configured issuer. A difference of one trailing slash is tolerated, since Authentik's issuers end with `/`, and the document's value is then used. The [Microsoft kind](#microsoft) supplies its own exact discovery issuer. Only the fields the library uses are read: `issuer`, `authorization_endpoint`, `token_endpoint`, `jwks_uri`, and, when present, `userinfo_endpoint`, `token_endpoint_auth_methods_supported` and `authorization_response_iss_parameter_supported`; `null` counts as absent, and any other field is ignored, even malformed. Discovery is cached for 24 hours; while the provider fails, the last good document keeps serving.
3. The issuer and every endpoint (authorization, token, userinfo, keys) must be HTTPS. Plain HTTP is accepted only for a loopback issuer (`localhost`, `127.0.0.0/8`, `[::1]`) whose endpoints are loopback too, for tests.
4. The authorization request carries `response_type=code`, `client_id`, `redirect_uri`, `scope` (`openid` plus the configured scopes), `state`, `nonce`, and `code_challenge` with `code_challenge_method=S256`. Reauthentication adds `prompt=login` and `max_age=60`.
5. The application keeps the pending login (see below) and redirects the browser.

### Callback

1. The application finds the pending login through its own cookie, and passes it with the query string of the callback.
2. The callback is refused when:
   - the pending login is older than 10 minutes;
   - it arrives for another provider than the pending login's;
   - a parameter appears twice;
   - `state` differs from the pending login's (compared in constant time), checked before anything else in the callback is believed;
   - `error` is present (reported with its code, such as `access_denied`);
   - `iss` differs from the issuer, or is missing while the discovery document announces it (`authorization_response_iss_parameter_supported`, [RFC 9207](https://www.rfc-editor.org/rfc/rfc9207));
   - `code` is missing.
3. The token request sends the code, the PKCE verifier and the same `redirect_uri`. The client authenticates with `client_secret_basic`, its ID and secret form-encoded first, or with `client_secret_post` when the provider lists post and not basic. The response must hold a non-empty `access_token`, a `token_type` of `Bearer` or `DPoP` in any case, a non-empty `refresh_token` when there is one, and the ID token.
4. The ID token is checked:
   - its header: a `typ` of `JWT` or none, no `cty`, no `crit`;
   - its signature with the provider's keys, whatever algorithms the provider announces: RS256, RS384, RS512, PS256, PS384, PS512, ES256, ES384 or EdDSA, never HMAC or `none`. A key is a candidate when its type, its curve, and its `alg`, `use` and `key_ops` when present, fit the token, and an RSA key only from 2048 to 4096 bits. A token that names no candidate, after one fetch of the keys, or that leaves several, is refused;
   - `iss`, `aud` containing the client ID and no other audience, `azp` equal to the client ID when present, `nonce`, and a non-empty `sub`;
   - its times, with 60 seconds of tolerance: `exp` and `iat` must be numbers, `exp` in the future, `nbf` when present in the past, and `auth_time` when present a number of zero or more. Other dates, such as `updated_at`, may also be written as RFC 3339 text, as Auth0 does.

   An ID token that cannot be read as a JWT is refused like any other invalid ID token. The keys are fetched again after five minutes, and on an unknown key ID; while that fails, the last good keys keep serving, for a day at most.
5. When the ID token has no `email` or no `email_verified`, or no groups claim while `groups_claim` is set, the userinfo endpoint is read, and its `sub` must equal the ID token's. When the email or its verification was missing, userinfo's email replaces the ID token's, and so does its `email_verified` when it gives one; an explicit `false` in the ID token otherwise stands. Authelia, for one, only puts the email there. Userinfo is read as JSON, or as a JWT (`application/jwt`) signed like the ID token, which must then name the issuer in `iss` and the client in `aud`.
6. When `groups_claim` is set, the groups are read, as described below.
7. The application deletes the pending login: it is used once.

### Groups

- Groups are read only when `groups_claim` is set. Without it there are none: no claim is looked at, userinfo is not read for them, and a sign-in is never refused because of them. An application that does not use groups leaves it unset.
- When it is set, the groups are the claim it names, in the ID token. When the ID token does not have it, or has it as `null`, userinfo's is used. An empty list in the ID token is an answer: userinfo is not read for it.
- The claim must be a list of strings. Anything else, such as a single string or a list holding a number, refuses the sign-in instead of giving no groups: an application may deny access by group, and a broken mapping at the provider must not lift that silently. So does a groups claim announced as distributed (`_claim_names`, [OpenID Connect Core 5.6.2](https://openid.net/specs/openid-connect-core-1_0.html#AggregatedDistributedClaims)), which Entra ID sends instead of the groups above 200 of them: the library calls no other endpoint to fetch it.
- When `groups_claim` is set but neither the ID token nor userinfo has the claim, or the provider has no userinfo endpoint, the sign-in succeeds with no groups: an empty list, never an error. An application that grants rights from groups at each sign-in then grants none from them, which fails closed, and removing a mapping at the provider does not lock everyone out. GitHub has no groups.
- The groups are passed on as the provider sent them, in its order: no trimming, no change of case, no sorting, no deduplication. Whether they are names, paths or identifiers depends on the provider and on its mapping.
- Turning groups into roles or rights belongs to the application, which names the groups it trusts in its own settings. A group's name is the provider's: renaming it, moving it, or changing provider changes what the application receives.
- The groups are read at sign-in. A change at the provider reaches the application at the next sign-in, not during a session that is already open.
- The proxy mode passes on no groups.

### Pending login

- It holds the provider, `state`, `nonce`, PKCE verifier, callback URL, start time, whether reauthentication was asked, and the application's optional value. It is a secret.
- The application chooses where to keep it, but finds it again only through its own cookie, never through the `state` of the callback. A callback link obtained by someone else then cannot complete a sign-in in a victim's browser. Two ways:
  - server-side, under a random key carried by the cookie (recommended);
  - sealed into the cookie with authenticated encryption and the application's key.
- The cookie is named `__Host-<name>` and set with `Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age=600`. `SameSite=Lax` lets the browser send it when the provider redirects back, which is a top-level `GET`.
- It lives 10 minutes and is used once.

### Reauthentication

Before a sensitive change, the application can send the person back to the provider with `prompt=login` and `max_age=60`, naming the subject of the person signed in. `prompt=login` forces the new authentication, and `max_age` makes `auth_time` mandatory; it is not 0, which some providers mishandle (Authelia up to 4.39.28 loops on it). The result is accepted only if the ID token's `sub` is that subject, since the provider's form lets anyone sign in, and if its `auth_time` is no earlier than 60 seconds before the request started. A missing `auth_time` is a refusal. Support depends on the provider. GitHub has no reauthentication: the request is refused before any redirection.

### Microsoft

`kind: microsoft` is the only mode that accepts a tenant-dependent token issuer. It accepts exactly `https://login.microsoftonline.com/common/v2.0` by default, `https://login.microsoftonline.com/organizations/v2.0` for work and school accounts, or `https://login.microsoftonline.com/consumers/v2.0` for personal accounts. Startup refuses other issuer URLs. For a single organization, use the generic `oidc` kind with its exact tenant issuer.

- Discovery for `common` and `organizations` must publish `https://login.microsoftonline.com/{tenantid}/v2.0` exactly. For `consumers` it must publish `https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/v2.0` exactly. A mismatch returns `issuer_mismatch`.
- `tid` must be a GUID string in hyphenated form. The ID token's `iss` must exactly equal the discovered issuer after substituting `tid` for `{tenantid}`. With `consumers`, `tid` must exactly name the fixed personal tenant. With `organizations`, personal-tenant tokens are refused. Missing or invalid `tid` and issuer mismatches in the token return `invalid_id_token`.
- A signing key qualifies only if its `issuer` equals the token issuer or is the Microsoft template that expands to that issuer. This applies to every candidate, including keys fetched again and keys used for signed userinfo. A token with no eligible key returns `invalid_id_token` with the unknown-key reason. All other ID token and code exchange checks apply.
- The identity keeps the token's actual `iss` and `sub`, so an identical subject in a different tenant identifies a different account. The email may come from the token or userinfo and is always unverified because a tenant administrator can set the address. If the ID token already supplies an email, its verification flag alone never triggers a userinfo request. Startup rejects the `assume_email_verified` setting.
- `common` and `organizations` refuse subject-only reauthentication with `reauthentication_unsupported`. The subject identifies an account only within its tenant. `consumers` has a fixed issuer and uses the ordinary reauthentication rules.

### GitHub

GitHub only offers OAuth2: `{issuer}/login/oauth/authorize` and `{issuer}/login/oauth/access_token`, with `state` and PKCE. When GitHub names itself in the callback, `iss` must be `{issuer}/login/oauth`, its authorization server; it is not required yet, since GitHub announces it without sending it everywhere. After the token request:

- `GET {api}/user` gives the subject: the numeric `id`, since logins can be renamed.
- `GET {api}/user/emails` gives the primary email and its `verified` flag; it needs the `user:email` scope.
- `{api}` is `https://api.github.com` for `https://github.com`, `https://api.<host>` for GitHub Enterprise Cloud with data residency (`<host>` ending in `.ghe.com`), and `{issuer}/api/v3` for GitHub Enterprise Server.

## Proxy mode

### Trusted header

- `trusted_networks` lists the proxies allowed to assert an identity, as CIDR networks or single addresses. Refused: a `/0` network, a network with host bits set (`192.0.2.7/24`, probably meant as `/32`), and an IPv4 network written in IPv6 form (`::ffff:192.0.2.0/120`).
- The peer is the TCP peer address of the request, never `X-Forwarded-For`. An IPv4-mapped IPv6 address, such as `::ffff:192.0.2.7`, is compared as IPv4.
- From any other peer, identity headers are ignored. The proxy must remove them from client requests and set them itself, and the application must not be reachable without going through the proxy.
- From a trusted peer, `user_header` gives the subject. When it is absent or empty, there is no identity. It is refused if it appears more than once, or if its value is longer than 256 bytes, starts or ends with a space, or contains a control character or a comma.
- `email_header` is optional and follows the same rules; an empty value means no email. The email is lowercased, and verified only with `assume_email_verified`.

### Cloudflare Access

- The `Cf-Access-Jwt-Assertion` header carries a JWT signed by Cloudflare. It must appear once.
- The keys come from `{team_domain}/cdn-cgi/access/certs`. They are fetched again after five minutes, and on an unknown key ID; while that fails, the last good keys keep serving, for a day at most.
- The token is checked: signature, `iss` equal to the team domain, `aud` holding the application's AUD tag and no other audience, and `exp`. A token without `sub`, such as a service token, is refused.
- The email comes from the `email` claim. Access sends no `email_verified`: the email is verified when the token says so, and otherwise only with `assume_email_verified`.
- When the header is absent, there is no identity. When it is present but invalid, the request is refused, with no fallback to another mode.
- The peer address does not matter: the signature proves the token.

## Local accounts

`auth.local.enabled`, `true` by default, keeps password sign-in, at least for a break-glass account while the provider is down. Password hashing, TOTP and recovery codes will be specified with the library's `local` module.

## Security keys and passkeys

WebAuthn registration and sign-in for local accounts. The application stores the credentials and the pending ceremonies, and owns accounts, sessions, screens and notices.

A credential is used in one of two ways: as a **second factor**, after the account is known, or **without a password**, when it is discoverable and names its account itself.

### Ceremonies

- The challenge is 32 random bytes, used once. The pending ceremony is a secret, valid for 5 minutes. It is kept server-side, under a random key that a `__Host-` cookie carries, with the account or session it was started for, and deleted in the same step that reads it. Sealed in the cookie itself it could be replayed: unlike an OIDC code, nothing outside the application refuses a second use.
- The response's type, challenge and origin must match; the origin is one of the allow-list, to the letter; a response from a frame of another origin is refused; the RP ID hash is checked.
- The person must be present. They must also be verified, by PIN or biometry, to sign in without a password. As a second factor, verification is asked for and not required: the password already stands for what they know.

### Registration

- A discoverable credential is preferred, not required, so that older keys stay usable as a second factor.
- ES256 and RS256. Attestation `none`: the make of the authenticator is not checked.
- The user handle is random, the same for the account's credentials, and never an email address or a readable identifier.
- The credential ID stored is the one the key attested, of 1023 bytes at most; a response that announces another is refused, and so is a credential the account already has.
- Whether the person was verified is recorded. **Only such a credential may sign in without a password**: whoever steals a key without a PIN could otherwise set one and get in with the key alone.

### Sign-in

- As a second factor, the credential is one of those listed for the account, and its stored record is that account's.
- Without a password, the response carries the user handle of the credential it names.
- A signature counter that does not increase, once either side is above zero, is refused: the key may have been copied. Many passkeys never count and always send zero.

### What the application adds

- Registering or removing a credential asks for a fresh authentication.
- A credential ID belongs to one account: a new one that any account already has is refused, by a unique index for one, and a stored record is never overwritten by a registration. Removing it ends what it could open.
- A recovery path that does not depend on the lost key, and the decision of which credentials a password reset removes.

### Libraries

The Rust crate has it behind the `webauthn` feature, on [`webauthn-rs-core`](https://crates.io/crates/webauthn-rs-core) (MPL-2.0). It reads the system clock, so it does not run on Cloudflare Workers. The npm package uses [`@simplewebauthn/server`](https://simplewebauthn.dev). Both run the same ceremonies, in `parity/webauthn.json`. The stored records differ: one implementation does not read the other's.

## Rules for every implementation

- The HTTP client used to reach providers does not follow redirects, and gives up after 10 seconds. The Rust library has no clock of its own, since it also runs in WebAssembly: the application sets that timeout on the client it hands over.
- A document fetched from a provider (discovery, keys) is fetched at most once a minute, whatever triggers it, and a failed fetch is not tried again within a minute. Tokens naming unknown keys, or a failing provider, then cannot make the application hammer the provider.
- Errors and logs contain no secret, token, code or email.
- Secrets received back, such as `state`, are compared in constant time.

## Out of scope

SAML, LDAP and Kerberos; acting as an identity provider; validating access tokens for an API; calling provider APIs on behalf of the person; RP-initiated logout; SCIM; mapping provider groups to roles, since the groups are only passed on. Sessions, account linking, invitations and audit logs belong to each application.

## Applications in other languages

They follow this document: the same settings names and the same checks. An application that relies on an OpenID Connect library, such as Authlib in Python, configures it to match each rule above, and adds the rules it does not cover. Node back-ends use the npm package in [`js/`](../js/README.md), which implements this document and runs the same tests as the Rust library.
