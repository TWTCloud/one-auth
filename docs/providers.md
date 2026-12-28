# Provider guides

No provider needs code: each one is a block of settings. This page gives, for each provider, what to create on its side, the settings, its quirks, whether reauthentication works, and how it sends groups.

Settings are shown as environment variables; a settings file takes the same names under `auth` (see [the standard](standard.md)). The callback URL to register is the application's own, such as `https://app.example.com/login/oidc/<name>/callback`.

Facts were checked against each provider's documentation or source in December 2026. Only Keycloak is tested by CI; for the others, a first sign-in in a test environment confirms the settings.

| Level | Providers |
|---|---|
| Tested in CI on every change | Keycloak |
| Guides on this page | Authentik, Authelia, Cloudflare Access, Google, Microsoft Entra ID, GitLab, GitHub |
| Expected to work as generic OpenID Connect, untested | Zitadel, Okta, Auth0, Kanidm, Dex, Pocket ID… |

Every OpenID Connect provider needs a confidential client (with a secret), the authorization code flow, PKCE with S256 where it can be required, and ID tokens signed with an RSA, P-256, P-384 or Ed25519 key (RS256 to RS512, PS256 to PS512, ES256, ES384 or EdDSA). The library refuses tokens signed with the client secret (HS256), and P-521 (ES512) keys.

## Reauthentication

`BeginOptions::reauthenticate` names the person signed in; the library sends `prompt=login` and `max_age=60`, and accepts the result only for the same subject, with an `auth_time` no older than the request. When the provider cannot prove that, `finish` returns `ReauthenticationNotProven` (GitHub is refused at `begin`), and the application falls back on its own confirmation or refuses the change.

| Provider | Works | Why |
|---|---|---|
| Keycloak | Yes | Tested in CI. With a brokered login, turn on "Pass max_age" on the identity provider. |
| Authentik | Yes | `prompt=login`, `max_age` and `auth_time` are supported. |
| Authelia | Yes | `prompt=login` and `auth_time` are supported. Authelia up to 4.39.28 loops on `max_age=0`, which is why the library sends 60. |
| Cloudflare Access (OpenID Connect) | No | No `auth_time` is reported, and nothing is documented. |
| Google | No | "Google does not support Google Account reauth requests." |
| Microsoft Entra ID | With a fixed issuer and configuration, untested | Add the optional `auth_time` claim. `common` and `organizations` refuse reauthentication because the expected subject does not identify a tenant. |
| GitLab | Unreliable | `auth_time` is the last sign-in time, which GitLab records at most once an hour. |
| GitHub | No | OAuth2 only: refused before the redirection. |
| Trusted proxy | No | The proxy decides; the application cannot ask. |

## Groups

Groups are read only when the provider's `groups_claim` is set, such as `AUTH_OIDC_KEYCLOAK_GROUPS_CLAIM=groups`; without it, `Login::groups` stays empty and nothing below applies. With it, `Login::groups` holds the groups the provider sends, unchanged, from that claim: in the ID token, or at userinfo when the ID token lacks it. When the ID token has no such claim, every sign-in then reads userinfo: one more request, and the sign-in fails if userinfo fails. A claim that is not a list of strings, or that the provider sends from another endpoint, refuses the sign-in with `InvalidGroups`. The groups are read at sign-in only.

The application maps groups to its roles, in its own settings. Prefer full paths or identifiers to bare names, which two groups can share.

| Provider | How, besides setting `groups_claim` | Values | Checked |
|---|---|---|---|
| Keycloak | A Group Membership mapper on the client | Full paths, such as `/admins/pxe`, or bare names | Tested in CI |
| Authentik | The `profile` scope | Names | Source, untested |
| Authelia | The `groups` scope, read at userinfo | Names | Documentation, untested |
| Cloudflare Access (OpenID Connect) | The `groups` scope | Those of the identity provider behind Access | Not verified: the format is not documented |
| Microsoft Entra ID | **Add groups claim** | Object IDs; refused above 200 groups | Documentation, untested |
| GitLab | Nothing to configure, read at userinfo | Full paths | Documentation and source, untested |
| Google, GitHub | None | | |
| Trusted proxy, Cloudflare Access in front of the application | None: the proxy mode passes no groups on | | |

## Keycloak

1. In the realm: **Clients** › **Create client**, type OpenID Connect. Turn **Client authentication** on, keep **Standard flow**, and set **Valid redirect URIs** to the callback.
2. In **Advanced** › **Advanced settings**, set **Proof Key for Code Exchange Code Challenge Method** to S256.
3. Copy the secret from **Credentials**.
4. For groups: on the client's **Client scopes** tab, open **`<client>-dedicated`**, then **Add mapper** › **By configuration** › **Group Membership** (**Configure a new mapper** while the scope has none). Set **Token Claim Name** to `groups`, and keep **Full group path** and **Add to ID token** on. In the application, set `AUTH_OIDC_KEYCLOAK_GROUPS_CLAIM=groups`.

```sh
AUTH_OIDC_PROVIDERS=keycloak
AUTH_OIDC_KEYCLOAK_ISSUER=https://sso.example.com/realms/main
AUTH_OIDC_KEYCLOAK_CLIENT_ID=my-app
AUTH_OIDC_KEYCLOAK_CLIENT_SECRET_FILE=/run/secrets/keycloak-client-secret
AUTH_OIDC_KEYCLOAK_LABEL=Keycloak
```

- The issuer is `{base URL}/realms/{realm}`, as the realm's frontend URL writes it.
- `email_verified` is the user's **Email verified** flag.
- Keycloak names itself in the callback (`iss`) and announces it, so the library requires it: leave **Exclude Issuer From Authentication Response** off.
- `auth_time` comes with the `basic` scope, added to every client since Keycloak 25.
- With **Full group path**, each group is its path, such as `/admins/pxe`; without it, its bare name, which groups in different branches can share. Only the groups the person is a direct member of are listed: a member of `/admins/pxe` gets that path, not `/admins` as well.
- A person in no group gets no claim at all, not an empty list: the library then reads userinfo, and finds no groups there either.

## Authentik

1. **Applications** › **Providers** › create an **OAuth2/OpenID Provider**: client type Confidential, redirect URI (strict) set to the callback.
2. Pick a **Signing Key** with an RSA, P-256 or P-384 key, such as the self-signed certificate. Without one, Authentik signs with the client secret (HS256), which the library refuses, as it refuses P-521 and ML-DSA keys.
3. Create an application for the provider, and bind the users or groups allowed in.

```sh
AUTH_OIDC_PROVIDERS=authentik
AUTH_OIDC_AUTHENTIK_ISSUER=https://auth.example.com/application/o/my-app/
AUTH_OIDC_AUTHENTIK_CLIENT_ID=my-app-client-id
AUTH_OIDC_AUTHENTIK_CLIENT_SECRET_FILE=/run/secrets/authentik-client-secret
AUTH_OIDC_AUTHENTIK_LABEL=Authentik
```

- The issuer is the one the provider page shows, ending with `/`; a copy without it is tolerated.
- For groups, add the `profile` scope and name the claim: `AUTH_OIDC_AUTHENTIK_SCOPES=openid,email,profile` and `AUTH_OIDC_AUTHENTIK_GROUPS_CLAIM=groups`. The scope's default mapping sends `groups`, the names of the groups the person is a direct member of, in the ID token while the provider's **Include claims in id_token** stays on, as it is by default. Checked in Authentik's source (2026.11), untested.
- Since Authentik 2025.10, the default `email` mapping sends `email_verified: false`, which stops every invitation. Replace it on this provider with a mapping that reflects a real verification, as Authentik's [Verify email addresses](https://docs.goauthentik.io/add-secure-apps/providers/oauth2/verify-email-address/) describes. Never send `true` unconditionally, and never assign both mappings.

## Authelia

Authelia 4.39 client, with a secret hashed by `authelia crypto hash generate pbkdf2 --variant sha512`:

```yaml
identity_providers:
  oidc:
    clients:
      - client_id: 'my-app'
        client_name: 'My application'
        client_secret: '$pbkdf2-sha512$310000$...'
        public: false
        authorization_policy: 'two_factor'
        require_pkce: true
        pkce_challenge_method: 'S256'
        redirect_uris:
          - 'https://app.example.com/login/oidc/authelia/callback'
        scopes: ['openid', 'email']
        response_types: ['code']
        grant_types: ['authorization_code']
        token_endpoint_auth_method: 'client_secret_basic'
```

```sh
AUTH_OIDC_PROVIDERS=authelia
AUTH_OIDC_AUTHELIA_ISSUER=https://auth.example.com
AUTH_OIDC_AUTHELIA_CLIENT_ID=my-app
AUTH_OIDC_AUTHELIA_CLIENT_SECRET_FILE=/run/secrets/authelia-client-secret
```

- The issuer is Authelia's root URL.
- The ID token carries no email by default; the library reads it at userinfo, so no claims policy is needed.
- Authelia reports every address as verified for now: an invitation then relies on the address its administrator entered.
- For groups, add `groups` to the client's `scopes`, and set `AUTH_OIDC_AUTHELIA_SCOPES=openid,email,groups` and `AUTH_OIDC_AUTHELIA_GROUPS_CLAIM=groups`. Since 4.39, Authelia sends them at userinfo only, where the library reads them: no claims policy is needed. From Authelia's documentation, untested.

## Cloudflare Access

### As an OpenID Connect provider

1. In Zero Trust: **Access** › **Applications** › add a **SaaS** application, OIDC protocol.
2. Set the redirect URL to the callback, turn PKCE on, keep the `openid` and `email` scopes, and copy the client ID and secret.

```sh
AUTH_OIDC_PROVIDERS=cloudflare
AUTH_OIDC_CLOUDFLARE_ISSUER=https://example.cloudflareaccess.com/cdn-cgi/access/sso/oidc/<client-id>
AUTH_OIDC_CLOUDFLARE_CLIENT_ID=<client-id>
AUTH_OIDC_CLOUDFLARE_CLIENT_SECRET=<client-secret>
AUTH_OIDC_CLOUDFLARE_LABEL=Cloudflare Access
# Only when every login method of the application proves the address, such as a one-time PIN
# sent by email:
AUTH_OIDC_CLOUDFLARE_ASSUME_EMAIL_VERIFIED=true
```

- Access sends no `email_verified`.
- Access's own policy decides who reaches the sign-in; add each person there as well as in the application.
- For groups, select the `groups` scope in the SaaS application, and set `AUTH_OIDC_CLOUDFLARE_SCOPES=openid,email,groups` and `AUTH_OIDC_CLOUDFLARE_GROUPS_CLAIM=groups`. Access passes on the groups of the identity provider behind it, which must send them; with Entra ID, turn on **Support groups**, which gives object IDs. Cloudflare does not document the format of the values: not verified, check a first sign-in.

### In front of the application (proxy mode)

Access adds a signed token to every request it lets through, in `Cf-Access-Jwt-Assertion`. The library verifies it against `https://<team>.cloudflareaccess.com/cdn-cgi/access/certs`: signature, team, audience and expiry.

```sh
AUTH_PROXY_CLOUDFLARE_ACCESS_TEAM_DOMAIN=https://example.cloudflareaccess.com
AUTH_PROXY_CLOUDFLARE_ACCESS_AUDIENCE=<Application Audience (AUD) Tag>
# Only when every login method of the application proves the address:
AUTH_PROXY_ASSUME_EMAIL_VERIFIED=true
```

- The AUD tag is in the application's settings: **Access** › **Applications** › edit › **Application Audience (AUD) Tag**.
- The identity is (team domain, `sub`). Service tokens, which have no `sub`, are refused.
- Cloudflare rotates its keys every six weeks and keeps the previous one valid for seven days; the library follows, fetching the keys once a day and on an unknown key ID.
- Keep the origin reachable only through Cloudflare, with a tunnel for instance.

## Google

1. In the Google Cloud console: **Google Auth Platform** › **Clients** › create a **Web application** client, with the callback as an authorized redirect URI.

```sh
AUTH_OIDC_PROVIDERS=google
AUTH_OIDC_GOOGLE_ISSUER=https://accounts.google.com
AUTH_OIDC_GOOGLE_CLIENT_ID=<id>.apps.googleusercontent.com
AUTH_OIDC_GOOGLE_CLIENT_SECRET_FILE=/run/secrets/google-client-secret
AUTH_OIDC_GOOGLE_LABEL=Google
```

- `email_verified` always comes with the `email` scope.
- Google's documentation allows an ID token's `iss` to be `accounts.google.com`, without the scheme. The library expects the discovered `https://accounts.google.com`; a refusal "issued by another issuer" would come from that.
- Restricting sign-in to a Google Workspace domain is done on Google's side (an internal app) or in the application: the library does not read the `hd` claim.
- Google sends no groups: leave `groups_claim` unset.

## Microsoft Entra ID

1. In **App registrations** › **New registration**, choose the supported account types and register the callback as a **Web** redirect URI.
2. **Certificates & secrets** › **New client secret**.
3. For reauthentication: **Token configuration** › **Add optional claim** › **ID** › `auth_time`.
4. For groups: **Token configuration** › **Add groups claim**, pick the group types, and keep the claim in the ID token. In the application, set `AUTH_OIDC_ENTRA_GROUPS_CLAIM=groups`.

```sh
AUTH_OIDC_PROVIDERS=entra
AUTH_OIDC_ENTRA_KIND=microsoft
AUTH_OIDC_ENTRA_CLIENT_ID=<application-id>
AUTH_OIDC_ENTRA_CLIENT_SECRET_FILE=/run/secrets/entra-client-secret
AUTH_OIDC_ENTRA_LABEL=Microsoft
```

| Accounts | `AUTH_OIDC_ENTRA_ISSUER` |
|---|---|
| Work, school and personal accounts | Omit for the default `https://login.microsoftonline.com/common/v2.0` |
| Work and school accounts across organizations | `https://login.microsoftonline.com/organizations/v2.0` |
| Personal Microsoft accounts | `https://login.microsoftonline.com/consumers/v2.0` |

For a single organization, omit `AUTH_OIDC_ENTRA_KIND` and set `AUTH_OIDC_ENTRA_ISSUER=https://login.microsoftonline.com/<tenant-id>/v2.0`. Use the tenant GUID that discovery returns.

- Link accounts by the actual tenant issuer and the pairwise subject `sub`. The subject is stable for the application within the issuer.
- The optional email can be set by the user's organization, so the Microsoft kind always reports it as unverified. Leave `ASSUME_EMAIL_VERIFIED` unset for all Entra registrations.
- Groups are object IDs (GUIDs) by default. Above 200 groups, Entra ID takes the claim out of the token and points to Microsoft Graph instead, and its userinfo never gives groups: the library refuses the sign-in with `InvalidGroups` rather than report no groups. Choosing **Groups assigned to the application** keeps the list short. From Microsoft's documentation, untested.

## GitLab

1. **User settings** (or a group, or the instance's **Admin**) › **Applications** › add one: confidential, callback as redirect URI, scopes `openid` and `email`.

```sh
AUTH_OIDC_PROVIDERS=gitlab
AUTH_OIDC_GITLAB_ISSUER=https://gitlab.com
AUTH_OIDC_GITLAB_CLIENT_ID=<application-id>
AUTH_OIDC_GITLAB_CLIENT_SECRET_FILE=/run/secrets/gitlab-client-secret
AUTH_OIDC_GITLAB_LABEL=GitLab
```

- For a self-managed instance, the issuer is its URL.
- `email_verified` tells whether the primary email is verified.
- Groups need nothing on GitLab's side. With `AUTH_OIDC_GITLAB_GROUPS_CLAIM=groups`, the library reads them at userinfo, since the ID token only carries `groups_direct`: the full paths of the person's groups, including those inherited through a parent group. `AUTH_OIDC_GITLAB_GROUPS_CLAIM=groups_direct` reads the ID token alone, with direct memberships only. From GitLab's documentation and source, untested.

## GitHub

GitHub offers OAuth2, not OpenID Connect: the library reads the identity from its API.

1. Prefer a GitHub App (**Settings** › **Developer settings** › **GitHub Apps**): callback URL set to the callback, and the **Email addresses** account permission set to read-only. An OAuth app works too, with the `user:email` scope the library asks for by default.

```sh
AUTH_OIDC_PROVIDERS=github
AUTH_OIDC_GITHUB_KIND=github
AUTH_OIDC_GITHUB_CLIENT_ID=<client-id>
AUTH_OIDC_GITHUB_CLIENT_SECRET_FILE=/run/secrets/github-client-secret
AUTH_OIDC_GITHUB_LABEL=GitHub
```

- The identity is (`https://github.com`, numeric user ID): logins can be renamed, IDs cannot.
- The email is the primary address, with GitHub's `verified` flag. Without the permission or scope, there is no email.
- GitHub calls its authorization server `https://github.com/login/oauth`; the library checks that name when GitHub sends it in the callback.
- GitHub Enterprise Server: set `AUTH_OIDC_GITHUB_ISSUER` to the server's URL; the API is `{issuer}/api/v3`. Its documentation does not list PKCE support yet: untested.
- GitHub Enterprise Cloud with data residency: set the issuer to `https://<subdomain>.ghe.com`; the API is `https://api.<subdomain>.ghe.com`. Untested.

## Trusted proxy

In proxy mode, a reverse proxy authenticates the person and passes the identity in a header. The application trusts that header only from the proxy's addresses, so:

- the application must be reachable only through the proxy (bind it to a private address, or firewall it);
- the proxy must overwrite the identity headers on every request it forwards, so that a client cannot send its own;
- `AUTH_PROXY_TRUSTED_NETWORKS` lists the addresses the proxy connects from, as the application sees them: the TCP peer, not `X-Forwarded-For`.

The identity is (`proxy`, the user header's value). The issuer does not name the proxy: after a change of proxy, or of the directory behind it, the same user names attach to the same accounts, so check that they still designate the same people.

| Proxy | `AUTH_PROXY_USER_HEADER` | `AUTH_PROXY_EMAIL_HEADER` |
|---|---|---|
| Authelia (forward authentication) | `Remote-User` | `Remote-Email` |
| Authentik (proxy provider, outpost) | `X-authentik-username` | `X-authentik-email` |
| oauth2-proxy (as a reverse proxy) | `X-Forwarded-User` | `X-Forwarded-Email` |
| oauth2-proxy (behind nginx `auth_request`) | the header nginx sets from `X-Auth-Request-User` | the header nginx sets from `X-Auth-Request-Email` |

```sh
AUTH_PROXY_TRUSTED_NETWORKS=192.0.2.7/32
AUTH_PROXY_USER_HEADER=Remote-User
AUTH_PROXY_EMAIL_HEADER=Remote-Email
# Only if every account's address is verified by the proxy's directory:
AUTH_PROXY_ASSUME_EMAIL_VERIFIED=true
```
