//! OIDC mode: sign-in by redirection through OpenID Connect providers, and GitHub.
//!
//! ```no_run
//! use one_auth::oidc::{BeginOptions, Oidc, PendingLogin};
//!
//! # async fn example<C: for<'c> one_auth::AsyncHttpClient<'c>>(http: &C) -> Result<(), one_auth::Error> {
//! let settings = one_auth::AuthSettings::from_env()?;
//! let oidc = Oidc::new(&settings.oidc)?;
//!
//! // Sign-in: keep `pending` where only this browser's `__Host-` cookie finds it, then redirect.
//! let callback = "https://app.example.com/login/oidc/keycloak/callback";
//! let begin = oidc.begin(http, "keycloak", callback, BeginOptions::default()).await?;
//! let stored = serde_json::to_string(&begin.pending).expect("serializable");
//! // ... redirect the browser to `begin.authorization_url`.
//!
//! // Callback: find the pending login through the cookie, delete it, and finish.
//! let pending: PendingLogin = serde_json::from_str(&stored).expect("stored by begin");
//! # let query = "";
//! let login = oidc.finish(http, "keycloak", pending, query).await?;
//! // Find the account linked to (login.identity.issuer, login.identity.subject).
//! # Ok(())
//! # }
//! ```

mod callback;
mod connect;
mod discovery;
mod github;
pub(crate) mod microsoft;
#[cfg(test)]
mod parity;
#[cfg(test)]
mod tests;

use std::fmt;
use std::time::Duration;

use chrono::{DateTime, TimeDelta, Utc};
use oauth2::AsyncHttpClient;
use openidconnect::core::{CoreAuthPrompt, CoreAuthenticationFlow};
use openidconnect::{
    ClientId, ClientSecret, CsrfToken, Nonce, PkceCodeChallenge, PkceCodeVerifier, RedirectUrl, Scope,
};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::Error;
use crate::fetch;
use crate::identity::Identity;
use crate::keys::CLOCK_SKEW;
use crate::settings::{MICROSOFT_EMAIL_VERIFICATION_PROBLEM, OidcSettings, ProviderKind, ProviderSettings};
use discovery::Discovery;
use github::Github;

/// How long a pending login stays valid.
const LIFETIME: TimeDelta = TimeDelta::minutes(10);

const MAX_NAME_LENGTH: usize = 32;

/// `max_age` of a reauthentication. `prompt=login` forces the new authentication; `max_age` makes
/// `auth_time` mandatory. Not 0: Authelia up to 4.39.28 loops on `max_age=0`, and Entra ID is
/// reported to cap the token's expiry at `auth_time + max_age`.
const REAUTHENTICATION_MAX_AGE: Duration = Duration::from_secs(60);

/// The OIDC mode, built from the `auth.oidc` settings. Keep one for the life of the application:
/// it caches each provider's discovery document and keys.
pub struct Oidc {
    providers: Vec<Provider>,
}

struct Provider {
    name: String,
    label: String,
    client_id: ClientId,
    client_secret: ClientSecret,
    scopes: Vec<Scope>,
    assume_email_verified: bool,
    groups_claim: Option<String>,
    protocol: Protocol,
}

enum Protocol {
    OpenIdConnect(Discovery),
    Github(Github),
}

/// A provider as the sign-in page shows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProviderInfo<'a> {
    /// The name, for the URL of the sign-in link and of the callback.
    pub name: &'a str,
    /// The text of the button.
    pub label: &'a str,
}

/// Options of a sign-in.
#[derive(Debug, Clone, Default)]
pub struct BeginOptions {
    /// Ask the provider to authenticate the person signed in again (`prompt=login`, `max_age=60`),
    /// before a sensitive change: give the subject of their identity at this provider. `finish`
    /// then refuses anyone else, and an authentication that is not recent.
    pub reauthenticate: Option<String>,
    /// A value carried through the round trip, such as an invitation token or a page to return
    /// to. It comes back in [`Login::data`].
    pub data: Option<String>,
}

/// A sign-in that has started.
pub struct Begin {
    /// Where to redirect the browser.
    pub authorization_url: String,
    /// What the callback needs. Keep it where only this browser's `__Host-` cookie finds it.
    pub pending: PendingLogin,
}

/// A sign-in waiting for its callback: provider, `state`, `nonce`, PKCE verifier, callback URL,
/// start time, and the application's value.
///
/// It is a secret, valid for 10 minutes and used once. Keep it server-side under a random key
/// carried by a `__Host-` cookie (`Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age=600`), or seal
/// it into that cookie with authenticated encryption. Find it through the cookie, never through
/// the `state` of the callback: a callback link obtained by someone else must not complete a
/// sign-in in a victim's browser.
#[derive(Clone, Serialize, Deserialize)]
pub struct PendingLogin {
    provider: String,
    state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    nonce: Option<String>,
    pkce_verifier: String,
    redirect_url: String,
    started_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reauthenticate: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    data: Option<String>,
}

/// A finished sign-in.
#[derive(Clone)]
pub struct Login {
    /// The verified identity.
    pub identity: Identity,
    /// When the person last authenticated at the provider, in seconds since the Unix epoch, when
    /// the provider says.
    pub auth_time: Option<i64>,
    /// Whether this sign-in proved a fresh authentication of the person named in
    /// [`BeginOptions::reauthenticate`].
    pub reauthenticated: bool,
    /// The value given in [`BeginOptions::data`].
    pub data: Option<String>,
    /// The person's groups, exactly as the provider sent them in the claim named by
    /// `groups_claim`: names or paths, in its order, with case, spaces and duplicates kept.
    ///
    /// Empty, and never an error, when `groups_claim` is not set, when neither the ID token nor
    /// userinfo has the claim or the provider has no userinfo endpoint, and for GitHub. Granting
    /// rights from them is the application's job.
    pub groups: Vec<String>,
}

impl Oidc {
    /// Checks the settings and builds the mode. Reads the client secret files; no network access.
    pub fn new(settings: &OidcSettings) -> Result<Self, Error> {
        let mut providers: Vec<Provider> = Vec::with_capacity(settings.providers.len());
        for entry in &settings.providers {
            let provider = Provider::new(entry)?;
            if providers.iter().any(|known| known.name == provider.name) {
                return Err(Error::settings(
                    format!("auth.oidc.providers[{}].name", provider.name),
                    "is used twice",
                ));
            }
            providers.push(provider);
        }
        Ok(Self { providers })
    }

    /// Whether the settings turn the mode on.
    pub fn is_enabled(&self) -> bool {
        !self.providers.is_empty()
    }

    /// The providers, in the order of the sign-in buttons.
    pub fn providers(&self) -> impl Iterator<Item = ProviderInfo<'_>> {
        self.providers.iter().map(|provider| ProviderInfo {
            name: &provider.name,
            label: &provider.label,
        })
    }

    /// Starts a sign-in with `provider`, whose callback is `redirect_url`.
    ///
    /// `http` sends the requests to the provider, here and in [`Oidc::finish`]. It must not follow
    /// redirections, and must give up after 10 seconds (see the [crate documentation](crate)).
    pub async fn begin<C>(
        &self,
        http: &C,
        provider: &str,
        redirect_url: &str,
        options: BeginOptions,
    ) -> Result<Begin, Error>
    where
        C: for<'c> AsyncHttpClient<'c>,
    {
        let provider = self.provider(provider)?;
        let redirect_url = checked_redirect_url(redirect_url)?;
        let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();
        let (authorization_url, state, nonce) = match &provider.protocol {
            Protocol::OpenIdConnect(discovery) => {
                if options.reauthenticate.is_some() && !discovery.supports_reauthentication() {
                    return Err(Error::ReauthenticationUnsupported);
                }
                let discovered = discovery.get(http).await?;
                let client = connect::client(provider, &discovered, redirect_url.clone());
                let mut request = client
                    .authorize_url(
                        CoreAuthenticationFlow::AuthorizationCode,
                        CsrfToken::new_random,
                        Nonce::new_random,
                    )
                    .set_pkce_challenge(challenge)
                    .add_scopes(provider.scopes.iter().cloned());
                if options.reauthenticate.is_some() {
                    request = request
                        .add_prompt(CoreAuthPrompt::Login)
                        .set_max_age(REAUTHENTICATION_MAX_AGE);
                }
                let (url, state, nonce) = request.url();
                (url, state, Some(nonce))
            }
            Protocol::Github(github) => {
                if options.reauthenticate.is_some() {
                    return Err(Error::ReauthenticationUnsupported);
                }
                let (url, state) = github.authorize_url(provider, redirect_url.clone(), challenge);
                (url, state, None)
            }
        };
        Ok(Begin {
            authorization_url: authorization_url.into(),
            pending: PendingLogin {
                provider: provider.name.clone(),
                state: state.into_secret(),
                nonce: nonce.map(Nonce::into_secret),
                pkce_verifier: verifier.into_secret(),
                redirect_url: redirect_url.as_str().to_owned(),
                started_at: Utc::now().timestamp(),
                reauthenticate: options.reauthenticate,
                data: options.data,
            },
        })
    }

    /// Finishes the sign-in that `pending` started, with the query string of the callback
    /// (`state=…&code=…`). `provider` is the provider the callback URL names.
    ///
    /// Delete `pending` whatever the outcome: it is used once.
    pub async fn finish<C>(
        &self,
        http: &C,
        provider: &str,
        pending: PendingLogin,
        callback_query: &str,
    ) -> Result<Login, Error>
    where
        C: for<'c> AsyncHttpClient<'c>,
    {
        if provider != pending.provider {
            return Err(Error::ProviderMismatch);
        }
        let provider = self.provider(provider)?;
        let started_at = pending.check_age(Utc::now())?;
        let callback = callback::parse(callback_query, &pending.state)?;
        let redirect_url = RedirectUrl::new(pending.redirect_url).map_err(|_| Error::InvalidRedirectUrl)?;
        let verifier = PkceCodeVerifier::new(pending.pkce_verifier);
        let (identity, auth_time, groups) = match &provider.protocol {
            Protocol::OpenIdConnect(discovery) => {
                if pending.reauthenticate.is_some() && !discovery.supports_reauthentication() {
                    return Err(Error::ReauthenticationUnsupported);
                }
                let discovered = discovery.get(http).await?;
                callback::check_issuer(&callback, discovered.issuer.as_str(), discovered.requires_issuer)?;
                let exchange = connect::Exchange {
                    code: callback.code,
                    verifier,
                    redirect_url,
                    nonce: Nonce::new(pending.nonce.ok_or(Error::InvalidIdToken {
                        reason: "the pending login has no nonce",
                    })?),
                    reauthentication: pending.reauthenticate.clone().map(|subject| connect::Reauthentication {
                        subject,
                        since: started_at,
                    }),
                };
                let verified = connect::finish(provider, &discovered, http, exchange).await?;
                (verified.identity, verified.auth_time, verified.groups)
            }
            Protocol::Github(github) => {
                if pending.reauthenticate.is_some() {
                    return Err(Error::ReauthenticationUnsupported);
                }
                // GitHub announces RFC 9207 but has not deployed it everywhere: checked when sent.
                callback::check_issuer(&callback, github.authorization_server(), false)?;
                let identity = github
                    .finish(provider, http, callback.code, verifier, redirect_url)
                    .await?;
                (identity, None, Vec::new())
            }
        };
        Ok(Login {
            identity,
            auth_time: auth_time.map(|auth_time| auth_time.timestamp()),
            reauthenticated: pending.reauthenticate.is_some(),
            data: pending.data,
            groups,
        })
    }

    fn provider(&self, name: &str) -> Result<&Provider, Error> {
        self.providers
            .iter()
            .find(|provider| provider.name == name)
            .ok_or(Error::UnknownProvider)
    }
}

impl Provider {
    fn new(entry: &ProviderSettings) -> Result<Self, Error> {
        let setting = |key: &str| format!("auth.oidc.providers[{}].{key}", entry.name);
        if !is_valid_name(&entry.name) {
            return Err(Error::settings(
                setting("name"),
                "must have 1 to 32 characters among a-z, 0-9 and -, starting with a letter or a digit",
            ));
        }
        let client_id = entry.client_id.trim();
        if client_id.is_empty() {
            return Err(Error::settings(setting("client_id"), "is missing"));
        }
        let (secret, secret_setting) = match (&entry.client_secret, &entry.client_secret_file) {
            (Some(secret), None) => (secret.expose().trim().to_owned(), "client_secret"),
            (None, Some(path)) => {
                let secret = std::fs::read_to_string(path)
                    .map_err(|_| Error::settings(setting("client_secret_file"), "cannot be read"))?;
                (secret.trim().to_owned(), "client_secret_file")
            }
            (Some(_), Some(_)) => {
                return Err(Error::settings(
                    setting("client_secret"),
                    "and client_secret_file cannot both be set",
                ));
            }
            (None, None) => {
                return Err(Error::settings(
                    setting("client_secret"),
                    "is missing, as is client_secret_file",
                ));
            }
        };
        if secret.is_empty() {
            return Err(Error::settings(setting(secret_setting), "is empty"));
        }
        let default_scopes: &[&str] = match entry.kind {
            ProviderKind::Oidc | ProviderKind::Microsoft => &["openid", "email"],
            ProviderKind::Github => &["user:email"],
        };
        let scopes = entry
            .scopes
            .clone()
            .unwrap_or_else(|| default_scopes.iter().map(|scope| (*scope).to_owned()).collect());
        if scopes
            .iter()
            .any(|scope| scope.is_empty() || scope.contains(char::is_whitespace))
        {
            return Err(Error::settings(
                setting("scopes"),
                "must not hold an empty scope or a space",
            ));
        }
        let groups_claim = match (entry.kind, entry.groups_claim.as_deref().map(str::trim)) {
            (_, None) => None,
            (ProviderKind::Github, Some(_)) => {
                return Err(Error::settings(setting("groups_claim"), "does not apply to GitHub"));
            }
            (_, Some("")) => return Err(Error::settings(setting("groups_claim"), "is empty")),
            (_, Some(claim)) => Some(claim.to_owned()),
        };
        let protocol = match entry.kind {
            ProviderKind::Oidc => {
                let issuer = entry
                    .issuer
                    .as_deref()
                    .ok_or_else(|| Error::settings(setting("issuer"), "is missing"))?;
                Protocol::OpenIdConnect(Discovery::new(issuer, &setting("issuer"))?)
            }
            ProviderKind::Github => Protocol::Github(Github::new(entry.issuer.as_deref(), &setting("issuer"))?),
            ProviderKind::Microsoft => {
                if entry.assume_email_verified {
                    return Err(Error::settings(
                        setting("assume_email_verified"),
                        MICROSOFT_EMAIL_VERIFICATION_PROBLEM,
                    ));
                }
                Protocol::OpenIdConnect(Discovery::microsoft(entry.issuer.as_deref(), &setting("issuer"))?)
            }
        };
        Ok(Self {
            label: entry.label.clone().unwrap_or_else(|| entry.name.clone()),
            name: entry.name.clone(),
            client_id: ClientId::new(client_id.to_owned()),
            client_secret: ClientSecret::new(secret),
            scopes: scopes
                .into_iter()
                // openidconnect always asks for `openid`.
                .filter(|scope| entry.kind == ProviderKind::Github || scope != "openid")
                .map(Scope::new)
                .collect(),
            assume_email_verified: entry.assume_email_verified,
            groups_claim,
            protocol,
        })
    }
}

impl PendingLogin {
    /// The provider the sign-in was started with.
    pub fn provider(&self) -> &str {
        &self.provider
    }

    /// The start time, if the pending login is still within its lifetime.
    fn check_age(&self, now: DateTime<Utc>) -> Result<DateTime<Utc>, Error> {
        let started_at = DateTime::from_timestamp(self.started_at, 0).ok_or(Error::LoginExpired)?;
        if now - started_at > LIFETIME || started_at - now > CLOCK_SKEW {
            return Err(Error::LoginExpired);
        }
        Ok(started_at)
    }
}

impl fmt::Debug for PendingLogin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingLogin")
            .field("provider", &self.provider)
            .field("started_at", &self.started_at)
            .field("reauthenticate", &self.reauthenticate.is_some())
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for Begin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Begin")
            .field("pending", &self.pending)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for Login {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Login")
            .field("identity", &self.identity)
            .field("auth_time", &self.auth_time)
            .field("reauthenticated", &self.reauthenticated)
            .finish_non_exhaustive()
    }
}

fn is_valid_name(name: &str) -> bool {
    let mut characters = name.chars();
    characters
        .next()
        .is_some_and(|first| first.is_ascii_lowercase() || first.is_ascii_digit())
        && name.len() <= MAX_NAME_LENGTH
        && characters.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

/// HTTPS, or HTTP to the local machine, without a fragment, and without a query, even an empty
/// one: it would mix with the parameters the provider appends to the callback.
fn checked_redirect_url(redirect_url: &str) -> Result<RedirectUrl, Error> {
    if redirect_url.contains('?') {
        return Err(Error::InvalidRedirectUrl);
    }
    Url::parse(redirect_url)
        .ok()
        .filter(|url| fetch::is_acceptable(url, true) && url.fragment().is_none())
        .map(RedirectUrl::from_url)
        .ok_or(Error::InvalidRedirectUrl)
}
