//! GitHub, which offers OAuth2 but not OpenID Connect: the identity comes from its user API.

use http::header::{ACCEPT, AUTHORIZATION, USER_AGENT};
use http::{HeaderName, HeaderValue};
use oauth2::basic::BasicClient;
use oauth2::{
    AsyncHttpClient, AuthType, AuthUrl, AuthorizationCode, CsrfToken, EndpointNotSet, EndpointSet, PkceCodeChallenge,
    PkceCodeVerifier, RedirectUrl, TokenResponse, TokenUrl,
};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use url::Url;

use super::Provider;
use super::connect::{check_tokens, token_error};
use crate::error::{Error, Step};
use crate::fetch;
use crate::identity::{Identity, normalize_email};

const GITHUB: &str = "https://github.com";

type Client = BasicClient<EndpointSet, EndpointNotSet, EndpointNotSet, EndpointNotSet, EndpointSet>;

pub(super) struct Github {
    issuer: String,
    /// What GitHub calls itself in the callback's `iss`: its authorization server, not the
    /// issuer of identities.
    authorization_server: String,
    authorize: AuthUrl,
    token: TokenUrl,
    api: String,
}

#[derive(Deserialize)]
struct User {
    id: u64,
}

#[derive(Deserialize)]
struct Email {
    email: String,
    primary: bool,
    verified: bool,
}

impl Github {
    /// `issuer` is `https://github.com` by default, or a GitHub Enterprise URL.
    pub(super) fn new(issuer: Option<&str>, setting: &str) -> Result<Self, Error> {
        let issuer = issuer.map_or(GITHUB, str::trim).trim_end_matches('/');
        let url = Url::parse(issuer)
            .ok()
            .filter(|url| {
                url.scheme() == "https"
                    && url.username().is_empty()
                    && url.password().is_none()
                    && url.query().is_none()
                    && url.fragment().is_none()
            })
            .ok_or_else(|| Error::settings(setting, "must be an HTTPS URL"))?;
        let host = url
            .host_str()
            .ok_or_else(|| Error::settings(setting, "must be an HTTPS URL"))?;
        let api = if issuer == GITHUB {
            "https://api.github.com".to_owned()
        } else if host.ends_with(".ghe.com") {
            // GitHub Enterprise Cloud with data residency.
            format!("https://api.{host}")
        } else {
            // GitHub Enterprise Server.
            format!("{issuer}/api/v3")
        };
        let invalid = |_| Error::settings(setting, "must be an HTTPS URL");
        Ok(Self {
            authorize: AuthUrl::new(format!("{issuer}/login/oauth/authorize")).map_err(invalid)?,
            token: TokenUrl::new(format!("{issuer}/login/oauth/access_token")).map_err(invalid)?,
            authorization_server: format!("{issuer}/login/oauth"),
            issuer: issuer.to_owned(),
            api,
        })
    }

    pub(super) fn authorization_server(&self) -> &str {
        &self.authorization_server
    }

    fn client(&self, provider: &Provider, redirect_url: RedirectUrl) -> Client {
        BasicClient::new(provider.client_id.clone())
            .set_client_secret(provider.client_secret.clone())
            .set_auth_uri(self.authorize.clone())
            .set_token_uri(self.token.clone())
            .set_redirect_uri(redirect_url)
            .set_auth_type(AuthType::RequestBody)
    }

    pub(super) fn authorize_url(
        &self,
        provider: &Provider,
        redirect_url: RedirectUrl,
        challenge: PkceCodeChallenge,
    ) -> (Url, CsrfToken) {
        self.client(provider, redirect_url)
            .authorize_url(CsrfToken::new_random)
            .add_scopes(provider.scopes.iter().cloned())
            .set_pkce_challenge(challenge)
            .url()
    }

    pub(super) async fn finish<C>(
        &self,
        provider: &Provider,
        http: &C,
        code: String,
        verifier: PkceCodeVerifier,
        redirect_url: RedirectUrl,
    ) -> Result<Identity, Error>
    where
        C: for<'c> AsyncHttpClient<'c>,
    {
        let tokens = self
            .client(provider, redirect_url)
            .exchange_code(AuthorizationCode::new(code))
            .set_pkce_verifier(verifier)
            .request_async(http)
            .await
            .map_err(token_error)?;
        check_tokens(&tokens)?;
        let mut authorization = HeaderValue::from_str(&format!("Bearer {}", tokens.access_token().secret()))
            .map_err(|_| Error::Unreadable { step: Step::Token })?;
        authorization.set_sensitive(true);
        let headers = [
            (ACCEPT, HeaderValue::from_static("application/vnd.github+json")),
            (AUTHORIZATION, authorization),
            (USER_AGENT, HeaderValue::from_static("one-auth")),
            (
                HeaderName::from_static("x-github-api-version"),
                HeaderValue::from_static("2022-11-28"),
            ),
        ];
        let user: User = read(http, Step::GitHubUser, &format!("{}/user", self.api), &headers).await?;
        let emails: Vec<Email> =
            match read(http, Step::GitHubEmails, &format!("{}/user/emails", self.api), &headers).await {
                Ok(emails) => emails,
                // Without the `user:email` scope or permission, there is no email to read.
                Err(Error::Status { status: 403 | 404, .. }) => Vec::new(),
                Err(error) => return Err(error),
            };
        let primary = emails.into_iter().find(|email| email.primary);
        let email = primary.as_ref().and_then(|primary| normalize_email(&primary.email));
        Ok(Identity {
            issuer: self.issuer.clone(),
            subject: user.id.to_string(),
            email_verified: email.is_some() && primary.is_some_and(|primary| primary.verified),
            email,
        })
    }
}

async fn read<C, T>(http: &C, step: Step, url: &str, headers: &[(HeaderName, HeaderValue)]) -> Result<T, Error>
where
    C: for<'c> AsyncHttpClient<'c>,
    T: DeserializeOwned,
{
    let body = fetch::get(http, step, url, headers).await?;
    serde_json::from_slice(&body).map_err(|_| Error::Unreadable { step })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn api_follows_the_issuer() {
        assert_eq!(Github::new(None, "issuer").unwrap().api, "https://api.github.com");
        assert_eq!(
            Github::new(Some("https://github.example.test/"), "issuer").unwrap().api,
            "https://github.example.test/api/v3"
        );
        assert_eq!(
            Github::new(Some("https://octo.ghe.com"), "issuer").unwrap().api,
            "https://api.octo.ghe.com"
        );
        assert!(Github::new(Some("http://github.example.test"), "issuer").is_err());
    }
}
