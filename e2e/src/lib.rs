//! Helpers for the end-to-end tests against the Keycloak that CI starts with the realm of
//! `keycloak/one-auth-realm.json`: the settings, the HTTP client the library uses, and a browser
//! that signs in on Keycloak's login page.

use std::time::Duration;

use one_auth::AuthSettings;
use one_auth::oidc::Oidc;
use reqwest::redirect::Policy;

/// The test realm.
pub const ISSUER: &str = "http://localhost:8080/realms/one-auth";

/// The callback registered in the realm. Nothing listens there: the browser stops at the
/// redirection and hands its query string to the test.
pub const CALLBACK: &str = "http://localhost:8787/callback";

/// The OIDC mode, configured through `AUTH_*` variables as an application would be.
pub fn oidc() -> Oidc {
    let variables = [
        ("AUTH_OIDC_PROVIDERS", "keycloak, keycloak-userinfo"),
        ("AUTH_OIDC_KEYCLOAK_ISSUER", ISSUER),
        ("AUTH_OIDC_KEYCLOAK_CLIENT_ID", "one-auth"),
        ("AUTH_OIDC_KEYCLOAK_CLIENT_SECRET", "e2e-only-not-a-secret"),
        ("AUTH_OIDC_KEYCLOAK_GROUPS_CLAIM", "groups"),
        ("AUTH_OIDC_KEYCLOAK_USERINFO_ISSUER", ISSUER),
        ("AUTH_OIDC_KEYCLOAK_USERINFO_CLIENT_ID", "one-auth-userinfo"),
        ("AUTH_OIDC_KEYCLOAK_USERINFO_CLIENT_SECRET", "e2e-only-not-a-secret"),
        ("AUTH_OIDC_KEYCLOAK_USERINFO_SCOPES", "openid"),
        ("AUTH_OIDC_KEYCLOAK_USERINFO_GROUPS_CLAIM", "memberOf"),
    ];
    let settings = AuthSettings::from_vars(|name| {
        variables
            .iter()
            .find(|(key, _)| *key == name)
            .map(|(_, value)| (*value).to_owned())
    })
    .expect("valid settings");
    Oidc::new(&settings.oidc).expect("valid OIDC settings")
}

/// The HTTP client supported by oauth2 5. It must not follow redirections, and must give up
/// after 10 seconds.
pub fn http() -> reqwest_oauth2::Client {
    reqwest_oauth2::Client::builder()
        .redirect(reqwest_oauth2::redirect::Policy::none())
        .timeout(Duration::from_secs(10))
        .build()
        .expect("HTTP client")
}

/// A browser with its own cookies, which stops at redirections so that the test can read the
/// callback.
pub struct Browser {
    client: reqwest::Client,
}

impl Default for Browser {
    fn default() -> Self {
        Self::new()
    }
}

impl Browser {
    /// A browser with no cookie yet.
    pub fn new() -> Self {
        let client = reqwest::Client::builder()
            .cookie_store(true)
            .redirect(Policy::none())
            .build()
            .expect("browser");
        Self { client }
    }

    /// Opens the authorization URL, signs in on Keycloak's form, and returns the query string of
    /// the callback.
    pub async fn sign_in(&self, authorization_url: &str, username: &str, password: &str) -> String {
        let page = self.client.get(authorization_url).send().await.expect("login page");
        assert_eq!(page.status(), 200, "Keycloak shows its login form");
        let html = page.text().await.expect("login page body");
        let response = self
            .client
            .post(form_action(&html))
            .form(&[("username", username), ("password", password), ("credentialId", "")])
            .send()
            .await
            .expect("login form submission");
        callback_query(&response)
    }

    /// Opens the authorization URL of a browser already signed in at Keycloak, which then
    /// redirects straight to the callback.
    pub async fn single_sign_on(&self, authorization_url: &str) -> String {
        let response = self.client.get(authorization_url).send().await.expect("authorization");
        callback_query(&response)
    }
}

fn form_action(html: &str) -> String {
    html.split("action=\"")
        .skip(1)
        .filter_map(|rest| rest.split('"').next())
        .find(|action| action.contains("/login-actions/authenticate"))
        .expect("Keycloak's login form")
        .replace("&amp;", "&")
}

fn callback_query(response: &reqwest::Response) -> String {
    assert_eq!(response.status(), 302, "Keycloak redirects to the callback");
    let location = response.headers()["location"].to_str().expect("location");
    assert!(location.starts_with(CALLBACK), "redirected to {location}");
    url::Url::parse(location)
        .expect("callback URL")
        .query()
        .unwrap_or_default()
        .to_owned()
}
