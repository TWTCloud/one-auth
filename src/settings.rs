//! The settings every application shares: the `auth` block of a settings file, or the `AUTH_*`
//! environment variables. See `docs/standard.md` for the full table.

use std::fmt;
use std::net::IpAddr;
use std::path::PathBuf;

use ipnet::IpNet;
use serde::{Deserialize, Deserializer};
use subtle::ConstantTimeEq;

use crate::Error;

pub(crate) const MICROSOFT_EMAIL_VERIFICATION_PROBLEM: &str = "does not apply to Microsoft";

/// Every authentication setting of an application.
///
/// Deserialize it from the `auth` key of a settings file, or read it with
/// [`AuthSettings::from_env`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthSettings {
    /// Sign-in through OpenID Connect providers, and GitHub.
    #[serde(default)]
    pub oidc: OidcSettings,
    /// Identities asserted by a trusted proxy or by Cloudflare Access.
    #[serde(default)]
    pub proxy: ProxySettings,
    /// Local accounts, managed by the application.
    #[serde(default)]
    pub local: LocalSettings,
}

/// The `auth.oidc` block.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OidcSettings {
    /// The providers, in the order of the sign-in buttons. None: the mode is off.
    #[serde(default)]
    pub providers: Vec<ProviderSettings>,
}

/// One `auth.oidc.providers[]` entry.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(try_from = "ProviderSettingsInput")]
pub struct ProviderSettings {
    /// Name used in the callback path and in variable names: `[a-z0-9-]`, 32 characters at most.
    pub name: String,
    /// The protocol.
    pub kind: ProviderKind,
    /// Issuer URL. Required for generic OIDC; optional for GitHub and Microsoft.
    pub issuer: Option<String>,
    /// Client ID registered with the provider.
    pub client_id: String,
    /// The client secret itself, exclusive with `client_secret_file`.
    pub client_secret: Option<Secret>,
    /// A file holding the client secret, exclusive with `client_secret`.
    pub client_secret_file: Option<PathBuf>,
    /// Text of the sign-in button. The name by default.
    pub label: Option<String>,
    /// Scopes to ask for. `openid,email` by default, `user:email` for GitHub.
    pub scopes: Option<Vec<String>>,
    /// Treat the email as verified when the provider says nothing about it.
    pub assume_email_verified: bool,
    /// Top-level claim holding the person's groups, read from the ID token, then from userinfo.
    /// Unset: groups are not read. OpenID Connect only.
    pub groups_claim: Option<String>,
}

/// Keeps an explicit boolean distinct from an absent setting during deserialization.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProviderSettingsInput {
    name: String,
    #[serde(default)]
    kind: ProviderKind,
    issuer: Option<String>,
    client_id: String,
    client_secret: Option<Secret>,
    client_secret_file: Option<PathBuf>,
    label: Option<String>,
    scopes: Option<Vec<String>>,
    #[serde(default, deserialize_with = "present_boolean")]
    assume_email_verified: Option<bool>,
    groups_claim: Option<String>,
}

fn present_boolean<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<bool>, D::Error> {
    bool::deserialize(deserializer).map(Some)
}

impl TryFrom<ProviderSettingsInput> for ProviderSettings {
    type Error = Error;

    fn try_from(input: ProviderSettingsInput) -> Result<Self, Error> {
        if input.kind == ProviderKind::Microsoft && input.assume_email_verified.is_some() {
            return Err(Error::settings(
                format!("auth.oidc.providers[{}].assume_email_verified", input.name),
                MICROSOFT_EMAIL_VERIFICATION_PROBLEM,
            ));
        }
        Ok(Self {
            name: input.name,
            kind: input.kind,
            issuer: input.issuer,
            client_id: input.client_id,
            client_secret: input.client_secret,
            client_secret_file: input.client_secret_file,
            label: input.label,
            scopes: input.scopes,
            assume_email_verified: input.assume_email_verified.unwrap_or(false),
            groups_claim: input.groups_claim,
        })
    }
}

/// The protocol a provider speaks.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProviderKind {
    /// OpenID Connect, with discovery.
    #[default]
    Oidc,
    /// GitHub, which only offers OAuth2.
    Github,
    /// Microsoft Entra ID v2.0 across tenants and for personal accounts.
    Microsoft,
}

/// The `auth.proxy` block.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxySettings {
    /// Networks of the proxies allowed to assert an identity. A single address is a host network.
    #[serde(default, deserialize_with = "deserialize_networks")]
    pub trusted_networks: Vec<IpNet>,
    /// Header carrying the user name, required with `trusted_networks`.
    #[serde(default)]
    pub user_header: Option<String>,
    /// Header carrying the email address.
    #[serde(default)]
    pub email_header: Option<String>,
    /// Treat the email as verified, since the proxy sends no verification flag.
    #[serde(default)]
    pub assume_email_verified: bool,
    /// Verify the signed token of Cloudflare Access.
    #[serde(default)]
    pub cloudflare_access: Option<CloudflareAccessSettings>,
}

/// The `auth.proxy.cloudflare_access` block.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CloudflareAccessSettings {
    /// `https://<team>.cloudflareaccess.com`.
    pub team_domain: String,
    /// The application's AUD tag.
    pub audience: String,
}

/// The `auth.local` block.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalSettings {
    /// Keep password sign-in, at least for a break-glass account. `true` by default.
    #[serde(default = "enabled_by_default")]
    pub enabled: bool,
    /// Security keys and passkeys, on when set.
    #[serde(default)]
    pub webauthn: Option<WebAuthnSettings>,
}

/// The `auth.local.webauthn` block.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebAuthnSettings {
    /// The domain the credentials are bound to: changing it loses them all.
    pub rp_id: String,
    /// The name shown by the browser. The relying party ID by default.
    #[serde(default)]
    pub rp_name: Option<String>,
    /// The exact origins of the pages that may use the credentials.
    pub origins: Vec<String>,
}

impl Default for LocalSettings {
    fn default() -> Self {
        Self {
            enabled: enabled_by_default(),
            webauthn: None,
        }
    }
}

fn enabled_by_default() -> bool {
    true
}

/// A secret setting, kept out of `Debug` output.
#[derive(Clone, Deserialize)]
#[serde(transparent)]
pub struct Secret(String);

impl Secret {
    /// Wraps a secret value.
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// The secret value, for the one place that needs it.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(..)")
    }
}

impl PartialEq for Secret {
    fn eq(&self, other: &Self) -> bool {
        self.0.as_bytes().ct_eq(other.0.as_bytes()).into()
    }
}

impl Eq for Secret {}

impl AuthSettings {
    /// Reads the `AUTH_*` environment variables.
    pub fn from_env() -> Result<Self, Error> {
        Self::from_vars(|name| std::env::var(name).ok())
    }

    /// Reads the `AUTH_*` variables through `var`, for platforms whose variables are not in the
    /// process environment, such as Cloudflare Workers.
    pub fn from_vars(var: impl Fn(&str) -> Option<String>) -> Result<Self, Error> {
        let vars = Vars(&var);
        let mut providers = Vec::new();
        for name in vars.list("AUTH_OIDC_PROVIDERS")?.unwrap_or_default() {
            let prefix = format!("AUTH_OIDC_{}_", name.to_ascii_uppercase().replace('-', "_"));
            let key = |suffix: &str| format!("{prefix}{suffix}");
            let kind = match vars.get(&key("KIND")).as_deref() {
                None | Some("oidc") => ProviderKind::Oidc,
                Some("github") => ProviderKind::Github,
                Some("microsoft") => ProviderKind::Microsoft,
                Some(_) => return Err(Error::settings(key("KIND"), "must be oidc, github or microsoft")),
            };
            let email_setting = key("ASSUME_EMAIL_VERIFIED");
            let assume_email_verified = vars.boolean(&email_setting)?;
            if kind == ProviderKind::Microsoft && assume_email_verified.is_some() {
                return Err(Error::settings(email_setting, MICROSOFT_EMAIL_VERIFICATION_PROBLEM));
            }
            providers.push(ProviderSettings {
                kind,
                issuer: vars.get(&key("ISSUER")),
                client_id: vars.required(&key("CLIENT_ID"))?,
                client_secret: vars.get(&key("CLIENT_SECRET")).map(Secret),
                client_secret_file: vars.get(&key("CLIENT_SECRET_FILE")).map(PathBuf::from),
                label: vars.get(&key("LABEL")),
                scopes: vars.list(&key("SCOPES"))?,
                assume_email_verified: assume_email_verified.unwrap_or(false),
                groups_claim: vars.get(&key("GROUPS_CLAIM")),
                name,
            });
        }

        let trusted_networks = vars
            .list("AUTH_PROXY_TRUSTED_NETWORKS")?
            .unwrap_or_default()
            .iter()
            .map(|item| {
                parse_network(item)
                    .ok_or_else(|| Error::settings("AUTH_PROXY_TRUSTED_NETWORKS", "has an invalid network"))
            })
            .collect::<Result<_, _>>()?;
        const TEAM_DOMAIN: &str = "AUTH_PROXY_CLOUDFLARE_ACCESS_TEAM_DOMAIN";
        const AUDIENCE: &str = "AUTH_PROXY_CLOUDFLARE_ACCESS_AUDIENCE";
        let cloudflare_access = match (vars.get(TEAM_DOMAIN), vars.get(AUDIENCE)) {
            (None, None) => None,
            (Some(team_domain), Some(audience)) => Some(CloudflareAccessSettings { team_domain, audience }),
            (None, Some(_)) => return Err(Error::settings(TEAM_DOMAIN, "is missing")),
            (Some(_), None) => return Err(Error::settings(AUDIENCE, "is missing")),
        };

        const RP_ID: &str = "AUTH_LOCAL_WEBAUTHN_RP_ID";
        const ORIGINS: &str = "AUTH_LOCAL_WEBAUTHN_ORIGINS";
        let webauthn = match (
            vars.get(RP_ID),
            vars.get("AUTH_LOCAL_WEBAUTHN_RP_NAME"),
            vars.list(ORIGINS)?,
        ) {
            (None, None, None) => None,
            (None, _, _) => return Err(Error::settings(RP_ID, "is missing")),
            (Some(_), _, None) => return Err(Error::settings(ORIGINS, "is missing")),
            (Some(rp_id), rp_name, Some(origins)) => Some(WebAuthnSettings {
                rp_id,
                rp_name,
                origins,
            }),
        };

        Ok(Self {
            oidc: OidcSettings { providers },
            proxy: ProxySettings {
                trusted_networks,
                user_header: vars.get("AUTH_PROXY_USER_HEADER"),
                email_header: vars.get("AUTH_PROXY_EMAIL_HEADER"),
                assume_email_verified: vars.boolean("AUTH_PROXY_ASSUME_EMAIL_VERIFIED")?.unwrap_or(false),
                cloudflare_access,
            },
            local: LocalSettings {
                enabled: vars.boolean("AUTH_LOCAL_ENABLED")?.unwrap_or_else(enabled_by_default),
                webauthn,
            },
        })
    }
}

/// Variables as the standard reads them: trimmed, and unset when empty.
struct Vars<'a>(&'a dyn Fn(&str) -> Option<String>);

impl Vars<'_> {
    fn get(&self, name: &str) -> Option<String> {
        (self.0)(name)
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
    }

    fn required(&self, name: &str) -> Result<String, Error> {
        self.get(name).ok_or_else(|| Error::settings(name, "is missing"))
    }

    fn boolean(&self, name: &str) -> Result<Option<bool>, Error> {
        match self.get(name).as_deref() {
            None => Ok(None),
            Some("true") => Ok(Some(true)),
            Some("false") => Ok(Some(false)),
            Some(_) => Err(Error::settings(name, "must be true or false")),
        }
    }

    fn list(&self, name: &str) -> Result<Option<Vec<String>>, Error> {
        let Some(value) = self.get(name) else {
            return Ok(None);
        };
        value
            .split(',')
            .map(|item| {
                let item = item.trim();
                if item.is_empty() {
                    Err(Error::settings(name, "has an empty item"))
                } else {
                    Ok(item.to_owned())
                }
            })
            .collect::<Result<_, _>>()
            .map(Some)
    }
}

/// Parses a network, or a single address as a host network.
pub(crate) fn parse_network(text: &str) -> Option<IpNet> {
    let text = text.trim();
    text.parse::<IpNet>()
        .ok()
        .or_else(|| text.parse::<IpAddr>().ok().map(IpNet::from))
}

fn deserialize_networks<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<IpNet>, D::Error> {
    Vec::<String>::deserialize(deserializer)?
        .iter()
        .map(|item| parse_network(item).ok_or_else(|| serde::de::Error::custom(format!("invalid network `{item}`"))))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    const FILE_BLOCK: &str = r#"{
        "oidc": {
            "providers": [
                {
                    "name": "keycloak",
                    "issuer": "https://sso.example.test/realms/main",
                    "client_id": "app",
                    "client_secret_file": "/run/secrets/keycloak",
                    "label": "Keycloak",
                    "scopes": ["openid", "email", "profile"],
                    "assume_email_verified": true,
                    "groups_claim": "roles"
                },
                {
                    "name": "my-git",
                    "kind": "github",
                    "client_id": "gh-app",
                    "client_secret": "s3cret-value"
                }
            ]
        },
        "proxy": {
            "trusted_networks": ["192.0.2.0/24", "2001:db8::7"],
            "user_header": "Remote-User",
            "email_header": "Remote-Email",
            "assume_email_verified": true,
            "cloudflare_access": {
                "team_domain": "https://example.cloudflareaccess.com",
                "audience": "aud-tag"
            }
        },
        "local": {
            "enabled": false,
            "webauthn": {
                "rp_id": "example.test",
                "rp_name": "Example",
                "origins": ["https://app.example.test", "https://admin.example.test"]
            }
        }
    }"#;

    const VARIABLES: &[(&str, &str)] = &[
        ("AUTH_OIDC_PROVIDERS", "keycloak, my-git"),
        ("AUTH_OIDC_KEYCLOAK_ISSUER", "https://sso.example.test/realms/main"),
        ("AUTH_OIDC_KEYCLOAK_CLIENT_ID", "app"),
        ("AUTH_OIDC_KEYCLOAK_CLIENT_SECRET_FILE", "/run/secrets/keycloak"),
        ("AUTH_OIDC_KEYCLOAK_LABEL", "Keycloak"),
        ("AUTH_OIDC_KEYCLOAK_SCOPES", "openid,email,profile"),
        ("AUTH_OIDC_KEYCLOAK_ASSUME_EMAIL_VERIFIED", "true"),
        ("AUTH_OIDC_KEYCLOAK_GROUPS_CLAIM", "roles"),
        ("AUTH_OIDC_MY_GIT_KIND", "github"),
        ("AUTH_OIDC_MY_GIT_CLIENT_ID", "gh-app"),
        ("AUTH_OIDC_MY_GIT_CLIENT_SECRET", "s3cret-value"),
        ("AUTH_PROXY_TRUSTED_NETWORKS", "192.0.2.0/24,2001:db8::7"),
        ("AUTH_PROXY_USER_HEADER", "Remote-User"),
        ("AUTH_PROXY_EMAIL_HEADER", "Remote-Email"),
        ("AUTH_PROXY_ASSUME_EMAIL_VERIFIED", "true"),
        (
            "AUTH_PROXY_CLOUDFLARE_ACCESS_TEAM_DOMAIN",
            "https://example.cloudflareaccess.com",
        ),
        ("AUTH_PROXY_CLOUDFLARE_ACCESS_AUDIENCE", "aud-tag"),
        ("AUTH_LOCAL_ENABLED", "false"),
        ("AUTH_LOCAL_WEBAUTHN_RP_ID", "example.test"),
        ("AUTH_LOCAL_WEBAUTHN_RP_NAME", "Example"),
        (
            "AUTH_LOCAL_WEBAUTHN_ORIGINS",
            "https://app.example.test, https://admin.example.test",
        ),
    ];

    fn vars(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> + use<> {
        let map: HashMap<String, String> = pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        move |name| map.get(name).cloned()
    }

    fn settings_error(result: Result<AuthSettings, Error>) -> (String, &'static str) {
        match result {
            Err(Error::Settings { setting, problem }) => (setting, problem),
            other => panic!("expected a settings error, got {other:?}"),
        }
    }

    #[test]
    fn reads_a_full_file_block() {
        let settings: AuthSettings = serde_json::from_str(FILE_BLOCK).unwrap();
        let keycloak = &settings.oidc.providers[0];
        assert_eq!(keycloak.name, "keycloak");
        assert_eq!(keycloak.kind, ProviderKind::Oidc);
        assert_eq!(keycloak.issuer.as_deref(), Some("https://sso.example.test/realms/main"));
        assert_eq!(
            keycloak.client_secret_file,
            Some(PathBuf::from("/run/secrets/keycloak"))
        );
        assert_eq!(
            keycloak.scopes.as_deref(),
            Some(&["openid".into(), "email".into(), "profile".into()][..])
        );
        assert!(keycloak.assume_email_verified);
        assert_eq!(keycloak.groups_claim.as_deref(), Some("roles"));
        let github = &settings.oidc.providers[1];
        assert_eq!(github.kind, ProviderKind::Github);
        assert_eq!(github.groups_claim, None);
        assert_eq!(github.client_secret.as_ref().map(Secret::expose), Some("s3cret-value"));
        assert_eq!(
            settings.proxy.trusted_networks,
            vec![
                "192.0.2.0/24".parse::<IpNet>().unwrap(),
                "2001:db8::7/128".parse().unwrap()
            ]
        );
        assert_eq!(settings.proxy.user_header.as_deref(), Some("Remote-User"));
        assert_eq!(
            settings.proxy.cloudflare_access,
            Some(CloudflareAccessSettings {
                team_domain: "https://example.cloudflareaccess.com".into(),
                audience: "aud-tag".into(),
            })
        );
        assert!(!settings.local.enabled);
    }

    #[test]
    fn refuses_unknown_keys() {
        assert!(serde_json::from_str::<AuthSettings>(r#"{"oidc": {"provider": []}}"#).is_err());
        assert!(serde_json::from_str::<AuthSettings>(r#"{"proxy": {"user": "Remote-User"}}"#).is_err());
    }

    #[test]
    fn reads_every_variable() {
        let from_variables = AuthSettings::from_vars(vars(VARIABLES)).unwrap();
        let from_file: AuthSettings = serde_json::from_str(FILE_BLOCK).unwrap();
        assert_eq!(from_variables, from_file);
    }

    #[test]
    fn provider_names_map_to_variable_names() {
        let settings = AuthSettings::from_vars(vars(&[
            ("AUTH_OIDC_PROVIDERS", "my-idp"),
            ("AUTH_OIDC_MY_IDP_ISSUER", "https://idp.example.test"),
            ("AUTH_OIDC_MY_IDP_CLIENT_ID", "app"),
        ]))
        .unwrap();
        assert_eq!(settings.oidc.providers[0].name, "my-idp");
        assert_eq!(
            settings.oidc.providers[0].issuer.as_deref(),
            Some("https://idp.example.test")
        );
    }

    #[test]
    fn empty_variables_are_unset() {
        let settings = AuthSettings::from_vars(vars(&[
            ("AUTH_OIDC_PROVIDERS", ""),
            ("AUTH_PROXY_TRUSTED_NETWORKS", " "),
            ("AUTH_PROXY_EMAIL_HEADER", ""),
            ("AUTH_LOCAL_ENABLED", ""),
        ]))
        .unwrap();
        assert_eq!(settings, AuthSettings::default());
    }

    #[test]
    fn refuses_a_bad_boolean() {
        let (setting, problem) = settings_error(AuthSettings::from_vars(vars(&[("AUTH_LOCAL_ENABLED", "yes")])));
        assert_eq!(setting, "AUTH_LOCAL_ENABLED");
        assert_eq!(problem, "must be true or false");
    }

    #[test]
    fn refuses_an_empty_list_item() {
        let (setting, _) = settings_error(AuthSettings::from_vars(vars(&[("AUTH_OIDC_PROVIDERS", "a,,b")])));
        assert_eq!(setting, "AUTH_OIDC_PROVIDERS");
    }

    #[test]
    fn refuses_an_unknown_kind() {
        let (setting, _) = settings_error(AuthSettings::from_vars(vars(&[
            ("AUTH_OIDC_PROVIDERS", "corp"),
            ("AUTH_OIDC_CORP_KIND", "saml"),
            ("AUTH_OIDC_CORP_CLIENT_ID", "app"),
        ])));
        assert_eq!(setting, "AUTH_OIDC_CORP_KIND");
    }

    #[test]
    fn refuses_explicit_microsoft_email_verification_in_settings_file() {
        for value in [true, false] {
            let result = serde_json::from_value::<AuthSettings>(serde_json::json!({
                "oidc": {"providers": [{
                    "name": "microsoft",
                    "kind": "microsoft",
                    "client_id": "app",
                    "client_secret": "fixture-secret",
                    "assume_email_verified": value,
                }]}
            }));
            let error = result.unwrap_err().to_string();
            assert!(
                error.contains("auth.oidc.providers[microsoft].assume_email_verified"),
                "{error}"
            );
            assert!(error.contains(MICROSOFT_EMAIL_VERIFICATION_PROBLEM), "{error}");
        }
    }

    #[test]
    fn reports_a_missing_client_id() {
        let (setting, problem) = settings_error(AuthSettings::from_vars(vars(&[("AUTH_OIDC_PROVIDERS", "corp")])));
        assert_eq!(setting, "AUTH_OIDC_CORP_CLIENT_ID");
        assert_eq!(problem, "is missing");
    }

    #[test]
    fn refuses_an_invalid_network() {
        let (setting, _) = settings_error(AuthSettings::from_vars(vars(&[(
            "AUTH_PROXY_TRUSTED_NETWORKS",
            "192.0.2.7/33",
        )])));
        assert_eq!(setting, "AUTH_PROXY_TRUSTED_NETWORKS");
        assert!(serde_json::from_str::<AuthSettings>(r#"{"proxy": {"trusted_networks": ["proxy.local"]}}"#).is_err());
    }

    #[test]
    fn webauthn_needs_rp_id_and_origins() {
        let (setting, problem) = settings_error(AuthSettings::from_vars(vars(&[(
            "AUTH_LOCAL_WEBAUTHN_ORIGINS",
            "https://app.example.test",
        )])));
        assert_eq!(setting, "AUTH_LOCAL_WEBAUTHN_RP_ID");
        assert_eq!(problem, "is missing");
        let (setting, _) = settings_error(AuthSettings::from_vars(vars(&[(
            "AUTH_LOCAL_WEBAUTHN_RP_ID",
            "example.test",
        )])));
        assert_eq!(setting, "AUTH_LOCAL_WEBAUTHN_ORIGINS");
        let settings = AuthSettings::from_vars(vars(&[
            ("AUTH_LOCAL_WEBAUTHN_RP_ID", "example.test"),
            ("AUTH_LOCAL_WEBAUTHN_ORIGINS", "https://example.test"),
        ]))
        .unwrap();
        assert_eq!(settings.local.webauthn.and_then(|webauthn| webauthn.rp_name), None);
    }

    #[test]
    fn cloudflare_access_needs_both_values() {
        let (setting, _) = settings_error(AuthSettings::from_vars(vars(&[(
            "AUTH_PROXY_CLOUDFLARE_ACCESS_TEAM_DOMAIN",
            "https://example.cloudflareaccess.com",
        )])));
        assert_eq!(setting, "AUTH_PROXY_CLOUDFLARE_ACCESS_AUDIENCE");
    }

    #[test]
    fn bare_ip_is_a_host_network() {
        assert_eq!(parse_network(" 192.0.2.7 "), Some("192.0.2.7/32".parse().unwrap()));
        assert_eq!(parse_network("2001:db8::1"), Some("2001:db8::1/128".parse().unwrap()));
        assert_eq!(parse_network("192.0.2.0/24"), Some("192.0.2.0/24".parse().unwrap()));
        assert_eq!(parse_network("192.0.2.0/"), None);
    }

    #[test]
    fn local_is_enabled_by_default() {
        assert!(AuthSettings::default().local.enabled);
        assert!(serde_json::from_str::<AuthSettings>("{}").unwrap().local.enabled);
        assert!(
            serde_json::from_str::<AuthSettings>(r#"{"local": {}}"#)
                .unwrap()
                .local
                .enabled
        );
        assert!(AuthSettings::from_vars(vars(&[])).unwrap().local.enabled);
    }

    #[test]
    fn secret_is_redacted_in_debug() {
        let settings = AuthSettings::from_vars(vars(VARIABLES)).unwrap();
        assert!(!format!("{settings:?}").contains("s3cret-value"));
    }
}
