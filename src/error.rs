use std::fmt;

/// Why a setting was refused or an authentication failed.
///
/// Messages created by the library can be logged as they are. Transport errors name the failed
/// step without quoting the HTTP client's error.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// A setting is missing or invalid. `setting` is the environment variable, or the path in the
    /// settings file, such as `auth.oidc.providers[keycloak].issuer`.
    Settings {
        /// The setting at fault.
        setting: String,
        /// What is wrong with it.
        problem: &'static str,
    },
    /// The HTTP client could not complete the exchange.
    Unreachable {
        /// The request that failed.
        step: Step,
        /// A diagnostic supplied by the library.
        message: String,
    },
    /// The server answered with a status other than success, redirections included.
    Status {
        /// The request that failed.
        step: Step,
        /// The HTTP status code.
        status: u16,
    },
    /// The response could not be read.
    Unreadable {
        /// The request whose response could not be read.
        step: Step,
    },
    /// A discovered endpoint is not HTTPS, nor loopback HTTP for a loopback issuer.
    InsecureUrl {
        /// The request that gave the URL.
        step: Step,
    },
    /// The discovery document, or the `iss` parameter of the callback, names another issuer.
    IssuerMismatch,
    /// No provider is configured under this name.
    UnknownProvider,
    /// The callback URL is neither HTTPS nor HTTP to the local machine.
    InvalidRedirectUrl,
    /// The callback is for another provider than the pending login.
    ProviderMismatch,
    /// The pending login is more than 10 minutes old.
    LoginExpired,
    /// The callback's `state` is not the pending login's: the sign-in was started in another
    /// browser, or the link was tampered with.
    StateMismatch,
    /// The callback repeats a parameter, or has no `code`.
    MalformedCallback,
    /// The provider sent an error back to the callback, such as `access_denied`.
    Denied {
        /// The OAuth2 error code.
        error: String,
    },
    /// The provider refused the authorization code, for instance because it was already used.
    TokenRefused {
        /// The OAuth2 error code, when the provider gave one.
        error: Option<String>,
    },
    /// The ID token is invalid.
    InvalidIdToken {
        /// What is wrong with it.
        reason: &'static str,
    },
    /// The userinfo endpoint answered about another subject than the ID token's.
    SubjectMismatch,
    /// The claim named by `groups_claim`, in the ID token or at userinfo, is not a list of
    /// strings, or the provider sends it from another endpoint, as Entra ID does above 200 groups.
    /// The provider's mapping, or the setting, needs changing. Never returned without
    /// `groups_claim`.
    InvalidGroups,
    /// The provider cannot reauthenticate with only the expected subject.
    ReauthenticationUnsupported,
    /// Reauthentication was asked, but the provider did not prove a recent authentication.
    ReauthenticationNotProven,
    /// Reauthentication was asked for one person, and the provider authenticated another.
    WrongAccount,
    /// A trusted proxy sent a duplicated or malformed identity header.
    MalformedHeader,
    /// The Cloudflare Access token is invalid.
    InvalidAccessToken {
        /// What is wrong with it.
        reason: &'static str,
    },
    /// The security key or passkey was asked for more than 5 minutes ago.
    CeremonyExpired,
    /// The security key or passkey was refused.
    InvalidCredential {
        /// What is wrong with the response or the stored credential.
        reason: &'static str,
    },
}

/// A request the library makes to a provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Step {
    /// Reading the provider's discovery document.
    Discovery,
    /// Fetching the keys that sign tokens.
    Keys,
    /// Exchanging the authorization code for tokens.
    Token,
    /// Reading the userinfo endpoint.
    UserInfo,
    /// Reading the GitHub user.
    GitHubUser,
    /// Reading the GitHub user's emails.
    GitHubEmails,
}

impl Error {
    pub(crate) fn settings(setting: impl Into<String>, problem: &'static str) -> Self {
        Self::Settings {
            setting: setting.into(),
            problem,
        }
    }

    pub(crate) fn transport(step: Step) -> Self {
        Self::Unreachable {
            step,
            message: "the HTTP exchange failed".into(),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Settings { setting, problem } => write!(f, "setting `{setting}` {problem}"),
            Self::Unreachable { step, message } => write!(f, "{step} failed: {message}"),
            Self::Status { step, status } => write!(f, "{step} failed with HTTP status {status}"),
            Self::Unreadable { step } => write!(f, "{step} returned an unreadable response"),
            Self::InsecureUrl { step } => write!(f, "{step} gave a URL that is not HTTPS"),
            Self::IssuerMismatch => f.write_str("the provider answered for another issuer"),
            Self::UnknownProvider => f.write_str("no provider is configured under this name"),
            Self::InvalidRedirectUrl => f.write_str("the callback URL must be HTTPS, or HTTP to the local machine"),
            Self::ProviderMismatch => f.write_str("the callback is for another provider than the pending login"),
            Self::LoginExpired => f.write_str("the sign-in was started more than 10 minutes ago"),
            Self::StateMismatch => {
                f.write_str("the callback does not match the pending login, started in another browser")
            }
            Self::MalformedCallback => f.write_str("the callback is malformed"),
            Self::Denied { error } => write!(f, "the provider refused the sign-in: {error}"),
            Self::TokenRefused { error: Some(error) } => {
                write!(f, "the provider refused the authorization code: {error}")
            }
            Self::TokenRefused { error: None } => f.write_str("the provider refused the authorization code"),
            Self::InvalidIdToken { reason } => write!(f, "the ID token is invalid: {reason}"),
            Self::SubjectMismatch => f.write_str("the userinfo endpoint answered about another subject"),
            Self::InvalidGroups => {
                f.write_str("the provider's groups claim is not a list of strings, or is sent from another endpoint")
            }
            Self::ReauthenticationUnsupported => f.write_str("this provider cannot reauthenticate"),
            Self::ReauthenticationNotProven => f.write_str("the provider did not prove a recent authentication"),
            Self::WrongAccount => {
                f.write_str("the provider authenticated another person than the one to reauthenticate")
            }
            Self::MalformedHeader => f.write_str("the proxy sent a duplicated or malformed identity header"),
            Self::InvalidAccessToken { reason } => write!(f, "the Cloudflare Access token is invalid: {reason}"),
            Self::CeremonyExpired => f.write_str("the security key or passkey was asked for more than 5 minutes ago"),
            Self::InvalidCredential { reason } => write!(f, "the security key or passkey was refused: {reason}"),
        }
    }
}

impl fmt::Display for Step {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Discovery => "reading the discovery document",
            Self::Keys => "fetching the signing keys",
            Self::Token => "exchanging the authorization code",
            Self::UserInfo => "reading userinfo",
            Self::GitHubUser => "reading the GitHub user",
            Self::GitHubEmails => "reading the GitHub emails",
        })
    }
}

impl std::error::Error for Error {}
