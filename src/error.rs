use std::fmt;

/// Why a setting was refused or an authentication failed.
///
/// Messages never contain a secret, a token, an authorization code or an email address, so they
/// can be logged as they are.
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
    /// The HTTP client got no response.
    Unreachable {
        /// The request that failed.
        step: Step,
        /// The HTTP client's error.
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
    /// A trusted proxy sent a duplicated or malformed identity header.
    MalformedHeader,
    /// The Cloudflare Access token is invalid.
    InvalidAccessToken {
        /// What is wrong with it.
        reason: &'static str,
    },
}

/// A request the library makes to a provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Step {
    /// Fetching the keys that sign tokens.
    Keys,
}

impl Error {
    pub(crate) fn settings(setting: impl Into<String>, problem: &'static str) -> Self {
        Self::Settings {
            setting: setting.into(),
            problem,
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
            Self::MalformedHeader => f.write_str("the proxy sent a duplicated or malformed identity header"),
            Self::InvalidAccessToken { reason } => write!(f, "the Cloudflare Access token is invalid: {reason}"),
        }
    }
}

impl fmt::Display for Step {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Keys => "fetching the signing keys",
        })
    }
}

impl std::error::Error for Error {}
