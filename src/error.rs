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
        }
    }
}

impl std::error::Error for Error {}
