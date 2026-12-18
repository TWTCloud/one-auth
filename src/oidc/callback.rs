//! The query string the provider sends back to the callback URL.

use std::collections::HashMap;

use subtle::ConstantTimeEq;

use crate::Error;

/// Longest OAuth2 error code reported.
const MAX_ERROR_LENGTH: usize = 64;

pub(super) struct Callback {
    pub(super) code: String,
    pub(super) issuer: Option<String>,
}

/// Reads the callback query. `state` must match the pending login's, in constant time, before
/// anything else is believed, a provider error included.
pub(super) fn parse(query: &str, expected_state: &str) -> Result<Callback, Error> {
    let query = query.strip_prefix('?').unwrap_or(query);
    let mut parameters = HashMap::new();
    for (name, value) in url::form_urlencoded::parse(query.as_bytes()) {
        if parameters.insert(name.into_owned(), value.into_owned()).is_some() {
            return Err(Error::MalformedCallback);
        }
    }
    let state = parameters.get("state").ok_or(Error::StateMismatch)?;
    if !bool::from(state.as_bytes().ct_eq(expected_state.as_bytes())) {
        return Err(Error::StateMismatch);
    }
    if let Some(error) = parameters.get("error") {
        return Err(Error::Denied {
            error: error_code(error),
        });
    }
    let code = parameters
        .remove("code")
        .filter(|code| !code.is_empty())
        .ok_or(Error::MalformedCallback)?;
    Ok(Callback {
        code,
        issuer: parameters.remove("iss"),
    })
}

/// RFC 9207: when the provider names itself in the callback, it must be the expected issuer, and
/// a provider that announces it does so must do it.
pub(super) fn check_issuer(callback: &Callback, issuer: &str, required: bool) -> Result<(), Error> {
    match &callback.issuer {
        Some(named) if named != issuer => Err(Error::IssuerMismatch),
        None if required => Err(Error::IssuerMismatch),
        _ => Ok(()),
    }
}

/// An OAuth2 error code fit for a log line: printable characters only, and short.
pub(super) fn error_code(raw: &str) -> String {
    raw.chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        .take(MAX_ERROR_LENGTH)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_code_and_issuer() {
        let callback = parse("?state=abc&code=xyz&iss=https%3A%2F%2Fsso.example.test", "abc").unwrap();
        assert_eq!(callback.code, "xyz");
        assert_eq!(callback.issuer.as_deref(), Some("https://sso.example.test"));
        assert!(check_issuer(&callback, "https://sso.example.test", true).is_ok());
        assert_eq!(
            check_issuer(&callback, "https://other.example.test", false),
            Err(Error::IssuerMismatch)
        );
        let silent = parse("state=abc&code=xyz", "abc").unwrap();
        assert!(check_issuer(&silent, "https://sso.example.test", false).is_ok());
        assert_eq!(
            check_issuer(&silent, "https://sso.example.test", true),
            Err(Error::IssuerMismatch)
        );
    }

    #[test]
    fn refuses_bad_callbacks() {
        assert!(matches!(parse("state=abc&code=xyz", "abd"), Err(Error::StateMismatch)));
        assert!(matches!(parse("code=xyz", "abc"), Err(Error::StateMismatch)));
        assert!(matches!(parse("state=abc", "abc"), Err(Error::MalformedCallback)));
        assert!(matches!(parse("state=abc&code=", "abc"), Err(Error::MalformedCallback)));
        assert!(matches!(
            parse("state=abc&code=xyz&code=other", "abc"),
            Err(Error::MalformedCallback)
        ));
    }

    #[test]
    fn reports_the_provider_error_code_only() {
        let forged = parse("error=account_suspended_call_us&state=forged", "abc");
        assert_eq!(
            forged.err(),
            Some(Error::StateMismatch),
            "no message without the right state"
        );
        let result = parse("error=access_denied&error_description=Nope&state=abc", "abc");
        assert_eq!(
            result.err(),
            Some(Error::Denied {
                error: "access_denied".into()
            })
        );
        assert_eq!(error_code("bad\ncode<script>"), "badcodescript");
    }
}
