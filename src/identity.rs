use std::fmt;

/// A verified identity, the outcome of every mode.
///
/// Link accounts to the pair (`issuer`, `subject`), never to the email alone.
#[derive(Clone, PartialEq, Eq)]
pub struct Identity {
    /// Who vouches for the subject: the OpenID Connect issuer, `https://github.com`, `proxy`, or the
    /// Cloudflare Access team domain.
    pub issuer: String,
    /// The person's stable identifier at the issuer.
    pub subject: String,
    /// The email address, trimmed and lowercased, when the issuer gives one.
    pub email: Option<String>,
    /// Whether the issuer vouches that the person controls `email`.
    pub email_verified: bool,
}

/// Hides the subject as well as the email: a proxy's user name, or some providers' subjects, are
/// email addresses.
impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Identity")
            .field("issuer", &self.issuer)
            .field("email_verified", &self.email_verified)
            .finish_non_exhaustive()
    }
}

/// Trims and lowercases an email address; an empty one is no address.
pub(crate) fn normalize_email(raw: &str) -> Option<String> {
    let email = raw.trim().to_lowercase();
    (!email.is_empty()).then_some(email)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn emails_are_trimmed_and_lowercased() {
        assert_eq!(
            normalize_email(" Jane.Doe@Example.TEST "),
            Some("jane.doe@example.test".into())
        );
        assert_eq!(normalize_email("  "), None);
    }

    #[test]
    fn debug_hides_the_subject_and_the_email() {
        let identity = Identity {
            issuer: "https://sso.example.test".into(),
            subject: "248289761001".into(),
            email: Some("jane@example.test".into()),
            email_verified: true,
        };
        let printed = format!("{identity:?}");
        assert!(printed.contains("https://sso.example.test"));
        assert!(!printed.contains("248289761001"));
        assert!(!printed.contains("jane@example.test"));
    }
}
