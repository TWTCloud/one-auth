//! The provider's discovery document and keys, cached for a day.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use chrono::{DateTime, TimeDelta, Utc};
use http::HeaderValue;
use http::header::ACCEPT;
use oauth2::AsyncHttpClient;
use openidconnect::IssuerUrl;
use openidconnect::core::CoreProviderMetadata;
use serde::Deserialize;
use url::Url;

use crate::error::{Error, Step};
use crate::fetch;
use crate::keys::KeyCache;
use crate::retry::Attempts;

/// How long a discovery document is trusted before it is read again.
const MAX_AGE: TimeDelta = TimeDelta::hours(24);

/// The issuer as configured, and what discovery said about it.
pub(super) struct Discovery {
    issuer: IssuerUrl,
    loopback: bool,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    discovered: Option<Arc<Discovered>>,
    attempts: Attempts,
}

#[derive(Clone)]
pub(super) struct Discovered {
    /// The issuer as the provider writes it, which may differ from the configured one by a
    /// trailing slash.
    pub(super) issuer: IssuerUrl,
    pub(super) metadata: CoreProviderMetadata,
    /// The provider announces that it names itself in the callback (RFC 9207).
    pub(super) requires_issuer: bool,
    pub(super) keys: Arc<KeyCache>,
    at: DateTime<Utc>,
}

impl Discovery {
    pub(super) fn new(issuer: &str, setting: &str) -> Result<Self, Error> {
        let issuer = issuer.trim();
        let url = Url::parse(issuer)
            .ok()
            .filter(|url| {
                fetch::is_acceptable(url, true)
                    && url.username().is_empty()
                    && url.password().is_none()
                    && url.query().is_none()
                    && url.fragment().is_none()
            })
            .ok_or_else(|| Error::settings(setting, "must be an HTTPS URL"))?;
        Ok(Self {
            loopback: fetch::is_loopback(&url),
            issuer: IssuerUrl::new(issuer.to_owned()).map_err(|_| Error::settings(setting, "must be an HTTPS URL"))?,
            state: Mutex::default(),
        })
    }

    /// The discovery document, read again once a day. While the provider fails, the last good
    /// document keeps serving, and a provider never reached is tried again after a minute.
    pub(super) async fn get<C>(&self, http: &C) -> Result<Arc<Discovered>, Error>
    where
        C: for<'c> AsyncHttpClient<'c>,
    {
        let now = Utc::now();
        let stale = {
            let mut state = self.lock();
            match state.discovered.clone() {
                Some(discovered) if now - discovered.at < MAX_AGE => return Ok(discovered),
                Some(discovered) => {
                    if !state.attempts.start_refresh(now) {
                        return Ok(discovered);
                    }
                    Some(discovered)
                }
                None => {
                    state.attempts.start_first(now, Step::Discovery)?;
                    None
                }
            }
        };
        match self.fetch(http, stale.as_deref()).await {
            Ok(discovered) => {
                let discovered = Arc::new(discovered);
                self.lock().discovered = Some(Arc::clone(&discovered));
                Ok(discovered)
            }
            Err(error) => {
                self.lock().attempts.failed(now);
                stale.ok_or(error)
            }
        }
    }

    async fn fetch<C>(&self, http: &C, previous: Option<&Discovered>) -> Result<Discovered, Error>
    where
        C: for<'c> AsyncHttpClient<'c>,
    {
        let unreadable = Error::Unreadable { step: Step::Discovery };
        let url = self
            .issuer
            .join(".well-known/openid-configuration")
            .map_err(|_| unreadable.clone())?;
        let accept = [(ACCEPT, HeaderValue::from_static("application/json"))];
        let body = fetch::get(http, Step::Discovery, url.as_str(), &accept).await?;
        let metadata: CoreProviderMetadata = serde_json::from_slice(&body).map_err(|_| unreadable.clone())?;
        let announced: IssuerParameter = serde_json::from_slice(&body).map_err(|_| unreadable.clone())?;
        let issuer = metadata.issuer().clone();
        if !same_issuer(issuer.as_str(), self.issuer.as_str()) {
            return Err(Error::IssuerMismatch);
        }
        let token_endpoint = metadata.token_endpoint().ok_or(unreadable)?;
        let insecure = [
            metadata.authorization_endpoint().url(),
            token_endpoint.url(),
            metadata.jwks_uri().url(),
        ]
        .into_iter()
        .chain(metadata.userinfo_endpoint().map(|endpoint| endpoint.url()))
        .any(|endpoint| !fetch::is_acceptable(endpoint, self.loopback));
        if insecure {
            return Err(Error::InsecureUrl { step: Step::Discovery });
        }
        let keys_url = metadata.jwks_uri().url().as_str().to_owned();
        let keys = match previous {
            Some(previous) if previous.keys.url() == keys_url => Arc::clone(&previous.keys),
            _ => Arc::new(KeyCache::new(keys_url)),
        };
        Ok(Discovered {
            issuer,
            metadata,
            requires_issuer: announced.authorization_response_iss_parameter_supported,
            keys,
            at: Utc::now(),
        })
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Pretends the document was read, and every attempt made, `by` earlier.
    #[cfg(test)]
    pub(super) fn backdate(&self, by: TimeDelta) {
        let mut state = self.lock();
        if let Some(discovered) = state.discovered.take() {
            let mut discovered = Arc::unwrap_or_clone(discovered);
            discovered.at -= by;
            state.discovered = Some(Arc::new(discovered));
        }
        state.attempts.backdate(by);
    }
}

/// The RFC 9207 metadata, which openidconnect does not read.
#[derive(Deserialize)]
struct IssuerParameter {
    #[serde(default)]
    authorization_response_iss_parameter_supported: bool,
}

/// Equal, or equal but for one trailing slash: Authentik's issuers end with `/`, and people copy
/// them without it.
fn same_issuer(discovered: &str, configured: &str) -> bool {
    discovered == configured
        || discovered.strip_suffix('/') == Some(configured)
        || configured.strip_suffix('/') == Some(discovered)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issuers_match_but_for_one_trailing_slash() {
        let issuer = "https://auth.example.test/application/o/app/";
        assert!(same_issuer(issuer, issuer));
        assert!(same_issuer(issuer, "https://auth.example.test/application/o/app"));
        assert!(same_issuer("https://sso.example.test", "https://sso.example.test/"));
        assert!(!same_issuer(issuer, "https://auth.example.test/application/o/other/"));
        assert!(!same_issuer("https://sso.example.test//", "https://sso.example.test"));
    }

    #[test]
    fn issuer_must_be_https_or_loopback() {
        assert!(Discovery::new("https://sso.example.test/realms/main", "issuer").is_ok());
        assert!(Discovery::new("http://localhost:8080/realms/main", "issuer").is_ok());
        for issuer in [
            "http://sso.example.test",
            "sso.example.test",
            "https://sso.example.test/?realm=main",
            "https://user:pass@sso.example.test",
        ] {
            assert!(Discovery::new(issuer, "issuer").is_err(), "{issuer}");
        }
    }
}
