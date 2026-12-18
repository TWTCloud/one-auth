//! Signing keys of a provider, and verification of the tokens they sign.

use std::sync::{Mutex, MutexGuard, PoisonError};

use chrono::{DateTime, TimeDelta, Utc};
use http::HeaderValue;
use http::header::ACCEPT;
use oauth2::AsyncHttpClient;
use openidconnect::core::{
    CoreIdToken, CoreIdTokenClaims, CoreIdTokenVerifier, CoreJsonWebKeySet, CoreJwsSigningAlgorithm,
};
use openidconnect::{ClaimsVerificationError, ClientId, IssuerUrl, NonceVerifier, SignatureVerificationError};

use crate::error::{Error, Step};
use crate::fetch;

/// Least time between two fetches of a key set, so that tokens naming unknown keys cannot make
/// the application hammer the provider.
const MIN_REFETCH_INTERVAL: TimeDelta = TimeDelta::seconds(60);

/// Clock difference tolerated between the application and the provider.
pub(crate) const CLOCK_SKEW: TimeDelta = TimeDelta::seconds(60);

/// Signature algorithms accepted: asymmetric only, so neither a shared secret nor `none`.
const ALLOWED_ALGORITHMS: [CoreJwsSigningAlgorithm; 9] = [
    CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256,
    CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha384,
    CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha512,
    CoreJwsSigningAlgorithm::RsaSsaPssSha256,
    CoreJwsSigningAlgorithm::RsaSsaPssSha384,
    CoreJwsSigningAlgorithm::RsaSsaPssSha512,
    CoreJwsSigningAlgorithm::EcdsaP256Sha256,
    CoreJwsSigningAlgorithm::EcdsaP384Sha384,
    CoreJwsSigningAlgorithm::EdDsa,
];

/// A key set fetched on first use, and again when a token names an unknown key.
pub(crate) struct KeyCache {
    url: String,
    fetched: Mutex<Option<Fetched>>,
}

struct Fetched {
    keys: CoreJsonWebKeySet,
    at: DateTime<Utc>,
}

impl KeyCache {
    pub(crate) fn new(url: String) -> Self {
        Self {
            url,
            fetched: Mutex::new(None),
        }
    }

    pub(crate) fn url(&self) -> &str {
        &self.url
    }

    /// The cached keys, fetched if there are none yet.
    pub(crate) async fn current<C>(&self, http: &C) -> Result<CoreJsonWebKeySet, Error>
    where
        C: for<'c> AsyncHttpClient<'c>,
    {
        let cached = self.lock().as_ref().map(|fetched| fetched.keys.clone());
        match cached {
            Some(keys) => Ok(keys),
            None => self.fetch(http).await,
        }
    }

    /// Fetches the keys again, unless they were fetched less than a minute ago.
    pub(crate) async fn refresh<C>(&self, http: &C) -> Result<Option<CoreJsonWebKeySet>, Error>
    where
        C: for<'c> AsyncHttpClient<'c>,
    {
        let recent = self
            .lock()
            .as_ref()
            .is_some_and(|fetched| Utc::now() - fetched.at < MIN_REFETCH_INTERVAL);
        if recent {
            return Ok(None);
        }
        self.fetch(http).await.map(Some)
    }

    async fn fetch<C>(&self, http: &C) -> Result<CoreJsonWebKeySet, Error>
    where
        C: for<'c> AsyncHttpClient<'c>,
    {
        let accept = [(ACCEPT, HeaderValue::from_static("application/json"))];
        let body = fetch::get(http, Step::Keys, &self.url, &accept).await?;
        let keys: CoreJsonWebKeySet =
            serde_json::from_slice(&body).map_err(|_| Error::Unreadable { step: Step::Keys })?;
        *self.lock() = Some(Fetched {
            keys: keys.clone(),
            at: Utc::now(),
        });
        Ok(keys)
    }

    fn lock(&self) -> MutexGuard<'_, Option<Fetched>> {
        self.fetched.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Pretends the keys were fetched `by` earlier.
    #[cfg(test)]
    pub(crate) fn backdate(&self, by: TimeDelta) {
        if let Some(fetched) = self.lock().as_mut() {
            fetched.at -= by;
        }
    }
}

/// Verifies the signature, issuer, audience, expiry and nonce of a token shaped like an ID token,
/// fetching the keys again once when it names an unknown key. `invalid` builds the error for a
/// refused token from the reason.
pub(crate) async fn verified_claims<C, N>(
    keys: &KeyCache,
    http: &C,
    token: &CoreIdToken,
    audience: &str,
    issuer: &IssuerUrl,
    nonce: N,
    invalid: fn(&'static str) -> Error,
) -> Result<CoreIdTokenClaims, Error>
where
    C: for<'c> AsyncHttpClient<'c>,
    N: NonceVerifier + Copy,
{
    let verify = |key_set: CoreJsonWebKeySet| {
        let verifier =
            CoreIdTokenVerifier::new_public_client(ClientId::new(audience.to_owned()), issuer.clone(), key_set)
                .set_allowed_algs(ALLOWED_ALGORITHMS)
                .set_time_fn(|| Utc::now() - CLOCK_SKEW);
        token.claims(&verifier, nonce).cloned()
    };
    let unknown_key = |error: &ClaimsVerificationError| {
        matches!(
            error,
            ClaimsVerificationError::SignatureVerification(SignatureVerificationError::NoMatchingKey)
        )
    };
    let result = match verify(keys.current(http).await?) {
        Err(error) if unknown_key(&error) => match keys.refresh(http).await? {
            Some(key_set) => verify(key_set),
            None => Err(error),
        },
        result => result,
    };
    result.map_err(|error| invalid(reason(&error)))
}

fn reason(error: &ClaimsVerificationError) -> &'static str {
    use ClaimsVerificationError as Claims;
    use SignatureVerificationError as Signature;
    match error {
        Claims::Expired(_) => "expired",
        Claims::InvalidAudience(_) => "issued for another audience",
        Claims::InvalidIssuer(_) => "issued by another issuer",
        Claims::InvalidNonce(_) => "the nonce does not match",
        Claims::SignatureVerification(Signature::NoMatchingKey) => "signed with an unknown key",
        Claims::SignatureVerification(Signature::NoSignature) => "unsigned",
        Claims::SignatureVerification(Signature::DisallowedAlg(_) | Signature::UnsupportedAlg(_)) => {
            "signed with a refused algorithm"
        }
        Claims::SignatureVerification(_) => "bad signature",
        _ => "malformed",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{MockHttp, block_on, jwks_json, other_signing_key, signing_key};
    use ::http::Method;

    const KEYS_URL: &str = "https://sso.example.test/keys";

    #[test]
    fn keys_are_fetched_once_and_cached() {
        let http = MockHttp::new().reply(Method::GET, KEYS_URL, 200, &jwks_json(&[signing_key()]));
        let cache = KeyCache::new(KEYS_URL.into());
        block_on(cache.current(&http)).unwrap();
        block_on(cache.current(&http)).unwrap();
        assert_eq!(http.count(KEYS_URL), 1);
    }

    #[test]
    fn refetch_is_rate_limited() {
        let http = MockHttp::new()
            .reply(Method::GET, KEYS_URL, 200, &jwks_json(&[signing_key()]))
            .reply(Method::GET, KEYS_URL, 200, &jwks_json(&[other_signing_key()]));
        let cache = KeyCache::new(KEYS_URL.into());
        block_on(cache.current(&http)).unwrap();
        assert!(block_on(cache.refresh(&http)).unwrap().is_none());
        assert_eq!(http.count(KEYS_URL), 1);
    }

    #[test]
    fn unreadable_key_set_is_an_error() {
        let http = MockHttp::new().reply(Method::GET, KEYS_URL, 200, "<html>");
        let result = block_on(KeyCache::new(KEYS_URL.into()).current(&http));
        assert_eq!(result.unwrap_err(), Error::Unreadable { step: Step::Keys });
    }
}
