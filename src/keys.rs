//! Signing keys of a provider, and verification of the tokens they sign.

use std::sync::{Mutex, MutexGuard, PoisonError};

use chrono::{DateTime, TimeDelta, Utc};
use http::HeaderValue;
use http::header::ACCEPT;
use oauth2::AsyncHttpClient;
use openidconnect::core::{
    CoreGenderClaim, CoreIdTokenVerifier, CoreJsonWebKeySet, CoreJweContentEncryptionAlgorithm, CoreJwsSigningAlgorithm,
};
use openidconnect::{
    AdditionalClaims, ClaimsVerificationError, ClientId, IdToken, IdTokenClaims, IssuerUrl, NonceVerifier,
    SignatureVerificationError,
};

use crate::error::{Error, Step};
use crate::fetch;
use crate::retry::Attempts;

/// How long a key set is used before it is fetched again, so that retired keys stop being
/// accepted. Until a new set arrives, the old one stays in use.
const MAX_AGE: TimeDelta = TimeDelta::hours(24);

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

/// A key set fetched on first use, again when a token names an unknown key, and once a day.
pub(crate) struct KeyCache {
    url: String,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    fetched: Option<Fetched>,
    attempts: Attempts,
}

struct Fetched {
    keys: CoreJsonWebKeySet,
    at: DateTime<Utc>,
}

impl KeyCache {
    pub(crate) fn new(url: String) -> Self {
        Self {
            url,
            state: Mutex::default(),
        }
    }

    pub(crate) fn url(&self) -> &str {
        &self.url
    }

    /// The keys: fetched if there are none yet, and again when they are a day old, while the old
    /// ones keep serving if that fails.
    pub(crate) async fn current<C>(&self, http: &C) -> Result<CoreJsonWebKeySet, Error>
    where
        C: for<'c> AsyncHttpClient<'c>,
    {
        let now = Utc::now();
        let stale = {
            let mut state = self.lock();
            match state
                .fetched
                .as_ref()
                .map(|fetched| (fetched.keys.clone(), now - fetched.at < MAX_AGE))
            {
                Some((keys, true)) => return Ok(keys),
                Some((keys, false)) => {
                    if !state.attempts.start_refresh(now) {
                        return Ok(keys);
                    }
                    Some(keys)
                }
                None => {
                    state.attempts.start_first(now, Step::Keys)?;
                    None
                }
            }
        };
        match self.fetch(http, now).await {
            Ok(keys) => Ok(keys),
            Err(error) => stale.ok_or(error),
        }
    }

    /// Fetches the keys again, unless a fetch started less than a minute ago.
    pub(crate) async fn refresh<C>(&self, http: &C) -> Result<Option<CoreJsonWebKeySet>, Error>
    where
        C: for<'c> AsyncHttpClient<'c>,
    {
        let now = Utc::now();
        if !self.lock().attempts.start_refresh(now) {
            return Ok(None);
        }
        self.fetch(http, now).await.map(Some)
    }

    async fn fetch<C>(&self, http: &C, now: DateTime<Utc>) -> Result<CoreJsonWebKeySet, Error>
    where
        C: for<'c> AsyncHttpClient<'c>,
    {
        let accept = [(ACCEPT, HeaderValue::from_static("application/json"))];
        let result = match fetch::get(http, Step::Keys, &self.url, &accept).await {
            Ok(body) => {
                serde_json::from_slice::<CoreJsonWebKeySet>(&body).map_err(|_| Error::Unreadable { step: Step::Keys })
            }
            Err(error) => Err(error),
        };
        let mut state = self.lock();
        match &result {
            Ok(keys) => {
                state.fetched = Some(Fetched {
                    keys: keys.clone(),
                    at: now,
                })
            }
            Err(_) => state.attempts.failed(now),
        }
        result
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Pretends the keys were fetched, and every attempt made, `by` earlier.
    #[cfg(test)]
    pub(crate) fn backdate(&self, by: TimeDelta) {
        let mut state = self.lock();
        if let Some(fetched) = state.fetched.as_mut() {
            fetched.at -= by;
        }
        state.attempts.backdate(by);
    }
}

/// Verifies the signature, issuer, audience, expiry and nonce of a token shaped like an ID token,
/// fetching the keys again once when it names an unknown key. `invalid` builds the error for a
/// refused token from the reason.
pub(crate) async fn verified_claims<C, N, AC>(
    keys: &KeyCache,
    http: &C,
    token: &IdToken<AC, CoreGenderClaim, CoreJweContentEncryptionAlgorithm, CoreJwsSigningAlgorithm>,
    audience: &str,
    issuer: &IssuerUrl,
    nonce: N,
    invalid: fn(&'static str) -> Error,
) -> Result<IdTokenClaims<AC, CoreGenderClaim>, Error>
where
    C: for<'c> AsyncHttpClient<'c>,
    N: NonceVerifier + Copy,
    AC: AdditionalClaims + Clone,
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
    fn failed_first_fetch_is_retried_after_a_minute_only() {
        let http = MockHttp::new().reply(Method::GET, KEYS_URL, 503, "{}");
        let cache = KeyCache::new(KEYS_URL.into());
        assert!(matches!(
            block_on(cache.current(&http)),
            Err(Error::Status { status: 503, .. })
        ));
        assert!(matches!(
            block_on(cache.current(&http)),
            Err(Error::Unreachable { step: Step::Keys, .. })
        ));
        assert_eq!(http.count(KEYS_URL), 1);
        cache.backdate(TimeDelta::minutes(2));
        http.set(Method::GET, KEYS_URL, 200, &jwks_json(&[signing_key()]));
        assert!(block_on(cache.current(&http)).is_ok());
        assert_eq!(http.count(KEYS_URL), 2);
    }

    #[test]
    fn failed_refreshes_are_rate_limited_too() {
        let http = MockHttp::new().reply(Method::GET, KEYS_URL, 200, &jwks_json(&[signing_key()]));
        let cache = KeyCache::new(KEYS_URL.into());
        block_on(cache.current(&http)).unwrap();
        cache.backdate(TimeDelta::minutes(2));
        http.set(Method::GET, KEYS_URL, 500, "{}");
        assert!(block_on(cache.refresh(&http)).is_err());
        assert!(block_on(cache.refresh(&http)).unwrap().is_none());
        assert_eq!(http.count(KEYS_URL), 2);
    }

    #[test]
    fn keys_are_fetched_again_after_a_day_and_kept_while_that_fails() {
        let http = MockHttp::new().reply(Method::GET, KEYS_URL, 200, &jwks_json(&[signing_key()]));
        let cache = KeyCache::new(KEYS_URL.into());
        let first = block_on(cache.current(&http)).unwrap();
        cache.backdate(TimeDelta::hours(25));
        http.set(Method::GET, KEYS_URL, 500, "{}");
        let served = block_on(cache.current(&http)).unwrap();
        assert_eq!(served.keys().len(), first.keys().len(), "the old keys keep serving");
        block_on(cache.current(&http)).unwrap();
        assert_eq!(
            http.count(KEYS_URL),
            2,
            "and the provider is not asked again within a minute"
        );

        cache.backdate(TimeDelta::minutes(2));
        http.set(
            Method::GET,
            KEYS_URL,
            200,
            &jwks_json(&[signing_key(), other_signing_key()]),
        );
        assert_eq!(block_on(cache.current(&http)).unwrap().keys().len(), 2);
    }

    #[test]
    fn unreadable_key_set_is_an_error() {
        let http = MockHttp::new().reply(Method::GET, KEYS_URL, 200, "<html>");
        let result = block_on(KeyCache::new(KEYS_URL.into()).current(&http));
        assert_eq!(result.unwrap_err(), Error::Unreadable { step: Step::Keys });
    }
}
