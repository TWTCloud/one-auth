//! Signing keys of a provider, and verification of the tokens they sign.

use std::borrow::Cow;
use std::ops::RangeInclusive;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use base64::Engine;
use base64::prelude::BASE64_URL_SAFE_NO_PAD;
use chrono::{DateTime, TimeDelta, Utc};
use http::HeaderValue;
use http::header::ACCEPT;
use oauth2::AsyncHttpClient;
use openidconnect::core::{
    CoreGenderClaim, CoreIdTokenVerifier, CoreJsonWebKey, CoreJsonWebKeySet, CoreJweContentEncryptionAlgorithm,
    CoreJwsSigningAlgorithm,
};
use openidconnect::{
    AdditionalClaims, ClaimsVerificationError, ClientId, IdToken, IdTokenClaims, IssuerUrl, JsonWebKey,
    JsonWebTokenType, NonceVerifier, SignatureVerificationError,
};
use serde::Deserialize;
use serde_json::{Map, Value};

use crate::error::{Error, Step};
use crate::fetch;
use crate::oidc::microsoft::{self, Authority};
use crate::retry::Attempts;

/// How long a key set is used as it is. Then it is fetched again, so that a rotation is followed
/// within minutes.
const FRESH_FOR: TimeDelta = TimeDelta::minutes(5);

/// How long a key set keeps serving while the provider fails. Older keys are dropped, so that
/// retired keys stop being accepted.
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

/// Sizes of the RSA keys that may verify a token, in bits.
const RSA_KEY_BITS: RangeInclusive<usize> = 2048..=4096;

/// A key set fetched on first use, again when it is five minutes old, and when a token names an
/// unknown key.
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
    keys: KeySet,
    at: DateTime<Utc>,
}

/// The keys as the provider publishes them. Each token picks its candidates among them.
#[derive(Clone, Debug)]
pub(crate) struct KeySet(Arc<[Value]>);

#[derive(Deserialize)]
struct Published {
    keys: Vec<Value>,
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

    /// The keys, fetched again once they are five minutes old. While that fails, they keep
    /// serving until they are a day old; then they are dropped, and fetched as at first use.
    pub(crate) async fn current<C>(&self, http: &C) -> Result<KeySet, Error>
    where
        C: for<'c> AsyncHttpClient<'c>,
    {
        let now = Utc::now();
        let stale = {
            let mut state = self.lock();
            let usable = state
                .fetched
                .as_ref()
                .filter(|fetched| now - fetched.at < MAX_AGE)
                .map(|fetched| (fetched.keys.clone(), now - fetched.at < FRESH_FOR));
            match usable {
                Some((keys, true)) => return Ok(keys),
                Some((keys, false)) => {
                    if !state.attempts.start_refresh(now) {
                        return Ok(keys);
                    }
                    Some(keys)
                }
                None => {
                    state.fetched = None;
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
    pub(crate) async fn refresh<C>(&self, http: &C) -> Result<Option<KeySet>, Error>
    where
        C: for<'c> AsyncHttpClient<'c>,
    {
        let now = Utc::now();
        if !self.lock().attempts.start_refresh(now) {
            return Ok(None);
        }
        self.fetch(http, now).await.map(Some)
    }

    async fn fetch<C>(&self, http: &C, now: DateTime<Utc>) -> Result<KeySet, Error>
    where
        C: for<'c> AsyncHttpClient<'c>,
    {
        let accept = [(ACCEPT, HeaderValue::from_static("application/json"))];
        let result = match fetch::get(http, Step::Keys, &self.url, &accept).await {
            Ok(body) => serde_json::from_slice::<Published>(&body)
                .map(|published| KeySet(published.keys.into()))
                .map_err(|_| Error::Unreadable { step: Step::Keys }),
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

impl KeySet {
    /// The keys that may verify a token signed with `alg`, by the rules openid-client applies: the
    /// key type and curve of the algorithm, the token's key ID when it names one, no other
    /// algorithm, no other use than signing, verification among the operations when they are
    /// listed, and an RSA modulus of 2048 to 4096 bits.
    fn candidates(
        &self,
        alg: Option<&CoreJwsSigningAlgorithm>,
        kid: Option<&str>,
        microsoft_issuer: Option<&IssuerUrl>,
    ) -> CoreJsonWebKeySet {
        let Some((alg, (key_type, curve))) = alg.and_then(|alg| Some((alg, key_type(alg)?))) else {
            return CoreJsonWebKeySet::default();
        };
        let alg_name = serde_json::to_value(alg).ok();
        let keys = self
            .0
            .iter()
            .filter(|key| {
                let text = |name: &str| key.get(name).and_then(Value::as_str);
                text("kty") == Some(key_type)
                    && kid.is_none_or(|kid| text("kid") == Some(kid))
                    && microsoft_issuer.is_none_or(|issuer| microsoft::permits_key(key, issuer))
                    && key.get("alg").is_none_or(|key_alg| Some(key_alg) == alg_name.as_ref())
                    && key.get("use").is_none_or(|key_use| key_use.as_str() == Some("sig"))
                    && match key.get("key_ops") {
                        None | Some(Value::Null) => true,
                        Some(Value::Array(operations)) => operations.iter().any(|op| op.as_str() == Some("verify")),
                        Some(_) => false,
                    }
                    && match curve {
                        Some(curve) => text("crv") == Some(curve),
                        None => rsa_bits(key).is_some_and(|bits| RSA_KEY_BITS.contains(&bits)),
                    }
            })
            .filter_map(|key| CoreJsonWebKey::deserialize(key).ok())
            .collect();
        CoreJsonWebKeySet::new(keys)
    }
}

/// The key type an allowed algorithm signs with, and the curve for elliptic curves.
fn key_type(alg: &CoreJwsSigningAlgorithm) -> Option<(&'static str, Option<&'static str>)> {
    use CoreJwsSigningAlgorithm as Alg;
    match alg {
        Alg::RsaSsaPkcs1V15Sha256
        | Alg::RsaSsaPkcs1V15Sha384
        | Alg::RsaSsaPkcs1V15Sha512
        | Alg::RsaSsaPssSha256
        | Alg::RsaSsaPssSha384
        | Alg::RsaSsaPssSha512 => Some(("RSA", None)),
        Alg::EcdsaP256Sha256 => Some(("EC", Some("P-256"))),
        Alg::EcdsaP384Sha384 => Some(("EC", Some("P-384"))),
        Alg::EdDsa => Some(("OKP", Some("Ed25519"))),
        _ => None,
    }
}

/// The size of an RSA key's modulus, in bits.
fn rsa_bits(key: &Value) -> Option<usize> {
    let modulus = BASE64_URL_SAFE_NO_PAD.decode(key.get("n")?.as_str()?).ok()?;
    let first = modulus.iter().position(|byte| *byte != 0)?;
    Some((modulus.len() - first) * 8 - modulus[first].leading_zeros() as usize)
}

/// A compact JWS, decoded but not verified.
struct Jws<'t> {
    header: Map<String, Value>,
    claims: Map<String, Value>,
    payload: Vec<u8>,
    signing_input: &'t str,
    signature: Vec<u8>,
}

impl<'t> Jws<'t> {
    fn decode(token: &'t str) -> Option<Self> {
        let (signing_input, signature) = token.rsplit_once('.')?;
        let (header, payload) = signing_input.split_once('.')?;
        let decode = |part: &str| BASE64_URL_SAFE_NO_PAD.decode(part).ok();
        let payload = decode(payload)?;
        Some(Self {
            header: serde_json::from_slice(&decode(header)?).ok()?,
            claims: serde_json::from_slice(&payload).ok()?,
            payload,
            signing_input,
            signature: decode(signature)?,
        })
    }

    fn kid(&self) -> Option<&str> {
        self.header.get("kid").and_then(Value::as_str)
    }

    /// The signing algorithm, when it is allowed and the rest of the header is what openidconnect
    /// accepts of an ID token: a `typ` of a JWT, no `cty` (nested or other content), no `crit`.
    fn allowed_alg(&self) -> Option<CoreJwsSigningAlgorithm> {
        let present = |name: &str| self.header.get(name).filter(|value| !value.is_null());
        let jwt = |typ: &Value| {
            typ.as_str()
                .and_then(|typ| JsonWebTokenType::new(typ.to_owned()).normalize().ok())
                .is_some_and(|typ| *typ == "application/jwt" || *typ == "application/jose")
        };
        if !present("typ").is_none_or(jwt) || present("cty").is_some() || present("crit").is_some() {
            return None;
        }
        let alg = CoreJwsSigningAlgorithm::deserialize(self.header.get("alg")?).ok()?;
        ALLOWED_ALGORITHMS.contains(&alg).then_some(alg)
    }

    /// Whether the claims name `issuer`, and `audience` as the only audience.
    fn names(&self, issuer: &str, audience: &str) -> bool {
        let audience_matches = match self.claims.get("aud") {
            Some(Value::String(only)) => only == audience,
            Some(Value::Array(all)) => !all.is_empty() && all.iter().all(|one| one.as_str() == Some(audience)),
            _ => false,
        };
        self.claims.get("iss").and_then(Value::as_str) == Some(issuer) && audience_matches
    }
}

pub(crate) enum ExpectedIssuer<'a> {
    Exact(&'a IssuerUrl),
    Microsoft(Authority, &'a IssuerUrl),
}

/// Verifies a token shaped like an ID token: its form, signature, issuer, audience, times and
/// nonce, fetching the keys again once when no key may have signed it. `invalid` builds the error
/// for a refused token from the reason.
pub(crate) async fn verified_claims<C, N, AC>(
    keys: &KeyCache,
    http: &C,
    token: &str,
    audience: &str,
    expected: ExpectedIssuer<'_>,
    nonce: N,
    invalid: fn(&'static str) -> Error,
) -> Result<IdTokenClaims<AC, CoreGenderClaim>, Error>
where
    C: for<'c> AsyncHttpClient<'c>,
    N: NonceVerifier + Copy,
    AC: AdditionalClaims + Clone,
{
    let malformed = || invalid("malformed");
    let parsed: IdToken<AC, CoreGenderClaim, CoreJweContentEncryptionAlgorithm, CoreJwsSigningAlgorithm> =
        token.parse().map_err(|_| malformed())?;
    let jws = Jws::decode(token).ok_or_else(malformed)?;
    let not_before = checked_times(&jws.claims).ok_or_else(malformed)?;
    let (issuer, microsoft) = match expected {
        ExpectedIssuer::Exact(issuer) => (Cow::Borrowed(issuer), false),
        ExpectedIssuer::Microsoft(authority, discovered) => (
            Cow::Owned(authority.token_issuer(discovered, &jws.claims).map_err(invalid)?),
            true,
        ),
    };
    let alg = parsed.signing_alg().ok();
    let verify = |key_set: &KeySet| {
        let verifier = CoreIdTokenVerifier::new_public_client(
            ClientId::new(audience.to_owned()),
            issuer.as_ref().clone(),
            key_set.candidates(alg, jws.kid(), microsoft.then_some(issuer.as_ref())),
        )
        .set_allowed_algs(ALLOWED_ALGORITHMS)
        .set_time_fn(|| Utc::now() - CLOCK_SKEW);
        parsed.claims(&verifier, nonce).cloned()
    };
    let claims = with_keys(keys, http, verify)
        .await?
        .map_err(|error| invalid(reason(&error)))?;
    if not_before.is_some_and(|not_before| not_before > (Utc::now() + CLOCK_SKEW).timestamp() as f64) {
        return Err(invalid("not yet valid"));
    }
    Ok(claims)
}

/// The payload of signed userinfo, verified with the algorithms and the key rules of ID tokens.
/// It must name the issuer and the audience, as openidconnect requires. `None` when it is refused.
pub(crate) async fn verified_payload<C>(
    keys: &KeyCache,
    http: &C,
    token: &str,
    audience: &str,
    issuer: &IssuerUrl,
    microsoft: bool,
) -> Result<Option<Vec<u8>>, Error>
where
    C: for<'c> AsyncHttpClient<'c>,
{
    let Some(jws) = Jws::decode(token) else {
        return Ok(None);
    };
    let Some(alg) = jws.allowed_alg().filter(|_| jws.names(issuer.as_str(), audience)) else {
        return Ok(None);
    };
    let verify = |key_set: &KeySet| {
        use ClaimsVerificationError::SignatureVerification;
        match key_set
            .candidates(Some(&alg), jws.kid(), microsoft.then_some(issuer))
            .keys()
            .as_slice()
        {
            [key] => key
                .verify_signature(&alg, jws.signing_input.as_bytes(), &jws.signature)
                .map_err(SignatureVerification),
            [] => Err(SignatureVerification(SignatureVerificationError::NoMatchingKey)),
            _ => Err(SignatureVerification(SignatureVerificationError::AmbiguousKeyId(
                "several keys may have signed the token".into(),
            ))),
        }
    };
    Ok(with_keys(keys, http, verify).await?.ok().map(|()| jws.payload))
}

/// Runs `verify` with the current keys, and once more with keys fetched again when no key may
/// have signed the token: the provider may have rotated them.
async fn with_keys<C, T>(
    keys: &KeyCache,
    http: &C,
    verify: impl Fn(&KeySet) -> Result<T, ClaimsVerificationError>,
) -> Result<Result<T, ClaimsVerificationError>, Error>
where
    C: for<'c> AsyncHttpClient<'c>,
{
    let unknown_key = |error: &ClaimsVerificationError| {
        matches!(
            error,
            ClaimsVerificationError::SignatureVerification(SignatureVerificationError::NoMatchingKey)
        )
    };
    Ok(match verify(&keys.current(http).await?) {
        Err(error) if unknown_key(&error) => match keys.refresh(http).await? {
            Some(key_set) => verify(&key_set),
            None => Err(error),
        },
        result => result,
    })
}

/// What openid-client checks of the claims before openidconnect reads them: the claims it requires
/// are present, and the times are JSON numbers, `auth_time` not negative. openidconnect also takes
/// dates written as text, which profile dates such as Auth0's `updated_at` need, but not these.
/// Returns `nbf` when the token has one.
fn checked_times(claims: &Map<String, Value>) -> Option<Option<f64>> {
    let number = |name: &str| claims.get(name).map(Value::as_f64);
    let (Some(Some(_)), Some(Some(_))) = (number("exp"), number("iat")) else {
        return None;
    };
    if !["iss", "aud", "sub"].into_iter().all(|name| claims.contains_key(name)) {
        return None;
    }
    if let Some(auth_time) = number("auth_time")
        && !auth_time.is_some_and(|auth_time| auth_time >= 0.0)
    {
        return None;
    }
    match number("nbf") {
        None => Some(None),
        Some(not_before) => not_before.map(Some),
    }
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
    fn keys_are_fetched_again_after_five_minutes() {
        let http = MockHttp::new().reply(Method::GET, KEYS_URL, 200, &jwks_json(&[signing_key()]));
        let cache = KeyCache::new(KEYS_URL.into());
        block_on(cache.current(&http)).unwrap();
        cache.backdate(TimeDelta::minutes(4));
        block_on(cache.current(&http)).unwrap();
        assert_eq!(
            http.count(KEYS_URL),
            1,
            "younger than five minutes, they serve as they are"
        );

        cache.backdate(TimeDelta::minutes(2));
        http.set(
            Method::GET,
            KEYS_URL,
            200,
            &jwks_json(&[signing_key(), other_signing_key()]),
        );
        assert_eq!(block_on(cache.current(&http)).unwrap().0.len(), 2);
        block_on(cache.current(&http)).unwrap();
        assert_eq!(http.count(KEYS_URL), 2);
    }

    #[test]
    fn stale_keys_serve_while_the_provider_fails_for_a_day() {
        let http = MockHttp::new().reply(Method::GET, KEYS_URL, 200, &jwks_json(&[signing_key()]));
        let cache = KeyCache::new(KEYS_URL.into());
        block_on(cache.current(&http)).unwrap();
        cache.backdate(TimeDelta::minutes(6));
        http.set(Method::GET, KEYS_URL, 500, "{}");
        assert_eq!(
            block_on(cache.current(&http)).unwrap().0.len(),
            1,
            "the old keys keep serving"
        );
        block_on(cache.current(&http)).unwrap();
        assert_eq!(
            http.count(KEYS_URL),
            2,
            "and the provider is not asked again within a minute"
        );

        cache.backdate(TimeDelta::hours(23));
        assert_eq!(block_on(cache.current(&http)).unwrap().0.len(), 1);
        assert_eq!(http.count(KEYS_URL), 3);
    }

    #[test]
    fn keys_a_day_old_are_dropped_when_the_provider_fails() {
        let http = MockHttp::new().reply(Method::GET, KEYS_URL, 200, &jwks_json(&[signing_key()]));
        let cache = KeyCache::new(KEYS_URL.into());
        block_on(cache.current(&http)).unwrap();
        cache.backdate(TimeDelta::hours(24));
        http.set(Method::GET, KEYS_URL, 500, "{}");
        assert!(matches!(
            block_on(cache.current(&http)),
            Err(Error::Status { status: 500, .. })
        ));
        assert!(
            matches!(
                block_on(cache.current(&http)),
                Err(Error::Unreachable { step: Step::Keys, .. })
            ),
            "as after a failed first fetch, not asked again within a minute"
        );
        assert_eq!(http.count(KEYS_URL), 2);

        cache.backdate(TimeDelta::minutes(2));
        http.set(
            Method::GET,
            KEYS_URL,
            200,
            &jwks_json(&[signing_key(), other_signing_key()]),
        );
        assert_eq!(block_on(cache.current(&http)).unwrap().0.len(), 2);
    }

    #[test]
    fn unreadable_key_set_is_an_error() {
        let http = MockHttp::new().reply(Method::GET, KEYS_URL, 200, "<html>");
        let result = block_on(KeyCache::new(KEYS_URL.into()).current(&http));
        assert_eq!(result.unwrap_err(), Error::Unreadable { step: Step::Keys });
    }
}
