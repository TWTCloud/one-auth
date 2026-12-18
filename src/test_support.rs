//! Test helpers: signing keys, signed tokens and a scripted HTTP client.

use std::collections::{HashMap, VecDeque};
use std::future::{Ready, ready};
use std::io;
use std::sync::{Mutex, OnceLock};

use chrono::{TimeDelta, Utc};
use http::header::CONTENT_TYPE;
use http::{HeaderMap, Method, Response};
use oauth2::{AsyncHttpClient, HttpRequest, HttpResponse};
use openidconnect::core::{
    CoreGenderClaim, CoreIdTokenClaims, CoreJsonWebKey, CoreJweContentEncryptionAlgorithm, CoreJwsSigningAlgorithm,
    CoreRsaPrivateSigningKey,
};
use openidconnect::{
    AdditionalClaims, Audience, EmptyAdditionalClaims, EndUserEmail, IdToken, IdTokenClaims, IssuerUrl, JsonWebKeyId,
    PrivateSigningKey, StandardClaims, SubjectIdentifier,
};

pub(crate) use pollster::block_on;

/// A new RSA 2048 key, with `kid` as its key ID.
pub(crate) fn generate_key(kid: &str) -> CoreRsaPrivateSigningKey {
    use rsa::pkcs1::{EncodeRsaPrivateKey, LineEnding};
    let key = rsa::RsaPrivateKey::new(&mut rand::thread_rng(), 2048).expect("RSA key");
    let pem = key.to_pkcs1_pem(LineEnding::LF).expect("PEM");
    CoreRsaPrivateSigningKey::from_pem(&pem, Some(JsonWebKeyId::new(kid.into()))).expect("signing key")
}

/// The provider's key, `test-key`.
pub(crate) fn signing_key() -> &'static CoreRsaPrivateSigningKey {
    static KEY: OnceLock<CoreRsaPrivateSigningKey> = OnceLock::new();
    KEY.get_or_init(|| generate_key("test-key"))
}

/// Another key with the same ID, as a forger would use.
pub(crate) fn forged_key() -> &'static CoreRsaPrivateSigningKey {
    static KEY: OnceLock<CoreRsaPrivateSigningKey> = OnceLock::new();
    KEY.get_or_init(|| generate_key("test-key"))
}

/// A key the provider rotates to, `rotated-key`.
pub(crate) fn other_signing_key() -> &'static CoreRsaPrivateSigningKey {
    static KEY: OnceLock<CoreRsaPrivateSigningKey> = OnceLock::new();
    KEY.get_or_init(|| generate_key("rotated-key"))
}

/// The JSON key set publishing the public half of `keys`.
pub(crate) fn jwks_json(keys: &[&CoreRsaPrivateSigningKey]) -> String {
    let keys: Vec<CoreJsonWebKey> = keys.iter().map(|key| key.as_verification_key()).collect();
    serde_json::json!({ "keys": keys }).to_string()
}

/// Claims valid for ten minutes, with an email.
pub(crate) fn claims(issuer: &str, audience: &str, subject: &str) -> CoreIdTokenClaims {
    let now = Utc::now();
    CoreIdTokenClaims::new(
        IssuerUrl::new(issuer.into()).expect("issuer"),
        vec![Audience::new(audience.into())],
        now + TimeDelta::minutes(10),
        now,
        StandardClaims::new(SubjectIdentifier::new(subject.into()))
            .set_email(Some(EndUserEmail::new("Jane.Doe@Example.test".into()))),
        EmptyAdditionalClaims {},
    )
}

/// Signs `claims` with RS256.
pub(crate) fn sign<AC: AdditionalClaims>(
    claims: IdTokenClaims<AC, CoreGenderClaim>,
    key: &CoreRsaPrivateSigningKey,
) -> String {
    IdToken::<AC, CoreGenderClaim, CoreJweContentEncryptionAlgorithm, CoreJwsSigningAlgorithm>::new(
        claims,
        key,
        CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256,
        None,
        None,
    )
    .expect("token")
    .to_string()
}

/// The same claims with `"alg": "none"` and no signature.
pub(crate) fn unsigned<AC: AdditionalClaims>(claims: IdTokenClaims<AC, CoreGenderClaim>) -> String {
    let signed = sign(claims, signing_key());
    let payload = signed.split('.').nth(1).expect("payload");
    // {"alg":"none","typ":"JWT"}
    format!("eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.{payload}.")
}

struct Reply {
    status: u16,
    content_type: String,
    body: String,
}

/// An HTTP client that answers from a script and records the requests it gets.
#[derive(Default)]
pub(crate) struct MockHttp {
    replies: Mutex<HashMap<(Method, String), VecDeque<Reply>>>,
    requests: Mutex<Vec<Recorded>>,
}

/// A request the mock received.
#[derive(Clone)]
pub(crate) struct Recorded {
    pub(crate) url: String,
    pub(crate) headers: HeaderMap,
    pub(crate) body: String,
}

impl MockHttp {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Answers `method url` with `status` and a JSON `body`. Several replies to the same request
    /// are given in order, the last one repeating.
    pub(crate) fn reply(self, method: Method, url: &str, status: u16, body: &str) -> Self {
        self.push(method, url, status, "application/json", body);
        self
    }

    /// Replaces every reply to `method url`.
    pub(crate) fn set(&self, method: Method, url: &str, status: u16, body: &str) {
        self.replies.lock().unwrap().remove(&(method.clone(), url.to_owned()));
        self.push(method, url, status, "application/json", body);
    }

    /// Adds a reply to a mock already in use.
    pub(crate) fn push(&self, method: Method, url: &str, status: u16, content_type: &str, body: &str) {
        self.replies
            .lock()
            .unwrap()
            .entry((method, url.into()))
            .or_default()
            .push_back(Reply {
                status,
                content_type: content_type.into(),
                body: body.into(),
            });
    }

    /// How many requests were sent to `url`.
    pub(crate) fn count(&self, url: &str) -> usize {
        self.requests.lock().unwrap().iter().filter(|r| r.url == url).count()
    }

    /// The last request sent to `url`.
    pub(crate) fn last(&self, url: &str) -> Recorded {
        let requests = self.requests.lock().unwrap();
        requests
            .iter()
            .rev()
            .find(|r| r.url == url)
            .cloned()
            .expect("a request")
    }

    fn answer(&self, request: HttpRequest) -> Result<HttpResponse, io::Error> {
        let (parts, body) = request.into_parts();
        let url = parts.uri.to_string();
        self.requests.lock().unwrap().push(Recorded {
            url: url.clone(),
            headers: parts.headers,
            body: String::from_utf8(body).expect("UTF-8 body"),
        });
        let mut replies = self.replies.lock().unwrap();
        let queue = replies
            .get_mut(&(parts.method, url))
            .ok_or_else(|| io::Error::new(io::ErrorKind::ConnectionRefused, "connection refused"))?;
        let reply = if queue.len() > 1 { queue.pop_front() } else { None };
        let reply = reply.as_ref().or(queue.front()).expect("a reply");
        Ok(Response::builder()
            .status(reply.status)
            .header(CONTENT_TYPE, &reply.content_type)
            .body(reply.body.clone().into_bytes())
            .expect("response"))
    }
}

impl<'c> AsyncHttpClient<'c> for MockHttp {
    type Error = io::Error;
    type Future = Ready<Result<HttpResponse, io::Error>>;

    fn call(&'c self, request: HttpRequest) -> Self::Future {
        ready(self.answer(request))
    }
}
