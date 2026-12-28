//! The sign-in scenarios shared with the Node package (`parity/scenarios.json`), run through
//! `begin` and `finish` against a mock provider whose keys are generated for the run. Tokens are
//! written by hand, since scenarios set any header, any claim, `null` values and bad signatures.

use std::collections::HashMap;

use base64::Engine;
use base64::prelude::BASE64_URL_SAFE_NO_PAD;
use chrono::Utc;
use http::Method;
use openidconnect::PrivateSigningKey;
use openidconnect::core::{CoreJwsSigningAlgorithm, CoreRsaPrivateSigningKey};
use p256::ecdsa::signature::Signer;
use rand::Rng;
use serde_json::{Value, json};

use super::tests::{CALLBACK, CLIENT_ID, DISCOVERY, ISSUER, KEYS, SUBJECT, TOKEN, USERINFO, discovery};
use super::{BeginOptions, Login, Oidc};
use crate::test_support::{MockHttp, block_on, generate_key};
use crate::{AuthSettings, Error, Step};

const SCENARIOS: &str = include_str!("../../parity/scenarios.json");
const MS_BASE: &str = "https://login.microsoftonline.com";
const MS_TEMPLATE: &str = "https://login.microsoftonline.com/{tenantid}/v2.0";
const MS_COMMON: &str = "https://login.microsoftonline.com/common/v2.0";
const MS_TENANT: &str = "11111111-2222-3333-4444-555555555555";

#[test]
fn parity_scenarios_behave_alike() {
    let file: Value = serde_json::from_str(SCENARIOS).expect("valid JSON");
    let scenarios = file["scenarios"].as_array().expect("a list of scenarios");
    let keys = Keys::generate();
    let mismatches: Vec<String> = scenarios
        .iter()
        .filter_map(|scenario| {
            let name = scenario["name"].as_str().expect("a name");
            let expected = scenario
                .get("differs")
                .and_then(|differs| differs.get("rust"))
                .or_else(|| scenario.get("expect"))
                .expect("an expected outcome");
            let actual = outcome(&run(scenario, &keys));
            (!matches(expected, &actual)).then(|| format!("{name}: expected {expected}, got {actual}"))
        })
        .collect();
    assert!(
        mismatches.is_empty(),
        "{} of {} scenarios differ:\n{}",
        mismatches.len(),
        scenarios.len(),
        mismatches.join("\n")
    );
}

/// Starts a sign-in, answers as the scenario says, and finishes it.
fn run(scenario: &Value, keys: &Keys) -> Result<Login, Error> {
    let microsoft = scenario.get("microsoft");
    let uses_microsoft_kind = microsoft.is_some_and(|spec| spec["kind"] != false);
    let configured = microsoft.map_or(Some(ISSUER), |spec| spec["issuer"].as_str());
    let tenant = microsoft.map(|spec| spec["tenant"].as_str().unwrap_or(MS_TENANT));
    let mut values = Values {
        nonce: String::new(),
        now: Utc::now().timestamp(),
        issuer: tenant.map_or_else(|| ISSUER.to_owned(), |tenant| format!("{MS_BASE}/{tenant}/v2.0")),
        tenant,
    };
    let mut document = discovery(if microsoft.is_some() { MS_TEMPLATE } else { ISSUER });
    values.edit(
        &mut document,
        scenario.get("discovery"),
        scenario.get("discovery_remove"),
    );
    let default_keys = json!([{"key": "main", "jwk": {"issuer": MS_TEMPLATE}}]);
    let publish = scenario.get("publish").or(microsoft.map(|_| &default_keys));
    let discovery_url = microsoft.map_or_else(
        || DISCOVERY.to_owned(),
        |_| format!("{}/.well-known/openid-configuration", configured.unwrap_or(MS_COMMON)),
    );
    let http = MockHttp::new()
        .reply(Method::GET, &discovery_url, 200, &document.to_string())
        .reply(Method::GET, KEYS, 200, &keys.published(publish).to_string());
    let assume = microsoft.and_then(|spec| spec["assume_email_verified"].as_bool());
    let settings = if microsoft.is_some_and(|spec| spec["settings_file"] == true) {
        let mut provider = json!({"name": "keycloak", "client_id": CLIENT_ID, "client_secret": "fixture-secret"});
        if uses_microsoft_kind {
            provider["kind"] = json!("microsoft");
        }
        if let Some(issuer) = configured {
            provider["issuer"] = json!(issuer);
        }
        serde_json::from_value(json!({"oidc": {"providers": [provider]}})).expect("settings file")
    } else {
        AuthSettings::from_vars(|name| match name {
            "AUTH_OIDC_PROVIDERS" => Some("keycloak".into()),
            "AUTH_OIDC_KEYCLOAK_KIND" if uses_microsoft_kind => Some("microsoft".into()),
            "AUTH_OIDC_KEYCLOAK_CLIENT_ID" => Some(CLIENT_ID.into()),
            "AUTH_OIDC_KEYCLOAK_CLIENT_SECRET" => Some("fixture-secret".into()),
            "AUTH_OIDC_KEYCLOAK_ISSUER" => configured.map(str::to_owned),
            "AUTH_OIDC_KEYCLOAK_ASSUME_EMAIL_VERIFIED" => assume.map(|assume| assume.to_string()),
            _ => None,
        })?
    };
    let oidc = Oidc::new(&settings.oidc)?;
    let redirect_url = scenario.get("redirect_url").and_then(Value::as_str).unwrap_or(CALLBACK);
    let options = BeginOptions {
        reauthenticate: microsoft
            .filter(|spec| spec["reauthenticate"] == true)
            .map(|_| SUBJECT.into()),
        ..BeginOptions::default()
    };
    let begin = block_on(oidc.begin(&http, "keycloak", redirect_url, options))?;
    values.nonce = begin.pending.nonce.clone().expect("a nonce");
    let token = scenario.get("token").cloned().unwrap_or_else(|| json!({}));
    if let Some(reply) = token.get("reply") {
        respond(&http, Method::POST, TOKEN, reply, &values);
    } else {
        let id_token = values.id_token(scenario.get("id_token").unwrap_or(&json!({})), keys);
        let mut fields = json!({"access_token": "access-123", "token_type": "Bearer", "id_token": id_token});
        values.edit(&mut fields, token.get("fields"), token.get("remove"));
        http.push(Method::POST, TOKEN, 200, "application/json", &fields.to_string());
    }
    if let Some(userinfo) = scenario.get("userinfo") {
        values.userinfo(&http, userinfo, keys);
    }
    let query = format!("state={}&code=the-code", begin.pending.state);
    let verifier = begin.pending.pkce_verifier.clone();
    let result = block_on(oidc.finish(&http, "keycloak", begin.pending, &query));
    if result.is_ok() && uses_microsoft_kind {
        let challenge =
            oauth2::PkceCodeChallenge::from_code_verifier_sha256(&oauth2::PkceCodeVerifier::new(verifier.clone()));
        let authorize = url::Url::parse(&begin.authorization_url).expect("authorization URL");
        let params: HashMap<_, _> = authorize.query_pairs().collect();
        assert_eq!(params["code_challenge_method"], "S256");
        assert_eq!(params["code_challenge"], challenge.as_str());
        let request = http.last(TOKEN);
        let form: HashMap<_, _> = url::form_urlencoded::parse(request.body.as_bytes()).collect();
        assert_eq!(form["code_verifier"], verifier);
    }
    result
}

/// What a scenario's placeholders stand for in this sign-in.
struct Values<'a> {
    nonce: String,
    now: i64,
    issuer: String,
    tenant: Option<&'a str>,
}

impl Values<'_> {
    fn substituted(&self, value: &Value) -> Value {
        match value {
            Value::String(text) => match text.strip_prefix("$now") {
                Some("") => json!(self.now),
                Some(offset) => json!(self.now + offset.parse::<i64>().expect("$now+N or $now-N")),
                None => Value::String(
                    text.replace("$issuer", &self.issuer)
                        .replace("$client", CLIENT_ID)
                        .replace("$subject", SUBJECT)
                        .replace("$nonce", &self.nonce),
                ),
            },
            Value::Array(items) => items.iter().map(|item| self.substituted(item)).collect(),
            Value::Object(fields) => Value::Object(
                fields
                    .iter()
                    .map(|(name, value)| (name.clone(), self.substituted(value)))
                    .collect(),
            ),
            other => other.clone(),
        }
    }

    /// `object` with the `changes` applied, placeholders substituted, and the names in `remove`
    /// taken out.
    fn edit(&self, object: &mut Value, changes: Option<&Value>, remove: Option<&Value>) {
        edit(
            object,
            changes.map(|changes| self.substituted(changes)).as_ref(),
            remove,
        );
    }

    fn id_token(&self, spec: &Value, keys: &Keys) -> String {
        if let Some(raw) = spec.get("raw").and_then(Value::as_str) {
            return raw.to_owned();
        }
        let mut claims = self.substituted(&json!({
            "iss": "$issuer",
            "aud": "$client",
            "sub": "$subject",
            "exp": "$now+300",
            "iat": "$now",
            "nonce": "$nonce",
            "email": "jane.doe@example.test",
            "email_verified": true,
        }));
        if let Some(tenant) = self.tenant {
            claims["tid"] = json!(tenant);
        }
        self.edit(&mut claims, spec.get("claims"), spec.get("remove"));
        let signer = spec.get("sign_with").and_then(Value::as_str).unwrap_or("main");
        keys.token(signer, spec.get("header"), spec.get("remove_header"), &claims)
    }

    fn userinfo(&self, http: &MockHttp, spec: &Value, keys: &Keys) {
        if let Some(reply) = spec.get("reply") {
            respond(http, Method::GET, USERINFO, reply, self);
            return;
        }
        let mut claims = self.substituted(&json!({
            "sub": "$subject",
            "email": "jane.doe@example.test",
            "email_verified": true,
        }));
        let signed = spec.get("signed");
        if signed.is_some() {
            claims["iss"] = json!(self.issuer);
            claims["aud"] = json!(CLIENT_ID);
        }
        self.edit(&mut claims, spec.get("claims"), spec.get("remove"));
        match signed {
            Some(signed) => {
                let signer = signed.get("sign_with").and_then(Value::as_str).unwrap_or("main");
                let token = keys.token(signer, signed.get("header"), None, &claims);
                http.push(Method::GET, USERINFO, 200, "application/jwt", &token);
            }
            None => http.push(Method::GET, USERINFO, 200, "application/json", &claims.to_string()),
        }
    }
}

fn respond(http: &MockHttp, method: Method, url: &str, reply: &Value, values: &Values<'_>) {
    let status = reply["status"].as_u64().and_then(|status| u16::try_from(status).ok());
    let body = values.substituted(&reply["body"]);
    http.push(
        method,
        url,
        status.expect("a status"),
        reply["content_type"].as_str().expect("a content type"),
        body.as_str().expect("a body"),
    );
}

fn edit(object: &mut Value, changes: Option<&Value>, remove: Option<&Value>) {
    let fields = object.as_object_mut().expect("an object");
    if let Some(changes) = changes.and_then(Value::as_object) {
        fields.extend(changes.clone());
    }
    for name in remove.and_then(Value::as_array).into_iter().flatten() {
        fields.remove(name.as_str().expect("a field name"));
    }
}

enum Signing {
    Rsa(CoreRsaPrivateSigningKey),
    P256(p256::ecdsa::SigningKey),
    P384(p384::ecdsa::SigningKey),
    Ed25519(ed25519_dalek::SigningKey),
}

struct Key {
    alg: &'static str,
    signing: Signing,
    /// The public key, its key ID, and `use` `sig`.
    jwk: Value,
}

/// The keys every suite generates: main and other (RSA 2048), p256, p384 and ed25519, each
/// with its name as key ID.
struct Keys(HashMap<&'static str, Key>);

impl Keys {
    fn generate() -> Self {
        let rsa = |kid: &'static str| {
            let key = generate_key(kid);
            let jwk = serde_json::to_value(key.as_verification_key()).expect("a JWK");
            (
                kid,
                Key {
                    alg: "RS256",
                    signing: Signing::Rsa(key),
                    jwk,
                },
            )
        };
        let p256 = random_key(|bytes: &[u8; 32]| p256::ecdsa::SigningKey::from_slice(bytes).ok());
        let p384 = random_key(|bytes: &[u8; 48]| p384::ecdsa::SigningKey::from_slice(bytes).ok());
        let ed25519 = random_key(|bytes: &[u8; 32]| Some(ed25519_dalek::SigningKey::from_bytes(bytes)));
        let p256_point = p256.verifying_key().to_sec1_point(false);
        let p384_point = p384.verifying_key().to_sec1_point(false);
        let elliptic = |kid: &str, crv: &str, point: &[u8]| {
            let (x, y) = point[1..].split_at(point.len() / 2);
            json!({"kty": "EC", "use": "sig", "kid": kid, "crv": crv, "x": base64(x), "y": base64(y)})
        };
        let okp = json!({
            "kty": "OKP",
            "use": "sig",
            "kid": "ed25519",
            "crv": "Ed25519",
            "x": base64(&ed25519.verifying_key().to_bytes()),
        });
        Self(HashMap::from([
            rsa("main"),
            rsa("other"),
            (
                "p256",
                Key {
                    alg: "ES256",
                    jwk: elliptic("p256", "P-256", p256_point.as_bytes()),
                    signing: Signing::P256(p256),
                },
            ),
            (
                "p384",
                Key {
                    alg: "ES384",
                    jwk: elliptic("p384", "P-384", p384_point.as_bytes()),
                    signing: Signing::P384(p384),
                },
            ),
            (
                "ed25519",
                Key {
                    alg: "EdDSA",
                    jwk: okp,
                    signing: Signing::Ed25519(ed25519),
                },
            ),
        ]))
    }

    fn key(&self, name: &str) -> &Key {
        self.0.get(name).unwrap_or_else(|| panic!("no key named {name}"))
    }

    /// The key set of a `publish` entry: key names, `{"key": name, "jwk": changes}`, or
    /// `{"public": jwk}`.
    fn published(&self, publish: Option<&Value>) -> Value {
        let keys: Vec<Value> = publish
            .and_then(Value::as_array)
            .map_or(vec![json!("main")], Clone::clone)
            .iter()
            .map(|entry| match entry {
                Value::String(name) => self.key(name).jwk.clone(),
                Value::Object(entry) if entry.contains_key("public") => entry["public"].clone(),
                Value::Object(entry) => {
                    let mut jwk = self.key(entry["key"].as_str().expect("a key name")).jwk.clone();
                    edit(&mut jwk, entry.get("jwk"), None);
                    jwk
                }
                other => panic!("unexpected publish entry {other}"),
            })
            .collect();
        json!({ "keys": keys })
    }

    /// A compact JWS of `claims`. `signer` is a key name, `none` for `alg` `none` and no signature,
    /// or `garbage` for a signature that no key made.
    fn token(&self, signer: &str, header: Option<&Value>, remove_header: Option<&Value>, claims: &Value) -> String {
        let mut protected = match signer {
            "none" => json!({"alg": "none"}),
            "garbage" => json!({"alg": "RS256"}),
            name => json!({"alg": self.key(name).alg, "kid": name}),
        };
        edit(&mut protected, header, remove_header);
        let signing_input = format!(
            "{}.{}",
            base64(protected.to_string().as_bytes()),
            base64(claims.to_string().as_bytes())
        );
        let signature = match signer {
            "none" => Vec::new(),
            "garbage" => b"not a signature".to_vec(),
            name => self
                .key(name)
                .sign(protected["alg"].as_str().unwrap_or_default(), signing_input.as_bytes()),
        };
        format!("{signing_input}.{}", base64(&signature))
    }
}

impl Key {
    /// Signs with the algorithm the header names, which only RSA keys choose.
    fn sign(&self, alg: &str, message: &[u8]) -> Vec<u8> {
        match &self.signing {
            Signing::Rsa(key) => serde_json::from_value::<CoreJwsSigningAlgorithm>(json!(alg))
                .ok()
                .and_then(|alg| key.sign(&alg, message).ok())
                .expect("an RSA algorithm"),
            Signing::P256(key) => Signer::<p256::ecdsa::Signature>::sign(key, message).to_bytes().to_vec(),
            Signing::P384(key) => Signer::<p384::ecdsa::Signature>::sign(key, message).to_bytes().to_vec(),
            Signing::Ed25519(key) => key.sign(message).to_bytes().to_vec(),
        }
    }
}

/// A key from random bytes, drawn again in the rare case they are not a valid scalar.
fn random_key<const N: usize, K>(make: impl Fn(&[u8; N]) -> Option<K>) -> K {
    loop {
        let mut bytes = [0; N];
        rand::thread_rng().fill(&mut bytes[..]);
        if let Some(key) = make(&bytes) {
            return key;
        }
    }
}

fn base64(bytes: &[u8]) -> String {
    BASE64_URL_SAFE_NO_PAD.encode(bytes)
}

/// For a success, compares the identity fields specified by the scenario.
fn matches(expected: &Value, actual: &Value) -> bool {
    if expected.get("ok") == Some(&json!(true)) {
        actual.get("ok") == Some(&json!(true))
            && expected
                .as_object()
                .unwrap()
                .iter()
                .all(|(field, value)| actual.get(field) == Some(value))
    } else {
        expected == actual
    }
}

/// The outcome in the scenarios' terms: `{ok, email}` or the standard's error code and fields.
fn outcome(result: &Result<Login, Error>) -> Value {
    let step = |step: &Step| match step {
        Step::Discovery => "discovery",
        Step::Keys => "keys",
        Step::Token => "token",
        Step::UserInfo => "userinfo",
        Step::GitHubUser => "github_user",
        Step::GitHubEmails => "github_emails",
    };
    match result {
        Ok(login) => json!({
            "ok": true, "email": login.identity.email, "email_verified": login.identity.email_verified,
            "issuer": login.identity.issuer, "subject": login.identity.subject,
        }),
        Err(Error::Unreachable { step: at, .. }) => json!({"error": "unreachable", "step": step(at)}),
        Err(Error::Status { step: at, status }) => json!({"error": "status", "step": step(at), "status": status}),
        Err(Error::Unreadable { step: at }) => json!({"error": "unreadable", "step": step(at)}),
        Err(Error::InsecureUrl { step: at }) => json!({"error": "insecure_url", "step": step(at)}),
        Err(Error::TokenRefused { error: Some(code) }) => json!({"error": "token_refused", "oauth_error": code}),
        Err(Error::Denied { error: code }) => json!({"error": "denied", "oauth_error": code}),
        Err(Error::InvalidIdToken { reason }) => json!({"error": "invalid_id_token", "reason": reason}),
        Err(Error::Settings { setting, .. }) => json!({"error": "settings", "setting": setting}),
        Err(other) => {
            let name = format!("{other:?}");
            json!({"error": snake_case(name.split([' ', '{', '(']).next().unwrap_or_default())})
        }
    }
}

fn snake_case(name: &str) -> String {
    let mut snake = String::new();
    for (index, character) in name.char_indices() {
        if character.is_uppercase() && index > 0 {
            snake.push('_');
        }
        snake.push(character.to_ascii_lowercase());
    }
    snake
}
