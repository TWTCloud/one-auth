use std::collections::HashMap;

use chrono::{TimeDelta, Utc};
use http::Method;
use openidconnect::core::{CoreGenderClaim, CoreIdTokenClaims};
use openidconnect::{AdditionalClaims, IdTokenClaims, Nonce, PkceCodeChallenge, PkceCodeVerifier};
use serde_json::{Value, json};

use super::connect::OtherClaims;
use super::*;
use crate::Step;
use crate::settings::Secret;
use crate::test_support::{MockHttp, block_on, claims, forged_key, jwks_json, sign, signing_key, unsigned};

pub(super) const ISSUER: &str = "https://sso.example.test/realms/main";
pub(super) const DISCOVERY: &str = "https://sso.example.test/realms/main/.well-known/openid-configuration";
const AUTHORIZE: &str = "https://sso.example.test/realms/main/auth";
pub(super) const TOKEN: &str = "https://sso.example.test/realms/main/token";
pub(super) const USERINFO: &str = "https://sso.example.test/realms/main/userinfo";
pub(super) const KEYS: &str = "https://sso.example.test/realms/main/certs";
pub(super) const CALLBACK: &str = "https://app.example.test/login/oidc/keycloak/callback";
pub(super) const CLIENT_ID: &str = "app";
const SECRET: &str = "client-s3cret";
pub(super) const SUBJECT: &str = "248289761001";
const GROUPS: [&str; 2] = ["/Admins/PXE", "operators"];

/// ID token claims with more than openidconnect reads, such as groups.
type Claims = IdTokenClaims<OtherClaims, CoreGenderClaim>;

/// `claims` with the claims of `more` added.
fn adding(claims: CoreIdTokenClaims, more: Value) -> Claims {
    let mut all = serde_json::to_value(claims).unwrap();
    all.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
    serde_json::from_value(all).unwrap()
}

pub(super) fn discovery(issuer: &str) -> Value {
    json!({
        "issuer": issuer,
        "authorization_endpoint": AUTHORIZE,
        "token_endpoint": TOKEN,
        "userinfo_endpoint": USERINFO,
        "jwks_uri": KEYS,
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
    })
}

fn settings() -> ProviderSettings {
    ProviderSettings {
        name: "keycloak".into(),
        kind: ProviderKind::Oidc,
        issuer: Some(ISSUER.into()),
        client_id: CLIENT_ID.into(),
        client_secret: Some(Secret::new(SECRET)),
        client_secret_file: None,
        label: Some("Keycloak".into()),
        scopes: None,
        assume_email_verified: false,
        groups_claim: None,
    }
}

pub(super) fn oidc(edit: impl FnOnce(&mut ProviderSettings)) -> Oidc {
    let mut provider = settings();
    edit(&mut provider);
    Oidc::new(&OidcSettings {
        providers: vec![provider],
    })
    .unwrap()
}

fn with_groups_claim(provider: &mut ProviderSettings) {
    provider.groups_claim = Some("groups".into());
}

fn provider_with(document: &Value) -> MockHttp {
    MockHttp::new()
        .reply(Method::GET, DISCOVERY, 200, &document.to_string())
        .reply(Method::GET, KEYS, 200, &jwks_json(&[signing_key()]))
}

fn provider() -> MockHttp {
    provider_with(&discovery(ISSUER))
}

struct Flow {
    oidc: Oidc,
    http: MockHttp,
    begin: Begin,
}

impl Flow {
    fn start(oidc: Oidc, http: MockHttp, options: BeginOptions) -> Self {
        let begin = block_on(oidc.begin(&http, "keycloak", CALLBACK, options)).unwrap();
        Self { oidc, http, begin }
    }

    fn new() -> Self {
        Self::start(oidc(|_| {}), provider(), BeginOptions::default())
    }

    /// A sign-in with a provider whose `groups_claim` is `groups`.
    fn with_groups() -> Self {
        Self::start(oidc(with_groups_claim), provider(), BeginOptions::default())
    }

    /// Valid ID token claims for this sign-in, without groups.
    fn claims(&self) -> CoreIdTokenClaims {
        let nonce = self.begin.pending.nonce.clone().expect("a nonce");
        claims(ISSUER, CLIENT_ID, SUBJECT)
            .set_nonce(Some(Nonce::new(nonce)))
            .set_email_verified(Some(true))
    }

    fn userinfo_reply(&self, body: Value) {
        self.http
            .push(Method::GET, USERINFO, 200, "application/json", &body.to_string());
    }

    fn token_reply(&self, id_token: Option<&str>) {
        let mut body = json!({"access_token": "access-123", "token_type": "Bearer", "expires_in": 300});
        if let Some(id_token) = id_token {
            body["id_token"] = json!(id_token);
        }
        self.http
            .push(Method::POST, TOKEN, 200, "application/json", &body.to_string());
    }

    fn callback(&self) -> String {
        format!("state={}&code=the-code&session_state=ignored", self.begin.pending.state)
    }

    fn finish_with(&self, pending: PendingLogin, query: &str) -> Result<Login, Error> {
        block_on(self.oidc.finish(&self.http, "keycloak", pending, query))
    }

    fn finish(&self) -> Result<Login, Error> {
        self.finish_with(self.begin.pending.clone(), &self.callback())
    }

    /// Signs `claims`, answers the token request with it, and finishes.
    fn finish_signed<AC: AdditionalClaims>(&self, claims: IdTokenClaims<AC, CoreGenderClaim>) -> Result<Login, Error> {
        self.token_reply(Some(&sign(claims, signing_key())));
        self.finish()
    }
}

fn query(url: &str) -> HashMap<String, String> {
    url::Url::parse(url).unwrap().query_pairs().into_owned().collect()
}

fn id_token_refusal(result: Result<Login, Error>) -> &'static str {
    match result {
        Err(Error::InvalidIdToken { reason }) => reason,
        other => panic!("expected a refused ID token, got {other:?}"),
    }
}

#[test]
fn authorization_url_carries_pkce_state_nonce_and_scopes() {
    let flow = Flow::new();
    let url = &flow.begin.authorization_url;
    assert!(url.starts_with(AUTHORIZE));
    let pending = &flow.begin.pending;
    let parameters = query(url);
    assert_eq!(parameters["response_type"], "code");
    assert_eq!(parameters["client_id"], CLIENT_ID);
    assert_eq!(parameters["redirect_uri"], CALLBACK);
    assert_eq!(parameters["scope"], "openid email");
    assert_eq!(parameters["state"], pending.state);
    assert_eq!(parameters.get("nonce"), pending.nonce.as_ref());
    assert_eq!(parameters["code_challenge_method"], "S256");
    let challenge = PkceCodeChallenge::from_code_verifier_sha256(&PkceCodeVerifier::new(pending.pkce_verifier.clone()));
    assert_eq!(&parameters["code_challenge"], challenge.as_str());
    assert!(!parameters.contains_key("prompt"));
    assert!(!parameters.contains_key("max_age"));
    assert_eq!(pending.provider(), "keycloak");
}

#[test]
fn finishes_a_valid_login() {
    let flow = Flow::start(
        oidc(|_| {}),
        provider(),
        BeginOptions {
            reauthenticate: None,
            data: Some("invitation-7f3a".into()),
        },
    );
    let login = flow.finish_signed(flow.claims()).unwrap();
    assert_eq!(login.identity.issuer, ISSUER);
    assert_eq!(login.identity.subject, SUBJECT);
    assert_eq!(login.identity.email.as_deref(), Some("jane.doe@example.test"));
    assert!(login.identity.email_verified);
    assert!(!login.reauthenticated);
    assert_eq!(login.data.as_deref(), Some("invitation-7f3a"));
    assert!(login.groups.is_empty());

    let request = flow.http.last(TOKEN);
    let form: HashMap<String, String> = url::form_urlencoded::parse(request.body.as_bytes())
        .into_owned()
        .collect();
    assert_eq!(form["grant_type"], "authorization_code");
    assert_eq!(form["code"], "the-code");
    assert_eq!(form["redirect_uri"], CALLBACK);
    assert_eq!(form["code_verifier"], flow.begin.pending.pkce_verifier);
    assert!(!form.contains_key("client_secret"));
    let authorization = request.headers["authorization"].to_str().unwrap();
    assert!(authorization.starts_with("Basic "));
    assert_eq!(
        flow.http.count(USERINFO),
        0,
        "the ID token has the email and its verification"
    );
}

#[test]
fn client_secret_post_when_basic_is_not_offered() {
    let mut document = discovery(ISSUER);
    document["token_endpoint_auth_methods_supported"] = json!(["client_secret_post"]);
    let flow = Flow::start(oidc(|_| {}), provider_with(&document), BeginOptions::default());
    flow.finish_signed(flow.claims()).unwrap();
    let request = flow.http.last(TOKEN);
    assert!(request.headers.get("authorization").is_none());
    assert!(request.body.contains(&format!("client_secret={SECRET}")));
}

#[test]
fn pending_login_round_trips_through_json() {
    let flow = Flow::new();
    let stored = serde_json::to_string(&flow.begin.pending).unwrap();
    let pending: PendingLogin = serde_json::from_str(&stored).unwrap();
    flow.token_reply(Some(&sign(flow.claims(), signing_key())));
    assert!(flow.finish_with(pending, &flow.callback()).is_ok());
    let printed = format!("{:?}", flow.begin);
    assert!(!printed.contains(&flow.begin.pending.state));
    assert!(!printed.contains(&flow.begin.pending.pkce_verifier));
}

#[test]
fn wrong_state_is_refused() {
    let flow = Flow::new();
    let query = "state=forged&code=the-code";
    assert_eq!(
        flow.finish_with(flow.begin.pending.clone(), query).err(),
        Some(Error::StateMismatch)
    );
    assert_eq!(flow.http.count(TOKEN), 0, "the code is never sent");
}

#[test]
fn callback_from_another_sign_in_is_refused() {
    let flow = Flow::new();
    let other = block_on(
        flow.oidc
            .begin(&flow.http, "keycloak", CALLBACK, BeginOptions::default()),
    )
    .unwrap();
    let theirs = format!("state={}&code=their-code", other.pending.state);
    assert_eq!(
        flow.finish_with(flow.begin.pending.clone(), &theirs).err(),
        Some(Error::StateMismatch)
    );
}

#[test]
fn expired_pending_login_is_refused() {
    let flow = Flow::new();
    let mut pending = flow.begin.pending.clone();
    pending.started_at -= 11 * 60;
    assert_eq!(
        flow.finish_with(pending, &flow.callback()).err(),
        Some(Error::LoginExpired)
    );
    let mut pending = flow.begin.pending.clone();
    pending.started_at += 5 * 60;
    assert_eq!(
        flow.finish_with(pending, &flow.callback()).err(),
        Some(Error::LoginExpired)
    );
}

#[test]
fn provider_mismatch_is_refused() {
    let flow = Flow::new();
    let result = block_on(
        flow.oidc
            .finish(&flow.http, "github", flow.begin.pending.clone(), &flow.callback()),
    );
    assert_eq!(result.err(), Some(Error::ProviderMismatch));
}

#[test]
fn provider_error_is_reported() {
    let flow = Flow::new();
    let query = format!(
        "error=access_denied&error_description=User+said+no&state={}",
        flow.begin.pending.state
    );
    assert_eq!(
        flow.finish_with(flow.begin.pending.clone(), &query).err(),
        Some(Error::Denied {
            error: "access_denied".into()
        })
    );
}

#[test]
fn iss_parameter_is_required_when_announced() {
    let mut document = discovery(ISSUER);
    document["authorization_response_iss_parameter_supported"] = json!(true);
    let flow = Flow::start(oidc(|_| {}), provider_with(&document), BeginOptions::default());
    assert_eq!(flow.finish().err(), Some(Error::IssuerMismatch));
    assert_eq!(flow.http.count(TOKEN), 0);
    flow.token_reply(Some(&sign(flow.claims(), signing_key())));
    let iss: String = url::form_urlencoded::byte_serialize(ISSUER.as_bytes()).collect();
    let query = format!("{}&iss={iss}", flow.callback());
    assert!(flow.finish_with(flow.begin.pending.clone(), &query).is_ok());
}

#[test]
fn wrong_iss_parameter_is_refused() {
    let flow = Flow::new();
    let iss = |issuer: &str| url::form_urlencoded::byte_serialize(issuer.as_bytes()).collect::<String>();
    let query = format!("{}&iss={}", flow.callback(), iss("https://evil.example.test"));
    assert_eq!(
        flow.finish_with(flow.begin.pending.clone(), &query).err(),
        Some(Error::IssuerMismatch)
    );
    flow.token_reply(Some(&sign(flow.claims(), signing_key())));
    let query = format!("{}&iss={}", flow.callback(), iss(ISSUER));
    assert!(flow.finish_with(flow.begin.pending.clone(), &query).is_ok());
}

#[test]
fn refused_code_is_reported() {
    let flow = Flow::new();
    flow.http.push(
        Method::POST,
        TOKEN,
        400,
        "application/json",
        r#"{"error":"invalid_grant","error_description":"Code not valid"}"#,
    );
    assert_eq!(
        flow.finish().err(),
        Some(Error::TokenRefused {
            error: Some("invalid_grant".into())
        })
    );
}

#[test]
fn missing_id_token_is_refused() {
    let flow = Flow::new();
    flow.token_reply(None);
    assert_eq!(id_token_refusal(flow.finish()), "missing");
}

#[test]
fn wrong_audience_is_refused() {
    let flow = Flow::new();
    let claims = claims(ISSUER, "another-app", SUBJECT).set_nonce(flow.claims().nonce().cloned());
    assert_eq!(
        id_token_refusal(flow.finish_signed(claims)),
        "issued for another audience"
    );
}

#[test]
fn foreign_authorized_party_is_refused() {
    let flow = Flow::new();
    let claims = flow
        .claims()
        .set_authorized_party(Some(ClientId::new("another-app".into())));
    assert_eq!(id_token_refusal(flow.finish_signed(claims)), "issued to another party");
    let flow = Flow::new();
    let claims = flow
        .claims()
        .set_authorized_party(Some(ClientId::new(CLIENT_ID.into())));
    assert!(flow.finish_signed(claims).is_ok());
}

#[test]
fn wrong_issuer_in_the_token_is_refused() {
    let flow = Flow::new();
    let claims = claims("https://evil.example.test", CLIENT_ID, SUBJECT).set_nonce(flow.claims().nonce().cloned());
    assert_eq!(id_token_refusal(flow.finish_signed(claims)), "issued by another issuer");
}

#[test]
fn token_without_subject_is_refused() {
    let flow = Flow::new();
    let claims = claims(ISSUER, CLIENT_ID, "").set_nonce(flow.claims().nonce().cloned());
    assert_eq!(id_token_refusal(flow.finish_signed(claims)), "it has no subject");
}

#[test]
fn bad_signature_is_refused() {
    let flow = Flow::new();
    flow.token_reply(Some(&sign(flow.claims(), forged_key())));
    assert_eq!(id_token_refusal(flow.finish()), "bad signature");
}

#[test]
fn unsigned_token_is_refused() {
    let flow = Flow::new();
    flow.token_reply(Some(&unsigned(flow.claims())));
    assert_eq!(id_token_refusal(flow.finish()), "unsigned");
}

#[test]
fn expired_token_is_refused() {
    let flow = Flow::new();
    let past = Utc::now() - TimeDelta::hours(1);
    let claims = flow
        .claims()
        .set_expiration(past)
        .set_issue_time(past - TimeDelta::minutes(5));
    assert_eq!(id_token_refusal(flow.finish_signed(claims)), "expired");
}

#[test]
fn wrong_nonce_is_refused() {
    let flow = Flow::new();
    let claims = flow.claims().set_nonce(Some(Nonce::new("replayed-nonce".into())));
    assert_eq!(id_token_refusal(flow.finish_signed(claims)), "the nonce does not match");
}

#[test]
fn transport_errors_keep_the_failing_step() {
    let flow = Flow::new();
    assert_eq!(flow.finish().err(), Some(Error::transport(Step::Token)));

    let flow = Flow::new();
    let without_email = flow.claims().set_email(None).set_email_verified(None);
    assert_eq!(
        flow.finish_signed(without_email).err(),
        Some(Error::transport(Step::UserInfo))
    );
}

#[test]
fn email_comes_from_userinfo_when_missing() {
    let flow = Flow::new();
    let without_email = flow.claims().set_email(None).set_email_verified(None);
    flow.http.push(
        Method::GET,
        USERINFO,
        200,
        "Application/JSON \t; charset=utf-8",
        &json!({"sub": SUBJECT, "email": "Jane@Example.test", "email_verified": "true"}).to_string(),
    );
    let login = flow.finish_signed(without_email).unwrap();
    assert_eq!(login.identity.email.as_deref(), Some("jane@example.test"));
    assert!(login.identity.email_verified, "a string \"true\" is read as true");
    let request = flow.http.last(USERINFO);
    assert_eq!(request.headers["authorization"], "Bearer access-123");
}

#[test]
fn userinfo_about_another_subject_is_refused() {
    let flow = Flow::new();
    let claims = flow.claims().set_email(None);
    flow.http.push(
        Method::GET,
        USERINFO,
        200,
        "application/json",
        &json!({"sub": "someone-else", "email": "mallory@example.test", "email_verified": true}).to_string(),
    );
    assert_eq!(flow.finish_signed(claims).err(), Some(Error::SubjectMismatch));
}

#[test]
fn explicit_unverified_email_stands_when_userinfo_is_silent() {
    let flow = Flow::start(
        oidc(|provider| provider.assume_email_verified = true),
        provider(),
        BeginOptions::default(),
    );
    let claims = flow.claims().set_email(None).set_email_verified(Some(false));
    flow.http.push(
        Method::GET,
        USERINFO,
        200,
        "application/json",
        &json!({"sub": SUBJECT, "email": "jane@example.test"}).to_string(),
    );
    let identity = flow.finish_signed(claims).unwrap().identity;
    assert_eq!(identity.email.as_deref(), Some("jane@example.test"));
    assert!(!identity.email_verified);
}

#[test]
fn assume_email_verified_applies_only_when_absent() {
    let mut document = discovery(ISSUER);
    document.as_object_mut().unwrap().remove("userinfo_endpoint");
    let flow = Flow::start(
        oidc(|provider| provider.assume_email_verified = true),
        provider_with(&document),
        BeginOptions::default(),
    );
    let absent = flow.claims().set_email_verified(None);
    assert!(flow.finish_signed(absent).unwrap().identity.email_verified);

    let flow = Flow::start(
        oidc(|provider| provider.assume_email_verified = true),
        provider_with(&document),
        BeginOptions::default(),
    );
    let refused = flow.claims().set_email_verified(Some(false));
    assert!(!flow.finish_signed(refused).unwrap().identity.email_verified);

    let flow = Flow::start(oidc(|_| {}), provider_with(&document), BeginOptions::default());
    let absent = flow.claims().set_email_verified(None);
    assert!(!flow.finish_signed(absent).unwrap().identity.email_verified);
}

#[test]
fn groups_are_read_only_when_asked_for() {
    // Without `groups_claim`, a sign-in is as in 0.1: groups in any shape are ignored, and
    // userinfo is not read for them.
    let ignored = [
        json!({ "groups": GROUPS }),
        json!({ "groups": "admins" }),
        json!({ "groups": ["admins", 7] }),
        json!({"_claim_names": {"groups": "src1"}}),
    ];
    for claims in ignored {
        let flow = Flow::new();
        let login = flow.finish_signed(adding(flow.claims(), claims.clone())).unwrap();
        assert!(login.groups.is_empty(), "{claims}");
        assert_eq!(flow.http.count(USERINFO), 0, "{claims}");
    }
}

#[test]
fn groups_come_from_the_id_token_as_sent() {
    let flow = Flow::with_groups();
    let login = flow
        .finish_signed(adding(flow.claims(), json!({ "groups": GROUPS })))
        .unwrap();
    assert_eq!(login.groups, GROUPS, "same case, same order");
    assert_eq!(flow.http.count(USERINFO), 0);
}

#[test]
fn groups_are_passed_on_untouched() {
    // Neither deduplicated, sorted, lowercased nor trimmed: the application decides what matches.
    let sent = ["/equipe/pxe", "/Equipe/pxe", "/equipe/pxe", " ops "];
    let flow = Flow::with_groups();
    let login = flow
        .finish_signed(adding(flow.claims(), json!({ "groups": sent })))
        .unwrap();
    assert_eq!(login.groups, sent);

    let flow = Flow::with_groups();
    flow.userinfo_reply(json!({"sub": SUBJECT, "groups": sent}));
    assert_eq!(flow.finish_signed(flow.claims()).unwrap().groups, sent);
}

#[test]
fn groups_come_from_userinfo_when_the_id_token_has_none() {
    let flow = Flow::with_groups();
    flow.userinfo_reply(json!({"sub": SUBJECT, "email": "other@example.test", "groups": ["operators"]}));
    let login = flow.finish_signed(flow.claims()).unwrap();
    assert_eq!(login.groups, ["operators"]);
    assert_eq!(
        login.identity.email.as_deref(),
        Some("jane.doe@example.test"),
        "the ID token's email stands: it came with its verification"
    );
    assert_eq!(flow.http.last(USERINFO).headers["authorization"], "Bearer access-123");
}

#[test]
fn groups_claim_is_a_setting() {
    let flow = Flow::start(
        oidc(|provider| provider.groups_claim = Some("roles".into())),
        provider(),
        BeginOptions::default(),
    );
    let claims = adding(flow.claims(), json!({"roles": ["pxe-admin"], "groups": ["ignored"]}));
    assert_eq!(flow.finish_signed(claims).unwrap().groups, ["pxe-admin"]);
    assert_eq!(flow.http.count(USERINFO), 0);

    let flow = Flow::start(
        oidc(|provider| provider.groups_claim = Some("roles".into())),
        provider(),
        BeginOptions::default(),
    );
    flow.userinfo_reply(json!({"sub": SUBJECT, "roles": ["pxe-operator"]}));
    let claims = adding(flow.claims(), json!({"groups": ["ignored"]}));
    assert_eq!(flow.finish_signed(claims).unwrap().groups, ["pxe-operator"]);
}

#[test]
fn no_groups_claim_means_no_groups() {
    // Set, but absent from the ID token and from userinfo: no groups, and no error.
    let flow = Flow::with_groups();
    flow.userinfo_reply(json!({"sub": SUBJECT}));
    assert!(flow.finish_signed(flow.claims()).unwrap().groups.is_empty());
    assert_eq!(flow.http.count(USERINFO), 1);

    // A null claim is an absent one.
    let flow = Flow::with_groups();
    flow.userinfo_reply(json!({"sub": SUBJECT, "groups": ["operators"]}));
    let null = adding(flow.claims(), json!({ "groups": null }));
    assert_eq!(flow.finish_signed(null).unwrap().groups, ["operators"]);

    // An empty list is an answer: userinfo is not asked.
    let flow = Flow::with_groups();
    let empty = adding(flow.claims(), json!({ "groups": [] }));
    assert!(flow.finish_signed(empty).unwrap().groups.is_empty());
    assert_eq!(flow.http.count(USERINFO), 0);

    let mut document = discovery(ISSUER);
    document.as_object_mut().unwrap().remove("userinfo_endpoint");
    let flow = Flow::start(
        oidc(with_groups_claim),
        provider_with(&document),
        BeginOptions::default(),
    );
    assert!(flow.finish_signed(flow.claims()).unwrap().groups.is_empty());
}

#[test]
fn groups_that_are_not_a_list_of_strings_are_refused() {
    let invalid = [
        json!("admins"),
        json!(["admins", 7]),
        json!(["admins", null]),
        json!({"admins": true}),
        json!(true),
    ];
    for groups in invalid {
        let flow = Flow::with_groups();
        let claims = adding(flow.claims(), json!({ "groups": groups.clone() }));
        assert_eq!(flow.finish_signed(claims).err(), Some(Error::InvalidGroups), "{groups}");
    }

    let flow = Flow::with_groups();
    flow.userinfo_reply(json!({"sub": SUBJECT, "groups": "admins"}));
    assert_eq!(flow.finish_signed(flow.claims()).err(), Some(Error::InvalidGroups));
}

#[test]
fn distributed_groups_are_refused() {
    // Entra ID above 200 groups: the claim moves to Microsoft Graph, which the library does not call.
    let flow = Flow::with_groups();
    let overage = adding(
        flow.claims(),
        json!({
            "_claim_names": {"groups": "src1"},
            "_claim_sources": {"src1": {"endpoint": "https://graph.example.test/v1.0/users/1/getMemberObjects"}},
        }),
    );
    assert_eq!(flow.finish_signed(overage).err(), Some(Error::InvalidGroups));
    assert_eq!(flow.http.count(USERINFO), 0);

    let flow = Flow::with_groups();
    let other_claim = adding(flow.claims(), json!({"_claim_names": {"address": "src1"}}));
    flow.userinfo_reply(json!({"sub": SUBJECT}));
    assert!(flow.finish_signed(other_claim).unwrap().groups.is_empty());
}

#[test]
fn reauthentication_adds_prompt_and_max_age() {
    let options = BeginOptions {
        reauthenticate: Some(SUBJECT.into()),
        data: None,
    };
    let flow = Flow::start(oidc(|_| {}), provider(), options);
    let parameters = query(&flow.begin.authorization_url);
    assert_eq!(parameters["prompt"], "login");
    assert_eq!(parameters["max_age"], "60");

    let login = flow
        .finish_signed(flow.claims().set_auth_time(Some(Utc::now())))
        .unwrap();
    assert!(login.reauthenticated);
    assert!(login.auth_time.is_some());
}

#[test]
fn reauthentication_of_another_person_is_refused() {
    let options = BeginOptions {
        reauthenticate: Some("the-signed-in-person".into()),
        data: None,
    };
    let flow = Flow::start(oidc(|_| {}), provider(), options);
    let someone_else = flow.claims().set_auth_time(Some(Utc::now()));
    assert_eq!(flow.finish_signed(someone_else).err(), Some(Error::WrongAccount));
}

#[test]
fn reauthentication_without_auth_time_is_refused() {
    let options = BeginOptions {
        reauthenticate: Some(SUBJECT.into()),
        data: None,
    };
    let flow = Flow::start(oidc(|_| {}), provider(), options);
    assert_eq!(
        flow.finish_signed(flow.claims()).err(),
        Some(Error::ReauthenticationNotProven)
    );
}

#[test]
fn old_auth_time_is_refused() {
    let options = BeginOptions {
        reauthenticate: Some(SUBJECT.into()),
        data: None,
    };
    let flow = Flow::start(oidc(|_| {}), provider(), options);
    let old = flow.claims().set_auth_time(Some(Utc::now() - TimeDelta::minutes(5)));
    assert_eq!(flow.finish_signed(old).err(), Some(Error::ReauthenticationNotProven));
}

#[test]
fn tolerates_a_missing_trailing_slash() {
    let issuer = "https://sso.example.test/realms/main/";
    let flow = Flow::start(oidc(|_| {}), provider_with(&discovery(issuer)), BeginOptions::default());
    let nonce = flow.claims().nonce().cloned();
    let login = flow
        .finish_signed(
            claims(issuer, CLIENT_ID, SUBJECT)
                .set_nonce(nonce)
                .set_email_verified(Some(true)),
        )
        .unwrap();
    assert_eq!(login.identity.issuer, issuer);
}

#[test]
fn another_issuer_in_discovery_is_refused() {
    let oidc = oidc(|_| {});
    let http = provider_with(&discovery("https://evil.example.test"));
    let result = block_on(oidc.begin(&http, "keycloak", CALLBACK, BeginOptions::default()));
    assert_eq!(result.err(), Some(Error::IssuerMismatch));
}

#[test]
fn insecure_endpoint_is_refused() {
    let mut document = discovery(ISSUER);
    document["token_endpoint"] = json!("http://sso.example.test/realms/main/token");
    let oidc = oidc(|_| {});
    let result = block_on(oidc.begin(&provider_with(&document), "keycloak", CALLBACK, BeginOptions::default()));
    assert_eq!(result.err(), Some(Error::InsecureUrl { step: Step::Discovery }));
}

#[test]
fn discovery_reads_only_the_fields_it_uses() {
    // Fields the crate does not use may be missing or invalid, and `null` is an absent field.
    let mut document = discovery(ISSUER);
    for unused in [
        "response_types_supported",
        "subject_types_supported",
        "id_token_signing_alg_values_supported",
    ] {
        document.as_object_mut().unwrap().remove(unused);
    }
    document["op_tos_uri"] = json!("");
    document["userinfo_endpoint"] = Value::Null;
    document["token_endpoint_auth_methods_supported"] = Value::Null;
    document["authorization_response_iss_parameter_supported"] = json!("true");
    let flow = Flow::start(oidc(|_| {}), provider_with(&document), BeginOptions::default());
    let login = flow.finish_signed(flow.claims().set_email(None)).unwrap();
    assert_eq!(login.identity.email, None, "no userinfo endpoint to ask");
    assert_eq!(flow.http.count(USERINFO), 0);
    assert!(flow.http.last(TOKEN).headers.contains_key("authorization"));

    // A field it uses must have the right type.
    let mut document = discovery(ISSUER);
    document["token_endpoint_auth_methods_supported"] = json!("client_secret_post");
    let http = provider_with(&document);
    let result = block_on(oidc(|_| {}).begin(&http, "keycloak", CALLBACK, BeginOptions::default()));
    assert_eq!(result.err(), Some(Error::Unreadable { step: Step::Discovery }));
}

#[test]
fn failed_discovery_is_retried_after_a_minute_only() {
    let oidc = oidc(|_| {});
    let http = MockHttp::new().reply(Method::GET, DISCOVERY, 503, "{}");
    let begin = || block_on(oidc.begin(&http, "keycloak", CALLBACK, BeginOptions::default())).err();
    assert!(matches!(begin(), Some(Error::Status { status: 503, .. })));
    assert!(matches!(
        begin(),
        Some(Error::Unreachable {
            step: Step::Discovery,
            ..
        })
    ));
    assert_eq!(http.count(DISCOVERY), 1);
}

#[test]
fn last_good_discovery_serves_while_the_provider_fails() {
    let flow = Flow::new();
    let Protocol::OpenIdConnect(discovery) = &flow.oidc.providers[0].protocol else {
        panic!("an OpenID Connect provider");
    };
    discovery.backdate(TimeDelta::hours(25));
    flow.http.set(Method::GET, DISCOVERY, 500, "{}");
    let begin = || {
        block_on(
            flow.oidc
                .begin(&flow.http, "keycloak", CALLBACK, BeginOptions::default()),
        )
    };
    assert!(begin().is_ok());
    assert!(begin().is_ok());
    assert_eq!(flow.http.count(DISCOVERY), 2, "asked again once, not on every sign-in");
}

#[test]
fn discovery_is_cached() {
    let flow = Flow::new();
    block_on(
        flow.oidc
            .begin(&flow.http, "keycloak", CALLBACK, BeginOptions::default()),
    )
    .unwrap();
    assert_eq!(flow.http.count(DISCOVERY), 1);
}

#[test]
fn begin_checks_the_provider_and_the_callback_url() {
    let oidc = oidc(|_| {});
    let http = provider();
    let begin = |provider: &str, url: &str| block_on(oidc.begin(&http, provider, url, BeginOptions::default())).err();
    assert_eq!(begin("other", CALLBACK), Some(Error::UnknownProvider));
    assert_eq!(
        begin("keycloak", "http://app.example.test/callback"),
        Some(Error::InvalidRedirectUrl)
    );
    assert_eq!(begin("keycloak", "/login/callback"), Some(Error::InvalidRedirectUrl));
    assert_eq!(
        begin("keycloak", &format!("{CALLBACK}?tenant=a")),
        Some(Error::InvalidRedirectUrl)
    );
    assert_eq!(
        begin("keycloak", &format!("{CALLBACK}?")),
        Some(Error::InvalidRedirectUrl)
    );
    assert_eq!(begin("keycloak", "http://localhost:8787/callback"), None);
}

#[test]
fn settings_are_checked() {
    let problem = |edit: &dyn Fn(&mut ProviderSettings)| {
        let mut provider = settings();
        edit(&mut provider);
        match Oidc::new(&OidcSettings {
            providers: vec![provider],
        }) {
            Err(Error::Settings { setting, .. }) => setting,
            _ => panic!("expected a settings error"),
        }
    };
    let too_long = "a".repeat(33);
    for name in ["", "Keycloak", "-keycloak", "key cloak", "key_cloak", too_long.as_str()] {
        assert_eq!(
            problem(&|provider| provider.name = name.into()),
            format!("auth.oidc.providers[{name}].name")
        );
    }
    let setting = |key: &str| format!("auth.oidc.providers[keycloak].{key}");
    assert_eq!(problem(&|provider| provider.issuer = None), setting("issuer"));
    assert_eq!(
        problem(&|provider| provider.issuer = Some("http://sso.example.test".into())),
        setting("issuer")
    );
    assert_eq!(
        problem(&|provider| provider.client_id = " ".into()),
        setting("client_id")
    );
    assert_eq!(
        problem(&|provider| provider.client_secret = None),
        setting("client_secret")
    );
    assert_eq!(
        problem(&|provider| provider.client_secret_file = Some("/run/secrets/keycloak".into())),
        setting("client_secret")
    );
    assert_eq!(
        problem(&|provider| {
            provider.client_secret = None;
            provider.client_secret_file = Some("/nonexistent/one-auth-secret".into());
        }),
        setting("client_secret_file")
    );
    assert_eq!(
        problem(&|provider| provider.scopes = Some(vec!["openid email".into()])),
        setting("scopes")
    );
    assert_eq!(
        problem(&|provider| provider.groups_claim = Some(" ".into())),
        setting("groups_claim")
    );
    assert_eq!(
        problem(&|provider| {
            provider.kind = ProviderKind::Github;
            provider.issuer = None;
            provider.groups_claim = Some("groups".into());
        }),
        setting("groups_claim")
    );

    let twice = Oidc::new(&OidcSettings {
        providers: vec![settings(), settings()],
    });
    assert!(matches!(
        twice,
        Err(Error::Settings {
            problem: "is used twice",
            ..
        })
    ));
}

#[test]
fn client_secret_is_read_from_a_file() {
    let path = std::env::temp_dir().join(format!("one-auth-test-secret-{}", std::process::id()));
    std::fs::write(&path, format!("{SECRET}\n")).unwrap();
    let flow = Flow::start(
        oidc(|provider| {
            provider.client_secret = None;
            provider.client_secret_file = Some(path.clone());
        }),
        provider(),
        BeginOptions::default(),
    );
    std::fs::remove_file(&path).unwrap();
    flow.finish_signed(flow.claims()).unwrap();
    let expected = format!("{CLIENT_ID}:{SECRET}");
    let authorization = flow.http.last(TOKEN).headers["authorization"]
        .to_str()
        .unwrap()
        .to_owned();
    assert_eq!(authorization, format!("Basic {}", base64_standard(&expected)));
}

#[test]
fn providers_are_listed_in_order() {
    let mut github = settings();
    github.name = "github".into();
    github.kind = ProviderKind::Github;
    github.issuer = None;
    github.label = None;
    let oidc = Oidc::new(&OidcSettings {
        providers: vec![settings(), github],
    })
    .unwrap();
    let listed: Vec<_> = oidc.providers().collect();
    assert_eq!(
        listed,
        vec![
            ProviderInfo {
                name: "keycloak",
                label: "Keycloak"
            },
            ProviderInfo {
                name: "github",
                label: "github"
            },
        ]
    );
    assert!(oidc.is_enabled());
    assert!(!Oidc::new(&OidcSettings::default()).unwrap().is_enabled());
}

#[test]
fn futures_are_send() {
    fn is_send<T: Send>(_: &T) {}
    let flow = Flow::new();
    let begin = flow
        .oidc
        .begin(&flow.http, "keycloak", CALLBACK, BeginOptions::default());
    is_send(&begin);
    let finish = flow.oidc.finish(&flow.http, "keycloak", flow.begin.pending.clone(), "");
    is_send(&finish);
    fn is_send_sync<T: Send + Sync>() {}
    is_send_sync::<Oidc>();
    is_send_sync::<crate::proxy::Proxy>();
}

/// Standard Base64, as in a Basic authorization header.
fn base64_standard(text: &str) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bytes = text.as_bytes();
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(ALPHABET[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

mod github_flow {
    use super::*;

    const AUTHORIZE: &str = "https://github.com/login/oauth/authorize";
    const TOKEN: &str = "https://github.com/login/oauth/access_token";
    const USER: &str = "https://api.github.com/user";
    const EMAILS: &str = "https://api.github.com/user/emails";
    const CALLBACK: &str = "https://app.example.test/login/oidc/github/callback";

    fn github_oidc(issuer: Option<&str>) -> Oidc {
        Oidc::new(&OidcSettings {
            providers: vec![ProviderSettings {
                name: "github".into(),
                kind: ProviderKind::Github,
                issuer: issuer.map(Into::into),
                client_id: "Ov23liExample".into(),
                client_secret: Some(Secret::new("github-s3cret")),
                client_secret_file: None,
                label: None,
                scopes: None,
                assume_email_verified: false,
                groups_claim: None,
            }],
        })
        .unwrap()
    }

    fn token_reply(http: &MockHttp, url: &str) {
        http.push(
            Method::POST,
            url,
            200,
            "application/json",
            r#"{"access_token":"gho_example","token_type":"bearer","scope":"user:email"}"#,
        );
    }

    #[test]
    fn github_identity_uses_numeric_id_and_primary_verified_email() {
        let oidc = github_oidc(None);
        let http = MockHttp::new()
            .reply(Method::GET, USER, 200, r#"{"id": 583231, "login": "octocat"}"#)
            .reply(
                Method::GET,
                EMAILS,
                200,
                r#"[{"email":"old@example.test","primary":false,"verified":true},
                    {"email":"Octo.Cat@Example.test","primary":true,"verified":true}]"#,
            );
        let begin = block_on(oidc.begin(&http, "github", CALLBACK, BeginOptions::default())).unwrap();
        let parameters = query(&begin.authorization_url);
        assert!(begin.authorization_url.starts_with(AUTHORIZE));
        assert_eq!(parameters["scope"], "user:email");
        assert_eq!(parameters["state"], begin.pending.state);
        assert_eq!(parameters["code_challenge_method"], "S256");
        assert!(begin.pending.nonce.is_none());

        token_reply(&http, TOKEN);
        let query = format!("state={}&code=gh-code", begin.pending.state);
        let login = block_on(oidc.finish(&http, "github", begin.pending, &query)).unwrap();
        assert_eq!(login.identity.issuer, "https://github.com");
        assert_eq!(login.identity.subject, "583231");
        assert_eq!(login.identity.email.as_deref(), Some("octo.cat@example.test"));
        assert!(login.identity.email_verified);
        assert_eq!(login.auth_time, None);
        assert!(login.groups.is_empty());

        let token_request = http.last(TOKEN);
        assert!(token_request.body.contains("client_secret=github-s3cret"));
        assert!(token_request.body.contains("code_verifier="));
        let user_request = http.last(USER);
        assert_eq!(user_request.headers["authorization"], "Bearer gho_example");
        assert_eq!(user_request.headers["user-agent"], "one-auth");
    }

    #[test]
    fn unverified_or_missing_email_is_not_verified() {
        let oidc = github_oidc(None);
        let http = MockHttp::new().reply(Method::GET, USER, 200, r#"{"id": 1}"#).reply(
            Method::GET,
            EMAILS,
            404,
            r#"{"message":"Not Found"}"#,
        );
        let begin = block_on(oidc.begin(&http, "github", CALLBACK, BeginOptions::default())).unwrap();
        token_reply(&http, TOKEN);
        let query = format!("state={}&code=gh-code", begin.pending.state);
        let login = block_on(oidc.finish(&http, "github", begin.pending, &query)).unwrap();
        assert_eq!(login.identity.email, None);
        assert!(!login.identity.email_verified);
    }

    #[test]
    fn github_error_with_a_success_status_is_a_refusal() {
        let oidc = github_oidc(None);
        let http = MockHttp::new();
        let begin = block_on(oidc.begin(&http, "github", CALLBACK, BeginOptions::default())).unwrap();
        http.push(
            Method::POST,
            TOKEN,
            200,
            "application/json",
            r#"{"error":"bad_verification_code","error_description":"The code passed is incorrect or expired."}"#,
        );
        let query = format!("state={}&code=gh-code", begin.pending.state);
        assert_eq!(
            block_on(oidc.finish(&http, "github", begin.pending, &query)).err(),
            Some(Error::TokenRefused {
                error: Some("bad_verification_code".into())
            })
        );
    }

    #[test]
    fn github_names_its_authorization_server_in_iss() {
        let oidc = github_oidc(None);
        let http = MockHttp::new()
            .reply(Method::GET, USER, 200, r#"{"id": 583231}"#)
            .reply(Method::GET, EMAILS, 200, "[]");
        token_reply(&http, TOKEN);
        let begin = |http: &MockHttp| block_on(oidc.begin(http, "github", CALLBACK, BeginOptions::default())).unwrap();

        let identity_issuer = begin(&http);
        let query = format!(
            "state={}&code=gh-code&iss=https%3A%2F%2Fgithub.com",
            identity_issuer.pending.state
        );
        let result = block_on(oidc.finish(&http, "github", identity_issuer.pending, &query));
        assert_eq!(result.err(), Some(Error::IssuerMismatch));

        let authorization_server = begin(&http);
        let query = format!(
            "state={}&code=gh-code&iss=https%3A%2F%2Fgithub.com%2Flogin%2Foauth",
            authorization_server.pending.state
        );
        let login = block_on(oidc.finish(&http, "github", authorization_server.pending, &query)).unwrap();
        assert_eq!(login.identity.issuer, "https://github.com");
    }

    #[test]
    fn github_refuses_reauthentication() {
        let options = BeginOptions {
            reauthenticate: Some("583231".into()),
            data: None,
        };
        let result = block_on(github_oidc(None).begin(&MockHttp::new(), "github", CALLBACK, options));
        assert_eq!(result.err(), Some(Error::ReauthenticationUnsupported));
    }

    #[test]
    fn github_enterprise_uses_api_v3() {
        let oidc = github_oidc(Some("https://github.example.test/"));
        let http = MockHttp::new()
            .reply(
                Method::GET,
                "https://github.example.test/api/v3/user",
                200,
                r#"{"id": 42}"#,
            )
            .reply(Method::GET, "https://github.example.test/api/v3/user/emails", 200, "[]");
        let begin = block_on(oidc.begin(&http, "github", CALLBACK, BeginOptions::default())).unwrap();
        assert!(
            begin
                .authorization_url
                .starts_with("https://github.example.test/login/oauth/authorize?")
        );
        token_reply(&http, "https://github.example.test/login/oauth/access_token");
        let query = format!("state={}&code=gh-code", begin.pending.state);
        let login = block_on(oidc.finish(&http, "github", begin.pending, &query)).unwrap();
        assert_eq!(login.identity.issuer, "https://github.example.test");
        assert_eq!(login.identity.subject, "42");
    }
}
