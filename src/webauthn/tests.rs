//! The ceremonies shared with the Node package (`parity/webauthn.json`).

use serde_json::{Value, json};

use super::test_authenticator::Authenticator;
use super::{CredentialRecord, PendingCeremony, User, WebAuthn};
use crate::Error;
use crate::settings::WebAuthnSettings;

const SCENARIOS: &str = include_str!("../../parity/webauthn.json");
const RP_ID: &str = "example.test";
const ORIGIN: &str = "https://app.example.test";
const HANDLE: [u8; 32] = [7; 32];
const USER: User = User {
    handle: &HANDLE,
    name: "jane.doe@example.test",
    display_name: "Jane Doe",
};

fn settings(rp_id: &str, origins: &[&str]) -> WebAuthnSettings {
    WebAuthnSettings {
        rp_id: rp_id.to_owned(),
        rp_name: Some("Example".to_owned()),
        origins: origins.iter().map(|origin| (*origin).to_owned()).collect(),
    }
}

fn webauthn() -> WebAuthn {
    WebAuthn::new(&settings(RP_ID, &[ORIGIN])).unwrap()
}

fn register(webauthn: &WebAuthn, authenticator: &mut Authenticator) -> Result<CredentialRecord, Error> {
    let ceremony = webauthn.start_registration(&USER, &[])?;
    let response = authenticator.create(&ceremony.options, &Value::Null);
    webauthn.finish_registration(ceremony.pending, &response)
}

fn aged(mut pending: PendingCeremony, scenario: &Value) -> PendingCeremony {
    pending.started_at -= scenario["pending"]["age"].as_i64().unwrap_or(0);
    pending
}

/// Runs a scenario: the record it leads to, and the credential ID the response named.
fn run(scenario: &Value) -> Result<(CredentialRecord, Vec<u8>), Error> {
    let webauthn = webauthn();
    let mut authenticator = Authenticator::new(
        ORIGIN,
        scenario["key"]["user_verification"].as_bool().unwrap_or(true),
        scenario["key"]["algorithm"].as_str().unwrap_or("ES256"),
    );
    let change = &scenario["response"];
    let raw = change["raw"].as_str().map(str::to_owned);
    let swapped = scenario["pending"]["swapped"] == true;
    let kind = scenario["ceremony"].as_str().unwrap();

    if kind == "registration" {
        let ceremony = webauthn.start_registration(&USER, &[])?;
        let mut response = raw.unwrap_or_else(|| authenticator.create(&ceremony.options, change));
        if change["claimed_id"] == "other" {
            let mut claimed: Value = serde_json::from_str(&response).unwrap();
            claimed["id"] = json!(base64_url(&[9; 32]));
            claimed["rawId"] = claimed["id"].clone();
            response = claimed.to_string();
        }
        let pending = if swapped {
            webauthn.start_passwordless()?.pending
        } else {
            ceremony.pending
        };
        let record = webauthn.finish_registration(aged(pending, scenario), &response)?;
        let id = record.id().to_vec();
        return Ok((record, id));
    }

    let mut stored = register(&webauthn, &mut authenticator)?;
    if let Some(counter) = scenario["stored_counter"].as_u64() {
        stored.credential.counter = counter as u32;
    }
    let mut listed = stored.clone();
    let mut answer = None;
    if change["unlisted"] == true {
        listed = register(&webauthn, &mut authenticator)?;
        answer = Some(base64_url(stored.id()));
    }
    let ceremony = if kind == "passwordless" {
        webauthn.start_passwordless()?
    } else {
        webauthn.start_authentication(&[listed])?
    };
    let response = match &raw {
        Some(raw) => raw.clone(),
        None => authenticator.get(&ceremony.options, change, answer.as_deref()),
    };
    let pending = if swapped {
        webauthn.start_registration(&USER, &[])?.pending
    } else {
        ceremony.pending
    };
    let claimed = match raw {
        Some(_) => Vec::new(),
        None => webauthn.identify(&response)?.credential_id,
    };
    if scenario["stored_user_handle"] == "other" {
        stored.user_handle = [8; 32].to_vec();
    }
    let record = webauthn.finish_authentication(aged(pending, scenario), &response, stored)?;
    Ok((record, claimed))
}

fn base64_url(bytes: &[u8]) -> String {
    use base64::Engine;
    base64::prelude::BASE64_URL_SAFE_NO_PAD.encode(bytes)
}

fn mismatch(scenario: &Value) -> Option<String> {
    let name = scenario["name"].as_str().unwrap();
    let expected = &scenario["expect"];
    let got = match run(scenario) {
        Ok((record, claimed)) => {
            let as_expected = expected["ok"] == true
                && record.id() == claimed
                && record.user_handle() == HANDLE
                && expected["user_verified"]
                    .as_bool()
                    .is_none_or(|verified| verified == record.user_verified())
                && expected["sign_count"]
                    .as_u64()
                    .is_none_or(|count| count == u64::from(record.sign_count()));
            (!as_expected).then(|| "a record".to_owned())
        }
        Err(error) => {
            let (code, reason) = match error {
                Error::InvalidCredential { reason } => ("invalid_credential", Some(reason)),
                Error::CeremonyExpired => ("ceremony_expired", None),
                ref other => return Some(format!("{name}: {other}")),
            };
            let as_expected = expected["error"] == code && expected["reason"].as_str() == reason;
            (!as_expected).then(|| error.to_string())
        }
    };
    got.map(|got| format!("{name}: expected {expected}, got {got}"))
}

#[test]
fn every_scenario() {
    let file: Value = serde_json::from_str(SCENARIOS).expect("valid JSON");
    let scenarios = file["scenarios"].as_array().expect("a list of scenarios");
    let mismatches: Vec<String> = scenarios.iter().filter_map(mismatch).collect();
    assert!(
        mismatches.is_empty(),
        "{} of {} scenarios differ:\n{}",
        mismatches.len(),
        scenarios.len(),
        mismatches.join("\n")
    );
}

#[test]
fn asks_for_a_discoverable_credential_and_prefers_verification() {
    let webauthn = webauthn();
    let record = register(&webauthn, &mut Authenticator::new(ORIGIN, true, "ES256")).unwrap();
    let id = base64_url(record.id());

    let registration = webauthn
        .start_registration(&USER, std::slice::from_ref(&record))
        .unwrap()
        .options;
    assert_eq!(registration["rp"]["id"], RP_ID);
    assert_eq!(registration["rp"]["name"], "Example");
    assert_eq!(registration["user"]["id"], base64_url(&HANDLE));
    assert_eq!(registration["attestation"], "none");
    assert_eq!(registration["authenticatorSelection"]["residentKey"], "preferred");
    assert_eq!(registration["authenticatorSelection"]["userVerification"], "preferred");
    let algorithms: Vec<i64> = registration["pubKeyCredParams"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|param| param["alg"].as_i64())
        .collect();
    assert_eq!(algorithms, [-7, -257]);
    assert_eq!(registration["excludeCredentials"][0]["id"], id.as_str());

    let second = webauthn.start_authentication(&[record]).unwrap().options;
    assert_eq!(second["rpId"], RP_ID);
    assert_eq!(second["userVerification"], "preferred");
    assert_eq!(second["allowCredentials"][0]["id"], id.as_str());

    let passwordless = webauthn.start_passwordless().unwrap().options;
    assert_eq!(passwordless["userVerification"], "required");
    assert_eq!(passwordless["allowCredentials"].as_array().map_or(0, Vec::len), 0);
}

#[test]
fn refuses_a_second_factor_across_accounts() {
    let webauthn = webauthn();
    let mut authenticator = Authenticator::new(ORIGIN, true, "ES256");
    let mine = register(&webauthn, &mut authenticator).unwrap();
    let mut theirs = register(&webauthn, &mut authenticator).unwrap();
    theirs.user_handle = [8; 32].to_vec();
    assert!(matches!(
        webauthn.start_authentication(&[mine, theirs]),
        Err(Error::InvalidCredential {
            reason: "the credential is not one of the account's"
        })
    ));
}

#[test]
fn refuses_a_credential_already_registered() {
    let webauthn = webauthn();
    let mut authenticator = Authenticator::new(ORIGIN, true, "ES256");
    let record = register(&webauthn, &mut authenticator).unwrap();
    let ceremony = webauthn
        .start_registration(&USER, std::slice::from_ref(&record))
        .unwrap();
    let response = authenticator.create(&ceremony.options, &json!({ "credential_id": base64_url(record.id()) }));
    assert!(matches!(
        webauthn.finish_registration(ceremony.pending, &response),
        Err(Error::InvalidCredential {
            reason: "the credential is already registered"
        })
    ));
}

#[test]
fn each_ceremony_has_its_own_challenge() {
    let webauthn = webauthn();
    let first = webauthn.start_passwordless().unwrap();
    let second = webauthn.start_passwordless().unwrap();
    let challenge = first.options["challenge"].as_str().unwrap();
    // 32 bytes of base64url without padding.
    assert_eq!(challenge.len(), 43);
    assert_ne!(first.options["challenge"], second.options["challenge"]);
}

#[test]
fn refuses_bad_settings() {
    let refused = |rp_id: &str, origins: &[&str], setting: &str| match WebAuthn::new(&settings(rp_id, origins)) {
        Err(Error::Settings { setting: got, .. }) => assert_eq!(got, setting, "{rp_id} {origins:?}"),
        _ => panic!("{rp_id} {origins:?} was accepted"),
    };
    for rp_id in [
        "",
        "https://example.test",
        "example.test:443",
        "example.test/a",
        "192.0.2.1",
        "Example.test",
    ] {
        refused(rp_id, &[ORIGIN], "auth.local.webauthn.rp_id");
    }
    let bad_origins: [&[&str]; 5] = [
        &[],
        &["app.example.test"],
        &["http://app.example.test"],
        &["https://app.example.test/"],
        &["https://app.example.test/path"],
    ];
    for origins in bad_origins {
        refused(RP_ID, origins, "auth.local.webauthn.origins");
    }
    assert!(WebAuthn::new(&settings("localhost", &["http://localhost:54322"])).is_ok());
    // An origin outside the relying party ID works in browsers through Related Origin Requests.
    assert!(WebAuthn::new(&settings(RP_ID, &[ORIGIN, "https://other.example"])).is_ok());
}
