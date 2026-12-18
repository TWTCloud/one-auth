//! Sign-in against a real Keycloak, as the `keycloak` job of `.github/workflows/ci.yml` runs it:
//! Keycloak on `localhost:8080` with the realm of `keycloak/one-auth-realm.json`, then
//! `cargo test -p one-auth-e2e -- --ignored`.

use one_auth::Error;
use one_auth::oidc::{BeginOptions, PendingLogin};
use one_auth_e2e::{Browser, CALLBACK, ISSUER, http, oidc};

const ALICE: (&str, &str) = ("alice", "alice-e2e-password");
const MALLORY: (&str, &str) = ("mallory", "mallory-e2e-password");

/// Keycloak does not promise an order.
fn sorted(mut groups: Vec<String>) -> Vec<String> {
    groups.sort();
    groups
}

fn with_state(query: &str, state: &str) -> String {
    let pairs = url::form_urlencoded::parse(query.as_bytes()).map(|(name, value)| {
        let value = if name == "state" {
            state.to_owned()
        } else {
            value.into_owned()
        };
        (name.into_owned(), value)
    });
    url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish()
}

#[tokio::test]
#[ignore = "needs Keycloak on localhost:8080, as in CI"]
async fn signs_in_with_keycloak() {
    let (oidc, http, browser) = (oidc(), http(), Browser::new());
    let options = BeginOptions {
        reauthenticate: None,
        data: Some("invitation-token".into()),
    };
    let begin = oidc.begin(&http, "keycloak", CALLBACK, options).await.unwrap();
    let query = browser.sign_in(&begin.authorization_url, ALICE.0, ALICE.1).await;
    assert!(
        query.contains("iss="),
        "Keycloak names itself in the callback (RFC 9207)"
    );

    let login = oidc.finish(&http, "keycloak", begin.pending, &query).await.unwrap();
    assert_eq!(login.identity.issuer, ISSUER);
    assert!(!login.identity.subject.is_empty());
    assert_eq!(login.identity.email.as_deref(), Some("alice@example.test"));
    assert!(login.identity.email_verified);
    assert!(login.auth_time.is_some());
    assert!(!login.reauthenticated);
    assert_eq!(login.data.as_deref(), Some("invitation-token"));
    // The client's mapper puts them in the ID token only, with full paths.
    assert_eq!(sorted(login.groups), ["/admins/pxe", "/operators"]);
}

#[tokio::test]
#[ignore = "needs Keycloak on localhost:8080, as in CI"]
async fn a_person_in_no_group_has_no_groups() {
    let (oidc, http, browser) = (oidc(), http(), Browser::new());
    let begin = oidc
        .begin(&http, "keycloak", CALLBACK, BeginOptions::default())
        .await
        .unwrap();
    let query = browser.sign_in(&begin.authorization_url, MALLORY.0, MALLORY.1).await;
    let login = oidc.finish(&http, "keycloak", begin.pending, &query).await.unwrap();
    assert!(login.groups.is_empty());
}

#[tokio::test]
#[ignore = "needs Keycloak on localhost:8080, as in CI"]
async fn reads_the_email_and_groups_from_userinfo() {
    let (oidc, http, browser) = (oidc(), http(), Browser::new());
    let begin = oidc
        .begin(&http, "keycloak-userinfo", CALLBACK, BeginOptions::default())
        .await
        .unwrap();
    let query = browser.sign_in(&begin.authorization_url, ALICE.0, ALICE.1).await;
    let login = oidc
        .finish(&http, "keycloak-userinfo", begin.pending, &query)
        .await
        .unwrap();
    assert_eq!(login.identity.email.as_deref(), Some("alice@example.test"));
    assert!(login.identity.email_verified);
    // This client's mapper puts them at userinfo only, with short names, under `memberOf`.
    assert_eq!(sorted(login.groups), ["operators", "pxe"]);
}

#[tokio::test]
#[ignore = "needs Keycloak on localhost:8080, as in CI"]
async fn refuses_a_callback_from_another_browser() {
    let (oidc, http) = (oidc(), http());
    let victim = oidc
        .begin(&http, "keycloak", CALLBACK, BeginOptions::default())
        .await
        .unwrap();
    let attacker = oidc
        .begin(&http, "keycloak", CALLBACK, BeginOptions::default())
        .await
        .unwrap();
    let attacker_callback = Browser::new()
        .sign_in(&attacker.authorization_url, MALLORY.0, MALLORY.1)
        .await;
    // The victim's browser opens the attacker's callback link: its cookie leads to its own
    // pending login, whose state differs.
    let result = oidc.finish(&http, "keycloak", victim.pending, &attacker_callback).await;
    assert_eq!(result.err(), Some(Error::StateMismatch));
}

#[tokio::test]
#[ignore = "needs Keycloak on localhost:8080, as in CI"]
async fn refuses_a_forged_state() {
    let (oidc, http, browser) = (oidc(), http(), Browser::new());
    let begin = oidc
        .begin(&http, "keycloak", CALLBACK, BeginOptions::default())
        .await
        .unwrap();
    let query = browser.sign_in(&begin.authorization_url, ALICE.0, ALICE.1).await;
    let result = oidc
        .finish(&http, "keycloak", begin.pending, &with_state(&query, "forged"))
        .await;
    assert_eq!(result.err(), Some(Error::StateMismatch));
}

#[tokio::test]
#[ignore = "needs Keycloak on localhost:8080, as in CI"]
async fn refuses_a_replayed_callback() {
    let (oidc, http, browser) = (oidc(), http(), Browser::new());
    let begin = oidc
        .begin(&http, "keycloak", CALLBACK, BeginOptions::default())
        .await
        .unwrap();
    let stored = serde_json::to_string(&begin.pending).unwrap();
    let query = browser.sign_in(&begin.authorization_url, ALICE.0, ALICE.1).await;
    oidc.finish(&http, "keycloak", begin.pending, &query).await.unwrap();

    // An application that failed to delete the pending login still cannot use the code twice.
    let replayed: PendingLogin = serde_json::from_str(&stored).unwrap();
    let result = oidc.finish(&http, "keycloak", replayed, &query).await;
    assert_eq!(
        result.err(),
        Some(Error::TokenRefused {
            error: Some("invalid_grant".into())
        })
    );
}

#[tokio::test]
#[ignore = "needs Keycloak on localhost:8080, as in CI"]
async fn refuses_a_tampered_nonce() {
    let (oidc, http, browser) = (oidc(), http(), Browser::new());
    let begin = oidc
        .begin(&http, "keycloak", CALLBACK, BeginOptions::default())
        .await
        .unwrap();
    let query = browser.sign_in(&begin.authorization_url, ALICE.0, ALICE.1).await;
    let mut stored = serde_json::to_value(&begin.pending).unwrap();
    stored["nonce"] = "tampered".into();
    let tampered: PendingLogin = serde_json::from_value(stored).unwrap();
    let result = oidc.finish(&http, "keycloak", tampered, &query).await;
    assert_eq!(
        result.err(),
        Some(Error::InvalidIdToken {
            reason: "the nonce does not match"
        })
    );
}

#[tokio::test]
#[ignore = "needs Keycloak on localhost:8080, as in CI"]
async fn reauthenticates_with_prompt_login() {
    let (oidc, http, browser) = (oidc(), http(), Browser::new());
    let first = oidc
        .begin(&http, "keycloak", CALLBACK, BeginOptions::default())
        .await
        .unwrap();
    let query = browser.sign_in(&first.authorization_url, ALICE.0, ALICE.1).await;
    let alice = oidc
        .finish(&http, "keycloak", first.pending, &query)
        .await
        .unwrap()
        .identity;

    // Signed in at Keycloak, the browser comes straight back without a reauthentication request.
    let again = oidc
        .begin(&http, "keycloak", CALLBACK, BeginOptions::default())
        .await
        .unwrap();
    let query = browser.single_sign_on(&again.authorization_url).await;
    oidc.finish(&http, "keycloak", again.pending, &query).await.unwrap();

    // With one, Keycloak shows its form again, and the new auth_time proves it.
    let options = BeginOptions {
        reauthenticate: Some(alice.subject),
        data: None,
    };
    let reauthentication = oidc.begin(&http, "keycloak", CALLBACK, options).await.unwrap();
    let query = browser
        .sign_in(&reauthentication.authorization_url, ALICE.0, ALICE.1)
        .await;
    let login = oidc
        .finish(&http, "keycloak", reauthentication.pending, &query)
        .await
        .unwrap();
    assert!(login.reauthenticated);
}

#[tokio::test]
#[ignore = "needs Keycloak on localhost:8080, as in CI"]
async fn refuses_reauthentication_by_another_person() {
    let (oidc, http) = (oidc(), http());
    let first = oidc
        .begin(&http, "keycloak", CALLBACK, BeginOptions::default())
        .await
        .unwrap();
    let query = Browser::new().sign_in(&first.authorization_url, ALICE.0, ALICE.1).await;
    let alice = oidc
        .finish(&http, "keycloak", first.pending, &query)
        .await
        .unwrap()
        .identity;

    // Someone using Alice's session asks for a sensitive change, then signs in as themselves.
    let options = BeginOptions {
        reauthenticate: Some(alice.subject),
        data: None,
    };
    let reauthentication = oidc.begin(&http, "keycloak", CALLBACK, options).await.unwrap();
    let query = Browser::new()
        .sign_in(&reauthentication.authorization_url, MALLORY.0, MALLORY.1)
        .await;
    let result = oidc.finish(&http, "keycloak", reauthentication.pending, &query).await;
    assert_eq!(result.err(), Some(Error::WrongAccount));
}
