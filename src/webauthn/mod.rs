//! Security keys and passkeys: the server side of WebAuthn registration and sign-in. Accounts,
//! storage of credentials and pending ceremonies, and sessions stay in the application.
//!
//! Start a ceremony, hand its [`Ceremony::options`] to `navigator.credentials.create()` or
//! `get()`, and finish with the JSON the browser posted back. Behind the `webauthn` feature, and
//! not available on `wasm32-unknown-unknown`: the verification reads the system clock.

use base64::Engine;
use base64::prelude::BASE64_URL_SAFE_NO_PAD;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;
use webauthn_rs_core::WebauthnCore;
use webauthn_rs_core::error::WebauthnError;
use webauthn_rs_core::proto::{
    AttestationConveyancePreference, AuthenticationState, COSEAlgorithm, Credential, PublicKeyCredential,
    PublicKeyCredentialDescriptor, RegisterPublicKeyCredential, RegistrationState, ResidentKeyRequirement,
    UserVerificationPolicy,
};

use crate::Error;
use crate::settings::WebAuthnSettings;

#[cfg(test)]
mod test_authenticator;
#[cfg(test)]
mod tests;

const SECONDS: i64 = 300;
const RECORD_VERSION: u8 = 1;
// The most a credential ID may take, in bytes (WebAuthn, registration).
const MAX_ID_BYTES: usize = 1023;

/// The WebAuthn relying party of an application.
pub struct WebAuthn {
    core: WebauthnCore,
    origins: Vec<String>,
}

/// The account a credential is registered for.
#[derive(Clone, Copy)]
pub struct User<'a> {
    /// Up to 64 random bytes, the same for all the account's credentials. Never an email address
    /// or a readable identifier: authenticators keep it.
    pub handle: &'a [u8],
    /// Shown by the authenticator to tell accounts apart, such as the email address.
    pub name: &'a str,
    /// The person's name.
    pub display_name: &'a str,
}

/// A started ceremony.
pub struct Ceremony {
    /// For `navigator.credentials.create()` or `get()`, as JSON.
    pub options: Value,
    /// What the response must be checked against.
    pub pending: PendingCeremony,
}

/// A ceremony waiting for its response.
///
/// It is a secret, valid for 5 minutes and used once. Keep it server-side, under a random key
/// carried by a `__Host-` cookie, and delete it in the same step that reads it: sealed in the
/// cookie itself, it could be replayed.
#[derive(Clone, Serialize, Deserialize)]
pub struct PendingCeremony {
    started_at: i64,
    state: State,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum State {
    Registration {
        user_handle: Vec<u8>,
        excluded: Vec<Vec<u8>>,
        state: Box<RegistrationState>,
    },
    SecondFactor {
        user_handle: Vec<u8>,
        credentials: Vec<Vec<u8>>,
        state: Box<AuthenticationState>,
    },
    Passwordless {
        state: Box<AuthenticationState>,
    },
}

/// A credential to store with the account, as it is: serialize it, and give it back to
/// [`WebAuthn::finish_authentication`].
#[derive(Clone, Serialize, Deserialize)]
pub struct CredentialRecord {
    version: u8,
    user_handle: Vec<u8>,
    credential: Credential,
}

impl CredentialRecord {
    /// The credential ID. Index records by it, and refuse to store one that any account already
    /// has: nothing else makes it unique.
    pub fn id(&self) -> &[u8] {
        &self.credential.cred_id
    }

    /// The user handle it was registered with.
    pub fn user_handle(&self) -> &[u8] {
        &self.user_handle
    }

    /// Whether the person was verified when registering it: only then may it sign in without a
    /// password.
    pub fn user_verified(&self) -> bool {
        self.credential.user_verified
    }

    /// The signature counter at its last use.
    pub fn sign_count(&self) -> u32 {
        self.credential.counter
    }
}

/// The credential a sign-in response claims, not verified yet.
pub struct Claimed {
    /// The credential ID, to find its record.
    pub credential_id: Vec<u8>,
    /// The user handle, always sent for a discoverable credential.
    pub user_handle: Option<Vec<u8>>,
}

impl WebAuthn {
    /// Checks the settings.
    pub fn new(settings: &WebAuthnSettings) -> Result<Self, Error> {
        let rp_id = settings.rp_id.as_str();
        if !matches!(url::Host::parse(rp_id), Ok(url::Host::Domain(domain)) if domain == rp_id) {
            return Err(Error::settings(
                "auth.local.webauthn.rp_id",
                "must be a domain name, such as example.com",
            ));
        }
        if settings.origins.is_empty() {
            return Err(Error::settings("auth.local.webauthn.origins", "is missing"));
        }
        let origins = settings
            .origins
            .iter()
            .map(|origin| parse_origin(origin))
            .collect::<Option<Vec<_>>>()
            .ok_or_else(|| {
                Error::settings(
                    "auth.local.webauthn.origins",
                    "must only hold HTTPS origins, or HTTP to localhost, without a path",
                )
            })?;
        let name = settings.rp_name.as_deref().unwrap_or(rp_id);
        Ok(Self {
            core: WebauthnCore::new_unsafe_experts_only(
                name,
                rp_id,
                origins,
                std::time::Duration::from_secs(SECONDS as u64),
                Some(false),
                Some(false),
            ),
            origins: settings.origins.clone(),
        })
    }

    /// Asks for a new credential. `existing`, the account's records, are not registered twice.
    pub fn start_registration(&self, user: &User, existing: &[CredentialRecord]) -> Result<Ceremony, Error> {
        let builder = self
            .core
            .new_challenge_register_builder(user.handle, user.name, user.display_name)
            .map_err(cannot_start)?
            .user_verification_policy(UserVerificationPolicy::Preferred)
            .credential_algorithms(vec![COSEAlgorithm::ES256, COSEAlgorithm::RS256])
            .attestation(AttestationConveyancePreference::None);
        let (mut challenge, state) = self.core.generate_challenge_register(builder).map_err(cannot_start)?;
        // The crate only asks for "required" or "discouraged": a discoverable credential is
        // preferred, so that older keys stay usable as a second factor.
        if let Some(selection) = challenge.public_key.authenticator_selection.as_mut() {
            selection.resident_key = Some(ResidentKeyRequirement::Preferred);
        }
        // Checked at the end by this module: the crate would give the wrong reason.
        let excluded = existing
            .iter()
            .map(|record| record.credential.cred_id.clone())
            .collect();
        challenge.public_key.exclude_credentials = Some(
            existing
                .iter()
                .map(|record| PublicKeyCredentialDescriptor {
                    type_: "public-key".to_owned(),
                    id: record.credential.cred_id.clone(),
                    transports: record.credential.transports.clone(),
                })
                .collect(),
        );
        ceremony(
            &challenge.public_key,
            State::Registration {
                user_handle: user.handle.to_vec(),
                excluded,
                state: Box::new(state),
            },
        )
    }

    /// Verifies the new credential, and returns the record to store.
    pub fn finish_registration(&self, pending: PendingCeremony, response: &str) -> Result<CredentialRecord, Error> {
        let State::Registration {
            user_handle,
            excluded,
            state,
        } = pending.state
        else {
            return Err(invalid("the response is for another ceremony"));
        };
        check_age(pending.started_at)?;
        let response: RegisterPublicKeyCredential = parse(response)?;
        check_identifier(&response.id, &response.raw_id, &response.type_)?;
        let credential = self
            .core
            .register_credential(&response, &state, None)
            .map_err(refused)?;
        self.check_frame(response.response.client_data_json.as_ref())?;
        // The crate stores the attested ID whatever the response announces.
        if credential.cred_id != response.raw_id || credential.cred_id.len() > MAX_ID_BYTES {
            return Err(malformed());
        }
        if excluded.contains(&response.raw_id) {
            return Err(invalid("the credential is already registered"));
        }
        Ok(CredentialRecord {
            version: RECORD_VERSION,
            user_handle,
            credential,
        })
    }

    /// Asks for one of these credentials, as a second factor of a known account.
    pub fn start_authentication(&self, records: &[CredentialRecord]) -> Result<Ceremony, Error> {
        let user_handle = match records.first() {
            Some(first) if records.iter().all(|record| record.user_handle == first.user_handle) => {
                first.user_handle.clone()
            }
            _ => return Err(invalid("the credential is not one of the account's")),
        };
        let credentials: Vec<Credential> = records.iter().map(|record| record.credential.clone()).collect();
        let listed = credentials
            .iter()
            .map(|credential| credential.cred_id.clone())
            .collect();
        let (challenge, state) = self.challenge(credentials, UserVerificationPolicy::Preferred)?;
        ceremony(
            &challenge,
            State::SecondFactor {
                user_handle,
                credentials: listed,
                state: Box::new(state),
            },
        )
    }

    /// Asks for any discoverable credential, to sign in without a password.
    pub fn start_passwordless(&self) -> Result<Ceremony, Error> {
        let (challenge, state) = self.challenge(Vec::new(), UserVerificationPolicy::Required)?;
        ceremony(&challenge, State::Passwordless { state: Box::new(state) })
    }

    /// The credential a sign-in response claims, to find its record before
    /// [`finish_authentication`](Self::finish_authentication).
    pub fn identify(&self, response: &str) -> Result<Claimed, Error> {
        let response = assertion(response)?;
        Ok(Claimed {
            credential_id: response.raw_id,
            user_handle: response.response.user_handle,
        })
    }

    /// Verifies a sign-in with the stored record of the credential it names, and returns the
    /// record to store instead.
    pub fn finish_authentication(
        &self,
        pending: PendingCeremony,
        response: &str,
        mut record: CredentialRecord,
    ) -> Result<CredentialRecord, Error> {
        let (listed, mut state) = match pending.state {
            State::SecondFactor {
                user_handle,
                credentials,
                state,
            } => (Some((user_handle, credentials)), state),
            State::Passwordless { state } => (None, state),
            State::Registration { .. } => return Err(invalid("the response is for another ceremony")),
        };
        check_age(pending.started_at)?;
        if record.version != RECORD_VERSION {
            return Err(invalid("the stored credential cannot be read"));
        }
        let response = assertion(response)?;
        let passwordless = listed.is_none();
        let stranger = || invalid("the credential is not one of the account's");
        // The record comes from the application's lookup: an ID stored twice must not let another
        // account's key answer for this one.
        if response.raw_id != record.credential.cred_id
            || listed
                .is_some_and(|(account, listed)| record.user_handle != account || !listed.contains(&response.raw_id))
        {
            return Err(stranger());
        }
        // Whoever steals a key without a PIN could set one: only a credential whose owner was
        // verified when registering it may replace the password.
        if passwordless && !record.credential.user_verified {
            return Err(invalid("the credential was registered without verification"));
        }
        match &response.response.user_handle {
            None if passwordless => return Err(stranger()),
            Some(handle) if *handle != record.user_handle => return Err(stranger()),
            _ => {}
        }
        let mut credential = record.credential.clone();
        if !passwordless {
            // The crate asks for verification at every use of a credential registered with it. As
            // a second factor the password already stands for what the person knows.
            credential.user_verified = false;
        }
        state.set_allowed_credentials(vec![credential]);
        let result = self.core.authenticate_credential(&response, &state).map_err(refused)?;
        self.check_frame(response.response.client_data_json.as_ref())?;
        record.credential.counter = result.counter();
        record.credential.backup_state = result.backup_state();
        Ok(record)
    }

    /// What the crate leaves out or checks loosely: the origin is one of the list, to the letter,
    /// and no frame of another origin asked.
    fn check_frame(&self, client_data_json: &[u8]) -> Result<(), Error> {
        let client: Value = serde_json::from_slice(client_data_json).map_err(|_| malformed())?;
        if client["crossOrigin"] == Value::Bool(true) || !client["topOrigin"].is_null() {
            return Err(invalid("cross-origin use is refused"));
        }
        let listed = client["origin"]
            .as_str()
            .is_some_and(|origin| self.origins.iter().any(|one| one == origin));
        if !listed {
            return Err(invalid("the origin is not allowed"));
        }
        Ok(())
    }

    fn challenge(
        &self,
        credentials: Vec<Credential>,
        policy: UserVerificationPolicy,
    ) -> Result<(Value, AuthenticationState), Error> {
        let builder = self
            .core
            .new_challenge_authenticate_builder(credentials, Some(policy))
            .map_err(cannot_start)?;
        let (challenge, state) = self
            .core
            .generate_challenge_authenticate(builder)
            .map_err(cannot_start)?;
        let options = serde_json::to_value(&challenge.public_key).map_err(|_| invalid(CANNOT_START))?;
        Ok((options, state))
    }
}

const CANNOT_START: &str = "the ceremony cannot be started";

fn ceremony(options: &impl Serialize, state: State) -> Result<Ceremony, Error> {
    Ok(Ceremony {
        options: serde_json::to_value(options).map_err(|_| invalid(CANNOT_START))?,
        pending: PendingCeremony {
            started_at: Utc::now().timestamp(),
            state,
        },
    })
}

fn check_age(started_at: i64) -> Result<(), Error> {
    if Utc::now().timestamp() - started_at > SECONDS {
        return Err(Error::CeremonyExpired);
    }
    Ok(())
}

fn parse<T: for<'de> Deserialize<'de>>(response: &str) -> Result<T, Error> {
    serde_json::from_str(response).map_err(|_| malformed())
}

fn assertion(response: &str) -> Result<PublicKeyCredential, Error> {
    let response: PublicKeyCredential = parse(response)?;
    check_identifier(&response.id, &response.raw_id, &response.type_)?;
    Ok(response)
}

fn check_identifier(id: &str, raw_id: &[u8], kind: &str) -> Result<(), Error> {
    if raw_id.is_empty() || BASE64_URL_SAFE_NO_PAD.encode(raw_id) != id || kind != "public-key" {
        return Err(malformed());
    }
    Ok(())
}

fn parse_origin(origin: &str) -> Option<Url> {
    let url = Url::parse(origin).ok()?;
    let secure = url.scheme() == "https" || (url.scheme() == "http" && url.host_str() == Some("localhost"));
    (secure && url.origin().ascii_serialization() == origin).then_some(url)
}

fn invalid(reason: &'static str) -> Error {
    Error::InvalidCredential { reason }
}

fn malformed() -> Error {
    invalid("the response is malformed")
}

fn cannot_start(_: WebauthnError) -> Error {
    invalid(CANNOT_START)
}

/// The crate's errors, in the words shared with the Node package.
fn refused(error: WebauthnError) -> Error {
    use WebauthnError as E;
    invalid(match error {
        E::InvalidClientDataType => "the response is for another ceremony",
        E::MismatchedChallenge => "the challenge does not match",
        E::InvalidRPOrigin => "the origin is not allowed",
        E::CredentialCrossOrigin => "cross-origin use is refused",
        E::InvalidRPIDHash => "the relying party ID does not match",
        E::UserNotPresent => "the person was not present",
        E::UserNotVerified => "the person was not verified",
        E::CredentialAlteredAlgFromRequest => "the algorithm is not allowed",
        E::AuthenticationFailure | E::SignatureInvalid => "the signature is invalid",
        E::CredentialPossibleCompromise => "the signature counter did not increase",
        E::CredentialNotFound => "the credential is not one of the account's",
        _ => "the response is malformed",
    })
}
