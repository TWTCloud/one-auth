//! A software authenticator for the tests: it answers the options of a ceremony as a browser and
//! its security key would, changed as a scenario says.

use base64::Engine;
use base64::prelude::BASE64_URL_SAFE_NO_PAD;
use openidconnect::PrivateSigningKey;
use openidconnect::core::{CoreJwsSigningAlgorithm, CoreRsaPrivateSigningKey};
use p256::ecdsa::signature::Signer;
use rand::Rng;
use serde_json::{Value, json};
use webauthn_rs_core::crypto::compute_sha256;

use crate::test_support::generate_key;

pub(super) struct Authenticator {
    origin: String,
    user_verification: bool,
    algorithm: String,
    held: Vec<Held>,
}

struct Held {
    id: String,
    key: Key,
    user_handle: String,
    counter: u32,
}

enum Key {
    Es256(p256::ecdsa::SigningKey),
    Es384(p384::ecdsa::SigningKey),
    Rs256(Box<CoreRsaPrivateSigningKey>),
}

impl Authenticator {
    pub(super) fn new(origin: &str, user_verification: bool, algorithm: &str) -> Self {
        Self {
            origin: origin.to_owned(),
            user_verification,
            algorithm: algorithm.to_owned(),
            held: Vec::new(),
        }
    }

    pub(super) fn create(&mut self, options: &Value, change: &Value) -> String {
        let id = match change["credential_id"].as_str() {
            Some(id) => BASE64_URL_SAFE_NO_PAD.decode(id).unwrap(),
            None => {
                let mut id = vec![0; change["id_length"].as_u64().unwrap_or(32) as usize];
                rand::thread_rng().fill(&mut id[..]);
                id
            }
        };
        let key = Key::generate(&self.algorithm);
        let rp_id = change["rp_id"].as_str().or(options["rp"]["id"].as_str()).unwrap();
        let counter = change["counter"].as_u64().unwrap_or(0) as u32;

        let mut data = self.authenticator_data(rp_id, counter, change, 0x40);
        data.extend([0; 16]);
        data.extend((id.len() as u16).to_be_bytes());
        data.extend(&id);
        data.extend(key.public());

        let mut attestation = Vec::new();
        head(5, 3, &mut attestation);
        text("fmt", &mut attestation);
        text("none", &mut attestation);
        text("attStmt", &mut attestation);
        head(5, 0, &mut attestation);
        text("authData", &mut attestation);
        bytes(&data, &mut attestation);

        let id = BASE64_URL_SAFE_NO_PAD.encode(&id);
        self.held.push(Held {
            id: id.clone(),
            key,
            user_handle: options["user"]["id"].as_str().unwrap().to_owned(),
            counter,
        });
        let client = self.client_data("webauthn.create", options, change);
        json!({
            "id": id, "rawId": id, "type": "public-key", "clientExtensionResults": {},
            "response": {
                "clientDataJSON": BASE64_URL_SAFE_NO_PAD.encode(client),
                "attestationObject": BASE64_URL_SAFE_NO_PAD.encode(attestation),
                "transports": change.get("transports").cloned().unwrap_or_else(|| json!(["internal"])),
            },
        })
        .to_string()
    }

    /// `answer` names the credential to answer with, instead of one the options allow.
    pub(super) fn get(&mut self, options: &Value, change: &Value, answer: Option<&str>) -> String {
        let allowed: Vec<&str> = options["allowCredentials"]
            .as_array()
            .map(|list| list.iter().filter_map(|item| item["id"].as_str()).collect())
            .unwrap_or_default();
        let position = self
            .held
            .iter()
            .position(|held| match answer {
                Some(id) => held.id == id,
                None => allowed.is_empty() || allowed.contains(&held.id.as_str()),
            })
            .expect("no credential these options allow");
        let held = &mut self.held[position];
        held.counter = change["counter"]
            .as_u64()
            .map_or(held.counter + 1, |counter| counter as u32);
        let (id, counter, handle) = (held.id.clone(), held.counter, held.user_handle.clone());

        let rp_id = change["rp_id"].as_str().or(options["rpId"].as_str()).unwrap();
        let data = self.authenticator_data(rp_id, counter, change, 0);
        let client = self.client_data("webauthn.get", options, change);
        let mut signed = data.clone();
        signed.extend(compute_sha256(&client));
        let mut signature = self.held[position].key.sign(&signed);
        if change["bad_signature"] == true {
            *signature.last_mut().unwrap() ^= 0xff;
        }

        let mut response = json!({
            "clientDataJSON": BASE64_URL_SAFE_NO_PAD.encode(client),
            "authenticatorData": BASE64_URL_SAFE_NO_PAD.encode(data),
            "signature": BASE64_URL_SAFE_NO_PAD.encode(signature),
        });
        match change.get("user_handle") {
            None => response["userHandle"] = json!(handle),
            Some(Value::Null) => {}
            Some(_) => response["userHandle"] = json!(BASE64_URL_SAFE_NO_PAD.encode([8; 32])),
        }
        json!({
            "id": id, "rawId": id, "type": "public-key", "clientExtensionResults": {},
            "response": response,
        })
        .to_string()
    }

    fn client_data(&self, kind: &str, options: &Value, change: &Value) -> Vec<u8> {
        let challenge = match change["challenge"].as_str() {
            Some(_) => BASE64_URL_SAFE_NO_PAD.encode([1; 32]),
            None => options["challenge"].as_str().unwrap().to_owned(),
        };
        let mut data = json!({
            "type": change["type"].as_str().unwrap_or(kind),
            "challenge": challenge,
            "origin": change["origin"].as_str().unwrap_or(&self.origin),
            "crossOrigin": change.get("cross_origin").cloned().unwrap_or(Value::Bool(false)),
        });
        if let Some(top_origin) = change.get("top_origin") {
            data["topOrigin"] = top_origin.clone();
        }
        data.to_string().into_bytes()
    }

    /// The first 37 bytes of every authenticator data: rpIdHash, flags, signature counter.
    fn authenticator_data(&self, rp_id: &str, counter: u32, change: &Value, extra_flags: u8) -> Vec<u8> {
        let present = change["user_present"].as_bool().unwrap_or(true);
        let verified = change["user_verified"].as_bool().unwrap_or(self.user_verification);
        let mut data = compute_sha256(rp_id.as_bytes()).to_vec();
        data.push(u8::from(present) | (u8::from(verified) << 2) | extra_flags);
        data.extend(counter.to_be_bytes());
        data
    }
}

impl Key {
    fn generate(algorithm: &str) -> Self {
        match algorithm {
            "RS256" => Self::Rs256(Box::new(generate_key("webauthn"))),
            "ES384" => Self::Es384(loop {
                let mut secret = [0; 48];
                rand::thread_rng().fill(&mut secret[..]);
                if let Ok(key) = p384::ecdsa::SigningKey::from_slice(&secret) {
                    break key;
                }
            }),
            _ => Self::Es256(loop {
                let mut secret = [0; 32];
                rand::thread_rng().fill(&mut secret[..]);
                if let Ok(key) = p256::ecdsa::SigningKey::from_slice(&secret) {
                    break key;
                }
            }),
        }
    }

    /// The public half as the COSE key a security key sends.
    fn public(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match self {
            Self::Rs256(key) => {
                let jwk = serde_json::to_value(key.as_verification_key()).unwrap();
                let part = |name: &str| BASE64_URL_SAFE_NO_PAD.decode(jwk[name].as_str().unwrap()).unwrap();
                head(5, 4, &mut out);
                integer(1, &mut out);
                integer(3, &mut out);
                integer(3, &mut out);
                integer(-257, &mut out);
                integer(-1, &mut out);
                bytes(&part("n"), &mut out);
                integer(-2, &mut out);
                bytes(&part("e"), &mut out);
            }
            Self::Es256(key) => elliptic(-7, 1, key.verifying_key().to_sec1_point(false).as_bytes(), &mut out),
            Self::Es384(key) => elliptic(-35, 2, key.verifying_key().to_sec1_point(false).as_bytes(), &mut out),
        }
        out
    }

    fn sign(&self, message: &[u8]) -> Vec<u8> {
        match self {
            Self::Es256(key) => Signer::<p256::ecdsa::DerSignature>::sign(key, message)
                .as_bytes()
                .to_vec(),
            Self::Es384(key) => Signer::<p384::ecdsa::DerSignature>::sign(key, message)
                .as_bytes()
                .to_vec(),
            Self::Rs256(key) => key
                .sign(&CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256, message)
                .unwrap(),
        }
    }
}

/// `point` is the uncompressed SEC1 encoding: `0x04`, then both coordinates.
fn elliptic(algorithm: i64, curve: i64, point: &[u8], out: &mut Vec<u8>) {
    let (x, y) = point[1..].split_at((point.len() - 1) / 2);
    head(5, 5, out);
    integer(1, out);
    integer(2, out);
    integer(3, out);
    integer(algorithm, out);
    integer(-1, out);
    integer(curve, out);
    integer(-2, out);
    bytes(x, out);
    integer(-3, out);
    bytes(y, out);
}

// The little of CBOR (RFC 8949) that an attestation object needs.
fn head(major: u8, value: u64, out: &mut Vec<u8>) {
    match value {
        0..=23 => out.push((major << 5) | value as u8),
        24..=0xff => out.extend([(major << 5) | 24, value as u8]),
        _ => {
            out.push((major << 5) | 25);
            out.extend((value as u16).to_be_bytes());
        }
    }
}

fn integer(value: i64, out: &mut Vec<u8>) {
    if value < 0 {
        head(1, value.unsigned_abs() - 1, out);
    } else {
        head(0, value.unsigned_abs(), out);
    }
}

fn bytes(value: &[u8], out: &mut Vec<u8>) {
    head(2, value.len() as u64, out);
    out.extend(value);
}

fn text(value: &str, out: &mut Vec<u8>) {
    head(3, value.len() as u64, out);
    out.extend(value.as_bytes());
}
