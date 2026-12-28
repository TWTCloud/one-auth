//! Microsoft Entra ID v2.0 authorities and their tenant-scoped issuers.

use openidconnect::IssuerUrl;
use serde_json::{Map, Value};

use crate::Error;

const COMMON: &str = "https://login.microsoftonline.com/common/v2.0";
const ORGANIZATIONS: &str = "https://login.microsoftonline.com/organizations/v2.0";
const CONSUMERS: &str = "https://login.microsoftonline.com/consumers/v2.0";
const PERSONAL_TENANT: &str = "9188040d-6c67-4c5b-b112-36a304b66dad";
const PERSONAL_ISSUER: &str = "https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/v2.0";
const TEMPLATE: &str = "https://login.microsoftonline.com/{tenantid}/v2.0";

#[derive(Clone, Copy)]
pub(crate) enum Authority {
    Common,
    Organizations,
    Consumers,
}

impl Authority {
    pub(super) fn configure(issuer: Option<&str>, setting: &str) -> Result<(Self, &'static str), Error> {
        match issuer.map(str::trim).unwrap_or(COMMON) {
            COMMON => Ok((Self::Common, COMMON)),
            ORGANIZATIONS => Ok((Self::Organizations, ORGANIZATIONS)),
            CONSUMERS => Ok((Self::Consumers, CONSUMERS)),
            _ => Err(Error::settings(
                setting,
                "must be https://login.microsoftonline.com/{common,organizations,consumers}/v2.0 for kind microsoft",
            )),
        }
    }

    pub(super) fn discovery_issuer(self) -> &'static str {
        match self {
            Self::Common | Self::Organizations => TEMPLATE,
            Self::Consumers => PERSONAL_ISSUER,
        }
    }

    pub(super) fn has_fixed_issuer(self) -> bool {
        matches!(self, Self::Consumers)
    }

    /// Derives the exact issuer to verify. The claims are untrusted until signature verification.
    pub(crate) fn token_issuer(
        self,
        discovered: &IssuerUrl,
        claims: &Map<String, Value>,
    ) -> Result<IssuerUrl, &'static str> {
        let tenant = claims
            .get("tid")
            .and_then(Value::as_str)
            .filter(|tenant| is_guid(tenant))
            .ok_or("missing or malformed tenant ID")?;
        let personal = tenant.eq_ignore_ascii_case(PERSONAL_TENANT);
        if (matches!(self, Self::Organizations) && personal)
            || (matches!(self, Self::Consumers) && tenant != PERSONAL_TENANT)
        {
            return Err("issued by another issuer");
        }
        let issuer = discovered.as_str().replace("{tenantid}", tenant);
        if claims.get("iss").and_then(Value::as_str) != Some(issuer.as_str()) {
            return Err("issued by another issuer");
        }
        IssuerUrl::new(issuer).map_err(|_| "issued by another issuer")
    }
}

/// A template key may sign for any tenant whose token issuer has already been checked.
pub(crate) fn permits_key(key: &Value, issuer: &IssuerUrl) -> bool {
    matches!(key.get("issuer").and_then(Value::as_str), Some(value) if value == TEMPLATE || value == issuer.as_str())
}

fn is_guid(tenant: &str) -> bool {
    tenant.len() == 36
        && tenant.bytes().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => byte == b'-',
            _ => byte.is_ascii_hexdigit(),
        })
}
