//! The signed token Cloudflare Access adds to every request it lets through.

use http::HeaderMap;
use oauth2::AsyncHttpClient;
use openidconnect::core::CoreIdToken;
use openidconnect::{IssuerUrl, Nonce};
use url::Url;

use crate::Error;
use crate::identity::{Identity, normalize_email};
use crate::keys::{self, KeyCache};
use crate::settings::CloudflareAccessSettings;

const HEADER: &str = "cf-access-jwt-assertion";

pub(super) struct CloudflareAccess {
    team_domain: IssuerUrl,
    audience: String,
    keys: KeyCache,
}

impl CloudflareAccess {
    pub(super) fn new(settings: &CloudflareAccessSettings) -> Result<Self, Error> {
        let team_domain = Url::parse(settings.team_domain.trim())
            .ok()
            .filter(|url| {
                url.scheme() == "https"
                    && url.host_str().is_some()
                    && url.username().is_empty()
                    && url.password().is_none()
                    && url.path() == "/"
                    && url.query().is_none()
                    && url.fragment().is_none()
            })
            .and_then(|url| IssuerUrl::new(url.origin().ascii_serialization()).ok())
            .ok_or_else(|| {
                Error::settings(
                    "auth.proxy.cloudflare_access.team_domain",
                    "must be an HTTPS origin, such as https://<team>.cloudflareaccess.com",
                )
            })?;
        let audience = settings.audience.trim();
        if audience.is_empty() {
            return Err(Error::settings("auth.proxy.cloudflare_access.audience", "is missing"));
        }
        Ok(Self {
            keys: KeyCache::new(format!("{}/cdn-cgi/access/certs", team_domain.as_str())),
            team_domain,
            audience: audience.to_owned(),
        })
    }

    /// The identity in the `Cf-Access-Jwt-Assertion` header, or `None` when it is absent.
    pub(super) async fn identity<C>(
        &self,
        http: &C,
        headers: &HeaderMap,
        assume_email_verified: bool,
    ) -> Result<Option<Identity>, Error>
    where
        C: for<'c> AsyncHttpClient<'c>,
    {
        let mut values = headers.get_all(HEADER).iter();
        let Some(value) = values.next() else {
            return Ok(None);
        };
        if values.next().is_some() {
            return Err(invalid("the header appears more than once"));
        }
        let token: CoreIdToken = value
            .to_str()
            .ok()
            .and_then(|text| text.parse().ok())
            .ok_or_else(|| invalid("malformed"))?;
        // Access tokens carry no nonce: they are not the answer to a request of ours.
        let no_nonce = |_: Option<&Nonce>| Ok(());
        let claims = keys::verified_claims(
            &self.keys,
            http,
            &token,
            &self.audience,
            &self.team_domain,
            no_nonce,
            invalid,
        )
        .await?;
        let subject = claims.subject().as_str();
        if subject.is_empty() {
            return Err(invalid("it has no subject, as service tokens do"));
        }
        let email = claims.email().and_then(|email| normalize_email(email.as_str()));
        Ok(Some(Identity {
            issuer: self.team_domain.as_str().to_owned(),
            subject: subject.to_owned(),
            email_verified: email.is_some() && claims.email_verified().unwrap_or(assume_email_verified),
            email,
        }))
    }
}

fn invalid(reason: &'static str) -> Error {
    Error::InvalidAccessToken { reason }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::Proxy;
    use crate::settings::ProxySettings;
    use crate::test_support::{
        MockHttp, block_on, claims, forged_key, jwks_json, other_signing_key, sign, signing_key, unsigned,
    };
    use chrono::{TimeDelta, Utc};
    use http::{HeaderValue, Method};
    use openidconnect::core::CoreIdTokenClaims;
    use std::net::IpAddr;

    const TEAM: &str = "https://example.cloudflareaccess.com";
    const CERTS: &str = "https://example.cloudflareaccess.com/cdn-cgi/access/certs";
    const AUDIENCE: &str = "4714c1358e65fe4b408ad6d432a5f878f08194bdb4752441fd56faefa9b2b6f2";

    fn access(assume_email_verified: bool) -> Proxy {
        Proxy::new(&ProxySettings {
            assume_email_verified,
            cloudflare_access: Some(CloudflareAccessSettings {
                team_domain: format!("{TEAM}/"),
                audience: AUDIENCE.into(),
            }),
            ..ProxySettings::default()
        })
        .unwrap()
    }

    fn provider() -> MockHttp {
        MockHttp::new().reply(Method::GET, CERTS, 200, &jwks_json(&[signing_key()]))
    }

    fn request(token: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert("Cf-Access-Jwt-Assertion", HeaderValue::from_str(token).unwrap());
        headers
    }

    fn valid_claims() -> CoreIdTokenClaims {
        claims(TEAM, AUDIENCE, "7335d417-61da-459d-899c-0a01c76a2f94")
    }

    fn peer() -> IpAddr {
        "198.51.100.4".parse().unwrap()
    }

    fn refusal(proxy: &Proxy, http: &MockHttp, token: &str) -> &'static str {
        match block_on(proxy.authenticate(http, peer(), &request(token))) {
            Err(Error::InvalidAccessToken { reason }) => reason,
            other => panic!("expected a refused token, got {other:?}"),
        }
    }

    #[test]
    fn valid_access_token_gives_identity() {
        let http = provider();
        let token = sign(valid_claims(), signing_key());
        let identity = block_on(access(false).authenticate(&http, peer(), &request(&token)))
            .unwrap()
            .unwrap();
        assert_eq!(identity.issuer, TEAM);
        assert_eq!(identity.subject, "7335d417-61da-459d-899c-0a01c76a2f94");
        assert_eq!(identity.email.as_deref(), Some("jane.doe@example.test"));
        assert!(!identity.email_verified);
        let identity = block_on(access(true).authenticate(&http, peer(), &request(&token)))
            .unwrap()
            .unwrap();
        assert!(identity.email_verified);
    }

    #[test]
    fn absent_header_gives_no_identity() {
        let http = provider();
        assert_eq!(
            block_on(access(false).authenticate(&http, peer(), &HeaderMap::new())),
            Ok(None)
        );
        assert_eq!(http.count(CERTS), 0);
    }

    #[test]
    fn unsigned_token_is_refused() {
        assert_eq!(
            refusal(&access(false), &provider(), &unsigned(valid_claims())),
            "unsigned"
        );
    }

    #[test]
    fn forged_signature_is_refused() {
        let token = sign(valid_claims(), forged_key());
        assert_eq!(refusal(&access(false), &provider(), &token), "bad signature");
    }

    #[test]
    fn expired_token_is_refused() {
        let past = Utc::now() - TimeDelta::hours(2);
        let token = sign(
            valid_claims()
                .set_expiration(past)
                .set_issue_time(past - TimeDelta::hours(1)),
            signing_key(),
        );
        assert_eq!(refusal(&access(false), &provider(), &token), "expired");
    }

    #[test]
    fn token_for_another_application_is_refused() {
        let token = sign(claims(TEAM, "another-application", "user"), signing_key());
        assert_eq!(
            refusal(&access(false), &provider(), &token),
            "issued for another audience"
        );
    }

    #[test]
    fn token_from_another_team_is_refused() {
        let token = sign(
            claims("https://other.cloudflareaccess.com", AUDIENCE, "user"),
            signing_key(),
        );
        assert_eq!(refusal(&access(false), &provider(), &token), "issued by another issuer");
    }

    #[test]
    fn service_token_without_subject_is_refused() {
        let token = sign(claims(TEAM, AUDIENCE, ""), signing_key());
        assert_eq!(
            refusal(&access(false), &provider(), &token),
            "it has no subject, as service tokens do"
        );
    }

    #[test]
    fn duplicated_or_malformed_header_is_refused() {
        let proxy = access(false);
        let http = provider();
        let token = sign(valid_claims(), signing_key());
        let mut headers = request(&token);
        headers.append("cf-access-jwt-assertion", HeaderValue::from_str(&token).unwrap());
        assert!(matches!(
            block_on(proxy.authenticate(&http, peer(), &headers)),
            Err(Error::InvalidAccessToken { .. })
        ));
        assert_eq!(refusal(&proxy, &http, "not-a-token"), "malformed");
    }

    #[test]
    fn unknown_kid_refetches_keys() {
        let http = MockHttp::new()
            .reply(Method::GET, CERTS, 200, &jwks_json(&[signing_key()]))
            .reply(
                Method::GET,
                CERTS,
                200,
                &jwks_json(&[signing_key(), other_signing_key()]),
            );
        let proxy = access(false);
        let token = sign(valid_claims(), signing_key());
        block_on(proxy.authenticate(&http, peer(), &request(&token))).unwrap();
        let rotated = sign(valid_claims(), other_signing_key());
        assert_eq!(refusal(&proxy, &http, &rotated), "signed with an unknown key");
        assert_eq!(http.count(CERTS), 1, "no refetch within a minute");
        proxy
            .cloudflare_access
            .as_ref()
            .unwrap()
            .keys
            .backdate(TimeDelta::minutes(2));
        let identity = block_on(proxy.authenticate(&http, peer(), &request(&rotated))).unwrap();
        assert!(identity.is_some());
        assert_eq!(http.count(CERTS), 2);
    }

    #[test]
    fn team_domain_must_be_an_https_origin() {
        for team_domain in [
            "http://example.cloudflareaccess.com",
            "https://example.cloudflareaccess.com/cdn-cgi",
            "example.cloudflareaccess.com",
        ] {
            let settings = CloudflareAccessSettings {
                team_domain: team_domain.into(),
                audience: AUDIENCE.into(),
            };
            assert!(CloudflareAccess::new(&settings).is_err(), "{team_domain}");
        }
    }
}
