//! Proxy mode: the identity set by a trusted reverse proxy, or the signed token of Cloudflare
//! Access.
//!
//! ```no_run
//! # async fn example<C: for<'c> one_auth::AsyncHttpClient<'c>>(
//! #     http: &C, peer: std::net::IpAddr, headers: &one_auth::http::HeaderMap,
//! # ) -> Result<(), one_auth::Error> {
//! let settings = one_auth::AuthSettings::from_env()?;
//! let proxy = one_auth::proxy::Proxy::new(&settings.proxy)?;
//! // For each request, with the TCP peer address (never `X-Forwarded-For`):
//! if let Some(identity) = proxy.authenticate(http, peer, headers).await? {
//!     // Find the account linked to (identity.issuer, identity.subject).
//! }
//! # Ok(())
//! # }
//! ```

mod cloudflare;

use std::net::IpAddr;

use http::{HeaderMap, HeaderName};
use ipnet::IpNet;
use oauth2::AsyncHttpClient;

use crate::Error;
use crate::identity::Identity;
use crate::settings::ProxySettings;
use cloudflare::CloudflareAccess;

/// The issuer of identities read from a trusted header.
pub const PROXY_ISSUER: &str = "proxy";

/// Longest identity header value accepted, in bytes.
const MAX_HEADER_LENGTH: usize = 256;

/// The proxy mode, built from the `auth.proxy` settings.
pub struct Proxy {
    networks: Vec<IpNet>,
    user_header: Option<HeaderName>,
    email_header: Option<HeaderName>,
    assume_email_verified: bool,
    cloudflare_access: Option<CloudflareAccess>,
}

impl Proxy {
    /// Checks the settings and builds the mode. No network access.
    pub fn new(settings: &ProxySettings) -> Result<Self, Error> {
        const NETWORKS: &str = "auth.proxy.trusted_networks";
        for network in &settings.trusted_networks {
            if network.prefix_len() == 0 {
                return Err(Error::settings(
                    NETWORKS,
                    "must not contain a /0 network, which would trust every address",
                ));
            }
            // 192.0.2.7/24 trusts the whole /24: more likely a typo for /32 than a wish.
            if network.addr() != network.network() {
                return Err(Error::settings(
                    NETWORKS,
                    "must not set host bits, as in 192.0.2.7/24: write the network or a single address",
                ));
            }
            // Peers are compared in IPv4 form, which an IPv4-mapped network never matches.
            if let IpNet::V6(network) = network
                && network.addr().to_ipv4_mapped().is_some()
            {
                return Err(Error::settings(NETWORKS, "must write IPv4 networks in IPv4 form"));
            }
        }
        let user_header = header_name(settings.user_header.as_deref(), "auth.proxy.user_header")?;
        let email_header = header_name(settings.email_header.as_deref(), "auth.proxy.email_header")?;
        if !settings.trusted_networks.is_empty() && user_header.is_none() {
            return Err(Error::settings(
                "auth.proxy.user_header",
                "is required with trusted_networks",
            ));
        }
        if settings.trusted_networks.is_empty() && user_header.is_some() {
            return Err(Error::settings(
                "auth.proxy.trusted_networks",
                "is required with user_header",
            ));
        }
        if email_header.is_some() && user_header.is_none() {
            return Err(Error::settings(
                "auth.proxy.user_header",
                "is required with email_header",
            ));
        }
        Ok(Self {
            networks: settings.trusted_networks.clone(),
            user_header,
            email_header,
            assume_email_verified: settings.assume_email_verified,
            cloudflare_access: settings
                .cloudflare_access
                .as_ref()
                .map(CloudflareAccess::new)
                .transpose()?,
        })
    }

    /// Whether the settings turn the mode on.
    pub fn is_enabled(&self) -> bool {
        self.user_header.is_some() || self.cloudflare_access.is_some()
    }

    /// The identity of a request: from the Cloudflare Access token when that is configured and
    /// the header is present, otherwise from the trusted header. `peer` is the TCP peer address.
    ///
    /// `Ok(None)` means no identity: the request may still sign in another way. An invalid
    /// Cloudflare Access token is an error, never a fallback to the trusted header.
    ///
    /// `http` fetches the Cloudflare Access keys. It must not follow redirections, and must give
    /// up after 10 seconds (see the [crate documentation](crate)).
    pub async fn authenticate<C>(&self, http: &C, peer: IpAddr, headers: &HeaderMap) -> Result<Option<Identity>, Error>
    where
        C: for<'c> AsyncHttpClient<'c>,
    {
        if let Some(access) = &self.cloudflare_access
            && let Some(identity) = access.identity(http, headers, self.assume_email_verified).await?
        {
            return Ok(Some(identity));
        }
        self.header_identity(peer, headers)
    }

    /// The identity set by a trusted proxy in `user_header`, when `peer` is in a trusted network.
    /// Needs no HTTP client.
    pub fn header_identity(&self, peer: IpAddr, headers: &HeaderMap) -> Result<Option<Identity>, Error> {
        let Some(user_header) = &self.user_header else {
            return Ok(None);
        };
        let peer = peer.to_canonical();
        if !self.networks.iter().any(|network| network.contains(&peer)) {
            return Ok(None);
        }
        let Some(subject) = header_value(headers, user_header)? else {
            return Ok(None);
        };
        let email = match &self.email_header {
            Some(name) => header_value(headers, name)?.map(|email| email.to_lowercase()),
            None => None,
        };
        Ok(Some(Identity {
            issuer: PROXY_ISSUER.into(),
            subject,
            email_verified: email.is_some() && self.assume_email_verified,
            email,
        }))
    }
}

fn header_name(name: Option<&str>, setting: &'static str) -> Result<Option<HeaderName>, Error> {
    name.map(|name| {
        HeaderName::from_bytes(name.as_bytes()).map_err(|_| Error::settings(setting, "is not a valid header name"))
    })
    .transpose()
}

/// The single value of `name`, or `None` when it is absent or empty. A duplicated header, or a
/// value that is too long, padded, or holds a control character or a comma, is refused.
fn header_value(headers: &HeaderMap, name: &HeaderName) -> Result<Option<String>, Error> {
    let mut values = headers.get_all(name).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(Error::MalformedHeader);
    }
    let text = std::str::from_utf8(value.as_bytes()).map_err(|_| Error::MalformedHeader)?;
    if text.is_empty() {
        return Ok(None);
    }
    let valid =
        text.len() <= MAX_HEADER_LENGTH && text.trim() == text && !text.chars().any(|c| c.is_control() || c == ',');
    if valid {
        Ok(Some(text.to_owned()))
    } else {
        Err(Error::MalformedHeader)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings::parse_network;

    fn proxy(networks: &[&str], email: bool, assume_email_verified: bool) -> Proxy {
        Proxy::new(&ProxySettings {
            trusted_networks: networks.iter().map(|n| parse_network(n).unwrap()).collect(),
            user_header: Some("Remote-User".into()),
            email_header: email.then(|| "Remote-Email".into()),
            assume_email_verified,
            cloudflare_access: None,
        })
        .unwrap()
    }

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for (name, value) in pairs {
            headers.append(HeaderName::from_bytes(name.as_bytes()).unwrap(), value.parse().unwrap());
        }
        headers
    }

    fn peer(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn trusted_peer_header_gives_identity() {
        let proxy = proxy(&["192.0.2.7", "2001:db8:a::/48"], false, false);
        let identity = proxy
            .header_identity(peer("192.0.2.7"), &headers(&[("remote-user", "jane")]))
            .unwrap()
            .unwrap();
        assert_eq!(identity.issuer, "proxy");
        assert_eq!(identity.subject, "jane");
        assert_eq!(identity.email, None);
        assert!(!identity.email_verified);
        let identity = proxy.header_identity(peer("2001:db8:a::5"), &headers(&[("Remote-User", "jane")]));
        assert_eq!(identity.unwrap().unwrap().subject, "jane");
    }

    #[test]
    fn untrusted_peer_is_ignored() {
        let proxy = proxy(&["192.0.2.7/32"], false, false);
        let request = headers(&[("remote-user", "jane"), ("x-forwarded-for", "192.0.2.7")]);
        assert_eq!(proxy.header_identity(peer("192.0.2.8"), &request), Ok(None));
        assert_eq!(proxy.header_identity(peer("::1"), &request), Ok(None));
    }

    #[test]
    fn ipv4_mapped_peer_matches_ipv4_network() {
        let proxy = proxy(&["192.0.2.7/32"], false, false);
        let identity = proxy.header_identity(peer("::ffff:192.0.2.7"), &headers(&[("remote-user", "jane")]));
        assert_eq!(identity.unwrap().unwrap().subject, "jane");
    }

    #[test]
    fn absent_or_empty_header_gives_no_identity() {
        let proxy = proxy(&["192.0.2.7"], false, false);
        assert_eq!(proxy.header_identity(peer("192.0.2.7"), &headers(&[])), Ok(None));
        assert_eq!(
            proxy.header_identity(peer("192.0.2.7"), &headers(&[("remote-user", "")])),
            Ok(None)
        );
    }

    #[test]
    fn duplicated_header_is_refused() {
        let proxy = proxy(&["192.0.2.7"], true, false);
        let request = headers(&[("remote-user", "jane"), ("remote-user", "admin")]);
        assert_eq!(
            proxy.header_identity(peer("192.0.2.7"), &request),
            Err(Error::MalformedHeader)
        );
        let request = headers(&[
            ("remote-user", "jane"),
            ("remote-email", "a@x.test"),
            ("remote-email", "b@x.test"),
        ]);
        assert_eq!(
            proxy.header_identity(peer("192.0.2.7"), &request),
            Err(Error::MalformedHeader)
        );
    }

    #[test]
    fn malformed_values_are_refused() {
        let proxy = proxy(&["192.0.2.7"], false, false);
        let too_long = "a".repeat(MAX_HEADER_LENGTH + 1);
        for value in [" jane", "jane ", "jane\tdoe", "jane,admin", too_long.as_str()] {
            let request = headers(&[("remote-user", value)]);
            assert_eq!(
                proxy.header_identity(peer("192.0.2.7"), &request),
                Err(Error::MalformedHeader),
                "{value:?}"
            );
        }
        let longest = "a".repeat(MAX_HEADER_LENGTH);
        let request = headers(&[("remote-user", longest.as_str())]);
        assert!(proxy.header_identity(peer("192.0.2.7"), &request).unwrap().is_some());
    }

    #[test]
    fn email_header_is_lowercased_and_trusted_only_when_assumed() {
        let request = headers(&[("remote-user", "jane"), ("remote-email", "Jane@Example.test")]);
        let identity = proxy(&["192.0.2.7"], true, false)
            .header_identity(peer("192.0.2.7"), &request)
            .unwrap()
            .unwrap();
        assert_eq!(identity.email.as_deref(), Some("jane@example.test"));
        assert!(!identity.email_verified);
        let identity = proxy(&["192.0.2.7"], true, true)
            .header_identity(peer("192.0.2.7"), &request)
            .unwrap()
            .unwrap();
        assert!(identity.email_verified);
        let identity = proxy(&["192.0.2.7"], true, true)
            .header_identity(
                peer("192.0.2.7"),
                &headers(&[("remote-user", "jane"), ("remote-email", "")]),
            )
            .unwrap()
            .unwrap();
        assert_eq!(identity.email, None);
        assert!(!identity.email_verified);
    }

    #[test]
    fn settings_are_checked() {
        let settings = |networks: &[&str], user: Option<&str>, email: Option<&str>| ProxySettings {
            trusted_networks: networks.iter().map(|n| parse_network(n).unwrap()).collect(),
            user_header: user.map(Into::into),
            email_header: email.map(Into::into),
            ..ProxySettings::default()
        };
        let problem = |settings: ProxySettings| match Proxy::new(&settings) {
            Err(Error::Settings { setting, .. }) => setting,
            _ => panic!("expected a settings error"),
        };
        assert_eq!(
            problem(settings(&["0.0.0.0/0"], Some("Remote-User"), None)),
            "auth.proxy.trusted_networks"
        );
        assert_eq!(
            problem(settings(&["::/0"], Some("Remote-User"), None)),
            "auth.proxy.trusted_networks"
        );
        assert_eq!(
            problem(settings(&["192.0.2.7/24"], Some("Remote-User"), None)),
            "auth.proxy.trusted_networks"
        );
        assert_eq!(
            problem(settings(&["::ffff:192.0.2.7"], Some("Remote-User"), None)),
            "auth.proxy.trusted_networks"
        );
        assert!(Proxy::new(&settings(&["192.0.2.0/24", "2001:db8::/32"], Some("Remote-User"), None)).is_ok());
        assert_eq!(problem(settings(&["192.0.2.7"], None, None)), "auth.proxy.user_header");
        assert_eq!(
            problem(settings(&[], Some("Remote-User"), None)),
            "auth.proxy.trusted_networks"
        );
        assert_eq!(
            problem(settings(&["192.0.2.7"], Some("Remote User"), None)),
            "auth.proxy.user_header"
        );
        assert!(!Proxy::new(&ProxySettings::default()).unwrap().is_enabled());
        assert!(
            Proxy::new(&settings(&["192.0.2.7"], Some("Remote-User"), None))
                .unwrap()
                .is_enabled()
        );
    }
}
