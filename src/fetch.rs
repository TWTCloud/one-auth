//! Requests to providers through the application's HTTP client.

use http::{HeaderName, HeaderValue, Method, Request};
use oauth2::AsyncHttpClient;
use url::{Host, Url};

use crate::error::{Error, Step};

/// Whether `url` is plain HTTP to the local machine.
pub(crate) fn is_loopback(url: &Url) -> bool {
    url.scheme() == "http"
        && match url.host() {
            Some(Host::Domain(domain)) => domain == "localhost",
            Some(Host::Ipv4(address)) => address.is_loopback(),
            Some(Host::Ipv6(address)) => address.is_loopback(),
            None => false,
        }
}

/// HTTPS, or plain HTTP to the local machine when `loopback_allowed`, as for tests.
pub(crate) fn is_acceptable(url: &Url, loopback_allowed: bool) -> bool {
    (url.scheme() == "https" && url.host().is_some()) || (loopback_allowed && is_loopback(url))
}

/// Sends a `GET` and returns the body of a successful response. Anything else, redirections
/// included, is an error: following a redirection is the HTTP client's business, and it must not.
pub(crate) async fn get<C>(
    http: &C,
    step: Step,
    url: &str,
    headers: &[(HeaderName, HeaderValue)],
) -> Result<Vec<u8>, Error>
where
    C: for<'c> AsyncHttpClient<'c>,
{
    let mut request = Request::builder().method(Method::GET).uri(url);
    for (name, value) in headers {
        request = request.header(name, value);
    }
    let request = request.body(Vec::new()).map_err(|_| Error::Unreadable { step })?;
    let response = http.call(request).await.map_err(|_| Error::transport(step))?;
    if !response.status().is_success() {
        return Err(Error::Status {
            step,
            status: response.status().as_u16(),
        });
    }
    Ok(response.into_body())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{MockHttp, block_on};

    #[test]
    fn loopback_rules() {
        let url = |text: &str| Url::parse(text).unwrap();
        assert!(is_acceptable(&url("https://sso.example.test/realms/main"), false));
        assert!(!is_acceptable(&url("http://sso.example.test"), true));
        assert!(!is_acceptable(&url("http://localhost:8080"), false));
        assert!(is_acceptable(&url("http://localhost:8080"), true));
        assert!(is_acceptable(&url("http://127.0.0.1:8080"), true));
        assert!(is_acceptable(&url("http://[::1]:8080"), true));
        assert!(!is_acceptable(&url("http://localhost.example.test"), true));
    }

    #[test]
    fn redirections_are_errors() {
        let http = MockHttp::new().reply(
            Method::GET,
            "https://sso.example.test/keys",
            302,
            "https://elsewhere.example.test/keys",
        );
        let result = block_on(get(&http, Step::Keys, "https://sso.example.test/keys", &[]));
        assert_eq!(
            result,
            Err(Error::Status {
                step: Step::Keys,
                status: 302
            })
        );
    }

    #[test]
    fn transport_errors_are_reported() {
        let http = MockHttp::new();
        let error = block_on(get(&http, Step::Keys, "https://sso.example.test/keys", &[])).unwrap_err();
        assert_eq!(error, Error::transport(Step::Keys));
        assert_eq!(
            error.to_string(),
            "fetching the signing keys failed: the request could not be sent"
        );
    }
}
