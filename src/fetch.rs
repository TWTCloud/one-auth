//! Requests to providers through the application's HTTP client.

use http::{HeaderName, HeaderValue, Method, Request};
use oauth2::AsyncHttpClient;

use crate::error::{Error, Step};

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
    let response = http.call(request).await.map_err(|error| Error::Unreachable {
        step,
        message: error.to_string(),
    })?;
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
        let result = block_on(get(&http, Step::Keys, "https://sso.example.test/keys", &[]));
        assert!(matches!(result, Err(Error::Unreachable { step: Step::Keys, .. })));
    }
}
