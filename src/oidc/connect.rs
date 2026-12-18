//! The OpenID Connect side of a sign-in: client, token request, ID token and userinfo.

use chrono::{DateTime, Utc};
use oauth2::{AsyncHttpClient, AuthType, RequestTokenError, StandardErrorResponse};
use openidconnect::core::{
    CoreClient, CoreClientAuthMethod, CoreErrorResponseType, CoreProviderMetadata, CoreUserInfoClaims,
};
use openidconnect::{
    AuthorizationCode, ClaimsVerificationError, EndpointMaybeSet, EndpointNotSet, EndpointSet, Nonce,
    OAuth2TokenResponse, PkceCodeVerifier, RedirectUrl, TokenResponse, UserInfoError,
};
use serde::Deserialize;

use super::Provider;
use super::callback::error_code;
use super::discovery::Discovered;
use crate::error::{Error, Step};
use crate::identity::{Identity, normalize_email};
use crate::keys::{self, CLOCK_SKEW};

/// A client built from discovery: authorization endpoint set, token and userinfo endpoints as
/// discovered.
pub(super) type Client =
    CoreClient<EndpointSet, EndpointNotSet, EndpointNotSet, EndpointNotSet, EndpointMaybeSet, EndpointMaybeSet>;

/// Authenticates with `client_secret_basic`, or with `client_secret_post` when the provider does
/// not offer basic.
pub(super) fn client(provider: &Provider, metadata: CoreProviderMetadata, redirect_url: RedirectUrl) -> Client {
    let offers = |method: &CoreClientAuthMethod| {
        metadata
            .token_endpoint_auth_methods_supported()
            .is_none_or(|methods| methods.contains(method))
    };
    let auth_type =
        if !offers(&CoreClientAuthMethod::ClientSecretBasic) && offers(&CoreClientAuthMethod::ClientSecretPost) {
            AuthType::RequestBody
        } else {
            AuthType::BasicAuth
        };
    CoreClient::from_provider_metadata(
        metadata,
        provider.client_id.clone(),
        Some(provider.client_secret.clone()),
    )
    .set_redirect_uri(redirect_url)
    .set_auth_type(auth_type)
}

/// What the callback brings to the token request.
pub(super) struct Exchange {
    pub(super) code: String,
    pub(super) verifier: PkceCodeVerifier,
    pub(super) redirect_url: RedirectUrl,
    pub(super) nonce: Nonce,
    pub(super) reauthentication: Option<Reauthentication>,
}

/// Who must authenticate again, and since when.
pub(super) struct Reauthentication {
    pub(super) subject: String,
    /// The start of the sign-in.
    pub(super) since: DateTime<Utc>,
}

/// Exchanges the code, verifies the ID token, and reads userinfo when the ID token lacks the
/// email or its verification.
pub(super) async fn finish<C>(
    provider: &Provider,
    discovered: &Discovered,
    http: &C,
    exchange: Exchange,
) -> Result<(Identity, Option<DateTime<Utc>>), Error>
where
    C: for<'c> AsyncHttpClient<'c>,
{
    let key_set = discovered.keys.current(http).await?;
    let client = client(
        provider,
        discovered.metadata.clone().set_jwks(key_set),
        exchange.redirect_url,
    );
    let tokens = client
        .exchange_code(AuthorizationCode::new(exchange.code))
        .map_err(|_| Error::Unreadable { step: Step::Discovery })?
        .set_pkce_verifier(exchange.verifier)
        .request_async(http)
        .await
        .map_err(token_error)?;
    let id_token = tokens.id_token().ok_or(Error::InvalidIdToken { reason: "missing" })?;
    let claims = keys::verified_claims(
        &discovered.keys,
        http,
        id_token,
        provider.client_id.as_str(),
        &discovered.issuer,
        &exchange.nonce,
        invalid_id_token,
    )
    .await?;
    if claims.subject().is_empty() {
        return Err(invalid_id_token("it has no subject"));
    }
    // openidconnect leaves `azp` to the client.
    if claims
        .authorized_party()
        .is_some_and(|party| *party != provider.client_id)
    {
        return Err(invalid_id_token("issued to another party"));
    }
    if let Some(reauthentication) = &exchange.reauthentication {
        // The form behind `prompt=login` lets anyone sign in: it must be the same person.
        if claims.subject().as_str() != reauthentication.subject {
            return Err(Error::WrongAccount);
        }
        if claims
            .auth_time()
            .is_none_or(|auth_time| auth_time < reauthentication.since - CLOCK_SKEW)
        {
            return Err(Error::ReauthenticationNotProven);
        }
    }

    let mut email = claims.email().map(|email| email.as_str().to_owned());
    let mut email_verified = claims.email_verified();
    if (email.is_none() || email_verified.is_none()) && discovered.metadata.userinfo_endpoint().is_some() {
        let userinfo: CoreUserInfoClaims = client
            .user_info(tokens.access_token().clone(), Some(claims.subject().clone()))
            .map_err(|_| Error::Unreadable { step: Step::UserInfo })?
            .request_async(http)
            .await
            .map_err(userinfo_error)?;
        if let Some(found) = userinfo.email() {
            email = Some(found.as_str().to_owned());
            // An explicit `false` in the ID token stands unless userinfo says otherwise.
            if let Some(verified) = userinfo.email_verified() {
                email_verified = Some(verified);
            }
        }
    }
    let email = email.as_deref().and_then(normalize_email);
    let identity = Identity {
        issuer: discovered.issuer.as_str().to_owned(),
        subject: claims.subject().as_str().to_owned(),
        email_verified: email.is_some() && email_verified.unwrap_or(provider.assume_email_verified),
        email,
    };
    Ok((identity, claims.auth_time()))
}

fn invalid_id_token(reason: &'static str) -> Error {
    Error::InvalidIdToken { reason }
}

#[derive(Deserialize)]
struct ErrorBody {
    error: String,
}

/// Maps a token request failure without keeping the response body, which may hold tokens.
pub(super) fn token_error<RE>(error: RequestTokenError<RE, StandardErrorResponse<CoreErrorResponseType>>) -> Error
where
    RE: std::error::Error + 'static,
{
    match error {
        RequestTokenError::ServerResponse(response) => Error::TokenRefused {
            error: Some(error_code(response.error().as_ref())),
        },
        RequestTokenError::Request(error) => Error::Unreachable {
            step: Step::Token,
            message: error.to_string(),
        },
        // GitHub reports errors with a success status: the body is then an error, not tokens.
        RequestTokenError::Parse(_, body) => match serde_json::from_slice::<ErrorBody>(&body) {
            Ok(body) => Error::TokenRefused {
                error: Some(error_code(&body.error)),
            },
            Err(_) => Error::Unreadable { step: Step::Token },
        },
        RequestTokenError::Other(_) => Error::TokenRefused { error: None },
    }
}

fn userinfo_error<RE>(error: UserInfoError<RE>) -> Error
where
    RE: std::error::Error + 'static,
{
    match error {
        UserInfoError::ClaimsVerification(ClaimsVerificationError::InvalidSubject(_)) => Error::SubjectMismatch,
        UserInfoError::Request(error) => Error::Unreachable {
            step: Step::UserInfo,
            message: error.to_string(),
        },
        UserInfoError::Response(status, _, _) => Error::Status {
            step: Step::UserInfo,
            status: status.as_u16(),
        },
        _ => Error::Unreadable { step: Step::UserInfo },
    }
}
