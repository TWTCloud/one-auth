//! The OpenID Connect side of a sign-in: client, token request, ID token and userinfo.

use std::convert::Infallible;

use chrono::{DateTime, Utc};
use http::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE};
use http::{HeaderValue, Method, Request, StatusCode};
use oauth2::basic::{
    BasicErrorResponse, BasicRevocationErrorResponse, BasicTokenIntrospectionResponse, BasicTokenType,
};
use oauth2::{
    AsyncHttpClient, AuthType, ExtraTokenFields, RequestTokenError, StandardErrorResponse, StandardRevocableToken,
};
use openidconnect::core::{
    CoreAuthDisplay, CoreAuthPrompt, CoreClientAuthMethod, CoreErrorResponseType, CoreGenderClaim, CoreJsonWebKey,
    CoreJweContentEncryptionAlgorithm, CoreJwsSigningAlgorithm, CoreProviderMetadata, CoreRevocableToken,
    CoreRevocationErrorResponse, CoreTokenIntrospectionResponse, CoreTokenType,
};
use openidconnect::{
    AccessToken, AdditionalClaims, AuthorizationCode, ClaimsVerificationError, EmptyExtraTokenFields, EndpointMaybeSet,
    EndpointNotSet, EndpointSet, IdTokenFields, Nonce, OAuth2TokenResponse, PkceCodeVerifier, RedirectUrl,
    StandardTokenResponse, SubjectIdentifier, UserInfoClaims, UserInfoError,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use url::Url;

use super::Provider;
use super::callback::error_code;
use super::discovery::Discovered;
use crate::error::{Error, Step};
use crate::identity::{Identity, normalize_email};
use crate::keys::{self, CLOCK_SKEW};

/// The claims openidconnect does not read itself, among them the groups, whose name is a setting.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(transparent)]
pub(super) struct OtherClaims(pub(super) Map<String, Value>);

impl AdditionalClaims for OtherClaims {}

/// `CoreClient`, with [`OtherClaims`] kept in the ID token. Built from discovery: authorization
/// endpoint set, token and userinfo endpoints as discovered.
pub(super) type Client = openidconnect::Client<
    OtherClaims,
    CoreAuthDisplay,
    CoreGenderClaim,
    CoreJweContentEncryptionAlgorithm,
    CoreJsonWebKey,
    CoreAuthPrompt,
    StandardErrorResponse<CoreErrorResponseType>,
    StandardTokenResponse<
        IdTokenFields<
            OtherClaims,
            EmptyExtraTokenFields,
            CoreGenderClaim,
            CoreJweContentEncryptionAlgorithm,
            CoreJwsSigningAlgorithm,
        >,
        CoreTokenType,
    >,
    CoreTokenIntrospectionResponse,
    CoreRevocableToken,
    CoreRevocationErrorResponse,
    EndpointSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointMaybeSet,
    EndpointMaybeSet,
>;

/// Builds the authorization request.
pub(super) fn client(provider: &Provider, metadata: CoreProviderMetadata, redirect_url: RedirectUrl) -> Client {
    Client::from_provider_metadata(
        metadata,
        provider.client_id.clone(),
        Some(provider.client_secret.clone()),
    )
    .set_redirect_uri(redirect_url)
}

/// The fields of the token response beyond OAuth2's: the ID token, kept as text so that an ID
/// token that cannot be read is refused as an invalid ID token, not as an unreadable response.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub(super) struct IdTokenText {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    id_token: Option<String>,
}

impl ExtraTokenFields for IdTokenText {}

/// An OAuth2 client for the token request, the ID token being verified apart.
type TokenClient = oauth2::Client<
    BasicErrorResponse,
    StandardTokenResponse<IdTokenText, BasicTokenType>,
    BasicTokenIntrospectionResponse,
    StandardRevocableToken,
    BasicRevocationErrorResponse,
>;

/// `client_secret_basic`, or `client_secret_post` when the provider does not offer basic.
fn auth_type(metadata: &CoreProviderMetadata) -> AuthType {
    let offers = |method: &CoreClientAuthMethod| {
        metadata
            .token_endpoint_auth_methods_supported()
            .is_none_or(|methods| methods.contains(method))
    };
    if !offers(&CoreClientAuthMethod::ClientSecretBasic) && offers(&CoreClientAuthMethod::ClientSecretPost) {
        AuthType::RequestBody
    } else {
        AuthType::BasicAuth
    }
}

/// Refuses what openid-client refuses in a token response that oauth2 reads: an empty access
/// token, an empty refresh token, and a token type other than `Bearer` or `DPoP`, in any case.
pub(super) fn check_tokens<T: OAuth2TokenResponse<TokenType = BasicTokenType>>(tokens: &T) -> Result<(), Error> {
    let token_type = tokens.token_type().as_ref();
    if tokens.access_token().secret().is_empty()
        || tokens.refresh_token().is_some_and(|token| token.secret().is_empty())
        || !(token_type.eq_ignore_ascii_case("bearer") || token_type.eq_ignore_ascii_case("dpop"))
    {
        return Err(Error::Unreadable { step: Step::Token });
    }
    Ok(())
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

/// What the ID token, completed by userinfo, says.
pub(super) struct Verified {
    pub(super) identity: Identity,
    pub(super) auth_time: Option<DateTime<Utc>>,
    pub(super) groups: Vec<String>,
}

/// Exchanges the code, verifies the ID token, and reads userinfo when the ID token lacks the
/// email, its verification, or the groups claim when `groups_claim` is set.
pub(super) async fn finish<C>(
    provider: &Provider,
    discovered: &Discovered,
    http: &C,
    exchange: Exchange,
) -> Result<Verified, Error>
where
    C: for<'c> AsyncHttpClient<'c>,
{
    // Fetched before the code is spent: without keys, the ID token cannot be verified.
    discovered.keys.current(http).await?;
    let token_url = discovered
        .metadata
        .token_endpoint()
        .ok_or(Error::Unreadable { step: Step::Discovery })?;
    let tokens = TokenClient::new(provider.client_id.clone())
        .set_client_secret(provider.client_secret.clone())
        .set_token_uri(token_url.clone())
        .set_redirect_uri(exchange.redirect_url)
        .set_auth_type(auth_type(&discovered.metadata))
        .exchange_code(AuthorizationCode::new(exchange.code))
        .set_pkce_verifier(exchange.verifier)
        .request_async(http)
        .await
        .map_err(token_error)?;
    check_tokens(&tokens)?;
    let id_token = tokens
        .extra_fields()
        .id_token
        .as_deref()
        .ok_or(Error::InvalidIdToken { reason: "missing" })?;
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
    let groups_claim = provider.groups_claim.as_deref();
    let mut groups = match groups_claim {
        Some(name) => self::groups(claims.additional_claims(), name)?,
        None => None,
    };
    let needs_email = email.is_none() || email_verified.is_none();
    let needs_groups = groups_claim.is_some() && groups.is_none();
    if (needs_email || needs_groups)
        && let Some(url) = discovered.metadata.userinfo_endpoint()
    {
        let userinfo = userinfo(
            provider,
            discovered,
            http,
            url.url(),
            tokens.access_token(),
            claims.subject(),
        )
        .await?;
        if needs_email && let Some(found) = userinfo.email() {
            email = Some(found.as_str().to_owned());
            // An explicit `false` in the ID token stands unless userinfo says otherwise.
            if let Some(verified) = userinfo.email_verified() {
                email_verified = Some(verified);
            }
        }
        if needs_groups && let Some(name) = groups_claim {
            groups = self::groups(userinfo.additional_claims(), name)?;
        }
    }
    let email = email.as_deref().and_then(normalize_email);
    let identity = Identity {
        issuer: discovered.issuer.as_str().to_owned(),
        subject: claims.subject().as_str().to_owned(),
        email_verified: email.is_some() && email_verified.unwrap_or(provider.assume_email_verified),
        email,
    };
    Ok(Verified {
        identity,
        auth_time: claims.auth_time(),
        groups: groups.unwrap_or_default(),
    })
}

/// The groups in the claim `name`, as the provider wrote them. `None` when the claim is absent or
/// null. Groups that cannot be read are refused rather than read as none: an application may deny
/// access by group, and a broken mapping must not lift that.
fn groups(claims: &OtherClaims, name: &str) -> Result<Option<Vec<String>>, Error> {
    // A distributed claim (OpenID Connect Core 5.6.2) holds the groups at another endpoint, as
    // Entra ID does above 200 groups. The library fetches nothing more.
    if claims.0.get("_claim_names").and_then(|names| names.get(name)).is_some() {
        return Err(Error::InvalidGroups);
    }
    match claims.0.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| item.as_str().map(str::to_owned).ok_or(Error::InvalidGroups))
            .collect::<Result<_, _>>()
            .map(Some),
        Some(_) => Err(Error::InvalidGroups),
    }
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

/// Reads userinfo about `subject`, as JSON or as a signed JWT, which must name the issuer and
/// this client.
async fn userinfo<C>(
    provider: &Provider,
    discovered: &Discovered,
    http: &C,
    url: &Url,
    access_token: &AccessToken,
    subject: &SubjectIdentifier,
) -> Result<UserInfoClaims<OtherClaims, CoreGenderClaim>, Error>
where
    C: for<'c> AsyncHttpClient<'c>,
{
    let unreadable = || Error::Unreadable { step: Step::UserInfo };
    let mut authorization = HeaderValue::from_str(&format!("Bearer {}", access_token.secret()))
        .map_err(|_| Error::Unreadable { step: Step::Token })?;
    authorization.set_sensitive(true);
    let request = Request::builder()
        .method(Method::GET)
        .uri(url.as_str())
        .header(ACCEPT, HeaderValue::from_static("application/json"))
        .header(AUTHORIZATION, authorization)
        .body(Vec::new())
        .map_err(|_| unreadable())?;
    let response = http.call(request).await.map_err(|error| Error::Unreachable {
        step: Step::UserInfo,
        message: error.to_string(),
    })?;
    let status = response.status();
    let refused = Error::Status {
        step: Step::UserInfo,
        status: status.as_u16(),
    };
    if status != StatusCode::OK {
        return Err(refused);
    }
    // The media type without its parameters, as openidconnect reads it; JSON when absent.
    let media_type = match response.headers().get(CONTENT_TYPE) {
        None => Some("application/json".to_owned()),
        Some(value) => value
            .to_str()
            .ok()
            .map(|value| value.split(';').next().unwrap_or_default().to_lowercase()),
    };
    let body = match media_type.as_deref() {
        Some("application/json") => response.into_body(),
        Some("application/jwt") => {
            let token = String::from_utf8(response.into_body()).map_err(|_| unreadable())?;
            keys::verified_payload(
                &discovered.keys,
                http,
                &token,
                provider.client_id.as_str(),
                discovered.issuer.as_str(),
            )
            .await?
            .ok_or_else(unreadable)?
        }
        _ => return Err(refused),
    };
    UserInfoClaims::from_json::<Infallible>(&body, Some(subject)).map_err(|error| match error {
        UserInfoError::ClaimsVerification(ClaimsVerificationError::InvalidSubject(_)) => Error::SubjectMismatch,
        _ => unreadable(),
    })
}
