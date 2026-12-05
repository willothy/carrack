//! Sign-in under `/auth`: SSO through an org's OIDC provider, sessions for
//! the dashboard, and trusted publishing's token exchange.
//!
//! SSO uses PKCE twice: the dashboard proves to Carrack that it started the
//! sign-in it redeems, and Carrack proves the same to the IdP.

mod callback;
mod exchange;
mod login;
mod provision;
mod saml;
mod session;

pub(crate) use saml::identity_issuer;

use std::convert::Infallible;

use axum::{
    Router,
    extract::FromRequestParts,
    http::{HeaderMap, HeaderValue, header, request::Parts},
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
};
use carrack_core::{
    Carrack, Ctx, Error,
    auth::{Principal, hash_secret},
    identity::{SignIn, SsoCode, User},
    model::Org,
};
use carrack_oidc::random_secret;
use carrack_saml::ServiceProvider;
use chrono::{Duration, Utc};
use url::Url;

use crate::api::ApiState;

pub(crate) fn router(state: ApiState) -> Router {
    Router::new()
        .route("/auth/sso", get(login::enabled_any))
        .route("/auth/login", get(login::start_any))
        .route("/auth/{org}/sso", get(login::enabled))
        .route("/auth/{org}/login", get(login::start))
        .route("/auth/callback", get(callback::callback))
        .route("/auth/{org}/saml/metadata", get(saml::metadata))
        .route("/auth/{org}/saml/acs", post(saml::acs))
        .route("/auth/token", post(session::redeem))
        .route("/auth/token/inspect", post(session::inspect))
        .route("/auth/logout", post(session::logout))
        .route("/auth/oidc/exchange", post(exchange::exchange))
        .with_state(state)
}

/// The cookie that binds a sign-in to the browser that started it.
const BINDING_COOKIE: &str = "carrack_sign_in";

/// Binds a sign-in to this browser (against login CSRF): returns the secret
/// to keep in [`BINDING_COOKIE`] and the `Set-Cookie` value for it. The
/// sign-in is stored under [`bound_id`], which needs both what the IdP sends
/// back (`state` or `RelayState`) and the cookie, so a response finished in
/// another browser finds nothing. A SAML response arrives as a cross-site
/// POST, so over https the cookie is `SameSite=None; Secure`; over plain
/// http (development) it is `Lax`, which same-site POSTs still carry.
fn bind_browser(carrack: &Carrack) -> (String, HeaderValue) {
    let secret = random_secret();
    let same_site = if carrack.config.public_url.scheme() == "https" { "None; Secure" } else { "Lax" };
    let cookie = format!(
        "{BINDING_COOKIE}={secret}; Path=/auth; Max-Age={}; HttpOnly; SameSite={same_site}",
        login::SIGN_IN_TTL.num_seconds()
    );
    (secret, HeaderValue::from_str(&cookie).expect("a valid cookie"))
}

/// The stored id of a sign-in started with `state` in the browser holding
/// `binding`.
fn bound_id(state: &str, binding: &str) -> String {
    hash_secret(&format!("{state}.{binding}"))
}

/// The [`BINDING_COOKIE`] the browser sent.
fn browser_binding(headers: &HeaderMap) -> Option<&str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .find_map(|pair| pair.trim().strip_prefix(BINDING_COOKIE)?.strip_prefix('='))
        .filter(|value| !value.is_empty())
}

/// The redirect URI to register at the IdP.
pub(crate) fn callback_url(carrack: &Carrack) -> String {
    carrack.config.public_url.join("auth/callback").map(String::from).unwrap_or_default()
}

/// Carrack as a SAML service provider for an org: its entity id (the SP
/// metadata URL) and its Assertion Consumer Service.
pub(crate) fn saml_sp(carrack: &Carrack, org: &str) -> ServiceProvider {
    let url = |path: &str| {
        carrack.config.public_url.join(&format!("auth/{org}/saml/{path}")).map(String::from).unwrap_or_default()
    };
    ServiceProvider { entity_id: url("metadata"), acs_url: url("acs") }
}

pub(crate) use self::{login::allowed_redirect, saml::start as start_saml};

/// How long the dashboard has to redeem its code.
const CODE_TTL: Duration = Duration::seconds(60);

/// Why a sign-in failed, as an OAuth error code and a description for the
/// dashboard.
struct Failure {
    code: &'static str,
    description: String,
}

impl Failure {
    fn denied(description: impl ToString) -> Self {
        Self { code: "access_denied", description: description.to_string() }
    }
}

impl From<Error> for Failure {
    fn from(err: Error) -> Self {
        if let Error::Forbidden(reason) = err {
            return Self::denied(reason);
        }
        tracing::error!(error = %err, "SSO sign-in failed");
        Self { code: "server_error", description: "the sign-in could not be completed".to_owned() }
    }
}

/// Refuses an email outside the connection's allowed domains, unless the
/// org invited it.
async fn allowed_domain(state: &ApiState, org: &Org, allowed: &[String], email: &str) -> Result<(), Failure> {
    let domain = email.rsplit_once('@').map(|(_, domain)| domain).unwrap_or_default();
    if allowed.is_empty() || allowed.iter().any(|d| d == domain) {
        return Ok(());
    }
    let now = Utc::now();
    let invitations = state.carrack.meta.invitations_for_email(email).await?;
    if invitations.iter().any(|i| i.org_id == org.id && i.expires_at > now) {
        return Ok(());
    }
    Err(Failure::denied(format!("{domain} is not an allowed email domain for this org")))
}

/// Stores the one-time code the dashboard redeems for a session, and
/// returns it.
async fn issue_code(
    state: &ApiState,
    org_id: Option<String>,
    user: &User,
    code_challenge: &str,
    sign_in: SignIn,
) -> Result<String, Error> {
    let code = random_secret();
    let grant = SsoCode {
        id: hash_secret(&code),
        org_id,
        user_id: user.id.clone(),
        code_challenge: code_challenge.to_owned(),
        sign_in: Some(sign_in),
        expires_at: Utc::now() + CODE_TTL,
    };
    state.carrack.meta.create_sso_code(&grant).await?;
    Ok(code)
}

/// The caller of an endpoint that takes no credentials, with where they came
/// from for audit events.
struct Client(Ctx);

impl FromRequestParts<ApiState> for Client {
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, state: &ApiState) -> Result<Self, Infallible> {
        Ok(Self(Ctx {
            principal: Principal::Anonymous,
            ip: state.carrack.client_ip(&parts.headers, &parts.extensions),
            user_agent: parts.headers.get(header::USER_AGENT).and_then(|v| v.to_str().ok()).map(str::to_owned),
        }))
    }
}

/// Sends the browser back to the dashboard with `params` added to its URL.
fn back_to(redirect_uri: &Url, params: &[(&str, &str)]) -> Response {
    let mut url = redirect_uri.clone();
    url.query_pairs_mut().extend_pairs(params);
    Redirect::to(url.as_str()).into_response()
}
