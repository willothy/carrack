//! Sign-in under `/auth`: SSO through an org's OIDC provider, sessions for
//! the dashboard, and trusted publishing's token exchange.
//!
//! SSO uses PKCE twice: the dashboard proves to Gantry that it started the
//! sign-in it redeems, and Gantry proves the same to the IdP.

mod callback;
mod exchange;
mod login;
mod provision;
mod session;

use std::convert::Infallible;

use axum::{
    Router,
    extract::FromRequestParts,
    http::{header, request::Parts},
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
};
use gantry_core::{Ctx, Gantry, auth::Principal};
use url::Url;

use crate::api::ApiState;

pub(crate) fn router(state: ApiState) -> Router {
    Router::new()
        .route("/auth/sso", get(login::enabled_any))
        .route("/auth/login", get(login::start_any))
        .route("/auth/{org}/sso", get(login::enabled))
        .route("/auth/{org}/login", get(login::start))
        .route("/auth/callback", get(callback::callback))
        .route("/auth/token", post(session::redeem))
        .route("/auth/logout", post(session::logout))
        .route("/auth/oidc/exchange", post(exchange::exchange))
        .with_state(state)
}

/// The redirect URI to register at the IdP.
pub(crate) fn callback_url(gantry: &Gantry) -> String {
    gantry.config.public_url.join("auth/callback").map(String::from).unwrap_or_default()
}

/// The caller of an endpoint that takes no credentials, with where they came
/// from for audit events.
struct Client(Ctx);

impl FromRequestParts<ApiState> for Client {
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, state: &ApiState) -> Result<Self, Infallible> {
        Ok(Self(Ctx {
            principal: Principal::Anonymous,
            ip: state.gantry.client_ip(&parts.headers, &parts.extensions),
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
