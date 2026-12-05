//! `GET /oauth/authorize`: the authorization code flow's front channel.
//! Without a cloud session the browser goes to `/login` first and comes
//! back here.

use std::sync::Arc;

use axum::{
    extract::{OriginalUri, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Redirect, Response},
};
use carrack_core::auth::hash_secret;
use carrack_oidc::random_secret;
use chrono::{Duration, Utc};
use serde::Deserialize;
use sqlx::types::Json;
use url::Url;

use super::clients::{self, Client};
use crate::{Cloud, accounts, db::db_err, login::second_factor, pages};

const CODE_TTL: Duration = Duration::seconds(60);

#[derive(Deserialize)]
pub struct AuthorizeParams {
    response_type: Option<String>,
    client_id: Option<String>,
    redirect_uri: Option<String>,
    scope: Option<String>,
    state: Option<String>,
    nonce: Option<String>,
    code_challenge: Option<String>,
    code_challenge_method: Option<String>,
    /// A sign-in method to go straight to without a session (`github`,
    /// `google`, `email`, `sso`), so a dashboard's own method buttons skip
    /// the sign-in page.
    login_method: Option<String>,
}

fn valid_challenge(challenge: &str) -> bool {
    challenge.len() == 43 && challenge.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

pub async fn authorize(
    State(cloud): State<Arc<Cloud>>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    Query(params): Query<AuthorizeParams>,
) -> Response {
    // Until the client and redirect URI check out, errors are shown here:
    // redirecting them would make the cloud an open redirector.
    let client = match params.client_id.as_deref() {
        Some(id) => clients::find(&cloud, id).await,
        None => Ok(None),
    };
    let client = match client {
        Ok(Some(client)) => client,
        Ok(None) => {
            return pages::error(StatusCode::BAD_REQUEST, "This application is not registered with Carrack Cloud.");
        }
        Err(err) => return super::super::login::failure(err),
    };
    let redirect_uri = match params.redirect_uri.as_deref() {
        Some(uri) if client.redirect_allowed(&cloud, uri) => uri.to_owned(),
        _ => return pages::error(StatusCode::BAD_REQUEST, "The application's redirect URI is not registered."),
    };
    let fail = |error: &str, description: &str| {
        let mut url = Url::parse(&redirect_uri).expect("registered redirect URIs parse");
        url.query_pairs_mut().append_pair("error", error).append_pair("error_description", description);
        if let Some(state) = &params.state {
            url.query_pairs_mut().append_pair("state", state);
        }
        Redirect::to(url.as_str()).into_response()
    };
    if params.response_type.as_deref() != Some("code") {
        return fail("unsupported_response_type", "only the code flow is supported");
    }
    let scopes: Vec<&str> = params.scope.as_deref().unwrap_or_default().split(' ').filter(|s| !s.is_empty()).collect();
    let dashboard = matches!(client, Client::Dashboard);
    let known = |s: &&str| matches!(*s, "openid" | "email" | "profile") || (*s == "cloud" && dashboard);
    if scopes.iter().any(|s| !known(s)) {
        return fail("invalid_scope", "the scope names something this client may not ask for");
    }
    if !scopes.contains(&"openid") && !scopes.contains(&"cloud") {
        return fail("invalid_scope", "the scope must include openid");
    }
    let challenge = match (&params.code_challenge, params.code_challenge_method.as_deref()) {
        (Some(challenge), Some("S256")) if valid_challenge(challenge) => Some(challenge.clone()),
        (None, None) if !dashboard => None,
        _ => return fail("invalid_request", "an S256 code_challenge is required"),
    };

    let session = match accounts::pending_session(&cloud, &headers).await {
        Ok(Some(session)) if !session.needs_second_factor => session,
        Ok(pending) => {
            let back = uri.path_and_query().map(|p| p.as_str()).unwrap_or("/oauth/authorize");
            if pending.is_some() {
                return Redirect::to(&second_factor::challenge_url(back)).into_response();
            }
            let back: String = url::form_urlencoded::byte_serialize(back.as_bytes()).collect();
            let method = params
                .login_method
                .as_deref()
                .filter(|m| matches!(*m, "github" | "google" | "email" | "sso"))
                .map(|m| format!("&method={m}"))
                .unwrap_or_default();
            return Redirect::to(&format!("/login?return_to={back}{method}")).into_response();
        }
        Err(err) => return super::super::login::failure(err),
    };
    let code = random_secret();
    let amr = session.amr();
    let companies: Vec<String> = session.company_id.into_iter().collect();
    let stored = sqlx::query(
        "INSERT INTO auth_codes (id, client_id, user_id, redirect_uri, scope, nonce, code_challenge, companies, \
         expires_at, amr, session_id) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
    )
    .bind(hash_secret(&code))
    .bind(client.id())
    .bind(&session.user.id)
    .bind(&redirect_uri)
    .bind(scopes.join(" "))
    .bind(&params.nonce)
    .bind(&challenge)
    .bind(Json(&companies))
    .bind(Utc::now() + CODE_TTL)
    .bind(Json(&amr))
    .bind(&session.id)
    .execute(&cloud.db)
    .await;
    if let Err(err) = stored {
        return super::super::login::failure(db_err(err));
    }
    let _ = sqlx::query("DELETE FROM auth_codes WHERE expires_at <= now()").execute(&cloud.db).await;
    let mut url = Url::parse(&redirect_uri).expect("registered redirect URIs parse");
    url.query_pairs_mut().append_pair("code", &code);
    if let Some(state) = &params.state {
        url.query_pairs_mut().append_pair("state", state);
    }
    Redirect::to(url.as_str()).into_response()
}
