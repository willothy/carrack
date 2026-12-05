//! Sign-in with GitHub (OAuth apps): the account's primary email, which
//! GitHub must have verified.

use std::sync::Arc;

use axum::{
    extract::{Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Redirect, Response},
};
use carrack_core::Error;
use serde::Deserialize;
use serde_json::Value;

use super::{LoginState, begin, failure, finish, safe_return, take};
use crate::{
    Cloud, Origin,
    accounts::{self, Verified},
    pages,
};

#[derive(Deserialize)]
pub struct StartParams {
    return_to: Option<String>,
}

fn callback_url(cloud: &Cloud) -> String {
    format!("{}/login/github/callback", cloud.issuer)
}

pub async fn start(State(cloud): State<Arc<Cloud>>, Query(params): Query<StartParams>) -> Response {
    redirect(&cloud, "github".into(), safe_return(params.return_to.as_deref())).await
}

/// Sends the browser to GitHub. `method` is `github`, or `github-link:<user
/// id>` to link GitHub to that signed-in user from the account settings.
pub async fn redirect(cloud: &Cloud, method: String, return_to: String) -> Response {
    let Some(github) = &cloud.config.github else {
        return pages::error(StatusCode::NOT_FOUND, "Sign-in with GitHub is not available here.");
    };
    let login = LoginState { method, company_id: None, nonce: String::new(), verifier: String::new(), return_to };
    let (state, cookie) = match begin(cloud, &login).await {
        Ok(started) => started,
        Err(err) => return failure(err),
    };
    let mut url = github.url.join("login/oauth/authorize").expect("a valid GitHub URL");
    url.query_pairs_mut()
        .append_pair("client_id", &github.client_id)
        .append_pair("redirect_uri", &callback_url(cloud))
        .append_pair("scope", "read:user user:email")
        .append_pair("state", &state);
    ([(header::SET_COOKIE, cookie)], Redirect::to(url.as_str())).into_response()
}

#[derive(Deserialize)]
pub struct CallbackParams {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
}

pub async fn callback(
    State(cloud): State<Arc<Cloud>>,
    origin: Origin,
    headers: HeaderMap,
    Query(params): Query<CallbackParams>,
) -> Response {
    let login = match params.state.as_deref() {
        Some(state) => take(&cloud, state, &headers).await,
        None => Ok(None),
    };
    let login = match login {
        Ok(Some(login)) if login.method == "github" || login.method.starts_with("github-link:") => login,
        Ok(_) => return pages::error(StatusCode::BAD_REQUEST, super::UNKNOWN_SIGN_IN),
        Err(err) => return failure(err),
    };
    if params.error.is_some() {
        return pages::error(StatusCode::BAD_REQUEST, "GitHub did not approve the sign-in.");
    }
    let Some(code) = params.code else {
        return pages::error(StatusCode::BAD_REQUEST, "GitHub returned no code.");
    };
    let verified = match verify(&cloud, &code).await {
        Ok(verified) => verified,
        Err(err) => return failure(err),
    };
    let Some(user_id) = login.method.strip_prefix("github-link:") else {
        return finish(&cloud, &origin, verified, &login.return_to).await;
    };
    // Linking: the browser that started it must still be that user's.
    match accounts::session(&cloud, &headers).await {
        Ok(Some(session)) if session.user.id == user_id => {
            match accounts::link(&cloud, &origin, &session, &verified).await {
                Ok(()) => Redirect::to(&login.return_to).into_response(),
                Err(err) => failure(err),
            }
        }
        Ok(_) => {
            pages::error(StatusCode::FORBIDDEN, "Sign in to the account you are linking GitHub to, then try again.")
        }
        Err(err) => failure(err),
    }
}

#[derive(Deserialize)]
struct Email {
    email: String,
    primary: bool,
    verified: bool,
}

/// Redeems the code and reads the account and its primary email.
async fn verify(cloud: &Cloud, code: &str) -> carrack_core::Result<Verified> {
    let github = cloud.config.github.as_ref().ok_or_else(|| Error::invalid("GitHub is not configured"))?;
    let token_url = github.url.join("login/oauth/access_token").map_err(Error::internal)?;
    let client_secret = github.client_secret.get();
    let response = cloud
        .http
        .post(token_url.as_str())
        .map_err(Error::upstream)?
        .header("accept", "application/json")
        .form(&[
            ("client_id", github.client_id.as_str()),
            ("client_secret", &*client_secret),
            ("code", code),
            ("redirect_uri", &callback_url(cloud)),
        ])
        .send()
        .await
        .map_err(|e| Error::upstream(carrack_outbound::describe(e)))?;
    let body: Value = response.json().await.map_err(|e| Error::upstream(carrack_outbound::describe(e)))?;
    let Some(access_token) = body["access_token"].as_str() else {
        let reason = body["error_description"].as_str().or(body["error"].as_str()).unwrap_or("no access token");
        return Err(Error::invalid(format!("GitHub refused the sign-in: {reason}")));
    };
    let get = |path: &str| -> carrack_core::Result<reqwest::RequestBuilder> {
        let url = github.api_url.join(path).map_err(Error::internal)?;
        Ok(cloud
            .http
            .get(url.as_str())
            .map_err(Error::upstream)?
            .bearer_auth(access_token)
            .header("accept", "application/vnd.github+json")
            .header("user-agent", "carrack-cloud"))
    };
    let user: Value = get("user")?
        .send()
        .await
        .and_then(|r| r.error_for_status())
        .map_err(|e| Error::upstream(carrack_outbound::describe(e)))?
        .json()
        .await
        .map_err(|e| Error::upstream(carrack_outbound::describe(e)))?;
    let emails: Vec<Email> = get("user/emails")?
        .send()
        .await
        .and_then(|r| r.error_for_status())
        .map_err(|e| Error::upstream(carrack_outbound::describe(e)))?
        .json()
        .await
        .map_err(|e| Error::upstream(carrack_outbound::describe(e)))?;
    let subject = user["id"].as_i64().ok_or_else(|| Error::upstream("GitHub returned no user id"))?.to_string();
    let email = emails
        .into_iter()
        .find(|e| e.primary && e.verified)
        .ok_or_else(|| Error::invalid("your GitHub account has no verified primary email"))?;
    Ok(Verified {
        provider: "github".into(),
        subject,
        email: email.email,
        name: user["name"].as_str().or(user["login"].as_str()).map(str::to_owned),
        picture: user["avatar_url"].as_str().map(str::to_owned),
        company_id: None,
    })
}
