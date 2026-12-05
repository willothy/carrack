//! Account settings that have to happen on the cloud's own pages, reached
//! from the dashboard's account settings and returning there:
//!
//! - adding a passkey or security key, since WebAuthn binds keys to the
//!   relying party (the cloud's host), whose origin has to run the ceremony;
//! - linking GitHub, which needs the signed-in browser to visit GitHub.

use std::sync::Arc;

use axum::{
    Json, Router,
    extract::{OriginalUri, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
};
use gantry_core::Error;
use serde::Deserialize;
use serde_json::{Value, json};
use url::Url;
use webauthn_rs::prelude::RegisterPublicKeyCredential;

use crate::{
    Cloud, Origin,
    accounts::{self, Session},
    config::is_localhost,
    error::ApiError,
    login::{failure, github},
    pages::{self, escape},
    two_factor::{self, Attempt},
};

pub fn router() -> Router<Arc<Cloud>> {
    Router::new()
        .route("/account/passkeys/new", get(new_passkey))
        .route("/account/passkeys/start", post(passkey_start))
        .route("/account/passkeys/finish", post(passkey_finish))
        .route("/account/link/github", get(link_github))
        .route("/account/return", get(back))
}

/// A dashboard URL to return to: on the hosted dashboard's origin, or
/// localhost in development. Anything else goes nowhere.
pub fn dashboard_return(cloud: &Cloud, to: Option<&str>) -> Option<Url> {
    let url = Url::parse(to?).ok()?;
    let allowed = cloud.config.dashboard_origins().iter().any(|origin| origin.origin() == url.origin())
        || (cloud.config.dev && is_localhost(&url));
    allowed.then_some(url)
}

#[derive(Deserialize)]
pub struct ReturnParams {
    return_to: Option<String>,
}

/// The signed-in browser, or a redirect through sign-in back to `uri`.
async fn signed_in(cloud: &Cloud, headers: &HeaderMap, uri: &axum::http::Uri) -> Result<Session, Response> {
    match accounts::session(cloud, headers).await {
        Ok(Some(session)) => Ok(session),
        Ok(None) => {
            let back = uri.path_and_query().map(|p| p.as_str()).unwrap_or("/");
            let back: String = url::form_urlencoded::byte_serialize(back.as_bytes()).collect();
            Err(Redirect::to(&format!("/login?return_to={back}")).into_response())
        }
        Err(err) => Err(failure(err)),
    }
}

async fn new_passkey(
    State(cloud): State<Arc<Cloud>>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    Query(params): Query<ReturnParams>,
) -> Response {
    let Some(back) = dashboard_return(&cloud, params.return_to.as_deref()) else {
        return pages::error(StatusCode::BAD_REQUEST, "Add passkeys from your account settings.");
    };
    if cloud.webauthn.is_none() {
        return pages::error(StatusCode::NOT_FOUND, "Passkeys are not available on this server.");
    }
    let session = match signed_in(&cloud, &headers, &uri).await {
        Ok(session) => session,
        Err(response) => return response,
    };
    let body = format!(
        r#"<p class="alert" role="alert" id="webauthn-error" hidden></p>
<div class="card" id="add">
<form id="passkey-form">
<label for="name">Name</label>
<input id="name" name="name" required maxlength="64" value="Passkey" aria-describedby="name-hint">
<p class="hint" id="name-hint">So you can tell your keys apart, such as "MacBook" or "YubiKey".</p>
<button class="button primary" type="submit">Add passkey</button>
</form>
<a class="button" href="{back}">Cancel</a>
</div>
<div class="card" id="codes" hidden>
<p class="hint" role="status">Two-factor authentication is on. Save these recovery codes somewhere safe: each one signs you in once if you lose your keys. They will not be shown again.</p>
<ul class="codes" id="code-list" aria-label="Recovery codes"></ul>
<a class="button primary" href="{back}">I saved them, continue</a>
</div>"#,
        back = escape(back.as_str()),
    );
    let script = format!(
        r#"
document.getElementById('passkey-form').addEventListener('submit', async (event) => {{
  event.preventDefault();
  try {{
    const {{ options, handle }} = await postJson('/account/passkeys/start', {{ name: document.getElementById('name').value }});
    const publicKey = options.publicKey;
    publicKey.challenge = fromB64(publicKey.challenge);
    publicKey.user.id = fromB64(publicKey.user.id);
    for (const c of publicKey.excludeCredentials || []) c.id = fromB64(c.id);
    const credential = await navigator.credentials.create({{ publicKey }});
    const r = credential.response;
    const {{ recovery_codes }} = await postJson('/account/passkeys/finish', {{
      handle,
      credential: {{
        id: credential.id, rawId: toB64(credential.rawId), type: credential.type, extensions: {{}},
        response: {{
          attestationObject: toB64(r.attestationObject), clientDataJSON: toB64(r.clientDataJSON),
          transports: r.getTransports ? r.getTransports() : undefined,
        }},
      }},
    }});
    if (!recovery_codes) return window.location.assign({back});
    const list = document.getElementById('code-list');
    for (const code of recovery_codes) {{ const item = document.createElement('li'); item.textContent = code; list.append(item); }}
    document.getElementById('add').hidden = true;
    document.getElementById('codes').hidden = false;
  }} catch (error) {{
    showError(error.name === 'NotAllowedError' ? 'The passkey prompt was dismissed or timed out. Try again.'
      : error.name === 'InvalidStateError' ? 'This key is already registered.' : error.message);
  }}
}});"#,
        back = serde_json::to_string(back.as_str()).expect("a string"),
    );
    pages::scripted(
        StatusCode::OK,
        "Add a passkey",
        "Add a passkey or security key",
        Some(&format!("For {}", session.user.email)),
        &body,
        Some(&script),
    )
}

/// The signed-in browser, for the JSON calls the passkey page makes.
async fn session_for_api(cloud: &Cloud, headers: &HeaderMap) -> Result<Session, ApiError> {
    if !accounts::same_site(cloud, headers) {
        return Err(Error::forbidden("cross-site requests are not allowed here").into());
    }
    Ok(accounts::session(cloud, headers).await?.ok_or(Error::Unauthenticated)?)
}

#[derive(Deserialize)]
pub struct PasskeyStart {
    name: String,
}

async fn passkey_start(
    State(cloud): State<Arc<Cloud>>,
    headers: HeaderMap,
    Json(body): Json<PasskeyStart>,
) -> Result<Json<Value>, ApiError> {
    let session = session_for_api(&cloud, &headers).await?;
    let (options, handle) = two_factor::begin_passkey(&cloud, &session.user, &body.name).await?;
    Ok(Json(json!({ "options": options, "handle": handle })))
}

#[derive(Deserialize)]
pub struct PasskeyFinish {
    handle: String,
    credential: RegisterPublicKeyCredential,
}

async fn passkey_finish(
    State(cloud): State<Arc<Cloud>>,
    origin: Origin,
    headers: HeaderMap,
    Json(body): Json<PasskeyFinish>,
) -> Result<Json<Value>, ApiError> {
    let session = session_for_api(&cloud, &headers).await?;
    let attempt = Attempt {
        user: &session.user,
        origin: &origin,
        credential: Some(&session.id),
        purpose: "passkey.add",
        session: None,
    };
    let codes = two_factor::finish_passkey(&cloud, &attempt, &body.handle, &body.credential).await?;
    Ok(Json(json!({ "recovery_codes": codes })))
}

async fn link_github(
    State(cloud): State<Arc<Cloud>>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    Query(params): Query<ReturnParams>,
) -> Response {
    let Some(back) = dashboard_return(&cloud, params.return_to.as_deref()) else {
        return pages::error(StatusCode::BAD_REQUEST, "Link GitHub from your account settings.");
    };
    let session = match signed_in(&cloud, &headers, &uri).await {
        Ok(session) => session,
        Err(response) => return response,
    };
    let encoded: String = url::form_urlencoded::byte_serialize(back.as_str().as_bytes()).collect();
    github::redirect(&cloud, format!("github-link:{}", session.user.id), format!("/account/return?to={encoded}")).await
}

#[derive(Deserialize)]
pub struct BackParams {
    to: Option<String>,
}

/// Back to the dashboard after a linking round trip.
async fn back(State(cloud): State<Arc<Cloud>>, Query(params): Query<BackParams>) -> Response {
    match dashboard_return(&cloud, params.to.as_deref()) {
        Some(url) => Redirect::to(url.as_str()).into_response(),
        None => Redirect::to("/").into_response(),
    }
}
