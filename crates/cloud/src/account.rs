//! Account settings that have to happen on the cloud's own pages, reached
//! from the dashboard's account settings and returning there:
//!
//! - adding a passkey or security key, since WebAuthn binds keys to the
//!   relying party (the cloud's host), whose origin has to run the ceremony;
//! - linking GitHub, which needs the signed-in browser to visit GitHub;
//! - confirming a second factor with a passkey (`/account/verify`), which
//!   lets the browser session change the account for a few minutes.
//!
//! On an account with two-factor authentication, adding a passkey and
//! linking GitHub first need a current second factor (see
//! `api::security`), so a session alone cannot add a way in.

use std::sync::Arc;

use axum::{
    Form, Json, Router,
    extract::{OriginalUri, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
};
use gantry_core::Error;
use serde::Deserialize;
use serde_json::{Value, json};
use url::Url;
use webauthn_rs::prelude::{PublicKeyCredential, RegisterPublicKeyCredential};

use crate::{
    Cloud, Origin,
    accounts::{self, Session},
    config::is_localhost,
    db::db_err,
    error::ApiError,
    login::{failure, github, safe_return},
    pages::{self, escape},
    two_factor::{self, Attempt, Outcome},
};

pub fn router() -> Router<Arc<Cloud>> {
    Router::new()
        .route("/account/passkeys/new", get(new_passkey))
        .route("/account/passkeys/start", post(passkey_start))
        .route("/account/passkeys/finish", post(passkey_finish))
        .route("/account/link/github", get(link_github))
        .route("/account/return", get(back))
        .route("/account/verify", get(verify_page).post(verify_code))
        .route("/account/verify/passkey/start", post(verify_passkey_start))
        .route("/account/verify/passkey/finish", post(verify_passkey_finish))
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
    match confirmed(&cloud, &session).await {
        Ok(true) => {}
        Ok(false) => return verify_first(&uri),
        Err(err) => return failure(err),
    }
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
        back = pages::script_string(back.as_str()),
    );
    pages::scripted(
        StatusCode::OK,
        "Add a passkey",
        "Add a passkey or security key",
        Some(&format!("For {}", session.user.email)),
        &body,
        Some(&script),
        &[],
    )
}

/// Whether `session` may change the account's sign-in: the account has no
/// two-factor authentication, or the session confirmed a factor lately.
async fn confirmed(cloud: &Cloud, session: &Session) -> gantry_core::Result<bool> {
    let mut conn = cloud.db.acquire().await.map_err(db_err)?;
    Ok(!two_factor::enabled(&mut conn, &session.user.id).await?
        || two_factor::stepped_up(&mut conn, &session.id).await?.is_some())
}

/// To `/account/verify`, coming back to `uri` afterwards.
fn verify_first(uri: &axum::http::Uri) -> Response {
    let here = uri.path_and_query().map(|p| p.as_str()).unwrap_or("/");
    let encoded: String = url::form_urlencoded::byte_serialize(here.as_bytes()).collect();
    Redirect::to(&format!("/account/verify?return_to={encoded}")).into_response()
}

/// Where `/account/verify` goes once confirmed: a dashboard page, or a path
/// on the cloud.
fn verified_return(cloud: &Cloud, return_to: Option<&str>) -> String {
    match dashboard_return(cloud, return_to) {
        Some(url) => url.to_string(),
        None => safe_return(return_to),
    }
}

/// `GET /account/verify`: confirm a second factor (a code or a passkey) for
/// this browser session, then go back.
async fn verify_page(
    State(cloud): State<Arc<Cloud>>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    Query(params): Query<ReturnParams>,
) -> Response {
    let session = match signed_in(&cloud, &headers, &uri).await {
        Ok(session) => session,
        Err(response) => return response,
    };
    render_verify(&cloud, &session, params.return_to.as_deref(), None).await
}

async fn render_verify(cloud: &Cloud, session: &Session, return_to: Option<&str>, error: Option<&str>) -> Response {
    let back = verified_return(cloud, return_to);
    let status = match two_factor::status(cloud, &session.user.id).await {
        Ok(status) => status,
        Err(err) => return failure(err),
    };
    if !status.enabled {
        return Redirect::to(&back).into_response();
    }
    let mut body = String::new();
    if let Some(message) = error {
        body.push_str(&format!(r#"<p class="alert" role="alert">{}</p>"#, escape(message)));
    }
    body.push_str(r#"<p class="alert" role="alert" id="webauthn-error" hidden></p><div class="card">"#);
    let passkeys = !status.passkeys.is_empty() && cloud.webauthn.is_some();
    if passkeys {
        body.push_str(
            r#"<button class="button primary" type="button" id="passkey">Use a passkey or security key</button>"#,
        );
        body.push_str(r#"<div class="or" aria-hidden="true">or</div>"#);
    }
    body.push_str(&format!(
        r#"<form method="post" action="/account/verify">
<label for="code">Authentication code</label>
<input id="code" name="code" autocomplete="one-time-code" inputmode="text" required autofocus aria-describedby="code-hint">
<p class="hint" id="code-hint">The 6-digit code from your authenticator app, or a recovery code.</p>
<input type="hidden" name="return_to" value="{return_to}">
<button class="button{primary}" type="submit">Confirm</button>
</form></div>
<a class="button" href="{back}">Cancel</a>"#,
        return_to = escape(return_to.unwrap_or("/")),
        back = escape(&back),
        primary = if passkeys { "" } else { " primary" },
    ));
    let script = passkeys.then(|| {
        format!(
            r#"
document.getElementById('passkey').addEventListener('click', async () => {{
  try {{
    const {{ options, handle }} = await postJson('/account/verify/passkey/start', {{}});
    const publicKey = options.publicKey;
    publicKey.challenge = fromB64(publicKey.challenge);
    for (const c of publicKey.allowCredentials || []) c.id = fromB64(c.id);
    const credential = await navigator.credentials.get({{ publicKey }});
    const r = credential.response;
    await postJson('/account/verify/passkey/finish', {{
      handle,
      credential: {{
        id: credential.id, rawId: toB64(credential.rawId), type: credential.type, extensions: {{}},
        response: {{
          authenticatorData: toB64(r.authenticatorData), clientDataJSON: toB64(r.clientDataJSON),
          signature: toB64(r.signature), userHandle: r.userHandle ? toB64(r.userHandle) : null,
        }},
      }},
    }});
    window.location.assign({back});
  }} catch (error) {{
    showError(error.name === 'NotAllowedError' ? 'The passkey prompt was dismissed or timed out. Try again.' : error.message);
  }}
}});"#,
            back = pages::script_string(&back),
        )
    });
    let targets: Vec<String> =
        dashboard_return(cloud, return_to).map(|url| url.origin().ascii_serialization()).into_iter().collect();
    pages::scripted(
        if error.is_some() { StatusCode::BAD_REQUEST } else { StatusCode::OK },
        "Confirm it's you",
        "Confirm it's you",
        Some(&format!("Before you change how {} signs in", session.user.email)),
        &body,
        script.as_deref(),
        &targets,
    )
}

#[derive(Deserialize)]
pub struct VerifyForm {
    code: String,
    return_to: Option<String>,
}

/// `POST /account/verify` with a code.
async fn verify_code(
    State(cloud): State<Arc<Cloud>>,
    OriginalUri(uri): OriginalUri,
    origin: Origin,
    headers: HeaderMap,
    Form(form): Form<VerifyForm>,
) -> Response {
    if !accounts::same_site(&cloud, &headers) {
        return pages::error(StatusCode::FORBIDDEN, "Confirm on the Gantry Cloud page.");
    }
    let session = match signed_in(&cloud, &headers, &uri).await {
        Ok(session) => session,
        Err(response) => return response,
    };
    let attempt = Attempt {
        user: &session.user,
        origin: &origin,
        credential: Some(&session.id),
        purpose: "step_up",
        session: None,
    };
    let message = match two_factor::verify_code(&cloud, &attempt, &form.code).await {
        Ok(Outcome::Verified(..)) => match cloud.db.acquire().await.map_err(db_err) {
            Ok(mut conn) => match two_factor::record_step_up(&mut conn, &session.id).await {
                Ok(_) => return Redirect::to(&verified_return(&cloud, form.return_to.as_deref())).into_response(),
                Err(err) => return failure(err),
            },
            Err(err) => return failure(err),
        },
        Ok(Outcome::Wrong) => "That code didn't work. Try again.",
        Ok(Outcome::Limited) => crate::login::second_factor::LIMITED,
        Err(err) => return failure(err),
    };
    render_verify(&cloud, &session, form.return_to.as_deref(), Some(message)).await
}

async fn verify_passkey_start(State(cloud): State<Arc<Cloud>>, headers: HeaderMap) -> Result<Json<Value>, ApiError> {
    let session = session_for_api(&cloud, &headers).await?;
    let (options, handle) = two_factor::begin_assertion(&cloud, &session.user).await?;
    Ok(Json(json!({ "options": options, "handle": handle })))
}

#[derive(Deserialize)]
pub struct VerifyPasskey {
    handle: String,
    credential: PublicKeyCredential,
}

async fn verify_passkey_finish(
    State(cloud): State<Arc<Cloud>>,
    origin: Origin,
    headers: HeaderMap,
    Json(body): Json<VerifyPasskey>,
) -> Result<Response, ApiError> {
    let session = session_for_api(&cloud, &headers).await?;
    let attempt = Attempt {
        user: &session.user,
        origin: &origin,
        credential: Some(&session.id),
        purpose: "step_up",
        session: None,
    };
    match two_factor::finish_assertion(&cloud, &attempt, &body.handle, &body.credential).await? {
        Outcome::Verified(..) => {
            let until =
                two_factor::record_step_up(&mut *cloud.db.acquire().await.map_err(db_err)?, &session.id).await?;
            Ok(Json(json!({ "step_up_until": until })).into_response())
        }
        Outcome::Wrong => Err(Error::forbidden("the passkey was not accepted").into()),
        Outcome::Limited => {
            let body = json!({ "error": { "code": "rate_limited", "message": crate::login::second_factor::LIMITED } });
            Ok((StatusCode::TOO_MANY_REQUESTS, Json(body)).into_response())
        }
    }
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
    /// A current code, when the session has not confirmed a factor lately.
    code: Option<String>,
}

/// Refuses unless the session may change the account's sign-in, taking
/// `code` as a confirmation of this change alone.
async fn require_confirmed(
    cloud: &Cloud,
    origin: &Origin,
    session: &Session,
    code: Option<&str>,
    purpose: &str,
) -> Result<(), ApiError> {
    if confirmed(cloud, session).await? {
        return Ok(());
    }
    let Some(code) = code.filter(|c| !c.trim().is_empty()) else {
        return Err(Error::forbidden("confirm with a current second factor first").into());
    };
    let attempt = Attempt { user: &session.user, origin, credential: Some(&session.id), purpose, session: None };
    match two_factor::verify_code(cloud, &attempt, code).await? {
        Outcome::Verified(..) => Ok(()),
        Outcome::Wrong => Err(Error::forbidden("that code didn't work").into()),
        Outcome::Limited => Err(Error::forbidden(crate::login::second_factor::LIMITED).into()),
    }
}

async fn passkey_start(
    State(cloud): State<Arc<Cloud>>,
    origin: Origin,
    headers: HeaderMap,
    Json(body): Json<PasskeyStart>,
) -> Result<Json<Value>, ApiError> {
    let session = session_for_api(&cloud, &headers).await?;
    require_confirmed(&cloud, &origin, &session, body.code.as_deref(), "passkey.add").await?;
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
    // Only a confirmed session started the ceremony (`passkey_start`).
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
    match confirmed(&cloud, &session).await {
        Ok(true) => {}
        Ok(false) => return verify_first(&uri),
        Err(err) => return failure(err),
    }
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
