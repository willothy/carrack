//! The second step of a sign-in with GitHub, Google, or an email link, for
//! accounts with two-factor authentication: a code from the authenticator
//! app or a recovery code, or a passkey. The session exists already but
//! counts as signed out until it passes (see `accounts::session`).

use std::sync::Arc;

use axum::{
    Form, Json,
    extract::{Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Redirect, Response},
};
use gantry_core::Error;
use serde::Deserialize;
use serde_json::{Value, json};
use webauthn_rs::prelude::PublicKeyCredential;

use super::{failure, safe_return};
use crate::{
    Cloud, Origin,
    accounts::{self, Session},
    error::ApiError,
    pages::{self, escape},
    two_factor::{self, Attempt, Outcome},
};

/// Where a sign-in goes when the account still owes its second factor.
pub fn challenge_url(return_to: &str) -> String {
    let encoded: String = url::form_urlencoded::byte_serialize(return_to.as_bytes()).collect();
    format!("/login/two-factor?return_to={encoded}")
}

#[derive(Deserialize)]
pub struct PageParams {
    return_to: Option<String>,
}

pub async fn page(State(cloud): State<Arc<Cloud>>, headers: HeaderMap, Query(params): Query<PageParams>) -> Response {
    let return_to = safe_return(params.return_to.as_deref());
    match accounts::pending_session(&cloud, &headers).await {
        Ok(Some(session)) if session.needs_second_factor => render(&cloud, &session, &return_to, None).await,
        Ok(Some(_)) => Redirect::to(&return_to).into_response(),
        Ok(None) => Redirect::to(&format!("/login?return_to={}", encode(&return_to))).into_response(),
        Err(err) => failure(err),
    }
}

fn encode(value: &str) -> String {
    url::form_urlencoded::byte_serialize(value.as_bytes()).collect()
}

async fn render(cloud: &Cloud, session: &Session, return_to: &str, error: Option<(StatusCode, &str)>) -> Response {
    let status = match two_factor::status(cloud, &session.user.id).await {
        Ok(status) => status,
        Err(err) => return failure(err),
    };
    let mut body = String::new();
    if let Some((_, message)) = error {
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
    let (label, hint) = if status.totp.is_some() {
        ("Authentication code", "The 6-digit code from your authenticator app, or a recovery code.")
    } else {
        ("Recovery code", "One of the recovery codes you saved when you turned on two-factor authentication.")
    };
    body.push_str(&format!(
        r#"<form method="post" action="/login/two-factor">
<label for="code">{label}</label>
<input id="code" name="code" autocomplete="one-time-code" inputmode="text" required autofocus aria-describedby="code-hint">
<p class="hint" id="code-hint">{hint}</p>
<input type="hidden" name="return_to" value="{return_to}">
<button class="button{primary}" type="submit">Verify</button>
</form></div>
<form method="post" action="/logout"><button class="button" type="submit">Sign out</button></form>"#,
        return_to = escape(return_to),
        primary = if passkeys { "" } else { " primary" },
    ));
    let script = passkeys.then(|| {
        format!(
            r#"
document.getElementById('passkey').addEventListener('click', async () => {{
  try {{
    const {{ options, handle }} = await postJson('/login/two-factor/passkey/start', {{}});
    const publicKey = options.publicKey;
    publicKey.challenge = fromB64(publicKey.challenge);
    for (const c of publicKey.allowCredentials || []) c.id = fromB64(c.id);
    const credential = await navigator.credentials.get({{ publicKey }});
    const r = credential.response;
    const {{ redirect }} = await postJson('/login/two-factor/passkey/finish', {{
      handle,
      return_to: {return_to},
      credential: {{
        id: credential.id, rawId: toB64(credential.rawId), type: credential.type, extensions: {{}},
        response: {{
          authenticatorData: toB64(r.authenticatorData), clientDataJSON: toB64(r.clientDataJSON),
          signature: toB64(r.signature), userHandle: r.userHandle ? toB64(r.userHandle) : null,
        }},
      }},
    }});
    window.location.assign(redirect);
  }} catch (error) {{
    showError(error.name === 'NotAllowedError' ? 'The passkey prompt was dismissed or timed out. Try again.' : error.message);
  }}
}});"#,
            return_to = pages::script_string(return_to),
        )
    });
    pages::scripted(
        error.map(|(status, _)| status).unwrap_or(StatusCode::OK),
        "Two-factor authentication",
        "Two-factor authentication",
        Some(&format!("Signing in as {}", session.user.email)),
        &body,
        script.as_deref(),
        &super::return_origins(cloud, return_to).await,
    )
}

#[derive(Deserialize)]
pub struct CodeForm {
    code: String,
    return_to: Option<String>,
}

pub async fn verify(
    State(cloud): State<Arc<Cloud>>,
    origin: Origin,
    headers: HeaderMap,
    Form(form): Form<CodeForm>,
) -> Response {
    if !accounts::same_site(&cloud, &headers) {
        return pages::error(StatusCode::FORBIDDEN, "Enter the code on the Gantry Cloud page.");
    }
    let return_to = safe_return(form.return_to.as_deref());
    let session = match accounts::pending_session(&cloud, &headers).await {
        Ok(Some(session)) if session.needs_second_factor => session,
        Ok(Some(_)) => return Redirect::to(&return_to).into_response(),
        Ok(None) => return Redirect::to(&format!("/login?return_to={}", encode(&return_to))).into_response(),
        Err(err) => return failure(err),
    };
    let attempt = Attempt {
        user: &session.user,
        origin: &origin,
        credential: Some(&session.id),
        purpose: "sign_in",
        session: Some(&session.id),
    };
    match two_factor::verify_code(&cloud, &attempt, &form.code).await {
        Ok(Outcome::Verified(_, session)) => signed_in(&cloud, Redirect::to(&return_to).into_response(), session),
        Ok(Outcome::Wrong) => {
            render(&cloud, &session, &return_to, Some((StatusCode::BAD_REQUEST, "That code didn't work. Try again.")))
                .await
        }
        Ok(Outcome::Limited) => {
            render(&cloud, &session, &return_to, Some((StatusCode::TOO_MANY_REQUESTS, LIMITED))).await
        }
        Err(err) => failure(err),
    }
}

/// `response` with the cookie of the session that replaced the one passing
/// its second factor.
fn signed_in(cloud: &Cloud, mut response: Response, session: Option<String>) -> Response {
    if let Some(value) = session {
        response.headers_mut().insert(header::SET_COOKIE, accounts::set_cookie(cloud, &value));
    }
    response
}

pub const LIMITED: &str = "Too many wrong attempts. Wait 15 minutes, then try again.";

async fn pending(cloud: &Cloud, headers: &HeaderMap) -> Result<Session, ApiError> {
    if !accounts::same_site(cloud, headers) {
        return Err(Error::forbidden("cross-site requests are not allowed here").into());
    }
    match accounts::pending_session(cloud, headers).await? {
        Some(session) if session.needs_second_factor => Ok(session),
        Some(_) => Err(Error::invalid("this sign-in has already passed two-factor authentication").into()),
        None => Err(Error::Unauthenticated.into()),
    }
}

pub async fn passkey_start(State(cloud): State<Arc<Cloud>>, headers: HeaderMap) -> Result<Json<Value>, ApiError> {
    let session = pending(&cloud, &headers).await?;
    let (options, handle) = two_factor::begin_assertion(&cloud, &session.user).await?;
    Ok(Json(json!({ "options": options, "handle": handle })))
}

#[derive(Deserialize)]
pub struct PasskeyFinish {
    handle: String,
    return_to: Option<String>,
    credential: PublicKeyCredential,
}

pub async fn passkey_finish(
    State(cloud): State<Arc<Cloud>>,
    origin: Origin,
    headers: HeaderMap,
    Json(body): Json<PasskeyFinish>,
) -> Result<Response, ApiError> {
    let session = pending(&cloud, &headers).await?;
    let attempt = Attempt {
        user: &session.user,
        origin: &origin,
        credential: Some(&session.id),
        purpose: "sign_in",
        session: Some(&session.id),
    };
    match two_factor::finish_assertion(&cloud, &attempt, &body.handle, &body.credential).await? {
        Outcome::Verified(_, session) => {
            let redirect = Json(json!({ "redirect": safe_return(body.return_to.as_deref()) })).into_response();
            Ok(signed_in(&cloud, redirect, session))
        }
        Outcome::Wrong => Err(Error::forbidden("the passkey was not accepted").into()),
        Outcome::Limited => {
            let body = json!({ "error": { "code": "rate_limited", "message": LIMITED } });
            Ok((StatusCode::TOO_MANY_REQUESTS, Json(body)).into_response())
        }
    }
}
