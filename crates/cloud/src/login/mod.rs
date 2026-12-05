//! Signing in to the cloud: the `/login` page and each method's routes.
//! A successful sign-in opens a browser session and returns to `return_to`
//! (a path on the cloud, usually `/oauth/authorize?...`).

mod email;
pub mod github;
mod saml;
pub mod second_factor;
mod upstream;

pub use self::saml::{saml_sp, test_url};

use std::sync::Arc;

use axum::{
    Json, Router,
    extract::{Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
};
use carrack_core::{Error, auth::hash_secret};
use carrack_oidc::random_secret;
use chrono::{Duration, Utc};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{
    Cloud, Origin,
    accounts::{self, Verified},
    db::db_err,
    error::ApiError,
    pages::{self, escape},
};

/// What a callback answers when it finds no sign-in to finish.
const UNKNOWN_SIGN_IN: &str =
    "This sign-in is unknown, expired, or was started in another browser. Start it again in this one.";

/// How long a person may spend at an upstream IdP.
const LOGIN_TTL: Duration = Duration::minutes(10);

pub fn router() -> Router<Arc<Cloud>> {
    Router::new()
        .route("/", get(home))
        .route("/login", get(login_page))
        .route("/logout", post(logout))
        .route("/login/github", get(github::start))
        .route("/login/github/callback", get(github::callback))
        .route("/login/google", get(upstream::google))
        .route("/login/google/callback", get(upstream::callback))
        .route("/login/sso", post(upstream::company))
        .route("/login/sso/callback", get(upstream::callback))
        .route("/login/saml/{company}/metadata", get(saml::metadata))
        .route("/login/saml/{company}/acs", post(saml::acs))
        .route("/login/saml/{company}/confirm", post(saml::confirm))
        .route("/login/email", post(email::send))
        .route("/login/email/verify", get(email::confirm).post(email::verify))
        .route("/login/two-factor", get(second_factor::page).post(second_factor::verify))
        .route("/login/two-factor/passkey/start", post(second_factor::passkey_start))
        .route("/login/two-factor/passkey/finish", post(second_factor::passkey_finish))
}

/// Only paths on the cloud itself, so a sign-in link cannot send people
/// elsewhere.
pub fn safe_return(return_to: Option<&str>) -> String {
    match return_to {
        Some(path)
            if path.starts_with('/')
                && !path.starts_with("//")
                && !path.starts_with("/\\")
                && path.len() <= 4096
                && !path.chars().any(char::is_control) =>
        {
            path.to_owned()
        }
        _ => "/".to_owned(),
    }
}

/// Where a form on a sign-in page that returns to `return_to` may land
/// through the cloud's redirects: the origin of the OAuth client's
/// registered redirect URI when it returns to `/oauth/authorize`. The
/// pages' `form-action` allows these and the cloud itself, nothing else.
pub async fn return_origins(cloud: &Cloud, return_to: &str) -> Vec<String> {
    let Ok(url) = cloud.config.public_url.join(return_to) else { return Vec::new() };
    if url.path() != "/oauth/authorize" {
        return Vec::new();
    }
    let param = |name: &str| url.query_pairs().find(|(key, _)| key == name).map(|(_, value)| value.into_owned());
    let (Some(client_id), Some(redirect_uri)) = (param("client_id"), param("redirect_uri")) else {
        return Vec::new();
    };
    match crate::oauth::clients::find(cloud, &client_id).await {
        Ok(Some(client)) if client.redirect_allowed(cloud, &redirect_uri) => {
            url::Url::parse(&redirect_uri).map(|uri| vec![uri.origin().ascii_serialization()]).unwrap_or_default()
        }
        _ => Vec::new(),
    }
}

/// An upstream sign-in in progress.
pub struct LoginState {
    pub method: String,
    pub company_id: Option<String>,
    pub nonce: String,
    pub verifier: String,
    pub return_to: String,
}

/// The cookie that binds a sign-in to the browser that started it.
const BINDING_COOKIE: &str = "carrack_login";

/// Records a sign-in waiting for its upstream callback, bound to this
/// browser; returns its state and the `Set-Cookie` value for the binding.
pub async fn begin(cloud: &Cloud, login: &LoginState) -> carrack_core::Result<(String, HeaderValue)> {
    let state = random_secret();
    let cookie = begin_with(cloud, &state, login).await?;
    Ok((state, cookie))
}

/// Records a sign-in under a `state` the caller chose, bound to this browser
/// against login CSRF: it is stored under an id that needs both `state`
/// (which the IdP sends back) and the secret in [`BINDING_COOKIE`], whose
/// `Set-Cookie` value this returns, so a response finished in another
/// browser finds nothing. SAML responses arrive as cross-site POSTs, so with
/// secure cookies the binding is `SameSite=None`; otherwise `Lax`, which
/// same-site POSTs in development still carry.
pub async fn begin_with(cloud: &Cloud, state: &str, login: &LoginState) -> carrack_core::Result<HeaderValue> {
    let binding = random_secret();
    store(cloud, &bound_id(state, &binding), login).await?;
    let attributes = if cloud.config.secure_cookies() { "SameSite=None; Secure" } else { "SameSite=Lax" };
    let cookie =
        format!("{BINDING_COOKIE}={binding}; Path=/login; Max-Age={}; HttpOnly; {attributes}", LOGIN_TTL.num_seconds());
    Ok(HeaderValue::from_str(&cookie).expect("a valid cookie"))
}

/// Records a sign-in under `state` alone, for a test sign-in started from the
/// API that signs nobody in.
pub async fn begin_unbound(cloud: &Cloud, state: &str, login: &LoginState) -> carrack_core::Result<()> {
    store(cloud, &hash_secret(state), login).await
}

fn bound_id(state: &str, binding: &str) -> String {
    hash_secret(&format!("{state}.{binding}"))
}

async fn store(cloud: &Cloud, id: &str, login: &LoginState) -> carrack_core::Result<()> {
    let mut tx = cloud.db.begin().await.map_err(db_err)?;
    sqlx::query("DELETE FROM login_states WHERE expires_at <= now()").execute(&mut *tx).await.map_err(db_err)?;
    sqlx::query(
        "INSERT INTO login_states (id, method, company_id, nonce, verifier, return_to, expires_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(id)
    .bind(&login.method)
    .bind(&login.company_id)
    .bind(&login.nonce)
    .bind(&login.verifier)
    .bind(&login.return_to)
    .bind(Utc::now() + LOGIN_TTL)
    .execute(&mut *tx)
    .await
    .map_err(db_err)?;
    tx.commit().await.map_err(db_err)
}

/// Takes a pending sign-in started in this browser, so its state works
/// once. Without the browser's binding cookie there is nothing to take.
pub async fn take(cloud: &Cloud, state: &str, headers: &HeaderMap) -> carrack_core::Result<Option<LoginState>> {
    let binding = headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .find_map(|pair| pair.trim().strip_prefix(BINDING_COOKIE)?.strip_prefix('='))
        .filter(|value| !value.is_empty());
    match binding {
        Some(binding) => take_id(cloud, &bound_id(state, binding)).await,
        None => Ok(None),
    }
}

/// Takes a sign-in recorded with [`begin_unbound`].
pub async fn take_unbound(cloud: &Cloud, state: &str) -> carrack_core::Result<Option<LoginState>> {
    take_id(cloud, &hash_secret(state)).await
}

async fn take_id(cloud: &Cloud, id: &str) -> carrack_core::Result<Option<LoginState>> {
    let row: Option<(String, Option<String>, String, String, String)> = sqlx::query_as(
        "DELETE FROM login_states WHERE id = $1 AND expires_at > now() \
         RETURNING method, company_id, nonce, verifier, return_to",
    )
    .bind(id)
    .fetch_optional(&cloud.db)
    .await
    .map_err(db_err)?;
    Ok(row.map(|(method, company_id, nonce, verifier, return_to)| LoginState {
        method,
        company_id,
        nonce,
        verifier,
        return_to,
    }))
}

/// Opens the session and goes back to where the sign-in started, unless a
/// company enforces SSO for the address (or for the account the identity
/// already belongs to) and this sign-in did not come through it; through the
/// second factor when the account has one and did not sign in with company
/// SSO.
pub async fn finish(cloud: &Cloud, origin: &Origin, verified: Verified, return_to: &str) -> Response {
    // Enforcement and accounts must see the address in the one form every
    // domain match uses.
    let verified = match carrack_core::identity::normalize_email(&verified.email) {
        Ok(email) => Verified { email, ..verified },
        Err(reason) => return pages::error(StatusCode::BAD_REQUEST, &format!("This sign-in was refused: {reason}.")),
    };
    match company_sso_required(cloud, &verified).await {
        Ok(Some(email)) => return sso_required(&email, return_to),
        Ok(None) => {}
        Err(err) => return failure(err),
    }
    let company = verified.company_id.is_some();
    match accounts::sign_in(cloud, origin, verified).await {
        Ok((user, cookie)) => {
            tracing::info!(user = user.id, "signed in to the cloud");
            let second = match cloud.db.acquire().await {
                Ok(mut conn) => !company && matches!(crate::two_factor::enabled(&mut conn, &user.id).await, Ok(true)),
                Err(_) => true,
            };
            let next = if second { second_factor::challenge_url(return_to) } else { return_to.to_owned() };
            let mut response = Redirect::to(&next).into_response();
            response.headers_mut().insert(header::SET_COOKIE, accounts::set_cookie(cloud, &cookie));
            response
        }
        Err(err) => failure(err),
    }
}

/// The address that must sign in through its company's SSO, when this
/// sign-in did not.
async fn company_sso_required(cloud: &Cloud, verified: &Verified) -> carrack_core::Result<Option<String>> {
    let linked: Option<String> = sqlx::query_scalar(
        "SELECT u.email FROM identities i JOIN users u ON u.id = i.user_id WHERE i.provider = $1 AND i.subject = $2",
    )
    .bind(&verified.provider)
    .bind(&verified.subject)
    .fetch_optional(&cloud.db)
    .await
    .map_err(db_err)?;
    for email in std::iter::once(verified.email.clone()).chain(linked) {
        if let Some(company) = crate::sso::enforcing_company(cloud, &email).await?
            && verified.company_id.as_deref() != Some(company.as_str())
        {
            return Ok(Some(email));
        }
    }
    Ok(None)
}

/// Tells someone whose company enforces SSO to sign in through it, with the
/// button to do so.
pub fn sso_required(email: &str, return_to: &str) -> Response {
    let domain = email.rsplit_once('@').map(|(_, d)| d).unwrap_or_default();
    let body = format!(
        r#"<p class="alert" role="alert">{domain} requires signing in with your company's single sign-on.</p>
<div class="card"><form method="post" action="/login/sso">
<input type="hidden" name="email" value="{email}">
<input type="hidden" name="return_to" value="{return_to}">
<button class="button primary" type="submit">Continue with company SSO</button>
</form></div>"#,
        domain = escape(domain),
        email = escape(email),
        return_to = escape(return_to),
    );
    pages::page(StatusCode::FORBIDDEN, "Sign in", "Use company SSO", None, &body)
}

/// An error page for a sign-in that cannot go on. Internal errors are logged
/// and not shown.
pub fn failure(err: Error) -> Response {
    match err {
        Error::Invalid(message) | Error::Forbidden(message) => pages::error(StatusCode::BAD_REQUEST, &message),
        Error::Upstream(message) => {
            tracing::warn!(error = message, "sign-in failed upstream");
            pages::error(StatusCode::BAD_GATEWAY, "The identity provider could not be reached. Try again.")
        }
        other => {
            tracing::error!(error = %other, "sign-in failed");
            pages::error(StatusCode::INTERNAL_SERVER_ERROR, "The sign-in could not be completed. Try again.")
        }
    }
}

/// `GET /v1/sign-in`: the methods this cloud signs people in with, so a
/// dashboard can offer them before sending people here: `github` and
/// `google` when configured, `email` always, and `sso` once a company has
/// single sign-on on a verified domain; and whether sign-ups are `open` or
/// limited to the `allowlist`.
pub async fn methods(State(cloud): State<Arc<Cloud>>) -> Result<Json<Value>, ApiError> {
    let sso: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM company_domains d JOIN company_sso s ON s.company_id = d.company_id \
         WHERE d.verified_at IS NOT NULL)",
    )
    .fetch_one(&cloud.db)
    .await
    .map_err(db_err)?;
    let methods: Vec<&str> = [
        cloud.config.github.is_some().then_some("github"),
        cloud.config.google.is_some().then_some("google"),
        Some("email"),
        sso.then_some("sso"),
    ]
    .into_iter()
    .flatten()
    .collect();
    let sign_ups = if cloud.config.signup_allowlist.is_empty() { "open" } else { "allowlist" };
    Ok(Json(json!({ "methods": methods, "sign_ups": sign_ups })))
}

#[derive(Deserialize)]
pub struct LoginParams {
    return_to: Option<String>,
    error: Option<String>,
    /// Go straight to one method: `github` and `google` redirect to the
    /// provider, `email` and `sso` show only that form.
    method: Option<String>,
}

async fn login_page(State(cloud): State<Arc<Cloud>>, Query(params): Query<LoginParams>) -> Response {
    let return_to = escape(&safe_return(params.return_to.as_deref()));
    let encoded: String =
        url::form_urlencoded::byte_serialize(safe_return(params.return_to.as_deref()).as_bytes()).collect();
    let method = params.method.as_deref().filter(|_| params.error.is_none());
    match method {
        Some("github") if cloud.config.github.is_some() => {
            return Redirect::to(&format!("/login/github?return_to={encoded}")).into_response();
        }
        Some("google") if cloud.config.google.is_some() => {
            return Redirect::to(&format!("/login/google?return_to={encoded}")).into_response();
        }
        _ => {}
    }
    let email_form = format!(
        r#"<form method="post" action="/login/email">
<label for="email">Email</label>
<input id="email" name="email" type="email" autocomplete="email" required aria-describedby="email-hint"{}>
<p class="hint" id="email-hint">We'll send you a link to sign in. New here? It creates your account.</p>
<input type="hidden" name="return_to" value="{return_to}">
<button class="button primary" type="submit">Email me a sign-in link</button>
</form>"#,
        if method == Some("email") { " autofocus" } else { "" }
    );
    let sso_form = format!(
        r#"<form method="post" action="/login/sso">
<label for="sso-email">Work email</label>
<input id="sso-email" name="email" type="email" autocomplete="email" required aria-describedby="sso-hint"{}>
<p class="hint" id="sso-hint">For companies that sign in with their own identity provider.</p>
<input type="hidden" name="return_to" value="{return_to}">
<button class="button" type="submit">Sign in with SSO</button>
</form>"#,
        if method == Some("sso") { " autofocus" } else { "" }
    );
    match method {
        Some("email") => {
            let body = format!(r#"<div class="card">{email_form}</div>"#);
            return pages::page(StatusCode::OK, "Sign in", "Continue with email", None, &body);
        }
        Some("sso") => {
            let body = format!(r#"<div class="card">{sso_form}</div>"#);
            let any_idp = ["https:".to_owned(), "http:".to_owned()];
            return pages::scripted(StatusCode::OK, "Sign in", "Sign in with SSO", None, &body, None, &any_idp);
        }
        _ => {}
    }
    let mut body = String::new();
    if let Some(error) = &params.error {
        body.push_str(&format!(r#"<p class="alert" role="alert">{}</p>"#, escape(error)));
    }
    body.push_str(r#"<div class="card">"#);
    let mut providers = String::new();
    if cloud.config.github.is_some() {
        providers.push_str(&format!(
            r#"<a class="button" href="/login/github?return_to={encoded}">Continue with GitHub</a>"#
        ));
    }
    if cloud.config.google.is_some() {
        providers.push_str(&format!(
            r#"<a class="button" href="/login/google?return_to={encoded}">Continue with Google</a>"#
        ));
    }
    if !providers.is_empty() {
        body.push_str(&providers);
        body.push_str(r#"<div class="or" aria-hidden="true">or</div>"#);
    }
    body.push_str(&email_form);
    body.push_str(r#"<div class="or" aria-hidden="true">or</div>"#);
    body.push_str(&sso_form);
    body.push_str("</div>");
    // Its SSO form redirects to whichever IdP the email's company uses.
    let any_idp = ["https:".to_owned(), "http:".to_owned()];
    pages::scripted(
        StatusCode::OK,
        "Sign in",
        "Sign in to Carrack",
        Some("One account for every Carrack registry"),
        &body,
        None,
        &any_idp,
    )
}

/// Signed in: who, and a way out. Signed out: the sign-in page.
async fn home(State(cloud): State<Arc<Cloud>>, headers: HeaderMap) -> Response {
    match accounts::session(&cloud, &headers).await {
        Ok(Some(session)) => {
            let body = format!(
                r#"<div class="card"><p class="who" role="status">{}<span>Signed in as <strong>{}</strong>.</span></p>
<form method="post" action="/logout"><button class="button" type="submit">Sign out</button></form></div>"#,
                pages::avatar(&session.user.id),
                escape(&session.user.email)
            );
            pages::page(StatusCode::OK, "Signed in", "You're signed in", None, &body)
        }
        Ok(None) => Redirect::to("/login").into_response(),
        Err(err) => failure(err),
    }
}

async fn logout(State(cloud): State<Arc<Cloud>>, origin: Origin, headers: HeaderMap) -> Response {
    if !accounts::same_site(&cloud, &headers) {
        return pages::error(StatusCode::FORBIDDEN, "Sign out from the Carrack Cloud page.");
    }
    if let Ok(Some(session)) = accounts::pending_session(&cloud, &headers).await
        && let Err(err) = accounts::end_session(&cloud, &session, &origin).await
    {
        return failure(err);
    }
    let mut response = Redirect::to("/login").into_response();
    response.headers_mut().insert(header::SET_COOKIE, accounts::set_cookie(&cloud, ""));
    response
}
