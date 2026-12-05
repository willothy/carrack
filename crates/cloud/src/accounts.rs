//! Accounts: users, the identities they sign in with, browser sessions on
//! the cloud's pages, and who is calling the API.

use std::sync::Arc;

use axum::{
    extract::FromRequestParts,
    http::{HeaderMap, HeaderValue, Method, header, request::Parts},
};
use chrono::{DateTime, Duration, Utc};
use gantry_core::{
    Error, Result,
    audit::{Actor, ActorKind},
    model::new_id,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::{PgConnection, types::Json};
use url::Url;

use crate::{
    Cloud, Origin, audit,
    credentials::{self, SESSION_PREFIX, TOKEN_PREFIX},
    db::db_err,
    error::ApiError,
};

/// The session cookie. Over HTTPS it carries the `__Host-` prefix, so no
/// other host (a sibling subdomain) can set or shadow it.
fn session_cookie(cloud: &Cloud) -> &'static str {
    if cloud.config.secure_cookies() { "__Host-gantry_cloud" } else { "gantry_cloud" }
}
const SESSION_TTL: Duration = Duration::days(7);

#[derive(Clone, Debug, Serialize, sqlx::FromRow)]
pub struct User {
    pub id: String,
    pub email: String,
    pub name: Option<String>,
    pub picture: Option<String>,
    pub created_at: DateTime<Utc>,
    pub last_login_at: Option<DateTime<Utc>>,
}

macro_rules! user_cols {
    () => {
        "u.id, u.email, u.name, u.picture, u.created_at, u.last_login_at"
    };
}

impl User {
    pub fn actor(&self, credential: Option<&str>) -> Actor {
        Actor {
            kind: ActorKind::User,
            id: Some(self.id.clone()),
            name: Some(self.email.clone()),
            token: credential.map(str::to_owned),
        }
    }
}

pub async fn user(cloud: &Cloud, id: &str) -> Result<Option<User>> {
    sqlx::query_as(concat!("SELECT ", user_cols!(), " FROM users u WHERE u.id = $1"))
        .bind(id)
        .fetch_optional(&cloud.db)
        .await
        .map_err(db_err)
}

/// Who an upstream sign-in says the person is. The email must be verified
/// by whoever asserts it.
#[derive(Serialize, serde::Deserialize)]
pub struct Verified {
    /// `github`, `google`, `email`, or `company:<id>`.
    pub provider: String,
    pub subject: String,
    pub email: String,
    pub name: Option<String>,
    pub picture: Option<String>,
    /// The company whose SSO the person signed in through.
    pub company_id: Option<String>,
}

/// Finds the user by identity, else by verified email (linking the
/// identity), else creates them; then opens a browser session. Returns the
/// user and the session cookie's value.
pub async fn sign_in(cloud: &Cloud, origin: &Origin, verified: Verified) -> Result<(User, String)> {
    let email = verified.email.to_ascii_lowercase();
    let now = Utc::now();
    let mut tx = cloud.db.begin().await.map_err(db_err)?;
    let mut pending = None;
    let by_identity: Option<User> = sqlx::query_as(concat!(
        "SELECT ",
        user_cols!(),
        " FROM identities i JOIN users u ON u.id = i.user_id WHERE i.provider = $1 AND i.subject = $2"
    ))
    .bind(&verified.provider)
    .bind(&verified.subject)
    .fetch_optional(&mut *tx)
    .await
    .map_err(db_err)?;
    let user = match by_identity {
        Some(user) => user,
        None => {
            let by_email: Option<User> =
                sqlx::query_as(concat!("SELECT ", user_cols!(), " FROM users u WHERE u.email = $1 FOR UPDATE"))
                    .bind(&email)
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(db_err)?;
            let existing = by_email.is_some();
            let user = match by_email {
                Some(user) if unlinked(&mut tx, &user.id, &verified.provider).await? => {
                    return Err(Error::forbidden(format!(
                        "Signing in with {} is turned off for this account. Sign in another way, then link it again \
                         from your account settings.",
                        provider_name(&verified.provider)
                    )));
                }
                Some(user) => user,
                None if !cloud.config.may_sign_up(&email) => {
                    return Err(Error::Forbidden(format!(
                        "{email} isn't on the Gantry early-access list yet, so it can't create an account."
                    )));
                }
                None => {
                    let user = User {
                        id: new_id(),
                        email: email.clone(),
                        name: verified.name.clone(),
                        picture: verified.picture.clone(),
                        created_at: now,
                        last_login_at: None,
                    };
                    sqlx::query("INSERT INTO users (id, email, name, picture, created_at) VALUES ($1, $2, $3, $4, $5)")
                        .bind(&user.id)
                        .bind(&user.email)
                        .bind(&user.name)
                        .bind(&user.picture)
                        .bind(now)
                        .execute(&mut *tx)
                        .await
                        .map_err(db_err)?;
                    let record =
                        audit::record(user.actor(None), origin, "user.create", &user.id, json!({ "email": email }));
                    audit::append(&mut tx, &record).await?;
                    user
                }
            };
            // A first factor alone links nothing to an account with two-factor
            // authentication: the identity waits on the session until it passes.
            let identity = PendingIdentity {
                provider: verified.provider.clone(),
                subject: verified.subject.clone(),
                email: email.clone(),
            };
            if existing && verified.company_id.is_none() && crate::two_factor::enabled(&mut tx, &user.id).await? {
                pending = Some(identity);
            } else {
                link_identity(&mut tx, origin, &user, None, &identity).await?;
            }
            user
        }
    };
    let user: User = sqlx::query_as(
        "UPDATE users SET last_login_at = $2, name = coalesce($3, name), picture = coalesce($4, picture) \
         WHERE id = $1 RETURNING id, email, name, picture, created_at, last_login_at",
    )
    .bind(&user.id)
    .bind(now)
    .bind(&verified.name)
    .bind(&verified.picture)
    .fetch_one(&mut *tx)
    .await
    .map_err(db_err)?;
    let session = credentials::issue(SESSION_PREFIX);
    sqlx::query(
        "INSERT INTO sessions (id, secret_hash, user_id, company_id, created_at, expires_at, method, ip, user_agent, \
         last_seen_at, pending_identity) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $5, $10)",
    )
    .bind(&session.id)
    .bind(&session.secret_hash)
    .bind(&user.id)
    .bind(&verified.company_id)
    .bind(now)
    .bind(now + SESSION_TTL)
    .bind(&verified.provider)
    .bind(&origin.ip)
    .bind(&origin.user_agent)
    .bind(pending.as_ref().map(Json))
    .execute(&mut *tx)
    .await
    .map_err(db_err)?;
    let details = json!({ "provider": verified.provider, "company_id": verified.company_id });
    audit::append(&mut tx, &audit::record(user.actor(Some(&session.id)), origin, "auth.login", &user.id, details))
        .await?;
    tx.commit().await.map_err(db_err)?;
    Ok((user, session.value))
}

/// An identity a sign-in named, linked to its account once the sign-in is
/// complete.
#[derive(Serialize, Deserialize)]
pub struct PendingIdentity {
    pub provider: String,
    pub subject: String,
    pub email: String,
}

/// Links `identity` to `user`, audited as `actor_session`'s doing.
pub async fn link_identity(
    conn: &mut PgConnection,
    origin: &Origin,
    user: &User,
    actor_session: Option<&str>,
    identity: &PendingIdentity,
) -> Result<()> {
    let linked = sqlx::query(
        "INSERT INTO identities (provider, subject, user_id, email, created_at) VALUES ($1, $2, $3, $4, now()) \
         ON CONFLICT DO NOTHING",
    )
    .bind(&identity.provider)
    .bind(&identity.subject)
    .bind(&user.id)
    .bind(&identity.email)
    .execute(&mut *conn)
    .await
    .map_err(db_err)?
    .rows_affected();
    if linked == 1 {
        let details = json!({ "provider": identity.provider, "subject": identity.subject, "email": identity.email });
        audit::append(conn, &audit::record(user.actor(actor_session), origin, "identity.link", &user.id, details))
            .await?;
    }
    Ok(())
}

/// Replaces a session that just passed its second factor with a new one
/// (new id and secret) that has, revoking the old: a session value someone
/// else planted or saw while it was pending is worth nothing afterwards. An
/// identity the sign-in named is linked now. Returns the new session's id
/// and cookie value.
pub async fn rotate_session(
    conn: &mut PgConnection,
    origin: &Origin,
    user: &User,
    old: &str,
    second_factor: &str,
) -> Result<Option<(String, String)>> {
    type Row = (Option<String>, Option<String>, DateTime<Utc>, Option<Json<PendingIdentity>>);
    let row: Option<Row> = sqlx::query_as(
        "UPDATE sessions SET revoked_at = now() WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL \
         AND expires_at > now() RETURNING company_id, method, expires_at, pending_identity",
    )
    .bind(old)
    .bind(&user.id)
    .fetch_optional(&mut *conn)
    .await
    .map_err(db_err)?;
    let Some((company_id, method, expires_at, pending)) = row else { return Ok(None) };
    let session = credentials::issue(SESSION_PREFIX);
    sqlx::query(
        "INSERT INTO sessions (id, secret_hash, user_id, company_id, created_at, expires_at, method, ip, user_agent, \
         last_seen_at, second_factor) VALUES ($1, $2, $3, $4, now(), $5, $6, $7, $8, now(), $9)",
    )
    .bind(&session.id)
    .bind(&session.secret_hash)
    .bind(&user.id)
    .bind(&company_id)
    .bind(expires_at)
    .bind(&method)
    .bind(&origin.ip)
    .bind(&origin.user_agent)
    .bind(second_factor)
    .execute(&mut *conn)
    .await
    .map_err(db_err)?;
    if let Some(Json(identity)) = pending {
        link_identity(conn, origin, user, Some(&session.id), &identity).await?;
    }
    Ok(Some((session.id, session.value)))
}

/// A signed-in browser.
pub struct Session {
    pub id: String,
    pub user: User,
    /// The company whose SSO it signed in through.
    pub company_id: Option<String>,
    /// The provider it signed in with (`github`, `email`, `company:<id>`, ...).
    pub method: Option<String>,
    /// The second factor it passed.
    pub second_factor: Option<String>,
    /// The account has two-factor authentication, the session signed in
    /// without company SSO, and it has not passed a second factor yet: it
    /// may only do that, or sign out.
    pub needs_second_factor: bool,
}

impl Session {
    /// The authentication methods for ID tokens' `amr`: how it signed in
    /// (`github`, `google`, `email`, or `sso` for company SSO), plus `mfa`
    /// and `otp` (authenticator app or recovery code) or `hwk` (passkey or
    /// security key) when it passed a second factor.
    pub fn amr(&self) -> Vec<&'static str> {
        let mut amr = vec![match self.method.as_deref() {
            _ if self.company_id.is_some() => "sso",
            Some("github") => "github",
            Some("google") => "google",
            Some("email") => "email",
            Some(method) if method.starts_with("company:") => "sso",
            _ => "unknown",
        }];
        match self.second_factor.as_deref() {
            Some(crate::two_factor::WEBAUTHN) => amr.extend(["mfa", "hwk"]),
            Some(_) => amr.extend(["mfa", "otp"]),
            None => {}
        }
        amr
    }
}

pub fn cookie_value<'a>(cloud: &Cloud, headers: &'a HeaderMap) -> Option<&'a str> {
    let name = session_cookie(cloud);
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find_map(|(key, value)| (key == name).then_some(value))
}

/// The browser's signed-in session. One still owing its second factor is
/// not signed in: see [`pending_session`].
pub async fn session(cloud: &Cloud, headers: &HeaderMap) -> Result<Option<Session>> {
    Ok(pending_session(cloud, headers).await?.filter(|session| !session.needs_second_factor))
}

/// The browser's session, including one that still owes its second factor.
pub async fn pending_session(cloud: &Cloud, headers: &HeaderMap) -> Result<Option<Session>> {
    let Some((id, secret)) = cookie_value(cloud, headers).and_then(|v| credentials::parse(SESSION_PREFIX, v)) else {
        return Ok(None);
    };
    type Row = (String, Option<String>, String, Option<String>, Option<String>, Option<DateTime<Utc>>);
    let row: Option<Row> = sqlx::query_as(
        "SELECT secret_hash, company_id, user_id, method, second_factor, last_seen_at FROM sessions \
         WHERE id = $1 AND revoked_at IS NULL AND expires_at > now()",
    )
    .bind(id)
    .fetch_optional(&cloud.db)
    .await
    .map_err(db_err)?;
    let Some((_, company_id, user_id, method, second_factor, last_seen_at)) =
        row.filter(|(hash, ..)| credentials::matches(secret, hash))
    else {
        return Ok(None);
    };
    let Some(user) = user(cloud, &user_id).await? else { return Ok(None) };
    if !crate::sso::allows(cloud, &user.email, &company_id.iter().cloned().collect::<Vec<_>>()).await? {
        return Ok(None);
    }
    let needs_second_factor = company_id.is_none()
        && second_factor.is_none()
        && crate::two_factor::enabled(&mut *cloud.db.acquire().await.map_err(db_err)?, &user.id).await?;
    if last_seen_at.is_none_or(|at| Utc::now() - at > Duration::minutes(1)) {
        sqlx::query("UPDATE sessions SET last_seen_at = now() WHERE id = $1")
            .bind(id)
            .execute(&cloud.db)
            .await
            .map_err(db_err)?;
    }
    Ok(Some(Session { id: id.to_owned(), user, company_id, method, second_factor, needs_second_factor }))
}

/// Whether the person unlinked `provider` from their account.
async fn unlinked(conn: &mut PgConnection, user_id: &str, provider: &str) -> Result<bool> {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM unlinked_providers WHERE user_id = $1 AND provider = $2)")
        .bind(user_id)
        .bind(provider)
        .fetch_one(conn)
        .await
        .map_err(db_err)
}

pub fn provider_name(provider: &str) -> &str {
    match provider {
        "github" => "GitHub",
        "google" => "Google",
        "email" => "an email link",
        _ => "company SSO",
    }
}

/// Links an identity to the signed-in user from the account settings (the
/// user asked for it, so a different email is fine), and lets its provider
/// link by email again. Refuses an identity another account has.
pub async fn link(cloud: &Cloud, origin: &Origin, session: &Session, verified: &Verified) -> Result<()> {
    let mut tx = cloud.db.begin().await.map_err(db_err)?;
    let owner: Option<String> =
        sqlx::query_scalar("SELECT user_id FROM identities WHERE provider = $1 AND subject = $2")
            .bind(&verified.provider)
            .bind(&verified.subject)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_err)?;
    match owner {
        Some(owner) if owner == session.user.id => {}
        Some(_) => {
            return Err(Error::forbidden(format!(
                "That {} account is linked to another Gantry account. Unlink it there first.",
                provider_name(&verified.provider)
            )));
        }
        None => {
            sqlx::query(
                "INSERT INTO identities (provider, subject, user_id, email, created_at) VALUES ($1, $2, $3, $4, now())",
            )
            .bind(&verified.provider)
            .bind(&verified.subject)
            .bind(&session.user.id)
            .bind(verified.email.to_ascii_lowercase())
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
            let details =
                json!({ "provider": verified.provider, "subject": verified.subject, "email": verified.email });
            let record = audit::record(
                session.user.actor(Some(&session.id)),
                origin,
                "identity.link",
                &session.user.id,
                details,
            );
            audit::append(&mut tx, &record).await?;
        }
    }
    sqlx::query("DELETE FROM unlinked_providers WHERE user_id = $1 AND provider = $2")
        .bind(&session.user.id)
        .bind(&verified.provider)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
    tx.commit().await.map_err(db_err)
}

pub async fn end_session(cloud: &Cloud, session: &Session, origin: &Origin) -> Result<()> {
    let mut tx = cloud.db.begin().await.map_err(db_err)?;
    sqlx::query("UPDATE sessions SET revoked_at = now() WHERE id = $1 AND revoked_at IS NULL")
        .bind(&session.id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
    let record =
        audit::record(session.user.actor(Some(&session.id)), origin, "auth.logout", &session.user.id, json!({}));
    audit::append(&mut tx, &record).await?;
    tx.commit().await.map_err(db_err)
}

/// `Set-Cookie` for the session; an empty value clears it.
pub fn set_cookie(cloud: &Cloud, value: &str) -> HeaderValue {
    let max_age = if value.is_empty() { 0 } else { SESSION_TTL.num_seconds() };
    let secure = if cloud.config.secure_cookies() { "; Secure" } else { "" };
    HeaderValue::from_str(&format!(
        "{}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}{secure}",
        session_cookie(cloud)
    ))
    .expect("a valid cookie")
}

/// Issues a cloud API token (`gtc_`), recording `audit` with it.
pub async fn issue_token(
    conn: &mut PgConnection,
    user_id: &str,
    client_id: Option<&str>,
    scope: &str,
    companies: &[String],
    ttl: Duration,
) -> Result<(String, String)> {
    let token = credentials::issue(TOKEN_PREFIX);
    let now = Utc::now();
    sqlx::query(
        "INSERT INTO api_tokens (id, secret_hash, user_id, client_id, scope, companies, created_at, expires_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(&token.id)
    .bind(&token.secret_hash)
    .bind(user_id)
    .bind(client_id)
    .bind(scope)
    .bind(Json(companies))
    .bind(now)
    .bind(now + ttl)
    .execute(&mut *conn)
    .await
    .map_err(db_err)?;
    Ok((token.id, token.value))
}

/// A live API token: its id, user, scope, and companies.
pub struct ApiToken {
    pub id: String,
    pub user: User,
    pub scope: Vec<String>,
    pub companies: Vec<String>,
    /// The browser session it was issued to.
    pub session_id: Option<String>,
}

pub async fn api_token(cloud: &Cloud, value: &str) -> Result<Option<ApiToken>> {
    let Some((id, secret)) = credentials::parse(TOKEN_PREFIX, value) else { return Ok(None) };
    type Row = (String, String, String, Json<Vec<String>>, Option<String>);
    let row: Option<Row> = sqlx::query_as(
        "SELECT secret_hash, user_id, scope, companies, session_id FROM api_tokens \
         WHERE id = $1 AND revoked_at IS NULL AND expires_at > now()",
    )
    .bind(id)
    .fetch_optional(&cloud.db)
    .await
    .map_err(db_err)?;
    let Some((_, user_id, scope, companies, session_id)) = row.filter(|(hash, ..)| credentials::matches(secret, hash))
    else {
        return Ok(None);
    };
    sqlx::query("UPDATE api_tokens SET last_used_at = now() WHERE id = $1")
        .bind(id)
        .execute(&cloud.db)
        .await
        .map_err(db_err)?;
    let Some(user) = user(cloud, &user_id).await? else { return Ok(None) };
    if !crate::sso::allows(cloud, &user.email, &companies.0).await? {
        return Ok(None);
    }
    Ok(Some(ApiToken {
        id: id.to_owned(),
        user,
        scope: scope.split(' ').map(str::to_owned).collect(),
        companies: companies.0,
        session_id,
    }))
}

pub fn bearer(headers: &HeaderMap) -> Option<&str> {
    headers.get(header::AUTHORIZATION)?.to_str().ok()?.strip_prefix("Bearer ").map(str::trim)
}

/// The signed-in caller of `/v1`: a browser session (the cookie) or a cloud
/// API token with the `cloud` scope.
pub struct Caller {
    pub user: User,
    /// The session or token id.
    pub credential: String,
    /// The browser session behind the call: the cookie's, or the one the
    /// token was issued to.
    pub session: Option<String>,
    pub origin: Origin,
}

impl Caller {
    pub fn actor(&self) -> Actor {
        self.user.actor(Some(&self.credential))
    }
}

impl FromRequestParts<Arc<Cloud>> for Caller {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, cloud: &Arc<Cloud>) -> Result<Self, ApiError> {
        let origin = Origin::from_request_parts(parts, cloud).await.unwrap_or_default();
        if let Some(value) = bearer(&parts.headers) {
            let token = api_token(cloud, value).await?.ok_or(Error::Unauthenticated)?;
            if !token.scope.iter().any(|s| s == "cloud") {
                return Err(Error::forbidden("this token is not for the cloud API (it lacks the cloud scope)").into());
            }
            return Ok(Self { user: token.user, credential: token.id, session: token.session_id, origin });
        }
        // Cookies ride along on cross-site requests, so writes with one must
        // come from the cloud's own pages or a known dashboard.
        if !matches!(parts.method, Method::GET | Method::HEAD) && !same_site(cloud, &parts.headers) {
            return Err(Error::forbidden("cross-site requests need a bearer token").into());
        }
        let session = session(cloud, &parts.headers).await?.ok_or(Error::Unauthenticated)?;
        Ok(Self { user: session.user, session: Some(session.id.clone()), credential: session.id, origin })
    }
}

/// Whether a cookie-carrying request came from the cloud's own origin. The
/// cloud's pages send no referrer, so browsers post their forms with
/// `Origin: null`; `Sec-Fetch-Site` then says where they came from.
pub fn same_site(cloud: &Cloud, headers: &HeaderMap) -> bool {
    let fetch_site = headers.get("sec-fetch-site").and_then(|v| v.to_str().ok());
    match headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
        Some("null") => fetch_site == Some("same-origin"),
        Some(origin) => Url::parse(origin).is_ok_and(|url| url.origin() == cloud.config.public_url.origin()),
        None => fetch_site.is_none_or(|site| site == "same-origin"),
    }
}
