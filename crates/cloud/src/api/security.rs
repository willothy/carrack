//! `/v1/me/...`: the signed-in person's sign-in methods, two-factor
//! authentication, and browser sessions, for the dashboard's account
//! settings. Changes to factors and sign-in methods on an account with
//! two-factor authentication need a current second factor, so a stolen
//! token alone cannot weaken the account: a `code` (from the authenticator
//! app, or a recovery code), or a confirmation in the last few minutes from
//! the same browser session (`POST /v1/me/two-factor/step-up` with a code,
//! or a passkey on the cloud's `/account/verify` page). Passkeys are added
//! on the cloud's own page (`/account/passkeys/new`).

use std::sync::Arc;

use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use carrack_core::Error;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::PgConnection;

use crate::{
    Cloud,
    accounts::Caller,
    audit,
    db::db_err,
    error::ApiError,
    two_factor::{self, Attempt, Outcome},
};

fn refused(status: StatusCode, code: &str, message: &str) -> Response {
    (status, Json(json!({ "error": { "code": code, "message": message } }))).into_response()
}

fn attempt<'a>(caller: &'a Caller, purpose: &'a str) -> Attempt<'a> {
    Attempt { user: &caller.user, origin: &caller.origin, credential: Some(&caller.credential), purpose, session: None }
}

/// Checks the second factor when the account has two-factor
/// authentication: `code`, or else a recent confirmation by the caller's
/// browser session. A code confirms only the change it came with. `Some` is
/// the refusal to send.
async fn step_up(
    cloud: &Cloud,
    caller: &Caller,
    code: Option<&str>,
    purpose: &str,
) -> Result<Option<Response>, ApiError> {
    let mut conn = cloud.db.acquire().await.map_err(db_err)?;
    if !two_factor::enabled(&mut conn, &caller.user.id).await? {
        return Ok(None);
    }
    let Some(code) = code.filter(|c| !c.trim().is_empty()) else {
        if let Some(session) = &caller.session
            && two_factor::stepped_up(&mut conn, session).await?.is_some()
        {
            return Ok(None);
        }
        let message = "confirm with a code from your authenticator app, a recovery code, or a passkey";
        return Ok(Some(refused(StatusCode::FORBIDDEN, "two_factor_required", message)));
    };
    drop(conn);
    Ok(match two_factor::verify_code(cloud, &attempt(caller, purpose), code).await? {
        Outcome::Verified(..) => None,
        Outcome::Wrong => Some(refused(StatusCode::FORBIDDEN, "two_factor_failed", "that code didn't work")),
        Outcome::Limited => Some(refused(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "too many wrong codes; wait 15 minutes and try again",
        )),
    })
}

#[derive(Default, Deserialize)]
pub struct Code {
    code: Option<String>,
}

#[derive(Serialize, sqlx::FromRow)]
struct Identity {
    provider: String,
    subject: String,
    email: String,
    created_at: DateTime<Utc>,
}

async fn identities(conn: &mut PgConnection, user_id: &str) -> Result<Vec<Identity>, ApiError> {
    Ok(sqlx::query_as(
        "SELECT provider, subject, email, created_at FROM identities WHERE user_id = $1 ORDER BY created_at",
    )
    .bind(user_id)
    .fetch_all(conn)
    .await
    .map_err(db_err)?)
}

async fn unlinked(conn: &mut PgConnection, user_id: &str) -> Result<Vec<String>, ApiError> {
    Ok(sqlx::query_scalar("SELECT provider FROM unlinked_providers WHERE user_id = $1 ORDER BY provider")
        .bind(user_id)
        .fetch_all(conn)
        .await
        .map_err(db_err)?)
}

/// `GET /v1/me/security`: the account's sign-in methods and factors.
pub async fn show(State(cloud): State<Arc<Cloud>>, caller: Caller) -> Result<Json<Value>, ApiError> {
    let mut conn = cloud.db.acquire().await.map_err(db_err)?;
    let identities = identities(&mut conn, &caller.user.id).await?;
    let unlinked = unlinked(&mut conn, &caller.user.id).await?;
    drop(conn);
    let status = two_factor::status(&cloud, &caller.user.id).await?;
    let step_up_until = match &caller.session {
        Some(session) => two_factor::stepped_up(&mut *cloud.db.acquire().await.map_err(db_err)?, session).await?,
        None => None,
    };
    Ok(Json(json!({
        "user": { "id": caller.user.id, "email": caller.user.email, "name": caller.user.name, "picture": caller.user.picture },
        "identities": identities,
        "email_sign_in": !unlinked.iter().any(|p| p == "email"),
        "unlinked": unlinked,
        "available": {
            "github": cloud.config.github.is_some(),
            "google": cloud.config.google.is_some(),
            "passkeys": cloud.webauthn.is_some(),
        },
        "two_factor": status,
        "step_up_until": step_up_until,
    })))
}

/// `POST /v1/me/two-factor/step-up`: confirms a second factor for the
/// caller's browser session, which may then change the account without
/// another one for a few minutes.
pub async fn confirm_step_up(
    State(cloud): State<Arc<Cloud>>,
    caller: Caller,
    Json(body): Json<Confirm>,
) -> Result<Response, ApiError> {
    let Some(session) = caller.session.clone() else {
        return Err(Error::invalid("only a browser session can confirm a second factor").into());
    };
    if let Some(refusal) = step_up(&cloud, &caller, Some(&body.code), "step_up").await? {
        return Ok(refusal);
    }
    let until = two_factor::record_step_up(&mut *cloud.db.acquire().await.map_err(db_err)?, &session).await?;
    Ok(Json(json!({ "step_up_until": until })).into_response())
}

/// `POST /v1/me/two-factor/totp`: starts adding an authenticator app.
pub async fn begin_totp(
    State(cloud): State<Arc<Cloud>>,
    caller: Caller,
    body: Option<Json<Code>>,
) -> Result<Response, ApiError> {
    let body = body.map(|Json(b)| b).unwrap_or_default();
    if let Some(refusal) = step_up(&cloud, &caller, body.code.as_deref(), "totp.add").await? {
        return Ok(refusal);
    }
    Ok(Json(two_factor::begin_totp(&cloud, &caller.user).await?).into_response())
}

#[derive(Deserialize)]
pub struct Confirm {
    code: String,
}

/// `POST /v1/me/two-factor/totp/confirm`: the app's first code turns it on.
pub async fn confirm_totp(
    State(cloud): State<Arc<Cloud>>,
    caller: Caller,
    Json(body): Json<Confirm>,
) -> Result<Response, ApiError> {
    match two_factor::confirm_totp(&cloud, &attempt(&caller, "totp.add"), &body.code).await? {
        (Outcome::Verified(..), codes) => Ok(Json(json!({ "recovery_codes": codes })).into_response()),
        (Outcome::Wrong, _) => Ok(refused(StatusCode::BAD_REQUEST, "two_factor_failed", "that code didn't work")),
        (Outcome::Limited, _) => Ok(refused(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "too many wrong codes; wait 15 minutes and try again",
        )),
    }
}

/// `DELETE /v1/me/two-factor/totp`.
pub async fn remove_totp(
    State(cloud): State<Arc<Cloud>>,
    caller: Caller,
    body: Option<Json<Code>>,
) -> Result<Response, ApiError> {
    remove(&cloud, &caller, body, None).await
}

/// `DELETE /v1/me/two-factor/passkeys/{id}`.
pub async fn remove_passkey(
    State(cloud): State<Arc<Cloud>>,
    caller: Caller,
    Path(id): Path<String>,
    body: Option<Json<Code>>,
) -> Result<Response, ApiError> {
    remove(&cloud, &caller, body, Some(&id)).await
}

async fn remove(
    cloud: &Cloud,
    caller: &Caller,
    body: Option<Json<Code>>,
    passkey: Option<&str>,
) -> Result<Response, ApiError> {
    let body = body.map(|Json(b)| b).unwrap_or_default();
    let purpose = if passkey.is_some() { "passkey.remove" } else { "totp.remove" };
    if let Some(refusal) = step_up(cloud, caller, body.code.as_deref(), purpose).await? {
        return Ok(refusal);
    }
    if !two_factor::remove(cloud, &attempt(caller, purpose), passkey).await? {
        return Err(Error::NotFound("no such factor".into()).into());
    }
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// `POST /v1/me/two-factor/recovery-codes`: new codes, shown once; the old
/// ones stop working.
pub async fn regenerate(
    State(cloud): State<Arc<Cloud>>,
    caller: Caller,
    body: Option<Json<Code>>,
) -> Result<Response, ApiError> {
    let body = body.map(|Json(b)| b).unwrap_or_default();
    let mut conn = cloud.db.acquire().await.map_err(db_err)?;
    if !two_factor::enabled(&mut conn, &caller.user.id).await? {
        return Err(Error::invalid("turn on two-factor authentication first").into());
    }
    drop(conn);
    if let Some(refusal) = step_up(&cloud, &caller, body.code.as_deref(), "recovery_codes.generate").await? {
        return Ok(refusal);
    }
    let mut tx = cloud.db.begin().await.map_err(db_err)?;
    let codes =
        two_factor::replace_recovery_codes(&cloud, &mut tx, &attempt(&caller, "recovery_codes.generate")).await?;
    tx.commit().await.map_err(db_err)?;
    Ok(Json(json!({ "recovery_codes": codes })).into_response())
}

/// `DELETE /v1/me/identities/{provider}`: unlinks GitHub, Google, or email
/// sign-in. Signing in that way no longer links to this account by email
/// address until it is linked again. The last way in cannot be unlinked;
/// company SSO identities belong to the company.
pub async fn unlink(
    State(cloud): State<Arc<Cloud>>,
    caller: Caller,
    Path(provider): Path<String>,
    body: Option<Json<Code>>,
) -> Result<Response, ApiError> {
    if !matches!(provider.as_str(), "github" | "google" | "email") {
        return Err(Error::invalid("only GitHub, Google, and email sign-in can be unlinked here").into());
    }
    let body = body.map(|Json(b)| b).unwrap_or_default();
    if let Some(refusal) = step_up(&cloud, &caller, body.code.as_deref(), "identity.unlink").await? {
        return Ok(refusal);
    }
    let mut tx = cloud.db.begin().await.map_err(db_err)?;
    sqlx::query("SELECT id FROM users WHERE id = $1 FOR UPDATE")
        .bind(&caller.user.id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
    let identities = identities(&mut tx, &caller.user.id).await?;
    let unlinked = unlinked(&mut tx, &caller.user.id).await?;
    let email_on = !unlinked.iter().any(|p| p == "email");
    let linked = if provider == "email" { email_on } else { identities.iter().any(|i| i.provider == provider) };
    if !linked {
        return Err(Error::NotFound(format!("{provider} sign-in is not linked")).into());
    }
    let others = identities.iter().filter(|i| i.provider != "email" && i.provider != provider).count()
        + usize::from(email_on && provider != "email");
    if others == 0 {
        return Err(Error::invalid("this is your only way to sign in; link another one first").into());
    }
    sqlx::query("DELETE FROM identities WHERE user_id = $1 AND provider = $2")
        .bind(&caller.user.id)
        .bind(&provider)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
    sqlx::query(
        "INSERT INTO unlinked_providers (user_id, provider, unlinked_at) VALUES ($1, $2, now()) ON CONFLICT DO NOTHING",
    )
    .bind(&caller.user.id)
    .bind(&provider)
    .execute(&mut *tx)
    .await
    .map_err(db_err)?;
    let record = audit::record(
        caller.actor(),
        &caller.origin,
        "identity.unlink",
        &caller.user.id,
        json!({ "provider": provider }),
    );
    audit::append(&mut tx, &record).await?;
    tx.commit().await.map_err(db_err)?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// `POST /v1/me/identities/email`: turns email-link sign-in back on for the
/// account's address, which the cloud has already verified. GitHub links
/// through `/account/link/github`, which visits GitHub.
pub async fn link_email(
    State(cloud): State<Arc<Cloud>>,
    caller: Caller,
    Path(provider): Path<String>,
    body: Option<Json<Code>>,
) -> Result<Response, ApiError> {
    if provider != "email" {
        return Err(Error::invalid("link GitHub from the account settings, which takes you to GitHub").into());
    }
    let body = body.map(|Json(b)| b).unwrap_or_default();
    if let Some(refusal) = step_up(&cloud, &caller, body.code.as_deref(), "identity.link").await? {
        return Ok(refusal);
    }
    let mut tx = cloud.db.begin().await.map_err(db_err)?;
    let removed = sqlx::query("DELETE FROM unlinked_providers WHERE user_id = $1 AND provider = 'email'")
        .bind(&caller.user.id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?
        .rows_affected();
    if removed > 0 {
        let details = json!({ "provider": "email", "email": caller.user.email });
        audit::append(
            &mut tx,
            &audit::record(caller.actor(), &caller.origin, "identity.link", &caller.user.id, details),
        )
        .await?;
    }
    tx.commit().await.map_err(db_err)?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

#[derive(Serialize, sqlx::FromRow)]
pub struct SessionView {
    id: String,
    method: Option<String>,
    company_id: Option<String>,
    second_factor: Option<String>,
    ip: Option<String>,
    user_agent: Option<String>,
    created_at: DateTime<Utc>,
    last_seen_at: Option<DateTime<Utc>>,
    expires_at: DateTime<Utc>,
    #[sqlx(skip)]
    current: bool,
}

/// `GET /v1/me/sessions`: browsers signed in to Carrack Cloud, newest first.
pub async fn sessions(State(cloud): State<Arc<Cloud>>, caller: Caller) -> Result<Json<Vec<SessionView>>, ApiError> {
    let mut sessions: Vec<SessionView> = sqlx::query_as(
        "SELECT id, method, company_id, second_factor, ip, user_agent, created_at, last_seen_at, expires_at \
         FROM sessions WHERE user_id = $1 AND revoked_at IS NULL AND expires_at > now() \
         ORDER BY coalesce(last_seen_at, created_at) DESC",
    )
    .bind(&caller.user.id)
    .fetch_all(&cloud.db)
    .await
    .map_err(db_err)?;
    for session in &mut sessions {
        session.current = caller.session.as_deref() == Some(session.id.as_str());
    }
    Ok(Json(sessions))
}

async fn revoke_where(cloud: &Cloud, caller: &Caller, only: Option<&str>) -> Result<u64, ApiError> {
    let mut tx = cloud.db.begin().await.map_err(db_err)?;
    let ids: Vec<String> = sqlx::query_scalar(
        "UPDATE sessions SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL \
         AND ($2::text IS NULL OR id = $2) AND ($3::text IS NULL OR id <> $3) RETURNING id",
    )
    .bind(&caller.user.id)
    .bind(only)
    .bind(if only.is_some() { None } else { caller.session.as_deref() })
    .fetch_all(&mut *tx)
    .await
    .map_err(db_err)?;
    sqlx::query("UPDATE api_tokens SET revoked_at = now() WHERE session_id = ANY($1) AND revoked_at IS NULL")
        .bind(&ids)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
    for id in &ids {
        audit::append(&mut tx, &audit::record(caller.actor(), &caller.origin, "session.revoke", id, json!({}))).await?;
    }
    tx.commit().await.map_err(db_err)?;
    Ok(ids.len() as u64)
}

/// `DELETE /v1/me/sessions/{id}`: signs that browser out, and revokes the
/// tokens issued to it.
pub async fn revoke(
    State(cloud): State<Arc<Cloud>>,
    caller: Caller,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    match revoke_where(&cloud, &caller, Some(&id)).await? {
        0 => Err(Error::NotFound("no such session".into()).into()),
        _ => Ok(StatusCode::NO_CONTENT),
    }
}

/// `POST /v1/me/sessions/revoke-others`: every session but the caller's.
pub async fn revoke_others(State(cloud): State<Arc<Cloud>>, caller: Caller) -> Result<Json<Value>, ApiError> {
    let revoked = revoke_where(&cloud, &caller, None).await?;
    Ok(Json(json!({ "revoked": revoked })))
}
