//! Sign-in by email: a single-use link, valid for 15 minutes. Opening it
//! shows a button rather than signing in at once, so mail scanners that
//! follow links do not use them up.
//!
//! Links are rate-limited per address and per client address, so the cloud
//! cannot be used to flood an inbox. While sign-ups are limited to an
//! allowlist, links go only to allowed addresses and existing users. A
//! refused request gets the same page as a sent one.

use std::sync::Arc;

use axum::{
    Form,
    extract::{Query, State},
    http::StatusCode,
    response::Response,
};
use carrack_core::auth::hash_secret;
use carrack_oidc::random_secret;
use chrono::{Duration, Utc};
use serde::Deserialize;

use super::{failure, finish, safe_return};
use crate::{
    Cloud, Origin,
    accounts::Verified,
    db::db_err,
    mail::Mail,
    pages::{self, escape},
};

const LINK_TTL: Duration = Duration::minutes(15);
/// At most this many links per address per 15 minutes...
const PER_EMAIL: i64 = 5;
const EMAIL_WINDOW: Duration = Duration::minutes(15);
/// ...and per client address per hour.
const PER_IP: i64 = 20;
const IP_WINDOW: Duration = Duration::hours(1);

#[derive(Deserialize)]
pub struct SendForm {
    email: String,
    return_to: Option<String>,
}

pub async fn send(State(cloud): State<Arc<Cloud>>, origin: Origin, Form(form): Form<SendForm>) -> Response {
    let email = match carrack_core::identity::normalize_email(&form.email) {
        Ok(email) if email.len() <= 254 => email,
        _ => return pages::error(StatusCode::BAD_REQUEST, "Enter a valid email address."),
    };
    let return_to = safe_return(form.return_to.as_deref());
    match crate::sso::enforcing_company(&cloud, &email).await {
        Ok(Some(_)) => return super::sso_required(&email, &return_to),
        Ok(None) => {}
        Err(err) => return failure(err),
    }
    let allowed = cloud.config.may_sign_up(&email)
        || match sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM users WHERE email = $1)")
            .bind(&email)
            .fetch_one(&cloud.db)
            .await
        {
            Ok(exists) => exists,
            Err(err) => return failure(db_err(err)),
        };
    let token = random_secret();
    let stored = match allowed {
        true => store(&cloud, &email, origin.ip.as_deref(), &token, &return_to).await,
        false => {
            tracing::info!("refused a sign-in link to an address that may not sign up");
            Ok(false)
        }
    };
    match stored {
        Ok(true) => {
            let link = format!("{}/login/email/verify?token={token}", cloud.issuer);
            let mail = Mail {
                to: email.clone(),
                subject: "Sign in to Carrack".into(),
                body: format!(
                    "Open this link to sign in to Carrack:\n\n{link}\n\nIt works once, for 15 minutes. If you did not ask for it, ignore this email.\n"
                ),
            };
            if let Err(err) = cloud.config.mailer.send(mail).await {
                return failure(err);
            }
        }
        Ok(false) if allowed => tracing::warn!(ip = origin.ip, "refused a sign-in link over the rate limit"),
        Ok(false) => {}
        Err(err) => return failure(db_err(err)),
    }
    let early_access = match cloud.config.signup_allowlist.is_empty() {
        true => "",
        false => " Carrack is in early access: if this address isn't on the list yet, no link will arrive.",
    };
    pages::notice(
        "Check your email",
        "Check your email",
        &format!(
            "If {email} can receive mail, a sign-in link is on its way. It works once, for 15 minutes.{early_access}"
        ),
    )
}

/// Records the link unless the address or the client is over its limit;
/// returns whether to send it. The checks and the insert hold locks on the
/// address and the client, so concurrent requests cannot both slip under.
async fn store(
    cloud: &Cloud,
    email: &str,
    ip: Option<&str>,
    token: &str,
    return_to: &str,
) -> Result<bool, sqlx::Error> {
    let now = Utc::now();
    let mut tx = cloud.db.begin().await?;
    for key in [Some(email), ip].into_iter().flatten() {
        sqlx::query("SELECT pg_advisory_xact_lock(hashtext('magic-link:' || $1))").bind(key).execute(&mut *tx).await?;
    }
    sqlx::query("DELETE FROM magic_links WHERE expires_at <= $1").bind(now).execute(&mut *tx).await?;
    sqlx::query("DELETE FROM magic_link_sends WHERE sent_at <= $1").bind(now - IP_WINDOW).execute(&mut *tx).await?;
    let by_email: i64 = sqlx::query_scalar("SELECT count(*) FROM magic_link_sends WHERE email = $1 AND sent_at > $2")
        .bind(email)
        .bind(now - EMAIL_WINDOW)
        .fetch_one(&mut *tx)
        .await?;
    let by_ip: i64 = match ip {
        Some(ip) => {
            sqlx::query_scalar("SELECT count(*) FROM magic_link_sends WHERE ip = $1 AND sent_at > $2")
                .bind(ip)
                .bind(now - IP_WINDOW)
                .fetch_one(&mut *tx)
                .await?
        }
        None => 0,
    };
    if by_email >= PER_EMAIL || by_ip >= PER_IP {
        tx.commit().await?;
        return Ok(false);
    }
    sqlx::query("INSERT INTO magic_link_sends (email, ip, sent_at) VALUES ($1, $2, $3)")
        .bind(email)
        .bind(ip)
        .bind(now)
        .execute(&mut *tx)
        .await?;
    sqlx::query("INSERT INTO magic_links (id, email, return_to, expires_at) VALUES ($1, $2, $3, $4)")
        .bind(hash_secret(token))
        .bind(email)
        .bind(return_to)
        .bind(now + LINK_TTL)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(true)
}

#[derive(Deserialize)]
pub struct ConfirmParams {
    token: String,
}

pub async fn confirm(State(cloud): State<Arc<Cloud>>, Query(params): Query<ConfirmParams>) -> Response {
    let return_to: Option<String> =
        sqlx::query_scalar("SELECT return_to FROM magic_links WHERE id = $1 AND expires_at > now()")
            .bind(hash_secret(&params.token))
            .fetch_optional(&cloud.db)
            .await
            .ok()
            .flatten();
    let targets = match return_to {
        Some(return_to) => super::return_origins(&cloud, &return_to).await,
        None => Vec::new(),
    };
    let body = format!(
        r#"<div class="card"><form method="post" action="/login/email/verify">
<input type="hidden" name="token" value="{}">
<button class="button primary" type="submit">Sign in to Carrack</button>
</form></div>"#,
        escape(&params.token)
    );
    pages::scripted(
        StatusCode::OK,
        "Sign in",
        "Finish signing in",
        Some("Continue to sign in with your email link."),
        &body,
        None,
        &targets,
    )
}

#[derive(Deserialize)]
pub struct VerifyForm {
    token: String,
}

pub async fn verify(State(cloud): State<Arc<Cloud>>, origin: Origin, Form(form): Form<VerifyForm>) -> Response {
    let row: Result<Option<(String, String)>, _> =
        sqlx::query_as("DELETE FROM magic_links WHERE id = $1 AND expires_at > now() RETURNING email, return_to")
            .bind(hash_secret(&form.token))
            .fetch_optional(&cloud.db)
            .await;
    match row {
        Ok(Some((email, return_to))) => {
            let verified = Verified {
                provider: "email".into(),
                subject: email.clone(),
                email,
                name: None,
                picture: None,
                company_id: None,
            };
            finish(&cloud, &origin, verified, &return_to).await
        }
        Ok(None) => pages::error(StatusCode::BAD_REQUEST, "This sign-in link has expired or was already used."),
        Err(err) => failure(db_err(err)),
    }
}
