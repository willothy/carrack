//! Sign-in by email: a single-use link, valid for 15 minutes. Opening it
//! shows a button rather than signing in at once, so mail scanners that
//! follow links do not use them up.

use std::sync::Arc;

use axum::{
    Form,
    extract::{Query, State},
    http::StatusCode,
    response::Response,
};
use chrono::{Duration, Utc};
use gantry_core::auth::hash_secret;
use gantry_oidc::random_secret;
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

#[derive(Deserialize)]
pub struct SendForm {
    email: String,
    return_to: Option<String>,
}

pub async fn send(State(cloud): State<Arc<Cloud>>, Form(form): Form<SendForm>) -> Response {
    let email = form.email.trim().to_ascii_lowercase();
    let plausible = email.split_once('@').is_some_and(|(local, domain)| {
        !local.is_empty() && domain.contains('.') && !email.chars().any(|c| c.is_whitespace() || c.is_control())
    });
    if !plausible || email.len() > 254 {
        return pages::error(StatusCode::BAD_REQUEST, "Enter a valid email address.");
    }
    let token = random_secret();
    let mut tx = match cloud.db.begin().await {
        Ok(tx) => tx,
        Err(err) => return failure(db_err(err)),
    };
    let stored = async {
        sqlx::query("DELETE FROM magic_links WHERE expires_at <= now()").execute(&mut *tx).await?;
        sqlx::query("INSERT INTO magic_links (id, email, return_to, expires_at) VALUES ($1, $2, $3, $4)")
            .bind(hash_secret(&token))
            .bind(&email)
            .bind(safe_return(form.return_to.as_deref()))
            .bind(Utc::now() + LINK_TTL)
            .execute(&mut *tx)
            .await?;
        tx.commit().await
    };
    if let Err(err) = stored.await {
        return failure(db_err(err));
    }
    let link = format!("{}/login/email/verify?token={token}", cloud.issuer);
    let mail = Mail {
        to: email.clone(),
        subject: "Sign in to Gantry".into(),
        body: format!(
            "Open this link to sign in to Gantry:\n\n{link}\n\nIt works once, for 15 minutes. If you did not ask for it, ignore this email.\n"
        ),
    };
    if let Err(err) = cloud.config.mailer.send(mail).await {
        return failure(err);
    }
    pages::notice(
        "Check your email",
        "Check your email",
        &format!("We sent a sign-in link to {email}. It works once, for 15 minutes."),
    )
}

#[derive(Deserialize)]
pub struct ConfirmParams {
    token: String,
}

pub async fn confirm(Query(params): Query<ConfirmParams>) -> Response {
    let body = format!(
        r#"<div class="card"><form method="post" action="/login/email/verify">
<input type="hidden" name="token" value="{}">
<button class="button primary" type="submit">Sign in to Gantry</button>
</form></div>"#,
        escape(&params.token)
    );
    pages::page(
        StatusCode::OK,
        "Sign in",
        "Finish signing in",
        Some("Continue to sign in with your email link."),
        &body,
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
