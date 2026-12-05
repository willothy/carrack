//! `POST /oauth/token` (redeeming codes) and `POST /oauth/revoke`.

use std::sync::Arc;

use axum::{
    Form, Json,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use carrack_core::auth::hash_secret;
use carrack_oidc::pkce_challenge;
use chrono::{Duration, Utc};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::types::Json as SqlJson;

use super::{
    assertion::{self, ASSERTION_TYPE, Refused},
    clients::{self, Client},
};
use crate::{
    Cloud, Origin,
    accounts::{self, User},
    audit,
    db::db_err,
    error::ApiError,
    keys,
};

/// How long an ID token is valid; servers redeem it at once.
const ID_TOKEN_TTL: Duration = Duration::minutes(10);
/// A dashboard's cloud API token.
const CLOUD_TOKEN_TTL: Duration = Duration::hours(12);
/// An access token for `userinfo` only.
const USERINFO_TOKEN_TTL: Duration = Duration::hours(1);

#[derive(Deserialize)]
pub struct TokenForm {
    grant_type: Option<String>,
    code: Option<String>,
    redirect_uri: Option<String>,
    client_id: Option<String>,
    client_secret: Option<String>,
    code_verifier: Option<String>,
    client_assertion_type: Option<String>,
    client_assertion: Option<String>,
}

fn oauth_error(status: StatusCode, error: &str, description: &str) -> Response {
    let headers = [("cache-control", "no-store")];
    (status, headers, Json(json!({ "error": error, "error_description": description }))).into_response()
}

/// The claims about a user in ID tokens and `userinfo`.
pub fn user_claims(user: &User, companies: &[String]) -> Value {
    json!({
        "sub": user.id,
        "email": user.email,
        "email_verified": true,
        "name": user.name,
        "picture": user.picture,
        "companies": companies,
    })
}

type CodeRow = (
    String,
    String,
    String,
    String,
    Option<String>,
    Option<String>,
    SqlJson<Vec<String>>,
    Option<SqlJson<Vec<String>>>,
    Option<String>,
);

pub async fn token(
    State(cloud): State<Arc<Cloud>>,
    origin: Origin,
    headers: HeaderMap,
    Form(form): Form<TokenForm>,
) -> Result<Response, ApiError> {
    if form.grant_type.as_deref() != Some("authorization_code") {
        return Ok(oauth_error(
            StatusCode::BAD_REQUEST,
            "unsupported_grant_type",
            "only authorization_code is supported",
        ));
    }
    let client = match (&form.client_assertion_type, &form.client_assertion) {
        (Some(kind), Some(assertion)) if kind == ASSERTION_TYPE => match assertion::verify(&cloud, assertion).await? {
            Ok(client) if form.client_id.as_deref().is_none_or(|id| id == client.id()) => client,
            Ok(_) => return Ok(oauth_error(StatusCode::UNAUTHORIZED, "invalid_client", "client_id does not match")),
            Err(Refused(why)) => return Ok(oauth_error(StatusCode::UNAUTHORIZED, "invalid_client", &why)),
        },
        (Some(_), _) | (None, Some(_)) => {
            return Ok(oauth_error(StatusCode::BAD_REQUEST, "invalid_request", "unsupported client assertion"));
        }
        (None, None) => {
            let Some((client_id, secret)) =
                clients::credentials_from(&headers, form.client_id.as_deref(), form.client_secret.as_deref())
            else {
                return Ok(oauth_error(
                    StatusCode::UNAUTHORIZED,
                    "invalid_client",
                    "client authentication is required",
                ));
            };
            match clients::find(&cloud, &client_id).await? {
                Some(client) if clients::authenticates(&client, secret.as_deref()) => client,
                _ => {
                    return Ok(oauth_error(
                        StatusCode::UNAUTHORIZED,
                        "invalid_client",
                        "unknown client or wrong secret",
                    ));
                }
            }
        }
    };
    let Some(code) = form.code else {
        return Ok(oauth_error(StatusCode::BAD_REQUEST, "invalid_request", "code is required"));
    };
    let row: Option<CodeRow> = sqlx::query_as(
        "DELETE FROM auth_codes WHERE id = $1 AND expires_at > now() \
         RETURNING client_id, user_id, redirect_uri, scope, nonce, code_challenge, companies, amr, session_id",
    )
    .bind(hash_secret(&code))
    .fetch_optional(&cloud.db)
    .await
    .map_err(db_err)?;
    let invalid_grant = |why: &str| Ok(oauth_error(StatusCode::BAD_REQUEST, "invalid_grant", why));
    let Some((code_client, user_id, redirect_uri, scope, nonce, challenge, companies, amr, session_id)) = row else {
        return invalid_grant("the code is invalid, expired, or already used");
    };
    if code_client != client.id() || form.redirect_uri.as_deref() != Some(redirect_uri.as_str()) {
        return invalid_grant("the code was issued to another client or redirect URI");
    }
    let verifier_ok = match (&challenge, &form.code_verifier) {
        (Some(challenge), Some(verifier)) => {
            (43..=128).contains(&verifier.len()) && &pkce_challenge(verifier) == challenge
        }
        (None, None) => matches!(client, Client::Server { .. }),
        _ => false,
    };
    if !verifier_ok {
        return invalid_grant("code_verifier does not match the code_challenge");
    }
    let user = accounts::user(&cloud, &user_id).await?.ok_or(carrack_core::Error::Unauthenticated)?;
    let scopes: Vec<&str> = scope.split(' ').collect();
    let ttl = if scopes.contains(&"cloud") { CLOUD_TOKEN_TTL } else { USERINFO_TOKEN_TTL };

    let mut tx = cloud.db.begin().await.map_err(db_err)?;
    // The session that signed in must still be live. `FOR SHARE` holds off a
    // concurrent revoke until this token exists, so the revoke sees it and
    // revokes it too.
    if let Some(session) = &session_id {
        let live: Option<i32> = sqlx::query_scalar(
            "SELECT 1 FROM sessions WHERE id = $1 AND revoked_at IS NULL AND expires_at > now() FOR SHARE",
        )
        .bind(session)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?;
        if live.is_none() {
            return invalid_grant("the session the code was issued to has ended");
        }
    }
    let (token_id, access_token) =
        accounts::issue_token(&mut tx, &user.id, Some(client.id()), &scope, &companies.0, ttl).await?;
    sqlx::query("UPDATE api_tokens SET session_id = $2 WHERE id = $1")
        .bind(&token_id)
        .bind(&session_id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
    let details = json!({ "client_id": client.id(), "scope": scope, "token_id": token_id });
    audit::append(&mut tx, &audit::record(user.actor(Some(&token_id)), &origin, "oauth.token", client.id(), details))
        .await?;
    tx.commit().await.map_err(db_err)?;

    let mut response = json!({
        "access_token": access_token,
        "token_type": "Bearer",
        "expires_in": ttl.num_seconds(),
        "scope": scope,
    });
    if scopes.contains(&"openid") {
        let now = Utc::now().timestamp();
        let mut claims = user_claims(&user, &companies.0);
        claims["sso_domains"] = json!(crate::sso::sso_domains(&cloud, &user.email, &companies.0).await?);
        if let Some(SqlJson(amr)) = &amr {
            claims["amr"] = json!(amr);
        }
        // Servers check the session is still signed in and end theirs when
        // it is not (`POST /v1/servers/sessions`).
        if let Some(session) = &session_id {
            claims["sid"] = json!(session);
        }
        let extra = json!({
            "iss": cloud.issuer,
            "aud": client.id(),
            "azp": client.id(),
            "iat": now,
            "exp": now + ID_TOKEN_TTL.num_seconds(),
            "nonce": nonce,
        });
        claims.as_object_mut().expect("an object").extend(extra.as_object().expect("an object").clone());
        if nonce.is_none() {
            claims.as_object_mut().expect("an object").remove("nonce");
        }
        response["id_token"] = Value::String(keys::sign(&cloud, &claims).await?);
    }
    Ok(([("cache-control", "no-store")], Json(response)).into_response())
}

#[derive(Deserialize)]
pub struct RevokeForm {
    token: String,
}

/// RFC 7009: revokes a cloud API token; answers 200 whatever the token was.
pub async fn revoke(
    State(cloud): State<Arc<Cloud>>,
    origin: Origin,
    Form(form): Form<RevokeForm>,
) -> Result<StatusCode, ApiError> {
    if let Some(token) = accounts::api_token(&cloud, &form.token).await? {
        let mut tx = cloud.db.begin().await.map_err(db_err)?;
        sqlx::query("UPDATE api_tokens SET revoked_at = now() WHERE id = $1 AND revoked_at IS NULL")
            .bind(&token.id)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        let record = audit::record(token.user.actor(Some(&token.id)), &origin, "token.revoke", &token.id, json!({}));
        audit::append(&mut tx, &record).await?;
        tx.commit().await.map_err(db_err)?;
    }
    Ok(StatusCode::OK)
}
