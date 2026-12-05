//! `POST /v1/servers/register`: a registry server trades its tenant's
//! registration token for an OIDC client.
//!
//! Before answering, the cloud checks that the server really answers at the
//! public URL it claims: it calls `GET {public_url}/cloud/challenge?nonce=…`,
//! and only the holder of the registration token can answer with
//! `HMAC-SHA256(token, nonce)`. The call goes through the outbound policy,
//! so a tenant cannot make the cloud fetch private addresses.

use std::{sync::Arc, time::Duration};

use axum::{Json, extract::State, http::HeaderMap};
use chrono::Utc;
use gantry_core::{
    Error,
    audit::{Actor, ActorKind},
    auth::hash_secret,
    model::new_id,
};
use gantry_oidc::random_secret;
use hmac::{Hmac, Mac};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::Sha256;
use sqlx::types::Json as SqlJson;
use url::Url;

use super::tenants::{Tenant, tenant_cols};
use crate::{
    Cloud, Origin, audit,
    db::db_err,
    error::ApiError,
    oauth::{
        assertion::{self, ASSERTION_TYPE, Refused, validate_jwks},
        clients::{self, Client, server_callback},
    },
};

#[derive(Deserialize)]
pub struct Register {
    registration_token: String,
    public_url: String,
    /// The server's public keys: it authenticates with `private_key_jwt`
    /// and gets no secret. Servers from before keys send none.
    jwks: Option<Value>,
}

pub async fn register(
    State(cloud): State<Arc<Cloud>>,
    origin: Origin,
    Json(body): Json<Register>,
) -> Result<Json<Value>, ApiError> {
    let hash = hash_secret(&body.registration_token);
    let tenant: Option<Tenant> = sqlx::query_as(concat!(
        "SELECT ",
        tenant_cols!(),
        " FROM tenants WHERE registration_token_hash = $1 AND registration_token_expires_at > now()"
    ))
    .bind(&hash)
    .fetch_optional(&cloud.db)
    .await
    .map_err(db_err)?;
    let tenant = tenant.ok_or(Error::Unauthenticated)?;

    let public_url = Url::parse(&body.public_url).map_err(|_| Error::invalid("public_url is not a URL"))?;
    if !matches!(public_url.scheme(), "http" | "https")
        || !public_url.username().is_empty()
        || public_url.password().is_some()
        || public_url.query().is_some()
        || public_url.fragment().is_some()
    {
        return Err(Error::invalid("public_url must be an http(s) URL without credentials, query, or fragment").into());
    }
    let public_url_text = public_url.as_str().trim_end_matches('/').to_owned();
    if let Some(jwks) = &body.jwks {
        validate_jwks(jwks)?;
    }
    challenge(&cloud, &public_url_text, &body.registration_token).await?;

    let client_id = format!("srv_{}", new_id());
    let client_secret = body.jwks.is_none().then(random_secret);
    let now = Utc::now();
    let mut tx = cloud.db.begin().await.map_err(db_err)?;
    // The token is single-use: whoever clears it first registers.
    let claimed = sqlx::query(
        "UPDATE tenants SET registration_token_hash = NULL, registration_token_expires_at = NULL, server_url = $2, \
         registered_at = $3 WHERE id = $1 AND registration_token_hash = $4",
    )
    .bind(&tenant.id)
    .bind(&public_url_text)
    .bind(now)
    .bind(&hash)
    .execute(&mut *tx)
    .await
    .map_err(db_err)?
    .rows_affected();
    if claimed == 0 {
        return Err(Error::Unauthenticated.into());
    }
    sqlx::query("DELETE FROM oauth_clients WHERE tenant_id = $1")
        .bind(&tenant.id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
    sqlx::query(
        "INSERT INTO oauth_clients (id, secret_hash, kind, tenant_id, redirect_uris, created_at, jwks) \
         VALUES ($1, $2, 'tenant', $3, $4, $5, $6)",
    )
    .bind(&client_id)
    .bind(client_secret.as_deref().map(hash_secret))
    .bind(&tenant.id)
    .bind(SqlJson(vec![server_callback(&public_url)]))
    .bind(now)
    .bind(body.jwks.as_ref().map(SqlJson))
    .execute(&mut *tx)
    .await
    .map_err(db_err)?;
    let actor = Actor {
        kind: ActorKind::Token,
        id: Some(tenant.id.clone()),
        name: Some(format!("registration token for {}", tenant.slug)),
        token: None,
    };
    let auth_method = if body.jwks.is_some() { "private_key_jwt" } else { "client_secret_basic" };
    let details = json!({
        "server_url": public_url_text,
        "client_id": client_id,
        "previous_server_url": tenant.server_url,
        "token_endpoint_auth_method": auth_method,
    });
    audit::append(&mut tx, &audit::record(actor, &origin, "tenant.register", &tenant.slug, details)).await?;
    tx.commit().await.map_err(db_err)?;
    tracing::info!(tenant = tenant.slug, server = public_url_text, "registered a server");

    let registered = Tenant { server_url: Some(public_url_text), registered_at: Some(now), ..tenant };
    let mut answer = json!({
        "tenant": registered.public(),
        "client_id": client_id,
        "token_endpoint_auth_method": auth_method,
        "issuer": cloud.issuer,
        "dashboard_origin": cloud.config.tenant_dashboard(&registered.slug),
    });
    if let Some(secret) = client_secret {
        answer["client_secret"] = Value::String(secret);
    }
    Ok(Json(answer))
}

#[derive(Deserialize)]
pub struct RollKeys {
    jwks: Value,
    client_assertion_type: Option<String>,
    client_assertion: Option<String>,
}

/// `POST /v1/servers/keys`: a registered server replaces its public keys,
/// authenticating with an assertion signed by its current key, or with its
/// client secret if it registered before keys (which retires the secret).
pub async fn roll_keys(
    State(cloud): State<Arc<Cloud>>,
    origin: Origin,
    headers: HeaderMap,
    Json(body): Json<RollKeys>,
) -> Result<Json<Value>, ApiError> {
    let set = validate_jwks(&body.jwks)?;
    let client = match (&body.client_assertion_type, &body.client_assertion) {
        (Some(kind), Some(assertion)) if kind == ASSERTION_TYPE => {
            assertion::verify(&cloud, assertion).await?.map_err(|Refused(why)| {
                tracing::info!(reason = why, "refused a key roll");
                Error::Unauthenticated
            })?
        }
        (None, None) => {
            let (id, secret) = clients::credentials_from(&headers, None, None).ok_or(Error::Unauthenticated)?;
            match clients::find(&cloud, &id).await? {
                Some(client) if clients::authenticates(&client, secret.as_deref()) => client,
                _ => return Err(Error::Unauthenticated.into()),
            }
        }
        _ => return Err(Error::invalid("unsupported client assertion").into()),
    };
    let Client::Server { id, .. } = &client else { return Err(Error::Unauthenticated.into()) };
    let mut tx = cloud.db.begin().await.map_err(db_err)?;
    sqlx::query("UPDATE oauth_clients SET jwks = $1, secret_hash = NULL WHERE id = $2")
        .bind(SqlJson(&body.jwks))
        .bind(id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
    let actor =
        Actor { kind: ActorKind::Token, id: Some(id.clone()), name: Some(format!("server client {id}")), token: None };
    let details = json!({ "key_ids": assertion::key_ids(&set) });
    audit::append(&mut tx, &audit::record(actor, &origin, "client.keys.roll", id, details)).await?;
    tx.commit().await.map_err(db_err)?;
    tracing::info!(client = id, "a server rolled its keys");
    Ok(Json(json!({ "client_id": id, "token_endpoint_auth_method": "private_key_jwt" })))
}

#[derive(Deserialize)]
struct ChallengeAnswer {
    response: String,
}

/// Calls the server back and checks it holds the registration token.
async fn challenge(cloud: &Cloud, public_url: &str, token: &str) -> Result<(), ApiError> {
    let nonce = random_secret();
    let url = format!("{public_url}/cloud/challenge?nonce={nonce}");
    let failed = |why: String| Error::invalid(format!("the registration challenge at {public_url} failed: {why}"));
    let request = cloud.http.get(&url).map_err(|e| failed(e.to_string()))?;
    let response =
        request.timeout(Duration::from_secs(10)).send().await.map_err(|e| failed(gantry_outbound::describe(e)))?;
    if !response.status().is_success() {
        return Err(failed(format!("it answered {}", response.status())).into());
    }
    let answer: ChallengeAnswer =
        response.json().await.map_err(|_| failed("the answer is not the expected JSON".into()))?;
    let mut mac = Hmac::<Sha256>::new_from_slice(token.as_bytes()).expect("HMAC takes any key");
    mac.update(nonce.as_bytes());
    let expected = hex::decode(&answer.response).map_err(|_| failed("the answer is not hex".into()))?;
    mac.verify_slice(&expected).map_err(|_| failed("the answer does not match this registration token".into()))?;
    Ok(())
}
