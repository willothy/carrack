//! ID token signing keys: RSA (RS256, which every OIDC client supports),
//! sealed with the encryption key at rest. The newest key signs; keys it
//! replaced stay in the published key set for a day, so tokens signed just
//! before a rotation still verify.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use carrack_core::{Error, Result, audit::Actor, model::new_id};
use chrono::{DateTime, TimeDelta, Utc};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use rsa::{pkcs1::EncodeRsaPrivateKey, traits::PublicKeyParts};
use serde::Serialize;
use serde_json::{Value, json};
use sqlx::types::Json;

use crate::{Cloud, Origin, audit, db::db_err};

/// How long a replaced key stays published.
const RETIRED_GRACE: TimeDelta = TimeDelta::days(1);

pub(crate) fn context(kid: &str) -> String {
    format!("signing-key:{kid}")
}

/// Creates a key if there is none or the current one is older than the
/// rotation period.
pub async fn ensure_current(cloud: &Cloud) -> Result<()> {
    let newest: Option<DateTime<Utc>> =
        sqlx::query_scalar("SELECT max(created_at) FROM signing_keys WHERE retired_at IS NULL")
            .fetch_one(&cloud.db)
            .await
            .map_err(db_err)?;
    if newest.is_none_or(|at| Utc::now() - at > cloud.config.key_rotation) {
        rotate(cloud).await?;
    }
    Ok(())
}

pub async fn rotate(cloud: &Cloud) -> Result<String> {
    let kid = new_id();
    let (private, jwk) = tokio::task::spawn_blocking({
        let kid = kid.clone();
        move || generate(&kid)
    })
    .await
    .map_err(Error::internal)??;
    let sealed = cloud.config.encryption_key.encrypt(&context(&kid), &private)?;
    let now = Utc::now();
    let mut tx = cloud.db.begin().await.map_err(db_err)?;
    sqlx::query("UPDATE signing_keys SET retired_at = $1 WHERE retired_at IS NULL")
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
    sqlx::query("INSERT INTO signing_keys (kid, private_key, public_jwk, created_at) VALUES ($1, $2, $3, $4)")
        .bind(&kid)
        .bind(&sealed)
        .bind(Json(&jwk))
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
    let record = audit::record(Actor::system(), &Origin::default(), "signing_key.rotate", &kid, json!({}));
    audit::append(&mut tx, &record).await?;
    tx.commit().await.map_err(db_err)?;
    tracing::info!(kid, "rotated the ID token signing key");
    Ok(kid)
}

fn generate(kid: &str) -> Result<(Vec<u8>, Value)> {
    let key = rsa::PrivateKey::new(&mut rand_core::UnwrapErr(getrandom::SysRng), 2048).map_err(Error::internal)?;
    let der = key.to_pkcs1_der().map_err(Error::internal)?.as_bytes().to_vec();
    let jwk = json!({
        "kty": "RSA", "use": "sig", "alg": "RS256", "kid": kid,
        "n": B64.encode(key.n().to_be_bytes()), "e": B64.encode(key.e().to_be_bytes()),
    });
    Ok((der, jwk))
}

/// The published key set: the current key and those replaced within a day.
pub async fn jwks(cloud: &Cloud) -> Result<Value> {
    let keys: Vec<Json<Value>> = sqlx::query_scalar(
        "SELECT public_jwk FROM signing_keys WHERE retired_at IS NULL OR retired_at > $1 ORDER BY created_at DESC",
    )
    .bind(Utc::now() - RETIRED_GRACE)
    .fetch_all(&cloud.db)
    .await
    .map_err(db_err)?;
    Ok(json!({ "keys": keys.into_iter().map(|k| k.0).collect::<Vec<_>>() }))
}

/// Signs `claims` with the current key.
pub async fn sign(cloud: &Cloud, claims: &impl Serialize) -> Result<String> {
    let (kid, sealed): (String, Vec<u8>) = sqlx::query_as(
        "SELECT kid, private_key FROM signing_keys WHERE retired_at IS NULL ORDER BY created_at DESC LIMIT 1",
    )
    .fetch_optional(&cloud.db)
    .await
    .map_err(db_err)?
    .ok_or_else(|| Error::internal("there is no signing key"))?;
    let der = cloud.config.encryption_key.decrypt(&context(&kid), &sealed)?;
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some(kid);
    jsonwebtoken::encode(&header, claims, &EncodingKey::from_rsa_der(&der)).map_err(Error::internal)
}
