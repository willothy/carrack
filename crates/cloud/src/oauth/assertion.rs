//! Client authentication with a signed JWT (`private_key_jwt`, RFC 7523):
//! a registry server signs a short-lived assertion with its private key, and
//! the cloud verifies it against the public key set the server registered.
//! Each assertion is accepted once.

use std::collections::HashSet;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use carrack_core::Error;
use chrono::{DateTime, Utc};
use jsonwebtoken::{
    Algorithm, DecodingKey, Validation,
    jwk::{AlgorithmParameters, JwkSet},
};
use serde::Deserialize;
use serde_json::Value;

use super::clients::{self, Client};
use crate::{Cloud, db::db_err};

pub const ASSERTION_TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
/// The longest an assertion may be valid for, from now.
const MAX_LIFETIME: i64 = 300;
/// Key sets a client may register: a key or two while rolling.
const MAX_KEYS: usize = 4;

#[derive(Deserialize)]
struct Claims {
    iss: String,
    sub: String,
    exp: i64,
    jti: String,
}

/// Why an assertion was refused, for `invalid_client`'s description.
pub struct Refused(pub String);

fn refused(why: impl Into<String>) -> Refused {
    Refused(why.into())
}

/// Checks a key set a server registers: public EC P-256 or RSA keys only.
pub fn validate_jwks(jwks: &Value) -> Result<JwkSet, Error> {
    let set: JwkSet = serde_json::from_value(jwks.clone()).map_err(|e| Error::invalid(format!("invalid jwks: {e}")))?;
    if set.keys.is_empty() || set.keys.len() > MAX_KEYS {
        return Err(Error::invalid(format!("jwks must hold 1 to {MAX_KEYS} keys")));
    }
    let private = ["d", "p", "q", "dp", "dq", "qi", "k"];
    for (key, raw) in set.keys.iter().zip(jwks["keys"].as_array().into_iter().flatten()) {
        if private.iter().any(|member| raw.get(member).is_some()) {
            return Err(Error::invalid("jwks must hold public keys only"));
        }
        match &key.algorithm {
            AlgorithmParameters::EllipticCurve(_) | AlgorithmParameters::RSA(_) => {}
            _ => return Err(Error::invalid("jwks keys must be EC P-256 or RSA")),
        }
        DecodingKey::from_jwk(key).map_err(|e| Error::invalid(format!("invalid jwk: {e}")))?;
    }
    Ok(set)
}

/// Verifies a client assertion and records its `jti`, returning the client
/// it authenticates. `aud` must be the token endpoint or the issuer; `exp` at
/// most five minutes away.
pub async fn verify(cloud: &Cloud, assertion: &str) -> Result<Result<Client, Refused>, Error> {
    let header = match jsonwebtoken::decode_header(assertion) {
        Ok(header) => header,
        Err(_) => return Ok(Err(refused("the client assertion is not a JWT"))),
    };
    if !matches!(header.alg, Algorithm::ES256 | Algorithm::RS256) {
        return Ok(Err(refused("client assertions must be ES256 or RS256")));
    }
    // The issuer names the client whose keys verify it.
    let issuer = assertion
        .split('.')
        .nth(1)
        .and_then(|payload| B64.decode(payload).ok())
        .and_then(|json| serde_json::from_slice::<Value>(&json).ok())
        .and_then(|claims| claims["iss"].as_str().map(str::to_owned));
    let Some(client_id) = issuer else { return Ok(Err(refused("the client assertion has no iss"))) };
    let client = match clients::find(cloud, &client_id).await? {
        Some(client @ Client::Server { jwks: Some(_), .. }) => client,
        _ => return Ok(Err(refused("the client has no registered keys"))),
    };
    let Client::Server { jwks: Some(jwks), .. } = &client else { unreachable!() };
    let set: JwkSet = serde_json::from_value(jwks.clone()).map_err(Error::internal)?;
    let jwk = match &header.kid {
        Some(kid) => set.find(kid),
        None if set.keys.len() == 1 => set.keys.first(),
        None => None,
    };
    let Some(key) = jwk.and_then(|jwk| DecodingKey::from_jwk(jwk).ok()) else {
        return Ok(Err(refused("no registered key matches the assertion's kid")));
    };
    let mut validation = Validation::new(header.alg);
    validation.set_audience(&[cloud.issuer.clone(), format!("{}/oauth/token", cloud.issuer)]);
    validation.set_issuer(&[&client_id]);
    validation.set_required_spec_claims(&["exp", "iss", "sub", "aud"]);
    validation.leeway = 30;
    let claims = match jsonwebtoken::decode::<Claims>(assertion, &key, &validation) {
        Ok(data) => data.claims,
        Err(err) => return Ok(Err(refused(format!("the client assertion does not verify: {err}")))),
    };
    let now = Utc::now();
    if claims.sub != client_id || claims.iss != client_id {
        return Ok(Err(refused("iss and sub must both be the client id")));
    }
    if claims.exp > now.timestamp() + MAX_LIFETIME {
        return Ok(Err(refused("client assertions may be valid for at most five minutes")));
    }
    if claims.jti.is_empty() || claims.jti.len() > 256 {
        return Ok(Err(refused("the client assertion needs a jti")));
    }
    let expires_at = DateTime::from_timestamp(claims.exp, 0).unwrap_or(now);
    let mut tx = cloud.db.begin().await.map_err(db_err)?;
    sqlx::query("DELETE FROM client_assertions WHERE expires_at < now() - interval '1 minute'")
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
    let fresh = sqlx::query(
        "INSERT INTO client_assertions (client_id, jti, expires_at) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
    )
    .bind(&client_id)
    .bind(&claims.jti)
    .bind(expires_at + chrono::TimeDelta::seconds(validation.leeway as i64))
    .execute(&mut *tx)
    .await
    .map_err(db_err)?
    .rows_affected();
    tx.commit().await.map_err(db_err)?;
    if fresh == 0 {
        tracing::warn!(client = client_id, "refused a replayed client assertion");
        return Ok(Err(refused("the client assertion was already used")));
    }
    Ok(Ok(client))
}

/// The key ids of a set, for audit events.
pub fn key_ids(set: &JwkSet) -> HashSet<String> {
    set.keys.iter().filter_map(|k| k.common.key_id.clone()).collect()
}
