//! Rotating the encryption keyring: every value the cloud sealed with an
//! older key (signing keys, company IdP client secrets) is re-encrypted under
//! the active one, so the older key can leave the keyring.

use carrack_core::{Result, audit::Actor};
use serde::Serialize;
use serde_json::json;

use crate::{Cloud, Origin, api::companies::secret_context, audit, db::db_err, keys};

#[derive(Debug, Default, PartialEq, Eq, Serialize)]
pub struct Rotation {
    pub active_key: String,
    pub resealed: usize,
    pub current: usize,
    /// Values that changed while this ran; left alone.
    pub skipped: usize,
}

enum Kind {
    SigningKey,
    CompanySso,
    Totp,
}

pub async fn rotate(cloud: &Cloud) -> Result<Rotation> {
    let key = &cloud.config.encryption_key;
    let mut rotation = Rotation { active_key: key.keyring().active().to_owned(), ..Default::default() };
    let signing: Vec<(String, Vec<u8>)> =
        sqlx::query_as("SELECT kid, private_key FROM signing_keys").fetch_all(&cloud.db).await.map_err(db_err)?;
    let companies: Vec<(String, Vec<u8>)> = sqlx::query_as("SELECT company_id, client_secret FROM company_sso")
        .fetch_all(&cloud.db)
        .await
        .map_err(db_err)?;
    let totp: Vec<(String, Vec<u8>)> =
        sqlx::query_as("SELECT user_id, secret FROM totp_factors").fetch_all(&cloud.db).await.map_err(db_err)?;
    let sealed = signing
        .into_iter()
        .map(|(id, value)| (Kind::SigningKey, id, value))
        .chain(companies.into_iter().map(|(id, value)| (Kind::CompanySso, id, value)))
        .chain(totp.into_iter().map(|(id, value)| (Kind::Totp, id, value)));
    for (kind, id, value) in sealed {
        if key.is_active(&value) {
            rotation.current += 1;
            continue;
        }
        let (context, sql, label) = match kind {
            Kind::SigningKey => (
                keys::context(&id),
                "UPDATE signing_keys SET private_key = $1 WHERE kid = $2 AND private_key = $3",
                "signing_key",
            ),
            Kind::CompanySso => (
                secret_context(&id),
                "UPDATE company_sso SET client_secret = $1 WHERE company_id = $2 AND client_secret = $3",
                "company_sso",
            ),
            Kind::Totp => (
                crate::two_factor::totp_context(&id),
                "UPDATE totp_factors SET secret = $1 WHERE user_id = $2 AND secret = $3",
                "totp",
            ),
        };
        let resealed = key.encrypt(&context, &key.decrypt(&context, &value)?)?;
        let mut tx = cloud.db.begin().await.map_err(db_err)?;
        let changed = sqlx::query(sql)
            .bind(&resealed)
            .bind(&id)
            .bind(&value)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?
            .rows_affected();
        if changed == 0 {
            rotation.skipped += 1;
            continue;
        }
        let details = json!({ "kind": label, "key": rotation.active_key });
        audit::append(&mut tx, &audit::record(Actor::system(), &Origin::default(), "secret.reseal", &id, details))
            .await?;
        tx.commit().await.map_err(db_err)?;
        rotation.resealed += 1;
    }
    let mut tx = cloud.db.begin().await.map_err(db_err)?;
    let record =
        audit::record(Actor::system(), &Origin::default(), "keys.rotate", &rotation.active_key, json!(rotation));
    audit::append(&mut tx, &record).await?;
    tx.commit().await.map_err(db_err)?;
    tracing::info!(
        active_key = rotation.active_key,
        resealed = rotation.resealed,
        current = rotation.current,
        "rotated sealed values to the active key"
    );
    Ok(rotation)
}
