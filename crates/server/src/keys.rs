//! Rotating the encryption keyring: every stored secret sealed with an older
//! key is re-encrypted under the active one, so the older key can leave the
//! keyring.

use carrack_core::{
    Result,
    audit::{Actor, AuditRecord},
    encryption::{EncryptionKey, SealedSecret},
    meta::MetaStore,
};
use serde::Serialize;
use serde_json::json;

#[derive(Debug, Default, PartialEq, Eq, Serialize)]
pub struct Rotation {
    /// The key everything is now sealed with.
    pub active_key: String,
    /// Secrets re-encrypted under it.
    pub resealed: usize,
    /// Secrets already sealed with it.
    pub current: usize,
    /// Secrets that changed while this ran (saved again meanwhile, so sealed
    /// with the active key already); left alone.
    pub skipped: usize,
}

/// Re-encrypts every stored secret that is not sealed with the active key.
/// Each one is audited (`secret.reseal`) in its owner's chain, and the run as
/// `keys.rotate` in the instance chain.
pub async fn rotate(meta: &dyn MetaStore, key: &EncryptionKey, actor: &Actor) -> Result<Rotation> {
    let mut rotation = Rotation { active_key: key.keyring().active().to_owned(), ..Default::default() };
    for secret in meta.sealed_secrets().await? {
        if key.is_active(&secret.value) {
            rotation.current += 1;
            continue;
        }
        let plaintext = key.decrypt(secret.context(), &secret.value)?;
        let value = key.encrypt(secret.context(), &plaintext)?;
        if meta.reseal_secret(&secret, &value, &record(actor, &secret, &rotation.active_key)).await? {
            rotation.resealed += 1;
        } else {
            rotation.skipped += 1;
        }
    }
    let audit = AuditRecord {
        org_id: None,
        actor: actor.clone(),
        action: "keys.rotate".to_owned(),
        target: rotation.active_key.clone(),
        details: json!(rotation),
        ip: None,
        user_agent: None,
    };
    meta.record_audit(&audit).await?;
    tracing::info!(
        active_key = rotation.active_key,
        resealed = rotation.resealed,
        current = rotation.current,
        skipped = rotation.skipped,
        "rotated stored secrets to the active key"
    );
    Ok(rotation)
}

fn record(actor: &Actor, secret: &SealedSecret, active_key: &str) -> AuditRecord {
    AuditRecord {
        org_id: secret.org_id.clone(),
        actor: actor.clone(),
        action: "secret.reseal".to_owned(),
        target: secret.id.clone(),
        details: json!({ "kind": secret.kind, "key": active_key }),
        ip: None,
        user_agent: None,
    }
}
