//! The encryption keyring from its settings: local keys (one legacy
//! `GANTRY_ENCRYPTION_KEY`, and `GANTRY_ENCRYPTION_KEYS`) and data keys wrapped
//! by a KMS. Local keys reload when their files change.

use std::sync::Arc;

use anyhow::Context;
use gantry_core::encryption::{DEFAULT_KEY_ID, EncryptionKey, Keyring, parse_key};

use crate::{kms::Kms, secret::Secret};

#[derive(Default)]
pub struct KeyringConfig {
    /// One key with id `default` (`GANTRY_ENCRYPTION_KEY`).
    pub legacy: Option<Secret>,
    /// `id=base64,...` (`GANTRY_ENCRYPTION_KEYS`).
    pub keys: Option<Secret>,
    /// The key that encrypts, if not the default choice.
    pub active: Option<String>,
    pub kms: Option<Kms>,
}

impl KeyringConfig {
    pub fn is_empty(&self) -> bool {
        self.legacy.is_none() && self.keys.is_none() && self.kms.is_none()
    }

    fn local(&self) -> anyhow::Result<Vec<(String, [u8; 32])>> {
        let mut keys = match &self.keys {
            Some(list) => {
                Keyring::parse_list(&list.get()).map_err(anyhow::Error::msg).context("GANTRY_ENCRYPTION_KEYS")?
            }
            None => Vec::new(),
        };
        if let Some(legacy) = &self.legacy {
            keys.push((
                DEFAULT_KEY_ID.to_owned(),
                parse_key(&legacy.get()).map_err(anyhow::Error::msg).context("GANTRY_ENCRYPTION_KEY")?,
            ));
        }
        Ok(keys)
    }

    /// The keyring of these local keys and `data_keys`. Unless named, the
    /// first data key is active, else the first local key.
    fn build(&self, data_keys: &[(String, [u8; 32])]) -> anyhow::Result<Keyring> {
        let keys: Vec<(String, [u8; 32])> = data_keys.iter().cloned().chain(self.local()?).collect();
        let active = match &self.active {
            Some(active) => active.clone(),
            None => keys.first().map(|(id, _)| id.clone()).context("the keyring has no keys")?,
        };
        Ok(Keyring::new(&active, keys)?)
    }

    /// Checks the local keys and the active key without reaching the KMS.
    pub fn check(&self) -> anyhow::Result<()> {
        let placeholders: Vec<(String, [u8; 32])> =
            self.kms.iter().flat_map(|kms| kms.keys()).map(|key| (key.data_key_id(), [0; 32])).collect();
        self.build(&placeholders).map(|_| ())
    }

    /// Builds the keyring, unwrapping data keys stored through `stored` (see
    /// [`Kms::data_keys`]), and replaces it whenever a key file changes.
    pub async fn open(
        self,
        stored: impl AsyncFn(&str, Vec<u8>) -> anyhow::Result<Vec<u8>>,
    ) -> anyhow::Result<Option<EncryptionKey>> {
        if self.is_empty() {
            return Ok(None);
        }
        let data_keys = match &self.kms {
            Some(kms) => kms.data_keys(stored).await?,
            None => Vec::new(),
        };
        let keyring = self.build(&data_keys)?;
        tracing::info!(active = keyring.active(), keys = ?keyring.ids().collect::<Vec<_>>(), "encryption keyring");
        let key = EncryptionKey::new(keyring);
        let watched: Vec<Secret> = self.legacy.iter().chain(&self.keys).cloned().collect();
        let config = Arc::new(KeyringConfig { kms: None, ..self });
        for secret in watched {
            let (config, key, data_keys) = (config.clone(), key.clone(), data_keys.clone());
            secret.on_change(move |_| match config.build(&data_keys) {
                Ok(keyring) => {
                    tracing::info!(active = keyring.active(), keys = ?keyring.ids().collect::<Vec<_>>(), "reloaded the encryption keyring");
                    key.replace(keyring);
                }
                Err(err) => tracing::error!(error = %format!("{err:#}"), "the reloaded encryption keys are invalid; keeping the previous keyring"),
            });
        }
        Ok(Some(key))
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use base64::{Engine, engine::general_purpose::STANDARD as B64};

    use super::*;
    use crate::SecretRef;

    #[tokio::test]
    async fn reloads_local_keys() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keys");
        std::fs::write(&path, format!("one={}", B64.encode([1u8; 32]))).unwrap();
        let keys =
            SecretRef::File(path.clone()).load_every("GANTRY_ENCRYPTION_KEYS", Duration::from_millis(20)).unwrap();
        let config = KeyringConfig { legacy: None, keys: Some(keys), active: None, kms: None };
        config.check().unwrap();
        let key = config.open(async |_, init| Ok(init)).await.unwrap().unwrap();
        let sealed = key.encrypt("ctx", b"x").unwrap();
        std::fs::write(&path, format!("two={},one={}", B64.encode([2u8; 32]), B64.encode([1u8; 32]))).unwrap();
        for _ in 0..100 {
            if key.keyring().active() == "two" {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(key.keyring().active(), "two");
        assert_eq!(key.decrypt("ctx", &sealed).unwrap(), b"x");
        // A broken file keeps the keyring it had.
        std::fs::write(&path, "garbage").unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(key.keyring().active(), "two");
    }
}
