//! The encryption keyring from its settings: local keys (one legacy
//! `CARRACK_ENCRYPTION_KEY`, and `CARRACK_ENCRYPTION_KEYS`) and data keys wrapped
//! by a KMS. Local keys reload when their files change.

use std::sync::Arc;

use anyhow::{Context, bail};
use carrack_core::encryption::{DEFAULT_KEY_ID, EncryptionKey, Keyring, parse_key};
use clap::Args;
use url::Url;

use crate::{
    kms::{Kms, KmsKey, KmsOptions},
    secret::{Secret, SecretRef},
};

/// The keyring's settings, shared by every binary that seals secrets.
#[derive(Args, Clone, Debug)]
pub struct KeyringArgs {
    /// Base64 of a 32-byte key that encrypts stored secrets (`openssl rand
    /// -base64 32`), with key id `default`. Prefer CARRACK_ENCRYPTION_KEYS or
    /// CARRACK_KMS_KEY. Reloads.
    #[arg(help_heading = "Encryption", long, env = "CARRACK_ENCRYPTION_KEY", hide_env_values = true)]
    pub encryption_key: Option<SecretRef>,
    /// The keyring: comma-separated `id=base64` keys of 32 bytes. Every key
    /// decrypts; the active one encrypts. Reloads.
    #[arg(help_heading = "Encryption", long, env = "CARRACK_ENCRYPTION_KEYS", hide_env_values = true)]
    pub encryption_keys: Option<SecretRef>,
    /// The id of the key that encrypts. Default: the first KMS data key, else
    /// the first key of CARRACK_ENCRYPTION_KEYS, else `default`.
    #[arg(help_heading = "Encryption", long, env = "CARRACK_ENCRYPTION_ACTIVE_KEY")]
    pub encryption_active_key: Option<String>,
    /// Envelope encryption: comma-separated KMS keys that wrap data keys,
    /// the first wrapping new ones: `awskms:<key id, ARN, or alias/name>` or
    /// `vault:<transit key>` (`vault:<mount>/<key>` for another mount). The
    /// wrapped data keys are stored in the metadata database.
    #[arg(help_heading = "Encryption", long, env = "CARRACK_KMS_KEY", value_delimiter = ',')]
    pub kms_key: Vec<String>,
    /// The KMS endpoint: the Vault address (default VAULT_ADDR), or an AWS
    /// KMS endpoint such as LocalStack's (default AWS_ENDPOINT_URL_KMS).
    #[arg(help_heading = "Encryption", long, env = "CARRACK_KMS_ENDPOINT")]
    pub kms_endpoint: Option<Url>,
    /// A Vault token (default VAULT_TOKEN, then ~/.vault-token). Point it at
    /// Vault Agent's sink file with `file:`; it reloads.
    #[arg(help_heading = "Encryption", long, env = "CARRACK_VAULT_TOKEN", hide_env_values = true)]
    pub vault_token: Option<SecretRef>,
    /// Sign in to Vault with Kubernetes auth as this role, using the pod's
    /// service account token, instead of a Vault token.
    #[arg(help_heading = "Encryption", long, env = "CARRACK_VAULT_KUBERNETES_ROLE")]
    pub vault_kubernetes_role: Option<String>,
    /// Where Vault's Kubernetes auth method is mounted.
    #[arg(help_heading = "Encryption", long, env = "CARRACK_VAULT_KUBERNETES_MOUNT", default_value = "kubernetes")]
    pub vault_kubernetes_mount: String,
}

fn load(reference: &Option<SecretRef>, setting: &str) -> anyhow::Result<Option<Secret>> {
    reference.as_ref().map(|r| r.load(setting)).transpose()
}

impl KeyringArgs {
    /// Reads the keys and checks them, without reaching the KMS.
    pub fn load(&self) -> anyhow::Result<KeyringConfig> {
        let kms = match self.kms_key.as_slice() {
            [] => None,
            keys => {
                let keys = keys
                    .iter()
                    .map(|k| k.parse::<KmsKey>().map_err(anyhow::Error::msg))
                    .collect::<anyhow::Result<Vec<_>>>()
                    .context("CARRACK_KMS_KEY")?;
                let options = KmsOptions {
                    endpoint: self.kms_endpoint.clone(),
                    vault_token: load(&self.vault_token, "CARRACK_VAULT_TOKEN")?,
                    vault_kubernetes_role: self.vault_kubernetes_role.clone(),
                    vault_kubernetes_mount: self.vault_kubernetes_mount.clone(),
                };
                Some(Kms::new(keys, options)?)
            }
        };
        let keyring = KeyringConfig {
            legacy: load(&self.encryption_key, "CARRACK_ENCRYPTION_KEY")?,
            keys: load(&self.encryption_keys, "CARRACK_ENCRYPTION_KEYS")?,
            active: self.encryption_active_key.clone(),
            kms,
        };
        if keyring.is_empty() && self.encryption_active_key.is_some() {
            bail!("CARRACK_ENCRYPTION_ACTIVE_KEY needs keys: CARRACK_ENCRYPTION_KEYS or CARRACK_KMS_KEY");
        }
        if !keyring.is_empty() {
            keyring.check()?;
        }
        Ok(keyring)
    }
}

#[derive(Default)]
pub struct KeyringConfig {
    /// One key with id `default` (`CARRACK_ENCRYPTION_KEY`).
    pub legacy: Option<Secret>,
    /// `id=base64,...` (`CARRACK_ENCRYPTION_KEYS`).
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
                Keyring::parse_list(&list.get()).map_err(anyhow::Error::msg).context("CARRACK_ENCRYPTION_KEYS")?
            }
            None => Vec::new(),
        };
        if let Some(legacy) = &self.legacy {
            keys.push((
                DEFAULT_KEY_ID.to_owned(),
                parse_key(&legacy.get()).map_err(anyhow::Error::msg).context("CARRACK_ENCRYPTION_KEY")?,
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
            SecretRef::File(path.clone()).load_every("CARRACK_ENCRYPTION_KEYS", Duration::from_millis(20)).unwrap();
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
