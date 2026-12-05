//! Envelope encryption: data keys that a key management service wraps, so
//! the keys Carrack encrypts with are stored only wrapped and Carrack holds no
//! long-lived key of its own. AWS KMS authenticates through the AWS
//! credential chain (environment, web identity for IRSA, the ECS task role,
//! the instance role); Vault transit through a Vault token (a file that
//! Vault Agent keeps fresh reloads) or Kubernetes auth.

use std::{path::PathBuf, sync::Arc, time::Duration};

use anyhow::{Context, anyhow, bail};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use chrono::{DateTime, Utc};
use object_store::{
    aws::{AmazonS3Builder, AwsAuthorizer, AwsCredentialProvider},
    client::HttpRequestBody,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;
use url::Url;

use crate::secret::{Secret, SecretRef};

/// Kubernetes mounts the pod's service account token here.
const SERVICE_ACCOUNT_TOKEN: &str = "/var/run/secrets/kubernetes.io/serviceaccount/token";
const TIMEOUT: Duration = Duration::from_secs(15);

/// A key in a KMS that wraps data keys.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KmsKey {
    /// An AWS KMS key id, ARN, or `alias/name`.
    Aws(String),
    /// A Vault transit key.
    Vault { mount: String, name: String },
}

impl std::str::FromStr for KmsKey {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        if let Some(key) = s.strip_prefix("awskms:").filter(|k| !k.is_empty()) {
            return Ok(Self::Aws(key.to_owned()));
        }
        if let Some(key) = s.strip_prefix("vault:").filter(|k| !k.is_empty()) {
            let (mount, name) = key.rsplit_once('/').unwrap_or(("transit", key));
            return Ok(Self::Vault { mount: mount.trim_matches('/').to_owned(), name: name.to_owned() });
        }
        Err(format!("{s:?} is not a KMS key: use awskms:<key id, ARN, or alias/name> or vault:<transit key>"))
    }
}

impl std::fmt::Display for KmsKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Aws(key) => write!(f, "awskms:{key}"),
            Self::Vault { mount, name } => write!(f, "vault:{mount}/{name}"),
        }
    }
}

impl Default for KmsOptions {
    fn default() -> Self {
        Self {
            endpoint: None,
            vault_token: None,
            vault_kubernetes_role: None,
            vault_kubernetes_mount: "kubernetes".into(),
        }
    }
}

impl KmsKey {
    /// The keyring id of the data key this key wraps: stable across
    /// replicas and restarts, and free of the key's own name.
    pub fn data_key_id(&self) -> String {
        let hash = Sha256::digest(self.to_string().as_bytes());
        format!("kms-{}", &hex::encode(hash)[..12])
    }

    /// The name the wrapped data key is stored under.
    pub fn storage_name(&self) -> String {
        format!("kms-data-key:{self}")
    }
}

/// How to reach the KMS behind the configured keys.
#[derive(Clone)]
pub struct KmsOptions {
    /// The Vault address or AWS KMS endpoint.
    pub endpoint: Option<Url>,
    pub vault_token: Option<Secret>,
    pub vault_kubernetes_role: Option<String>,
    /// Where Vault's Kubernetes auth method is mounted (`kubernetes`).
    pub vault_kubernetes_mount: String,
}

pub struct Kms {
    keys: Vec<KmsKey>,
    aws: Option<AwsKms>,
    vault: Option<Vault>,
}

impl Kms {
    pub fn new(keys: Vec<KmsKey>, options: KmsOptions) -> anyhow::Result<Self> {
        let aws = match keys.iter().find_map(|k| if let KmsKey::Aws(id) = k { Some(id) } else { None }) {
            Some(id) => Some(AwsKms::new(id, options.endpoint.clone())?),
            None => None,
        };
        let vault = match keys.iter().any(|k| matches!(k, KmsKey::Vault { .. })) {
            true => Some(Vault::new(&options)?),
            false => None,
        };
        Ok(Self { keys, aws, vault })
    }

    pub fn keys(&self) -> &[KmsKey] {
        &self.keys
    }

    pub async fn wrap(&self, key: &KmsKey, plaintext: &[u8]) -> anyhow::Result<Vec<u8>> {
        match key {
            KmsKey::Aws(id) => self.aws.as_ref().expect("an AWS client for AWS keys").encrypt(id, plaintext).await,
            KmsKey::Vault { mount, name } => {
                self.vault.as_ref().expect("a Vault client for Vault keys").encrypt(mount, name, plaintext).await
            }
        }
        .with_context(|| format!("wrapping a data key with {key}"))
    }

    pub async fn unwrap(&self, key: &KmsKey, wrapped: &[u8]) -> anyhow::Result<Vec<u8>> {
        match key {
            KmsKey::Aws(id) => self.aws.as_ref().expect("an AWS client for AWS keys").decrypt(id, wrapped).await,
            KmsKey::Vault { mount, name } => {
                self.vault.as_ref().expect("a Vault client for Vault keys").decrypt(mount, name, wrapped).await
            }
        }
        .with_context(|| format!("unwrapping the data key of {key}"))
    }

    /// The data key of each configured KMS key, by keyring id: stored
    /// wrapped through `stored(name, init)`, which returns the stored value
    /// or stores `init` when there is none (so replicas agree on one key).
    pub async fn data_keys(
        &self,
        stored: impl AsyncFn(&str, Vec<u8>) -> anyhow::Result<Vec<u8>>,
    ) -> anyhow::Result<Vec<(String, [u8; 32])>> {
        let mut keys = Vec::with_capacity(self.keys.len());
        for key in &self.keys {
            let fresh: [u8; 32] = rand::random();
            let wrapped = stored(&key.storage_name(), self.wrap(key, &fresh).await?).await?;
            let plain = self.unwrap(key, &wrapped).await?;
            let plain = <[u8; 32]>::try_from(plain.as_slice())
                .map_err(|_| anyhow!("{key} unwrapped a data key of the wrong size"))?;
            keys.push((key.data_key_id(), plain));
        }
        Ok(keys)
    }
}

struct AwsKms {
    credentials: AwsCredentialProvider,
    region: String,
    endpoint: Url,
    http: reqwest::Client,
}

impl AwsKms {
    fn new(key: &str, endpoint: Option<Url>) -> anyhow::Result<Self> {
        let region = key
            .strip_prefix("arn:")
            .and_then(|arn| arn.split(':').nth(2))
            .map(str::to_owned)
            .or_else(|| std::env::var("AWS_REGION").ok())
            .or_else(|| std::env::var("AWS_DEFAULT_REGION").ok())
            .ok_or_else(|| anyhow!("set AWS_REGION, or use a key ARN, for AWS KMS"))?;
        let endpoint =
            match endpoint.or_else(|| std::env::var("AWS_ENDPOINT_URL_KMS").ok().and_then(|u| u.parse().ok())) {
                Some(url) => url,
                None => format!("https://kms.{region}.amazonaws.com/").parse()?,
            };
        // The S3 client's credential chain is the standard one: environment,
        // web identity (IRSA), ECS task role, then the instance role.
        let s3 = AmazonS3Builder::from_env().with_bucket_name("carrack-kms").with_region(&region).build()?;
        Ok(Self { credentials: s3.credentials().clone(), region, endpoint, http: reqwest::Client::new() })
    }

    async fn call(&self, action: &str, body: Value) -> anyhow::Result<Value> {
        let credential = self.credentials.get_credential().await.context("getting AWS credentials")?;
        let body = serde_json::to_vec(&body)?;
        let mut request = http::Request::builder()
            .method("POST")
            .uri(self.endpoint.as_str())
            .header("content-type", "application/x-amz-json-1.1")
            .header("x-amz-target", format!("TrentService.{action}"))
            .body(HttpRequestBody::from(body.clone()))?;
        AwsAuthorizer::new(&credential, "kms", &self.region)
            .try_authorize(&mut request, None)
            .context("signing the AWS KMS request")?;
        let mut outgoing = self.http.post(self.endpoint.clone()).timeout(TIMEOUT).body(body);
        for (name, value) in request.headers() {
            outgoing = outgoing.header(name, value);
        }
        let response = outgoing.send().await?;
        let status = response.status();
        let answer: Value = response.json().await.unwrap_or_default();
        if !status.is_success() {
            let kind = answer["__type"].as_str().unwrap_or("error");
            let message = answer["message"].as_str().or(answer["Message"].as_str()).unwrap_or("no details");
            bail!("AWS KMS {action} answered {status}: {kind}: {message}");
        }
        Ok(answer)
    }

    async fn encrypt(&self, key: &str, plaintext: &[u8]) -> anyhow::Result<Vec<u8>> {
        let answer = self
            .call(
                "Encrypt",
                json!({ "KeyId": key, "Plaintext": B64.encode(plaintext), "EncryptionContext": context() }),
            )
            .await?;
        Ok(B64.decode(answer["CiphertextBlob"].as_str().ok_or_else(|| anyhow!("no CiphertextBlob"))?)?)
    }

    async fn decrypt(&self, key: &str, wrapped: &[u8]) -> anyhow::Result<Vec<u8>> {
        let request = json!({ "KeyId": key, "CiphertextBlob": B64.encode(wrapped), "EncryptionContext": context() });
        let answer = self.call("Decrypt", request).await?;
        Ok(B64.decode(answer["Plaintext"].as_str().ok_or_else(|| anyhow!("no Plaintext"))?)?)
    }
}

/// Bound into every wrap, so a ciphertext from another use of the key does
/// not unwrap as a Carrack data key.
fn context() -> Value {
    // The value is historical (from before the rename to Carrack): data keys wrapped with it unwrap only
    // with the same context, so it must not change.
    json!({ "purpose": "gantry-data-key" })
}

enum VaultAuth {
    Token(Secret),
    Kubernetes { role: String, mount: String, jwt: PathBuf, token: Mutex<Option<(String, DateTime<Utc>)>> },
}

struct Vault {
    addr: Url,
    auth: VaultAuth,
    namespace: Option<String>,
    http: reqwest::Client,
}

impl Vault {
    fn new(options: &KmsOptions) -> anyhow::Result<Self> {
        let addr = match &options.endpoint {
            Some(url) => url.clone(),
            None => std::env::var("VAULT_ADDR").context("set VAULT_ADDR or CARRACK_KMS_ENDPOINT for Vault")?.parse()?,
        };
        let auth = match (&options.vault_kubernetes_role, &options.vault_token) {
            (Some(role), _) => VaultAuth::Kubernetes {
                role: role.clone(),
                mount: options.vault_kubernetes_mount.clone(),
                jwt: SERVICE_ACCOUNT_TOKEN.into(),
                token: Mutex::new(None),
            },
            (None, Some(token)) => VaultAuth::Token(token.clone()),
            (None, None) => VaultAuth::Token(match std::env::var("VAULT_TOKEN") {
                Ok(token) if !token.is_empty() => Secret::fixed("VAULT_TOKEN", token),
                _ => {
                    let home =
                        std::env::var("HOME").context("no Vault token: set CARRACK_VAULT_TOKEN or VAULT_TOKEN")?;
                    SecretRef::File(PathBuf::from(home).join(".vault-token")).load("the Vault token").context(
                        "no Vault token: set CARRACK_VAULT_TOKEN, VAULT_TOKEN, or CARRACK_VAULT_KUBERNETES_ROLE",
                    )?
                }
            }),
        };
        let namespace = std::env::var("VAULT_NAMESPACE").ok().filter(|n| !n.is_empty());
        Ok(Self { addr, auth, namespace, http: reqwest::Client::new() })
    }

    fn url(&self, path: &str) -> anyhow::Result<Url> {
        Ok(self.addr.join(&format!("v1/{path}"))?)
    }

    async fn token(&self, renew: bool) -> anyhow::Result<Arc<str>> {
        let (role, mount, jwt, cached) = match &self.auth {
            VaultAuth::Token(secret) => return Ok(secret.get()),
            VaultAuth::Kubernetes { role, mount, jwt, token } => (role, mount, jwt, token),
        };
        let mut cached = cached.lock().await;
        if !renew
            && let Some((token, expires)) = cached.as_ref()
            && *expires > Utc::now()
        {
            return Ok(token.as_str().into());
        }
        let jwt = SecretRef::File(jwt.clone()).read().context("reading the service account token")?;
        let response = self
            .http
            .post(self.url(&format!("auth/{mount}/login"))?)
            .timeout(TIMEOUT)
            .json(&json!({ "role": role, "jwt": jwt }))
            .send()
            .await?;
        let status = response.status();
        let answer: Value = response.json().await.unwrap_or_default();
        if !status.is_success() {
            bail!("Vault Kubernetes login answered {status}: {}", answer["errors"]);
        }
        let token = answer["auth"]["client_token"].as_str().ok_or_else(|| anyhow!("no client_token"))?.to_owned();
        let lease = answer["auth"]["lease_duration"].as_i64().unwrap_or(300);
        // Sign in again a little before the token lapses.
        let expires = Utc::now() + chrono::TimeDelta::seconds(lease * 9 / 10);
        tracing::info!(role, "signed in to Vault with Kubernetes auth");
        *cached = Some((token.clone(), expires));
        Ok(token.into())
    }

    async fn call(&self, path: &str, body: Value) -> anyhow::Result<Value> {
        let mut renew = false;
        loop {
            let mut request = self
                .http
                .post(self.url(path)?)
                .timeout(TIMEOUT)
                .header("x-vault-token", &*self.token(renew).await?)
                .json(&body);
            if let Some(namespace) = &self.namespace {
                request = request.header("x-vault-namespace", namespace);
            }
            let response = request.send().await?;
            let status = response.status();
            let answer: Value = response.json().await.unwrap_or_default();
            if status == reqwest::StatusCode::FORBIDDEN && !renew && matches!(self.auth, VaultAuth::Kubernetes { .. }) {
                renew = true;
                continue;
            }
            if !status.is_success() {
                bail!("Vault {path} answered {status}: {}", answer["errors"]);
            }
            return Ok(answer);
        }
    }

    async fn encrypt(&self, mount: &str, name: &str, plaintext: &[u8]) -> anyhow::Result<Vec<u8>> {
        let answer =
            self.call(&format!("{mount}/encrypt/{name}"), json!({ "plaintext": B64.encode(plaintext) })).await?;
        Ok(answer["data"]["ciphertext"].as_str().ok_or_else(|| anyhow!("no ciphertext"))?.as_bytes().to_vec())
    }

    async fn decrypt(&self, mount: &str, name: &str, wrapped: &[u8]) -> anyhow::Result<Vec<u8>> {
        let ciphertext = std::str::from_utf8(wrapped).context("a Vault ciphertext is text")?;
        let answer = self.call(&format!("{mount}/decrypt/{name}"), json!({ "ciphertext": ciphertext })).await?;
        Ok(B64.decode(answer["data"]["plaintext"].as_str().ok_or_else(|| anyhow!("no plaintext"))?)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_keys() {
        assert_eq!("awskms:alias/carrack".parse(), Ok(KmsKey::Aws("alias/carrack".into())));
        assert_eq!("vault:carrack".parse(), Ok(KmsKey::Vault { mount: "transit".into(), name: "carrack".into() }));
        assert_eq!(
            "vault:secret/transit/carrack".parse(),
            Ok(KmsKey::Vault { mount: "secret/transit".into(), name: "carrack".into() })
        );
        assert!("gcpkms:x".parse::<KmsKey>().is_err());
        assert!("vault:".parse::<KmsKey>().is_err());
        let key: KmsKey = "awskms:alias/carrack".parse().unwrap();
        assert_eq!(key.data_key_id(), key.clone().data_key_id());
        assert!(key.data_key_id().starts_with("kms-") && key.data_key_id().len() == 16);
    }
}
