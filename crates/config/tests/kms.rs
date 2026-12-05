//! Envelope encryption against real KMS servers. `scripts/kms-e2e.sh` runs
//! these with Vault (dev mode) and LocalStack's KMS in Docker:
//!
//! - Vault: `GANTRY_TEST_VAULT_ADDR`, `GANTRY_TEST_VAULT_TOKEN` (root), and a
//!   transit key `gantry`.
//! - AWS KMS: `GANTRY_TEST_AWS_KMS_ENDPOINT`, `GANTRY_TEST_AWS_KMS_KEY`, and
//!   credentials in the usual `AWS_*` variables.
//!
//! Without them, the tests pass without running and say so.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration,
};

use gantry_config::{
    SecretRef,
    keyring::KeyringConfig,
    kms::{Kms, KmsKey, KmsOptions},
};
use serde_json::{Value, json};

type Store = Arc<Mutex<HashMap<String, Vec<u8>>>>;

/// `MetaStore::secret`: the stored value, or `init` once stored.
fn stored(store: &Store) -> impl AsyncFn(&str, Vec<u8>) -> anyhow::Result<Vec<u8>> {
    async |name, init| Ok(store.lock().unwrap().entry(name.to_owned()).or_insert(init).clone())
}

/// Two replicas sharing one store unwrap the same data key, which is stored
/// only wrapped, and seal values the other opens.
async fn shares_one_wrapped_data_key(key: &str, options: impl Fn() -> KmsOptions) {
    let store: Store = Arc::default();
    let key: KmsKey = key.parse().unwrap();
    let first = Kms::new(vec![key.clone()], options()).unwrap();
    let keys = first.data_keys(stored(&store)).await.unwrap();
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0].0, key.data_key_id());
    let wrapped = store.lock().unwrap()[&key.storage_name()].clone();
    assert!(!wrapped.windows(32).any(|w| w == keys[0].1), "the data key is stored wrapped");

    let second = Kms::new(vec![key.clone()], options()).unwrap();
    assert_eq!(second.data_keys(stored(&store)).await.unwrap(), keys);

    let open = |kms| KeyringConfig { kms: Some(kms), ..Default::default() }.open(stored(&store));
    let a = open(first).await.unwrap().unwrap();
    let b = open(second).await.unwrap().unwrap();
    assert_eq!(a.keyring().active(), key.data_key_id());
    let sealed = a.encrypt("org-1", b"idp secret").unwrap();
    assert_eq!(b.decrypt("org-1", &sealed).unwrap(), b"idp secret");
}

fn vault() -> Option<(String, String)> {
    match (std::env::var("GANTRY_TEST_VAULT_ADDR"), std::env::var("GANTRY_TEST_VAULT_TOKEN")) {
        (Ok(addr), Ok(token)) => Some((addr, token)),
        _ => {
            eprintln!("skipped: set GANTRY_TEST_VAULT_ADDR and GANTRY_TEST_VAULT_TOKEN to run against Vault");
            None
        }
    }
}

async fn vault_call(addr: &str, token: &str, path: &str, body: Value) -> Value {
    let response = reqwest::Client::new()
        .post(format!("{addr}/v1/{path}"))
        .header("x-vault-token", token)
        .json(&body)
        .send()
        .await
        .unwrap();
    assert!(response.status().is_success(), "{path}: {}", response.status());
    response.json().await.unwrap_or_default()
}

#[tokio::test]
async fn vault_transit_wraps_data_keys() {
    let Some((addr, root)) = vault() else { return };
    let options = || KmsOptions {
        endpoint: Some(addr.parse().unwrap()),
        vault_token: Some(SecretRef::Literal(root.clone()).load("GANTRY_VAULT_TOKEN").unwrap()),
        vault_kubernetes_role: None,
    };
    shares_one_wrapped_data_key("vault:gantry", options).await;
}

/// A token file that Vault Agent rewrites is read again: the old token is
/// revoked, and the KMS keeps working with the new one.
#[tokio::test]
async fn vault_tokens_reload_from_their_file() {
    let Some((addr, root)) = vault() else { return };
    let policy = r#"path "transit/encrypt/gantry" { capabilities = ["update"] }
path "transit/decrypt/gantry" { capabilities = ["update"] }"#;
    vault_call(&addr, &root, "sys/policies/acl/gantry-test", json!({ "policy": policy })).await;
    let token = async || {
        let answer =
            vault_call(&addr, &root, "auth/token/create", json!({ "policies": ["gantry-test"], "ttl": "1h" })).await;
        answer["auth"]["client_token"].as_str().unwrap().to_owned()
    };
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault-token");
    let first = token().await;
    std::fs::write(&path, &first).unwrap();
    let secret = SecretRef::File(path.clone()).load_every("GANTRY_VAULT_TOKEN", Duration::from_millis(50)).unwrap();
    let key: KmsKey = "vault:gantry".parse().unwrap();
    let options = KmsOptions {
        endpoint: Some(addr.parse().unwrap()),
        vault_token: Some(secret.clone()),
        vault_kubernetes_role: None,
    };
    let kms = Kms::new(vec![key.clone()], options).unwrap();
    let wrapped = kms.wrap(&key, b"0123456789abcdef0123456789abcdef").await.unwrap();

    let second = token().await;
    std::fs::write(&path, &second).unwrap();
    vault_call(&addr, &root, "auth/token/revoke", json!({ "token": first })).await;
    let mut secret = secret;
    tokio::time::timeout(Duration::from_secs(5), secret.changed()).await.unwrap();
    assert_eq!(kms.unwrap(&key, &wrapped).await.unwrap(), b"0123456789abcdef0123456789abcdef");
}

#[tokio::test]
async fn aws_kms_wraps_data_keys() {
    let (Ok(endpoint), Ok(key)) =
        (std::env::var("GANTRY_TEST_AWS_KMS_ENDPOINT"), std::env::var("GANTRY_TEST_AWS_KMS_KEY"))
    else {
        eprintln!("skipped: set GANTRY_TEST_AWS_KMS_ENDPOINT and GANTRY_TEST_AWS_KMS_KEY to run against AWS KMS");
        return;
    };
    let options = || KmsOptions { endpoint: Some(endpoint.parse().unwrap()), ..Default::default() };
    shares_one_wrapped_data_key(&format!("awskms:{key}"), options).await;
    // A key the KMS does not have is an error naming it, not a panic.
    let missing: KmsKey = "awskms:alias/does-not-exist".parse().unwrap();
    let kms = Kms::new(vec![missing.clone()], options()).unwrap();
    let err = format!("{:#}", kms.wrap(&missing, b"x").await.unwrap_err());
    assert!(err.contains("awskms:alias/does-not-exist"), "{err}");
}
