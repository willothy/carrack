//! Encryption at rest for secrets Carrack must be able to read back: IdP client
//! secrets, upstream registry passwords, and cloud credentials. AES-256-GCM
//! with a random nonce per value; the owning row's id (an org for SSO, a
//! registry for upstreams) is bound in as associated data so a ciphertext
//! cannot be moved to another row.
//!
//! Keys form a keyring: each has an id, every key decrypts, and the active one
//! encrypts. A stored value records the id of the key that sealed it:
//!
//! - version 1 (before keyrings): `1`, the nonce, the ciphertext. Any key of
//!   the ring may have sealed it, so each is tried (GCM tells them apart).
//! - version 2: `2`, the key id's length, the key id, the nonce, the
//!   ciphertext.

use std::sync::{Arc, RwLock};

use crate::{Error, Result};
use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use hmac::{Hmac, Mac};
use sha2::Sha256;

const LEGACY_VERSION: u8 = 1;
const VERSION: u8 = 2;
const NONCE_LEN: usize = 12;
/// The id `CARRACK_ENCRYPTION_KEY` gets in the keyring.
pub const DEFAULT_KEY_ID: &str = "default";

/// The associated data of the cloud link's client secret.
pub const CLOUD_SECRET_CONTEXT: &str = "cloud-link";
/// The associated data of the cloud link's private key.
pub const CLOUD_KEY_CONTEXT: &str = "cloud-link-key";

/// What a sealed value is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SealedKind {
    /// An org's SSO client secret; `id` is the org.
    SsoClientSecret,
    /// A pull-through cache's upstream password; `id` is the registry.
    UpstreamPassword,
    /// The Carrack Cloud client secret; `id` is `cloud_link`.
    CloudClientSecret,
    /// The Carrack Cloud private key; `id` is `cloud_link`.
    CloudPrivateKey,
    /// A webhook's signing secret; `id` is the webhook.
    WebhookSecret,
    /// The signing secret a rotation replaced, while it still signs; `id`
    /// is the webhook.
    WebhookPreviousSecret,
}

/// A value stored sealed with the keyring.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedSecret {
    pub kind: SealedKind,
    /// The row it belongs to.
    pub id: String,
    /// The org whose audit chain records changes to it.
    pub org_id: Option<String>,
    pub value: Vec<u8>,
}

impl SealedSecret {
    /// The associated data it is sealed with.
    pub fn context(&self) -> &str {
        match self.kind {
            SealedKind::SsoClientSecret
            | SealedKind::UpstreamPassword
            | SealedKind::WebhookSecret
            | SealedKind::WebhookPreviousSecret => &self.id,
            SealedKind::CloudClientSecret => CLOUD_SECRET_CONTEXT,
            SealedKind::CloudPrivateKey => CLOUD_KEY_CONTEXT,
        }
    }
}

/// Keys by id, one of which encrypts.
pub struct Keyring {
    active: String,
    keys: Vec<(String, Aes256Gcm)>,
    /// A MAC key derived from each key, for `EncryptionKey::digests`.
    macs: Vec<[u8; 32]>,
}

impl Keyring {
    /// A keyring of `keys` in which `active` encrypts. Ids are 1 to 64
    /// letters, digits, and `-_.:`, each used once.
    pub fn new(active: &str, keys: Vec<(String, [u8; 32])>) -> Result<Self> {
        let mut ring = Vec::with_capacity(keys.len());
        let mut macs = Vec::with_capacity(keys.len());
        for (id, key) in keys {
            if id.is_empty()
                || id.len() > 64
                || !id.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':'))
            {
                return Err(Error::invalid(format!("invalid key id {id:?}: use 1 to 64 letters, digits, and - _ . :")));
            }
            if ring.iter().any(|(other, _)| other == &id) {
                return Err(Error::invalid(format!("the keyring has key {id} twice")));
            }
            let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&key).expect("any key length");
            // The label is historical (from before the rename to Carrack): stored keyed digests (2FA recovery codes)
            // were computed under it, so it must not change.
            mac.update(b"gantry keyed digest");
            macs.push(mac.finalize().into_bytes().into());
            ring.push((id, Aes256Gcm::new(&key.into())));
        }
        if !ring.iter().any(|(id, _)| id == active) {
            return Err(Error::invalid(format!("the active key {active} is not in the keyring")));
        }
        if let Some(at) = ring.iter().position(|(id, _)| id == active) {
            macs.swap(0, at);
        }
        Ok(Self { active: active.to_owned(), keys: ring, macs })
    }

    /// Parses `id=base64,id=base64`, as in `CARRACK_ENCRYPTION_KEYS`.
    pub fn parse_list(list: &str) -> std::result::Result<Vec<(String, [u8; 32])>, String> {
        list.split(',')
            .map(str::trim)
            .filter(|entry| !entry.is_empty())
            .map(|entry| {
                let (id, key) = entry.split_once('=').ok_or_else(|| "keys are written id=base64".to_owned())?;
                Ok((id.trim().to_owned(), parse_key(key).map_err(|err| format!("key {}: {err}", id.trim()))?))
            })
            .collect()
    }

    pub fn active(&self) -> &str {
        &self.active
    }

    pub fn ids(&self) -> impl Iterator<Item = &str> {
        self.keys.iter().map(|(id, _)| id.as_str())
    }

    fn cipher(&self, id: &str) -> Option<&Aes256Gcm> {
        self.keys.iter().find(|(key, _)| key == id).map(|(_, cipher)| cipher)
    }
}

/// Parses the base64 form of a 32-byte key.
pub fn parse_key(s: &str) -> std::result::Result<[u8; 32], String> {
    let bytes = B64.decode(s.trim()).map_err(|_| "the encryption key must be base64".to_owned())?;
    <[u8; 32]>::try_from(bytes.as_slice())
        .map_err(|_| format!("the encryption key must be 32 bytes, not {}", bytes.len()))
}

/// The keyring stored secrets are sealed with. Clones share it, and
/// [`EncryptionKey::replace`] changes it for all of them (a reloaded key file).
#[derive(Clone)]
pub struct EncryptionKey(Arc<RwLock<Arc<Keyring>>>);

impl std::str::FromStr for EncryptionKey {
    type Err = String;

    /// One base64 key, as in `CARRACK_ENCRYPTION_KEY`, with id `default`.
    fn from_str(s: &str) -> std::result::Result<Self, String> {
        let key = parse_key(s)?;
        let keyring =
            Keyring::new(DEFAULT_KEY_ID, vec![(DEFAULT_KEY_ID.to_owned(), key)]).map_err(|e| e.to_string())?;
        Ok(Self::new(keyring))
    }
}

impl EncryptionKey {
    pub fn new(keyring: Keyring) -> Self {
        Self(Arc::new(RwLock::new(Arc::new(keyring))))
    }

    pub fn keyring(&self) -> Arc<Keyring> {
        self.0.read().expect("keyring lock poisoned").clone()
    }

    pub fn replace(&self, keyring: Keyring) {
        *self.0.write().expect("keyring lock poisoned") = Arc::new(keyring);
    }

    /// Seals `plaintext` with the active key.
    pub fn encrypt(&self, context: &str, plaintext: &[u8]) -> Result<Vec<u8>> {
        let keyring = self.keyring();
        let cipher = keyring.cipher(&keyring.active).expect("the active key is in the keyring");
        let nonce: [u8; NONCE_LEN] = rand::random();
        let ciphertext = cipher
            .encrypt(Nonce::from_slice(&nonce), Payload { msg: plaintext, aad: context.as_bytes() })
            .map_err(|_| Error::internal("encryption failed"))?;
        let id = keyring.active.as_bytes();
        Ok([&[VERSION, id.len() as u8][..], id, &nonce, &ciphertext].concat())
    }

    pub fn decrypt(&self, context: &str, stored: &[u8]) -> Result<Vec<u8>> {
        let keyring = self.keyring();
        let undecryptable = || Error::internal("a stored secret cannot be decrypted with the encryption keyring");
        let open = |cipher: &Aes256Gcm, sealed: &[u8]| {
            let (nonce, ciphertext) = sealed.split_at(NONCE_LEN);
            cipher.decrypt(Nonce::from_slice(nonce), Payload { msg: ciphertext, aad: context.as_bytes() }).ok()
        };
        match sealed_parts(stored) {
            Some((None, sealed)) => {
                keyring.keys.iter().find_map(|(_, cipher)| open(cipher, sealed)).ok_or_else(undecryptable)
            }
            Some((Some(id), sealed)) => {
                let cipher = keyring.cipher(id).ok_or_else(|| {
                    Error::internal(format!(
                        "a stored secret was sealed with key {id}, which the keyring does not have"
                    ))
                })?;
                open(cipher, sealed).ok_or_else(undecryptable)
            }
            None => Err(undecryptable()),
        }
    }

    /// HMAC-SHA256 digests of `data` for `context`, hex, under a key derived
    /// from each key in the keyring, the active key's first: store the first,
    /// look up by any, so stored digests keep matching after a rotation as
    /// long as the old key stays in the keyring.
    pub fn digests(&self, context: &str, data: &[u8]) -> Vec<String> {
        self.keyring()
            .macs
            .iter()
            .map(|key| {
                let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("any key length");
                mac.update(context.as_bytes());
                mac.update(&[0]);
                mac.update(data);
                hex::encode(mac.finalize().into_bytes())
            })
            .collect()
    }

    /// Whether `stored` was sealed with the active key (and needs no
    /// re-encryption when rotating).
    pub fn is_active(&self, stored: &[u8]) -> bool {
        matches!(sealed_parts(stored), Some((Some(id), _)) if id == self.keyring().active)
    }
}

/// The key id (`None` for version 1) and the nonce and ciphertext.
fn sealed_parts(stored: &[u8]) -> Option<(Option<&str>, &[u8])> {
    let (id, sealed) = match stored {
        [LEGACY_VERSION, rest @ ..] => (None, rest),
        [VERSION, len, rest @ ..] if rest.len() >= *len as usize => {
            let (id, sealed) = rest.split_at(*len as usize);
            (Some(std::str::from_utf8(id).ok()?), sealed)
        }
        _ => return None,
    };
    (sealed.len() >= NONCE_LEN).then_some((id, sealed))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_and_binds_context() {
        let key: EncryptionKey = B64.encode([7u8; 32]).parse().unwrap();
        let sealed = key.encrypt("org-a", b"client secret").unwrap();
        assert_eq!(key.decrypt("org-a", &sealed).unwrap(), b"client secret");
        assert!(key.decrypt("org-b", &sealed).is_err());
        let other: EncryptionKey = B64.encode([8u8; 32]).parse().unwrap();
        assert!(other.decrypt("org-a", &sealed).is_err());
        assert!(B64.encode([1u8; 16]).parse::<EncryptionKey>().is_err());
    }

    #[test]
    fn digests_are_keyed_per_context_and_survive_rotation() {
        let old = EncryptionKey::new(Keyring::new("old", vec![("old".into(), [1; 32])]).unwrap());
        let stored = old.digests("recovery-code:u1", b"abcde-fghij")[0].clone();
        assert_eq!(old.digests("recovery-code:u1", b"abcde-fghij"), std::slice::from_ref(&stored));
        assert_ne!(old.digests("recovery-code:u2", b"abcde-fghij")[0], stored, "bound to the context");
        let other = EncryptionKey::new(Keyring::new("x", vec![("x".into(), [9; 32])]).unwrap());
        assert_ne!(other.digests("recovery-code:u1", b"abcde-fghij")[0], stored, "keyed");

        let rotated =
            EncryptionKey::new(Keyring::new("new", vec![("old".into(), [1; 32]), ("new".into(), [2; 32])]).unwrap());
        let digests = rotated.digests("recovery-code:u1", b"abcde-fghij");
        assert_ne!(digests[0], stored, "the active key's digest comes first");
        assert!(digests.contains(&stored), "and the old key's still matches");
    }

    /// A value sealed the way Carrack did before keyrings.
    fn legacy_seal(key: [u8; 32], context: &str, plaintext: &[u8]) -> Vec<u8> {
        let nonce = [3u8; NONCE_LEN];
        let ciphertext = Aes256Gcm::new(&key.into())
            .encrypt(Nonce::from_slice(&nonce), Payload { msg: plaintext, aad: context.as_bytes() })
            .unwrap();
        [&[LEGACY_VERSION][..], &nonce, &ciphertext].concat()
    }

    #[test]
    fn keyrings_decrypt_old_values_and_seal_with_the_active_key() {
        let legacy = legacy_seal([1; 32], "org-a", b"old secret");
        let single: EncryptionKey = B64.encode([1u8; 32]).parse().unwrap();
        assert_eq!(single.decrypt("org-a", &legacy).unwrap(), b"old secret");
        assert!(!single.is_active(&legacy));

        let ring = Keyring::new("new", vec![("old".into(), [1; 32]), ("new".into(), [2; 32])]).unwrap();
        let key = EncryptionKey::new(ring);
        assert_eq!(key.decrypt("org-a", &legacy).unwrap(), b"old secret");
        let sealed = key.encrypt("org-a", b"fresh").unwrap();
        assert!(key.is_active(&sealed));
        assert_eq!(&sealed[..5], b"\x02\x03new");

        // A value names its key: once the key is gone it says which.
        let from_old = EncryptionKey::new(Keyring::new("old", vec![("old".into(), [1; 32])]).unwrap())
            .encrypt("org-a", b"older")
            .unwrap();
        assert_eq!(key.decrypt("org-a", &from_old).unwrap(), b"older");
        key.replace(Keyring::new("new", vec![("new".into(), [2; 32])]).unwrap());
        let err = key.decrypt("org-a", &from_old).unwrap_err().to_string();
        assert!(err.contains("key old"), "{err}");
        assert_eq!(key.decrypt("org-a", &sealed).unwrap(), b"fresh");
        assert!(key.decrypt("org-a", &legacy).is_err());
    }

    #[test]
    fn keyrings_check_their_keys() {
        assert!(Keyring::new("missing", vec![("a".into(), [0; 32])]).is_err());
        assert!(Keyring::new("a", vec![("a".into(), [0; 32]), ("a".into(), [1; 32])]).is_err());
        assert!(Keyring::new("a b", vec![("a b".into(), [0; 32])]).is_err());
        let list = format!("2025={}, 2024={}", B64.encode([1u8; 32]), B64.encode([2u8; 32]));
        let keys = Keyring::parse_list(&list).unwrap();
        assert_eq!(keys.iter().map(|(id, _)| id.as_str()).collect::<Vec<_>>(), ["2025", "2024"]);
        assert!(Keyring::parse_list("nokey").is_err());
        assert!(Keyring::parse_list(&format!("a={}", B64.encode([1u8; 8]))).is_err());
    }
}
