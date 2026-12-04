//! Encryption at rest for secrets Gantry must be able to read back: IdP client
//! secrets and upstream registry passwords. AES-256-GCM with a random nonce per
//! value; the owning row's id (an org for SSO, a registry for upstreams) is
//! bound in as associated data so a ciphertext cannot be moved to another row.

use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use crate::{Error, Result};

/// The format of stored values: a version byte, the nonce, the ciphertext.
const VERSION: u8 = 1;
const NONCE_LEN: usize = 12;

#[derive(Clone)]
pub struct EncryptionKey(Aes256Gcm);

impl std::str::FromStr for EncryptionKey {
    type Err = String;

    /// Parses the base64 form of a 32-byte key, as in `GANTRY_ENCRYPTION_KEY`.
    fn from_str(s: &str) -> Result<Self, String> {
        let bytes = B64.decode(s.trim()).map_err(|_| "the encryption key must be base64".to_owned())?;
        let cipher = Aes256Gcm::new_from_slice(&bytes)
            .map_err(|_| format!("the encryption key must be 32 bytes, not {}", bytes.len()))?;
        Ok(Self(cipher))
    }
}

impl EncryptionKey {
    pub fn encrypt(&self, context: &str, plaintext: &[u8]) -> Result<Vec<u8>> {
        let nonce: [u8; NONCE_LEN] = rand::random();
        let ciphertext = self
            .0
            .encrypt(Nonce::from_slice(&nonce), Payload { msg: plaintext, aad: context.as_bytes() })
            .map_err(|_| Error::internal("encryption failed"))?;
        Ok([&[VERSION][..], &nonce, &ciphertext].concat())
    }

    pub fn decrypt(&self, context: &str, stored: &[u8]) -> Result<Vec<u8>> {
        let undecryptable = || Error::internal("a stored secret cannot be decrypted with GANTRY_ENCRYPTION_KEY");
        let [VERSION, rest @ ..] = stored else { return Err(undecryptable()) };
        if rest.len() < NONCE_LEN {
            return Err(undecryptable());
        }
        let (nonce, ciphertext) = rest.split_at(NONCE_LEN);
        self.0
            .decrypt(Nonce::from_slice(nonce), Payload { msg: ciphertext, aad: context.as_bytes() })
            .map_err(|_| undecryptable())
    }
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
}
