//! Public keys, PEM, and signature checks for the algorithms Sigstore uses:
//! ECDSA P-256 and P-384, RSA (PKCS #1 v1.5 and PSS), and Ed25519.

use base64::{Engine, engine::general_purpose::STANDARD as B64};
use der::{Decode, Encode, asn1::ObjectIdentifier};
use p256::pkcs8::DecodePublicKey;
use sha2::{Digest as _, Sha256, Sha384, Sha512};
use spki::SubjectPublicKeyInfoRef;

pub(crate) type Check<T> = Result<T, String>;

const EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const P256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
const P384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
const RSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
const ED25519: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.112");

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Hash {
    Sha256,
    Sha384,
    Sha512,
}

impl Hash {
    pub fn digest(self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha256 => Sha256::digest(data).to_vec(),
            Self::Sha384 => Sha384::digest(data).to_vec(),
            Self::Sha512 => Sha512::digest(data).to_vec(),
        }
    }

    /// The hash a digest algorithm identifier (as in CMS or a message
    /// imprint) names.
    pub fn from_digest_oid(oid: &ObjectIdentifier) -> Check<Self> {
        match oid.to_string().as_str() {
            "2.16.840.1.101.3.4.2.1" => Ok(Self::Sha256),
            "2.16.840.1.101.3.4.2.2" => Ok(Self::Sha384),
            "2.16.840.1.101.3.4.2.3" => Ok(Self::Sha512),
            other => Err(format!("unsupported digest algorithm {other}")),
        }
    }

    /// The hash an X.509 or CMS signature algorithm identifier names, if it
    /// names one (Ed25519 and bare `rsaEncryption` do not).
    pub fn from_signature_oid(oid: &ObjectIdentifier) -> Check<Option<Self>> {
        match oid.to_string().as_str() {
            "1.2.840.10045.4.3.2" | "1.2.840.113549.1.1.11" => Ok(Some(Self::Sha256)),
            "1.2.840.10045.4.3.3" | "1.2.840.113549.1.1.12" => Ok(Some(Self::Sha384)),
            "1.2.840.10045.4.3.4" | "1.2.840.113549.1.1.13" => Ok(Some(Self::Sha512)),
            "1.3.101.112" | "1.2.840.113549.1.1.1" => Ok(None),
            other => Err(format!("unsupported signature algorithm {other}")),
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) enum PublicKey {
    P256(p256::ecdsa::VerifyingKey),
    P384(p384::ecdsa::VerifyingKey),
    Rsa(rsa::PublicKey),
    Ed25519(ed25519_dalek::VerifyingKey),
}

impl PublicKey {
    /// A DER `SubjectPublicKeyInfo`.
    pub fn from_spki(der: &[u8]) -> Check<Self> {
        let info = SubjectPublicKeyInfoRef::from_der(der).map_err(|e| format!("invalid public key: {e}"))?;
        let invalid = |e: &dyn std::fmt::Display| format!("invalid public key: {e}");
        let algorithm = info.algorithm.oid;
        if algorithm == EC_PUBLIC_KEY {
            let curve = info.algorithm.parameters_oid().map_err(|e| invalid(&e))?;
            return match curve {
                P256 => p256::ecdsa::VerifyingKey::from_public_key_der(der).map(Self::P256).map_err(|e| invalid(&e)),
                P384 => p384::ecdsa::VerifyingKey::from_public_key_der(der).map(Self::P384).map_err(|e| invalid(&e)),
                other => Err(format!("unsupported elliptic curve {other}")),
            };
        }
        match algorithm {
            RSA => rsa::PublicKey::from_public_key_der(der).map(Self::Rsa).map_err(|e| invalid(&e)),
            ED25519 => {
                ed25519_dalek::VerifyingKey::from_public_key_der(der).map(Self::Ed25519).map_err(|e| invalid(&e))
            }
            other => Err(format!("unsupported public key algorithm {other}")),
        }
    }

    /// A PEM `PUBLIC KEY`, as in `cosign.pub`.
    pub fn from_pem(pem: &str) -> Check<Self> {
        match pem_blocks(pem)?.as_slice() {
            [(label, der)] if label == "PUBLIC KEY" => Self::from_spki(der),
            [(label, _)] => Err(format!("expected a PUBLIC KEY, found {label}")),
            _ => Err("expected exactly one PEM PUBLIC KEY block".to_owned()),
        }
    }

    /// The key of a DER certificate.
    pub fn from_certificate(certificate: &x509_cert::Certificate) -> Check<Self> {
        let spki = certificate.tbs_certificate().subject_public_key_info();
        Self::from_spki(&spki.to_der().map_err(|e| e.to_string())?)
    }

    /// The hash cosign and Sigstore clients sign with for this kind of key.
    pub fn default_hash(&self) -> Hash {
        match self {
            Self::P384(_) => Hash::Sha384,
            _ => Hash::Sha256,
        }
    }

    /// Verifies `signature` over `message`, hashed with `hash` (Ed25519
    /// signs the message itself). ECDSA signatures are DER, as Sigstore
    /// writes them.
    pub fn verify(&self, message: &[u8], signature: &[u8], hash: Hash) -> Check<()> {
        match self {
            Self::Ed25519(key) => {
                let signature =
                    ed25519_dalek::Signature::from_slice(signature).map_err(|_| "malformed Ed25519 signature")?;
                key.verify_strict(message, &signature).map_err(|_| "the signature does not verify".to_owned())
            }
            _ => self.verify_prehashed(&hash.digest(message), signature, hash),
        }
    }

    /// Verifies `signature` over a digest already computed with `hash`.
    pub fn verify_prehashed(&self, digest: &[u8], signature: &[u8], hash: Hash) -> Check<()> {
        use p256::ecdsa::signature::hazmat::PrehashVerifier;
        let verified = match self {
            Self::P256(key) => {
                let signature = p256::ecdsa::Signature::from_der(signature).map_err(|_| "malformed ECDSA signature")?;
                key.verify_prehash(digest, &signature).is_ok()
            }
            Self::P384(key) => {
                let signature = p384::ecdsa::Signature::from_der(signature).map_err(|_| "malformed ECDSA signature")?;
                key.verify_prehash(digest, &signature).is_ok()
            }
            Self::Rsa(key) => {
                let pkcs1 = match hash {
                    Hash::Sha256 => rsa::pkcs1v15::Pkcs1v15Sign::new::<Sha256>(),
                    Hash::Sha384 => rsa::pkcs1v15::Pkcs1v15Sign::new::<Sha384>(),
                    Hash::Sha512 => rsa::pkcs1v15::Pkcs1v15Sign::new::<Sha512>(),
                };
                key.verify(pkcs1, digest, signature).is_ok()
                    || match hash {
                        Hash::Sha256 => key.verify(rsa::pss::Pss::<Sha256>::new(), digest, signature).is_ok(),
                        Hash::Sha384 => key.verify(rsa::pss::Pss::<Sha384>::new(), digest, signature).is_ok(),
                        Hash::Sha512 => key.verify(rsa::pss::Pss::<Sha512>::new(), digest, signature).is_ok(),
                    }
            }
            Self::Ed25519(_) => return Err("Ed25519 keys cannot verify a prehashed signature".to_owned()),
        };
        if verified { Ok(()) } else { Err("the signature does not verify".to_owned()) }
    }
}

/// The `(label, DER)` blocks of a PEM document, in order.
pub(crate) fn pem_blocks(text: &str) -> Check<Vec<(String, Vec<u8>)>> {
    let mut blocks = Vec::new();
    let mut lines = text.lines().map(str::trim);
    while let Some(line) = lines.next() {
        let Some(label) = line.strip_prefix("-----BEGIN ").and_then(|l| l.strip_suffix("-----")) else {
            continue;
        };
        let end = format!("-----END {label}-----");
        let mut body = String::new();
        loop {
            match lines.next() {
                Some(line) if line == end => break,
                Some(line) => body.push_str(line),
                None => return Err(format!("PEM block {label} has no end")),
            }
        }
        let der = B64.decode(&body).map_err(|e| format!("PEM block {label} is not base64: {e}"))?;
        blocks.push((label.to_owned(), der));
    }
    if blocks.is_empty() {
        return Err("no PEM block found".to_owned());
    }
    Ok(blocks)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pem_and_keys() {
        let key = PublicKey::from_pem(include_str!("testdata/cosign.pub")).unwrap();
        assert!(matches!(key, PublicKey::P256(_)));
        assert_eq!(key.default_hash(), Hash::Sha256);
        assert!(PublicKey::from_pem("-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----").is_err());
        assert!(PublicKey::from_pem("not pem").is_err());
        assert!(pem_blocks("-----BEGIN X-----\nAA==").is_err());
    }
}
