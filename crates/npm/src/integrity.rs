//! Checking tarballs against the hashes a version's `dist` declares: its
//! `shasum` and each `integrity` entry. Hashing is incremental, so proxied
//! tarballs are checked as they stream.

use base64::{Engine, engine::general_purpose::STANDARD as B64};
use carrack_core::Error;
use serde_json::{Map, Value};
use sha1::Sha1;
use sha2::{Digest as _, Sha256, Sha384, Sha512};

use crate::{NpmError, Result};

enum Hash {
    Sha1(Sha1),
    Sha256(Sha256),
    Sha384(Sha384),
    Sha512(Sha512),
}

struct Check {
    /// The declared value, as `dist` wrote it, for error messages.
    declared: String,
    /// The expected value in the encoding `hash`'s output is compared in.
    expected: String,
    hex: bool,
    algorithm: &'static str,
    hash: Hash,
}

pub struct Integrity {
    checks: Vec<Check>,
}

impl Integrity {
    /// Fails when `dist` declares nothing verifiable.
    pub fn new(dist: &Map<String, Value>) -> Result<Self> {
        let mut checks = Vec::new();
        if let Some(shasum) = dist.get("shasum").and_then(Value::as_str) {
            checks.push(Check {
                declared: shasum.to_owned(),
                expected: shasum.to_ascii_lowercase(),
                hex: true,
                algorithm: "sha1",
                hash: Hash::Sha1(Sha1::new()),
            });
        }
        for entry in dist.get("integrity").and_then(Value::as_str).unwrap_or_default().split_whitespace() {
            let (algorithm, expected) =
                entry.split_once('-').ok_or_else(|| NpmError::invalid(format!("invalid integrity {entry:?}")))?;
            let (algorithm, hash) = match algorithm {
                "sha512" => ("sha512", Hash::Sha512(Sha512::new())),
                "sha384" => ("sha384", Hash::Sha384(Sha384::new())),
                "sha256" => ("sha256", Hash::Sha256(Sha256::new())),
                "sha1" => ("sha1", Hash::Sha1(Sha1::new())),
                _ => continue,
            };
            let expected = expected.split('?').next().unwrap_or_default().to_owned();
            checks.push(Check { declared: entry.to_owned(), expected, hex: false, algorithm, hash });
        }
        if checks.is_empty() {
            return Err(NpmError::invalid(
                "the version's dist has no shasum or integrity to verify the tarball against",
            ));
        }
        Ok(Self { checks })
    }

    pub fn update(&mut self, data: &[u8]) {
        for check in &mut self.checks {
            match &mut check.hash {
                Hash::Sha1(h) => h.update(data),
                Hash::Sha256(h) => h.update(data),
                Hash::Sha384(h) => h.update(data),
                Hash::Sha512(h) => h.update(data),
            }
        }
    }

    /// Every declared hash must match.
    pub fn verify(self) -> Result<(), Error> {
        for check in self.checks {
            let digest = match check.hash {
                Hash::Sha1(h) => h.finalize().to_vec(),
                Hash::Sha256(h) => h.finalize().to_vec(),
                Hash::Sha384(h) => h.finalize().to_vec(),
                Hash::Sha512(h) => h.finalize().to_vec(),
            };
            let actual = if check.hex { hex::encode(&digest) } else { B64.encode(&digest) };
            if actual != check.expected {
                let actual = if check.hex { actual } else { format!("{}-{actual}", check.algorithm) };
                return Err(Error::DigestMismatch { expected: check.declared, actual });
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn verify(dist: Value, tarball: &[u8]) -> Result<()> {
        let mut integrity = Integrity::new(dist.as_object().unwrap())?;
        for chunk in tarball.chunks(3) {
            integrity.update(chunk);
        }
        Ok(integrity.verify()?)
    }

    #[test]
    fn verifies_declared_hashes() {
        let tarball = b"tarball bytes";
        let sha512 = format!("sha512-{}", B64.encode(Sha512::digest(tarball)));
        let shasum = hex::encode(Sha1::digest(tarball));
        assert!(verify(json!({ "integrity": sha512, "shasum": shasum.to_uppercase() }), tarball).is_ok());
        assert!(verify(json!({ "integrity": format!("sha1-abc {sha512}") }), tarball).is_err());
        assert!(verify(json!({ "integrity": "md5-xyz" }), tarball).is_err(), "nothing verifiable");
        assert!(verify(json!({ "shasum": "00" }), tarball).is_err());
        assert!(verify(json!({ "integrity": sha512 }), b"other bytes").is_err());
        assert!(verify(json!({ "integrity": "nodash" }), tarball).is_err());
    }
}
