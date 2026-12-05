//! Transparency log entries: Rekor's signed entry timestamps (SETs), RFC 6962
//! inclusion proofs with their signed checkpoints, and the entry bodies that
//! tie an entry to one signature. Everything is checked offline against the
//! trusted root; Carrack never calls a log.

use base64::{Engine, engine::general_purpose::STANDARD as B64};
use chrono::{DateTime, Utc};
use serde_json::Value;
use sha2::{Digest as _, Sha256};

use super::{
    crypto::{Check, Hash, PublicKey, pem_blocks},
    trust::{Log, TrustedRoot},
};

/// One log entry as a signature carries it.
#[derive(Debug, Default)]
pub(crate) struct Entry {
    pub log_id: Vec<u8>,
    pub log_index: i64,
    /// When the log says it integrated the entry; trusted only with a SET.
    pub integrated_time: Option<i64>,
    /// The canonicalized entry body.
    pub body: Vec<u8>,
    pub set: Option<Vec<u8>>,
    pub proof: Option<Proof>,
}

#[derive(Debug)]
pub(crate) struct Proof {
    pub log_index: u64,
    pub tree_size: u64,
    pub root_hash: Vec<u8>,
    pub hashes: Vec<Vec<u8>>,
    pub checkpoint: String,
}

/// What a verified entry proves.
#[derive(Debug)]
pub(crate) struct Logged {
    pub log: String,
    /// The integration time, when a SET vouches for it.
    pub time: Option<DateTime<Utc>>,
}

impl Entry {
    /// Checks the entry's SET or inclusion proof (at least one must verify;
    /// both are checked when present) against the log the root names.
    pub fn verify(&self, root: &TrustedRoot) -> Check<Logged> {
        let log = root.log(&self.log_id).ok_or_else(|| {
            format!("the entry is in log {}, which the trusted root does not name", hex::encode(&self.log_id))
        })?;
        let mut time = None;
        if let Some(set) = &self.set {
            let integrated = self.integrated_time.ok_or("the entry has a SET but no integration time")?;
            let payload = format!(
                r#"{{"body":"{}","integratedTime":{integrated},"logID":"{}","logIndex":{}}}"#,
                B64.encode(&self.body),
                hex::encode(&self.log_id),
                self.log_index
            );
            log.key
                .verify(payload.as_bytes(), set, Hash::Sha256)
                .map_err(|_| "the signed entry timestamp does not verify".to_owned())?;
            let at = DateTime::from_timestamp(integrated, 0).ok_or("the integration time is out of range")?;
            if !log.valid_at(at) {
                return Err(format!("log {} was not trusted at {at}", log.url));
            }
            time = Some(at);
        }
        if let Some(proof) = &self.proof {
            proof.verify(&self.body, log)?;
        } else if self.set.is_none() {
            return Err("the entry has neither a signed entry timestamp nor an inclusion proof".to_owned());
        }
        Ok(Logged { log: log.url.clone(), time })
    }
}

fn node(left: &[u8], right: &[u8]) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update([1]);
    hasher.update(left);
    hasher.update(right);
    hasher.finalize().to_vec()
}

impl Proof {
    /// RFC 9162 section 2.1.3.2, then the checkpoint's signature and that it
    /// commits to the same tree.
    fn verify(&self, body: &[u8], log: &Log) -> Check<()> {
        if self.log_index >= self.tree_size {
            return Err("the inclusion proof's index is outside its tree".to_owned());
        }
        let mut leaf = Sha256::new();
        leaf.update([0]);
        leaf.update(body);
        let (mut index, mut last) = (self.log_index, self.tree_size - 1);
        let mut hash = leaf.finalize().to_vec();
        for sibling in &self.hashes {
            if last == 0 {
                return Err("the inclusion proof is too long".to_owned());
            }
            if index & 1 == 1 || index == last {
                hash = node(sibling, &hash);
                while index & 1 == 0 && index != 0 {
                    index >>= 1;
                    last >>= 1;
                }
            } else {
                hash = node(&hash, sibling);
            }
            index >>= 1;
            last >>= 1;
        }
        if last != 0 || hash != self.root_hash {
            return Err("the inclusion proof does not lead to its root hash".to_owned());
        }
        let (size, root) = checkpoint(&self.checkpoint, &log.key)?;
        if size != self.tree_size || root != self.root_hash {
            return Err("the checkpoint is for a different tree than the inclusion proof".to_owned());
        }
        Ok(())
    }
}

/// Verifies a signed note checkpoint (`origin\nsize\nroot\n[extra]\n\n— name sig`)
/// with the log's key and returns its tree size and root hash.
fn checkpoint(note: &str, key: &PublicKey) -> Check<(u64, Vec<u8>)> {
    let split = note.find("\n\n").ok_or("the checkpoint has no signatures")?;
    let (text, signatures) = (&note[..split + 1], &note[split + 2..]);
    let mut lines = text.lines();
    let (_origin, size, root) = (lines.next(), lines.next(), lines.next());
    let size: u64 = size.and_then(|s| s.parse().ok()).ok_or("the checkpoint has no tree size")?;
    let root = root.and_then(|r| B64.decode(r).ok()).ok_or("the checkpoint has no root hash")?;
    let signed = signatures.lines().filter_map(|line| line.strip_prefix("\u{2014} ")).any(|line| {
        let signature = line.rsplit_once(' ').and_then(|(_, sig)| B64.decode(sig).ok()).unwrap_or_default();
        // A note signature is a 4-byte key hint, then the signature.
        signature.len() > 4 && key.verify(text.as_bytes(), &signature[4..], Hash::Sha256).is_ok()
    });
    if !signed {
        return Err("the checkpoint is not signed by the log".to_owned());
    }
    Ok((size, root))
}

/// What an entry body must say about the signature it logs.
pub(crate) struct Logs<'a> {
    pub signature: &'a [u8],
    /// The signing certificate (or key) as DER.
    pub verifier: &'a [u8],
    /// SHA-256 of the signed artifact (hashedrekord) or of the DSSE payload.
    pub hash: &'a [u8],
}

/// A signature an entry body records.
struct Recorded {
    signature: Option<Vec<u8>>,
    verifier: Option<Vec<u8>>,
    hash: Option<Vec<u8>>,
}

/// Checks that a `hashedrekord` or `dsse` body (v0.0.1, or Rekor v2's
/// v0.0.2) records this signature, by this verifier, over this hash.
pub(crate) fn body_logs(body: &[u8], expected: &Logs<'_>) -> Check<()> {
    let body: Value = serde_json::from_slice(body).map_err(|e| format!("the entry body is not JSON: {e}"))?;
    let text = |v: &Value, path: &str| v.pointer(path).and_then(Value::as_str).map(str::to_owned);
    let b64 = |v: &Value, path: &str| text(v, path).and_then(|s| B64.decode(s).ok());
    let pem = |v: &Value, path: &str| {
        b64(v, path)
            .and_then(|pem| String::from_utf8(pem).ok())
            .and_then(|pem| pem_blocks(&pem).ok())
            .and_then(|blocks| blocks.into_iter().next())
            .map(|(_, der)| der)
    };
    let kind = (text(&body, "/kind").unwrap_or_default(), text(&body, "/apiVersion").unwrap_or_default());
    let mut recorded: Vec<Recorded> = Vec::new();
    match (kind.0.as_str(), kind.1.as_str()) {
        ("hashedrekord", "0.0.1") => recorded.push(Recorded {
            signature: b64(&body, "/spec/signature/content"),
            verifier: pem(&body, "/spec/signature/publicKey/content"),
            hash: text(&body, "/spec/data/hash/value").and_then(|h| hex::decode(h).ok()),
        }),
        ("hashedrekord", "0.0.2") => {
            let spec = body.pointer("/spec/hashedRekordV002").cloned().unwrap_or_default();
            recorded.push(Recorded {
                signature: b64(&spec, "/signature/content"),
                verifier: b64(&spec, "/signature/verifier/x509Certificate/rawBytes")
                    .or_else(|| b64(&spec, "/signature/verifier/publicKey/rawBytes")),
                hash: b64(&spec, "/data/digest"),
            });
        }
        ("dsse", "0.0.1") => {
            let hash = text(&body, "/spec/payloadHash/value").and_then(|h| hex::decode(h).ok());
            for signature in body.pointer("/spec/signatures").and_then(Value::as_array).into_iter().flatten() {
                recorded.push(Recorded {
                    signature: b64(signature, "/signature"),
                    verifier: pem(signature, "/verifier"),
                    hash: hash.clone(),
                });
            }
        }
        ("dsse", "0.0.2") => {
            let spec = body.pointer("/spec/dsseV002").cloned().unwrap_or_default();
            let hash = b64(&spec, "/payloadHash/digest");
            for signature in spec.pointer("/signatures").and_then(Value::as_array).into_iter().flatten() {
                let verifier = b64(signature, "/verifier/x509Certificate/rawBytes")
                    .or_else(|| b64(signature, "/verifier/publicKey/rawBytes"));
                recorded.push(Recorded { signature: b64(signature, "/content"), verifier, hash: hash.clone() });
            }
        }
        (kind, version) => return Err(format!("unsupported log entry kind {kind} {version}")),
    }
    let matches = recorded.iter().any(|r| {
        r.signature.as_deref() == Some(expected.signature)
            && r.verifier.as_deref() == Some(expected.verifier)
            && r.hash.as_deref() == Some(expected.hash)
    });
    if matches { Ok(()) } else { Err("the log entry records a different signature".to_owned()) }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leaf(data: &[u8]) -> Vec<u8> {
        let mut hasher = Sha256::new();
        hasher.update([0]);
        hasher.update(data);
        hasher.finalize().to_vec()
    }

    /// The RFC 9162 algorithm over a seven-leaf tree, for every leaf.
    #[test]
    fn inclusion_paths() {
        let leaves: Vec<Vec<u8>> = (0..7u8).map(|i| leaf(&[i])).collect();
        // Root of a tree over leaves[lo..hi] (RFC 6962 MTH).
        fn mth(leaves: &[Vec<u8>]) -> Vec<u8> {
            if leaves.len() == 1 {
                return leaves[0].clone();
            }
            let k = leaves.len().next_power_of_two() / 2;
            node(&mth(&leaves[..k]), &mth(&leaves[k..]))
        }
        fn path(index: usize, leaves: &[Vec<u8>]) -> Vec<Vec<u8>> {
            if leaves.len() == 1 {
                return Vec::new();
            }
            let k = leaves.len().next_power_of_two() / 2;
            if index < k {
                let mut p = path(index, &leaves[..k]);
                p.push(mth(&leaves[k..]));
                p
            } else {
                let mut p = path(index - k, &leaves[k..]);
                p.push(mth(&leaves[..k]));
                p
            }
        }
        let root = mth(&leaves);
        let key = p256::ecdsa::SigningKey::from_slice(&[7; 32]).unwrap();
        let text = format!("test\n7\n{}\n", B64.encode(&root));
        let signature: p256::ecdsa::DerSignature = p256::ecdsa::signature::Signer::sign(&key, text.as_bytes());
        let mut signed = vec![0, 0, 0, 0];
        signed.extend_from_slice(signature.as_bytes());
        let note = format!("{text}\n— test {}\n", B64.encode(&signed));
        let log = Log::for_tests(PublicKey::P256(*key.verifying_key()));
        for index in 0..7 {
            let proof = Proof {
                log_index: index as u64,
                tree_size: 7,
                root_hash: root.clone(),
                hashes: path(index, &leaves),
                checkpoint: note.clone(),
            };
            proof.verify(&[index as u8], &log).unwrap();
            assert!(proof.verify(&[9], &log).is_err());
        }
        let short = Proof { log_index: 3, tree_size: 7, root_hash: root, hashes: Vec::new(), checkpoint: note };
        assert!(short.verify(&[3], &log).is_err());
    }
}
