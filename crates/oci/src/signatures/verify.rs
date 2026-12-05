//! Checking one cosign signature of a manifest against a policy's trust:
//! the legacy simple-signing layer (`sha256-<digest>.sig` tags, or the same
//! manifest pushed as a referrer) and Sigstore bundles (cosign v3).

use std::sync::Arc;

use base64::{Engine, engine::general_purpose::STANDARD as B64};
use carrack_core::{Digest, signing::SignaturePolicy};
use chrono::{DateTime, Utc};
use der::{Decode, Encode};
use regex::Regex;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use x509_cert::Certificate;

use super::{
    crypto::{Check, PublicKey, pem_blocks},
    rekor::{Entry, Logs, Proof, body_logs},
    trust::{CODE_SIGNING, TrustedRoot, identity, verify_chain},
    tsa,
};

/// The payload types a simple-signing layer may name.
const SIMPLE_SIGNING_TYPES: &[&str] = &["cosign container image signature", "https://sigstore.dev/cosign/sign/v1"];
/// The in-toto predicate cosign v3 signs images with.
const SIGN_PREDICATE: &str = "https://sigstore.dev/cosign/sign/v1";

/// A policy's trust, parsed once per check.
pub(crate) struct Trust {
    keys: Vec<(String, PublicKey)>,
    identities: Vec<Identity>,
    root: Option<Arc<TrustedRoot>>,
}

struct Identity {
    issuer: String,
    subject: Subject,
}

enum Subject {
    Exact(String),
    Pattern(Regex),
}

impl Identity {
    fn matches(&self, issuer: Option<&str>, subjects: &[String]) -> bool {
        issuer == Some(self.issuer.as_str())
            && subjects.iter().any(|subject| match &self.subject {
                Subject::Exact(exact) => subject == exact,
                Subject::Pattern(pattern) => pattern.is_match(subject),
            })
    }

    fn describe(&self) -> Value {
        match &self.subject {
            Subject::Exact(subject) => json!({ "issuer": self.issuer, "subject": subject }),
            Subject::Pattern(pattern) => json!({ "issuer": self.issuer, "subject_regex": pattern.as_str() }),
        }
    }
}

impl Trust {
    /// Parses the policy's keys, identities, and trusted root (its own, or
    /// `default_root` for keyless identities).
    pub fn new(policy: &SignaturePolicy, default_root: Option<&Arc<TrustedRoot>>) -> Check<Self> {
        let keys = policy
            .keys
            .iter()
            .map(|key| {
                Ok((key.name.clone(), PublicKey::from_pem(&key.pem).map_err(|e| format!("key {}: {e}", key.name))?))
            })
            .collect::<Check<Vec<_>>>()?;
        let identities = policy
            .identities
            .iter()
            .map(|identity| {
                let subject = match (&identity.subject, &identity.subject_regex) {
                    (Some(exact), _) => Subject::Exact(exact.clone()),
                    (None, Some(pattern)) => Subject::Pattern(
                        Regex::new(&format!("^(?:{pattern})$"))
                            .map_err(|e| format!("subject_regex {pattern:?}: {e}"))?,
                    ),
                    (None, None) => return Err("an identity needs a subject or subject_regex".to_owned()),
                };
                Ok(Identity { issuer: identity.issuer.clone(), subject })
            })
            .collect::<Check<Vec<_>>>()?;
        let root = match &policy.trusted_root {
            Some(root) => Some(Arc::new(TrustedRoot::parse(root.to_string().as_bytes())?)),
            None => default_root.cloned(),
        };
        if !identities.is_empty() && root.is_none() {
            return Err("keyless identities need a trusted root; this server has none configured".to_owned());
        }
        Ok(Self { keys, identities, root })
    }
}

/// One signature found for a manifest.
#[derive(Debug)]
pub(crate) enum Candidate {
    /// A `application/vnd.dev.cosign.simplesigning.v1+json` layer and its
    /// annotations.
    Simple { payload: Vec<u8>, annotations: Value },
    /// A Sigstore bundle (`application/vnd.dev.sigstore.bundle.*`).
    Bundle(Value),
}

/// Who signed, as the verdict records it.
pub(crate) type Signer = Value;

/// Verifies a candidate signature of manifest `digest` with `trust`.
/// `repositories` are the names the repository goes by, which a simple
/// signing payload's `docker-reference` must give when it has one.
pub(crate) fn verify(candidate: &Candidate, digest: &Digest, repositories: &[String], trust: &Trust) -> Check<Signer> {
    let signed = match candidate {
        Candidate::Simple { payload, annotations } => simple(payload, annotations, digest, repositories)?,
        Candidate::Bundle(bundle) => bundle_content(bundle, digest)?,
    };
    let mut failures = Vec::new();
    if signed.certificate.is_none() || trust.identities.is_empty() {
        for (name, key) in &trust.keys {
            if signed.verify_with(key).is_ok() {
                return Ok(json!({ "key": name }));
            }
        }
        if !trust.keys.is_empty() {
            failures.push("not signed by a trusted key".to_owned());
        }
    }
    if let Some(certificate) = &signed.certificate {
        if trust.identities.is_empty() {
            failures.push("keyless signature, but the policy trusts no identities".to_owned());
        } else {
            match keyless(&signed, certificate, trust) {
                Ok(signer) => return Ok(signer),
                Err(err) => failures.push(err),
            }
        }
    } else if trust.keys.is_empty() {
        failures.push("signed with a key, but the policy trusts only keyless identities".to_owned());
    }
    Err(failures.join("; "))
}

/// A signature reduced to what verifying it needs.
struct Signed {
    /// The bytes the signature is over (or, prehashed, their SHA-256).
    message: Vec<u8>,
    prehashed: bool,
    signature: Vec<u8>,
    certificate: Option<Certificate>,
    /// Log entries, and the SHA-256 their bodies must record.
    entries: Vec<Entry>,
    logged_hash: Vec<u8>,
    timestamps: Vec<Vec<u8>>,
}

impl Signed {
    fn verify_with(&self, key: &PublicKey) -> Check<()> {
        if self.prehashed {
            key.verify_prehashed(&self.message, &self.signature, super::crypto::Hash::Sha256)
        } else {
            key.verify(&self.message, &self.signature, key.default_hash())
        }
    }
}

fn simple(payload: &[u8], annotations: &Value, digest: &Digest, repositories: &[String]) -> Check<Signed> {
    let annotation = |name: &str| annotations.get(name).and_then(Value::as_str);
    let document: Value =
        serde_json::from_slice(payload).map_err(|e| format!("the signed payload is not JSON: {e}"))?;
    let signed_digest = document.pointer("/critical/image/docker-manifest-digest").and_then(Value::as_str);
    if signed_digest != Some(digest.as_str()) {
        return Err(format!("the signature is for {}, not this manifest", signed_digest.unwrap_or("nothing")));
    }
    if let Some(reference) = document.pointer("/critical/identity/docker-reference").and_then(Value::as_str)
        && !reference.is_empty()
        && !repositories.contains(&reference_repository(reference))
    {
        return Err(format!("the signature is for {reference}, not this repository"));
    }
    let kind = document.pointer("/critical/type").and_then(Value::as_str).unwrap_or_default();
    if !SIMPLE_SIGNING_TYPES.contains(&kind) {
        return Err(format!("unexpected signature payload type {kind:?}"));
    }
    let signature = annotation("dev.cosignproject.cosign/signature")
        .and_then(|s| B64.decode(s).ok())
        .ok_or("the signature layer has no signature annotation")?;
    let certificate = match annotation("dev.sigstore.cosign/certificate") {
        Some(pem) => Some(certificate_from_pem(pem)?),
        None => None,
    };
    let mut entries = Vec::new();
    if let Some(bundle) = annotation("dev.sigstore.cosign/bundle") {
        let bundle: Value = serde_json::from_str(bundle).map_err(|e| format!("the Rekor bundle is not JSON: {e}"))?;
        let field = |path: &str| bundle.pointer(path);
        entries.push(Entry {
            log_id: field("/Payload/logID")
                .and_then(Value::as_str)
                .and_then(|id| hex::decode(id).ok())
                .unwrap_or_default(),
            log_index: field("/Payload/logIndex").and_then(Value::as_i64).unwrap_or_default(),
            integrated_time: field("/Payload/integratedTime").and_then(Value::as_i64),
            body: field("/Payload/body").and_then(Value::as_str).and_then(|b| B64.decode(b).ok()).unwrap_or_default(),
            set: field("/SignedEntryTimestamp").and_then(Value::as_str).and_then(|s| B64.decode(s).ok()),
            proof: None,
        });
    }
    let mut timestamps = Vec::new();
    if let Some(timestamp) = annotation("dev.sigstore.cosign/rfc3161timestamp") {
        let timestamp: Value =
            serde_json::from_str(timestamp).map_err(|e| format!("the timestamp is not JSON: {e}"))?;
        if let Some(token) = timestamp.get("SignedRFC3161Timestamp").and_then(Value::as_str) {
            timestamps.push(B64.decode(token).map_err(|e| format!("the timestamp is not base64: {e}"))?);
        }
    }
    Ok(Signed {
        logged_hash: Sha256::digest(payload).to_vec(),
        message: payload.to_vec(),
        prehashed: false,
        signature,
        certificate,
        entries,
        timestamps,
    })
}

/// The repository path of an image reference, without its registry host,
/// tag, or digest; Docker Hub's single-component names get `library/`.
fn reference_repository(reference: &str) -> String {
    let name = reference.split('@').next().unwrap_or_default();
    let name = match name.rsplit_once(':') {
        Some((before, tag)) if !tag.contains('/') => before,
        _ => name,
    };
    let (host, path) = match name.split_once('/') {
        Some((first, rest)) if first.contains('.') || first.contains(':') || first == "localhost" => {
            (Some(first), rest)
        }
        _ => (None, name),
    };
    let hub = host.is_none_or(|h| matches!(h, "docker.io" | "index.docker.io" | "registry-1.docker.io"));
    if hub && !path.contains('/') { format!("library/{path}") } else { path.to_owned() }
}

fn certificate_from_pem(pem: &str) -> Check<Certificate> {
    let blocks = pem_blocks(pem)?;
    let (_, der) = blocks.first().ok_or("no certificate")?;
    Certificate::from_der(der).map_err(|e| format!("the certificate does not parse: {e}"))
}

/// DSSE's pre-authentication encoding, what a DSSE signature covers.
fn pae(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let mut out = format!("DSSEv1 {} {payload_type} {} ", payload_type.len(), payload.len()).into_bytes();
    out.extend_from_slice(payload);
    out
}

fn bundle_content(bundle: &Value, digest: &Digest) -> Check<Signed> {
    let media_type = bundle.get("mediaType").and_then(Value::as_str).unwrap_or_default();
    if !media_type.starts_with("application/vnd.dev.sigstore.bundle") {
        return Err(format!("unsupported bundle media type {media_type:?}"));
    }
    let b64 = |value: Option<&Value>| value.and_then(Value::as_str).and_then(|s| B64.decode(s).ok());
    let material = bundle.get("verificationMaterial").ok_or("the bundle has no verification material")?;
    let certificate = b64(material.pointer("/certificate/rawBytes"))
        .or_else(|| b64(material.pointer("/x509CertificateChain/certificates/0/rawBytes")))
        .map(|der| Certificate::from_der(&der).map_err(|e| format!("the certificate does not parse: {e}")))
        .transpose()?;
    let (message, prehashed, signature, logged_hash) = if let Some(envelope) = bundle.get("dsseEnvelope") {
        let payload = b64(envelope.get("payload")).ok_or("the DSSE envelope has no payload")?;
        let payload_type = envelope.get("payloadType").and_then(Value::as_str).unwrap_or_default();
        if payload_type != "application/vnd.in-toto+json" {
            return Err(format!("unexpected DSSE payload type {payload_type:?}"));
        }
        let statement: Value =
            serde_json::from_slice(&payload).map_err(|e| format!("the in-toto statement is not JSON: {e}"))?;
        let predicate = statement.get("predicateType").and_then(Value::as_str).unwrap_or_default();
        if predicate != SIGN_PREDICATE {
            return Err(format!("the bundle is a {predicate} attestation, not a signature"));
        }
        let names_digest = statement.get("subject").and_then(Value::as_array).into_iter().flatten().any(|subject| {
            subject.pointer(&format!("/digest/{}", digest.algorithm().name())).and_then(Value::as_str)
                == Some(digest.hex())
        });
        if !names_digest {
            return Err("the signed statement does not name this manifest".to_owned());
        }
        let signatures = envelope.get("signatures").and_then(Value::as_array).cloned().unwrap_or_default();
        let [signature] = signatures.as_slice() else {
            return Err("the DSSE envelope needs exactly one signature".to_owned());
        };
        let signature = b64(signature.get("sig")).ok_or("the DSSE signature is not base64")?;
        (pae(payload_type, &payload), false, signature, Sha256::digest(&payload).to_vec())
    } else if let Some(message) = bundle.get("messageSignature") {
        let algorithm = message.pointer("/messageDigest/algorithm").and_then(Value::as_str).unwrap_or_default();
        let signed = b64(message.pointer("/messageDigest/digest")).ok_or("the message signature has no digest")?;
        if algorithm != "SHA2_256" || digest.algorithm().name() != "sha256" || hex::encode(&signed) != digest.hex() {
            return Err("the message signature is not over this manifest".to_owned());
        }
        let signature = b64(message.get("signature")).ok_or("the message signature is not base64")?;
        (signed.clone(), true, signature, signed)
    } else {
        return Err("the bundle has no signature".to_owned());
    };
    let mut entries = Vec::new();
    for entry in material.get("tlogEntries").and_then(Value::as_array).into_iter().flatten() {
        let number = |path: &str| {
            entry.pointer(path).and_then(|v| v.as_str().and_then(|s| s.parse::<i64>().ok()).or_else(|| v.as_i64()))
        };
        let proof = match entry.get("inclusionProof") {
            Some(proof) => Some(Proof {
                log_index: number("/inclusionProof/logIndex").unwrap_or_default() as u64,
                tree_size: number("/inclusionProof/treeSize").unwrap_or_default() as u64,
                root_hash: b64(proof.get("rootHash")).unwrap_or_default(),
                hashes: proof
                    .get("hashes")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .map(|h| b64(Some(h)).ok_or("an inclusion proof hash is not base64"))
                    .collect::<Result<_, _>>()?,
                checkpoint: proof
                    .pointer("/checkpoint/envelope")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
            }),
            None => None,
        };
        entries.push(Entry {
            log_id: b64(entry.pointer("/logId/keyId")).unwrap_or_default(),
            log_index: number("/logIndex").unwrap_or_default(),
            integrated_time: number("/integratedTime").filter(|t| *t > 0),
            body: b64(entry.get("canonicalizedBody")).unwrap_or_default(),
            set: b64(entry.pointer("/inclusionPromise/signedEntryTimestamp")),
            proof,
        });
    }
    let timestamps = material
        .pointer("/timestampVerificationData/rfc3161Timestamps")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|t| b64(t.get("signedTimestamp")))
        .collect();
    Ok(Signed { message, prehashed, signature, certificate, entries, logged_hash, timestamps })
}

/// A Fulcio certificate's signature: logged in a trusted transparency log,
/// issued by a trusted CA at a verified time, to an identity the policy
/// trusts.
fn keyless(signed: &Signed, certificate: &Certificate, trust: &Trust) -> Check<Signer> {
    let root = trust.root.as_ref().ok_or("no trusted root for keyless signatures")?;
    let key = PublicKey::from_certificate(certificate)?;
    signed.verify_with(&key).map_err(|e| format!("certificate signature: {e}"))?;
    let der = certificate.to_der().map_err(|e| e.to_string())?;
    let expected = Logs { signature: &signed.signature, verifier: &der, hash: &signed.logged_hash };
    let mut times: Vec<DateTime<Utc>> = Vec::new();
    let mut logs = Vec::new();
    let mut failures = Vec::new();
    for entry in &signed.entries {
        match body_logs(&entry.body, &expected).and_then(|()| entry.verify(root)) {
            Ok(logged) => {
                times.extend(logged.time);
                logs.push(logged.log);
            }
            Err(err) => failures.push(format!("log entry: {err}")),
        }
    }
    if logs.is_empty() {
        failures.push("the signature is not in a trusted transparency log".to_owned());
        return Err(failures.join("; "));
    }
    for timestamp in &signed.timestamps {
        match tsa::verify(timestamp, &signed.signature, root) {
            Ok(at) => times.push(at),
            Err(err) => failures.push(format!("timestamp: {err}")),
        }
    }
    if times.is_empty() {
        failures.push("no signed entry timestamp or timestamp authority vouches for when it was signed".to_owned());
        return Err(failures.join("; "));
    }
    let mut issued_by = None;
    for at in &times {
        match verify_chain(&root.authorities, certificate, *at, CODE_SIGNING) {
            Ok(uri) => issued_by = Some(uri),
            Err(err) => failures.push(err),
        }
    }
    let issued_by = issued_by.ok_or_else(|| failures.join("; "))?;
    let identity = identity(certificate)?;
    let trusted = trust.identities.iter().find(|i| i.matches(identity.issuer.as_deref(), &identity.subjects));
    let Some(trusted) = trusted else {
        return Err(format!(
            "signed by {} (issuer {}), which the policy does not trust",
            identity.subjects.join(", "),
            identity.issuer.as_deref().unwrap_or("unknown")
        ));
    };
    Ok(json!({
        "identity": trusted.describe(),
        "subject": identity.subjects.first(),
        "issuer": identity.issuer,
        "certificate_authority": issued_by,
        "logs": logs,
        "signed_at": times.iter().min(),
    }))
}

#[cfg(test)]
mod tests {
    use carrack_core::signing::{SignatureMode, TrustedIdentity, TrustedKey};

    use super::*;

    const KEY_SIGNED: &str = "sha256:8a68501f15af3d321a29d981d3630c0ce594d4785711d79c7bc35d102f9bd31a";
    const CHAINGUARD_STATIC: &str = "sha256:218b3cb8fca3cd3a092905bf31228eaa4f1f9e5c3034ebfb3939e2661b2fec44";
    const COSIGN_IMAGE: &str = "sha256:7d08ec40d6f6fd9ced81a498c367ee6d4dd90d73218f58a791f78661bdbef769";

    fn policy(keys: &[(&str, &str)], identities: Vec<TrustedIdentity>) -> SignaturePolicy {
        SignaturePolicy {
            mode: SignatureMode::Enforce,
            repositories: None,
            keys: keys.iter().map(|(name, pem)| TrustedKey { name: name.to_string(), pem: pem.to_string() }).collect(),
            identities,
            trusted_root: None,
            revision: "r".into(),
            updated_at: None,
        }
    }

    fn trust(policy: &SignaturePolicy) -> Trust {
        Trust::new(policy, Some(&TrustedRoot::public_good())).unwrap()
    }

    fn keys() -> Trust {
        trust(&policy(
            &[("old", include_str!("testdata/other.pub")), ("ci", include_str!("testdata/cosign.pub"))],
            vec![],
        ))
    }

    fn simple(layer: &str, payload: &[u8]) -> Candidate {
        let layer: Value = serde_json::from_str(layer).unwrap();
        Candidate::Simple { payload: payload.to_vec(), annotations: layer["annotations"].clone() }
    }

    fn identity(issuer: &str, subject: Option<&str>, regex: Option<&str>) -> TrustedIdentity {
        TrustedIdentity {
            issuer: issuer.into(),
            subject: subject.map(Into::into),
            subject_regex: regex.map(Into::into),
        }
    }

    /// The repositories the recorded signatures were made for.
    fn names() -> Vec<String> {
        vec!["acme/apps/hello".into(), "chainguard/static".into()]
    }

    fn digest(d: &str) -> Digest {
        d.parse().unwrap()
    }

    fn cosign_bundle() -> Value {
        serde_json::from_str(include_str!("testdata/cosign-v3.1.6.bundle.json")).unwrap()
    }

    fn cosign_identity() -> Trust {
        trust(&policy(
            &[],
            vec![identity(
                "https://accounts.google.com",
                Some("keyless@projectsigstore.iam.gserviceaccount.com"),
                None,
            )],
        ))
    }

    #[test]
    fn cosign_key_pair_signatures() {
        let legacy =
            simple(include_str!("testdata/key-legacy.layer.json"), include_bytes!("testdata/key-legacy.payload.json"));
        assert_eq!(verify(&legacy, &digest(KEY_SIGNED), &names(), &keys()).unwrap(), json!({ "key": "ci" }));
        let bundle = Candidate::Bundle(serde_json::from_str(include_str!("testdata/key.bundle.json")).unwrap());
        assert_eq!(verify(&bundle, &digest(KEY_SIGNED), &names(), &keys()).unwrap(), json!({ "key": "ci" }));

        let rotated = trust(&policy(&[("new", include_str!("testdata/other.pub"))], vec![]));
        assert!(
            verify(&legacy, &digest(KEY_SIGNED), &names(), &rotated)
                .unwrap_err()
                .contains("not signed by a trusted key")
        );
        assert!(verify(&bundle, &digest(KEY_SIGNED), &names(), &rotated).is_err());
        let other = digest(CHAINGUARD_STATIC);
        assert!(verify(&legacy, &other, &names(), &keys()).unwrap_err().contains("not this manifest"));
        assert!(verify(&bundle, &other, &names(), &keys()).unwrap_err().contains("does not name this manifest"));
        let tampered = include_str!("testdata/key-legacy.payload.json").replace("hello", "hellp");
        let tampered = simple(include_str!("testdata/key-legacy.layer.json"), tampered.as_bytes());
        assert!(verify(&tampered, &digest(KEY_SIGNED), &names(), &keys()).is_err());
        let elsewhere = verify(&legacy, &digest(KEY_SIGNED), &["acme/apps/other".to_owned()], &keys()).unwrap_err();
        assert_eq!(elsewhere, "the signature is for localhost:5261/acme/apps/hello, not this repository");
        let keyless_only = cosign_identity();
        assert!(verify(&bundle, &digest(KEY_SIGNED), &names(), &keyless_only).unwrap_err().contains("only keyless"));
    }

    /// A public-good keyless signature in the legacy `.sig` layout, logged
    /// in Rekor with a signed entry timestamp (recorded from
    /// cgr.dev/chainguard/static).
    #[test]
    fn legacy_keyless_signature_with_a_signed_entry_timestamp() {
        let candidate = simple(
            include_str!("testdata/chainguard-static.layer.json"),
            include_bytes!("testdata/chainguard-static.payload.json"),
        );
        let github = "https://token.actions.githubusercontent.com";
        let workflow = "https://github.com/chainguard-images/images/.github/workflows/release.yaml@refs/heads/main";
        let exact = trust(&policy(&[], vec![identity(github, Some(workflow), None)]));
        let signer = verify(&candidate, &digest(CHAINGUARD_STATIC), &names(), &exact).unwrap();
        assert_eq!(signer["subject"], workflow);
        assert_eq!(signer["logs"], json!(["https://rekor.sigstore.dev"]));
        let pattern =
            trust(&policy(&[], vec![identity(github, None, Some("https://github.com/chainguard-images/.*"))]));
        assert!(verify(&candidate, &digest(CHAINGUARD_STATIC), &names(), &pattern).is_ok());

        let prefix_only =
            trust(&policy(&[], vec![identity(github, None, Some("https://github.com/chainguard-images"))]));
        assert!(
            verify(&candidate, &digest(CHAINGUARD_STATIC), &names(), &prefix_only)
                .unwrap_err()
                .contains("does not trust")
        );
        let wrong_issuer = trust(&policy(&[], vec![identity("https://accounts.google.com", Some(workflow), None)]));
        assert!(verify(&candidate, &digest(CHAINGUARD_STATIC), &names(), &wrong_issuer).is_err());
        let keys_only = keys();
        assert!(
            verify(&candidate, &digest(CHAINGUARD_STATIC), &names(), &keys_only)
                .unwrap_err()
                .contains("trusts no identities")
        );

        let mut layer: Value = serde_json::from_str(include_str!("testdata/chainguard-static.layer.json")).unwrap();
        let bundle = layer["annotations"]["dev.sigstore.cosign/bundle"].as_str().unwrap().to_owned();
        let mut bundle: Value = serde_json::from_str(&bundle).unwrap();
        bundle["Payload"]["integratedTime"] = json!(bundle["Payload"]["integratedTime"].as_i64().unwrap() + 1);
        layer["annotations"]["dev.sigstore.cosign/bundle"] = json!(bundle.to_string());
        let forged = Candidate::Simple {
            payload: include_bytes!("testdata/chainguard-static.payload.json").to_vec(),
            annotations: layer["annotations"].clone(),
        };
        assert!(
            verify(&forged, &digest(CHAINGUARD_STATIC), &names(), &exact)
                .unwrap_err()
                .contains("signed entry timestamp")
        );
        layer["annotations"].as_object_mut().unwrap().remove("dev.sigstore.cosign/bundle");
        let unlogged = Candidate::Simple {
            payload: include_bytes!("testdata/chainguard-static.payload.json").to_vec(),
            annotations: layer["annotations"].clone(),
        };
        assert!(
            verify(&unlogged, &digest(CHAINGUARD_STATIC), &names(), &exact).unwrap_err().contains("transparency log")
        );
    }

    /// cosign v3's bundle (DSSE, Rekor SET, inclusion proof, and an RFC 3161
    /// timestamp), recorded from ghcr.io/sigstore/cosign/cosign:v3.1.6.
    #[test]
    fn keyless_bundle_with_a_signed_entry_timestamp() {
        let signer =
            verify(&Candidate::Bundle(cosign_bundle()), &digest(COSIGN_IMAGE), &names(), &cosign_identity()).unwrap();
        assert_eq!(signer["issuer"], "https://accounts.google.com");
        assert_eq!(signer["certificate_authority"], "https://fulcio.sigstore.dev");
        assert!(
            verify(&Candidate::Bundle(cosign_bundle()), &digest(KEY_SIGNED), &names(), &cosign_identity()).is_err()
        );
    }

    /// Without its SET the entry proves inclusion through the Merkle proof
    /// and signed checkpoint, and the time comes from the timestamp authority,
    /// as with a Rekor v2 entry.
    #[test]
    fn keyless_bundle_with_an_inclusion_proof_and_a_timestamp() {
        let mut bundle = cosign_bundle();
        let entry = &mut bundle["verificationMaterial"]["tlogEntries"][0];
        entry.as_object_mut().unwrap().remove("inclusionPromise");
        let proven = bundle.clone();
        assert!(verify(&Candidate::Bundle(proven), &digest(COSIGN_IMAGE), &names(), &cosign_identity()).is_ok());

        let mut untimed = bundle.clone();
        untimed["verificationMaterial"].as_object_mut().unwrap().remove("timestampVerificationData");
        let err = verify(&Candidate::Bundle(untimed), &digest(COSIGN_IMAGE), &names(), &cosign_identity()).unwrap_err();
        assert!(err.contains("vouches for when"), "{err}");

        let mut wrong_path = bundle.clone();
        wrong_path["verificationMaterial"]["tlogEntries"][0]["inclusionProof"]["hashes"][0] =
            json!(B64.encode([0u8; 32]));
        let err =
            verify(&Candidate::Bundle(wrong_path), &digest(COSIGN_IMAGE), &names(), &cosign_identity()).unwrap_err();
        assert!(err.contains("inclusion proof"), "{err}");

        let mut forged_checkpoint = bundle.clone();
        let checkpoint =
            &mut forged_checkpoint["verificationMaterial"]["tlogEntries"][0]["inclusionProof"]["checkpoint"];
        let note = checkpoint["envelope"].as_str().unwrap().replacen("rekor.sigstore.dev - ", "rekor.example - ", 1);
        checkpoint["envelope"] = json!(note);
        let err = verify(&Candidate::Bundle(forged_checkpoint), &digest(COSIGN_IMAGE), &names(), &cosign_identity())
            .unwrap_err();
        assert!(err.contains("checkpoint"), "{err}");

        let mut other_signature = bundle;
        let timestamps = &mut other_signature["verificationMaterial"]["timestampVerificationData"]["rfc3161Timestamps"];
        let mut token = B64.decode(timestamps[0]["signedTimestamp"].as_str().unwrap()).unwrap();
        let last = token.len() - 1;
        token[last] ^= 1;
        timestamps[0]["signedTimestamp"] = json!(B64.encode(token));
        let err = verify(&Candidate::Bundle(other_signature), &digest(COSIGN_IMAGE), &names(), &cosign_identity())
            .unwrap_err();
        assert!(err.contains("timestamp"), "{err}");
    }

    #[test]
    fn reference_repositories() {
        assert_eq!(reference_repository("localhost:5261/acme/apps/hello"), "acme/apps/hello");
        assert_eq!(reference_repository("cgr.dev/chainguard/static:latest"), "chainguard/static");
        assert_eq!(reference_repository("registry.example.com:443/a/b@sha256:abc"), "a/b");
        assert_eq!(reference_repository("alpine"), "library/alpine");
        assert_eq!(reference_repository("docker.io/alpine:3"), "library/alpine");
        assert_eq!(reference_repository("acme/apps/api"), "acme/apps/api");
    }

    #[test]
    fn a_private_trusted_root_replaces_the_public_one() {
        let mut private = policy(
            &[],
            vec![identity(
                "https://accounts.google.com",
                Some("keyless@projectsigstore.iam.gserviceaccount.com"),
                None,
            )],
        );
        let mut root: Value = serde_json::from_slice(include_bytes!("trusted_root.json")).unwrap();
        root["certificateAuthorities"].as_array_mut().unwrap().retain(|ca| ca["validFor"].get("end").is_some());
        private.trusted_root = Some(root);
        let trust = Trust::new(&private, None).unwrap();
        let err = verify(&Candidate::Bundle(cosign_bundle()), &digest(COSIGN_IMAGE), &names(), &trust).unwrap_err();
        assert!(err.contains("certificate authority"), "{err}");
        private.trusted_root = Some(json!({ "tlogs": [] }));
        assert!(Trust::new(&private, None).is_err());
        let mut without = private;
        without.trusted_root = None;
        assert!(Trust::new(&without, None).is_err_and(|e| e.contains("trusted root")));
    }
}
