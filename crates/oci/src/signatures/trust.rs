//! Sigstore trust roots (`trusted_root.json`): the Fulcio certificate
//! authorities, transparency logs, and timestamp authorities that keyless
//! signatures are checked against, and certificate chain checks.

use std::sync::{Arc, LazyLock};

use base64::{Engine, engine::general_purpose::STANDARD as B64};
use chrono::{DateTime, Utc};
use der::{Decode, Encode, asn1::ObjectIdentifier};
use serde::Deserialize;
use x509_cert::{
    Certificate,
    ext::pkix::{BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAltName, name::GeneralName},
};

use super::crypto::{Check, Hash, PublicKey};

/// Sigstore's public-good trust root, as its TUF repository published it on
/// 2026-12-05 (Rekor v1 and the 2025 Rekor v2 log, Fulcio, the timestamp
/// authority). `CARRACK_SIGNATURE_TRUSTED_ROOT` takes a newer one.
const PUBLIC_GOOD: &[u8] = include_bytes!("trusted_root.json");

pub(crate) const CODE_SIGNING: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.3");
pub(crate) const TIME_STAMPING: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.8");
/// Critical extensions a signing certificate may carry: key usage, extended
/// key usage, basic constraints, and subject alternative names.
const KNOWN_CRITICAL: &[ObjectIdentifier] = &[
    ObjectIdentifier::new_unwrap("2.5.29.15"),
    ObjectIdentifier::new_unwrap("2.5.29.37"),
    ObjectIdentifier::new_unwrap("2.5.29.19"),
    ObjectIdentifier::new_unwrap("2.5.29.17"),
];
/// Fulcio's OIDC issuer extension (a DER UTF8String), and its deprecated
/// predecessor (the raw string).
const FULCIO_ISSUER_V2: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.57264.1.8");
const FULCIO_ISSUER_V1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.57264.1.1");

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RootDoc {
    #[serde(default)]
    tlogs: Vec<LogDoc>,
    #[serde(default)]
    certificate_authorities: Vec<AuthorityDoc>,
    #[serde(default)]
    timestamp_authorities: Vec<AuthorityDoc>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct LogDoc {
    #[serde(default)]
    base_url: String,
    public_key: KeyDoc,
    log_id: LogIdDoc,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct KeyDoc {
    raw_bytes: String,
    valid_for: Option<ValidFor>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct LogIdDoc {
    key_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AuthorityDoc {
    #[serde(default)]
    uri: String,
    cert_chain: ChainDoc,
    valid_for: Option<ValidFor>,
}

#[derive(Deserialize)]
struct ChainDoc {
    certificates: Vec<RawDoc>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawDoc {
    raw_bytes: String,
}

#[derive(Clone, Copy, Debug, Default, Deserialize)]
pub(crate) struct ValidFor {
    start: Option<DateTime<Utc>>,
    end: Option<DateTime<Utc>>,
}

impl ValidFor {
    fn contains(&self, at: DateTime<Utc>) -> bool {
        self.start.is_none_or(|start| start <= at) && self.end.is_none_or(|end| at <= end)
    }
}

/// A transparency log: Rekor v1 (ECDSA) or a Rekor v2 tile log (Ed25519).
pub(crate) struct Log {
    pub url: String,
    pub id: Vec<u8>,
    pub key: PublicKey,
    valid_for: ValidFor,
}

impl Log {
    #[cfg(test)]
    pub fn for_tests(key: PublicKey) -> Self {
        Self { url: "test".into(), id: Vec::new(), key, valid_for: ValidFor::default() }
    }

    pub fn valid_at(&self, at: DateTime<Utc>) -> bool {
        self.valid_for.contains(at)
    }
}

/// A certificate authority (Fulcio) or timestamp authority, with its chain
/// from the issuing certificate (or the TSA's own) up to the root.
pub(crate) struct Authority {
    pub uri: String,
    pub chain: Vec<Certificate>,
    valid_for: ValidFor,
}

pub(crate) struct TrustedRoot {
    pub logs: Vec<Log>,
    pub authorities: Vec<Authority>,
    pub timestamp_authorities: Vec<Authority>,
}

impl TrustedRoot {
    pub fn parse(json: &[u8]) -> Check<Self> {
        let doc: RootDoc = serde_json::from_slice(json).map_err(|e| format!("the trusted root is not valid: {e}"))?;
        let decode = |what: &str, b64: &str| B64.decode(b64).map_err(|e| format!("trusted root {what}: {e}"));
        let logs = doc
            .tlogs
            .iter()
            .map(|log| {
                Ok(Log {
                    url: log.base_url.clone(),
                    id: decode("log id", &log.log_id.key_id)?,
                    key: PublicKey::from_spki(&decode("log key", &log.public_key.raw_bytes)?)
                        .map_err(|e| format!("trusted root log {}: {e}", log.base_url))?,
                    valid_for: log.public_key.valid_for.unwrap_or_default(),
                })
            })
            .collect::<Check<Vec<_>>>()?;
        let authorities = |docs: &[AuthorityDoc]| {
            docs.iter()
                .map(|authority| {
                    let chain = authority
                        .cert_chain
                        .certificates
                        .iter()
                        .map(|c| {
                            Certificate::from_der(&decode("certificate", &c.raw_bytes)?)
                                .map_err(|e| format!("trusted root certificate of {}: {e}", authority.uri))
                        })
                        .collect::<Check<Vec<_>>>()?;
                    if chain.is_empty() {
                        return Err(format!("trusted root authority {} has no certificates", authority.uri));
                    }
                    Ok(Authority {
                        uri: authority.uri.clone(),
                        chain,
                        valid_for: authority.valid_for.unwrap_or_default(),
                    })
                })
                .collect::<Check<Vec<_>>>()
        };
        let root = Self {
            logs,
            authorities: authorities(&doc.certificate_authorities)?,
            timestamp_authorities: authorities(&doc.timestamp_authorities)?,
        };
        if root.authorities.is_empty() || root.logs.is_empty() {
            return Err("the trusted root needs a certificate authority and a transparency log".to_owned());
        }
        Ok(root)
    }

    /// Sigstore's public-good instance, built into Carrack.
    pub fn public_good() -> Arc<Self> {
        static ROOT: LazyLock<Arc<TrustedRoot>> =
            LazyLock::new(|| Arc::new(TrustedRoot::parse(PUBLIC_GOOD).expect("the built-in trusted root parses")));
        ROOT.clone()
    }

    pub fn log(&self, id: &[u8]) -> Option<&Log> {
        self.logs.iter().find(|log| log.id == id)
    }
}

pub(crate) fn time_of(time: x509_cert::time::Time) -> DateTime<Utc> {
    DateTime::from_timestamp(time.to_unix_duration().as_secs() as i64, 0).unwrap_or_default()
}

fn valid_at(certificate: &Certificate, at: DateTime<Utc>) -> bool {
    let validity = certificate.tbs_certificate().validity();
    time_of(validity.not_before) <= at && at <= time_of(validity.not_after)
}

/// Checks that `issuer` signed `certificate`.
fn signed_by(certificate: &Certificate, issuer: &Certificate) -> Check<()> {
    if certificate.tbs_certificate().issuer() != issuer.tbs_certificate().subject() {
        return Err("issuer name mismatch".to_owned());
    }
    let key = PublicKey::from_certificate(issuer)?;
    let tbs = certificate.tbs_certificate().to_der().map_err(|e| e.to_string())?;
    let signature = certificate.signature().as_bytes().ok_or("certificate signature is not whole bytes")?;
    match Hash::from_signature_oid(&certificate.signature_algorithm().oid)? {
        Some(hash) => key.verify(&tbs, signature, hash),
        None => key.verify(&tbs, signature, key.default_hash()),
    }
}

/// Checks that `leaf` was valid at `at` for `purpose` (an extended key
/// usage), issued through the chain of one of `authorities` valid then.
/// Returns the authority's URI.
pub(crate) fn verify_chain<'a>(
    authorities: &'a [Authority],
    leaf: &Certificate,
    at: DateTime<Utc>,
    purpose: ObjectIdentifier,
) -> Check<&'a str> {
    if !valid_at(leaf, at) {
        return Err(format!("the certificate was not valid at {at}"));
    }
    let tbs = leaf.tbs_certificate();
    let usages = tbs.get_extension::<ExtendedKeyUsage>().map_err(|e| e.to_string())?;
    if !usages.is_some_and(|(_, usages)| usages.0.contains(&purpose)) {
        return Err(format!("the certificate is not for {purpose}"));
    }
    if tbs.get_extension::<BasicConstraints>().map_err(|e| e.to_string())?.is_some_and(|(_, c)| c.ca) {
        return Err("the signing certificate is a CA certificate".to_owned());
    }
    let key_usage = tbs.get_extension::<KeyUsage>().map_err(|e| e.to_string())?;
    if !key_usage.is_some_and(|(_, usage)| usage.digital_signature()) {
        return Err("the signing certificate is not for digital signatures".to_owned());
    }
    if let Some(unknown) =
        tbs.extensions().into_iter().flatten().find(|e| e.critical && !KNOWN_CRITICAL.contains(&e.extn_id))
    {
        return Err(format!("the signing certificate has an unknown critical extension {}", unknown.extn_id));
    }
    let mut failures = Vec::new();
    for authority in authorities.iter().filter(|a| a.valid_for.contains(at)) {
        // A timestamp authority's chain starts with its own certificate.
        let chain = match authority.chain.first() {
            Some(first) if first == leaf && purpose == TIME_STAMPING => &authority.chain[1..],
            _ => &authority.chain[..],
        };
        let mut child = leaf;
        let checked = chain.iter().try_for_each(|issuer| {
            signed_by(child, issuer)?;
            if !valid_at(issuer, at) {
                return Err(format!("an issuing certificate was not valid at {at}"));
            }
            let constraints =
                issuer.tbs_certificate().get_extension::<BasicConstraints>().map_err(|e| e.to_string())?;
            if !constraints.is_some_and(|(_, c)| c.ca) {
                return Err("an issuing certificate is not a CA".to_owned());
            }
            child = issuer;
            Ok(())
        });
        match checked {
            Ok(()) if chain.len() < authority.chain.len() || !chain.is_empty() => return Ok(&authority.uri),
            Ok(()) => failures.push(format!("{}: empty chain", authority.uri)),
            Err(err) => failures.push(format!("{}: {err}", authority.uri)),
        }
    }
    if failures.is_empty() {
        return Err(format!("no trusted certificate authority was valid at {at}"));
    }
    Err(format!("the certificate does not chain to a trusted authority ({})", failures.join("; ")))
}

/// Who a Fulcio certificate was issued to.
#[derive(Debug, PartialEq)]
pub(crate) struct CertIdentity {
    pub issuer: Option<String>,
    /// Email addresses, URIs, and other names from the subject alternative
    /// name extension.
    pub subjects: Vec<String>,
}

pub(crate) fn identity(certificate: &Certificate) -> Check<CertIdentity> {
    let tbs = certificate.tbs_certificate();
    let mut subjects = Vec::new();
    if let Some((_, names)) = tbs.get_extension::<SubjectAltName>().map_err(|e| e.to_string())? {
        for name in names.0 {
            match name {
                GeneralName::Rfc822Name(email) => subjects.push(email.to_string()),
                GeneralName::UniformResourceIdentifier(uri) => subjects.push(uri.to_string()),
                GeneralName::OtherName(other) => {
                    if let Ok(value) = der::asn1::Utf8StringRef::from_der(&other.value.to_der().unwrap_or_default()) {
                        subjects.push(value.to_string());
                    }
                }
                _ => {}
            }
        }
    }
    let mut issuer = None;
    for extension in tbs.extensions().into_iter().flatten() {
        let value = extension.extn_value.as_bytes();
        if extension.extn_id == FULCIO_ISSUER_V2 {
            let parsed = der::asn1::Utf8StringRef::from_der(value).map_err(|e| e.to_string())?;
            issuer = Some(parsed.to_string());
        } else if extension.extn_id == FULCIO_ISSUER_V1 && issuer.is_none() {
            issuer = Some(String::from_utf8_lossy(value).into_owned());
        }
    }
    Ok(CertIdentity { issuer, subjects })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_public_good_root_parses() {
        let root = TrustedRoot::public_good();
        assert!(root.logs.iter().any(|l| l.url == "https://rekor.sigstore.dev"));
        assert!(root.authorities.iter().any(|a| a.uri == "https://fulcio.sigstore.dev"));
        assert!(!root.timestamp_authorities.is_empty());
        let rekor = hex::decode("c0d23d6ad406973f9559f3ba2d1ca01f84147d8ffc5b8445c224f98b9591801d").unwrap();
        assert!(root.log(&rekor).is_some());
        assert!(TrustedRoot::parse(br#"{"tlogs": []}"#).is_err());
        assert!(TrustedRoot::parse(b"[]").is_err());
    }
}

/// Security review of #19 (GANT-27).
#[cfg(test)]
mod review {
    use super::*;

    /// A trusted root's own CA certificate is accepted as the signing
    /// certificate: `verify_chain` skips an authority's first certificate
    /// when it equals the leaf (meant for timestamp authorities), and checks
    /// neither `ca = false` nor keyUsage on the leaf. Exploiting it needs the
    /// CA's key, so this is hardening, but a Fulcio leaf must never be a CA.
    #[test]
    fn a_ca_certificate_is_not_accepted_as_a_signing_certificate() {
        let root = TrustedRoot::public_good();
        for authority in &root.authorities {
            let ca = &authority.chain[0];
            let validity = ca.tbs_certificate().validity();
            let (start, end) = (time_of(validity.not_before), time_of(validity.not_after));
            let mut at = start + (end - start) / 2;
            if let Some(end) = authority.valid_for.end {
                at = at.min(end);
            }
            let accepted = verify_chain(&root.authorities, ca, at, CODE_SIGNING);
            assert!(accepted.is_err(), "{}: its CA certificate verified as a code-signing leaf", authority.uri);
        }
    }
}
