//! XML Signature verification for SAML, restricted to what SAML IdPs use:
//! one enveloped signature over the element that holds it.

use base64::{Engine, engine::general_purpose::STANDARD as B64};
use chrono::{DateTime, Utc};
use roxmltree::Node;
use rsa::{pkcs1v15, pkcs8::DecodePublicKey, signature::Verifier, traits::PublicKeyParts};
use sha2::{Digest, Sha256, Sha384, Sha512};
use x509_cert::der::{Decode, Encode};

use crate::{
    DSIG_NS, Result, SamlError, c14n,
    xml::{attribute, children, is, optional, text},
};

const EXC_C14N: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
const ENVELOPED: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
const EXC_C14N_NS: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";

const RSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
const RSA_SHA384: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384";
const RSA_SHA512: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512";
const ECDSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256";

const SHA256: &str = "http://www.w3.org/2001/04/xmlenc#sha256";
const SHA384: &str = "http://www.w3.org/2001/04/xmldsig-more#sha384";
const SHA512: &str = "http://www.w3.org/2001/04/xmlenc#sha512";

/// The smallest RSA modulus accepted, in bits.
const MIN_RSA_BITS: usize = 2048;

#[derive(Clone)]
enum PublicKey {
    Rsa(rsa::PublicKey),
    P256(p256::ecdsa::VerifyingKey),
}

/// An IdP signing certificate. Only its public key is used: trust comes from
/// an administrator configuring it, so its issuer and dates are not checked
/// (IdPs routinely sign with long-expired self-signed certificates).
#[derive(Clone)]
pub struct Certificate {
    der: Vec<u8>,
    key: PublicKey,
    not_after: Option<DateTime<Utc>>,
    subject: String,
}

impl std::fmt::Debug for Certificate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Certificate").field("subject", &self.subject).field("sha256", &self.fingerprint()).finish()
    }
}

impl PartialEq for Certificate {
    fn eq(&self, other: &Self) -> bool {
        self.der == other.der
    }
}

impl Certificate {
    pub fn from_der(der: &[u8]) -> Result<Self> {
        let invalid = |e: &dyn std::fmt::Display| SamlError::Certificate(e.to_string());
        let cert = x509_cert::Certificate::from_der(der).map_err(|e| invalid(&e))?;
        let tbs = cert.tbs_certificate();
        let spki = tbs.subject_public_key_info().to_der().map_err(|e| invalid(&e))?;
        let key = if let Ok(key) = rsa::PublicKey::from_public_key_der(&spki) {
            if key.size() * 8 < MIN_RSA_BITS {
                return Err(SamlError::Certificate(format!("RSA keys need at least {MIN_RSA_BITS} bits")));
            }
            PublicKey::Rsa(key)
        } else if let Ok(key) = p256::ecdsa::VerifyingKey::from_public_key_der(&spki) {
            PublicKey::P256(key)
        } else {
            return Err(SamlError::Certificate("only RSA and ECDSA P-256 keys are supported".into()));
        };
        let not_after = DateTime::<Utc>::from(tbs.validity().not_after.to_system_time());
        Ok(Self { der: der.to_vec(), key, not_after: Some(not_after), subject: tbs.subject().to_string() })
    }

    /// Reads base64 DER, with or without PEM armor and whitespace.
    pub fn from_base64(text: &str) -> Result<Self> {
        let body: String = text
            .lines()
            .filter(|line| !line.trim_start().starts_with("-----"))
            .flat_map(|line| line.chars())
            .filter(|c| !c.is_whitespace())
            .collect();
        let der = B64.decode(body).map_err(|e| SamlError::Certificate(format!("not base64: {e}")))?;
        Self::from_der(&der)
    }

    pub fn der(&self) -> &[u8] {
        &self.der
    }

    /// The DER as unarmored base64, as metadata carries it.
    pub fn to_base64(&self) -> String {
        B64.encode(&self.der)
    }

    /// The SHA-256 of the DER, uppercase hex in colon-separated pairs.
    pub fn fingerprint(&self) -> String {
        let digest = Sha256::digest(&self.der);
        digest.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":")
    }

    pub fn subject(&self) -> &str {
        &self.subject
    }

    pub fn not_after(&self) -> Option<DateTime<Utc>> {
        self.not_after
    }

    fn verifies(&self, algorithm: &str, message: &[u8], signature: &[u8]) -> bool {
        match (&self.key, algorithm) {
            (PublicKey::Rsa(key), RSA_SHA256) => rsa_verify::<Sha256>(key, message, signature),
            (PublicKey::Rsa(key), RSA_SHA384) => rsa_verify::<Sha384>(key, message, signature),
            (PublicKey::Rsa(key), RSA_SHA512) => rsa_verify::<Sha512>(key, message, signature),
            (PublicKey::P256(key), ECDSA_SHA256) => p256::ecdsa::Signature::from_slice(signature)
                .is_ok_and(|signature| key.verify(message, &signature).is_ok()),
            _ => false,
        }
    }
}

fn rsa_verify<D>(key: &rsa::PublicKey, message: &[u8], signature: &[u8]) -> bool
where
    D: Digest + sha2::digest::const_oid::AssociatedOid,
{
    let Ok(signature) = pkcs1v15::Signature::try_from(signature) else { return false };
    pkcs1v15::VerifyingKey::<D>::new(key.clone()).verify(message, &signature).is_ok()
}

fn digest(algorithm: &str, data: &[u8]) -> Result<Vec<u8>> {
    Ok(match algorithm {
        SHA256 => Sha256::digest(data).to_vec(),
        SHA384 => Sha384::digest(data).to_vec(),
        SHA512 => Sha512::digest(data).to_vec(),
        other => return Err(SamlError::signature(format!("digest method {other} is not accepted"))),
    })
}

/// The element children of `node`, refusing any non-whitespace text.
fn elements<'a, 'i>(node: Node<'a, 'i>) -> Result<Vec<Node<'a, 'i>>> {
    let mut out = Vec::new();
    for child in node.children() {
        if child.is_element() {
            out.push(child);
        } else if child.is_text() && !child.text().unwrap_or_default().trim().is_empty() {
            return Err(SamlError::malformed(format!("<{}> holds stray text", node.tag_name().name())));
        }
    }
    Ok(out)
}

/// The PrefixList of an `InclusiveNamespaces` child of a canonicalization
/// method or transform.
fn inclusive_prefixes(method: Node) -> Result<Vec<String>> {
    let mut prefixes = Vec::new();
    for child in elements(method)? {
        if !is(child, EXC_C14N_NS, "InclusiveNamespaces") {
            return Err(SamlError::signature("unexpected content in a canonicalization method"));
        }
        prefixes.extend(child.attribute("PrefixList").unwrap_or_default().split_whitespace().map(str::to_owned));
    }
    Ok(prefixes)
}

fn base64(node: Node) -> Result<Vec<u8>> {
    let value: String = text(node)?.chars().filter(|c| !c.is_whitespace()).collect();
    B64.decode(value).map_err(|_| SamlError::signature(format!("<{}> is not base64", node.tag_name().name())))
}

/// Verifies `signature`, a `ds:Signature` child of `signed`, against
/// `certificates`. The caller has checked that `signed`'s `ID` is unique in
/// the document, so the reference can only mean `signed`, which is
/// canonicalized directly rather than looked up.
pub(crate) fn verify(signed: Node, signature: Node, certificates: &[Certificate]) -> Result<()> {
    if certificates.is_empty() {
        return Err(SamlError::signature("no IdP certificate is configured"));
    }
    let id = signed.attribute("ID").ok_or_else(|| SamlError::signature("the signed element has no ID"))?;
    let parts = elements(signature)?;
    let (signed_info, value) = match parts.as_slice() {
        [info, value] | [info, value, _]
            if is(*info, DSIG_NS, "SignedInfo") && is(*value, DSIG_NS, "SignatureValue") =>
        {
            (*info, *value)
        }
        _ => return Err(SamlError::signature("expected SignedInfo, SignatureValue, and at most KeyInfo")),
    };
    if let [_, _, extra] = parts.as_slice()
        && !is(*extra, DSIG_NS, "KeyInfo")
    {
        return Err(SamlError::signature("a signature may hold only SignedInfo, SignatureValue, and KeyInfo"));
    }

    let info_parts = elements(signed_info)?;
    let [method, signature_method, reference] = info_parts.as_slice() else {
        return Err(SamlError::signature("SignedInfo must hold exactly one Reference"));
    };
    if !is(*method, DSIG_NS, "CanonicalizationMethod")
        || !is(*signature_method, DSIG_NS, "SignatureMethod")
        || !is(*reference, DSIG_NS, "Reference")
    {
        return Err(SamlError::signature("SignedInfo must hold exactly one Reference"));
    }
    if attribute(*method, "Algorithm")? != EXC_C14N {
        return Err(SamlError::signature("only exclusive canonicalization without comments is accepted"));
    }
    let info_prefixes = inclusive_prefixes(*method)?;
    let algorithm = attribute(*signature_method, "Algorithm")?;
    if ![RSA_SHA256, RSA_SHA384, RSA_SHA512, ECDSA_SHA256].contains(&algorithm) {
        return Err(SamlError::signature(format!("signature method {algorithm} is not accepted")));
    }
    if !elements(*signature_method)?.is_empty() {
        return Err(SamlError::signature("unexpected content in SignatureMethod"));
    }

    if reference.attribute("URI") != Some(&format!("#{id}")) {
        return Err(SamlError::signature("the reference does not point at the element holding the signature"));
    }
    let reference_parts = elements(*reference)?;
    let [transforms, digest_method, digest_value] = reference_parts.as_slice() else {
        return Err(SamlError::signature("a Reference holds Transforms, DigestMethod, and DigestValue"));
    };
    if !is(*transforms, DSIG_NS, "Transforms")
        || !is(*digest_method, DSIG_NS, "DigestMethod")
        || !is(*digest_value, DSIG_NS, "DigestValue")
    {
        return Err(SamlError::signature("a Reference holds Transforms, DigestMethod, and DigestValue"));
    }
    let transform_list = elements(*transforms)?;
    let [enveloped, exclusive] = transform_list.as_slice() else {
        return Err(SamlError::signature("expected the enveloped-signature and exclusive canonicalization transforms"));
    };
    if !is(*enveloped, DSIG_NS, "Transform")
        || attribute(*enveloped, "Algorithm")? != ENVELOPED
        || !elements(*enveloped)?.is_empty()
        || !is(*exclusive, DSIG_NS, "Transform")
        || attribute(*exclusive, "Algorithm")? != EXC_C14N
    {
        return Err(SamlError::signature("expected the enveloped-signature and exclusive canonicalization transforms"));
    }
    let reference_prefixes = inclusive_prefixes(*exclusive)?;

    let canonical = c14n::canonicalize(signed, Some(signature), &reference_prefixes)?;
    let computed = digest(attribute(*digest_method, "Algorithm")?, &canonical)?;
    if computed != base64(*digest_value)? {
        return Err(SamlError::signature("the digest does not match the signed content"));
    }

    let info = c14n::canonicalize(signed_info, None, &info_prefixes)?;
    let value = base64(value)?;
    if certificates.iter().any(|cert| cert.verifies(algorithm, &info, &value)) {
        Ok(())
    } else {
        Err(SamlError::signature("it was not made by a configured IdP certificate"))
    }
}

/// The only `ds:Signature` child of `node`, if any.
pub(crate) fn signature_of<'a, 'i>(node: Node<'a, 'i>) -> Result<Option<Node<'a, 'i>>> {
    optional(node, DSIG_NS, "Signature")
}

/// Every certificate under `node`'s `KeyInfo/X509Data/X509Certificate`.
pub(crate) fn key_info_certificates(key_info: Node) -> Result<Vec<Certificate>> {
    let mut certs = Vec::new();
    for data in children(key_info, DSIG_NS, "X509Data") {
        for cert in children(data, DSIG_NS, "X509Certificate") {
            certs.push(Certificate::from_base64(&text(cert)?)?);
        }
    }
    Ok(certs)
}
