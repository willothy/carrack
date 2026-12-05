//! RFC 3161 timestamps: a timestamp authority's signed statement that a
//! signature existed at a time. Keyless bundles from Rekor v2 logs carry no
//! signed integration time, so their certificates are checked at this time.

use chrono::{DateTime, Utc};
use der::{
    Decode,
    asn1::{GeneralizedTime, ObjectIdentifier},
};
use x509_cert::{Certificate, spki::AlgorithmIdentifierOwned};

use super::{
    crypto::{Check, Hash, PublicKey},
    trust::{TIME_STAMPING, TrustedRoot, time_of, verify_chain},
};

const SIGNED_DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.2");
const TST_INFO: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.1.4");
const MESSAGE_DIGEST: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.4");

/// One DER element: its tag, its whole encoding, and its contents.
#[derive(Clone, Copy)]
struct Tlv<'a> {
    tag: u8,
    raw: &'a [u8],
    content: &'a [u8],
}

/// Reads the next element of `input` (definite lengths only, as DER has).
fn next<'a>(input: &mut &'a [u8]) -> Check<Tlv<'a>> {
    let bytes = *input;
    let malformed = || "malformed timestamp".to_owned();
    let (&tag, rest) = bytes.split_first().ok_or_else(malformed)?;
    if tag & 0x1f == 0x1f {
        return Err("unsupported long-form tag in timestamp".to_owned());
    }
    let (&first, rest) = rest.split_first().ok_or_else(malformed)?;
    let (length, rest) = if first < 0x80 {
        (first as usize, rest)
    } else {
        let count = (first & 0x7f) as usize;
        if count == 0 || count > 4 || rest.len() < count {
            return Err(malformed());
        }
        (rest[..count].iter().fold(0usize, |n, b| n << 8 | *b as usize), &rest[count..])
    };
    if rest.len() < length {
        return Err(malformed());
    }
    let header = bytes.len() - rest.len();
    *input = &rest[length..];
    Ok(Tlv { tag, raw: &bytes[..header + length], content: &rest[..length] })
}

fn children(content: &[u8]) -> Check<Vec<Tlv<'_>>> {
    let mut input = content;
    let mut all = Vec::new();
    while !input.is_empty() {
        all.push(next(&mut input)?);
    }
    Ok(all)
}

fn oid(tlv: Tlv<'_>) -> Check<ObjectIdentifier> {
    ObjectIdentifier::from_der(tlv.raw).map_err(|e| format!("timestamp: {e}"))
}

/// Verifies a DER timestamp (a `TimeStampResp` or the bare token) over
/// `signature` against the trusted root's timestamp authorities and returns
/// the time it vouches for.
pub(crate) fn verify(token: &[u8], signature: &[u8], root: &TrustedRoot) -> Check<DateTime<Utc>> {
    let mut input = token;
    let outer = next(&mut input)?;
    let parts = children(outer.content)?;
    // A TimeStampResp is { PKIStatusInfo, token }; a token (ContentInfo)
    // starts with its content type.
    let content_info = match parts.as_slice() {
        [status, token, ..] if status.tag == 0x30 => children(token.content)?,
        _ => parts,
    };
    let [content_type, signed_data, ..] = content_info.as_slice() else {
        return Err("malformed timestamp token".to_owned());
    };
    if oid(*content_type)? != SIGNED_DATA || signed_data.tag != 0xa0 {
        return Err("the timestamp token is not CMS signed data".to_owned());
    }
    let signed_data = children(children(signed_data.content)?.first().ok_or("empty signed data")?.content)?;
    let mut fields = signed_data.iter().skip(2);
    let encapsulated = children(fields.next().ok_or("signed data has no content")?.content)?;
    let (Some(content_type), Some(wrapped)) = (encapsulated.first(), encapsulated.get(1)) else {
        return Err("the timestamp has no TSTInfo".to_owned());
    };
    if oid(*content_type)? != TST_INFO {
        return Err("the timestamp token does not hold a TSTInfo".to_owned());
    }
    let tst_info = children(wrapped.content)?.first().ok_or("empty TSTInfo")?.content;
    let mut certificates = Vec::new();
    let mut signer_infos = None;
    for field in fields {
        match field.tag {
            0xa0 => {
                for certificate in children(field.content)? {
                    certificates.push(Certificate::from_der(certificate.raw).map_err(|e| format!("timestamp: {e}"))?);
                }
            }
            0x31 => signer_infos = Some(field.content),
            _ => {}
        }
    }
    let signer = children(signer_infos.ok_or("the timestamp has no signer")?)?;
    let signer = children(signer.first().ok_or("the timestamp has no signer")?.content)?;
    // SignerInfo: version, sid, digestAlgorithm, [0] signedAttrs, signatureAlgorithm, signature.
    let [_, _, digest_algorithm, signed_attributes, signature_algorithm, tsa_signature, ..] = signer.as_slice() else {
        return Err("the timestamp's signer has no signed attributes".to_owned());
    };
    if signed_attributes.tag != 0xa0 {
        return Err("the timestamp's signer has no signed attributes".to_owned());
    }
    let digest_algorithm = AlgorithmIdentifierOwned::from_der(digest_algorithm.raw).map_err(|e| e.to_string())?;
    let hash = Hash::from_digest_oid(&digest_algorithm.oid)?;
    let mut digest = None;
    for attribute in children(signed_attributes.content)? {
        let attribute = children(attribute.content)?;
        if let [kind, values] = attribute.as_slice()
            && oid(*kind)? == MESSAGE_DIGEST
        {
            digest = children(values.content)?.first().map(|value| value.content.to_vec());
        }
    }
    if digest.as_deref() != Some(hash.digest(tst_info).as_slice()) {
        return Err("the timestamp's message digest does not match its TSTInfo".to_owned());
    }
    // The signature covers the attributes encoded as a SET.
    let mut signed = signed_attributes.raw.to_vec();
    signed[0] = 0x31;
    let signature_algorithm = AlgorithmIdentifierOwned::from_der(signature_algorithm.raw).map_err(|e| e.to_string())?;
    let signature_hash = Hash::from_signature_oid(&signature_algorithm.oid)?.unwrap_or(hash);

    let info = children(next(&mut &tst_info[..])?.content)?;
    let [_, _, imprint, _, generated, ..] = info.as_slice() else {
        return Err("malformed TSTInfo".to_owned());
    };
    let imprint = children(imprint.content)?;
    let [imprint_algorithm, imprinted] = imprint.as_slice() else {
        return Err("malformed message imprint".to_owned());
    };
    let imprint_algorithm = AlgorithmIdentifierOwned::from_der(imprint_algorithm.raw).map_err(|e| e.to_string())?;
    if Hash::from_digest_oid(&imprint_algorithm.oid)?.digest(signature) != imprinted.content {
        return Err("the timestamp is for a different signature".to_owned());
    }
    let generated = GeneralizedTime::from_der(generated.raw).map_err(|e| format!("timestamp time: {e}"))?;
    let at = time_of(x509_cert::time::Time::GeneralTime(generated));

    let candidates = certificates.iter().chain(root.timestamp_authorities.iter().filter_map(|a| a.chain.first()));
    for certificate in candidates {
        let Ok(key) = PublicKey::from_certificate(certificate) else { continue };
        if key.verify(&signed, tsa_signature.content, signature_hash).is_ok() {
            verify_chain(&root.timestamp_authorities, certificate, at, TIME_STAMPING)?;
            return Ok(at);
        }
    }
    Err("the timestamp is not signed by a trusted timestamp authority".to_owned())
}
