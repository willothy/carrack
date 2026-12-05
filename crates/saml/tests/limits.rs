//! The cost of the largest documents the parsing limits let through. The ACS
//! is public, so even a response at every limit at once must be cheap to
//! refuse.

use std::time::{Duration, Instant};

use carrack_saml::{Expected, MAX_RESPONSE_BYTES, testing::TestIdp, verify_response};
use chrono::Utc;

/// The most a response at the limits may take to refuse; debug builds are
/// about ten times slower.
fn ceiling() -> Duration {
    Duration::from_millis(if cfg!(debug_assertions) { 3_000 } else { 300 })
}

fn refuse(xml: &str) -> Duration {
    assert!(xml.len() <= MAX_RESPONSE_BYTES / 4 * 3, "{} bytes is over the limit", xml.len());
    let idp = TestIdp::rsa("https://idp.test");
    let certs = [idp.certificate.clone()];
    let expected = Expected {
        sp_entity_id: "https://carrack.test/auth/acme/saml/metadata",
        acs_url: "https://carrack.test/auth/acme/saml/acs",
        idp_entity_id: "https://idp.test",
        certificates: &certs,
        request_id: None,
        now: Utc::now(),
    };
    let started = Instant::now();
    assert!(verify_response(xml, &expected).is_err());
    started.elapsed()
}

/// As many namespace declarations as allowed, as many as one element may
/// carry on the root and one on each of the rest, each sibling also nesting
/// as deep as allowed: the shape roxmltree's namespace resolution is slowest
/// on.
#[test]
fn a_response_at_every_parsing_limit_is_refused_quickly() {
    let root: String = (0..255).map(|i| format!(r#" xmlns:n{i}="urn:n{i}""#)).collect();
    let nested = format!("{}{}", "<d>".repeat(60), "</d>".repeat(60));
    let siblings: String = (0..768)
        .map(|i| format!(r#"<s xmlns:m{i}="urn:m{i}">{}</s>"#, if i % 8 == 0 { &nested } else { "" }))
        .collect();
    let xml = format!(
        r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"{root} ID="r" Version="2.0">{siblings}</samlp:Response>"#
    );
    let took = refuse(&xml);
    assert!(took < ceiling(), "a response at the limits took {took:?} to refuse");
}

/// One declaration over the limit is refused before parsing.
#[test]
fn one_namespace_declaration_too_many_is_refused() {
    let siblings: String = (0..1024).map(|i| format!(r#"<s xmlns:m="urn:m{i}"/>"#)).collect();
    let xml = format!(
        r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="r">{siblings}</samlp:Response>"#
    );
    let idp = TestIdp::rsa("https://idp.test");
    let certs = [idp.certificate.clone()];
    let expected = Expected {
        sp_entity_id: "sp",
        acs_url: "acs",
        idp_entity_id: "https://idp.test",
        certificates: &certs,
        request_id: None,
        now: Utc::now(),
    };
    let error = verify_response(&xml, &expected).unwrap_err().to_string();
    assert!(error.contains("too many namespaces"), "{error}");
}
