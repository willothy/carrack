//! GANT-30: unauthenticated CPU and memory cost of hostile responses. The ACS
//! is public, so a response that has not been verified yet must be cheap to
//! refuse. Each case fits the 512 KiB SAMLResponse limit.

use std::time::{Duration, Instant};

use carrack_saml::{Expected, MAX_RESPONSE_BYTES, testing::TestIdp, verify_response};
use chrono::Utc;

const SP: &str = "https://carrack.test/auth/acme/saml/metadata";
const ACS: &str = "https://carrack.test/auth/acme/saml/acs";

/// The largest decoded response the ACS accepts.
const MAX_XML: usize = MAX_RESPONSE_BYTES / 4 * 3;

const SIG: &str = r##"<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#r"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#">@@PL@@</ds:Transform></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>AAAA</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>AAAA</ds:SignatureValue></ds:Signature>"##;

fn time(xml: &str) -> Duration {
    assert!(xml.len() <= MAX_XML, "{} > {MAX_XML}", xml.len());
    let idp = TestIdp::rsa("https://idp.test");
    let certs = [idp.certificate.clone()];
    let expected = Expected {
        sp_entity_id: SP,
        acs_url: ACS,
        idp_entity_id: "https://idp.test",
        certificates: &certs,
        request_id: None,
        now: Utc::now(),
    };
    let started = Instant::now();
    let result = verify_response(xml, &expected);
    let elapsed = started.elapsed();
    eprintln!("{} bytes -> {:?} in {elapsed:?}", xml.len(), result.map(|a| a.name_id).map_err(|e| e.to_string()));
    elapsed
}

/// Namespace declarations on the root, then many siblings that each declare
/// one more: every sibling's in-scope namespaces are copied by the parser,
/// and canonicalization builds a map of all of them per element.
fn namespace_bomb(root_decls: usize, siblings: usize, prefix_list: bool) -> String {
    let decls: String = (0..root_decls).map(|i| format!(r#" xmlns:n{i}="u""#)).collect();
    let kids: String = (0..siblings).map(|i| format!(r#"<a xmlns:m{}="u"/>"#, i % 10)).collect();
    let pl = if prefix_list {
        let list: Vec<String> = (0..root_decls).map(|i| format!("n{i}")).collect();
        format!(
            r#"<ec:InclusiveNamespaces xmlns:ec="http://www.w3.org/2001/10/xml-exc-c14n#" PrefixList="{}"/>"#,
            list.join(" ")
        )
    } else {
        String::new()
    };
    format!(
        r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"{decls} ID="r" Version="2.0">{}{kids}<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="a"/></samlp:Response>"#,
        SIG.replace("@@PL@@", &pl)
    )
}

#[test]
fn hostile_responses_are_refused_quickly() {
    let mut worst = Duration::ZERO;
    for (decls, siblings, pl) in [(6000, 8000, false), (9000, 6000, false), (4000, 4000, true), (700, 320, false)] {
        let xml = namespace_bomb(decls, siblings, pl);
        if xml.len() <= MAX_XML {
            worst = worst.max(time(&xml));
        } else {
            eprintln!("skipped {decls}/{siblings}: {} bytes", xml.len());
        }
    }
    // Many attributes on one element.
    let attrs: String = (0..30_000).map(|i| format!(" a{i}=\"\"")).collect();
    let xml = format!(
        r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="r" Version="2.0"{attrs}>{}<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="a"/></samlp:Response>"#,
        SIG.replace("@@PL@@", "")
    );
    if xml.len() <= MAX_XML {
        worst = worst.max(time(&xml));
    }
    // Optimised builds; debug builds are about ten times slower.
    let budget = Duration::from_millis(if cfg!(debug_assertions) { 2_500 } else { 250 });
    assert!(worst < budget, "an unauthenticated response took {worst:?} to refuse");
}
