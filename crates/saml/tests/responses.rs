//! Response verification against forged, wrapped, stale, and misdirected
//! responses, signed by a test IdP.

use std::sync::OnceLock;

use base64::{Engine, engine::general_purpose::STANDARD as B64};
use carrack_saml::{
    Certificate, Expected, SamlError, ServiceProvider, authn_request, decode_response, parse_idp_metadata,
    testing::{ResponseTemplate, TestIdp, encode},
    verify_response,
};
use chrono::{Duration, Utc};

const SP: &str = "https://carrack.test/auth/acme/saml/metadata";
const ACS: &str = "https://carrack.test/auth/acme/saml/acs";
const REQUEST: &str = "_request-1";

fn idp() -> &'static TestIdp {
    static IDP: OnceLock<TestIdp> = OnceLock::new();
    IDP.get_or_init(|| TestIdp::rsa("https://idp.test"))
}

/// Another IdP's key, which the SP was never configured with.
fn unrelated() -> &'static TestIdp {
    static IDP: OnceLock<TestIdp> = OnceLock::new();
    IDP.get_or_init(|| TestIdp::rsa("https://idp.test"))
}

fn template() -> ResponseTemplate {
    ResponseTemplate::new(idp(), SP, ACS, Some(REQUEST))
}

fn expected<'a>(certificates: &'a [Certificate]) -> Expected<'a> {
    Expected {
        sp_entity_id: SP,
        acs_url: ACS,
        idp_entity_id: "https://idp.test",
        certificates,
        request_id: Some(REQUEST),
        now: Utc::now(),
    }
}

fn verify(xml: &str) -> Result<carrack_saml::Assertion, SamlError> {
    let certs = [idp().certificate.clone()];
    verify_response(xml, &expected(&certs))
}

#[track_caller]
fn refused(xml: &str, reason: &str) {
    match verify(xml) {
        Ok(assertion) => panic!("accepted a response that should be refused ({reason}): {}", assertion.name_id),
        Err(err) => assert!(err.to_string().contains(reason), "refused for {err}, expected {reason:?}"),
    }
}

#[test]
fn signed_assertions_verify() {
    let template = template();
    let assertion = verify(&template.signed_assertion(idp())).unwrap();
    assert_eq!(assertion.id, template.assertion_id);
    assert_eq!(assertion.issuer, "https://idp.test");
    assert_eq!(assertion.name_id, "ada@acme.test");
    assert_eq!(assertion.attribute("email").unwrap(), ["ada@acme.test"]);
    assert_eq!(assertion.attribute("groups").unwrap(), ["engineering", "admins"]);
    assert!(assertion.replay_until > Utc::now() && assertion.replay_until <= Utc::now() + Duration::minutes(7));
}

#[test]
fn signed_responses_verify() {
    let template = template();
    assert_eq!(verify(&template.signed_response(idp())).unwrap().name_id, "ada@acme.test");
}

#[test]
fn responses_signed_twice_verify() {
    let template = template();
    let assertion = idp().sign(&template.assertion(), &template.assertion_id);
    let xml = idp().sign(&template.response(&assertion), &template.response_id);
    assert_eq!(verify(&xml).unwrap().name_id, "ada@acme.test");
}

#[test]
fn ecdsa_signatures_verify() {
    let ec = TestIdp::p256("https://idp.test");
    let xml = template().signed_assertion(&ec);
    let certs = [ec.certificate.clone()];
    assert_eq!(verify_response(&xml, &expected(&certs)).unwrap().name_id, "ada@acme.test");
}

#[test]
fn either_certificate_of_a_rollover_verifies() {
    let next = TestIdp::rsa("https://idp.test");
    let metadata = parse_idp_metadata(&idp().metadata(&[&next.certificate])).unwrap();
    assert_eq!(metadata.certificates.len(), 2);
    for signer in [idp(), &next] {
        let xml = template().signed_assertion(signer);
        verify_response(&xml, &expected(&metadata.certificates)).unwrap();
    }
}

#[test]
fn unsigned_assertions_are_refused() {
    let template = template();
    refused(&template.response(&template.assertion()), "neither the response nor the assertion is signed");
}

#[test]
fn responses_signed_by_an_unrelated_certificate_are_refused() {
    // The forged signature carries its own certificate in KeyInfo, which
    // must be ignored.
    refused(&template().signed_assertion(unrelated()), "not made by a configured IdP certificate");
    refused(&template().signed_response(unrelated()), "not made by a configured IdP certificate");
}

#[test]
fn edits_after_signing_are_refused() {
    let xml =
        template().signed_assertion(idp()).replace(">ada@acme.test</saml:NameID>", ">eve@acme.test</saml:NameID>");
    refused(&xml, "digest does not match");
}

#[test]
fn a_valid_response_signature_does_not_excuse_a_bad_assertion_signature() {
    let template = template();
    let forged = unrelated().sign(&template.assertion(), &template.assertion_id);
    let xml = idp().sign(&template.response(&forged), &template.response_id);
    refused(&xml, "not made by a configured IdP certificate");
}

/// A forged assertion for the victim, unsigned, with the given ID.
fn forged(id: &str) -> String {
    let mut forged = template();
    forged.assertion_id = id.to_owned();
    forged.name_id = "root@acme.test".to_owned();
    forged.attributes = vec![("email".into(), vec!["root@acme.test".into()])];
    forged.assertion()
}

/// The legitimate signed assertion and the response it came in.
fn legitimate() -> (ResponseTemplate, String) {
    let template = template();
    let signed = idp().sign(&template.assertion(), &template.assertion_id);
    (template, signed)
}

#[test]
fn xsw_forged_assertion_before_the_signed_one_is_refused() {
    // XSW3: the forged assertion comes first, the signed original after it.
    let (template, signed) = legitimate();
    refused(&template.response(&format!("{}{signed}", forged("_forged"))), "expected exactly one Assertion");
    // Same, but the forged assertion reuses the signed one's ID.
    refused(&template.response(&format!("{}{signed}", forged(&template.assertion_id))), "share an ID");
}

#[test]
fn xsw_signed_assertion_nested_in_the_forged_one_is_refused() {
    // XSW4: the original hides inside the forged assertion.
    let (template, signed) = legitimate();
    for (id, reason) in [("_forged", "expected exactly one Assertion"), (template.assertion_id.as_str(), "share an ID")]
    {
        let wrapped = forged(id).replacen("</saml:Assertion>", &format!("{signed}</saml:Assertion>"), 1);
        refused(&template.response(&wrapped), reason);
    }
}

#[test]
fn xsw_copied_signature_on_the_forged_assertion_is_refused() {
    // XSW5/XSW7-like: the forged assertion carries the original's signature
    // (which references the original's ID) and the original moves into
    // Extensions.
    let (template, signed) = legitimate();
    let signature = &signed[signed.find("<ds:Signature").unwrap()..signed.find("</ds:Signature>").unwrap() + 15];
    let forged = forged("_forged").replacen("</saml:Issuer>", &format!("</saml:Issuer>{signature}"), 1);
    let xml = template.response(&forged).replacen(
        "<samlp:Status>",
        &format!("<samlp:Extensions>{signed}</samlp:Extensions><samlp:Status>"),
        1,
    );
    refused(&xml, "expected exactly one Assertion");
    // Without the original anywhere, the copied signature points elsewhere.
    refused(&template.response(&forged), "does not point at the element holding the signature");
}

#[test]
fn xsw_original_inside_the_signature_object_is_refused() {
    // XSW6/XSW8: the original sits inside ds:Object of the forged
    // assertion's signature.
    let (template, signed) = legitimate();
    let start = signed.find("<ds:Signature").unwrap();
    let end = signed.find("</ds:Signature>").unwrap();
    let signature = format!("{}<ds:Object>{signed}</ds:Object></ds:Signature>", &signed[start..end]);
    for (id, reason) in [("_forged", "expected exactly one Assertion"), (template.assertion_id.as_str(), "share an ID")]
    {
        let forged = forged(id).replacen("</saml:Issuer>", &format!("</saml:Issuer>{signature}"), 1);
        refused(&template.response(&forged), reason);
    }
}

#[test]
fn xsw_wrapped_signed_response_is_refused() {
    // XSW1/XSW2: a forged response wraps the signed original response.
    let template = template();
    let original = template.signed_response(idp());
    let mut evil = template.clone();
    evil.response_id = "_evil".into();
    let forged = forged("_forged");
    let xml = evil.response(&forged).replacen("<samlp:Status>", &format!("{original}<samlp:Status>"), 1);
    refused(&xml, "contain another");
}

#[test]
fn comments_in_the_name_id_are_refused() {
    // The attacker owns ada@acme.test.evil.test and splits it with a comment
    // that canonicalization drops, hoping the SP reads only "ada@acme.test".
    let mut template = template();
    template.name_id = "ada@acme.test.evil.test".into();
    let xml =
        template.signed_assertion(idp()).replacen(">ada@acme.test.evil.test<", ">ada@acme.test<!---->.evil.test<", 1);
    refused(&xml, "comments and processing instructions are not accepted");
}

#[test]
fn expired_assertions_are_refused() {
    let mut template = template();
    template.issued_at = Utc::now() - Duration::minutes(8);
    refused(&template.signed_assertion(idp()), "has expired");
    template.issued_at = Utc::now() - Duration::hours(2);
    template.lifetime = Duration::hours(4);
    refused(&template.signed_assertion(idp()), "too old");
}

#[test]
fn assertions_from_the_future_are_refused() {
    let mut template = template();
    template.issued_at = Utc::now() + Duration::minutes(5);
    refused(&template.signed_assertion(idp()), "issued in the future");
}

#[test]
fn skew_within_a_minute_is_tolerated() {
    let mut template = template();
    template.issued_at = Utc::now() + Duration::seconds(30);
    verify(&template.signed_assertion(idp())).unwrap();
}

#[test]
fn wrong_audiences_are_refused() {
    let mut template = template();
    template.audience = "https://other-sp.test".into();
    refused(&template.signed_assertion(idp()), "another audience");
}

#[test]
fn wrong_recipients_and_destinations_are_refused() {
    let mut template = template();
    template.recipient = "https://evil.test/acs".into();
    refused(&template.signed_assertion(idp()), "another Recipient");
    let mut template = self::template();
    template.destination = "https://evil.test/acs".into();
    refused(&template.signed_response(idp()), "another Destination");
}

#[test]
fn responses_to_other_requests_are_refused() {
    let mut template = template();
    template.in_response_to = Some("_someone-elses".into());
    refused(&template.signed_assertion(idp()), "answers a different request");
    template.in_response_to = None;
    refused(&template.signed_assertion(idp()), "does not say which request it answers");
}

#[test]
fn unsolicited_responses_verify_only_without_a_request() {
    let template = ResponseTemplate::new(idp(), SP, ACS, None);
    let certs = [idp().certificate.clone()];
    let unsolicited = Expected { request_id: None, ..expected(&certs) };
    verify_response(&template.signed_assertion(idp()), &unsolicited).unwrap();
    // A solicited response cannot be replayed as an unsolicited one.
    refused(&template.signed_assertion(idp()), "does not say which request it answers");
    let solicited = self::template().signed_assertion(idp());
    let err = verify_response(&solicited, &unsolicited).unwrap_err();
    assert!(err.to_string().contains("did not send"), "{err}");
}

#[test]
fn other_issuers_are_refused() {
    let mut template = template();
    template.issuer = "https://evil.test".into();
    refused(&template.signed_assertion(idp()), "another issuer");
}

#[test]
fn failed_statuses_are_reported() {
    let template = template();
    let xml = template.signed_assertion(idp()).replacen(
        r#"<samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/>"#,
        r#"<samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Responder"><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:AuthnFailed"/></samlp:StatusCode>"#,
        1,
    );
    assert!(matches!(verify(&xml), Err(SamlError::Status(code)) if code == "AuthnFailed"));
}

#[test]
fn transient_name_ids_are_refused() {
    let mut template = template();
    template.name_id_format = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient".into();
    refused(&template.signed_assertion(idp()), "transient");
}

#[test]
fn dtds_and_entities_are_refused() {
    let template = template();
    let signed = template.signed_assertion(idp());
    let entity = format!(r#"<!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]>{signed}"#);
    refused(&entity, "malformed");
    let laughs = r#"<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">]><samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol">&lol2;</samlp:Response>"#;
    refused(laughs, "malformed");
}

#[test]
fn encrypted_assertions_are_refused() {
    let template = template();
    let xml = template.response(r#"<saml:EncryptedAssertion><x/></saml:EncryptedAssertion>"#);
    refused(&xml, "encrypted assertions are not supported");
}

#[test]
fn weak_signature_algorithms_are_refused() {
    let xml = template().signed_assertion(idp()).replacen(
        "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
        "http://www.w3.org/2000/09/xmldsig#rsa-sha1",
        1,
    );
    refused(&xml, "signature method http://www.w3.org/2000/09/xmldsig#rsa-sha1 is not accepted");
}

#[test]
fn oversized_responses_are_refused() {
    let huge = "A".repeat(carrack_saml::MAX_RESPONSE_BYTES + 1);
    assert!(decode_response(&huge).unwrap_err().to_string().contains("larger than"));
    let xml = template().signed_assertion(idp());
    assert_eq!(decode_response(&encode(&xml)).unwrap(), xml);
}

#[test]
fn metadata_names_the_redirect_endpoint_and_signing_keys() {
    let metadata = parse_idp_metadata(&idp().metadata(&[])).unwrap();
    assert_eq!(metadata.entity_id, "https://idp.test");
    assert_eq!(metadata.sso_url, "https://idp.test/sso");
    assert_eq!(metadata.certificates, [idp().certificate.clone()]);
    let wrapped = format!(
        r#"<md:EntitiesDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata">{}</md:EntitiesDescriptor>"#,
        idp().metadata(&[]).trim_start_matches(r#"<?xml version="1.0"?>"#)
    );
    assert_eq!(parse_idp_metadata(&wrapped).unwrap().entity_id, "https://idp.test");
    assert!(parse_idp_metadata("<html/>").is_err());
    let no_keys = idp().metadata(&[]).replace("use=\"signing\"", "use=\"encryption\"");
    assert!(parse_idp_metadata(&no_keys).unwrap_err().to_string().contains("no signing certificate"));
}

#[test]
fn authn_requests_are_deflated_into_the_redirect() {
    let sp = ServiceProvider { entity_id: SP.into(), acs_url: ACS.into() };
    let request = authn_request(&sp, "https://idp.test/sso?tenant=1", "relay").unwrap();
    let pairs: std::collections::HashMap<_, _> = request.url.query_pairs().into_owned().collect();
    assert_eq!((pairs["tenant"].as_str(), pairs["RelayState"].as_str()), ("1", "relay"));
    let deflated = B64.decode(&pairs["SAMLRequest"]).unwrap();
    let xml = String::from_utf8(miniz_oxide::inflate::decompress_to_vec(&deflated).unwrap()).unwrap();
    assert!(xml.contains(&format!(r#"ID="{}""#, request.id)), "{xml}");
    assert!(xml.contains(&format!(r#"AssertionConsumerServiceURL="{ACS}""#)));
    assert!(xml.contains(&format!("<saml:Issuer>{SP}</saml:Issuer>")));
    assert!(sp.metadata().contains(&format!(r#"Location="{ACS}""#)));
}
