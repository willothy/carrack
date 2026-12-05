//! A response Keycloak 26 signed (response and assertion, RSA-SHA256,
//! exclusive canonicalization by Apache Santuario), captured by
//! scripts/saml-e2e.sh with SAML_CAPTURE: an independent implementation's
//! signatures must verify, and any edit must break them.

use carrack_saml::{Expected, parse_idp_metadata, verify_response};
use chrono::{DateTime, Duration, Utc};

const METADATA: &str = include_str!("fixtures/keycloak/idp-metadata.xml");
const RESPONSE: &str = include_str!("fixtures/keycloak/response.xml");
const SP: &str = "http://localhost:5242/auth/acme/saml/metadata";
const ACS: &str = "http://localhost:5242/auth/acme/saml/acs";
const REQUEST: &str = "_a7d9457c41d958be3f357b5e35444e450be75745";

fn verify(xml: &str, now: DateTime<Utc>) -> Result<carrack_saml::Assertion, carrack_saml::SamlError> {
    let idp = parse_idp_metadata(METADATA).unwrap();
    assert_eq!(idp.entity_id, "http://localhost:8481/realms/acme");
    let expected = Expected {
        sp_entity_id: SP,
        acs_url: ACS,
        idp_entity_id: &idp.entity_id,
        certificates: &idp.certificates,
        request_id: Some(REQUEST),
        now,
    };
    verify_response(xml, &expected)
}

fn issued() -> DateTime<Utc> {
    "2026-12-05T05:01:40.201Z".parse().unwrap()
}

#[test]
fn keycloak_responses_verify() {
    let assertion = verify(RESPONSE, issued() + Duration::seconds(5)).unwrap();
    assert_eq!(assertion.name_id, "ada");
    assert_eq!(assertion.email(None).as_deref(), Some("ada@acme.test"));
    assert_eq!(assertion.display_name(None).as_deref(), Some("Ada"));
    assert_eq!(assertion.attribute("groups").unwrap(), ["engineering"]);
}

#[test]
fn edited_keycloak_responses_are_refused() {
    let now = issued() + Duration::seconds(5);
    let edited = RESPONSE.replacen(">ada@acme.test<", ">eve@acme.test<", 1);
    assert!(verify(&edited, now).unwrap_err().to_string().contains("digest does not match"));
    let later = verify(RESPONSE, issued() + Duration::hours(1)).unwrap_err();
    assert!(later.to_string().contains("expired") || later.to_string().contains("too old"), "{later}");
}
