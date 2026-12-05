//! GANT-30 security review of `carrack-saml` (willothy/carrack#21). Tests named
//! for the secure behaviour fail while their finding is open; the others pin
//! defences that held.

use std::sync::OnceLock;

use carrack_saml::{
    Certificate, Expected, SamlError, decode_response,
    testing::{ResponseTemplate, TestIdp, encode},
    verify_response,
};
use chrono::Utc;

const SP: &str = "https://carrack.test/auth/acme/saml/metadata";
const ACS: &str = "https://carrack.test/auth/acme/saml/acs";
const REQUEST: &str = "_request-1";
const ASSERTION_NS: &str = "urn:oasis:names:tc:SAML:2.0:assertion";

fn idp() -> &'static TestIdp {
    static IDP: OnceLock<TestIdp> = OnceLock::new();
    IDP.get_or_init(|| TestIdp::rsa("https://idp.test"))
}

fn verify(xml: &str) -> Result<carrack_saml::Assertion, SamlError> {
    let certs: [Certificate; 1] = [idp().certificate.clone()];
    let expected = Expected {
        sp_entity_id: SP,
        acs_url: ACS,
        idp_entity_id: "https://idp.test",
        certificates: &certs,
        request_id: Some(REQUEST),
        now: Utc::now(),
    };
    verify_response(xml, &expected)
}

/// An assertion in the default namespace, as Entra ID and AD FS write them
/// (`<Assertion xmlns="urn:oasis:names:tc:SAML:2.0:assertion">`).
fn default_namespace_assertion(template: &ResponseTemplate) -> String {
    template.assertion().replace("<saml:", "<").replace("</saml:", "</").replacen(
        &format!(r#"xmlns:saml="{ASSERTION_NS}""#),
        &format!(r#"xmlns="{ASSERTION_NS}""#),
        1,
    )
}

/// Finding 3: roxmltree accepts an element that declares the default
/// namespace twice (not well-formed XML). The parser puts the element in the
/// first namespace; `c14n` renders the last one it collects. Declaring
/// `xmlns="urn:evil" xmlns="<the inherited default>"` on any unprefixed
/// element therefore leaves the canonical bytes, and so the signature,
/// unchanged while moving the element out of the SAML namespace: it vanishes
/// from everything `verify_response` reads.
#[test]
fn duplicate_default_namespace_declarations_are_refused() {
    let mut template = ResponseTemplate::new(idp(), SP, ACS, Some(REQUEST));
    template.name_id = "a1b2c3".into();
    template.name_id_format = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent".into();
    template.attributes = vec![
        ("email".into(), vec!["ada@acme.test".into()]),
        ("mail".into(), vec!["root@acme.test".into()]),
        ("groups".into(), vec!["readers".into()]),
    ];
    let signed = idp().sign(&default_namespace_assertion(&template), &template.assertion_id);
    let response = template.response(&signed);
    let honest = verify(&response).unwrap();
    assert_eq!(honest.email(None).as_deref(), Some("ada@acme.test"));

    let hidden = response.replacen(
        r#"<Attribute Name="email">"#,
        &format!(r#"<Attribute xmlns="urn:evil" xmlns="{ASSERTION_NS}" Name="email">"#),
        1,
    );
    match verify(&hidden) {
        Err(err) => assert!(err.to_string().contains("malformed") || err.to_string().contains("namespace"), "{err}"),
        Ok(assertion) => panic!(
            "the signature still verified with the signed email attribute hidden: email is now {:?}, attributes {:?}",
            assertion.email(None),
            assertion.attributes.iter().map(|a| a.name.as_str()).collect::<Vec<_>>()
        ),
    }
}

/// Defence that held: the same trick on a prefixed element is refused by
/// the parser (`namespace 'saml' is already defined`).
#[test]
fn duplicate_prefixed_declarations_are_refused() {
    let template = ResponseTemplate::new(idp(), SP, ACS, Some(REQUEST));
    let response = template.signed_assertion(idp());
    let edited = response.replacen(
        r#"<saml:Attribute Name="email">"#,
        &format!(r#"<saml:Attribute xmlns:saml="urn:evil" xmlns:saml="{ASSERTION_NS}" Name="email">"#),
        1,
    );
    assert!(verify(&edited).is_err());
}

/// Defences that held: Reference URI forms, extra references and transforms,
/// weak or mismatched algorithms, and keys carried in the document.
#[test]
fn signature_shapes_other_than_the_one_accepted_are_refused() {
    let template = ResponseTemplate::new(idp(), SP, ACS, Some(REQUEST));
    let response = template.signed_assertion(idp());
    let id = &template.assertion_id;
    let edits: Vec<(&str, String, String)> = vec![
        ("empty URI", format!(r##"URI="#{id}""##), r#"URI="""#.into()),
        ("xpointer", format!(r##"URI="#{id}""##), format!(r##"URI="#xpointer(id('{id}'))""##)),
        ("xpointer root", format!(r##"URI="#{id}""##), r##"URI="#xpointer(/)""##.into()),
        (
            "xpath transform",
            r#"<ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>"#.into(),
            r#"<ds:Transform Algorithm="http://www.w3.org/TR/1999/REC-xpath-19991116"><ds:XPath>1</ds:XPath></ds:Transform>"#.into(),
        ),
        (
            "c14n with comments",
            r#"<ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>"#.into(),
            r#"<ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#WithComments"/>"#.into(),
        ),
        (
            "inclusive c14n",
            r#"<ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>"#.into(),
            r#"<ds:CanonicalizationMethod Algorithm="http://www.w3.org/TR/2001/REC-xml-c14n-20010315"/>"#.into(),
        ),
        (
            "sha1 digest",
            "http://www.w3.org/2001/04/xmlenc#sha256".into(),
            "http://www.w3.org/2000/09/xmldsig#sha1".into(),
        ),
        (
            "rsa-sha1",
            "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256".into(),
            "http://www.w3.org/2000/09/xmldsig#rsa-sha1".into(),
        ),
        (
            "hmac",
            "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256".into(),
            "http://www.w3.org/2000/09/xmldsig#hmac-sha1".into(),
        ),
        (
            "ecdsa method with an RSA key",
            "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256".into(),
            "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256".into(),
        ),
        ("an Object", "</ds:KeyInfo>".into(), "</ds:KeyInfo><ds:Object/>".into()),
    ];
    for (what, from, to) in edits {
        assert!(response.contains(&from), "{what}: template changed");
        let edited = response.replacen(&from, &to, 1);
        assert!(verify(&edited).is_err(), "{what} was accepted");
    }
    // A second Reference.
    let reference_end = response.find("</ds:Reference>").unwrap() + "</ds:Reference>".len();
    let reference_start = response.find("<ds:Reference ").unwrap();
    let doubled = format!(
        "{}{}{}",
        &response[..reference_end],
        &response[reference_start..reference_end],
        &response[reference_end..]
    );
    assert!(verify(&doubled).is_err(), "two references were accepted");

    // A response re-signed by another key that carries its own certificate.
    let attacker = TestIdp::rsa("https://idp.test");
    let mut forged = template.clone();
    forged.name_id = "root@acme.test".into();
    let err = verify(&forged.signed_assertion(&attacker)).unwrap_err();
    assert!(err.to_string().contains("configured IdP certificate"), "{err}");
}

/// Defence that held: an unsigned assertion inside a signed response's
/// unsigned sibling, and a signed response wrapped in an unsigned one.
#[test]
fn signed_and_unsigned_mixtures_are_refused() {
    let template = ResponseTemplate::new(idp(), SP, ACS, Some(REQUEST));
    let signed_response = template.signed_response(idp());
    let mut forged = template.clone();
    forged.name_id = "root@acme.test".into();
    // The forged assertion appended after a signed response's Status.
    let edited = signed_response.replacen("<saml:Assertion", &format!("{}<saml:Assertion", forged.assertion()), 1);
    assert!(verify(&edited).is_err());
    // A signed assertion with an unsigned response wrapper whose ID collides
    // with the assertion's.
    let mut collide = template.clone();
    collide.response_id = template.assertion_id.clone();
    assert!(verify(&collide.signed_assertion(idp())).is_err());
}

/// Defence that held: random corruption of a signed response never panics.
#[test]
fn corrupted_responses_never_panic() {
    let template = ResponseTemplate::new(idp(), SP, ACS, Some(REQUEST));
    let base = template.signed_assertion(idp()).into_bytes();
    let alphabet: &[u8] = b"<>/=\"' &;#x:-!?[]CDATAxmlnsIDsaml\x00\xff\xc3\xa9\r\n\t";
    let mut seed = 0x2545_f491_4f6c_dd1du64;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    for _ in 0..20_000 {
        let mut doc = base.clone();
        for _ in 0..(next() % 8 + 1) {
            let at = (next() as usize) % doc.len();
            match next() % 3 {
                0 => doc[at] = alphabet[(next() as usize) % alphabet.len()],
                1 => doc.insert(at, alphabet[(next() as usize) % alphabet.len()]),
                _ => {
                    doc.remove(at);
                }
            }
        }
        let encoded = encode(&String::from_utf8_lossy(&doc));
        if let Ok(xml) = decode_response(&encoded) {
            let outcome = std::panic::catch_unwind(|| verify(&xml).is_ok());
            assert!(outcome.is_ok(), "panicked on {xml}");
        }
    }
}

/// Note for finding 7: email addresses are compared byte for byte after an
/// ASCII-only lowercase, so these are all accepted and are all distinct from
/// `ada@acme.test` (a trailing dot also escapes domain matches).
#[test]
fn email_lookalikes_are_distinct_addresses() {
    for lookalike in
        ["ada@acme.test\u{200b}", "ada@acme.test.", "ada@ａcme.test", "ada@аcme.test", "ADA@ACME.TEST\u{2060}"]
    {
        let mut template = ResponseTemplate::new(idp(), SP, ACS, Some(REQUEST));
        template.attributes = vec![("email".into(), vec![lookalike.into()])];
        let email = verify(&template.signed_assertion(idp())).unwrap().email(None);
        assert!(email.as_deref().is_some_and(|e| e != "ada@acme.test"), "{lookalike:?} -> {email:?}");
    }
}
