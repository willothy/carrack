//! A signing identity provider and response templates, for tests of SAML
//! service providers. Keys are generated per process; nothing here is for
//! production.

use std::{str::FromStr, time::Duration as StdDuration};

use base64::{Engine, engine::general_purpose::STANDARD as B64};
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use rsa::signature::{SignatureEncoding, Signer};
use sha2::{Digest, Sha256};
use x509_cert::{
    builder::{Builder, CertificateBuilder, profile},
    der::Encode,
    name::Name,
    serial_number::SerialNumber,
    spki::SubjectPublicKeyInfoOwned,
    time::Validity,
};

use crate::{
    ASSERTION_NS, Certificate, DSIG_NS, HTTP_POST, HTTP_REDIRECT, METADATA_NS, PROTOCOL_NS, c14n,
    xml::{escape, is, parse},
};

enum Key {
    Rsa(Box<rsa::pkcs1v15::SigningKey<Sha256>>),
    P256(p256::ecdsa::SigningKey),
}

/// An IdP that signs with its own key.
pub struct TestIdp {
    key: Key,
    pub certificate: Certificate,
    pub entity_id: String,
    pub sso_url: String,
}

fn self_signed<S, Sig>(name: &str, signer: &S, spki: SubjectPublicKeyInfoOwned) -> Certificate
where
    S: rsa::signature::Keypair + x509_cert::spki::DynSignatureAlgorithmIdentifier + Signer<Sig>,
    S::VerifyingKey: x509_cert::spki::EncodePublicKey,
    Sig: x509_cert::spki::SignatureBitStringEncoding,
{
    let subject =
        Name::from_str(&format!("CN={},O=Carrack Test,C=US", name.replace(|c: char| !c.is_ascii_alphanumeric(), " ")))
            .expect("a valid name");
    let profile = profile::cabf::Root::new(false, subject).expect("a root profile");
    let validity = Validity::from_now(StdDuration::from_secs(10 * 365 * 86_400)).expect("a validity");
    let builder = CertificateBuilder::new(profile, SerialNumber::from(1u32), validity, spki).expect("a builder");
    let cert = builder.build::<_, Sig>(signer).expect("a certificate");
    Certificate::from_der(&cert.to_der().expect("DER")).expect("a usable certificate")
}

impl TestIdp {
    /// An IdP with a fresh 2048-bit RSA key, signing with RSA-SHA256.
    pub fn rsa(entity_id: &str) -> Self {
        let private = rsa::PrivateKey::new(&mut rand_core::UnwrapErr(getrandom::SysRng), 2048).expect("an RSA key");
        let signer = rsa::pkcs1v15::SigningKey::<Sha256>::new(private);
        let spki =
            SubjectPublicKeyInfoOwned::from_key(&rsa::signature::Keypair::verifying_key(&signer)).expect("an SPKI");
        let certificate = self_signed::<_, rsa::pkcs1v15::Signature>(entity_id, &signer, spki);
        Self::new(Key::Rsa(Box::new(signer)), certificate, entity_id)
    }

    /// An IdP with a fresh P-256 key, signing with ECDSA-SHA256.
    pub fn p256(entity_id: &str) -> Self {
        let mut bytes = [0u8; 32];
        let signer = loop {
            getrandom::fill(&mut bytes).expect("random bytes");
            if let Ok(key) = p256::ecdsa::SigningKey::from_slice(&bytes) {
                break key;
            }
        };
        let spki = SubjectPublicKeyInfoOwned::from_key(signer.verifying_key()).expect("an SPKI");
        let certificate = self_signed::<_, p256::ecdsa::DerSignature>(entity_id, &signer, spki);
        Self::new(Key::P256(signer), certificate, entity_id)
    }

    fn new(key: Key, certificate: Certificate, entity_id: &str) -> Self {
        Self { key, certificate, entity_id: entity_id.to_owned(), sso_url: format!("{entity_id}/sso") }
    }

    /// Metadata listing this IdP's certificate and `extra` certificates (a
    /// rollover).
    pub fn metadata(&self, extra: &[&Certificate]) -> String {
        let keys: String = std::iter::once(&self.certificate)
            .chain(extra.iter().copied())
            .map(|cert| {
                format!(
                    r#"<md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>"#,
                    cert.to_base64()
                )
            })
            .collect();
        format!(
            r#"<?xml version="1.0"?>
<md:EntityDescriptor xmlns:md="{METADATA_NS}" xmlns:ds="{DSIG_NS}" entityID="{entity}">
  <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    {keys}
    <md:SingleSignOnService Binding="{HTTP_POST}" Location="{sso}/post"/>
    <md:SingleSignOnService Binding="{HTTP_REDIRECT}" Location="{sso}"/>
  </md:IDPSSODescriptor>
</md:EntityDescriptor>"#,
            entity = escape(&self.entity_id),
            sso = escape(&self.sso_url),
        )
    }

    fn sign_bytes(&self, message: &[u8]) -> (&'static str, Vec<u8>) {
        match &self.key {
            Key::Rsa(key) => ("http://www.w3.org/2001/04/xmldsig-more#rsa-sha256", key.sign(message).to_vec()),
            Key::P256(key) => {
                let signature: p256::ecdsa::Signature = key.sign(message);
                ("http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256", signature.to_bytes().to_vec())
            }
        }
    }

    /// Adds an enveloped signature to the element whose `ID` is `id`,
    /// right after its `Issuer`, as IdPs place it.
    pub fn sign(&self, xml: &str, id: &str) -> String {
        let algorithm = match self.key {
            Key::Rsa(_) => "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
            Key::P256(_) => "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256",
        };
        let template = format!(
            r##"<ds:Signature xmlns:ds="{DSIG_NS}"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="{algorithm}"/><ds:Reference URI="#{id}"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>@@DIGEST@@</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>@@SIGNATURE@@</ds:SignatureValue><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{cert}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></ds:Signature>"##,
            cert = self.certificate.to_base64(),
        );
        let at = {
            let doc = parse(xml, 100_000).expect("XML to sign");
            let element = find(&doc, id);
            let issuer =
                element.children().find(|c| is(*c, ASSERTION_NS, "Issuer")).expect("the signed element has an Issuer");
            issuer.range().end
        };
        let with_template = format!("{}{template}{}", &xml[..at], &xml[at..]);
        let digest = {
            let doc = parse(&with_template, 100_000).expect("XML to sign");
            let element = find(&doc, id);
            let signature = signature_child(element);
            B64.encode(Sha256::digest(c14n::canonicalize(element, Some(signature), &[]).expect("c14n")))
        };
        let with_digest = with_template.replacen("@@DIGEST@@", &digest, 1);
        let value = {
            let doc = parse(&with_digest, 100_000).expect("XML to sign");
            let info = signature_child(find(&doc, id)).first_element_child().expect("SignedInfo");
            let (_, value) = self.sign_bytes(&c14n::canonicalize(info, None, &[]).expect("c14n"));
            B64.encode(value)
        };
        with_digest.replacen("@@SIGNATURE@@", &value, 1)
    }
}

fn find<'a, 'i>(doc: &'a roxmltree::Document<'i>, id: &str) -> roxmltree::Node<'a, 'i> {
    doc.descendants().find(|n| n.attribute("ID") == Some(id)).expect("an element with the ID")
}

fn signature_child<'a, 'i>(element: roxmltree::Node<'a, 'i>) -> roxmltree::Node<'a, 'i> {
    element
        .children()
        .find(|c| is(*c, DSIG_NS, "Signature") && c.descendants().any(|d| d.text() == Some("@@SIGNATURE@@")))
        .or_else(|| element.children().find(|c| is(*c, DSIG_NS, "Signature")))
        .expect("the signature just added")
}

fn time(at: DateTime<Utc>) -> String {
    at.to_rfc3339_opts(SecondsFormat::Millis, true)
}

/// The parts of a typical Response, to render and then sign.
#[derive(Clone, Debug)]
pub struct ResponseTemplate {
    pub response_id: String,
    pub assertion_id: String,
    pub issuer: String,
    pub destination: String,
    pub recipient: String,
    pub audience: String,
    pub in_response_to: Option<String>,
    pub name_id: String,
    pub name_id_format: String,
    pub issued_at: DateTime<Utc>,
    pub lifetime: Duration,
    /// Attribute name and values.
    pub attributes: Vec<(String, Vec<String>)>,
}

impl ResponseTemplate {
    pub fn new(idp: &TestIdp, sp_entity_id: &str, acs_url: &str, request_id: Option<&str>) -> Self {
        Self {
            response_id: format!("_r{}", hex::encode(rand::random::<[u8; 12]>())),
            assertion_id: format!("_a{}", hex::encode(rand::random::<[u8; 12]>())),
            issuer: idp.entity_id.clone(),
            destination: acs_url.to_owned(),
            recipient: acs_url.to_owned(),
            audience: sp_entity_id.to_owned(),
            in_response_to: request_id.map(str::to_owned),
            name_id: "ada@acme.test".to_owned(),
            name_id_format: "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress".to_owned(),
            issued_at: Utc::now(),
            lifetime: Duration::minutes(5),
            attributes: vec![
                ("email".to_owned(), vec!["ada@acme.test".to_owned()]),
                ("name".to_owned(), vec!["Ada Lovelace".to_owned()]),
                ("groups".to_owned(), vec!["engineering".to_owned(), "admins".to_owned()]),
            ],
        }
    }

    /// The assertion alone.
    pub fn assertion(&self) -> String {
        let in_response_to =
            self.in_response_to.as_ref().map(|id| format!(r#" InResponseTo="{}""#, escape(id))).unwrap_or_default();
        let until = time(self.issued_at + self.lifetime);
        let attributes: String = self
            .attributes
            .iter()
            .map(|(name, values)| {
                let values: String = values
                    .iter()
                    .map(|v| {
                        format!(r#"<saml:AttributeValue xsi:type="xs:string">{}</saml:AttributeValue>"#, escape(v))
                    })
                    .collect();
                format!(r#"<saml:Attribute Name="{}">{values}</saml:Attribute>"#, escape(name))
            })
            .collect();
        format!(
            r#"<saml:Assertion xmlns:saml="{ASSERTION_NS}" xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" ID="{id}" Version="2.0" IssueInstant="{issued}"><saml:Issuer>{issuer}</saml:Issuer><saml:Subject><saml:NameID Format="{format}">{name_id}</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData{in_response_to} NotOnOrAfter="{until}" Recipient="{recipient}"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore="{issued}" NotOnOrAfter="{until}"><saml:AudienceRestriction><saml:Audience>{audience}</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AuthnStatement AuthnInstant="{issued}" SessionIndex="_s1"><saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement><saml:AttributeStatement>{attributes}</saml:AttributeStatement></saml:Assertion>"#,
            id = escape(&self.assertion_id),
            issued = time(self.issued_at),
            issuer = escape(&self.issuer),
            format = escape(&self.name_id_format),
            name_id = escape(&self.name_id),
            recipient = escape(&self.recipient),
            audience = escape(&self.audience),
        )
    }

    /// A Response around `assertion` (which may already be signed).
    pub fn response(&self, assertion: &str) -> String {
        let in_response_to =
            self.in_response_to.as_ref().map(|id| format!(r#" InResponseTo="{}""#, escape(id))).unwrap_or_default();
        format!(
            r#"<samlp:Response xmlns:samlp="{PROTOCOL_NS}" xmlns:saml="{ASSERTION_NS}" ID="{id}" Version="2.0" IssueInstant="{issued}" Destination="{destination}"{in_response_to}><saml:Issuer>{issuer}</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>{assertion}</samlp:Response>"#,
            id = escape(&self.response_id),
            issued = time(self.issued_at),
            destination = escape(&self.destination),
            issuer = escape(&self.issuer),
        )
    }

    /// A response whose assertion `idp` signed.
    pub fn signed_assertion(&self, idp: &TestIdp) -> String {
        self.response(&idp.sign(&self.assertion(), &self.assertion_id))
    }

    /// A response `idp` signed as a whole (the assertion unsigned).
    pub fn signed_response(&self, idp: &TestIdp) -> String {
        idp.sign(&self.response(&self.assertion()), &self.response_id)
    }
}

/// Base64, as the HTTP-POST binding carries a response.
pub fn encode(xml: &str) -> String {
    B64.encode(xml)
}

/// GANT-30 differential harness: the octets this crate digests for the
/// element whose `ID` is `id` (without its `ds:Signature` child, with the
/// reference transform's PrefixList) and signs for that signature's
/// `SignedInfo` (with the CanonicalizationMethod's PrefixList).
pub fn canonical_forms(xml: &str, id: &str) -> (Vec<u8>, Vec<u8>) {
    let doc = parse(xml, 1_000_000).expect("XML");
    let element = find(&doc, id);
    let signature = element.children().find(|c| is(*c, DSIG_NS, "Signature")).expect("a Signature child");
    let prefixes = |node: roxmltree::Node| -> Vec<String> {
        node.children()
            .filter(|c| c.is_element() && c.tag_name().name() == "InclusiveNamespaces")
            .flat_map(|c| {
                c.attribute("PrefixList").unwrap_or_default().split_whitespace().map(str::to_owned).collect::<Vec<_>>()
            })
            .collect()
    };
    let info = signature.children().find(|c| is(*c, DSIG_NS, "SignedInfo")).expect("SignedInfo");
    let method = info.children().find(|c| is(*c, DSIG_NS, "CanonicalizationMethod")).expect("method");
    let transform = info.descendants().rfind(|c| is(*c, DSIG_NS, "Transform")).expect("a transform");
    let reference = c14n::canonicalize(element, Some(signature), &prefixes(transform)).expect("c14n");
    let signed_info = c14n::canonicalize(info, None, &prefixes(method)).expect("c14n");
    (reference, signed_info)
}

/// GANT-30 differential harness: verifies the enveloped signature of the
/// element whose `ID` is `id` exactly as a response's would be.
pub fn verify_enveloped(xml: &str, id: &str, certificates: &[Certificate]) -> crate::Result<()> {
    let doc = parse(xml, 1_000_000)?;
    let element = find(&doc, id);
    let signature = element.children().find(|c| is(*c, DSIG_NS, "Signature")).expect("a Signature child");
    crate::dsig::verify(element, signature, certificates)
}
