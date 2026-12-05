//! The AuthnRequest, sent with the HTTP-Redirect binding.

use base64::{Engine, engine::general_purpose::STANDARD as B64};
use chrono::{SecondsFormat, Utc};
use url::Url;

use crate::{ASSERTION_NS, HTTP_POST, PROTOCOL_NS, Result, SamlError, ServiceProvider, xml::escape};

/// A request to sign in: its `ID`, which the response must answer in
/// `InResponseTo`, and the IdP URL to send the browser to.
#[derive(Clone, Debug)]
pub struct AuthnRequest {
    pub id: String,
    pub url: Url,
}

/// Builds an unsigned AuthnRequest for `sso_url`, deflated and encoded into
/// the URL with `relay_state`, which comes back with the response.
pub fn authn_request(sp: &ServiceProvider, sso_url: &str, relay_state: &str) -> Result<AuthnRequest> {
    let mut url = Url::parse(sso_url).map_err(|_| SamlError::Metadata("the IdP's sign-in URL is not a URL".into()))?;
    let id = format!("_{}", hex::encode(rand::random::<[u8; 20]>()));
    let xml = format!(
        r#"<samlp:AuthnRequest xmlns:samlp="{PROTOCOL_NS}" xmlns:saml="{ASSERTION_NS}" ID="{id}" Version="2.0" IssueInstant="{now}" Destination="{destination}" AssertionConsumerServiceURL="{acs}" ProtocolBinding="{HTTP_POST}"><saml:Issuer>{issuer}</saml:Issuer><samlp:NameIDPolicy AllowCreate="true"/></samlp:AuthnRequest>"#,
        now = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
        destination = escape(sso_url),
        acs = escape(&sp.acs_url),
        issuer = escape(&sp.entity_id),
    );
    let deflated = miniz_oxide::deflate::compress_to_vec(xml.as_bytes(), 6);
    url.query_pairs_mut().append_pair("SAMLRequest", &B64.encode(deflated)).append_pair("RelayState", relay_state);
    Ok(AuthnRequest { id, url })
}
