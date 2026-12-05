//! IdP metadata in, SP metadata out.

use std::time::Duration;

use roxmltree::Node;

use crate::{
    DSIG_NS, HTTP_POST, HTTP_REDIRECT, MAX_METADATA_BYTES, METADATA_NS, Result, SamlError,
    dsig::{Certificate, key_info_certificates},
    xml::{children, escape, is, parse},
};

/// What Carrack needs from an IdP's metadata.
#[derive(Clone, Debug, PartialEq)]
pub struct IdpMetadata {
    pub entity_id: String,
    /// The SingleSignOnService for the HTTP-Redirect binding.
    pub sso_url: String,
    /// Every signing certificate, so a rollover's old and new keys both work.
    pub certificates: Vec<Certificate>,
}

/// Reads an `EntityDescriptor` with an `IDPSSODescriptor`, or an
/// `EntitiesDescriptor` holding exactly one. The metadata's own signature is
/// not checked: it comes from an administrator, by upload or from a URL they
/// chose.
pub fn parse_idp_metadata(xml: &str) -> Result<IdpMetadata> {
    if xml.len() > MAX_METADATA_BYTES {
        return Err(SamlError::Metadata(format!("larger than {MAX_METADATA_BYTES} bytes")));
    }
    let doc = parse(xml, 200_000).map_err(|e| SamlError::Metadata(e.to_string()))?;
    let root = doc.root_element();
    let entities: Vec<Node> = if is(root, METADATA_NS, "EntityDescriptor") {
        vec![root]
    } else if is(root, METADATA_NS, "EntitiesDescriptor") {
        root.descendants()
            .filter(|n| is(*n, METADATA_NS, "EntityDescriptor"))
            .filter(|n| children(*n, METADATA_NS, "IDPSSODescriptor").next().is_some())
            .collect()
    } else {
        return Err(SamlError::Metadata("the document is not SAML metadata (no EntityDescriptor)".into()));
    };
    let entity = match entities.as_slice() {
        [entity] => *entity,
        [] => return Err(SamlError::Metadata("it describes no identity provider".into())),
        _ => return Err(SamlError::Metadata("it describes several identity providers; upload just one".into())),
    };
    let entity_id = entity
        .attribute("entityID")
        .filter(|id| !id.trim().is_empty())
        .ok_or_else(|| SamlError::Metadata("the EntityDescriptor has no entityID".into()))?
        .trim()
        .to_owned();
    let mut descriptors = children(entity, METADATA_NS, "IDPSSODescriptor");
    let idp = descriptors.next().ok_or_else(|| SamlError::Metadata("it describes no identity provider".into()))?;
    if descriptors.next().is_some() {
        return Err(SamlError::Metadata("the entity has more than one IDPSSODescriptor".into()));
    }
    let sso_url = children(idp, METADATA_NS, "SingleSignOnService")
        .find(|service| service.attribute("Binding") == Some(HTTP_REDIRECT))
        .and_then(|service| service.attribute("Location"))
        .ok_or_else(|| {
            SamlError::Metadata("the IdP has no SingleSignOnService for the HTTP-Redirect binding".into())
        })?;
    let sso_url = url::Url::parse(sso_url.trim())
        .ok()
        .filter(|url| matches!(url.scheme(), "https" | "http"))
        .ok_or_else(|| SamlError::Metadata("the SingleSignOnService location is not an http(s) URL".into()))?;
    let mut certificates: Vec<Certificate> = Vec::new();
    for key in children(idp, METADATA_NS, "KeyDescriptor") {
        if key.attribute("use").is_some_and(|usage| usage != "signing") {
            continue;
        }
        for key_info in children(key, DSIG_NS, "KeyInfo") {
            for cert in key_info_certificates(key_info).map_err(|e| SamlError::Metadata(e.to_string()))? {
                if !certificates.contains(&cert) {
                    certificates.push(cert);
                }
            }
        }
    }
    if certificates.is_empty() {
        return Err(SamlError::Metadata("the IdP lists no signing certificate".into()));
    }
    Ok(IdpMetadata { entity_id, sso_url: sso_url.to_string(), certificates })
}

/// Fetches metadata from `url` through `http` (an outbound client that keeps
/// to public addresses), up to [`MAX_METADATA_BYTES`].
pub async fn fetch_metadata(http: &carrack_outbound::Client, url: &str) -> Result<String> {
    let fail = |message: String| SamlError::Fetch(message);
    let mut response = http
        .get(url)
        .map_err(|e| fail(e.to_string()))?
        .timeout(Duration::from_secs(10))
        .send()
        .await
        .map_err(|e| fail(carrack_outbound::describe(e)))?;
    if !response.status().is_success() {
        return Err(fail(format!("{url} returned {}", response.status())));
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|e| fail(carrack_outbound::describe(e)))? {
        body.extend_from_slice(&chunk);
        if body.len() > MAX_METADATA_BYTES {
            return Err(fail(format!("larger than {MAX_METADATA_BYTES} bytes")));
        }
    }
    String::from_utf8(body).map_err(|_| fail("not UTF-8".into()))
}

/// Carrack as a service provider: who it is, and where IdPs post responses.
#[derive(Clone, Debug)]
pub struct ServiceProvider {
    pub entity_id: String,
    /// The Assertion Consumer Service URL (HTTP-POST binding).
    pub acs_url: String,
}

impl ServiceProvider {
    /// SP metadata for the IdP to import. Carrack asks for signed assertions
    /// and does not sign its requests.
    pub fn metadata(&self) -> String {
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<md:EntityDescriptor xmlns:md="{METADATA_NS}" entityID="{entity}">
  <md:SPSSODescriptor AuthnRequestsSigned="false" WantAssertionsSigned="true" protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <md:NameIDFormat>urn:oasis:names:tc:SAML:2.0:nameid-format:persistent</md:NameIDFormat>
    <md:NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress</md:NameIDFormat>
    <md:AssertionConsumerService Binding="{HTTP_POST}" Location="{acs}" index="0" isDefault="true"/>
  </md:SPSSODescriptor>
</md:EntityDescriptor>
"#,
            entity = escape(&self.entity_id),
            acs = escape(&self.acs_url),
        )
    }
}
