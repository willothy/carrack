//! A company with a SAML IdP at the test cloud, and signing in through it.

use carrack_saml::testing::{ResponseTemplate, TestIdp, encode};
use reqwest::{Method, StatusCode};
use serde_json::json;
use url::Url;

use super::{Browser, TestCloud};

/// A company owned by `token`'s user, with `idp` as its SAML IdP and a
/// verified acme.test.
pub async fn saml_company(cloud: &TestCloud, token: &str, idp: &TestIdp) -> String {
    let (status, company) = cloud.api(Method::POST, "/v1/companies", token, Some(json!({ "name": "Acme" }))).await;
    assert_eq!(status, StatusCode::CREATED);
    let id = company["id"].as_str().unwrap().to_owned();
    let sso = json!({ "protocol": "saml", "metadata_xml": idp.metadata(&[]), "domains": ["acme.test"] });
    let (status, company) = cloud.api(Method::PUT, &format!("/v1/companies/{id}/sso"), token, Some(sso)).await;
    assert_eq!(status, StatusCode::OK, "{company}");
    assert_eq!(company["sso"]["protocol"], "saml");
    assert_eq!(company["sso"]["acs_url"], format!("{}/login/saml/{id}/acs", cloud.url));
    let value = company["domains"][0]["txt_record"]["value"].as_str().unwrap().to_owned();
    cloud.dns.lock().await.insert("_carrack-verification.acme.test".into(), vec![value]);
    let (status, _) =
        cloud.api(Method::POST, &format!("/v1/companies/{id}/domains/acme.test/verify"), token, None).await;
    assert_eq!(status, StatusCode::OK);
    id
}

/// Starts company SSO for `email`; returns the RelayState and request ID.
pub async fn start(cloud: &TestCloud, browser: &mut Browser, email: &str) -> (String, String) {
    let response = browser.post_form(&format!("{}/login/sso", cloud.url), &[("email", email)]).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER, "{}", response.text().await.unwrap());
    let location = Url::parse(response.headers()["location"].to_str().unwrap()).unwrap();
    let params: std::collections::HashMap<_, _> = location.query_pairs().into_owned().collect();
    let deflated = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, &params["SAMLRequest"]).unwrap();
    let request = String::from_utf8(miniz_oxide::inflate::decompress_to_vec(&deflated).unwrap()).unwrap();
    let id = request.split("ID=\"").nth(1).unwrap().split('"').next().unwrap().to_owned();
    (params["RelayState"].clone(), id)
}

pub fn response_for(cloud: &TestCloud, idp: &TestIdp, company: &str, request: Option<&str>, email: &str) -> String {
    let sp = format!("{}/login/saml/{company}/metadata", cloud.url);
    let acs = format!("{}/login/saml/{company}/acs", cloud.url);
    let mut template = ResponseTemplate::new(idp, &sp, &acs, request);
    template.name_id = format!("sub-{email}");
    template.name_id_format = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent".into();
    template.attributes = vec![("email".into(), vec![email.into()]), ("name".into(), vec!["Someone".into()])];
    template.signed_assertion(idp)
}

pub async fn post(
    cloud: &TestCloud,
    browser: &mut Browser,
    company: &str,
    xml: &str,
    relay: Option<&str>,
) -> reqwest::Response {
    let encoded = encode(xml);
    let mut form = vec![("SAMLResponse", encoded.as_str())];
    form.extend(relay.map(|r| ("RelayState", r)));
    browser.post_form(&format!("{}/login/saml/{company}/acs", cloud.url), &form).await
}

/// Signs `browser` in through the company's SAML IdP as `email`.
pub async fn sign_in(
    cloud: &TestCloud,
    browser: &mut Browser,
    idp: &TestIdp,
    company: &str,
    email: &str,
) -> reqwest::Response {
    let (relay, request) = start(cloud, browser, email).await;
    let xml = response_for(cloud, idp, company, Some(&request), email);
    post(cloud, browser, company, &xml, Some(&relay)).await
}
