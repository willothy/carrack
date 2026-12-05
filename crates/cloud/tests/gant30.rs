//! GANT-30 security review of company SAML (willothy/carrack#21). Each test
//! asserts the secure behaviour, so it fails while the finding is open.

mod support;

use carrack_saml::testing::{ResponseTemplate, TestIdp, encode};
use reqwest::{Method, StatusCode};
use serde_json::json;
use support::{Browser, Options, TestCloud};
use url::Url;

async fn saml_company(cloud: &TestCloud, token: &str, idp: &TestIdp) -> String {
    let (status, company) = cloud.api(Method::POST, "/v1/companies", token, Some(json!({ "name": "Acme" }))).await;
    assert_eq!(status, StatusCode::CREATED);
    let id = company["id"].as_str().unwrap().to_owned();
    let sso = json!({ "protocol": "saml", "metadata_xml": idp.metadata(&[]), "domains": ["acme.test"] });
    let (status, company) = cloud.api(Method::PUT, &format!("/v1/companies/{id}/sso"), token, Some(sso)).await;
    assert_eq!(status, StatusCode::OK, "{company}");
    let value = company["domains"][0]["txt_record"]["value"].as_str().unwrap().to_owned();
    cloud.dns.lock().await.insert("_carrack-verification.acme.test".into(), vec![value]);
    let (status, _) =
        cloud.api(Method::POST, &format!("/v1/companies/{id}/domains/acme.test/verify"), token, None).await;
    assert_eq!(status, StatusCode::OK);
    id
}

/// Finding 4: a SAML sign-in is bound to its RelayState only, not to the
/// browser that started it. Mallory starts company SSO in her own browser,
/// signs in at the IdP, and instead of posting the response herself has the
/// victim's browser auto-submit it (a cross-site form POST). The victim's
/// browser is now signed in to Carrack Cloud as Mallory, replacing their own
/// session, and lands on whatever `return_to` Mallory chose.
#[tokio::test]
async fn a_sign_in_cannot_be_finished_in_another_browser() {
    let Some(cloud) = support::cloud(Options::default()).await else { return };
    let idp = TestIdp::rsa("https://idp.acme.test");
    let mut owner = Browser::new();
    cloud.sign_in_by_email(&mut owner, "owner@ops.test").await;
    let token = cloud.dashboard_token(&mut owner).await;
    let company = saml_company(&cloud, &token, &idp).await;

    let mut victim = Browser::new();
    cloud.sign_in_by_email(&mut victim, "victim@personal.test").await;
    let victim_cookie = victim.cookie.clone();

    let mut mallory = Browser::new();
    let response = mallory
        .post_form(&format!("{}/login/sso", cloud.url), &[("email", "mallory@acme.test"), ("return_to", "/")])
        .await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let location = Url::parse(response.headers()["location"].to_str().unwrap()).unwrap();
    let params: std::collections::HashMap<_, _> = location.query_pairs().into_owned().collect();
    let deflated = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, &params["SAMLRequest"]).unwrap();
    let request = String::from_utf8(miniz_oxide::inflate::decompress_to_vec(&deflated).unwrap()).unwrap();
    let request_id = request.split("ID=\"").nth(1).unwrap().split('"').next().unwrap().to_owned();
    let sp = format!("{}/login/saml/{company}/metadata", cloud.url);
    let acs = format!("{}/login/saml/{company}/acs", cloud.url);
    let mut template = ResponseTemplate::new(&idp, &sp, &acs, Some(&request_id));
    template.name_id = "sub-mallory".into();
    template.name_id_format = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent".into();
    template.attributes = vec![("email".into(), vec!["mallory@acme.test".into()])];
    let xml = encode(&template.signed_assertion(&idp));

    // The victim's browser submits Mallory's response.
    let response = victim.post_form(&acs, &[("SAMLResponse", &xml), ("RelayState", &params["RelayState"])]).await;
    let status = response.status();
    let victim_token = cloud.dashboard_token(&mut victim).await;
    let (_, me) = cloud.api(Method::GET, "/v1/me", &victim_token, None).await;
    assert!(
        status != StatusCode::SEE_OTHER && victim.cookie == victim_cookie,
        "the victim's browser is now signed in as {}",
        me["user"]["email"].as_str().or(me["email"].as_str()).unwrap_or("?")
    );
}
