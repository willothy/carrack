//! Company SSO through a SAML IdP with Gantry Cloud as the service provider,
//! and company SSO enforcement: other sign-in methods refused for the
//! company's verified domains, and credentials from them cut off.

mod support;

use gantry_oidc::{Expected, Oidc, random_secret};
use gantry_saml::testing::{ResponseTemplate, TestIdp, encode};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use support::{Browser, Options, PRIMARY_API, PRIMARY_CLIENT, PRIMARY_SECRET, TestCloud, query};
use url::Url;

/// A company owned by `token`'s user, with `idp` as its SAML IdP and a
/// verified acme.test.
async fn saml_company(cloud: &TestCloud, token: &str, idp: &TestIdp) -> String {
    let (status, company) = cloud.api(Method::POST, "/v1/companies", token, Some(json!({ "name": "Acme" }))).await;
    assert_eq!(status, StatusCode::CREATED);
    let id = company["id"].as_str().unwrap().to_owned();
    let sso = json!({ "protocol": "saml", "metadata_xml": idp.metadata(&[]), "domains": ["acme.test"] });
    let (status, company) = cloud.api(Method::PUT, &format!("/v1/companies/{id}/sso"), token, Some(sso)).await;
    assert_eq!(status, StatusCode::OK, "{company}");
    assert_eq!(company["sso"]["protocol"], "saml");
    assert_eq!(company["sso"]["acs_url"], format!("{}/login/saml/{id}/acs", cloud.url));
    let value = company["domains"][0]["txt_record"]["value"].as_str().unwrap().to_owned();
    cloud.dns.lock().await.insert("_gantry-verification.acme.test".into(), vec![value]);
    let (status, _) =
        cloud.api(Method::POST, &format!("/v1/companies/{id}/domains/acme.test/verify"), token, None).await;
    assert_eq!(status, StatusCode::OK);
    id
}

/// Starts company SSO for `email`; returns the RelayState and request ID.
async fn start(cloud: &TestCloud, browser: &mut Browser, email: &str) -> (String, String) {
    let response = browser.post_form(&format!("{}/login/sso", cloud.url), &[("email", email)]).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER, "{}", response.text().await.unwrap());
    let location = Url::parse(response.headers()["location"].to_str().unwrap()).unwrap();
    let params: std::collections::HashMap<_, _> = location.query_pairs().into_owned().collect();
    let deflated = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, &params["SAMLRequest"]).unwrap();
    let request = String::from_utf8(miniz_oxide::inflate::decompress_to_vec(&deflated).unwrap()).unwrap();
    let id = request.split("ID=\"").nth(1).unwrap().split('"').next().unwrap().to_owned();
    (params["RelayState"].clone(), id)
}

fn response_for(cloud: &TestCloud, idp: &TestIdp, company: &str, request: Option<&str>, email: &str) -> String {
    let sp = format!("{}/login/saml/{company}/metadata", cloud.url);
    let acs = format!("{}/login/saml/{company}/acs", cloud.url);
    let mut template = ResponseTemplate::new(idp, &sp, &acs, request);
    template.name_id = format!("sub-{email}");
    template.name_id_format = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent".into();
    template.attributes = vec![("email".into(), vec![email.into()]), ("name".into(), vec!["Someone".into()])];
    template.signed_assertion(idp)
}

async fn post(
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
async fn sign_in(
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

/// The claims of the ID token the hosted server gets for `browser`.
async fn id_token_claims(cloud: &TestCloud, browser: &mut Browser) -> serde_json::Map<String, Value> {
    let oidc = Oidc::new(&gantry_outbound::Policy::new(vec!["127.0.0.0/8".parse().unwrap()]));
    let redirect = format!("{PRIMARY_API}/auth/callback");
    let (state, nonce, verifier) = (random_secret(), random_secret(), random_secret());
    let scopes = ["openid", "email", "profile"].map(str::to_owned);
    let request = gantry_oidc::AuthorizationRequest {
        client_id: PRIMARY_CLIENT,
        redirect_uri: &redirect,
        scopes: &scopes,
        state: &state,
        nonce: &nonce,
        verifier: &verifier,
    };
    let url = oidc.authorization_url(&cloud.url, &request).await.unwrap();
    let landed = browser.follow(url.as_str(), PRIMARY_API).await;
    let code = query(&landed, "code").expect("a code");
    let id_token =
        oidc.exchange_code(&cloud.url, (PRIMARY_CLIENT, PRIMARY_SECRET), &code, &redirect, &verifier).await.unwrap();
    oidc.verify(&cloud.url, &id_token, &Expected { audience: PRIMARY_CLIENT, nonce: Some(&nonce) }).await.unwrap()
}

#[tokio::test]
async fn company_saml_signs_in_and_names_the_sso_domain() {
    let Some(cloud) = support::cloud(Options::default()).await else { return };
    let idp = TestIdp::rsa("https://idp.acme.test");
    let mut owner = Browser::new();
    cloud.sign_in_by_email(&mut owner, "owner@ops.test").await;
    let token = cloud.dashboard_token(&mut owner).await;
    let company = saml_company(&cloud, &token, &idp).await;
    let metadata = owner.get(&format!("{}/login/saml/{company}/metadata", cloud.url)).await.text().await.unwrap();
    assert!(metadata.contains(&format!("{}/login/saml/{company}/acs", cloud.url)));

    let mut alice = Browser::new();
    let response = sign_in(&cloud, &mut alice, &idp, &company, "alice@acme.test").await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER, "{}", response.text().await.unwrap());
    assert!(alice.cookie.is_some());
    let claims = id_token_claims(&cloud, &mut alice).await;
    assert_eq!(claims["email"], "alice@acme.test");
    assert_eq!((claims["companies"].clone(), claims["sso_domains"].clone()), (json!([company]), json!(["acme.test"])));
    // An email-link session names no SSO domain.
    let claims = id_token_claims(&cloud, &mut owner).await;
    assert_eq!(claims["sso_domains"], json!([]));

    // Only verified domains, the company's own key, and each response once.
    let mut eve = Browser::new();
    let (relay, request) = start(&cloud, &mut eve, "alice@acme.test").await;
    let xml = response_for(&cloud, &idp, &company, Some(&request), "eve@elsewhere.test");
    let response = post(&cloud, &mut eve, &company, &xml, Some(&relay)).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(response.text().await.unwrap().contains("cannot sign in addresses at elsewhere.test"));
    let forger = TestIdp::rsa("https://idp.acme.test");
    let response = sign_in(&cloud, &mut eve, &forger, &company, "alice@acme.test").await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(eve.cookie.is_none());
    let (relay, request) = start(&cloud, &mut eve, "alice@acme.test").await;
    let xml = response_for(&cloud, &idp, &company, Some(&request), "alice@acme.test");
    assert_eq!(post(&cloud, &mut eve, &company, &xml, Some(&relay)).await.status(), StatusCode::SEE_OTHER);
    assert_eq!(post(&cloud, &mut Browser::new(), &company, &xml, Some(&relay)).await.status(), StatusCode::BAD_REQUEST);

    // IdP-initiated sign-in is opt-in, and its assertions work once.
    let unsolicited = response_for(&cloud, &idp, &company, None, "alice@acme.test");
    assert_eq!(post(&cloud, &mut Browser::new(), &company, &unsolicited, None).await.status(), StatusCode::BAD_REQUEST);
    let sso = json!({ "protocol": "saml", "idp_initiated": true, "domains": ["acme.test"] });
    let (status, _) = cloud.api(Method::PUT, &format!("/v1/companies/{company}/sso"), &token, Some(sso)).await;
    assert_eq!(status, StatusCode::OK);
    let unsolicited = response_for(&cloud, &idp, &company, None, "alice@acme.test");
    let mut bob = Browser::new();
    assert_eq!(post(&cloud, &mut bob, &company, &unsolicited, None).await.status(), StatusCode::SEE_OTHER);
    assert!(bob.cookie.is_some());
    let replayed = post(&cloud, &mut Browser::new(), &company, &unsolicited, None).await;
    assert_eq!(replayed.status(), StatusCode::BAD_REQUEST);
    assert!(replayed.text().await.unwrap().contains("already used"));
    cloud.cloud.verify_audit().await.unwrap();
}

#[tokio::test]
async fn enforced_company_sso_refuses_other_sign_ins() {
    let Some(cloud) = support::cloud(Options::default()).await else { return };
    let idp = TestIdp::rsa("https://idp.acme.test");
    let mut it = Browser::new();
    cloud.sign_in_by_email(&mut it, "it@acme.test").await;
    let email_token = cloud.dashboard_token(&mut it).await;
    let company = saml_company(&cloud, &email_token, &idp).await;
    let mut bob = Browser::new();
    cloud.sign_in_by_email(&mut bob, "bob@acme.test").await;
    let unused = bob.post_form(&format!("{}/login/email", cloud.url), &[("email", "dave@acme.test")]).await;
    assert_eq!(unused.status(), StatusCode::OK);

    // The owner signed in by email, so enforcing would lock them out.
    let path = format!("/v1/companies/{company}/enforcement");
    let (status, body) = cloud.api(Method::PUT, &path, &email_token, Some(json!({ "enforced": true }))).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    let mut owner = Browser::new();
    let response = sign_in(&cloud, &mut owner, &idp, &company, "it@acme.test").await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let sso_token = cloud.dashboard_token(&mut owner).await;
    let (status, body) = cloud.api(Method::PUT, &path, &sso_token, Some(json!({ "enforced": true }))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["enforce_sso"], true);

    // Email links are refused for the domain, and none is sent.
    let sent = cloud.outbox.lock().unwrap().len();
    let mut carol = Browser::new();
    let refused = carol.post_form(&format!("{}/login/email", cloud.url), &[("email", "carol@acme.test")]).await;
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    assert!(refused.text().await.unwrap().contains("requires signing in with your company"));
    assert_eq!(cloud.outbox.lock().unwrap().len(), sent);
    // Links already sent are refused when used.
    let mut late = Browser::new();
    let link = cloud.link_for("dave@acme.test");
    let token = Url::parse(&link).unwrap().query_pairs().find(|(k, _)| k == "token").unwrap().1.into_owned();
    let response = late.post_form(&format!("{}/login/email/verify", cloud.url), &[("token", &token)]).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert!(late.cookie.is_none());
    // Sessions and tokens from email links stop working.
    assert_eq!(cloud.api(Method::GET, "/v1/me", &email_token, None).await.0, StatusCode::UNAUTHORIZED);
    let home = bob.get(&format!("{}/", cloud.url)).await;
    assert_eq!(home.headers()["location"], "/login");
    // Other domains are unaffected, and company SSO works.
    let mut dana = Browser::new();
    cloud.sign_in_by_email(&mut dana, "dana@ops.test").await;
    assert_eq!(cloud.api(Method::GET, "/v1/me", &sso_token, None).await.0, StatusCode::OK);
    let mut carol = Browser::new();
    assert_eq!(sign_in(&cloud, &mut carol, &idp, &company, "carol@acme.test").await.status(), StatusCode::SEE_OTHER);

    // Turning it off restores the other methods; both changes are audited.
    let (status, _) = cloud.api(Method::PUT, &path, &sso_token, Some(json!({ "enforced": false }))).await;
    assert_eq!(status, StatusCode::OK);
    let mut erin = Browser::new();
    cloud.sign_in_by_email(&mut erin, "erin@acme.test").await;
    cloud.cloud.verify_audit().await.unwrap();
}
