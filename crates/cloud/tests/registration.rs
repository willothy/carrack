//! Tenants and server registration (the callback challenge, SSRF refusals,
//! single-use and rotated registration tokens), cloud API tokens, and
//! signing key rotation.

mod support;

use axum::{Json, Router, extract::Query, routing::get};
use carrack_core::encryption::Keyring;
use carrack_oidc::{Expected, Oidc};
use hmac::{Hmac, Mac};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use sha2::Sha256;
use support::{Browser, Options, TestCloud};

/// A stand-in registry server answering the challenge for `token`.
async fn challenge_server(token: &str) -> String {
    let token = token.to_owned();
    let router = Router::new()
        .route(
            "/cloud/challenge",
            get(move |Query(params): Query<std::collections::HashMap<String, String>>| {
                let token = token.clone();
                async move {
                    let mut mac = Hmac::<Sha256>::new_from_slice(token.as_bytes()).unwrap();
                    mac.update(params["nonce"].as_bytes());
                    Json(json!({ "response": hex::encode(mac.finalize().into_bytes()) }))
                }
            }),
        )
        .route("/healthz", get(|| async { "ok" }));
    support::serve(router).await
}

async fn register(cloud: &TestCloud, token: &str, public_url: &str) -> (StatusCode, Value) {
    let response = cloud
        .http
        .post(format!("{}/v1/servers/register", cloud.url))
        .json(&json!({ "registration_token": token, "public_url": public_url }))
        .send()
        .await
        .unwrap();
    let status = response.status();
    (status, response.json().await.unwrap_or(Value::Null))
}

#[tokio::test]
async fn servers_register_with_a_challenge() {
    let Some(cloud) = support::cloud(Options::default()).await else { return };
    let mut browser = Browser::new();
    cloud.sign_in_by_email(&mut browser, "owner@example.test").await;
    let token = cloud.dashboard_token(&mut browser).await;

    let body = json!({ "slug": "acme", "display_name": "Acme Inc." });
    let (status, created) = cloud.api(Method::POST, "/v1/tenants", &token, Some(body)).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created["tenant"]["state"], "pending");
    assert_eq!(created["tenant"]["dashboard_url"], "https://acme.carrack.test");
    let registration = created["registration_token"].as_str().unwrap().to_owned();
    let (status, _) = cloud.api(Method::POST, "/v1/tenants", &token, Some(json!({ "slug": "acme" }))).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (status, _) = cloud.api(Method::POST, "/v1/tenants", &token, Some(json!({ "slug": "www" }))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let lookup = cloud.http.get(format!("{}/v1/tenants/acme", cloud.url)).send().await.unwrap();
    assert_eq!(lookup.status(), StatusCode::NOT_FOUND, "pending tenants are not public");

    // A server that cannot answer for the token fails the challenge.
    let impostor = challenge_server("gtr_some-other-token").await;
    let (status, error) = register(&cloud, &registration, &impostor).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(error["error"]["message"].as_str().unwrap().contains("does not match"), "{error}");
    // The cloud will not call addresses outside its outbound policy.
    for url in ["http://169.254.169.254", "http://10.0.0.1:8080", "http://[::ffff:169.254.169.254]"] {
        let (status, error) = register(&cloud, &registration, url).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{url}");
        assert!(error["error"]["message"].as_str().unwrap().contains("not a public address"), "{url}: {error}");
    }
    let (status, _) = register(&cloud, "gtr_wrong", &impostor).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (_, status_body) = cloud.api(Method::GET, "/v1/tenants/acme/status", &token, None).await;
    assert_eq!(status_body["state"], "pending");

    let server = challenge_server(&registration).await;
    let (status, registered) = register(&cloud, &registration, &format!("{server}/")).await;
    assert_eq!(status, StatusCode::OK, "{registered}");
    assert_eq!(registered["issuer"], cloud.url);
    assert_eq!(registered["dashboard_origin"], "https://acme.carrack.test");
    assert_eq!(registered["tenant"]["api_url"], server);
    let client_id = registered["client_id"].as_str().unwrap().to_owned();

    let lookup = cloud.http.get(format!("{}/v1/tenants/acme", cloud.url)).send().await.unwrap();
    assert_eq!(lookup.headers()["cache-control"], "public, max-age=60");
    let lookup: Value = lookup.json().await.unwrap();
    assert_eq!(
        lookup,
        json!({ "slug": "acme", "api_url": server, "registry_url": server, "display_name": "Acme Inc." })
    );
    let (_, status_body) = cloud.api(Method::GET, "/v1/tenants/acme/status", &token, None).await;
    assert_eq!(status_body["state"], "active");
    let (_, me) = cloud.api(Method::GET, "/v1/me", &token, None).await;
    assert_eq!(
        me["tenants"],
        json!([{ "slug": "acme", "role": "owner", "display_name": "Acme Inc.", "state": "active" }])
    );

    // Registration tokens work once; a rotated one replaces the client.
    let (status, _) = register(&cloud, &registration, &server).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (_, rotated) = cloud.api(Method::POST, "/v1/tenants/acme/registration-token", &token, None).await;
    let second = rotated["registration_token"].as_str().unwrap().to_owned();
    let (_, rotated) = cloud.api(Method::POST, "/v1/tenants/acme/registration-token", &token, None).await;
    let third = rotated["registration_token"].as_str().unwrap().to_owned();
    let (status, _) = register(&cloud, &second, &challenge_server(&second).await).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "rotating revokes the previous token");
    let moved = challenge_server(&third).await;
    let (status, registered) = register(&cloud, &third, &moved).await;
    assert_eq!(status, StatusCode::OK);
    assert_ne!(registered["client_id"], client_id.as_str());
    let lookup: Value =
        cloud.http.get(format!("{}/v1/tenants/acme", cloud.url)).send().await.unwrap().json().await.unwrap();
    assert_eq!(lookup["api_url"], moved);

    // Another user sees nothing of it; the owner can delete it.
    let mut stranger = Browser::new();
    cloud.sign_in_by_email(&mut stranger, "stranger@example.test").await;
    let theirs = cloud.dashboard_token(&mut stranger).await;
    let (status, _) = cloud.api(Method::GET, "/v1/tenants/acme/status", &theirs, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = cloud.api(Method::DELETE, "/v1/tenants/acme", &theirs, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = cloud.api(Method::DELETE, "/v1/tenants/acme", &token, None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let lookup = cloud.http.get(format!("{}/v1/tenants/acme", cloud.url)).send().await.unwrap();
    assert_eq!(lookup.status(), StatusCode::NOT_FOUND);
    let primary: Value =
        cloud.http.get(format!("{}/v1/primary", cloud.url)).send().await.unwrap().json().await.unwrap();
    assert_eq!(primary, json!({ "api_url": support::PRIMARY_API, "registry_url": support::PRIMARY_API }));
    assert!(cloud.cloud.verify_audit().await.unwrap() >= 8);
}

#[tokio::test]
async fn registration_refuses_private_addresses_by_default() {
    // The production default: no allowed ranges, so even loopback is refused.
    let Some(cloud) = support::cloud(Options { outbound: Some(vec![]), ..Default::default() }).await else { return };
    let mut browser = Browser::new();
    cloud.sign_in_by_email(&mut browser, "owner@example.test").await;
    let token = cloud.dashboard_token(&mut browser).await;
    let (_, created) = cloud.api(Method::POST, "/v1/tenants", &token, Some(json!({ "slug": "acme" }))).await;
    let registration = created["registration_token"].as_str().unwrap();
    let server = challenge_server(registration).await;
    let (status, error) = register(&cloud, registration, &server).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(error["error"]["message"].as_str().unwrap().contains("not a public address"));
    let localhost = server.replace("127.0.0.1", "localhost");
    let (status, _) = register(&cloud, registration, &localhost).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "names resolving to private addresses are refused too");
}

#[tokio::test]
async fn cloud_tokens_are_listed_and_revoked() {
    let Some(cloud) = support::cloud(Options::default()).await else { return };
    let mut browser = Browser::new();
    cloud.sign_in_by_email(&mut browser, "ada@example.test").await;
    let first = cloud.dashboard_token(&mut browser).await;
    let second = cloud.dashboard_token(&mut browser).await;
    let (status, me) = cloud.api(Method::GET, "/v1/me", &first, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(me["user"]["email"], "ada@example.test");
    assert_eq!(me["tenants"], json!([]));

    let (_, tokens) = cloud.api(Method::GET, "/v1/tokens", &first, None).await;
    assert_eq!(tokens.as_array().unwrap().len(), 2);
    let second_id = second.trim_start_matches("gtc_").split('_').next().unwrap();
    let (status, _) = cloud.api(Method::DELETE, &format!("/v1/tokens/{second_id}"), &first, None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = cloud.api(Method::GET, "/v1/me", &second, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // The dashboard signs out with RFC 7009 revocation.
    let response =
        cloud.http.post(format!("{}/oauth/revoke", cloud.url)).form(&[("token", &first)]).send().await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let (status, _) = cloud.api(Method::GET, "/v1/me", &first, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Browsers on the primary dashboard may call the API; others may not.
    let preflight = |origin: &str| {
        cloud
            .http
            .request(Method::OPTIONS, format!("{}/v1/me", cloud.url))
            .header("origin", origin)
            .header("access-control-request-method", "GET")
            .header("access-control-request-headers", "authorization")
            .send()
    };
    let allowed = preflight("https://app.carrack.test").await.unwrap();
    assert_eq!(allowed.headers()["access-control-allow-origin"], "https://app.carrack.test");
    let refused = preflight("https://evil.test").await.unwrap();
    assert!(refused.headers().get("access-control-allow-origin").is_none());

    // A cookie alone cannot write cross-site.
    let mut request = cloud.http.post(format!("{}/v1/tenants", cloud.url)).json(&json!({ "slug": "forged" }));
    request = request.header("cookie", format!("carrack_cloud={}", browser.cookie.as_ref().unwrap()));
    let forged = request.header("origin", "https://evil.test").send().await.unwrap();
    assert_eq!(forged.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn signing_keys_rotate_without_breaking_issued_tokens() {
    let Some(cloud) = support::cloud(Options::default()).await else { return };
    let mut browser = Browser::new();
    cloud.sign_in_by_email(&mut browser, "ada@example.test").await;
    let before = id_token(&cloud, &mut browser).await;
    let kid = cloud.cloud.rotate_signing_key().await.unwrap();
    let after = id_token(&cloud, &mut browser).await;
    assert_eq!(jsonwebtoken::decode_header(&after).unwrap().kid.as_deref(), Some(kid.as_str()));
    assert_ne!(jsonwebtoken::decode_header(&before).unwrap().kid, jsonwebtoken::decode_header(&after).unwrap().kid);
    let jwks: Value = cloud.http.get(format!("{}/oauth/jwks", cloud.url)).send().await.unwrap().json().await.unwrap();
    assert_eq!(jwks["keys"].as_array().unwrap().len(), 2);
    let oidc = Oidc::new(&carrack_outbound::Policy::new(vec!["127.0.0.0/8".parse().unwrap()]));
    for token in [&before, &after] {
        let expected = Expected { audience: support::PRIMARY_CLIENT, nonce: None };
        oidc.verify(&cloud.url, token, &expected).await.unwrap();
    }
}

/// Signing keys and company IdP secrets sealed with an old key move to the
/// active one, audited, after which the old key can leave the keyring.
#[tokio::test]
async fn keys_rotate_reseals_signing_keys_and_company_secrets() {
    let Some(cloud) = support::cloud(Options::default()).await else { return };
    let mut owner = Browser::new();
    cloud.sign_in_by_email(&mut owner, "owner@acme.test").await;
    let token = cloud.dashboard_token(&mut owner).await;
    let (_, company) = cloud.api(Method::POST, "/v1/companies", &token, Some(json!({ "name": "Acme" }))).await;
    let id = company["id"].as_str().unwrap();
    let idp = support::Idp::start("acme", "s").await;
    let sso = json!({ "issuer": idp.issuer(), "client_id": "acme", "client_secret": "s", "domains": [] });
    let (status, _) = cloud.api(Method::PUT, &format!("/v1/companies/{id}/sso"), &token, Some(sso)).await;
    assert!(status.is_success(), "{status}");

    // The keyring gains a new active key; the old one (`default`) decrypts.
    let key = cloud.cloud.encryption_key();
    let old = [7u8; 32];
    key.replace(Keyring::new("2026", vec![("2026".into(), [8; 32]), ("default".into(), old)]).unwrap());
    let rotation = cloud.cloud.rotate_encryption().await.unwrap();
    assert_eq!((rotation.active_key.as_str(), rotation.resealed, rotation.current), ("2026", 2, 0));
    assert_eq!(cloud.cloud.rotate_encryption().await.unwrap().resealed, 0);

    // Without the old key, signing still works.
    key.replace(Keyring::new("2026", vec![("2026".into(), [8; 32])]).unwrap());
    let mut browser = Browser::new();
    cloud.sign_in_by_email(&mut browser, "ada@example.test").await;
    let token = id_token(&cloud, &mut browser).await;
    let oidc = Oidc::new(&carrack_outbound::Policy::new(vec!["127.0.0.0/8".parse().unwrap()]));
    oidc.verify(&cloud.url, &token, &Expected { audience: support::PRIMARY_CLIENT, nonce: None }).await.unwrap();
    assert!(cloud.cloud.verify_audit().await.unwrap() > 0);
}

/// An ID token for the hosted server's client, without PKCE or a nonce.
async fn id_token(cloud: &TestCloud, browser: &mut Browser) -> String {
    let redirect = format!("{}/auth/callback", support::PRIMARY_API);
    let url = format!(
        "{}/oauth/authorize?response_type=code&client_id={}&redirect_uri={redirect}&scope=openid%20email",
        cloud.url,
        support::PRIMARY_CLIENT
    );
    let landed = browser.follow(&url, support::PRIMARY_API).await;
    let code = support::query(&landed, "code").unwrap();
    let body: Value = cloud
        .http
        .post(format!("{}/oauth/token", cloud.url))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", &redirect),
            ("client_id", support::PRIMARY_CLIENT),
            ("client_secret", support::PRIMARY_SECRET),
        ])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    body["id_token"].as_str().unwrap().to_owned()
}
