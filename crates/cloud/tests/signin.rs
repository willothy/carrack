//! Signing in to the cloud with each method, and the cloud as an OpenID
//! Connect provider, verified with carrack-oidc as the client (as registry
//! servers use it).

mod support;

use carrack_cloud::{GitHub, Google};
use carrack_oidc::{Expected, Oidc, random_secret};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use support::{Browser, FakeGitHub, Idp, Options, PRIMARY_API, PRIMARY_CLIENT, PRIMARY_SECRET, TestCloud, query};

/// Runs the code flow as the hosted server would (carrack-oidc, PKCE, nonce)
/// for the signed-in browser, and returns the verified ID token's claims and
/// the access token.
async fn server_sign_in(cloud: &TestCloud, browser: &mut Browser) -> (serde_json::Map<String, Value>, String) {
    let oidc = Oidc::new(&carrack_outbound::Policy::new(vec!["127.0.0.0/8".parse().unwrap()]));
    let issuer = cloud.url.clone();
    let redirect = format!("{PRIMARY_API}/auth/callback");
    let (state, nonce, verifier) = (random_secret(), random_secret(), random_secret());
    let scopes = ["openid", "email", "profile"].map(str::to_owned);
    let request = carrack_oidc::AuthorizationRequest {
        client_id: PRIMARY_CLIENT,
        redirect_uri: &redirect,
        scopes: &scopes,
        state: &state,
        nonce: &nonce,
        verifier: &verifier,
    };
    let url = oidc.authorization_url(&issuer, &request).await.unwrap();
    let landed = browser.follow(url.as_str(), PRIMARY_API).await;
    assert_eq!(query(&landed, "state").as_deref(), Some(state.as_str()));
    let code = query(&landed, "code").expect("a code");

    // A wrong verifier burns nothing but fails; the right one works once.
    let wrong = oidc.exchange_code(&issuer, (PRIMARY_CLIENT, PRIMARY_SECRET), &code, &redirect, &random_secret()).await;
    assert!(wrong.is_err());
    let url = oidc.authorization_url(&issuer, &request).await.unwrap();
    let landed = browser.follow(url.as_str(), PRIMARY_API).await;
    let code = query(&landed, "code").unwrap();
    let bad_secret = oidc.exchange_code(&issuer, (PRIMARY_CLIENT, "nope"), &code, &redirect, &verifier).await;
    assert!(bad_secret.is_err());
    let url = oidc.authorization_url(&issuer, &request).await.unwrap();
    let landed = browser.follow(url.as_str(), PRIMARY_API).await;
    let code = query(&landed, "code").unwrap();

    // The raw token response, for the access token, then the same code again.
    let response = cloud
        .http
        .post(format!("{issuer}/oauth/token"))
        .basic_auth(PRIMARY_CLIENT, Some(PRIMARY_SECRET))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", &redirect),
            ("code_verifier", &verifier),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["cache-control"], "no-store");
    let body: Value = response.json().await.unwrap();
    let reused = oidc.exchange_code(&issuer, (PRIMARY_CLIENT, PRIMARY_SECRET), &code, &redirect, &verifier).await;
    assert!(reused.is_err(), "a code works once");

    let id_token = body["id_token"].as_str().unwrap();
    let claims =
        oidc.verify(&issuer, id_token, &Expected { audience: PRIMARY_CLIENT, nonce: Some(&nonce) }).await.unwrap();
    let wrong_audience = oidc.verify(&issuer, id_token, &Expected { audience: "other", nonce: Some(&nonce) }).await;
    assert!(wrong_audience.is_err());
    (claims, body["access_token"].as_str().unwrap().to_owned())
}

#[tokio::test]
async fn email_links_sign_in_and_the_provider_verifies() {
    let Some(cloud) = support::cloud(Options::default()).await else { return };
    let discovery: Value = cloud
        .http
        .get(format!("{}/.well-known/openid-configuration", cloud.url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(discovery["issuer"], cloud.url);
    assert_eq!(discovery["code_challenge_methods_supported"], json!(["S256"]));

    // Signed out, authorize sends the browser to the sign-in page.
    let mut browser = Browser::new();
    let page = browser.follow_to_page(&format!("{}/", cloud.url)).await;
    let html = page.text().await.unwrap();
    assert!(html.contains("Sign in to Carrack") && html.contains(r#"<label for="email">"#));

    cloud.sign_in_by_email(&mut browser, "Ada@Example.test").await;
    let token = query(&cloud.link_for("ada@example.test"), "token").unwrap();
    let again = browser.post_form(&format!("{}/login/email/verify", cloud.url), &[("token", &token)]).await;
    assert_eq!(again.status(), StatusCode::BAD_REQUEST, "a link works once");

    let (claims, access_token) = server_sign_in(&cloud, &mut browser).await;
    assert_eq!(claims["email"], "ada@example.test");
    assert_eq!(claims["email_verified"], true);
    assert_eq!(claims["companies"], json!([]));
    let sub = claims["sub"].as_str().unwrap().to_owned();

    let userinfo: Value = cloud
        .http
        .get(format!("{}/oauth/userinfo", cloud.url))
        .bearer_auth(&access_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!((userinfo["sub"].as_str(), userinfo["email"].as_str()), (Some(sub.as_str()), Some("ada@example.test")));
    // A userinfo token is not a cloud API token.
    let (status, _) = cloud.api(Method::GET, "/v1/me", &access_token, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Signing in again by email is the same account.
    let mut second = Browser::new();
    cloud.sign_in_by_email(&mut second, "ada@example.test").await;
    let (claims, _) = server_sign_in(&cloud, &mut second).await;
    assert_eq!(claims["sub"], sub.as_str());

    // Signing out ends the cloud session.
    let out = browser.post_form(&format!("{}/logout", cloud.url), &[]).await;
    assert_eq!(out.status(), StatusCode::SEE_OTHER);
    assert!(browser.cookie.is_none());
    assert!(cloud.cloud.verify_audit().await.unwrap() > 0);
}

#[tokio::test]
async fn unknown_clients_and_redirects_are_refused() {
    let Some(cloud) = support::cloud(Options::default()).await else { return };
    let mut browser = Browser::new();
    cloud.sign_in_by_email(&mut browser, "ada@example.test").await;
    let (_, challenge) = support::pkce();
    let base = format!(
        "{}/oauth/authorize?response_type=code&scope=openid&code_challenge={challenge}&code_challenge_method=S256",
        cloud.url
    );
    let unknown = browser.get(&format!("{base}&client_id=nobody&redirect_uri={PRIMARY_API}/auth/callback")).await;
    assert_eq!(unknown.status(), StatusCode::BAD_REQUEST);
    let elsewhere = browser.get(&format!("{base}&client_id={PRIMARY_CLIENT}&redirect_uri=https://evil.test/cb")).await;
    assert_eq!(elsewhere.status(), StatusCode::BAD_REQUEST);
    assert!(elsewhere.headers().get("location").is_none());
    let dashboard =
        browser.get(&format!("{base}&client_id=carrack-dashboard&redirect_uri=https://evil.test/cloud/callback")).await;
    assert_eq!(dashboard.status(), StatusCode::BAD_REQUEST);
    // The dashboard must use PKCE; registry servers may not ask for the cloud scope.
    let no_pkce = format!(
        "{}/oauth/authorize?response_type=code&scope=cloud&client_id=carrack-dashboard&redirect_uri=https://app.carrack.test/cloud/callback",
        cloud.url
    );
    let landed = browser.follow(&no_pkce, "https://app.carrack.test").await;
    assert_eq!(query(&landed, "error").as_deref(), Some("invalid_request"));
    let cloud_scope = format!(
        "{}/oauth/authorize?response_type=code&scope=openid%20cloud&client_id={PRIMARY_CLIENT}&redirect_uri={PRIMARY_API}/auth/callback",
        cloud.url
    );
    let landed = browser.follow(&cloud_scope, PRIMARY_API).await;
    assert_eq!(query(&landed, "error").as_deref(), Some("invalid_scope"));
    // return_to cannot leave the cloud.
    let response = browser
        .post_form(
            &format!("{}/login/email", cloud.url),
            &[("email", "bo@example.test"), ("return_to", "//evil.test/")],
        )
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let mut other = Browser::new();
    let token = query(&cloud.link_for("bo@example.test"), "token").unwrap();
    let response = other.post_form(&format!("{}/login/email/verify", cloud.url), &[("token", &token)]).await;
    assert_eq!(response.headers()["location"], "/");
}

#[tokio::test]
async fn github_signs_in_with_a_verified_primary_email() {
    let (github, base) = FakeGitHub::start().await;
    let config = GitHub {
        client_id: "gh-client".into(),
        client_secret: "gh-secret".into(),
        url: base.parse().unwrap(),
        api_url: format!("{base}/api/").parse().unwrap(),
    };
    let Some(cloud) = support::cloud(Options { github: Some(config), ..Default::default() }).await else { return };

    github.set(7, "octo", json!([{ "email": "octo@users.test", "primary": true, "verified": false }]));
    let mut browser = Browser::new();
    let page = browser.follow_to_page(&format!("{}/login/github", cloud.url)).await;
    assert_eq!(page.status(), StatusCode::BAD_REQUEST);
    assert!(page.text().await.unwrap().contains("no verified primary email"));
    assert!(browser.cookie.is_none());

    github.set(
        7,
        "octo",
        json!([
            { "email": "old@users.test", "primary": false, "verified": true },
            { "email": "Octo@Users.test", "primary": true, "verified": true },
        ]),
    );
    let page = browser.follow_to_page(&format!("{}/login/github", cloud.url)).await;
    assert!(page.text().await.unwrap().contains("Signed in as <strong>octo@users.test</strong>"));
    let (claims, _) = server_sign_in(&cloud, &mut browser).await;
    assert_eq!(
        (claims["email"].as_str(), claims["picture"].as_str()),
        (Some("octo@users.test"), Some("https://avatars.test/1"))
    );

    // The same verified email by another method reaches the same account.
    let mut by_email = Browser::new();
    cloud.sign_in_by_email(&mut by_email, "octo@users.test").await;
    let (again, _) = server_sign_in(&cloud, &mut by_email).await;
    assert_eq!(again["sub"], claims["sub"]);
    cloud.cloud.verify_audit().await.unwrap();
}

#[tokio::test]
async fn google_signs_in_with_a_verified_email() {
    let google = Idp::start("google-client", "google-secret").await;
    let config =
        Google { client_id: "google-client".into(), client_secret: "google-secret".into(), issuer: google.issuer() };
    let Some(cloud) = support::cloud(Options { google: Some(config), ..Default::default() }).await else { return };

    google.set_user("g-1", "grace@gmail.test", false);
    let mut browser = Browser::new();
    let page = browser.follow_to_page(&format!("{}/login/google", cloud.url)).await;
    assert_eq!(page.status(), StatusCode::BAD_REQUEST);
    assert!(browser.cookie.is_none());

    google.set_user("g-1", "grace@gmail.test", true);
    let page = browser.follow_to_page(&format!("{}/login/google?return_to=/", cloud.url)).await;
    assert!(page.text().await.unwrap().contains("grace@gmail.test"));
    let (claims, _) = server_sign_in(&cloud, &mut browser).await;
    assert_eq!(claims["email"], "grace@gmail.test");
    assert_eq!(claims["companies"], json!([]));
}

/// A company connects its IdP and verifies its domain by DNS; then its people
/// sign in through it, and the ID token names the company.
#[tokio::test]
async fn company_sso_needs_a_verified_domain() {
    let idp = Idp::start("acme-client", "acme-secret").await;
    let Some(cloud) = support::cloud(Options::default()).await else { return };
    let mut owner = Browser::new();
    cloud.sign_in_by_email(&mut owner, "it@acme.test").await;
    let token = cloud.dashboard_token(&mut owner).await;

    let (status, company) = cloud.api(Method::POST, "/v1/companies", &token, Some(json!({ "name": "Acme" }))).await;
    assert_eq!(status, StatusCode::CREATED);
    let id = company["id"].as_str().unwrap().to_owned();
    let sso = json!({ "issuer": idp.issuer(), "client_id": "acme-client", "client_secret": "acme-secret", "domains": ["acme.test", "@Acme.Example"] });
    let (status, company) = cloud.api(Method::PUT, &format!("/v1/companies/{id}/sso"), &token, Some(sso)).await;
    assert_eq!(status, StatusCode::OK, "{company}");
    let domains = company["domains"].as_array().unwrap();
    assert_eq!(domains.len(), 2);
    let record = domains.iter().find(|d| d["domain"] == "acme.test").unwrap()["txt_record"].clone();
    assert_eq!(record["name"], "_carrack-verification.acme.test");

    // Until the domain is verified, nobody signs in through the company.
    let mut alice = Browser::new();
    let form = [("email", "alice@acme.test")];
    let refused = alice.post_form(&format!("{}/login/sso", cloud.url), &form).await;
    assert_eq!(refused.status(), StatusCode::NOT_FOUND);
    let (status, _) =
        cloud.api(Method::POST, &format!("/v1/companies/{id}/domains/acme.test/verify"), &token, None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    cloud
        .dns
        .lock()
        .await
        .insert("_carrack-verification.acme.test".into(), vec![record["value"].as_str().unwrap().into()]);
    let (status, company) =
        cloud.api(Method::POST, &format!("/v1/companies/{id}/domains/acme.test/verify"), &token, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        company["domains"].as_array().unwrap().iter().find(|d| d["domain"] == "acme.test").unwrap()["verified"],
        true
    );

    // The IdP may only sign in addresses at verified domains.
    idp.set_user("alice-sub", "alice@acme.example", true);
    let response = alice.post_form(&format!("{}/login/sso", cloud.url), &form).await;
    let location = response.headers()["location"].to_str().unwrap().to_owned();
    let page = alice.follow_to_page(&location).await;
    assert_eq!(page.status(), StatusCode::BAD_REQUEST);
    assert!(alice.cookie.is_none());

    idp.set_user("alice-sub", "alice@acme.test", true);
    let response = alice.post_form(&format!("{}/login/sso", cloud.url), &form).await;
    let location = response.headers()["location"].to_str().unwrap().to_owned();
    alice.follow_to_page(&location).await;
    assert!(alice.cookie.is_some());
    let (claims, _) = server_sign_in(&cloud, &mut alice).await;
    assert_eq!(claims["email"], "alice@acme.test");
    assert_eq!(claims["companies"], json!([id]));

    // Another company cannot claim a verified domain.
    let (_, other) = cloud.api(Method::POST, "/v1/companies", &token, Some(json!({ "name": "Impostor" }))).await;
    let other_id = other["id"].as_str().unwrap();
    let sso =
        json!({ "issuer": idp.issuer(), "client_id": "acme-client", "client_secret": "x", "domains": ["acme.test"] });
    cloud.api(Method::PUT, &format!("/v1/companies/{other_id}/sso"), &token, Some(sso)).await;
    let (_, other) = cloud.api(Method::GET, &format!("/v1/companies/{other_id}"), &token, None).await;
    let value = other["domains"][0]["txt_record"]["value"].as_str().unwrap().to_owned();
    cloud.dns.lock().await.get_mut("_carrack-verification.acme.test").unwrap().push(value);
    let (status, _) =
        cloud.api(Method::POST, &format!("/v1/companies/{other_id}/domains/acme.test/verify"), &token, None).await;
    assert_eq!(status, StatusCode::CONFLICT);
    cloud.cloud.verify_audit().await.unwrap();
}

/// At most 5 links per address per 15 minutes and 20 per client per hour,
/// and a refused request looks exactly like a sent one.
#[tokio::test]
async fn magic_links_are_rate_limited() {
    let Some(cloud) = support::cloud(Options::default()).await else { return };
    let mut browser = Browser::new();
    let send = |email: &'static str| {
        let url = format!("{}/login/email", cloud.url);
        let http = cloud.http.clone();
        async move {
            let response = http.post(url).form(&[("email", email)]).send().await.unwrap();
            (response.status(), response.text().await.unwrap())
        }
    };
    let mailed = |email: &str| cloud.outbox.lock().unwrap().iter().filter(|m| m.to == email).count();
    let (status, first) = send("victim@example.test").await;
    for _ in 0..5 {
        let (again, page) = send("victim@example.test").await;
        assert_eq!((again, page.contains("If victim@example.test can receive mail")), (status, true));
    }
    assert_eq!(mailed("victim@example.test"), 5);
    assert!(first.contains("If victim@example.test can receive mail"));

    // The client has sent 5; 15 more addresses reach its hourly limit of 20.
    let others: Vec<String> = (0..16).map(|i| format!("user{i}@example.test")).collect();
    for email in &others {
        let response =
            cloud.http.post(format!("{}/login/email", cloud.url)).form(&[("email", email)]).send().await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }
    assert_eq!(cloud.outbox.lock().unwrap().len(), 20);
    assert_eq!(mailed("user15@example.test"), 0, "the 21st link from one client is not sent");

    // Links already sent still work.
    let token = query(&cloud.link_for("victim@example.test"), "token").unwrap();
    let response = browser.post_form(&format!("{}/login/email/verify", cloud.url), &[("token", &token)]).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
}

/// With an allowlist, only listed emails and domains create accounts, by
/// every method, checked against each provider's verified email; sign-in
/// links go to no one else; users from before the allowlist still sign in.
#[tokio::test]
async fn sign_ups_are_limited_to_the_allowlist() {
    let (github, base) = FakeGitHub::start().await;
    let github_config = GitHub {
        client_id: "gh-client".into(),
        client_secret: "gh-secret".into(),
        url: base.parse().unwrap(),
        api_url: format!("{base}/api/").parse().unwrap(),
    };
    let google = Idp::start("google-client", "google-secret").await;
    let google_config =
        Google { client_id: "google-client".into(), client_secret: "google-secret".into(), issuer: google.issuer() };
    let options = Options {
        github: Some(github_config),
        google: Some(google_config),
        signup_allowlist: vec!["ada@example.test".to_owned(), "@corp.test".to_owned()],
        ..Default::default()
    };
    let Some(cloud) = support::cloud(options).await else { return };
    let signed_in = |email: &str| format!("Signed in as <strong>{email}</strong>");

    // Listed: by email link, GitHub, and Google.
    cloud.sign_in_by_email(&mut Browser::new(), "Ada@Example.test").await;
    github.set(7, "bob", json!([{ "email": "bob@corp.test", "primary": true, "verified": true }]));
    let page = Browser::new().follow_to_page(&format!("{}/login/github", cloud.url)).await;
    assert!(page.text().await.unwrap().contains(&signed_in("bob@corp.test")));
    google.set_user("g-1", "carol@corp.test", true);
    let page = Browser::new().follow_to_page(&format!("{}/login/google", cloud.url)).await;
    assert!(page.text().await.unwrap().contains(&signed_in("carol@corp.test")));

    // Unlisted: the same page, but no link is mailed.
    for email in ["eve@example.test", "eve@sub.corp.test"] {
        let response =
            cloud.http.post(format!("{}/login/email", cloud.url)).form(&[("email", email)]).send().await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert!(response.text().await.unwrap().contains(&format!("If {email} can receive mail")));
        assert!(cloud.outbox.lock().unwrap().iter().all(|m| m.to != email), "no link to {email}");
    }
    // Unlisted by GitHub or Google: refused, even when an unverified listed
    // address is also on the account.
    github.set(
        9,
        "eve",
        json!([
            { "email": "eve@example.test", "primary": true, "verified": true },
            { "email": "ada2@corp.test", "primary": false, "verified": false },
        ]),
    );
    let mut eve = Browser::new();
    let page = eve.follow_to_page(&format!("{}/login/github", cloud.url)).await;
    assert_eq!(page.status(), StatusCode::BAD_REQUEST);
    assert!(page.text().await.unwrap().contains("on the Carrack early-access list yet"));
    google.set_user("g-2", "mallory@example.test", true);
    let page = eve.follow_to_page(&format!("{}/login/google", cloud.url)).await;
    assert_eq!(page.status(), StatusCode::BAD_REQUEST);
    assert!(page.text().await.unwrap().contains("on the Carrack early-access list yet"));
    google.set_user("g-3", "dave@corp.test", false);
    let page = eve.follow_to_page(&format!("{}/login/google", cloud.url)).await;
    assert_eq!(page.status(), StatusCode::BAD_REQUEST);
    assert!(eve.cookie.is_none());

    let mut db = <sqlx::PgConnection as sqlx::Connection>::connect(&cloud.db_url()).await.unwrap();
    let users: Vec<String> =
        sqlx::query_scalar("SELECT email FROM users ORDER BY email").fetch_all(&mut db).await.unwrap();
    assert_eq!(users, ["ada@example.test", "bob@corp.test", "carol@corp.test"]);

    // A user from before the allowlist signs in by any method.
    sqlx::query("INSERT INTO users (id, email, created_at) VALUES ('early', 'eve@example.test', now())")
        .execute(&mut db)
        .await
        .unwrap();
    let page = eve.follow_to_page(&format!("{}/login/github", cloud.url)).await;
    assert!(page.text().await.unwrap().contains(&signed_in("eve@example.test")));
    cloud.sign_in_by_email(&mut Browser::new(), "eve@example.test").await;
    cloud.cloud.verify_audit().await.unwrap();
}

/// Dashboards list the configured methods from `/v1/sign-in` and send a
/// `login_method` hint, which goes straight to that method.
#[tokio::test]
async fn dashboards_go_straight_to_a_sign_in_method() {
    let (github, base) = FakeGitHub::start().await;
    let config = GitHub {
        client_id: "gh-client".into(),
        client_secret: "gh-secret".into(),
        url: base.parse().unwrap(),
        api_url: format!("{base}/api/").parse().unwrap(),
    };
    let Some(cloud) = support::cloud(Options { github: Some(config), ..Default::default() }).await else { return };
    let methods: Value =
        cloud.http.get(format!("{}/v1/sign-in", cloud.url)).send().await.unwrap().json().await.unwrap();
    assert_eq!(methods, json!({ "methods": ["github", "email"], "sign_ups": "open" }));

    let (_, challenge) = support::pkce();
    let authorize = |method: &str| {
        format!(
            "{}/oauth/authorize?response_type=code&client_id=carrack-dashboard&redirect_uri=http://localhost:3000/cloud/callback&scope=cloud&state=s1&code_challenge={challenge}&code_challenge_method=S256&login_method={method}",
            cloud.url
        )
    };
    let mut browser = Browser::new();
    let to_login = browser.get(&authorize("github")).await;
    let location = to_login.headers()["location"].to_str().unwrap().to_owned();
    assert!(location.starts_with("/login?return_to=%2Foauth%2Fauthorize") && location.ends_with("&method=github"));
    let to_github = browser.get(&format!("{}{location}", cloud.url)).await;
    assert!(
        to_github.headers()["location"].to_str().unwrap().starts_with("/login/github?return_to=%2Foauth%2Fauthorize")
    );

    let page = browser.follow_to_page(&authorize("email")).await.text().await.unwrap();
    assert!(page.contains("Continue with email") && page.contains(r#"action="/login/email""#));
    assert!(!page.contains("/login/github") && !page.contains(r#"action="/login/sso""#));
    let page = browser.follow_to_page(&authorize("sso")).await.text().await.unwrap();
    assert!(page.contains(r#"action="/login/sso""#) && !page.contains(r#"action="/login/email""#));
    let page = browser.follow_to_page(&authorize("other")).await.text().await.unwrap();
    assert!(page.contains("/login/github") && page.contains(r#"action="/login/email""#));

    // Once signed in, the hint changes nothing: the code comes back at once.
    github.set(7, "octo", json!([{ "email": "octo@users.test", "primary": true, "verified": true }]));
    browser.follow_to_page(&format!("{}/login/github", cloud.url)).await;
    let landed = browser.follow(&authorize("email"), "http://localhost:3000/cloud/callback").await;
    assert!(query(&landed, "code").is_some());
}

/// Behind a proxy, a client's own X-Forwarded-For entries count for nothing:
/// sign-in links are limited by the address the proxy saw, and audit events
/// record it. Both proxy shapes: the last X-Forwarded-For entry, and a header
/// the proxy sets itself (Fly-Client-IP).
#[tokio::test]
async fn spoofed_forwarded_for_neither_dodges_link_limits_nor_fakes_audit_ips() {
    use carrack_core::client_ip::ClientIp;
    let shapes = [
        (ClientIp::ForwardedFor, "x-forwarded-for", "203.0.113.7"),
        ("fly-client-ip".parse().unwrap(), "fly-client-ip", "203.0.113.7"),
    ];
    for (client_ip, header, real) in shapes {
        let Some(cloud) = support::cloud(Options { client_ip, ..Default::default() }).await else { return };
        // Each request claims another address in X-Forwarded-For; the proxy's
        // own entry (or header) names the same client every time.
        let send = |i: usize, client: &'static str| {
            let spoofed = format!("198.51.100.{i}");
            let mut request = cloud
                .http
                .post(format!("{}/login/email", cloud.url))
                .form(&[("email", format!("user{i}@example.test"))]);
            request = match header {
                "x-forwarded-for" => request.header("x-forwarded-for", format!("{spoofed}, {client}")),
                _ => request.header("x-forwarded-for", spoofed).header(header, client),
            };
            async move { assert_eq!(request.send().await.unwrap().status(), StatusCode::OK) }
        };
        for i in 0..21 {
            send(i, real).await;
        }
        let mailed = |email: &str| cloud.outbox.lock().unwrap().iter().filter(|m| m.to == email).count();
        assert_eq!(cloud.outbox.lock().unwrap().len(), 20, "{header}: one client gets 20 links an hour");
        assert_eq!(mailed("user20@example.test"), 0, "{header}: the 21st link is refused");
        send(21, "203.0.113.8").await;
        assert_eq!(mailed("user21@example.test"), 1, "{header}: another client has its own limit");

        // The sign-in that creates user0 is audited with the proxy's address.
        let token = query(&cloud.link_for("user0@example.test"), "token").unwrap();
        let verify = cloud.http.post(format!("{}/login/email/verify", cloud.url)).form(&[("token", &token)]);
        let verify = match header {
            "x-forwarded-for" => verify.header("x-forwarded-for", format!("6.6.6.6, {real}")),
            _ => verify.header("x-forwarded-for", "6.6.6.6").header(header, real),
        };
        assert!(verify.send().await.unwrap().status().is_success());
        let mut db = <sqlx::PgConnection as sqlx::Connection>::connect(&cloud.db_url()).await.unwrap();
        let ip: Option<String> = sqlx::query_scalar("SELECT ip FROM audit_events WHERE action = 'user.create'")
            .fetch_one(&mut db)
            .await
            .unwrap();
        assert_eq!(ip.as_deref(), Some(real), "{header}: the audit event records the proxy's address");
    }
}

#[tokio::test]
async fn email_links_go_only_to_normalized_addresses() {
    let Some(cloud) = support::cloud(Options::default()).await else { return };
    let mut browser = Browser::new();
    for look_alike in ["ada@\u{430}cme.test", "ada@acme.test\u{200b}"] {
        let refused = browser.post_form(&format!("{}/login/email", cloud.url), &[("email", look_alike)]).await;
        assert_eq!(refused.status(), StatusCode::BAD_REQUEST, "{look_alike:?}");
    }
    let sent = browser.post_form(&format!("{}/login/email", cloud.url), &[("email", "Ada@Acme.Test.")]).await;
    assert_eq!(sent.status(), StatusCode::OK);
    assert!(cloud.link_for("ada@acme.test").contains("/login/email/verify"));
}
