//! Two-factor authentication on Carrack Cloud accounts: enrolling an
//! authenticator app, signing in with it, replays, recovery codes, rate
//! limits, step-up for changes, sign-in methods, and sessions.

mod support;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use sqlx::PgPool;
use support::{Browser, PRIMARY_API, PRIMARY_CLIENT, PRIMARY_SECRET, TestCloud, query};
use totp_rs::{Builder, Secret, Totp};

fn totp(secret: &str) -> Totp {
    Builder::new().with_secret(Secret::try_from_base32(secret).unwrap()).build_noncompliant()
}

/// The code for `steps` 30-second steps from now.
fn code(totp: &Totp, steps: i64) -> String {
    totp.generate((chrono::Utc::now().timestamp() + steps * 30) as u64).to_string()
}

/// The hosted server's view of the browser's sign-in: the ID token's claims.
async fn id_token(cloud: &TestCloud, browser: &mut Browser) -> Value {
    let redirect = format!("{PRIMARY_API}/auth/callback");
    let url = format!(
        "{}/oauth/authorize?response_type=code&client_id={PRIMARY_CLIENT}&redirect_uri={redirect}&scope=openid%20email&state=s",
        cloud.url
    );
    let landed = browser.follow(&url, PRIMARY_API).await;
    let code = query(&landed, "code").expect("a code");
    let body: Value = cloud
        .http
        .post(format!("{}/oauth/token", cloud.url))
        .basic_auth(PRIMARY_CLIENT, Some(PRIMARY_SECRET))
        .form(&[("grant_type", "authorization_code"), ("code", &code), ("redirect_uri", &redirect)])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let payload = body["id_token"].as_str().unwrap().split('.').nth(1).unwrap().to_owned();
    serde_json::from_slice(&B64.decode(payload).unwrap()).unwrap()
}

/// Signs a new browser in by email link, up to the second factor.
async fn first_factor(cloud: &TestCloud, email: &str) -> Browser {
    let mut browser = Browser::new();
    cloud.sign_in_by_email(&mut browser, email).await;
    browser
}

async fn second_factor(cloud: &TestCloud, browser: &mut Browser, code: &str) -> reqwest::Response {
    browser.post_form(&format!("{}/login/two-factor", cloud.url), &[("code", code), ("return_to", "/oauth/x")]).await
}

async fn audited(cloud: &TestCloud, action: &str) -> i64 {
    let db = PgPool::connect(&cloud.db_url()).await.unwrap();
    sqlx::query_scalar("SELECT count(*) FROM audit_events WHERE action = $1").bind(action).fetch_one(&db).await.unwrap()
}

/// Turns on an authenticator app for the account `token` belongs to;
/// returns it and the recovery codes.
async fn enroll(cloud: &TestCloud, token: &str) -> (Totp, Vec<String>) {
    let (status, setup) = cloud.api(Method::POST, "/v1/me/two-factor/totp", token, None).await;
    assert_eq!(status, StatusCode::OK, "{setup}");
    assert!(setup["uri"].as_str().unwrap().starts_with("otpauth://totp/Carrack:"));
    assert!(setup["qr_svg"].as_str().unwrap().contains("<svg"));
    let app = totp(setup["secret"].as_str().unwrap());
    let (status, body) =
        cloud.api(Method::POST, "/v1/me/two-factor/totp/confirm", token, Some(json!({ "code": "000000" }))).await;
    assert!(status == StatusCode::BAD_REQUEST || code(&app, 0) == "000000", "{body}");
    let (status, body) =
        cloud.api(Method::POST, "/v1/me/two-factor/totp/confirm", token, Some(json!({ "code": code(&app, 0) }))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let codes: Vec<String> =
        body["recovery_codes"].as_array().unwrap().iter().map(|c| c.as_str().unwrap().to_owned()).collect();
    assert_eq!(codes.len(), 10);
    (app, codes)
}

#[tokio::test]
async fn an_authenticator_app_guards_sign_in_and_codes_work_once() {
    let Some(cloud) = support::cloud(Default::default()).await else { return };
    let mut first = first_factor(&cloud, "ada@example.com").await;
    let token = cloud.dashboard_token(&mut first).await;
    let (_, security) = cloud.api(Method::GET, "/v1/me/security", &token, None).await;
    assert_eq!(security["two_factor"]["enabled"], false);
    let claims = id_token(&cloud, &mut first).await;
    assert_eq!(claims["amr"], json!(["email"]));

    let (app, recovery) = enroll(&cloud, &token).await;
    let (_, security) = cloud.api(Method::GET, "/v1/me/security", &token, None).await;
    assert_eq!(security["two_factor"]["enabled"], true);
    assert_eq!(security["two_factor"]["recovery_codes_remaining"], 10);

    // A session from before is not signed in any more: it owes the factor.
    let url = format!(
        "{}/oauth/authorize?response_type=code&client_id={PRIMARY_CLIENT}&redirect_uri={PRIMARY_API}/auth/callback&scope=openid",
        cloud.url
    );
    let response = first.get(&url).await;
    assert!(response.headers()["location"].to_str().unwrap().starts_with("/login/two-factor?return_to=%2Foauth"));

    // A new email sign-in lands on the second step and cannot use the API.
    let mut second = Browser::new();
    let response = second.post_form(&format!("{}/login/email", cloud.url), &[("email", "ada@example.com")]).await;
    assert_eq!(response.status(), StatusCode::OK);
    let link = cloud.link_for("ada@example.com");
    let link_token = query(&link, "token").unwrap();
    let response = second.post_form(&format!("{}/login/email/verify", cloud.url), &[("token", &link_token)]).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(response.headers()["location"], "/login/two-factor?return_to=%2F");
    let page = second.get(&format!("{}/login/two-factor?return_to=%2F", cloud.url)).await;
    assert!(page.text().await.unwrap().contains("Authentication code"));
    let refused = second.get(&format!("{}/v1/me", cloud.url)).await;
    assert_eq!(refused.status(), StatusCode::UNAUTHORIZED);

    // Another site's form cannot answer it, even with a right code.
    let forged = second
        .post_form_from(
            &format!("{}/login/two-factor", cloud.url),
            &[("code", &code(&app, 1)), ("return_to", "/")],
            "https://evil.test",
            "cross-site",
        )
        .await;
    assert_eq!(forged.status(), StatusCode::FORBIDDEN);

    // The confirming code's step (and any before it) is spent, even if a new
    // step began since; the next step's code works once.
    let replayed = second_factor(&cloud, &mut second, &code(&app, -1)).await;
    assert_eq!(replayed.status(), StatusCode::BAD_REQUEST);
    let next = code(&app, 1);
    let passed = second_factor(&cloud, &mut second, &next).await;
    assert_eq!(passed.status(), StatusCode::SEE_OTHER);
    assert_eq!(passed.headers()["location"], "/oauth/x");
    let claims = id_token(&cloud, &mut second).await;
    assert_eq!(claims["amr"], json!(["email", "mfa", "otp"]));

    let mut third = first_factor(&cloud, "ada@example.com").await;
    let replayed = second_factor(&cloud, &mut third, &next).await;
    assert_eq!(replayed.status(), StatusCode::BAD_REQUEST);
    assert!(replayed.text().await.unwrap().contains("didn&#39;t work"));

    // A recovery code works once, typed any way.
    let typed = recovery[0].to_uppercase().replace('-', " ");
    assert_eq!(second_factor(&cloud, &mut third, &typed).await.status(), StatusCode::SEE_OTHER);
    let mut fourth = first_factor(&cloud, "ada@example.com").await;
    assert_eq!(second_factor(&cloud, &mut fourth, &recovery[0]).await.status(), StatusCode::BAD_REQUEST);
    let (_, security) = cloud.api(Method::GET, "/v1/me/security", &token, None).await;
    assert_eq!(security["two_factor"]["recovery_codes_remaining"], 9);

    assert_eq!(audited(&cloud, "two_factor.totp.add").await, 1);
    assert_eq!(audited(&cloud, "auth.two_factor").await, 2);
    assert!(audited(&cloud, "auth.two_factor_failed").await >= 3);
    cloud.cloud.verify_audit().await.unwrap();
}

#[tokio::test]
async fn wrong_codes_are_rate_limited_per_session_without_locking_the_owner_out() {
    let Some(cloud) = support::cloud(Default::default()).await else { return };
    let mut browser = first_factor(&cloud, "bob@example.com").await;
    let token = cloud.dashboard_token(&mut browser).await;
    let (app, recovery) = enroll(&cloud, &token).await;

    // Someone with the first factor alone spends their own attempts: over
    // the limit even a right code is refused in that session, and the
    // refused attempt spends nothing.
    let mut attacker = first_factor(&cloud, "bob@example.com").await;
    for _ in 0..5 {
        assert_eq!(second_factor(&cloud, &mut attacker, "aaaaa-aaaaa").await.status(), StatusCode::BAD_REQUEST);
    }
    let limited = second_factor(&cloud, &mut attacker, &code(&app, 1)).await;
    assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(limited.text().await.unwrap().contains("Too many wrong attempts"));
    assert_eq!(audited(&cloud, "auth.two_factor_failed").await, 6, "enrolling spent one wrong code");
    assert_eq!(audited(&cloud, "auth.two_factor_limited").await, 1);

    // The owner, in their own browser, is not locked out.
    let mut owner = first_factor(&cloud, "bob@example.com").await;
    assert_eq!(second_factor(&cloud, &mut owner, &code(&app, 1)).await.status(), StatusCode::SEE_OTHER);

    // Across every session, a day's worth of wrong codes stops authenticator
    // codes being checked at all, but a recovery code still gets the owner in.
    let db = PgPool::connect(&cloud.db_url()).await.unwrap();
    let user_id: String =
        sqlx::query_scalar("SELECT id FROM users WHERE email = 'bob@example.com'").fetch_one(&db).await.unwrap();
    sqlx::query(
        "INSERT INTO two_factor_failures (user_id, credential, failed_at) \
         SELECT $1, 'elsewhere-' || n, now() FROM generate_series(1, 100) AS n",
    )
    .bind(&user_id)
    .execute(&db)
    .await
    .unwrap();
    let mut later = first_factor(&cloud, "bob@example.com").await;
    assert_eq!(second_factor(&cloud, &mut later, &code(&app, 0)).await.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(second_factor(&cloud, &mut later, &recovery[1]).await.status(), StatusCode::SEE_OTHER);

    // The windows pass.
    sqlx::query("UPDATE two_factor_failures SET failed_at = failed_at - interval '25 hours'")
        .execute(&db)
        .await
        .unwrap();
    let mut again = first_factor(&cloud, "bob@example.com").await;
    assert_eq!(second_factor(&cloud, &mut again, &recovery[2]).await.status(), StatusCode::SEE_OTHER);
    cloud.cloud.verify_audit().await.unwrap();
}

#[tokio::test]
async fn changes_need_a_current_code_and_the_last_factor_turns_it_off() {
    let Some(cloud) = support::cloud(Default::default()).await else { return };
    let mut browser = first_factor(&cloud, "cy@example.com").await;
    let token = cloud.dashboard_token(&mut browser).await;
    let (app, recovery) = enroll(&cloud, &token).await;

    let (status, body) = cloud.api(Method::POST, "/v1/me/two-factor/totp", &token, None).await;
    assert_eq!((status, body["error"]["code"].as_str()), (StatusCode::FORBIDDEN, Some("two_factor_required")));
    let (status, body) = cloud.api(Method::DELETE, "/v1/me/two-factor/totp", &token, None).await;
    assert_eq!((status, body["error"]["code"].as_str()), (StatusCode::FORBIDDEN, Some("two_factor_required")));
    let (status, _) =
        cloud.api(Method::DELETE, "/v1/me/two-factor/totp", &token, Some(json!({ "code": "123-456" }))).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, body) = cloud
        .api(Method::POST, "/v1/me/two-factor/recovery-codes", &token, Some(json!({ "code": code(&app, 1) })))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let fresh: Vec<String> =
        body["recovery_codes"].as_array().unwrap().iter().map(|c| c.as_str().unwrap().to_owned()).collect();
    assert!(!fresh.contains(&recovery[0]));
    let (status, _) =
        cloud.api(Method::DELETE, "/v1/me/two-factor/totp", &token, Some(json!({ "code": recovery[0] }))).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "replaced recovery codes stop working");

    let (status, _) =
        cloud.api(Method::DELETE, "/v1/me/two-factor/totp", &token, Some(json!({ "code": fresh[0] }))).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_, security) = cloud.api(Method::GET, "/v1/me/security", &token, None).await;
    assert_eq!(security["two_factor"]["enabled"], false);
    assert_eq!(security["two_factor"]["recovery_codes_remaining"], 0);
    let mut again = Browser::new();
    cloud.sign_in_by_email(&mut again, "cy@example.com").await;
    let claims = id_token(&cloud, &mut again).await;
    assert_eq!(claims["amr"], json!(["email"]));
    assert_eq!(audited(&cloud, "two_factor.disable").await, 1);
    cloud.cloud.verify_audit().await.unwrap();
}

#[tokio::test]
async fn the_last_sign_in_method_stays_and_unlinked_methods_stop_linking() {
    let Some(cloud) = support::cloud(Default::default()).await else { return };
    let mut browser = first_factor(&cloud, "dee@example.com").await;
    let token = cloud.dashboard_token(&mut browser).await;
    let (_, security) = cloud.api(Method::GET, "/v1/me/security", &token, None).await;
    assert_eq!(security["email_sign_in"], true);
    assert_eq!(security["identities"][0]["provider"], "email");

    let (status, body) = cloud.api(Method::DELETE, "/v1/me/identities/email", &token, None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(body["error"]["message"].as_str().unwrap().contains("only way to sign in"));
    let (status, _) = cloud.api(Method::DELETE, "/v1/me/identities/company:x", &token, None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // With another identity, email can go, and an email link stops working.
    let db = PgPool::connect(&cloud.db_url()).await.unwrap();
    let user = security["user"]["id"].as_str().unwrap();
    sqlx::query("INSERT INTO identities (provider, subject, user_id, email, created_at) VALUES ('github', '9', $1, 'dee@example.com', now())")
        .bind(user)
        .execute(&db)
        .await
        .unwrap();
    let (status, _) = cloud.api(Method::DELETE, "/v1/me/identities/email", &token, None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let mut later = Browser::new();
    later.post_form(&format!("{}/login/email", cloud.url), &[("email", "dee@example.com")]).await;
    let link_token = query(&cloud.link_for("dee@example.com"), "token").unwrap();
    let page = later.post_form(&format!("{}/login/email/verify", cloud.url), &[("token", &link_token)]).await;
    assert_eq!(page.status(), StatusCode::BAD_REQUEST);
    assert!(page.text().await.unwrap().contains("turned off for this account"));
    assert!(later.cookie.is_none());
    let (status, _) = cloud.api(Method::DELETE, "/v1/me/identities/github", &token, None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "GitHub is the last method now");

    let (status, _) = cloud.api(Method::POST, "/v1/me/identities/email", &token, None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    cloud.sign_in_by_email(&mut later, "dee@example.com").await;
    assert_eq!(audited(&cloud, "identity.unlink").await, 1);
    cloud.cloud.verify_audit().await.unwrap();
}

#[tokio::test]
async fn sessions_list_and_revoke_with_the_tokens_they_issued() {
    let Some(cloud) = support::cloud(Default::default()).await else { return };
    let mut laptop = first_factor(&cloud, "eve@example.com").await;
    let mut phone = first_factor(&cloud, "eve@example.com").await;
    let mut tablet = first_factor(&cloud, "eve@example.com").await;
    let token = cloud.dashboard_token(&mut laptop).await;
    let phone_token = cloud.dashboard_token(&mut phone).await;
    cloud.dashboard_token(&mut tablet).await;

    let (status, sessions) = cloud.api(Method::GET, "/v1/me/sessions", &token, None).await;
    assert_eq!(status, StatusCode::OK);
    let sessions = sessions.as_array().unwrap();
    assert_eq!(sessions.len(), 3);
    assert_eq!(sessions.iter().filter(|s| s["current"] == true).count(), 1);
    assert!(sessions.iter().all(|s| s["method"] == "email" && s["ip"] == "127.0.0.1"));
    let phone_session = {
        let (_, mine) = cloud.api(Method::GET, "/v1/me/sessions", &phone_token, None).await;
        mine.as_array().unwrap().iter().find(|s| s["current"] == true).unwrap()["id"].as_str().unwrap().to_owned()
    };

    let (status, _) = cloud.api(Method::DELETE, &format!("/v1/me/sessions/{phone_session}"), &token, None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = cloud.api(Method::GET, "/v1/me", &phone_token, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "the session's tokens go with it");
    assert_eq!(phone.get(&format!("{}/v1/me", cloud.url)).await.status(), StatusCode::UNAUTHORIZED);

    let (status, body) = cloud.api(Method::POST, "/v1/me/sessions/revoke-others", &token, None).await;
    assert_eq!((status, body["revoked"].as_i64()), (StatusCode::OK, Some(1)));
    assert_eq!(tablet.get(&format!("{}/v1/me", cloud.url)).await.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(laptop.get(&format!("{}/v1/me", cloud.url)).await.status(), StatusCode::OK);
    let (_, left) = cloud.api(Method::GET, "/v1/me/sessions", &token, None).await;
    assert_eq!(left.as_array().unwrap().len(), 1);
    assert_eq!(audited(&cloud, "session.revoke").await, 2);
    cloud.cloud.verify_audit().await.unwrap();
}

#[tokio::test]
async fn company_sso_sign_ins_are_not_asked_for_a_second_factor() {
    let idp = support::Idp::start("acme-client", "acme-secret").await;
    let Some(cloud) = support::cloud(Default::default()).await else { return };
    let mut alice = first_factor(&cloud, "alice@acme.test").await;
    let token = cloud.dashboard_token(&mut alice).await;
    let (app, _) = enroll(&cloud, &token).await;

    let (_, company) = cloud.api(Method::POST, "/v1/companies", &token, Some(json!({ "name": "Acme" }))).await;
    let id = company["id"].as_str().unwrap().to_owned();
    let sso = json!({ "issuer": idp.issuer(), "client_id": "acme-client", "client_secret": "acme-secret", "domains": ["acme.test"] });
    let (_, company) = cloud.api(Method::PUT, &format!("/v1/companies/{id}/sso"), &token, Some(sso)).await;
    let value = company["domains"][0]["txt_record"]["value"].as_str().unwrap().to_owned();
    cloud.dns.lock().await.insert("_carrack-verification.acme.test".into(), vec![value]);
    let (status, _) =
        cloud.api(Method::POST, &format!("/v1/companies/{id}/domains/acme.test/verify"), &token, None).await;
    assert_eq!(status, StatusCode::OK);

    // The company's IdP owns the second factor for its sign-ins.
    idp.set_user("alice-sub", "alice@acme.test", true);
    let mut by_sso = Browser::new();
    let response = by_sso.post_form(&format!("{}/login/sso", cloud.url), &[("email", "alice@acme.test")]).await;
    let location = response.headers()["location"].to_str().unwrap().to_owned();
    let page = by_sso.follow_to_page(&location).await;
    assert!(page.text().await.unwrap().contains("Signed in as"), "no second step");
    let claims = id_token(&cloud, &mut by_sso).await;
    assert_eq!(claims["amr"], json!(["sso"]));

    // An email link to the same account still needs it.
    let mut by_email = first_factor(&cloud, "alice@acme.test").await;
    assert_eq!(second_factor(&cloud, &mut by_email, &code(&app, 1)).await.status(), StatusCode::SEE_OTHER);
    assert_eq!(id_token(&cloud, &mut by_email).await["amr"], json!(["email", "mfa", "otp"]));
}

#[tokio::test]
async fn github_links_from_the_account_settings_to_the_signed_in_account() {
    let (github, base) = support::FakeGitHub::start().await;
    let config = carrack_cloud::GitHub {
        client_id: "gh-client".into(),
        client_secret: "gh-secret".into(),
        url: base.parse().unwrap(),
        api_url: format!("{base}/api/").parse().unwrap(),
    };
    let options = support::Options { github: Some(config), ..Default::default() };
    let Some(cloud) = support::cloud(options).await else { return };
    let mut browser = first_factor(&cloud, "fay@example.com").await;
    let token = cloud.dashboard_token(&mut browser).await;

    // A GitHub account with another email links, because the person asked.
    github.set(11, "fay-gh", json!([{ "email": "fay@personal.test", "primary": true, "verified": true }]));
    let back = "http://localhost:3000/account";
    let landed = browser.follow(&format!("{}/account/link/github?return_to={back}", cloud.url), back).await;
    assert_eq!(landed, back);
    let (_, security) = cloud.api(Method::GET, "/v1/me/security", &token, None).await;
    let providers: Vec<&str> =
        security["identities"].as_array().unwrap().iter().map(|i| i["provider"].as_str().unwrap()).collect();
    assert_eq!(providers, ["email", "github"]);

    // Signing in with that GitHub account reaches this account.
    let mut other = Browser::new();
    let page = other.follow_to_page(&format!("{}/login/github", cloud.url)).await;
    assert!(page.text().await.unwrap().contains("fay@example.com"));

    // Elsewhere goes nowhere, and a signed-out browser signs in first.
    let refused = browser.get(&format!("{}/account/link/github?return_to=https://evil.test/", cloud.url)).await;
    assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
    let mut signed_out = Browser::new();
    let response = signed_out.get(&format!("{}/account/link/github?return_to={back}", cloud.url)).await;
    assert!(
        response.headers()["location"].to_str().unwrap().starts_with("/login?return_to=%2Faccount%2Flink%2Fgithub")
    );

    // A GitHub account linked elsewhere is refused.
    let mut someone = first_factor(&cloud, "gus@example.com").await;
    let page = someone.follow_to_page(&format!("{}/account/link/github?return_to={back}", cloud.url)).await;
    assert_eq!(page.status(), StatusCode::BAD_REQUEST);
    assert!(page.text().await.unwrap().contains("linked to another Carrack account"));
    cloud.cloud.verify_audit().await.unwrap();
}

/// The cloud's own pages show the person's generated avatar: blobatar from
/// the user id, drawn by a module script loading blobatar from the cloud
/// itself, so nothing leaves it.
#[tokio::test]
async fn the_second_factor_page_shows_the_generated_avatar() {
    let Some(cloud) = support::cloud(Default::default()).await else { return };
    let mut browser = first_factor(&cloud, "ida@example.com").await;
    let token = cloud.dashboard_token(&mut browser).await;
    let (_, security) = cloud.api(Method::GET, "/v1/me/security", &token, None).await;
    let user_id = security["user"]["id"].as_str().unwrap().to_owned();
    enroll(&cloud, &token).await;

    let mut next = first_factor(&cloud, "ida@example.com").await;
    let page = next.get(&format!("{}/login/two-factor?return_to=%2F", cloud.url)).await;
    let csp = page.headers()["content-security-policy"].to_str().unwrap().to_owned();
    let body = page.text().await.unwrap();
    let seed = carrack_core::identity::avatar_seed(&user_id);
    assert!(body.contains(&format!(r#"data-blobatar="{seed}""#)), "{body}");
    assert!(body.contains("from '/assets/blobatar-2.7.0.js'"));
    assert!(csp.contains("script-src 'nonce-") && csp.contains(" 'self'"), "{csp}");

    let script = cloud.http.get(format!("{}/assets/blobatar-2.7.0.js", cloud.url)).send().await.unwrap();
    assert_eq!(script.headers()["content-type"], "text/javascript; charset=utf-8");
    assert!(script.text().await.unwrap().contains("as blobatar"));
}
