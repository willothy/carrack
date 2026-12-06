//! First-run setup: an empty server's one-time setup token creates the first
//! administrator token once, expires, and is never a credential itself; the
//! bootstrap token can expire.

use std::{net::SocketAddr, sync::Arc};

use carrack_core::{
    Carrack,
    audit::{Actor, AuditRecord},
    auth::TokenKind,
    blob::{BlobStore, Bucket},
    service::{CarrackConfig, NewToken},
};
use chrono::{TimeDelta, Utc};
use object_store::memory::InMemory;
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};

struct Server {
    base: String,
    carrack: Arc<Carrack>,
    http: Client,
    _meta: Box<dyn std::any::Any + Send + Sync>,
}

async fn start() -> Server {
    let (guard, meta) = carrack_meta_tests::fixtures::from_env().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let config = CarrackConfig { public_url: base.parse().unwrap(), trust_proxy_headers: false };
    let blobs = BlobStore::new(Bucket::new(Arc::new(InMemory::new()), ""));
    let carrack = Arc::new(Carrack::new(meta, blobs, config).await.unwrap());
    let app = carrack_server::app(carrack.clone()).into_make_service_with_connect_info::<SocketAddr>();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    Server { base, carrack, http: Client::new(), _meta: guard }
}

impl Server {
    async fn redeem(&self, token: &str) -> (StatusCode, Value) {
        let response =
            self.http.post(format!("{}/setup", self.base)).json(&json!({ "token": token })).send().await.unwrap();
        let status = response.status();
        (status, response.json().await.unwrap_or(Value::Null))
    }

    async fn me(&self, token: &str) -> StatusCode {
        self.http.get(format!("{}/api/v1/me", self.base)).bearer_auth(token).send().await.unwrap().status()
    }

    async fn setup_token(&self, expires_in: TimeDelta) -> String {
        let new = NewToken {
            kind: TokenKind::Setup,
            org_id: None,
            user_id: None,
            name: "setup".into(),
            description: None,
            grants: vec![],
            instance_admin: false,
            allowed_cidrs: vec![],
            expires_at: Some(Utc::now() + expires_in),
        };
        let audit = AuditRecord {
            org_id: None,
            actor: Actor::system(),
            action: "setup.token".into(),
            target: String::new(),
            details: json!({}),
            ip: None,
            user_agent: None,
        };
        self.carrack.mint_token(new, None, audit).await.unwrap().1
    }
}

#[tokio::test]
async fn the_setup_token_creates_one_administrator_once() {
    let server = start().await;
    // An org without members (CARRACK_DEFAULT_ORG) still counts as empty.
    let org = carrack_core::model::Org {
        id: carrack_core::model::new_id(),
        slug: "default".into(),
        name: "default".into(),
        created_at: Utc::now(),
    };
    let record = AuditRecord {
        org_id: None,
        actor: Actor::system(),
        action: "org.create".into(),
        target: "default".into(),
        details: json!({}),
        ip: None,
        user_agent: None,
    };
    server.carrack.meta.create_org(&org, &record).await.unwrap();
    let token = carrack_server::setup::issue_if_needed(&server.carrack).await.unwrap().expect("an empty server");
    let other = carrack_server::setup::issue_if_needed(&server.carrack).await.unwrap().expect("another replica's");
    assert_eq!(server.me(&token).await, StatusCode::UNAUTHORIZED, "a setup token is not a credential");
    let page = server.http.get(format!("{}/setup", server.base)).send().await.unwrap().text().await.unwrap();
    assert!(page.contains("<form"));

    let flipped = if token.ends_with('x') { 'y' } else { 'x' };
    let wrong = format!("{}{flipped}", &token[..token.len() - 1]);
    assert_eq!(server.redeem(&wrong).await.0, StatusCode::UNAUTHORIZED);
    // Two requests race with the same token: exactly one gets the admin token.
    let (first, second) = tokio::join!(server.redeem(&token), server.redeem(&token));
    let mut statuses = [first.0, second.0];
    statuses.sort();
    assert_eq!(statuses, [StatusCode::CREATED, StatusCode::UNAUTHORIZED]);
    let admin = [first.1, second.1].into_iter().find_map(|b| b["token"].as_str().map(str::to_owned)).unwrap();
    let created = server
        .http
        .post(format!("{}/api/v1/orgs", server.base))
        .bearer_auth(&admin)
        .json(&json!({ "slug": "acme" }))
        .send()
        .await
        .unwrap();
    assert_eq!(created.status(), StatusCode::CREATED);
    assert_eq!(server.redeem(&token).await.0, StatusCode::UNAUTHORIZED, "single use");
    assert_eq!(server.redeem(&other).await.0, StatusCode::UNAUTHORIZED, "setup spends every setup token");
    assert!(carrack_server::setup::issue_if_needed(&server.carrack).await.unwrap().is_none());
}

#[tokio::test]
async fn setup_tokens_expire_and_forms_get_a_page() {
    let server = start().await;
    let expired = server.setup_token(TimeDelta::seconds(-1)).await;
    assert_eq!(server.redeem(&expired).await.0, StatusCode::UNAUTHORIZED);
    let valid = server.setup_token(TimeDelta::hours(1)).await;
    let response = server
        .http
        .post(format!("{}/setup", server.base))
        .form(&[("token", valid.as_str()), ("name", "ops")])
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
    let page = response.text().await.unwrap();
    let admin = page.split("<code>").nth(1).and_then(|s| s.split("</code>").next()).unwrap();
    assert_eq!(server.me(admin).await, StatusCode::OK);
}

#[tokio::test]
async fn the_bootstrap_token_can_expire() {
    let server = start().await;
    let admin = carrack_core::auth::generate_token().2;
    server.carrack.ensure_bootstrap_token_until(&admin, Some(Utc::now() - TimeDelta::seconds(1))).await.unwrap();
    assert_eq!(server.me(&admin).await, StatusCode::UNAUTHORIZED);
    // An expired bootstrap token stays expired across restarts, and a
    // server that had an administrator is not offered setup again.
    server.carrack.ensure_bootstrap_token_until(&admin, None).await.unwrap();
    assert_eq!(server.me(&admin).await, StatusCode::UNAUTHORIZED);
    assert!(carrack_server::setup::issue_if_needed(&server.carrack).await.unwrap().is_none());

    let later = carrack_core::auth::generate_token().2;
    let server = start().await;
    server.carrack.ensure_bootstrap_token_until(&later, Some(Utc::now() + TimeDelta::hours(1))).await.unwrap();
    assert_eq!(server.me(&later).await, StatusCode::OK);
    assert!(carrack_server::setup::issue_if_needed(&server.carrack).await.unwrap().is_none());
}

#[tokio::test]
async fn the_first_person_to_sign_in_claims_the_instance() {
    let server = start().await;
    let token = server.setup_token(TimeDelta::hours(1)).await;
    let (status, created) = server.redeem(&token).await;
    assert_eq!(status, StatusCode::CREATED);
    let admin = created["token"].as_str().unwrap().to_owned();
    let claim = created["admin_claim"].as_str().unwrap().to_owned();
    assert_eq!(server.me(&claim).await, StatusCode::UNAUTHORIZED, "a claim is not a credential");
    let api = |method: reqwest::Method, path: &str, credential: &str, body: Option<Value>| {
        let mut request = server.http.request(method, format!("{}{path}", server.base)).bearer_auth(credential);
        if let Some(body) = body {
            request = request.json(&body);
        }
        async move {
            let response = request.send().await.unwrap();
            let status = response.status();
            (status, response.json::<Value>().await.unwrap_or(Value::Null))
        }
    };
    let (status, _) = api(reqwest::Method::POST, "/api/v1/orgs", &admin, Some(json!({ "slug": "acme" }))).await;
    assert_eq!(status, StatusCode::CREATED);
    let org = server.carrack.meta.org_by_slug("acme").await.unwrap().unwrap();

    // Ada signs in through acme's SSO (a session as the SSO callback mints one).
    let now = Utc::now();
    let user = carrack_core::identity::User {
        id: carrack_core::model::new_id(),
        email: "ada@acme.dev".into(),
        name: Some("Ada".into()),
        created_at: now,
        last_login_at: Some(now),
        suspended_at: None,
    };
    let identity = carrack_core::identity::UserIdentity {
        issuer: "https://idp.acme.dev".into(),
        subject: "ada".into(),
        user_id: user.id.clone(),
        created_at: now,
    };
    let record = |action: &str| AuditRecord {
        org_id: Some(org.id.clone()),
        actor: Actor::system(),
        action: action.into(),
        target: String::new(),
        details: json!({}),
        ip: None,
        user_agent: None,
    };
    server.carrack.meta.create_user(&user, &identity, &record("user.create")).await.unwrap();
    server
        .carrack
        .meta
        .set_membership(&org.id, &user.id, carrack_core::identity::Role::Member, &record("member.add"))
        .await
        .unwrap();
    let session = |user_id: &str, kind: TokenKind| NewToken {
        kind,
        org_id: Some(org.id.clone()),
        user_id: Some(user_id.to_owned()),
        name: "session".into(),
        description: None,
        grants: vec![],
        instance_admin: false,
        allowed_cidrs: vec![],
        expires_at: Some(Utc::now() + TimeDelta::hours(12)),
    };
    let ada = server
        .carrack
        .mint_token(session(&user.id, TokenKind::Session), Some(user.id.clone()), record("auth.login"))
        .await
        .unwrap()
        .1;
    let (status, _) = api(reqwest::Method::POST, "/api/v1/gc?dry_run=true", &ada, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, claimed) =
        api(reqwest::Method::POST, "/api/v1/instance/claim", &ada, Some(json!({ "claim": claim }))).await;
    assert_eq!(status, StatusCode::CREATED, "{claimed}");
    assert_eq!((claimed["user"]["email"].as_str(), claimed["granted_by"].as_str()), (Some("ada@acme.dev"), None));
    let (status, _) = api(reqwest::Method::POST, "/api/v1/instance/claim", &ada, Some(json!({ "claim": claim }))).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "single use");

    // Her session now acts as an instance administrator, and she administers acme.
    let (_, me) = api(reqwest::Method::GET, "/api/v1/me", &ada, None).await;
    assert_eq!(me["instance_admin"], true);
    assert_eq!(me["memberships"][0]["role"], "admin");
    let (status, run) = api(reqwest::Method::POST, "/api/v1/gc?dry_run=true", &ada, None).await;
    assert_eq!(status, StatusCode::OK, "{run}");
    let (status, _) = api(reqwest::Method::POST, "/api/v1/orgs", &ada, Some(json!({ "slug": "globex" }))).await;
    assert_eq!(status, StatusCode::CREATED);
    // Her API tokens keep their own grants.
    let (status, minted) = api(
        reqwest::Method::POST,
        "/api/v1/orgs/acme/tokens",
        &ada,
        Some(json!({ "name": "laptop", "grants": [{ "registries": "*", "actions": ["read"] }] })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{minted}");
    let (status, _) =
        api(reqwest::Method::POST, "/api/v1/gc?dry_run=true", minted["secret"].as_str().unwrap(), None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // The last person holding the role keeps it; granting is audited, and revoking takes effect at once.
    let (status, _) = api(reqwest::Method::DELETE, &format!("/api/v1/instance/admins/{}", user.id), &admin, None).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let bob = carrack_core::identity::User {
        id: carrack_core::model::new_id(),
        email: "bob@acme.dev".into(),
        name: None,
        ..user.clone()
    };
    let bob_identity =
        carrack_core::identity::UserIdentity { subject: "bob".into(), user_id: bob.id.clone(), ..identity };
    server.carrack.meta.create_user(&bob, &bob_identity, &record("user.create")).await.unwrap();
    let (status, _) = api(reqwest::Method::PUT, &format!("/api/v1/instance/admins/{}", bob.id), &ada, None).await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _) = api(reqwest::Method::PUT, &format!("/api/v1/instance/admins/{}", bob.id), &ada, None).await;
    assert_eq!(status, StatusCode::OK, "granting again changes nothing");
    let (_, admins) = api(reqwest::Method::GET, "/api/v1/instance/admins", &admin, None).await;
    let emails: Vec<&str> = admins.as_array().unwrap().iter().map(|a| a["user"]["email"].as_str().unwrap()).collect();
    assert_eq!(emails, ["ada@acme.dev", "bob@acme.dev"]);
    assert_eq!(admins[1]["granted_by"], json!(user.id));
    let (status, _) = api(reqwest::Method::DELETE, &format!("/api/v1/instance/admins/{}", user.id), &admin, None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = api(reqwest::Method::POST, "/api/v1/gc?dry_run=true", &ada, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = api(reqwest::Method::GET, "/api/v1/instance/admins", &ada, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (_, events) = api(reqwest::Method::GET, "/api/v1/audit?limit=100", &admin, None).await;
    let actions: Vec<&str> = events.as_array().unwrap().iter().map(|e| e["action"].as_str().unwrap()).collect();
    for action in ["setup.claim", "instance_admin.grant", "instance_admin.revoke"] {
        assert!(actions.contains(&action), "{action} in {actions:?}");
    }
    assert_eq!(actions.iter().filter(|a| **a == "instance_admin.grant").count(), 2);
}

/// GANT-31 F5: the first-administrator claim is meant only for
/// `POST /api/v1/instance/claim` by a signed-in person, but it is a
/// setup-kind token and `/setup` accepts any setup-kind token, so whoever
/// holds the claim mints a fresh instance-administrator API token with it
/// (and a fresh claim) without signing in.
#[tokio::test]
async fn the_first_admin_claim_is_not_a_setup_token() {
    let server = start().await;
    let setup = server.setup_token(TimeDelta::hours(1)).await;
    let (status, created) = server.redeem(&setup).await;
    assert_eq!(status, StatusCode::CREATED);
    let claim = created["admin_claim"].as_str().unwrap().to_owned();

    let (status, minted) = server.redeem(&claim).await;
    if let Some(token) = minted["token"].as_str() {
        let admins = server
            .http
            .get(format!("{}/api/v1/instance/admins", server.base))
            .bearer_auth(token)
            .send()
            .await
            .unwrap()
            .status();
        assert_ne!(admins, StatusCode::OK, "the claim minted an instance administrator token");
    }
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{minted}");
}

/// GANT-31 F11: "the last person holding the role keeps it" is a read, then
/// a delete, outside one transaction: two administrators revoked at once
/// both see two holders and both go.
#[tokio::test]
async fn concurrent_revokes_never_leave_no_instance_administrator() {
    let server = start().await;
    let setup = server.setup_token(TimeDelta::hours(1)).await;
    let (_, created) = server.redeem(&setup).await;
    let admin = created["token"].as_str().unwrap().to_owned();
    let audit = AuditRecord {
        org_id: None,
        actor: Actor::system(),
        action: "user.create".into(),
        target: String::new(),
        details: json!({}),
        ip: None,
        user_agent: None,
    };
    for round in 0..20 {
        let mut ids = Vec::new();
        for n in 0..2 {
            let id = carrack_core::model::new_id();
            let user = carrack_core::identity::User {
                id: id.clone(),
                email: format!("admin{round}-{n}@example.com"),
                name: None,
                created_at: Utc::now(),
                last_login_at: None,
                suspended_at: None,
            };
            let identity = carrack_core::identity::UserIdentity {
                issuer: "https://idp.test".into(),
                subject: id.clone(),
                user_id: id.clone(),
                created_at: Utc::now(),
            };
            server.carrack.meta.create_user(&user, &identity, &audit).await.unwrap();
            let url = format!("{}/api/v1/instance/admins/{id}", server.base);
            assert!(server.http.put(url).bearer_auth(&admin).send().await.unwrap().status().is_success());
            ids.push(id);
        }
        let revoke = |id: &String| {
            server.http.delete(format!("{}/api/v1/instance/admins/{id}", server.base)).bearer_auth(&admin).send()
        };
        let (a, b) = tokio::join!(revoke(&ids[0]), revoke(&ids[1]));
        let statuses = [a.unwrap().status(), b.unwrap().status()];
        let left = server.carrack.meta.instance_admins().await.unwrap().len();
        assert!(left >= 1, "round {round}: both revokes succeeded ({statuses:?}); nobody holds the role");
        for admin_left in server.carrack.meta.instance_admins().await.unwrap() {
            server.carrack.meta.revoke_instance_admin(&admin_left.user.id, &audit).await.unwrap();
        }
    }
}
