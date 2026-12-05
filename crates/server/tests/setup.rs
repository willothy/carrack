//! First-run setup: an empty server's one-time setup token creates the first
//! administrator token once, expires, and is never a credential itself; the
//! bootstrap token can expire.

use std::{net::SocketAddr, sync::Arc};

use chrono::{TimeDelta, Utc};
use gantry_core::{
    Gantry,
    audit::{Actor, AuditRecord},
    auth::TokenKind,
    blob::{BlobStore, Bucket},
    service::{GantryConfig, NewToken},
};
use object_store::memory::InMemory;
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};

struct Server {
    base: String,
    gantry: Arc<Gantry>,
    http: Client,
    _meta: Box<dyn std::any::Any + Send + Sync>,
}

async fn start() -> Server {
    let (guard, meta) = gantry_meta_tests::fixtures::from_env().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let config = GantryConfig { public_url: base.parse().unwrap(), trust_proxy_headers: false };
    let blobs = BlobStore::new(Bucket::new(Arc::new(InMemory::new()), ""));
    let gantry = Arc::new(Gantry::new(meta, blobs, config).await.unwrap());
    let app = gantry_server::app(gantry.clone()).into_make_service_with_connect_info::<SocketAddr>();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    Server { base, gantry, http: Client::new(), _meta: guard }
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
        self.gantry.mint_token(new, None, audit).await.unwrap().1
    }
}

#[tokio::test]
async fn the_setup_token_creates_one_administrator_once() {
    let server = start().await;
    // An org without members (GANTRY_DEFAULT_ORG) still counts as empty.
    let org = gantry_core::model::Org {
        id: gantry_core::model::new_id(),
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
    server.gantry.meta.create_org(&org, &record).await.unwrap();
    let token = gantry_server::setup::issue_if_needed(&server.gantry).await.unwrap().expect("an empty server");
    let other = gantry_server::setup::issue_if_needed(&server.gantry).await.unwrap().expect("another replica's");
    assert_eq!(server.me(&token).await, StatusCode::UNAUTHORIZED, "a setup token is not a credential");
    let page = server.http.get(format!("{}/setup", server.base)).send().await.unwrap().text().await.unwrap();
    assert!(page.contains("<form"));

    let wrong = format!("{}x", &token[..token.len() - 1]);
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
    assert!(gantry_server::setup::issue_if_needed(&server.gantry).await.unwrap().is_none());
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
    let admin = gantry_core::auth::generate_token().2;
    server.gantry.ensure_bootstrap_token_until(&admin, Some(Utc::now() - TimeDelta::seconds(1))).await.unwrap();
    assert_eq!(server.me(&admin).await, StatusCode::UNAUTHORIZED);
    // An expired bootstrap token stays expired across restarts, and a
    // server that had an administrator is not offered setup again.
    server.gantry.ensure_bootstrap_token_until(&admin, None).await.unwrap();
    assert_eq!(server.me(&admin).await, StatusCode::UNAUTHORIZED);
    assert!(gantry_server::setup::issue_if_needed(&server.gantry).await.unwrap().is_none());

    let later = gantry_core::auth::generate_token().2;
    let server = start().await;
    server.gantry.ensure_bootstrap_token_until(&later, Some(Utc::now() + TimeDelta::hours(1))).await.unwrap();
    assert_eq!(server.me(&later).await, StatusCode::OK);
    assert!(gantry_server::setup::issue_if_needed(&server.gantry).await.unwrap().is_none());
}
