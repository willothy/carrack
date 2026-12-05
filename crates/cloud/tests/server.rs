//! A registry server in cloud mode against a real cloud: registration,
//! signing in through the cloud, access only by invitation or auto-join
//! domain, one session across orgs, and access ending the moment a
//! membership or team grant does.

mod support;

use std::{collections::HashMap, net::SocketAddr, sync::Arc};

use base64::{Engine, engine::general_purpose::STANDARD};
use carrack_core::{
    Carrack,
    blob::{BlobStore, Bucket},
    encryption::{CLOUD_KEY_CONTEXT, CLOUD_SECRET_CONTEXT, EncryptionKey},
    service::CarrackConfig,
};
use carrack_server::{
    Settings,
    cloud::{ASSERTION_TYPE, ClientKey, CloudConfig, CloudMode, Credentials},
};
use object_store::memory::InMemory;
use reqwest::{Client, Method, StatusCode};
use serde_json::{Value, json};
use sqlx::Connection;
use support::{Browser, Options, PRIMARY_CLIENT, PRIMARY_SECRET, TestCloud, query};

const DASHBOARD: &str = "http://dash.test";

struct Registry {
    base: String,
    admin: String,
    carrack: Arc<Carrack>,
    key: EncryptionKey,
    http: Client,
    _meta: Box<dyn std::any::Any + Send + Sync>,
}

fn key() -> EncryptionKey {
    STANDARD.encode([9u8; 32]).parse().unwrap()
}

/// Binds a listener for a registry server, so its URL is known before the
/// cloud (which needs the hosted server's URL) starts.
async fn listener() -> (tokio::net::TcpListener, String) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    (listener, base)
}

async fn registry(listener: tokio::net::TcpListener, base: String, config: CloudConfig) -> (Registry, Arc<CloudMode>) {
    let (guard, meta) = carrack_meta_tests::fixtures::turso().await.unwrap();
    let config_g = CarrackConfig { public_url: base.parse().unwrap(), trust_proxy_headers: false };
    let blobs = BlobStore::new(Bucket::new(Arc::new(InMemory::new()), ""));
    let carrack = Arc::new(Carrack::new(Arc::new(meta), blobs, config_g).await.unwrap().with_encryption_key(key()));
    let admin = carrack_core::auth::generate_token().2;
    carrack.ensure_bootstrap_token(&admin).await.unwrap();
    // Every request asks the cloud whether its cloud session is still live.
    let cloud = Arc::new(CloudMode::new(config).with_session_check_ttl(std::time::Duration::ZERO));
    let settings = Settings {
        dashboard_origins: vec![DASHBOARD.parse().unwrap()],
        encryption_key: Some(key()),
        cloud: Some(cloud.clone()),
        ..Default::default()
    };
    let app = carrack_server::app_with(carrack.clone(), settings).into_make_service_with_connect_info::<SocketAddr>();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    cloud.start(carrack.clone(), key()).await.unwrap();
    let registry = Registry { base, admin, carrack, key: key(), http: Client::new(), _meta: Box::new(guard) };
    (registry, cloud)
}

impl Registry {
    async fn call(&self, method: Method, path: &str, token: &str, body: Option<Value>) -> (StatusCode, Value) {
        let mut request = self.http.request(method, format!("{}{path}", self.base)).bearer_auth(token);
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request.send().await.unwrap();
        let status = response.status();
        (status, response.json().await.unwrap_or(Value::Null))
    }

    async fn admin(&self, method: Method, path: &str, body: Option<Value>) -> Value {
        let (status, body) = self.call(method, path, &self.admin.clone(), body).await;
        assert!(status.is_success(), "{path}: {status} {body}");
        body
    }

    /// Signs the browser's cloud user in to this server, as the dashboard
    /// does, and returns the session.
    async fn session(&self, browser: &mut Browser, path: &str) -> String {
        let (verifier, challenge) = support::pkce();
        let url = format!(
            "{}{path}?redirect_uri={DASHBOARD}/cb&state=st&code_challenge={challenge}&code_challenge_method=S256",
            self.base
        );
        let landed = browser.follow(&url, DASHBOARD).await;
        assert_eq!(query(&landed, "state").as_deref(), Some("st"));
        let code = query(&landed, "code").unwrap_or_else(|| panic!("no code: {landed}"));
        let response = self
            .http
            .post(format!("{}/auth/token", self.base))
            .json(&json!({ "code": code, "code_verifier": verifier }))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body: Value = response.json().await.unwrap();
        body["token"].as_str().unwrap().to_owned()
    }
}

/// A tenant in the cloud and its registration token.
async fn tenant(cloud: &TestCloud, slug: &str) -> String {
    let mut owner = Browser::new();
    cloud.sign_in_by_email(&mut owner, &format!("owner@{slug}.test")).await;
    let token = cloud.dashboard_token(&mut owner).await;
    let (_, created) = cloud.api(Method::POST, "/v1/tenants", &token, Some(json!({ "slug": slug }))).await;
    created["registration_token"].as_str().unwrap().to_owned()
}

async fn linked(cloud: &TestCloud) -> (Registry, Arc<CloudMode>) {
    let registration = tenant(cloud, "acme").await;
    let (listener, base) = listener().await;
    let config = CloudConfig { url: cloud.url.parse().unwrap(), registration_token: Some(registration), primary: None };
    let (registry, mode) = registry(listener, base, config).await;
    for _ in 0..100 {
        if mode.client().is_some() {
            return (registry, mode);
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("the server did not register");
}

fn names(orgs: &Value) -> Vec<&str> {
    orgs.as_array().unwrap().iter().map(|o| o["slug"].as_str().unwrap()).collect()
}

#[tokio::test]
async fn access_comes_only_from_invitations_and_domains() {
    let Some(cloud) = support::cloud(Options::default()).await else { return };
    let (server, _) = linked(&cloud).await;
    let status: Value =
        server.http.get(format!("{}/auth/sso", server.base)).send().await.unwrap().json().await.unwrap();
    assert_eq!(status, json!({ "enabled": true, "provider": "carrack-cloud" }));
    let status: Value =
        server.http.get(format!("{}/auth/acme/sso", server.base)).send().await.unwrap().json().await.unwrap();
    assert_eq!(status["provider"], "carrack-cloud");

    for org in ["acme", "beta"] {
        server.admin(Method::POST, "/api/v1/orgs", Some(json!({ "slug": org }))).await;
    }
    server
        .admin(Method::POST, "/api/v1/orgs/acme/registries", Some(json!({ "slug": "containers", "format": "oci" })))
        .await;
    server.admin(Method::POST, "/api/v1/orgs/beta/registries", Some(json!({ "slug": "js", "format": "npm" }))).await;
    let readers = json!({ "slug": "readers", "name": "Readers", "grants": [{ "registries": "containers", "actions": ["read"] }] });
    server.admin(Method::POST, "/api/v1/orgs/acme/teams", Some(readers)).await;

    // Signing in creates the user and nothing else.
    let mut ada = Browser::new();
    cloud.sign_in_by_email(&mut ada, "ada@example.test").await;
    let session = server.session(&mut ada, "/auth/login").await;
    let (_, me) = server.call(Method::GET, "/api/v1/me", &session, None).await;
    assert_eq!((me["kind"].as_str(), me["memberships"].clone()), (Some("user"), json!([])));
    assert_eq!(me["session"]["org"], Value::Null);
    let (_, orgs) = server.call(Method::GET, "/api/v1/orgs", &session, None).await;
    assert_eq!(orgs, json!([]));
    let packages = "/api/v1/orgs/acme/registries/containers/packages";
    assert_eq!(server.call(Method::GET, packages, &session, None).await.0, StatusCode::NOT_FOUND);
    let (status, _) = server.call(Method::POST, "/api/v1/orgs", &session, Some(json!({ "slug": "mine" }))).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "only the hosted server lets users create orgs");

    // An invitation, accepted, grants the role and teams it names.
    let invite = json!({ "email": "Ada@Example.test", "role": "member", "teams": ["readers"] });
    let invitation = server.admin(Method::POST, "/api/v1/orgs/acme/invitations", Some(invite)).await;
    assert_eq!(
        (invitation["email"].as_str(), invitation["teams"].clone()),
        (Some("ada@example.test"), json!(["readers"]))
    );
    let carol = server
        .admin(Method::POST, "/api/v1/orgs/acme/invitations", Some(json!({ "email": "carol@example.test" })))
        .await;
    let (_, mine) = server.call(Method::GET, "/api/v1/invitations", &session, None).await;
    assert_eq!(mine.as_array().unwrap().len(), 1);
    assert_eq!(mine[0]["org"]["slug"], "acme");
    let carols = format!("/api/v1/invitations/{}/accept", carol["id"].as_str().unwrap());
    assert_eq!(server.call(Method::POST, &carols, &session, None).await.0, StatusCode::NOT_FOUND);
    let accept = format!("/api/v1/invitations/{}/accept", mine[0]["id"].as_str().unwrap());
    let (status, accepted) = server.call(Method::POST, &accept, &session, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!((accepted["org"]["slug"].as_str(), accepted["role"].as_str()), (Some("acme"), Some("member")));
    assert_eq!(server.call(Method::GET, packages, &session, None).await.0, StatusCode::OK);
    assert_eq!(
        server.call(Method::GET, "/api/v1/orgs/acme/invitations", &session, None).await.0,
        StatusCode::FORBIDDEN
    );

    // Beta auto-joins example.test as admins: the next sign-in joins it.
    let domains = json!({ "domains": [{ "domain": "Example.test", "role": "admin" }] });
    let (status, saved) =
        server.call(Method::PUT, "/api/v1/orgs/beta/domains", &server.admin.clone(), Some(domains)).await;
    assert_eq!(
        (status, saved),
        (StatusCode::OK, json!({ "domains": [{ "domain": "example.test", "role": "admin" }] }))
    );
    let second = server.session(&mut ada, "/auth/beta/login").await;
    let (_, me) = server.call(Method::GET, "/api/v1/me", &second, None).await;
    let roles: Vec<(&str, &str)> = me["memberships"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| (m["org"]["slug"].as_str().unwrap(), m["role"].as_str().unwrap()))
        .collect();
    assert_eq!(roles, [("acme", "member"), ("beta", "admin")]);

    // One session acts in both orgs, each with its own role.
    let (_, orgs) = server.call(Method::GET, "/api/v1/orgs", &session, None).await;
    assert_eq!(names(&orgs), ["acme", "beta"]);
    assert_eq!(
        server.call(Method::GET, "/api/v1/orgs/beta/registries/js/packages", &session, None).await.0,
        StatusCode::OK
    );
    assert_eq!(server.call(Method::GET, "/api/v1/orgs/beta/invitations", &session, None).await.0, StatusCode::OK);
    let token = json!({ "name": "ci", "grants": [{ "registries": "js", "actions": ["read", "write"] }] });
    let (status, created) = server.call(Method::POST, "/api/v1/orgs/beta/tokens", &session, Some(token)).await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(created["token"]["user_id"], me["user"]["id"]);

    // Someone else signs in: no orgs, and nobody else's invitations.
    let mut eve = Browser::new();
    cloud.sign_in_by_email(&mut eve, "eve@elsewhere.test").await;
    let eves = server.session(&mut eve, "/auth/login").await;
    assert_eq!(server.call(Method::GET, "/api/v1/orgs", &eves, None).await.1, json!([]));
    assert_eq!(server.call(Method::GET, "/api/v1/invitations", &eves, None).await.1, json!([]));
    assert_eq!(server.call(Method::POST, &carols, &eves, None).await.0, StatusCode::NOT_FOUND);
    assert_eq!(server.call(Method::GET, packages, &eves, None).await.0, StatusCode::NOT_FOUND);
    assert_eq!(server.call(Method::GET, "/api/v1/orgs/beta", &eves, None).await.0, StatusCode::NOT_FOUND);

    // Per-org SSO is off in cloud mode.
    let sso = json!({ "issuer": "https://idp.test", "client_id": "x", "client_secret": "y" });
    assert_eq!(
        server.call(Method::PUT, "/api/v1/orgs/acme/sso", &server.admin.clone(), Some(sso)).await.0,
        StatusCode::CONFLICT
    );
}

/// Access is computed on every request, so a live cloud session loses an
/// org the moment its membership or team grant goes.
#[tokio::test]
async fn removing_members_and_grants_cuts_live_sessions() {
    let Some(cloud) = support::cloud(Options::default()).await else { return };
    let (server, _) = linked(&cloud).await;
    for org in ["acme", "beta"] {
        server.admin(Method::POST, "/api/v1/orgs", Some(json!({ "slug": org }))).await;
        server
            .admin(
                Method::POST,
                &format!("/api/v1/orgs/{org}/registries"),
                Some(json!({ "slug": "containers", "format": "oci" })),
            )
            .await;
    }
    let readers = json!({ "slug": "readers", "name": "Readers", "grants": [{ "registries": "containers", "actions": ["read"] }] });
    server.admin(Method::POST, "/api/v1/orgs/acme/teams", Some(readers)).await;
    let mut ada = Browser::new();
    cloud.sign_in_by_email(&mut ada, "ada@example.test").await;
    let session = server.session(&mut ada, "/auth/login").await;
    let (_, me) = server.call(Method::GET, "/api/v1/me", &session, None).await;
    let user_id = me["user"]["id"].as_str().unwrap().to_owned();
    server.admin(Method::PUT, &format!("/api/v1/orgs/acme/members/{user_id}"), Some(json!({ "role": "member" }))).await;
    server.admin(Method::PUT, &format!("/api/v1/orgs/acme/teams/readers/members/{user_id}"), None).await;
    server.admin(Method::PUT, &format!("/api/v1/orgs/beta/members/{user_id}"), Some(json!({ "role": "admin" }))).await;

    let acme = "/api/v1/orgs/acme/registries/containers/packages";
    let beta = "/api/v1/orgs/beta/registries/containers/packages";
    assert_eq!(server.call(Method::GET, acme, &session, None).await.0, StatusCode::OK);
    assert_eq!(server.call(Method::GET, beta, &session, None).await.0, StatusCode::OK);

    // Dropping the team's grant ends package access in acme at once.
    let none = json!({ "grants": [{ "registries": "charts", "actions": ["read"] }] });
    server.admin(Method::PATCH, "/api/v1/orgs/acme/teams/readers", Some(none)).await;
    assert_eq!(server.call(Method::GET, acme, &session, None).await.0, StatusCode::NOT_FOUND);
    assert_eq!(server.call(Method::GET, "/api/v1/orgs/acme", &session, None).await.0, StatusCode::OK);
    // Removing the membership ends the org; the other org is untouched.
    assert_eq!(
        server
            .call(Method::DELETE, &format!("/api/v1/orgs/acme/members/{user_id}"), &server.admin.clone(), None)
            .await
            .0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(server.call(Method::GET, "/api/v1/orgs/acme", &session, None).await.0, StatusCode::NOT_FOUND);
    assert_eq!(server.call(Method::GET, beta, &session, None).await.0, StatusCode::OK);
    server.call(Method::DELETE, &format!("/api/v1/orgs/beta/members/{user_id}"), &server.admin.clone(), None).await;
    assert_eq!(server.call(Method::GET, beta, &session, None).await.0, StatusCode::NOT_FOUND);
    assert_eq!(server.call(Method::GET, "/api/v1/orgs", &session, None).await.1, json!([]));
}

#[tokio::test]
async fn scim_through_the_cloud_provisions_and_cuts_off_access() {
    let Some(cloud) = support::cloud(Options::default()).await else { return };
    let (server, mode) = linked(&cloud).await;
    server.admin(Method::POST, "/api/v1/orgs", Some(json!({ "slug": "acme" }))).await;
    for (slug, format) in [("containers", "oci"), ("js", "npm")] {
        let body = json!({ "slug": slug, "format": format });
        server.admin(Method::POST, "/api/v1/orgs/acme/registries", Some(body)).await;
    }
    let created = server.admin(Method::POST, "/api/v1/orgs/acme/scim/token", None).await;
    let token = created["secret"].as_str().unwrap().to_owned();
    let client_id = mode.client().unwrap().client_id;
    let endpoint = format!("{}/scim/v2/{client_id}/acme", cloud.url.trim_end_matches('/'));
    assert_eq!(
        (created["endpoint_url"].as_str(), created["served_by"].as_str()),
        (Some(endpoint.as_str()), Some("carrack-cloud"))
    );

    let http = Client::new();
    let scim = |method: Method, path: &str, credential: &str, body: Option<Value>| {
        let mut request = http.request(method, format!("{endpoint}{path}")).bearer_auth(credential);
        if let Some(body) = body {
            request = request.header("content-type", "application/scim+json").body(body.to_string());
        }
        async move {
            let response = request.send().await.unwrap();
            let status = response.status();
            let location = response.headers().get("location").map(|v| v.to_str().unwrap().to_owned());
            (status, location, response.json::<Value>().await.unwrap_or(Value::Null))
        }
    };
    let ada = json!({ "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"], "userName": "ada@example.test", "name": { "givenName": "Ada", "familyName": "L" } });
    let (status, location, user) = scim(Method::POST, "/Users", &token, Some(ada)).await;
    assert_eq!(status, StatusCode::CREATED, "{user}");
    let id = user["id"].as_str().unwrap().to_owned();
    assert_eq!(location.as_deref(), Some(format!("{endpoint}/Users/{id}").as_str()), "locations name the cloud");
    assert_eq!(user["meta"]["location"], format!("{endpoint}/Users/{id}"));
    let (status, _, body) = scim(Method::GET, "/Users", "gty_wrong", None).await;
    assert_eq!((status, body["status"].clone()), (StatusCode::UNAUTHORIZED, json!("401")));
    let (status, _, body) = http
        .get(format!("{}/scim/v2/srv_nobody/acme/Users", cloud.url.trim_end_matches('/')))
        .bearer_auth(&token)
        .send()
        .await
        .map(|r| (r.status(), (), r))
        .unwrap();
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body.json::<Value>().await.unwrap()["schemas"][0], "urn:ietf:params:scim:api:messages:2.0:Error");

    let mut db = sqlx::PgConnection::connect(&cloud.db_url()).await.unwrap();
    let accounts: i64 = sqlx::query_scalar("SELECT count(*) FROM users WHERE email = 'ada@example.test'")
        .fetch_one(&mut db)
        .await
        .unwrap();
    assert_eq!(accounts, 0, "SCIM creates no cloud account");

    let (_, _, group) = scim(
        Method::POST,
        "/Groups",
        &token,
        Some(json!({ "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"], "displayName": "Readers", "members": [{ "value": id }] })),
    )
    .await;
    assert_eq!(group["members"][0]["value"], id.as_str());
    let grants = json!({ "grants": [{ "actions": ["read"] }] });
    server.admin(Method::PATCH, "/api/v1/orgs/acme/teams/readers", Some(grants)).await;

    let mut browser = Browser::new();
    cloud.sign_in_by_email(&mut browser, "ada@example.test").await;
    let session = server.session(&mut browser, "/auth/login").await;
    let (_, me) = server.call(Method::GET, "/api/v1/me", &session, None).await;
    assert_eq!(me["user"]["id"], id.as_str(), "the first cloud sign-in claims the pending user");
    assert_eq!(names(&server.call(Method::GET, "/api/v1/orgs", &session, None).await.1), ["acme"]);
    let laptop = json!({ "name": "laptop", "grants": [{ "actions": ["read"] }] });
    let (status, created) = server.call(Method::POST, "/api/v1/orgs/acme/tokens", &session, Some(laptop)).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let personal = created["secret"].as_str().unwrap().to_owned();
    let npm = |credential: String| {
        let server = &server;
        async move { server.call(Method::GET, "/npm/acme/js/left-pad", &credential, None).await.0 }
    };
    assert_eq!(npm(personal.clone()).await, StatusCode::NOT_FOUND);

    let deactivate = json!({ "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"], "Operations": [{ "op": "replace", "value": { "active": false } }] });
    let (status, _, user) = scim(Method::PATCH, &format!("/Users/{id}"), &token, Some(deactivate)).await;
    assert_eq!((status, user["active"].clone()), (StatusCode::OK, json!(false)));
    assert_eq!(npm(personal).await, StatusCode::UNAUTHORIZED, "the personal token stops at the next request");
    assert_eq!(server.call(Method::GET, "/api/v1/orgs/acme", &session, None).await.0, StatusCode::NOT_FOUND);
    assert_eq!(server.call(Method::GET, "/api/v1/orgs", &session, None).await.1, json!([]));
}

#[tokio::test]
async fn scim_pending_users_belong_to_one_org_through_the_cloud() {
    let Some(cloud) = support::cloud(Options::default()).await else { return };
    let (server, mode) = linked(&cloud).await;
    let client_id = mode.client().unwrap().client_id;
    let http = Client::new();
    let mut tokens = HashMap::new();
    for org in ["acme", "beta"] {
        server.admin(Method::POST, "/api/v1/orgs", Some(json!({ "slug": org }))).await;
        let created = server.admin(Method::POST, &format!("/api/v1/orgs/{org}/scim/token"), None).await;
        tokens.insert(org, created["secret"].as_str().unwrap().to_owned());
    }
    let scim = |org: &'static str, method: Method, path: &str, body: Option<Value>| {
        let url = format!("{}/scim/v2/{client_id}/{org}{path}", cloud.url.trim_end_matches('/'));
        let mut request = http.request(method, url).bearer_auth(&tokens[org]);
        if let Some(body) = body {
            request = request.header("content-type", "application/scim+json").body(body.to_string());
        }
        async move {
            let response = request.send().await.unwrap();
            (response.status(), response.json::<Value>().await.unwrap_or(Value::Null))
        }
    };
    let user = |name: &str| json!({ "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"], "userName": name });
    let mut ids = HashMap::new();
    for org in ["acme", "beta"] {
        let (status, created) = scim(org, Method::POST, "/Users", Some(user("ada@example.test"))).await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
        ids.insert(org, created["id"].as_str().unwrap().to_owned());
    }
    assert_ne!(ids["acme"], ids["beta"], "each org provisions its own pending user");

    // beta's SCIM points its record at an address the attacker controls.
    let (status, moved) =
        scim("beta", Method::PUT, &format!("/Users/{}", ids["beta"]), Some(user("attacker@evil.test"))).await;
    assert_eq!(status, StatusCode::OK, "{moved}");
    let (status, _) = scim("beta", Method::GET, &format!("/Users/{}", ids["acme"]), None).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "beta's SCIM cannot reach acme's pending user");
    let (_, members) = server.call(Method::GET, "/api/v1/orgs/acme/members", &server.admin, None).await;
    assert_eq!(
        (members[0]["user"]["email"].clone(), members[0]["pending"].clone()),
        (json!("ada@example.test"), json!(true))
    );
    let adopt = server
        .call(
            Method::PUT,
            &format!("/api/v1/orgs/beta/members/{}", ids["acme"]),
            &server.admin,
            Some(json!({ "role": "member" })),
        )
        .await;
    assert_eq!(adopt.0, StatusCode::CONFLICT, "another org's pending user cannot be added: {}", adopt.1);

    let mut attacker = Browser::new();
    cloud.sign_in_by_email(&mut attacker, "attacker@evil.test").await;
    let session = server.session(&mut attacker, "/auth/login").await;
    let (_, me) = server.call(Method::GET, "/api/v1/me", &session, None).await;
    assert_eq!(me["user"]["id"], ids["beta"].as_str());
    assert_eq!(names(&server.call(Method::GET, "/api/v1/orgs", &session, None).await.1), ["beta"]);
    assert_eq!(server.call(Method::GET, "/api/v1/orgs/acme", &session, None).await.0, StatusCode::NOT_FOUND);

    let mut ada = Browser::new();
    cloud.sign_in_by_email(&mut ada, "ada@example.test").await;
    let session = server.session(&mut ada, "/auth/login").await;
    let (_, me) = server.call(Method::GET, "/api/v1/me", &session, None).await;
    assert_eq!(me["user"]["id"], ids["acme"].as_str());
    assert_eq!(names(&server.call(Method::GET, "/api/v1/orgs", &session, None).await.1), ["acme"]);
}

#[tokio::test]
async fn one_cloud_sign_in_claims_every_org_that_provisioned_the_person() {
    let Some(cloud) = support::cloud(Options::default()).await else { return };
    let (server, mode) = linked(&cloud).await;
    let client_id = mode.client().unwrap().client_id;
    let http = Client::new();
    let mut tokens = HashMap::new();
    for org in ["acme", "beta"] {
        server.admin(Method::POST, "/api/v1/orgs", Some(json!({ "slug": org }))).await;
        let created = server.admin(Method::POST, &format!("/api/v1/orgs/{org}/scim/token"), None).await;
        tokens.insert(org, created["secret"].as_str().unwrap().to_owned());
    }
    let scim = |org: &'static str, method: Method, path: &str, body: Value| {
        let url = format!("{}/scim/v2/{client_id}/{org}{path}", cloud.url.trim_end_matches('/'));
        let request = http
            .request(method, url)
            .bearer_auth(&tokens[org])
            .header("content-type", "application/scim+json")
            .body(body.to_string());
        async move {
            let response = request.send().await.unwrap();
            (response.status(), response.json::<Value>().await.unwrap_or(Value::Null))
        }
    };
    let user = json!({ "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"], "userName": "carol@example.test" });
    let mut ids = HashMap::new();
    for org in ["acme", "beta"] {
        let (status, created) = scim(org, Method::POST, "/Users", user.clone()).await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
        ids.insert(org, created["id"].as_str().unwrap().to_owned());
    }
    server
        .admin(Method::PUT, &format!("/api/v1/orgs/acme/members/{}", ids["acme"]), Some(json!({ "role": "admin" })))
        .await;
    let group = json!({ "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"], "displayName": "Readers", "members": [{ "value": ids["beta"] }] });
    let (status, readers) = scim("beta", Method::POST, "/Groups", group).await;
    assert_eq!(status, StatusCode::CREATED, "{readers}");
    let suspend = json!({ "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"], "Operations": [{ "op": "replace", "path": "active", "value": false }] });
    assert_eq!(scim("beta", Method::PATCH, &format!("/Users/{}", ids["beta"]), suspend).await.0, StatusCode::OK);

    let mut browser = Browser::new();
    cloud.sign_in_by_email(&mut browser, "carol@example.test").await;
    let session = server.session(&mut browser, "/auth/login").await;
    let (_, me) = server.call(Method::GET, "/api/v1/me", &session, None).await;
    let person = me["user"]["id"].as_str().unwrap().to_owned();
    assert_eq!(person, ids["acme"], "the oldest pending user becomes the person");
    assert_eq!(
        names(&server.call(Method::GET, "/api/v1/orgs", &session, None).await.1),
        ["acme"],
        "beta suspended them"
    );
    let (_, acme) = server.call(Method::GET, "/api/v1/orgs/acme/members", &server.admin, None).await;
    assert_eq!((acme[0]["user"]["id"].as_str(), acme[0]["role"].as_str()), (Some(person.as_str()), Some("admin")));
    let (_, beta) = server.call(Method::GET, "/api/v1/orgs/beta/members", &server.admin, None).await;
    assert_eq!(beta.as_array().unwrap().len(), 1);
    assert_eq!((beta[0]["user"]["id"].as_str(), beta[0]["role"].as_str()), (Some(person.as_str()), Some("member")));
    assert!(beta[0]["suspended_at"].is_string() && beta[0]["pending"] == json!(false), "{beta}");
    let (_, team) = server.call(Method::GET, "/api/v1/orgs/beta/teams/readers", &server.admin, None).await;
    assert_eq!(team["members"][0]["id"], person.as_str());

    let reactivate = json!({ "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"], "Operations": [{ "op": "replace", "path": "active", "value": true }] });
    let (status, resource) = scim("beta", Method::PATCH, &format!("/Users/{}", ids["beta"]), reactivate).await;
    assert_eq!(
        (status, resource["id"].as_str()),
        (StatusCode::OK, Some(ids["beta"].as_str())),
        "beta's client keeps its id"
    );
    let readers: Value = http
        .get(format!(
            "{}/scim/v2/{client_id}/beta/Groups/{}",
            cloud.url.trim_end_matches('/'),
            readers["id"].as_str().unwrap()
        ))
        .bearer_auth(&tokens["beta"])
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(readers["members"][0]["value"], ids["beta"].as_str());
    assert_eq!(names(&server.call(Method::GET, "/api/v1/orgs", &session, None).await.1), ["acme", "beta"]);

    for (org, action) in [("acme", "user.link"), ("beta", "user.claim")] {
        let (_, events) =
            server.call(Method::GET, &format!("/api/v1/orgs/{org}/audit?limit=1000"), &server.admin, None).await;
        let claim = events.as_array().unwrap().iter().find(|e| e["action"] == action);
        assert!(claim.is_some_and(|e| e["actor"]["kind"] == "user"), "{org} records the claim: {events}");
    }
}

#[tokio::test]
async fn the_hosted_server_lets_users_create_orgs() {
    let (listener, base) = listener().await;
    let options = Options { primary_api: Some(base.clone()), ..Default::default() };
    let Some(cloud) = support::cloud(options).await else { return };
    let config = CloudConfig {
        url: cloud.url.parse().unwrap(),
        registration_token: None,
        primary: Some((PRIMARY_CLIENT.into(), PRIMARY_SECRET.into())),
    };
    let (server, _) = registry(listener, base, config).await;
    let mut ada = Browser::new();
    cloud.sign_in_by_email(&mut ada, "ada@example.test").await;
    let session = server.session(&mut ada, "/auth/login").await;
    let (status, org) =
        server.call(Method::POST, "/api/v1/orgs", &session, Some(json!({ "slug": "ada-co", "name": "Ada Co" }))).await;
    assert_eq!(status, StatusCode::CREATED, "{org}");
    assert_eq!(org["name"], "Ada Co");
    let (_, me) = server.call(Method::GET, "/api/v1/me", &session, None).await;
    assert_eq!(me["memberships"][0]["role"], "admin");
    let (status, _) = server
        .call(
            Method::POST,
            "/api/v1/orgs/ada-co/registries",
            &session,
            Some(json!({ "slug": "containers", "format": "oci" })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);

    let mut eve = Browser::new();
    cloud.sign_in_by_email(&mut eve, "eve@example.test").await;
    let eves = server.session(&mut eve, "/auth/login").await;
    assert_eq!(server.call(Method::GET, "/api/v1/orgs/ada-co", &eves, None).await.0, StatusCode::NOT_FOUND);
    // A user-bound API token is not a cloud session and cannot create orgs.
    let token = json!({ "name": "t", "grants": [{ "actions": ["read"] }] });
    let (_, created) = server.call(Method::POST, "/api/v1/orgs/ada-co/tokens", &session, Some(token)).await;
    let secret = created["secret"].as_str().unwrap();
    assert_eq!(
        server.call(Method::POST, "/api/v1/orgs", secret, Some(json!({ "slug": "other" }))).await.0,
        StatusCode::FORBIDDEN
    );
}

/// Registration is stored encrypted and reused on restart; the tenant's
/// dashboard origin may receive sign-ins and call the API.
#[tokio::test]
async fn registrations_persist_and_allow_the_tenant_dashboard() {
    let Some(cloud) = support::cloud(Options::default()).await else { return };
    let (server, mode) = linked(&cloud).await;
    let link = server.carrack.meta.cloud_link().await.unwrap().unwrap();
    let Credentials::Key(client_key) = mode.client().unwrap().credentials else { panic!("a key, not a secret") };
    assert!(link.client_secret.is_empty(), "no shared secret");
    let sealed = link.private_key.unwrap();
    assert!(!sealed.windows(client_key.der().len()).any(|w| w == client_key.der()), "the key is stored sealed");
    assert_eq!(server.key.decrypt(CLOUD_KEY_CONTEXT, &sealed).unwrap(), client_key.der());

    // A restarted server with the same token uses what it stored: the token
    // is spent, so registering again would fail.
    let restarted = Arc::new(CloudMode::new(mode.config.clone()));
    restarted.start(server.carrack.clone(), key()).await.unwrap();
    assert_eq!(restarted.client().unwrap().client_id, mode.client().unwrap().client_id);

    let (_, challenge) = support::pkce();
    let url = format!(
        "{}/auth/login?redirect_uri=https://acme.carrack.test/cb&state=s&code_challenge={challenge}&code_challenge_method=S256",
        server.base
    );
    let response = Browser::new().get(&url).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER, "the tenant dashboard may receive sign-ins");
    let response = Browser::new().get(&url.replace("acme.carrack.test", "evil.test")).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let preflight = server
        .http
        .request(Method::OPTIONS, format!("{}/api/v1/me", server.base))
        .header("origin", "https://acme.carrack.test")
        .header("access-control-request-method", "GET")
        .send()
        .await
        .unwrap();
    assert_eq!(preflight.headers()["access-control-allow-origin"], "https://acme.carrack.test");
}

/// Posts to the token endpoint with a client assertion and a code that does
/// not exist: `invalid_grant` means the client authenticated.
async fn redeem_with(cloud: &TestCloud, assertion: &str) -> (StatusCode, String) {
    let form = [
        ("grant_type", "authorization_code"),
        ("code", "no-such-code"),
        ("redirect_uri", "http://x/auth/callback"),
        ("client_assertion_type", ASSERTION_TYPE),
        ("client_assertion", assertion),
    ];
    let response = cloud.http.post(format!("{}/oauth/token", cloud.url)).form(&form).send().await.unwrap();
    let status = response.status();
    let body: Value = response.json().await.unwrap();
    (status, body["error"].as_str().unwrap_or_default().to_owned())
}

fn signed(key: &ClientKey, claims: Value) -> String {
    let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::ES256);
    header.kid = Some(key.kid().to_owned());
    jsonwebtoken::encode(&header, &claims, &jsonwebtoken::EncodingKey::from_ec_der(key.der())).unwrap()
}

/// A linked server holds no secret: it signs client assertions with its own
/// key, each accepted once and only when short-lived and addressed to the
/// cloud, and it can roll to a new key.
#[tokio::test]
async fn servers_authenticate_with_single_use_assertions_and_roll_keys() {
    let Some(cloud) = support::cloud(Options::default()).await else { return };
    let (server, mode) = linked(&cloud).await;
    let client = mode.client().unwrap();
    let Credentials::Key(key) = &client.credentials else { panic!("a key") };
    let token_endpoint = format!("{}/oauth/token", cloud.url.trim_end_matches('/'));

    let assertion = key.assertion(&client.client_id, &token_endpoint).unwrap();
    assert_eq!(redeem_with(&cloud, &assertion).await, (StatusCode::BAD_REQUEST, "invalid_grant".into()));
    assert_eq!(redeem_with(&cloud, &assertion).await, (StatusCode::UNAUTHORIZED, "invalid_client".into()), "a replay");

    let now = chrono::Utc::now().timestamp();
    let claims = |aud: &str, exp: i64, jti: &str| json!({ "iss": client.client_id, "sub": client.client_id, "aud": aud, "iat": now, "exp": exp, "jti": jti });
    let refused = (StatusCode::UNAUTHORIZED, "invalid_client".to_owned());
    assert_eq!(redeem_with(&cloud, &signed(key, claims(&token_endpoint, now + 600, "long"))).await, refused);
    assert_eq!(redeem_with(&cloud, &signed(key, claims("https://elsewhere", now + 60, "aud"))).await, refused);
    assert_eq!(redeem_with(&cloud, &signed(key, claims(&token_endpoint, now - 120, "old"))).await, refused);
    let stranger = ClientKey::generate().unwrap();
    assert_eq!(redeem_with(&cloud, &signed(&stranger, claims(&token_endpoint, now + 60, "other"))).await, refused);
    // The issuer works as the audience too.
    let issuer = cloud.url.trim_end_matches('/').to_owned();
    assert_eq!(redeem_with(&cloud, &signed(key, claims(&issuer, now + 60, "iss"))).await.1, "invalid_grant");
    // No secret to guess.
    let response = cloud
        .http
        .post(format!("{}/oauth/token", cloud.url))
        .basic_auth(&client.client_id, Some("guess"))
        .form(&[("grant_type", "authorization_code"), ("code", "x")])
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    mode.roll_key(&server.carrack, &server.key).await.unwrap();
    let Credentials::Key(rolled) = mode.client().unwrap().credentials else { panic!("a key") };
    assert_ne!(rolled.kid(), key.kid());
    let stored = server.carrack.meta.cloud_link().await.unwrap().unwrap();
    assert_eq!(server.key.decrypt(CLOUD_KEY_CONTEXT, &stored.private_key.unwrap()).unwrap(), rolled.der());
    let old = key.assertion(&client.client_id, &token_endpoint).unwrap();
    assert_eq!(redeem_with(&cloud, &old).await, refused, "the old key is gone");
    let new = rolled.assertion(&client.client_id, &token_endpoint).unwrap();
    assert_eq!(redeem_with(&cloud, &new).await.1, "invalid_grant");

    // Signing in still works with the rolled key.
    let mut browser = Browser::new();
    cloud.sign_in_by_email(&mut browser, "ada@acme.test").await;
    server.session(&mut browser, "/auth/login").await;
}

/// A server registered with a client secret before keys keeps signing in
/// with it until it rolls to a key on its next start, which retires the
/// secret.
#[tokio::test]
async fn secret_registrations_roll_to_a_key() {
    let Some(cloud) = support::cloud(Options::default()).await else { return };
    let (server, mode) = linked(&cloud).await;
    let client = mode.client().unwrap();
    // Make the registration what an older server and cloud stored.
    let secret = "legacy-client-secret";
    let mut db = sqlx::PgConnection::connect(&cloud.db_url()).await.unwrap();
    sqlx::query("UPDATE oauth_clients SET secret_hash = $1, jwks = NULL WHERE id = $2")
        .bind(carrack_core::auth::hash_secret(secret))
        .bind(&client.client_id)
        .execute(&mut db)
        .await
        .unwrap();
    let mut link = server.carrack.meta.cloud_link().await.unwrap().unwrap();
    link.client_secret = server.key.encrypt(CLOUD_SECRET_CONTEXT, secret.as_bytes()).unwrap();
    link.private_key = None;
    let record = carrack_core::audit::AuditRecord {
        org_id: None,
        actor: carrack_core::audit::Actor::system(),
        action: "cloud.register".into(),
        target: "acme".into(),
        details: json!({}),
        ip: None,
        user_agent: None,
    };
    server.carrack.meta.put_cloud_link(&link, &record).await.unwrap();
    let basic = || {
        cloud
            .http
            .post(format!("{}/oauth/token", cloud.url))
            .basic_auth(&client.client_id, Some(secret))
            .form(&[("grant_type", "authorization_code"), ("code", "x"), ("redirect_uri", "y")])
            .send()
    };
    assert_eq!(basic().await.unwrap().status(), StatusCode::BAD_REQUEST, "the secret authenticates");

    let restarted = Arc::new(CloudMode::new(mode.config.clone()));
    restarted.start(server.carrack.clone(), key()).await.unwrap();
    let mut rolled = None;
    for _ in 0..100 {
        if let Some(Credentials::Key(key)) = restarted.client().map(|c| c.credentials) {
            rolled = Some(key);
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let rolled = rolled.expect("the server rolled to a key");
    assert_eq!(basic().await.unwrap().status(), StatusCode::UNAUTHORIZED, "the secret is retired");
    let stored = server.carrack.meta.cloud_link().await.unwrap().unwrap();
    assert!(stored.client_secret.is_empty() && stored.private_key.is_some());
    let token_endpoint = format!("{}/oauth/token", cloud.url.trim_end_matches('/'));
    let assertion = rolled.assertion(&client.client_id, &token_endpoint).unwrap();
    assert_eq!(redeem_with(&cloud, &assertion).await.1, "invalid_grant");
}

/// Has `org` verify `domain` and enforce SSO for it, as if its TXT record
/// had been seen.
async fn enforce_sso(server: &Registry, org: &str, domain: &str) {
    let org = server.carrack.meta.org_by_slug(org).await.unwrap().unwrap();
    let audit = |action: &str| carrack_core::audit::AuditRecord {
        org_id: Some(org.id.clone()),
        actor: carrack_core::audit::Actor::system(),
        action: action.into(),
        target: domain.into(),
        details: json!({}),
        ip: None,
        user_agent: None,
    };
    let now = chrono::Utc::now();
    let verified = carrack_core::identity::VerifiedDomain {
        org_id: org.id.clone(),
        domain: domain.into(),
        token: "t".into(),
        verified_at: Some(now),
        created_at: now,
    };
    server.carrack.meta.put_verified_domain(&verified, &audit("sso.domain.verify")).await.unwrap();
    let policy =
        carrack_core::identity::SsoPolicy { org_id: org.id.clone(), enforced: true, updated_at: now, updated_by: None };
    server.carrack.meta.put_sso_policy(&policy, &audit("sso.enforcement.update")).await.unwrap();
}

/// An org enforcing SSO for acme.test lets a sign-in claim its SCIM-pending
/// user only when it came through the company's SSO at the cloud.
#[tokio::test]
async fn enforcing_orgs_pending_users_are_claimed_only_through_company_sso() {
    let Some(cloud) = support::cloud(Options::default()).await else { return };
    let (server, mode) = linked(&cloud).await;
    let client_id = mode.client().unwrap().client_id;
    let idp = carrack_saml::testing::TestIdp::rsa("https://idp.acme.test");
    let mut it = Browser::new();
    cloud.sign_in_by_email(&mut it, "it@acme.test").await;
    let it_token = cloud.dashboard_token(&mut it).await;
    let company = support::saml::saml_company(&cloud, &it_token, &idp).await;
    server.admin(Method::POST, "/api/v1/orgs", Some(json!({ "slug": "acme" }))).await;
    let scim_token =
        server.admin(Method::POST, "/api/v1/orgs/acme/scim/token", None).await["secret"].as_str().unwrap().to_owned();
    let ada = json!({ "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"], "userName": "ada@acme.test" });
    let created: Value = Client::new()
        .post(format!("{}/scim/v2/{client_id}/acme/Users", cloud.url.trim_end_matches('/')))
        .bearer_auth(&scim_token)
        .header("content-type", "application/scim+json")
        .body(ada.to_string())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let pending = created["id"].as_str().unwrap().to_owned();
    enforce_sso(&server, "acme", "acme.test").await;

    // An email link is not acme's SSO: the sign-in leaves the pending user be.
    let mut by_email = Browser::new();
    cloud.sign_in_by_email(&mut by_email, "ada@acme.test").await;
    let session = server.session(&mut by_email, "/auth/login").await;
    let (_, me) = server.call(Method::GET, "/api/v1/me", &session, None).await;
    assert_ne!(me["user"]["id"], pending.as_str());
    assert_eq!(names(&server.call(Method::GET, "/api/v1/orgs", &session, None).await.1), Vec::<&str>::new());
    let (_, members) = server.call(Method::GET, "/api/v1/orgs/acme/members", &server.admin, None).await;
    assert_eq!(members[0]["pending"], true);

    // Company SSO is: the same person claims acme's membership.
    let mut by_sso = Browser::new();
    let response = support::saml::sign_in(&cloud, &mut by_sso, &idp, &company, "ada@acme.test").await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let session = server.session(&mut by_sso, "/auth/login").await;
    assert_eq!(names(&server.call(Method::GET, "/api/v1/orgs", &session, None).await.1), ["acme"]);
    let (_, members) = server.call(Method::GET, "/api/v1/orgs/acme/members", &server.admin, None).await;
    assert_eq!(
        (members[0]["user"]["email"].clone(), members[0]["pending"].clone()),
        (json!("ada@acme.test"), json!(false))
    );
}

/// A hosted server enforcing SSO for acme.test refuses user-bound tokens
/// created from a session that did not come through the company's SSO at
/// the cloud, until their owner authorizes them from one that did.
#[tokio::test]
async fn enforcement_refuses_user_tokens_not_authorized_through_company_sso() {
    let Some(cloud) = support::cloud(Options::default()).await else { return };
    let (server, _) = linked(&cloud).await;
    let idp = carrack_saml::testing::TestIdp::rsa("https://idp.acme.test");
    let mut it = Browser::new();
    cloud.sign_in_by_email(&mut it, "it@acme.test").await;
    let it_token = cloud.dashboard_token(&mut it).await;
    let company = support::saml::saml_company(&cloud, &it_token, &idp).await;

    server.admin(Method::POST, "/api/v1/orgs", Some(json!({ "slug": "acme" }))).await;
    server
        .admin(Method::POST, "/api/v1/orgs/acme/registries", Some(json!({ "slug": "containers", "format": "oci" })))
        .await;
    let readers = json!({ "slug": "readers", "name": "Readers", "grants": [{ "registries": "containers", "actions": ["read"] }] });
    server.admin(Method::POST, "/api/v1/orgs/acme/teams", Some(readers)).await;
    let mut by_email = Browser::new();
    cloud.sign_in_by_email(&mut by_email, "ada@acme.test").await;
    let email_session = server.session(&mut by_email, "/auth/login").await;
    let (_, me) = server.call(Method::GET, "/api/v1/me", &email_session, None).await;
    let user_id = me["user"]["id"].as_str().unwrap().to_owned();
    server.admin(Method::PUT, &format!("/api/v1/orgs/acme/members/{user_id}"), Some(json!({ "role": "member" }))).await;
    server.admin(Method::PUT, &format!("/api/v1/orgs/acme/teams/readers/members/{user_id}"), None).await;
    let mut by_sso = Browser::new();
    let response = support::saml::sign_in(&cloud, &mut by_sso, &idp, &company, "ada@acme.test").await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let sso_session = server.session(&mut by_sso, "/auth/login").await;

    let token = |session: String, user_bound: bool| {
        let server = &server;
        async move {
            let body = json!({
                "name": "ci",
                "user_bound": user_bound,
                "grants": [{ "registries": "containers", "actions": ["read"] }],
            });
            let (status, created) = server.call(Method::POST, "/api/v1/orgs/acme/tokens", &session, Some(body)).await;
            assert_eq!(status, StatusCode::CREATED, "{created}");
            (created["token"]["id"].as_str().unwrap().to_owned(), created["secret"].as_str().unwrap().to_owned())
        }
    };
    let (email_id, email_token) = token(email_session.clone(), true).await;
    let (_, sso_token) = token(sso_session.clone(), true).await;
    let (_, org_token) = token(server.admin.clone(), false).await;

    enforce_sso(&server, "acme", "acme.test").await;

    let packages = "/api/v1/orgs/acme/registries/containers/packages";
    assert_eq!(server.call(Method::GET, packages, &sso_token, None).await.0, StatusCode::OK);
    assert_eq!(server.call(Method::GET, packages, &org_token, None).await.0, StatusCode::OK);
    let (status, error) = server.call(Method::GET, packages, &email_token, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(error["error"]["message"].as_str().unwrap().contains("org acme enforces SSO"), "{error}");
    // The email session is shut out, so it cannot authorize the token; the
    // company SSO session can.
    let authorize = format!("/api/v1/orgs/acme/tokens/{email_id}/sso");
    assert_eq!(server.call(Method::POST, &authorize, &email_session, None).await.0, StatusCode::NOT_FOUND);
    let (status, authorized) = server.call(Method::POST, &authorize, &sso_session, None).await;
    assert_eq!((status, authorized["needs_sso_authorization"].clone()), (StatusCode::OK, json!(false)), "{authorized}");
    assert_eq!(server.call(Method::GET, packages, &email_token, None).await.0, StatusCode::OK);
}

#[tokio::test]
async fn readyz_checks_the_database() {
    let Some(cloud) = support::cloud(Options::default()).await else { return };
    let response = cloud.http.get(format!("{}/readyz", cloud.url)).send().await.unwrap();
    assert_eq!((response.status(), response.text().await.unwrap().as_str()), (StatusCode::OK, "ready"));
}

/// Someone signed in through the cloud has one avatar: the server's
/// `avatar_seed` for them is the seed the cloud's pages draw, and the API
/// never shows the cloud subject it comes from.
#[tokio::test]
async fn the_server_and_the_cloud_seed_the_same_avatar() {
    let Some(cloud) = support::cloud(Options::default()).await else { return };
    let (server, mode) = linked(&cloud).await;
    let mut ada = Browser::new();
    cloud.sign_in_by_email(&mut ada, "ada@example.test").await;
    let session = server.session(&mut ada, "/auth/login").await;

    let page = ada.get(&format!("{}/", cloud.url)).await.text().await.unwrap();
    let drawn = page.split(r#"data-blobatar=""#).nth(1).and_then(|rest| rest.split('"').next()).expect(&page);
    let (_, me) = server.call(Method::GET, "/api/v1/me", &session, None).await;
    assert_eq!(me["user"]["avatar_seed"], drawn, "{me}");

    let user_id = me["user"]["id"].as_str().unwrap().to_owned();
    let issuer = mode.client().unwrap().issuer;
    let subjects = server.carrack.meta.identity_subjects(&issuer, std::slice::from_ref(&user_id)).await.unwrap();
    let subject = &subjects[0].1;
    assert_ne!(drawn, subject);
    let users = server.admin(Method::GET, "/api/v1/users", None).await;
    let listed = users.as_array().unwrap().iter().find(|u| u["id"] == user_id.as_str()).unwrap();
    assert_eq!(listed["avatar_seed"], drawn);
    let detail = server.admin(Method::GET, &format!("/api/v1/users/{user_id}"), None).await;
    assert_eq!(detail["avatar_seed"], drawn);
    for body in [me.to_string(), users.to_string(), detail.to_string()] {
        assert!(!body.contains(subject.as_str()), "{body}");
    }
    // A user with no cloud identity, like the bootstrap admin, is seeded by their id.
    let (_, admin) = server.call(Method::GET, "/api/v1/me", &server.admin.clone(), None).await;
    if let Some(admin) = admin.get("user") {
        assert_eq!(admin["avatar_seed"], admin["id"]);
    }
}

/// Signing a cloud session out ends the server sessions it opened (GANT-31
/// F3): the server's session carries the cloud session's id (`sid`) and the
/// server asks the cloud whether it is still signed in.
#[tokio::test]
async fn signing_a_cloud_session_out_ends_the_server_sessions_it_opened() {
    let Some(cloud) = support::cloud(Options::default()).await else { return };
    let (server, _) = linked(&cloud).await;
    let mut stolen = Browser::new();
    cloud.sign_in_by_email(&mut stolen, "ada@example.test").await;
    let server_session = server.session(&mut stolen, "/auth/login").await;
    assert_eq!(server.call(Method::GET, "/api/v1/me", &server_session, None).await.0, StatusCode::OK);

    let mut owner = Browser::new();
    cloud.sign_in_by_email(&mut owner, "ada@example.test").await;
    let token = cloud.dashboard_token(&mut owner).await;
    let (status, body) = cloud.api(Method::POST, "/v1/me/sessions/revoke-others", &token, None).await;
    assert_eq!((status, body["revoked"].as_i64()), (StatusCode::OK, Some(1)));
    assert_eq!(stolen.get(&format!("{}/v1/me", cloud.url)).await.status(), StatusCode::UNAUTHORIZED);

    assert_eq!(
        server.call(Method::GET, "/api/v1/me", &server_session, None).await.0,
        StatusCode::UNAUTHORIZED,
        "the server session outlives the cloud session that opened it"
    );
    let audit = server.admin(Method::GET, "/api/v1/audit?action=token.revoke", None).await;
    assert_eq!(audit[0]["details"]["reason"], "cloud.session.ended", "{audit}");
    // The owner's own session is untouched.
    let owners = server.session(&mut owner, "/auth/login").await;
    assert_eq!(server.call(Method::GET, "/api/v1/me", &owners, None).await.0, StatusCode::OK);
}

/// A server learns whether a cloud session is signed in only for sessions
/// that signed in to it, and only with its client credentials.
#[tokio::test]
async fn servers_ask_only_about_sessions_that_signed_in_to_them() {
    let (listener, base) = listener().await;
    let options = Options { primary_api: Some(base.clone()), ..Default::default() };
    let Some(cloud) = support::cloud(options).await else { return };
    let config = CloudConfig {
        url: cloud.url.parse().unwrap(),
        registration_token: None,
        primary: Some((PRIMARY_CLIENT.into(), PRIMARY_SECRET.into())),
    };
    let (server, _) = registry(listener, base, config).await;
    let mut ada = Browser::new();
    cloud.sign_in_by_email(&mut ada, "ada@example.test").await;
    let token = cloud.dashboard_token(&mut ada).await;
    let (_, sessions) = cloud.api(Method::GET, "/v1/me/sessions", &token, None).await;
    let sid = sessions.as_array().unwrap().iter().find(|s| s["current"] == true).unwrap()["id"].clone();
    let status = |secret: &'static str| {
        let (http, url, sid) = (cloud.http.clone(), format!("{}/v1/servers/sessions", cloud.url), sid.clone());
        async move {
            let response = http
                .post(url)
                .basic_auth(PRIMARY_CLIENT, Some(secret))
                .json(&json!({ "sid": sid }))
                .send()
                .await
                .unwrap();
            (response.status(), response.json::<Value>().await.unwrap_or(Value::Null))
        }
    };
    assert_eq!(status("wrong").await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(status(PRIMARY_SECRET).await, (StatusCode::OK, json!({ "active": false })), "not signed in to it yet");
    server.session(&mut ada, "/auth/login").await;
    assert_eq!(status(PRIMARY_SECRET).await, (StatusCode::OK, json!({ "active": true })));
    let (code, _) =
        cloud.api(Method::DELETE, &format!("/v1/me/sessions/{}", sid.as_str().unwrap()), &token, None).await;
    assert_eq!(code, StatusCode::NO_CONTENT);
    assert_eq!(status(PRIMARY_SECRET).await, (StatusCode::OK, json!({ "active": false })), "signed out");
}

/// An org's sign-in rules hold Carrack Cloud sessions to how they signed in to
/// the cloud (the ID token's `amr`), on every request, and an administrator
/// cannot save rules that would keep their own session out.
#[tokio::test]
async fn org_sign_in_rules_hold_cloud_sessions_to_how_they_signed_in() {
    let Some(cloud) = support::cloud(Options::default()).await else { return };
    let (server, _) = linked(&cloud).await;
    server.admin(Method::POST, "/api/v1/orgs", Some(json!({ "slug": "acme" }))).await;
    let mut ada = Browser::new();
    cloud.sign_in_by_email(&mut ada, "ada@example.test").await;
    let session = server.session(&mut ada, "/auth/login").await;
    let (_, me) = server.call(Method::GET, "/api/v1/me", &session, None).await;
    let user_id = me["user"]["id"].as_str().unwrap().to_owned();
    server.admin(Method::PUT, &format!("/api/v1/orgs/acme/members/{user_id}"), Some(json!({ "role": "admin" }))).await;
    let blocked = || async {
        let (_, me) = server.call(Method::GET, "/api/v1/me", &session, None).await;
        let org = server.call(Method::GET, "/api/v1/orgs/acme", &session, None).await.0;
        (me["memberships"][0]["blocked"].clone(), org)
    };
    assert_eq!(blocked().await, (Value::Null, StatusCode::OK));

    // Ada signed in with an email link and no second factor: saving rules
    // that would keep her out is refused to her...
    let rules = |require_two_factor: bool, allowed: Value| {
        Some(json!({ "require_two_factor": require_two_factor, "allowed_methods": allowed }))
    };
    let (status, body) =
        server.call(Method::PUT, "/api/v1/orgs/acme/security", &session, rules(true, Value::Null)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let (status, body) =
        server.call(Method::PUT, "/api/v1/orgs/acme/security", &session, rules(false, json!(["email"]))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["allowed_methods"], json!(["email"]));

    // ...and takes hold of her session at its next request when another
    // administrator saves them.
    server.admin(Method::PUT, "/api/v1/orgs/acme/security", rules(true, Value::Null)).await;
    assert_eq!(blocked().await, (json!("two_factor_required"), StatusCode::NOT_FOUND));
    server.admin(Method::PUT, "/api/v1/orgs/acme/security", rules(false, json!(["github", "sso"]))).await;
    assert_eq!(blocked().await, (json!("sign_in_method"), StatusCode::NOT_FOUND));
    let (status, _) = server
        .call(Method::PUT, "/api/v1/orgs/acme/security", &server.admin.clone(), rules(false, json!(["fax"])))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    server.admin(Method::PUT, "/api/v1/orgs/acme/security", rules(false, Value::Null)).await;
    assert_eq!(blocked().await, (Value::Null, StatusCode::OK));

    let audit = server.admin(Method::GET, "/api/v1/orgs/acme/audit?action=org.security.update", None).await;
    assert_eq!(audit.as_array().unwrap().len(), 4, "{audit}");
}
