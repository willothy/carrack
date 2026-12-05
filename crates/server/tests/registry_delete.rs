//! Deleting a registry cleans up what names it, so a new registry with the
//! same name inherits nothing: tokens with a grant naming it exactly are
//! revoked, teams lose the grant, trust policies naming it are deleted, and
//! webhooks filtered to it are disabled. Wildcard grants stay.

use std::{net::SocketAddr, sync::Arc};

use base64::{Engine, engine::general_purpose::STANDARD as B64};
use carrack_core::{
    Carrack,
    blob::{BlobStore, Bucket},
    encryption::EncryptionKey,
    outbound::Policy,
    service::CarrackConfig,
};

use object_store::memory::InMemory;
use reqwest::{Client, Method, StatusCode};
use serde_json::{Value, json};

struct Server {
    base: String,
    admin: String,
    http: Client,
    _meta: Box<dyn std::any::Any + Send + Sync>,
}

impl Server {
    async fn request(&self, method: Method, path: &str, token: &str, body: Option<Value>) -> (StatusCode, Value) {
        let mut request = self.http.request(method, format!("{}{path}", self.base)).bearer_auth(token);
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request.send().await.unwrap();
        let status = response.status();
        (status, response.json().await.unwrap_or(Value::Null))
    }

    async fn api(&self, method: Method, path: &str, body: Value) -> Value {
        let (status, body) = self.request(method, path, &self.admin, Some(body)).await;
        assert!(status.is_success(), "{path}: {status} {body}");
        body
    }

    async fn token(&self, name: &str, registries: &[&str]) -> String {
        let grants: Vec<Value> = registries.iter().map(|r| json!({ "registries": r, "actions": ["read"] })).collect();
        let body = json!({ "name": name, "grants": grants, "user_bound": false });
        self.api(Method::POST, "/api/v1/orgs/acme/tokens", body).await["secret"].as_str().unwrap().to_owned()
    }

    async fn reads(&self, token: &str, registry: &str) -> StatusCode {
        self.request(Method::GET, &format!("/api/v1/orgs/acme/registries/{registry}"), token, None).await.0
    }
}

async fn start() -> Server {
    let (guard, meta) = carrack_meta_tests::fixtures::from_env().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let key: EncryptionKey = B64.encode([7u8; 32]).parse().unwrap();
    let config = CarrackConfig { public_url: base.parse().unwrap(), trust_proxy_headers: false };
    let blobs = BlobStore::new(Bucket::new(Arc::new(InMemory::new()), ""));
    let carrack = Arc::new(
        Carrack::new(meta, blobs, config)
            .await
            .unwrap()
            .with_encryption_key(key.clone())
            .with_outbound(Policy::new(vec!["127.0.0.0/8".parse().unwrap()])),
    );
    let admin = carrack_core::auth::generate_token().2;
    carrack.ensure_bootstrap_token(&admin).await.unwrap();
    let settings = carrack_server::Settings { encryption_key: Some(key), ..Default::default() };
    let app = carrack_server::app_with(carrack, settings).into_make_service_with_connect_info::<SocketAddr>();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let server = Server { base, admin, http: Client::new(), _meta: guard };
    server.api(Method::POST, "/api/v1/orgs", json!({ "slug": "acme" })).await;
    for slug in ["js", "py"] {
        server.api(Method::POST, "/api/v1/orgs/acme/registries", json!({ "slug": slug, "format": "npm" })).await;
    }
    server
}

#[tokio::test]
async fn a_new_registry_with_the_same_name_inherits_nothing() {
    let server = start().await;
    let scoped = server.token("js-ci", &["js"]).await;
    let mixed = server.token("js-and-py", &["js", "py"]).await;
    let other = server.token("py-ci", &["py"]).await;
    let wildcard = server.token("everything", &["*"]).await;
    server
        .api(
            Method::POST,
            "/api/v1/orgs/acme/teams",
            json!({ "slug": "web", "grants": [
                { "registries": "js", "actions": ["write"] }, { "registries": "py", "actions": ["read"] },
            ] }),
        )
        .await;
    let policy = |name: &str, registry: &str| {
        json!({
            "name": name, "issuer": "https://token.actions.githubusercontent.com",
            "claims": { "repository_owner_id": "42" }, "grants": [{ "registries": registry, "actions": ["write"] }],
        })
    };
    server.api(Method::POST, "/api/v1/orgs/acme/trust-policies", policy("publish-js", "js")).await;
    server.api(Method::POST, "/api/v1/orgs/acme/trust-policies", policy("publish-any", "*")).await;
    let hook = |filter: &str| json!({ "url": "http://127.0.0.1:9/hook", "events": ["version.*"], "filter": filter });
    let js_hook =
        server.api(Method::POST, "/api/v1/orgs/acme/webhooks", hook("js/*")).await["id"].as_str().unwrap().to_owned();
    let py_hook =
        server.api(Method::POST, "/api/v1/orgs/acme/webhooks", hook("py/*")).await["id"].as_str().unwrap().to_owned();
    assert_eq!(server.reads(&scoped, "js").await, StatusCode::OK);

    let (status, _) = server.request(Method::DELETE, "/api/v1/orgs/acme/registries/js", &scoped, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "needs an org administrator");
    let (status, _) = server.request(Method::DELETE, "/api/v1/orgs/acme/registries/js", &server.admin, None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    server.api(Method::POST, "/api/v1/orgs/acme/registries", json!({ "slug": "js", "format": "npm" })).await;

    // Tokens that named it are gone; the rest keep working.
    assert_eq!(server.reads(&scoped, "js").await, StatusCode::UNAUTHORIZED);
    assert_eq!(server.reads(&mixed, "py").await, StatusCode::UNAUTHORIZED);
    assert_eq!(server.reads(&other, "py").await, StatusCode::OK);
    assert_eq!(server.reads(&wildcard, "js").await, StatusCode::OK, "wildcards cover new registries by design");

    let (_, team) = server.request(Method::GET, "/api/v1/orgs/acme/teams/web", &server.admin, None).await;
    assert_eq!(team["grants"], json!([{ "registries": "py", "packages": "*", "actions": ["read"] }]), "{team}");
    let (_, policies) = server.request(Method::GET, "/api/v1/orgs/acme/trust-policies", &server.admin, None).await;
    let names: Vec<&str> = policies.as_array().unwrap().iter().map(|p| p["name"].as_str().unwrap()).collect();
    assert_eq!(names, ["publish-any"]);
    let (_, js) =
        server.request(Method::GET, &format!("/api/v1/orgs/acme/webhooks/{js_hook}"), &server.admin, None).await;
    assert_eq!((js["enabled"].as_bool(), js["disabled_reason"].as_str()), (Some(false), Some("registry_deleted")));
    let (_, py) =
        server.request(Method::GET, &format!("/api/v1/orgs/acme/webhooks/{py_hook}"), &server.admin, None).await;
    assert_eq!(py["enabled"], true);

    let (_, audit) =
        server.request(Method::GET, "/api/v1/orgs/acme/audit?action=registry.delete", &server.admin, None).await;
    assert_eq!(
        audit[0]["details"],
        json!({ "revoked_tokens": 2, "teams": 1, "trust_policies": 1, "disabled_webhooks": 1 })
    );
}
