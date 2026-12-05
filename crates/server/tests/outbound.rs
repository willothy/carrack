//! Requests to user-configured URLs (pull-through cache upstreams, OIDC
//! issuers) never reach addresses that are not public unless the operator
//! allows them: not when the URL is saved, not through a redirect from an
//! allowed host, and not when a stored name resolves somewhere private.

use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use axum::{
    extract::{Request, State},
    response::Response,
};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use carrack_core::{
    Carrack,
    audit::{Actor, AuditRecord},
    blob::{BlobStore, Bucket},
    gc::Period,
    model::{Registry, RegistryFormat, Upstream, Visibility, new_id},
    outbound::Policy,
    service::CarrackConfig,
};
use chrono::{TimeDelta, Utc};
use object_store::memory::InMemory;
use reqwest::{Client, Method, StatusCode};
use serde_json::{Value, json};

struct Server {
    base: String,
    admin: String,
    http: Client,
    carrack: Arc<Carrack>,
    _meta: Box<dyn std::any::Any + Send + Sync>,
}

async fn start(allow: &[&str]) -> Server {
    let (guard, meta) = carrack_meta_tests::fixtures::from_env().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let config = CarrackConfig { public_url: base.parse().unwrap(), trust_proxy_headers: false };
    let blobs = BlobStore::new(Bucket::new(Arc::new(InMemory::new()), ""));
    let key: carrack_core::encryption::EncryptionKey = B64.encode([3u8; 32]).parse().unwrap();
    let outbound = Policy::new(allow.iter().map(|net| net.parse().unwrap()).collect());
    let carrack = Carrack::new(meta, blobs, config).await.unwrap().with_outbound(outbound);
    let carrack = Arc::new(carrack.with_encryption_key(key.clone()));
    let admin = carrack_core::auth::generate_token().2;
    carrack.ensure_bootstrap_token(&admin).await.unwrap();
    let settings = carrack_server::Settings { encryption_key: Some(key), ..Default::default() };
    let app = carrack_server::app_with(carrack.clone(), settings).into_make_service_with_connect_info::<SocketAddr>();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let server = Server { base, admin, http: Client::new(), carrack, _meta: guard };
    server.api(Method::POST, "/api/v1/orgs", json!({ "slug": "acme" })).await;
    server
}

impl Server {
    async fn api(&self, method: Method, path: &str, body: Value) -> (StatusCode, Value) {
        let request = self.http.request(method, format!("{}{path}", self.base)).bearer_auth(&self.admin).json(&body);
        let response = request.send().await.unwrap();
        (response.status(), response.json().await.unwrap_or(Value::Null))
    }
}

/// A service that must never be reached, counting the requests it gets.
async fn internal_service() -> (u16, Arc<AtomicUsize>) {
    let hits = Arc::new(AtomicUsize::new(0));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let counter = hits.clone();
    let app = axum::Router::new().fallback(move || {
        counter.fetch_add(1, Ordering::SeqCst);
        async { "internal secret" }
    });
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (port, hits)
}

#[tokio::test]
async fn private_urls_are_refused_when_saved() {
    let server = start(&[]).await;
    let (port, hits) = internal_service().await;
    let refused = [
        format!("http://127.0.0.1:{port}"),
        "http://169.254.169.254".to_owned(),
        "http://10.0.0.1".to_owned(),
        format!("http://[::1]:{port}"),
        format!("http://localhost:{port}"),
    ];
    for url in &refused {
        for format in ["oci", "npm", "cargo"] {
            let body = json!({ "slug": format!("{format}-cache"), "format": format, "upstream": { "url": url } });
            let (status, body) = server.api(Method::POST, "/api/v1/orgs/acme/registries", body).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{url}: {body}");
            assert!(body["error"]["message"].as_str().unwrap().contains("not a public address"), "{body}");
        }
        let sso = json!({ "issuer": url, "client_id": "carrack", "client_secret": "s" });
        let (status, body) = server.api(Method::PUT, "/api/v1/orgs/acme/sso", sso).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{url}: {body}");
        assert!(body["error"]["message"].as_str().unwrap().contains("not a public address"), "{body}");
        let policy = json!({
            "name": "ci",
            "issuer": url,
            "claims": { "sub": "pipeline:acme/*" },
            "grants": [{ "registries": "*", "actions": ["read"] }],
        });
        let (status, body) = server.api(Method::POST, "/api/v1/orgs/acme/trust-policies", policy).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{url}: {body}");
        assert!(body["error"]["message"].as_str().unwrap().contains("not a public address"), "{body}");
    }
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    let (_, registries) = server.api(Method::GET, "/api/v1/orgs/acme/registries", json!(null)).await;
    assert_eq!(registries, json!([]));
}

/// An allowed upstream on `[::1]` that redirects each path elsewhere.
async fn redirector(targets: Vec<(&'static str, String)>) -> Option<String> {
    let listener = tokio::net::TcpListener::bind("[::1]:0").await.ok()?;
    let base = format!("http://{}", listener.local_addr().unwrap());
    let targets = Arc::new(targets);
    let app = axum::Router::new()
        .fallback(|State(targets): State<Arc<Vec<(&'static str, String)>>>, request: Request| async move {
            let path = request.uri().path().trim_start_matches('/').to_owned();
            let target = targets.iter().find(|(name, _)| *name == path).map(|(_, to)| to.clone()).unwrap_or_default();
            Response::builder().status(302).header("location", target).body(axum::body::Body::empty()).unwrap()
        })
        .with_state(targets);
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    Some(base)
}

#[tokio::test]
async fn redirects_and_resolution_are_checked_at_request_time() {
    // Only the redirecting upstream's address is allowed.
    let server = start(&["::1/128"]).await;
    let (port, hits) = internal_service().await;
    let targets = vec![
        ("internal", format!("http://127.0.0.1:{port}/secret")),
        ("metadata", "http://169.254.169.254/latest/meta-data/".to_owned()),
        ("private", "http://10.0.0.1/".to_owned()),
        ("named", format!("http://localhost:{port}/secret")),
    ];
    let Some(upstream) = redirector(targets).await else {
        eprintln!("skipped: no IPv6 loopback to run the redirecting upstream on");
        return;
    };
    let body = json!({ "slug": "npmjs", "format": "npm", "upstream": { "url": upstream } });
    let (status, body) = server.api(Method::POST, "/api/v1/orgs/acme/registries", body).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let token = server.admin.clone();
    for package in ["internal", "metadata", "private", "named"] {
        let response =
            server.http.get(format!("{}/npm/acme/npmjs/{package}", server.base)).bearer_auth(&token).send().await;
        let response = response.unwrap();
        let status = response.status();
        let text = response.text().await.unwrap();
        assert_eq!(status, StatusCode::BAD_GATEWAY, "{package}: {text}");
        assert!(text.contains("not a public address"), "{package}: {text}");
    }

    // A stored upstream whose name resolves somewhere private (as after DNS
    // rebinding) is refused when it is connected to.
    let org = server.carrack.meta.org_by_slug("acme").await.unwrap().unwrap();
    let rebound = Registry {
        id: new_id(),
        org_id: org.id.clone(),
        slug: "rebound".into(),
        format: RegistryFormat::Npm,
        visibility: Visibility::Private,
        description: None,
        created_at: Utc::now(),
        upstream: Some(Upstream {
            url: format!("http://localhost:{port}"),
            username: None,
            password: None,
            ttl: Period(TimeDelta::minutes(5)),
        }),
    };
    let audit = AuditRecord {
        org_id: Some(org.id),
        actor: Actor::system(),
        action: "registry.create".into(),
        target: "acme/rebound".into(),
        details: json!({}),
        ip: None,
        user_agent: None,
    };
    server.carrack.meta.create_registry(&rebound, &audit).await.unwrap();
    let response = server.http.get(format!("{}/npm/acme/rebound/secret", server.base)).bearer_auth(&token).send().await;
    let response = response.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
    assert!(response.text().await.unwrap().contains("not a public address"));
    assert_eq!(hits.load(Ordering::SeqCst), 0, "the internal service was never reached");
}
