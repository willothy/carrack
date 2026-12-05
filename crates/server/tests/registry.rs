//! End-to-end checks over HTTP: the OCI handshake, permissions, and the
//! management API working together. The OCI conformance suite covers the
//! protocol itself (see scripts/oci-conformance.sh).

use std::{net::SocketAddr, sync::Arc};

use carrack_core::{
    Carrack,
    blob::{BlobStore, Bucket},
    service::CarrackConfig,
};
use object_store::memory::InMemory;
use reqwest::{Client, StatusCode, header};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

struct Server {
    base: String,
    admin: String,
    http: Client,
    _meta: Box<dyn std::any::Any + Send + Sync>,
}

fn digest(data: &[u8]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(data)))
}

async fn start() -> Server {
    let (guard, meta) = carrack_meta_tests::fixtures::from_env().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let config = CarrackConfig { public_url: base.parse().unwrap(), trust_proxy_headers: false };
    let blobs = BlobStore::new(Bucket::new(Arc::new(InMemory::new()), ""));
    let carrack = Arc::new(Carrack::new(meta, blobs, config).await.unwrap());
    let admin = carrack_core::auth::generate_token().2;
    carrack.ensure_bootstrap_token(&admin).await.unwrap();
    let app = carrack_server::app(carrack).into_make_service_with_connect_info::<SocketAddr>();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    Server { base, admin, http: Client::new(), _meta: guard }
}

impl Server {
    async fn api(&self, method: reqwest::Method, path: &str, body: Option<Value>) -> (StatusCode, Value) {
        let mut request = self.http.request(method, format!("{}{path}", self.base)).bearer_auth(&self.admin);
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request.send().await.unwrap();
        let status = response.status();
        (status, response.json().await.unwrap_or(Value::Null))
    }

    async fn token(&self, grants: Value) -> String {
        let (status, body) = self
            .api(reqwest::Method::POST, "/api/v1/orgs/acme/tokens", Some(json!({ "name": "t", "grants": grants })))
            .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        body["secret"].as_str().unwrap().to_owned()
    }

    /// Runs the bearer handshake the way docker does and returns a session token.
    async fn session(&self, credential: Option<&str>) -> String {
        let mut request = self.http.get(format!("{}/v2/token?service=x&scope=repository:a:pull", self.base));
        if let Some(credential) = credential {
            request = request.basic_auth("user", Some(credential));
        }
        let body: Value = request.send().await.unwrap().json().await.unwrap();
        body["token"].as_str().unwrap().to_owned()
    }

    async fn push_image(&self, session: &str, repo: &str, tag: &str) -> (StatusCode, String) {
        let layer = b"layer bytes".repeat(1000);
        let config = br#"{"architecture":"arm64","os":"linux"}"#;
        for blob in [&layer[..], &config[..]] {
            let start = self
                .http
                .post(format!("{}/v2/{repo}/blobs/uploads/", self.base))
                .bearer_auth(session)
                .send()
                .await
                .unwrap();
            if start.status() != StatusCode::ACCEPTED {
                return (start.status(), String::new());
            }
            let location = start.headers()[header::LOCATION].to_str().unwrap().to_owned();
            let (first, rest) = blob.split_at(blob.len() / 2);
            let patch = self
                .http
                .patch(format!("{}{location}", self.base))
                .bearer_auth(session)
                .header(header::CONTENT_RANGE, format!("0-{}", first.len() - 1))
                .body(first.to_vec())
                .send()
                .await
                .unwrap();
            assert_eq!(patch.status(), StatusCode::ACCEPTED);
            let location = patch.headers()[header::LOCATION].to_str().unwrap().to_owned();
            let put = self
                .http
                .put(format!("{}{location}?digest={}", self.base, digest(blob)))
                .bearer_auth(session)
                .body(rest.to_vec())
                .send()
                .await
                .unwrap();
            assert_eq!(put.status(), StatusCode::CREATED);
        }
        let manifest = json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": { "mediaType": "application/vnd.oci.image.config.v1+json", "digest": digest(config), "size": config.len() },
            "layers": [{ "mediaType": "application/vnd.oci.image.layer.v1.tar", "digest": digest(&layer), "size": layer.len() }],
        })
        .to_string();
        let put = self
            .http
            .put(format!("{}/v2/{repo}/manifests/{tag}", self.base))
            .bearer_auth(session)
            .header(header::CONTENT_TYPE, "application/vnd.oci.image.manifest.v1+json")
            .body(manifest.clone())
            .send()
            .await
            .unwrap();
        (put.status(), digest(manifest.as_bytes()))
    }
}

#[tokio::test]
async fn push_pull_and_permissions() {
    let server = start().await;
    let (status, _) = server.api(reqwest::Method::POST, "/api/v1/orgs", Some(json!({ "slug": "acme" }))).await;
    assert_eq!(status, StatusCode::CREATED);
    for (slug, visibility) in [("private", "private"), ("public", "public")] {
        let body = json!({ "slug": slug, "format": "oci", "visibility": visibility });
        let (status, _) = server.api(reqwest::Method::POST, "/api/v1/orgs/acme/registries", Some(body)).await;
        assert_eq!(status, StatusCode::CREATED);
    }
    let (status, _) = server
        .api(reqwest::Method::POST, "/api/v1/orgs/acme/registries", Some(json!({ "slug": "conda", "format": "conda" })))
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "unknown formats are refused");

    let anonymous = server.http.get(format!("{}/v2/acme/private/app/tags/list", server.base)).send().await.unwrap();
    assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);
    let challenge = anonymous.headers()[header::WWW_AUTHENTICATE].to_str().unwrap();
    assert!(challenge.starts_with(&format!("Bearer realm=\"{}/v2/token\"", server.base)), "{challenge}");
    assert!(challenge.contains("scope=\"repository:acme/private/app:pull\""), "{challenge}");

    let writer = server.token(json!([{ "registries": "*", "packages": "team-*", "actions": ["read", "write"] }])).await;
    let session = server.session(Some(&writer)).await;
    let (status, manifest_digest) = server.push_image(&session, "acme/private/team-api", "v1").await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _) = server.push_image(&session, "acme/private/other", "v1").await;
    assert_eq!(status, StatusCode::FORBIDDEN, "grant covers team-* only");

    let reader = server.token(json!([{ "registries": "private", "actions": ["read"] }])).await;
    let pulled = server
        .http
        .get(format!("{}/v2/acme/private/team-api/manifests/v1", server.base))
        .basic_auth("ci", Some(&reader))
        .send()
        .await
        .unwrap();
    assert_eq!(pulled.status(), StatusCode::OK);
    assert_eq!(pulled.headers()["docker-content-digest"].to_str().unwrap(), manifest_digest);
    let (status, _) = server.push_image(&server.session(Some(&reader)).await, "acme/private/team-api", "v2").await;
    assert_eq!(status, StatusCode::FORBIDDEN, "read-only token cannot push");

    let (status, _) = server.push_image(&server.session(Some(&writer)).await, "acme/public/team-web", "v1").await;
    assert_eq!(status, StatusCode::CREATED);
    let anonymous_session = server.session(None).await;
    let public = server
        .http
        .get(format!("{}/v2/acme/public/team-web/manifests/v1", server.base))
        .bearer_auth(&anonymous_session)
        .send()
        .await
        .unwrap();
    assert_eq!(public.status(), StatusCode::OK, "public registries allow anonymous pulls");

    let (_, me) = server.api(reqwest::Method::GET, "/api/v1/me", None).await;
    assert_eq!((me["kind"].as_str(), &me["token"]["instance_admin"]), (Some("token"), &json!(true)));
    let reader_id = reader.split('_').nth(1).unwrap();
    let (status, _) = server.api(reqwest::Method::DELETE, &format!("/api/v1/orgs/acme/tokens/{reader_id}"), None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let revoked = server
        .http
        .get(format!("{}/v2/acme/private/team-api/manifests/v1", server.base))
        .basic_auth("ci", Some(&reader))
        .send()
        .await
        .unwrap();
    assert_eq!(revoked.status(), StatusCode::UNAUTHORIZED, "revoked tokens stop working");

    let (_, versions) =
        server.api(reqwest::Method::GET, "/api/v1/orgs/acme/registries/private/packages/team-api/versions", None).await;
    assert_eq!(versions[0]["version"], manifest_digest);
    let (_, audit) = server.api(reqwest::Method::GET, "/api/v1/orgs/acme/audit", None).await;
    let actions: Vec<&str> = audit.as_array().unwrap().iter().map(|e| e["action"].as_str().unwrap()).collect();
    assert_eq!(
        actions,
        [
            "token.revoke",
            "version.publish",
            "token.create",
            "version.publish",
            "token.create",
            "registry.create",
            "registry.create"
        ]
    );
    let (_, verified) = server.api(reqwest::Method::GET, "/api/v1/orgs/acme/audit/verify", None).await;
    assert_eq!(verified["events"], 7);
    assert_eq!(verified["broken_at"], Value::Null);
}

/// A manifest's media type is the Content-Type it is served with, so one that
/// is not a valid header value is refused at push (it used to be stored, and
/// every pull of it panicked). Found by the oci_manifest fuzz target.
#[tokio::test]
async fn manifest_media_types_must_be_header_values() {
    let server = start().await;
    server.api(reqwest::Method::POST, "/api/v1/orgs", Some(json!({ "slug": "acme" }))).await;
    let body = json!({ "slug": "containers", "format": "oci" });
    server.api(reqwest::Method::POST, "/api/v1/orgs/acme/registries", Some(body)).await;
    for media_type in
        ["application/vnd.oci.image.manifest.v1+json\n", "application\u{451}nd.oci.image.manifest.v1+json"]
    {
        let manifest = json!({ "schemaVersion": 2, "mediaType": media_type, "layers": [] }).to_string();
        let push = server
            .http
            .put(format!("{}/v2/acme/containers/app/manifests/v1", server.base))
            .bearer_auth(&server.admin)
            .header(header::CONTENT_TYPE, "application/vnd.oci.image.manifest.v1+json")
            .body(manifest.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(push.status(), StatusCode::BAD_REQUEST);
        assert!(push.text().await.unwrap().contains("MANIFEST_INVALID"));
        let pull = server
            .http
            .get(format!("{}/v2/acme/containers/app/manifests/{}", server.base, digest(manifest.as_bytes())))
            .bearer_auth(&server.admin)
            .send()
            .await
            .unwrap();
        assert_eq!(pull.status(), StatusCode::NOT_FOUND);
    }
}
