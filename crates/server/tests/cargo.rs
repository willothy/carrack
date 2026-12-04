//! The cargo registry over HTTP: publish framing, the sparse index, downloads,
//! yanking, and permissions. scripts/cargo-e2e.sh runs the real cargo CLI.

use std::{net::SocketAddr, sync::Arc};

use gantry_core::{
    Gantry,
    blob::{BlobStore, Bucket},
    service::GantryConfig,
};
use gantry_meta_turso::TursoMeta;
use object_store::memory::InMemory;
use reqwest::{Client, Method, RequestBuilder, StatusCode, header};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

struct Server {
    base: String,
    admin: String,
    http: Client,
    _dir: tempfile::TempDir,
}

async fn start() -> Server {
    let dir = tempfile::tempdir().unwrap();
    let meta = Arc::new(TursoMeta::open(dir.path().join("meta.db")).await.unwrap());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let config = GantryConfig { public_url: base.parse().unwrap(), trust_proxy_headers: false };
    let blobs = BlobStore::new(Bucket::new(Arc::new(InMemory::new()), ""));
    let gantry = Arc::new(Gantry::new(meta, blobs, config).await.unwrap());
    let admin = gantry_core::auth::generate_token().2;
    gantry.ensure_bootstrap_token(&admin).await.unwrap();
    let app = gantry_server::app(gantry).into_make_service_with_connect_info::<SocketAddr>();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    Server { base, admin, http: Client::new(), _dir: dir }
}

/// Cargo's publish body: length-prefixed JSON metadata, then the .crate file.
fn publish_body(metadata: &Value, crate_file: &[u8]) -> Vec<u8> {
    let metadata = metadata.to_string();
    let mut body = Vec::new();
    body.extend_from_slice(&(metadata.len() as u32).to_le_bytes());
    body.extend_from_slice(metadata.as_bytes());
    body.extend_from_slice(&(crate_file.len() as u32).to_le_bytes());
    body.extend_from_slice(crate_file);
    body
}

fn new_crate(name: &str, version: &str) -> Value {
    json!({
        "name": name,
        "vers": version,
        "deps": [{
            "name": "base", "version_req": "^0.1", "features": [], "optional": false, "default_features": true,
            "target": null, "kind": "normal", "registry": null, "explicit_name_in_toml": "core_base"
        }],
        "features": { "default": ["std"], "std": [] },
        "authors": [], "description": "a crate", "license": "MIT", "links": null
    })
}

impl Server {
    async fn api(&self, method: Method, path: &str, body: Value) -> Value {
        let response =
            self.http.request(method, format!("{}{path}", self.base)).bearer_auth(&self.admin).json(&body).send();
        let response = response.await.unwrap();
        assert!(response.status().is_success(), "{path}: {}", response.status());
        response.json().await.unwrap()
    }

    async fn token(&self, actions: Value) -> String {
        let grants = json!([{ "registries": "*", "actions": actions }]);
        let body = self.api(Method::POST, "/api/v1/orgs/acme/tokens", json!({ "name": "t", "grants": grants })).await;
        body["secret"].as_str().unwrap().to_owned()
    }

    /// A request carrying the token the way cargo does: as the whole header.
    fn cargo(&self, method: Method, path: &str, token: Option<&str>) -> RequestBuilder {
        let request = self.http.request(method, format!("{}/cargo/acme/{path}", self.base));
        match token {
            Some(token) => request.header(header::AUTHORIZATION, token),
            None => request,
        }
    }

    async fn send(&self, request: RequestBuilder) -> (StatusCode, Value) {
        let response = request.send().await.unwrap();
        let status = response.status();
        (status, response.json().await.unwrap_or(Value::Null))
    }

    async fn publish(&self, registry: &str, token: Option<&str>, metadata: &Value, file: &[u8]) -> (StatusCode, Value) {
        let path = format!("{registry}/api/v1/crates/new");
        self.send(self.cargo(Method::PUT, &path, token).body(publish_body(metadata, file))).await
    }

    async fn index(&self, path: &str, token: Option<&str>) -> (StatusCode, Vec<Value>) {
        let response = self.cargo(Method::GET, path, token).send().await.unwrap();
        let status = response.status();
        let text = response.text().await.unwrap();
        let lines = if status.is_success() {
            text.lines().map(|l| serde_json::from_str(l).unwrap()).collect()
        } else {
            Vec::new()
        };
        (status, lines)
    }
}

#[tokio::test]
async fn publish_index_download_yank_and_permissions() {
    let server = start().await;
    server.api(Method::POST, "/api/v1/orgs", json!({ "slug": "acme" })).await;
    for (slug, visibility) in [("crates", "private"), ("open", "public")] {
        let body = json!({ "slug": slug, "format": "cargo", "visibility": visibility });
        server.api(Method::POST, "/api/v1/orgs/acme/registries", body).await;
    }
    let writer = server.token(json!(["read", "write"])).await;
    let reader = server.token(json!(["read"])).await;

    let anonymous = server.cargo(Method::GET, "crates/index/config.json", None).send().await.unwrap();
    assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED, "private registries need a token for the index");
    assert_eq!(anonymous.headers()[header::WWW_AUTHENTICATE], "Cargo");
    let (status, config) = server.send(server.cargo(Method::GET, "crates/index/config.json", Some(&reader))).await;
    assert_eq!(status, StatusCode::OK);
    let registry_url = format!("{}/cargo/acme/crates", server.base);
    assert_eq!(
        config,
        json!({ "dl": format!("{registry_url}/api/v1/crates"), "api": registry_url, "auth-required": true })
    );
    let (_, config) = server.send(server.cargo(Method::GET, "open/index/config.json", None)).await;
    assert_eq!(config.get("auth-required"), None, "public registries allow anonymous reads");

    let file = b"pretend .crate bytes".to_vec();
    let (status, body) = server.publish("crates", Some(&reader), &new_crate("Foo_Bar", "1.0.0"), &file).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "read-only tokens cannot publish");
    assert!(body["errors"][0]["detail"].as_str().unwrap().contains("cannot write crate `Foo_Bar`"), "{body}");
    let (status, _) = server.publish("crates", None, &new_crate("Foo_Bar", "1.0.0"), &file).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, body) = server.publish("crates", Some(&writer), &new_crate("Foo_Bar", "1.0.0"), &file).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body, json!({ "warnings": { "invalid_categories": [], "invalid_badges": [], "other": [] } }));
    let (status, body) = server.publish("crates", Some(&writer), &new_crate("foo-bar", "1.1.0"), &file).await;
    assert_eq!(status, StatusCode::CONFLICT, "names fold case and separators: {body}");
    let (status, body) = server.publish("crates", Some(&writer), &new_crate("Foo_Bar", "1.0.0+build"), b"other").await;
    assert_eq!(status, StatusCode::CONFLICT, "versions are immutable: {body}");
    assert!(body["errors"][0]["detail"].as_str().unwrap().contains("already exists"), "{body}");
    let (status, _) = server.publish("crates", Some(&writer), &new_crate("Foo_Bar", "1.1.0"), b"second").await;
    assert_eq!(status, StatusCode::OK);
    let truncated = server.cargo(Method::PUT, "crates/api/v1/crates/new", Some(&writer)).body(vec![9, 0, 0, 0, b'{']);
    assert_eq!(server.send(truncated).await.0, StatusCode::BAD_REQUEST);

    let (status, lines) = server.index("crates/index/fo/o_/foo_bar", Some(&reader)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(lines.len(), 2);
    assert_eq!(
        lines[0],
        json!({
            "name": "Foo_Bar",
            "vers": "1.0.0",
            "deps": [{
                "name": "core_base", "package": "base", "req": "^0.1", "features": [], "optional": false,
                "default_features": true, "target": null, "kind": "normal"
            }],
            "cksum": hex::encode(Sha256::digest(&file)),
            "features": { "default": ["std"], "std": [] },
            "links": null,
            "yanked": false
        })
    );
    assert_eq!(server.index("crates/index/fo/o-/foo-bar", Some(&reader)).await.1, lines);
    assert_eq!(server.index("crates/index/xx/yy/foo_bar", Some(&reader)).await.0, StatusCode::NOT_FOUND);
    assert_eq!(server.index("crates/index/no/ne/nonexistent", Some(&reader)).await.0, StatusCode::NOT_FOUND);
    assert_eq!(server.index("crates/index/fo/o_/foo_bar", None).await.0, StatusCode::UNAUTHORIZED);
    let first = server.cargo(Method::GET, "crates/index/fo/o_/foo_bar", Some(&reader)).send().await.unwrap();
    let etag = first.headers()[header::ETAG].clone();
    let cached =
        server.cargo(Method::GET, "crates/index/fo/o_/foo_bar", Some(&reader)).header(header::IF_NONE_MATCH, etag);
    assert_eq!(cached.send().await.unwrap().status(), StatusCode::NOT_MODIFIED);

    let download = server.cargo(Method::GET, "crates/api/v1/crates/foo-bar/1.0.0/download", Some(&reader));
    let download = download.send().await.unwrap();
    assert_eq!(download.status(), StatusCode::OK);
    assert_eq!(download.bytes().await.unwrap(), file);
    let missing = server.cargo(Method::GET, "crates/api/v1/crates/foo-bar/9.9.9/download", Some(&reader));
    assert_eq!(server.send(missing).await.0, StatusCode::NOT_FOUND);

    let yank = |token: &str| server.cargo(Method::DELETE, "crates/api/v1/crates/foo_bar/1.0.0/yank", Some(token));
    assert_eq!(server.send(yank(&reader)).await.0, StatusCode::FORBIDDEN, "yanking needs write");
    assert_eq!(server.send(yank(&writer)).await, (StatusCode::OK, json!({ "ok": true })));
    let (_, lines) = server.index("crates/index/fo/o_/foo_bar", Some(&reader)).await;
    assert_eq!((lines[0]["yanked"].clone(), lines[1]["yanked"].clone()), (json!(true), json!(false)));
    let download = server.cargo(Method::GET, "crates/api/v1/crates/Foo_Bar/1.0.0/download", Some(&reader));
    assert_eq!(download.send().await.unwrap().status(), StatusCode::OK, "yanked versions stay downloadable");
    let unyank = server.cargo(Method::PUT, "crates/api/v1/crates/foo_bar/1.0.0/unyank", Some(&writer));
    assert_eq!(server.send(unyank).await.0, StatusCode::OK);
    assert_eq!(server.index("crates/index/fo/o_/foo_bar", Some(&reader)).await.1[0]["yanked"], json!(false));

    let (status, found) = server.send(server.cargo(Method::GET, "crates/api/v1/crates?q=FOO-b", Some(&reader))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(found["meta"]["total"], 1);
    assert_eq!(found["crates"][0]["name"], "Foo_Bar");
    assert_eq!(found["crates"][0]["max_version"], "1.1.0");

    let (status, owners) =
        server.send(server.cargo(Method::GET, "crates/api/v1/crates/foo_bar/owners", Some(&writer))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(owners["errors"][0]["detail"].as_str().unwrap().contains("token grants"), "{owners}");

    let (status, _) = server.publish("open", Some(&writer), &new_crate("shared", "0.1.0"), b"public").await;
    assert_eq!(status, StatusCode::OK);
    let (status, lines) = server.index("open/index/sh/ar/shared", None).await;
    assert_eq!((status, lines.len()), (StatusCode::OK, 1), "public registries serve the index anonymously");
    let (status, _) = server.publish("open", None, &new_crate("shared", "0.2.0"), b"anonymous").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "public registries still need a token to publish");

    let audit = server.api(Method::GET, "/api/v1/orgs/acme/audit", Value::Null).await;
    let actions: Vec<&str> = audit.as_array().unwrap().iter().take(5).map(|e| e["action"].as_str().unwrap()).collect();
    assert_eq!(actions, ["version.publish", "version.unyank", "version.yank", "version.publish", "version.publish"]);
    assert_eq!(audit[1]["target"], "acme/crates/Foo_Bar@1.0.0");
    let verified = server.api(Method::GET, "/api/v1/orgs/acme/audit/verify", Value::Null).await;
    assert_eq!(verified["broken_at"], Value::Null);
}
