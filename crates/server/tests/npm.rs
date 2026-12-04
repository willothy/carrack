//! The npm format over HTTP, shaped like the requests the npm CLI sends:
//! publish, install metadata and downloads, dist-tags, deprecation,
//! unpublish, and permissions. scripts/npm-e2e.sh runs the real CLI.

use std::{net::SocketAddr, sync::Arc};

use base64::{Engine, engine::general_purpose::STANDARD as B64};
use gantry_core::{
    Gantry,
    blob::{BlobStore, Bucket},
    service::GantryConfig,
};
use gantry_meta_turso::TursoMeta;
use object_store::memory::InMemory;
use reqwest::{Client, Method, StatusCode, header};
use serde_json::{Value, json};
use sha1::Sha1;
use sha2::{Digest as _, Sha512};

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

/// The document `npm publish` sends for one version.
fn publish_doc(name: &str, version: &str, tarball: &[u8], tag: &str) -> Value {
    json!({
        "_id": name,
        "name": name,
        "dist-tags": { tag: version },
        "versions": { version: {
            "name": name,
            "version": version,
            "main": "index.js",
            "dependencies": { "left-pad": "^1.0.0" },
            "dist": {
                "integrity": format!("sha512-{}", B64.encode(Sha512::digest(tarball))),
                "shasum": hex::encode(Sha1::digest(tarball)),
                "tarball": format!("http://wherever/{name}-{version}.tgz"),
            },
        }},
        "access": null,
        "_attachments": { format!("{name}-{version}.tgz"): {
            "content_type": "application/octet-stream",
            "data": B64.encode(tarball),
            "length": tarball.len(),
        }},
    })
}

impl Server {
    async fn api(&self, method: Method, path: &str, body: Value) -> Value {
        let response =
            self.http.request(method, format!("{}{path}", self.base)).bearer_auth(&self.admin).json(&body).send().await;
        let response = response.unwrap();
        assert!(response.status().is_success(), "{path}: {}", response.status());
        response.json().await.unwrap()
    }

    async fn token(&self, actions: Value) -> String {
        let body = json!({ "name": "ci", "grants": [{ "registries": "js", "actions": actions }] });
        self.api(Method::POST, "/api/v1/orgs/acme/tokens", body).await["secret"].as_str().unwrap().to_owned()
    }

    /// Sends a request under the registry mount the way npm does, with the
    /// token as a bearer credential when there is one.
    async fn npm(&self, method: Method, path: &str, token: Option<&str>, body: Option<Value>) -> (StatusCode, Value) {
        let mut request = self.http.request(method, format!("{}/npm/acme/js/{path}", self.base));
        if let Some(token) = token {
            request = request.bearer_auth(token);
        }
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request.send().await.unwrap();
        let status = response.status();
        (status, response.json().await.unwrap_or(Value::Null))
    }
}

#[tokio::test]
async fn publish_install_tags_deprecate_unpublish() {
    let server = start().await;
    server.api(Method::POST, "/api/v1/orgs", json!({ "slug": "acme" })).await;
    server.api(Method::POST, "/api/v1/orgs/acme/registries", json!({ "slug": "js", "format": "npm" })).await;
    let writer = server.token(json!(["read", "write"])).await;
    let reader = server.token(json!(["read"])).await;
    let deleter = server.token(json!(["read", "delete"])).await;
    let w = Some(writer.as_str());
    let r = Some(reader.as_str());

    let (status, body) = server.npm(Method::GET, "-/whoami", w, None).await;
    assert_eq!((status, body), (StatusCode::OK, json!({ "username": "ci" })));
    let (status, _) = server.npm(Method::GET, "-/whoami", None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, body) = server.npm(Method::PUT, "-/user/org.couchdb.user:bob", None, Some(json!({}))).await;
    assert_eq!(status, StatusCode::NOT_IMPLEMENTED);
    assert!(body["error"].as_str().unwrap().contains("_authToken"), "{body}");

    let v1 = b"hello tarball 1.0.0".to_vec();
    let v2 = b"hello tarball 2.0.0-beta.1".to_vec();
    let (status, body) = server.npm(Method::PUT, "hello", w, Some(publish_doc("hello", "1.0.0", &v1, "latest"))).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let (status, _) =
        server.npm(Method::PUT, "hello", w, Some(publish_doc("hello", "2.0.0-beta.1", &v2, "beta"))).await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, body) = server.npm(Method::PUT, "hello", w, Some(publish_doc("hello", "1.0.0", &v1, "latest"))).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "republishing is refused like npmjs: {body}");
    let mut tampered = publish_doc("hello", "3.0.0", &v1, "latest");
    tampered["_attachments"]["hello-3.0.0.tgz"]["data"] = json!(B64.encode(b"other bytes"));
    tampered["_attachments"]["hello-3.0.0.tgz"]["length"] = json!(11);
    let (status, body) = server.npm(Method::PUT, "hello", w, Some(tampered)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");

    let scoped = b"scoped tarball".to_vec();
    let (status, _) =
        server.npm(Method::PUT, "@acme%2fui", w, Some(publish_doc("@acme/ui", "0.1.0", &scoped, "latest"))).await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, body) =
        server.npm(Method::PUT, "@acme%2fui", r, Some(publish_doc("@acme/ui", "0.2.0", &scoped, "latest"))).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "a read-only token cannot publish: {body}");
    let (status, _) =
        server.npm(Method::PUT, "@acme%2fui", None, Some(publish_doc("@acme/ui", "0.2.0", &scoped, "latest"))).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, doc) = server.npm(Method::GET, "hello", r, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(doc["dist-tags"], json!({ "latest": "1.0.0", "beta": "2.0.0-beta.1" }));
    let tarball = format!("{}/npm/acme/js/hello/-/hello-1.0.0.tgz", server.base);
    assert_eq!(doc["versions"]["1.0.0"]["dist"]["tarball"], tarball);
    assert_eq!(doc["versions"]["1.0.0"]["dependencies"], json!({ "left-pad": "^1.0.0" }));
    assert!(doc["time"]["2.0.0-beta.1"].is_string());
    let (status, doc) = server.npm(Method::GET, "@acme/ui", r, None).await;
    assert_eq!(status, StatusCode::OK, "scoped names also work with a raw slash");
    assert_eq!(
        doc["versions"]["0.1.0"]["dist"]["tarball"],
        format!("{}/npm/acme/js/@acme/ui/-/ui-0.1.0.tgz", server.base)
    );

    let abbreviated = server
        .http
        .get(format!("{}/npm/acme/js/hello", server.base))
        .bearer_auth(&reader)
        .header(header::ACCEPT, "application/vnd.npm.install-v1+json; q=1.0, application/json; q=0.8, */*")
        .send()
        .await
        .unwrap();
    assert_eq!(abbreviated.headers()[header::CONTENT_TYPE], "application/vnd.npm.install-v1+json");
    let abbreviated: Value = abbreviated.json().await.unwrap();
    assert!(abbreviated["modified"].is_string());
    assert!(abbreviated["versions"]["1.0.0"]["main"].is_null(), "abbreviated documents drop non-install fields");
    assert_eq!(abbreviated["versions"]["1.0.0"]["dist"]["tarball"], tarball);

    let download = server.http.get(&tarball).bearer_auth(&reader).send().await.unwrap();
    assert_eq!(download.status(), StatusCode::OK);
    assert_eq!(download.bytes().await.unwrap(), v1);
    let anonymous = server.http.get(&tarball).send().await.unwrap();
    assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED, "private registries need a token");

    let (status, tags) = server.npm(Method::PUT, "-/package/hello/dist-tags/stable", w, Some(json!("1.0.0"))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(tags["stable"], "1.0.0");
    let (status, _) = server.npm(Method::PUT, "-/package/hello/dist-tags/stable", r, Some(json!("1.0.0"))).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = server.npm(Method::PUT, "-/package/hello/dist-tags/1.x", w, Some(json!("1.0.0"))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "tags that look like versions are refused");
    let (status, _) = server.npm(Method::DELETE, "-/package/hello/dist-tags/latest", w, None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, tags) = server.npm(Method::DELETE, "-/package/hello/dist-tags/stable", w, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(tags, json!({ "latest": "1.0.0", "beta": "2.0.0-beta.1" }));

    // npm deprecate reads the document with ?write=true and sends it back edited.
    let (_, mut doc) = server.npm(Method::GET, "hello?write=true", w, None).await;
    doc["versions"]["1.0.0"]["deprecated"] = json!("use 2.x");
    doc["versions"]["1.0.0"]["main"] = json!("tampered.js");
    let (status, _) = server.npm(Method::PUT, "hello", r, Some(doc.clone())).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = server.npm(Method::PUT, "hello", w, Some(doc)).await;
    assert_eq!(status, StatusCode::OK);
    let (_, doc) = server.npm(Method::GET, "hello", r, None).await;
    assert_eq!(doc["versions"]["1.0.0"]["deprecated"], "use 2.x");
    assert_eq!(doc["versions"]["1.0.0"]["main"], "index.js", "only the deprecation changes");

    // npm unpublish hello@2.0.0-beta.1: the document without the version and
    // its tags, then the tarball delete.
    let (_, mut doc) = server.npm(Method::GET, "hello?write=true", w, None).await;
    let rev = doc["_rev"].as_str().unwrap().to_owned();
    doc["versions"].as_object_mut().unwrap().remove("2.0.0-beta.1");
    doc["dist-tags"].as_object_mut().unwrap().remove("beta");
    let (status, _) = server.npm(Method::PUT, &format!("hello/-rev/{rev}"), w, Some(doc.clone())).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "unpublishing needs delete");
    let (status, _) = server.npm(Method::PUT, &format!("hello/-rev/{rev}"), Some(&deleter), Some(doc)).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) =
        server.npm(Method::DELETE, &format!("hello/-/hello-2.0.0-beta.1.tgz/-rev/{rev}"), Some(&deleter), None).await;
    assert_eq!(status, StatusCode::OK);
    let (_, doc) = server.npm(Method::GET, "hello", r, None).await;
    assert_eq!(doc["dist-tags"], json!({ "latest": "1.0.0" }));
    assert_eq!(doc["versions"].as_object().unwrap().keys().collect::<Vec<_>>(), ["1.0.0"]);
    let gone = server.http.get(format!("{}/npm/acme/js/hello/-/hello-2.0.0-beta.1.tgz", server.base));
    assert_eq!(gone.bearer_auth(&reader).send().await.unwrap().status(), StatusCode::NOT_FOUND);

    let (status, _) = server.npm(Method::DELETE, "@acme%2fui/-rev/1-x", w, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = server.npm(Method::DELETE, "@acme%2fui/-rev/1-x", Some(&deleter), None).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = server.npm(Method::GET, "@acme%2fui", r, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let audit = server.api(Method::GET, "/api/v1/orgs/acme/audit?limit=100", Value::Null).await;
    let mut actions: Vec<&str> = audit.as_array().unwrap().iter().map(|e| e["action"].as_str().unwrap()).collect();
    actions.reverse();
    assert_eq!(
        actions,
        [
            "registry.create",
            "token.create",
            "token.create",
            "token.create",
            "version.publish",
            "version.publish",
            "version.publish",
            "tag.set",
            "tag.delete",
            "version.deprecate",
            "version.delete",
            "blob.delete",
            "package.delete",
        ]
    );
    let verified = server.api(Method::GET, "/api/v1/orgs/acme/audit/verify", Value::Null).await;
    assert_eq!(verified["broken_at"], Value::Null);
}
