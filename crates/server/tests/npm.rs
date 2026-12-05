//! The npm format over HTTP, shaped like the requests the npm CLI sends:
//! publish, install metadata and downloads, dist-tags, deprecation,
//! unpublish, and permissions. scripts/npm-e2e.sh runs the real CLI.

use std::{net::SocketAddr, sync::Arc};

use base64::{Engine, engine::general_purpose::STANDARD as B64};
use carrack_core::{
    Carrack,
    blob::{BlobStore, Bucket},
    service::CarrackConfig,
};
use object_store::memory::InMemory;
use reqwest::{Client, Method, StatusCode, header};
use serde_json::{Value, json};
use sha1::Sha1;
use sha2::{Digest as _, Sha512};

struct Server {
    base: String,
    admin: String,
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
    let admin = carrack_core::auth::generate_token().2;
    carrack.ensure_bootstrap_token(&admin).await.unwrap();
    let app = carrack_server::app(carrack).into_make_service_with_connect_info::<SocketAddr>();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    Server { base, admin, http: Client::new(), _meta: guard }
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
    let (_, doc) = server.npm(Method::GET, "hello?write=true", w, None).await;
    assert_ne!(doc["_rev"], rev, "the unpublish changed the revision");
    let (status, _) =
        server.npm(Method::DELETE, &format!("hello/-/hello-2.0.0-beta.1.tgz/-rev/{rev}"), Some(&deleter), None).await;
    assert_eq!(status, StatusCode::CONFLICT, "npm reads the document again before deleting the tarball");
    let rev = doc["_rev"].as_str().unwrap();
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
    assert_eq!(status, StatusCode::CONFLICT, "a stale revision is refused");
    let (_, doc) = server.npm(Method::GET, "@acme%2fui?write=true", r, None).await;
    let path = format!("@acme%2fui/-rev/{}", doc["_rev"].as_str().unwrap());
    let (status, _) = server.npm(Method::DELETE, &path, Some(&deleter), None).await;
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

/// A registry `js` in org `acme` with a read-write-delete token.
async fn registry() -> (Server, String) {
    let server = start().await;
    server.api(Method::POST, "/api/v1/orgs", json!({ "slug": "acme" })).await;
    server.api(Method::POST, "/api/v1/orgs/acme/registries", json!({ "slug": "js", "format": "npm" })).await;
    let token = server.token(json!(["read", "write", "delete"])).await;
    (server, token)
}

#[tokio::test]
async fn unpublished_versions_stay_taken() {
    let (server, token) = registry().await;
    let t = Some(token.as_str());
    for version in ["1.0.0", "1.1.0"] {
        let doc = publish_doc("hello", version, version.as_bytes(), "latest");
        assert_eq!(server.npm(Method::PUT, "hello", t, Some(doc)).await.0, StatusCode::CREATED);
    }
    let (_, mut doc) = server.npm(Method::GET, "hello?write=true", t, None).await;
    doc["versions"].as_object_mut().unwrap().remove("1.1.0");
    doc["dist-tags"]["latest"] = json!("1.0.0");
    assert_eq!(server.npm(Method::PUT, "hello", t, Some(doc)).await.0, StatusCode::OK);

    let (status, body) =
        server.npm(Method::PUT, "hello", t, Some(publish_doc("hello", "1.1.0", b"new", "latest"))).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let message = body["error"].as_str().unwrap();
    assert!(message.starts_with("Cannot publish over previously published version \"1.1.0\""), "{message}");
    let (_, doc) = server.npm(Method::GET, "hello", t, None).await;
    assert!(doc["versions"]["1.1.0"].is_null());
    assert!(doc["time"]["1.1.0"].is_string(), "as on npmjs, unpublished versions stay in time: {doc}");

    let (status, manifest) = server.npm(Method::GET, "hello/latest", t, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(manifest["version"], "1.0.0");
    assert_eq!(manifest["dist"]["tarball"], format!("{}/npm/acme/js/hello/-/hello-1.0.0.tgz", server.base));
    assert_eq!(server.npm(Method::GET, "hello/1.0.0", t, None).await.1["version"], "1.0.0");
    let (status, body) = server.npm(Method::GET, "hello/1.1.0", t, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(body["error"].as_str().unwrap().contains("hello@1.1.0 was unpublished on"), "{body}");
    assert_eq!(server.npm(Method::GET, "hello/9.9.9", t, None).await.0, StatusCode::NOT_FOUND);

    let (_, doc) = server.npm(Method::GET, "hello?write=true", t, None).await;
    let path = format!("hello/-rev/{}", doc["_rev"].as_str().unwrap());
    assert_eq!(server.npm(Method::DELETE, &path, t, None).await.0, StatusCode::OK);
    let (status, body) = server.npm(Method::GET, "hello", t, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let message = body["error"].as_str().unwrap();
    assert!(message.contains("hello was unpublished on") && message.contains("(1.0.0, 1.1.0)"), "{message}");
    for version in ["1.0.0", "1.1.0"] {
        let doc = publish_doc("hello", version, b"again", "latest");
        assert_eq!(server.npm(Method::PUT, "hello", t, Some(doc)).await.0, StatusCode::FORBIDDEN, "{version}");
    }
    let doc = publish_doc("hello", "2.0.0", b"two", "latest");
    assert_eq!(server.npm(Method::PUT, "hello", t, Some(doc)).await.0, StatusCode::CREATED, "new numbers are fine");

    // Deleting through the management API keeps the number taken too.
    let path = "/api/v1/orgs/acme/registries/js/packages/hello/versions/2.0.0";
    let deleted = server.http.delete(format!("{}{path}", server.base)).bearer_auth(&server.admin).send().await;
    assert_eq!(deleted.unwrap().status(), StatusCode::NO_CONTENT);
    let doc = publish_doc("hello", "2.0.0", b"two", "latest");
    assert_eq!(server.npm(Method::PUT, "hello", t, Some(doc)).await.0, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn stale_revisions_are_refused() {
    let (server, token) = registry().await;
    let t = Some(token.as_str());
    let doc = publish_doc("hello", "1.0.0", b"one", "latest");
    assert_eq!(server.npm(Method::PUT, "hello", t, Some(doc)).await.0, StatusCode::CREATED);

    let (_, first) = server.npm(Method::GET, "hello?write=true", t, None).await;
    let (_, again) = server.npm(Method::GET, "hello", t, None).await;
    assert_eq!(first["_rev"], again["_rev"], "reading does not change the revision");
    let mut ours = first.clone();
    ours["versions"]["1.0.0"]["deprecated"] = json!("ours");
    let mut theirs = first.clone();
    theirs["versions"]["1.0.0"]["deprecated"] = json!("theirs");
    assert_eq!(server.npm(Method::PUT, "hello", t, Some(theirs)).await.0, StatusCode::OK);
    let (status, body) = server.npm(Method::PUT, "hello", t, Some(ours.clone())).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert!(body["error"].as_str().unwrap().contains("changed since revision"), "{body}");
    let (_, doc) = server.npm(Method::GET, "hello", t, None).await;
    assert_eq!(doc["versions"]["1.0.0"]["deprecated"], "theirs");

    // A dist-tag change through its own endpoint also moves the revision.
    let (_, before) = server.npm(Method::GET, "hello", t, None).await;
    server.npm(Method::PUT, "-/package/hello/dist-tags/stable", t, Some(json!("1.0.0"))).await;
    let (_, after) = server.npm(Method::GET, "hello", t, None).await;
    assert_ne!(before["_rev"], after["_rev"]);
    let mut stale = before.clone();
    stale["dist-tags"].as_object_mut().unwrap().remove("stable");
    stale["dist-tags"]["next"] = json!("1.0.0");
    assert_eq!(server.npm(Method::PUT, "hello", t, Some(stale)).await.0, StatusCode::CONFLICT);
    let path = format!("hello/-rev/{}", before["_rev"].as_str().unwrap());
    assert_eq!(server.npm(Method::DELETE, &path, t, None).await.0, StatusCode::CONFLICT);

    // Edits sent against one revision at once: exactly one applies.
    let (_, current) = server.npm(Method::GET, "hello?write=true", t, None).await;
    let edits = (0..8).map(|i| {
        let mut doc = current.clone();
        doc["versions"]["1.0.0"]["deprecated"] = json!(format!("edit {i}"));
        server.npm(Method::PUT, "hello", t, Some(doc))
    });
    let statuses: Vec<StatusCode> = futures::future::join_all(edits).await.into_iter().map(|(s, _)| s).collect();
    assert_eq!(statuses.iter().filter(|s| **s == StatusCode::OK).count(), 1, "{statuses:?}");
    assert!(statuses.iter().all(|s| [StatusCode::OK, StatusCode::CONFLICT].contains(s)), "{statuses:?}");

    // Clients that send no revision still edit the current document.
    let (_, mut doc) = server.npm(Method::GET, "hello?write=true", t, None).await;
    doc.as_object_mut().unwrap().remove("_rev");
    doc["versions"]["1.0.0"]["deprecated"] = json!("");
    assert_eq!(server.npm(Method::PUT, "hello", t, Some(doc)).await.0, StatusCode::OK);
}

#[tokio::test]
async fn search_finds_readable_packages() {
    let (server, token) = registry().await;
    let t = Some(token.as_str());
    for name in ["carrack-hello", "hello", "@acme/hello-ui", "@acme/greet", "other"] {
        let mut doc = publish_doc(name, "1.0.0", name.as_bytes(), "latest");
        doc["versions"]["1.0.0"]["description"] = json!(format!("{name} says hi"));
        doc["versions"]["1.0.0"]["keywords"] = json!(["greeting"]);
        assert_eq!(server.npm(Method::PUT, &name.replace('/', "%2f"), t, Some(doc)).await.0, StatusCode::CREATED);
    }
    let names = |body: &Value| -> Vec<String> {
        body["objects"].as_array().unwrap().iter().map(|o| o["package"]["name"].as_str().unwrap().to_owned()).collect()
    };

    let (status, body) = server.npm(Method::GET, "-/v1/search?text=HELLO&size=20&from=0", t, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(names(&body), ["@acme/hello-ui", "carrack-hello", "hello"]);
    assert_eq!(body["total"], 3);
    let first = &body["objects"][1];
    assert_eq!(first["package"]["version"], "1.0.0");
    assert_eq!(first["package"]["description"], "carrack-hello says hi");
    assert_eq!(first["package"]["keywords"], json!(["greeting"]));
    assert_eq!(first["package"]["scope"], "unscoped");
    assert_eq!(first["package"]["publisher"]["username"], "ci");
    assert_eq!(body["objects"][0]["package"]["scope"], "acme");
    assert!(first["package"]["date"].is_string() && first["score"]["final"].is_number());

    let (_, body) = server.npm(Method::GET, "-/v1/search?text=hello&size=1&from=1", t, None).await;
    assert_eq!((names(&body), body["total"].clone()), (vec!["carrack-hello".to_owned()], json!(3)));
    let (_, body) = server.npm(Method::GET, "-/v1/search?text=hello+scope:acme", t, None).await;
    assert_eq!(names(&body), ["@acme/hello-ui"]);
    let (_, body) = server.npm(Method::GET, "-/v1/search?text=carrack%20hello", t, None).await;
    assert_eq!(names(&body), ["carrack-hello"]);
    let (_, body) = server.npm(Method::GET, "-/v1/search?text=", t, None).await;
    assert_eq!(body["total"], 5);
    assert_eq!(server.npm(Method::GET, "-/v1/search?text=x&size=many", t, None).await.0, StatusCode::BAD_REQUEST);

    let body =
        json!({ "name": "narrow", "grants": [{ "registries": "js", "packages": "@acme/*", "actions": ["read"] }] });
    let narrow =
        server.api(Method::POST, "/api/v1/orgs/acme/tokens", body).await["secret"].as_str().unwrap().to_owned();
    let (_, body) = server.npm(Method::GET, "-/v1/search?text=hello", Some(&narrow), None).await;
    assert_eq!((names(&body), body["total"].clone()), (vec!["@acme/hello-ui".to_owned()], json!(1)));
    assert_eq!(server.npm(Method::GET, "-/v1/search?text=hello", None, None).await.0, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn audits_find_nothing_on_a_hosted_registry() {
    let (server, token) = registry().await;
    let audit = |path: &str, token: Option<&str>| {
        let mut request = server
            .http
            .post(format!("{}/npm/acme/js/-/npm/v1/security/{path}", server.base))
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::CONTENT_ENCODING, "gzip")
            .body(vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0]);
        if let Some(token) = token {
            request = request.bearer_auth(token);
        }
        request.send()
    };
    let response = audit("advisories/bulk", Some(&token)).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.json::<Value>().await.unwrap(), json!({}));
    let response = audit("audits/quick", Some(&token)).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let quick: Value = response.json().await.unwrap();
    assert_eq!(quick["advisories"], json!({}));
    assert_eq!(quick["metadata"]["vulnerabilities"]["critical"], 0);
    assert_eq!(audit("advisories/bulk", None).await.unwrap().status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn owners_access_and_stars_explain_themselves() {
    let (server, token) = registry().await;
    let t = Some(token.as_str());
    let doc = publish_doc("hello", "1.0.0", b"one", "latest");
    assert_eq!(server.npm(Method::PUT, "hello", t, Some(doc)).await.0, StatusCode::CREATED);
    let refused = |(status, body): (StatusCode, Value), says: &str| {
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(body["error"].as_str().unwrap().contains(says), "{body}");
    };

    let owner_ls = server
        .http
        .get(format!("{}/npm/acme/js/hello", server.base))
        .bearer_auth(&token)
        .header("npm-command", "owner")
        .send()
        .await
        .unwrap();
    refused((owner_ls.status(), owner_ls.json().await.unwrap()), "Carrack token grants");
    refused(server.npm(Method::GET, "-/user/org.couchdb.user:bob", t, None).await, "does not track npm package owners");
    let (_, mut doc) = server.npm(Method::GET, "hello?write=true", t, None).await;
    doc["maintainers"] = json!([{ "name": "bob", "email": "bob@example.com" }]);
    refused(server.npm(Method::PUT, "hello", t, Some(doc)).await, "owners");

    for path in ["-/package/hello/collaborators", "-/org/acme/package", "-/user/ci/package", "-/team/acme/dev/package"]
    {
        refused(server.npm(Method::GET, path, t, None).await, "does not manage npm access");
    }
    refused(server.npm(Method::POST, "-/package/hello/access", t, Some(json!({ "access": "public" }))).await, "grants");
    let (status, body) = server.npm(Method::GET, "-/package/hello/visibility", t, None).await;
    assert_eq!((status, body), (StatusCode::OK, json!({ "public": false })));

    let (_, doc) = server.npm(Method::GET, "hello?write=true", t, None).await;
    let star = json!({ "_id": "hello", "_rev": doc["_rev"], "users": { "ci": true } });
    refused(server.npm(Method::PUT, "hello", t, Some(star)).await, "stars");
    refused(server.npm(Method::GET, "-/_view/starredByUser?key=%22ci%22", t, None).await, "stars");
}

/// Versions must be semver, as on npmjs: the version names the tarball file
/// and shares `GET /{name}/{spec}` with dist-tags.
#[tokio::test]
async fn versions_must_be_semver() {
    let (server, token) = registry().await;
    let t = Some(token.as_str());
    for version in ["latest", "1.0", "../../1.0.0", "1.0.0/x", ""] {
        let (status, body) =
            server.npm(Method::PUT, "hello", t, Some(publish_doc("hello", version, b"x", "beta"))).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{version:?}: {body}");
    }
    let doc = publish_doc("hello", "1.0.0-rc.1+build.5", b"x", "next");
    assert_eq!(server.npm(Method::PUT, "hello", t, Some(doc)).await.0, StatusCode::CREATED);
}
