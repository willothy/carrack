//! The LuaRocks rocks server over HTTP: luarocks.org's upload API, plain
//! PUTs, manifests that follow every change (including deletes through the
//! API and retention) and survive a restart, a pull-through cache of a fake
//! rocks server, and presigned redirects. scripts/luarocks-e2e.sh runs the
//! real luarocks client.

use std::{
    collections::HashMap,
    io::{Cursor, Read, Write},
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use axum::{body::Body, extract::Request, response::Response};
use bytes::Bytes;
use carrack_core::{
    Carrack,
    blob::{BlobStore, Bucket, Presigner},
    meta::MetaStore,
    outbound::Policy,
    service::CarrackConfig,
};
use object_store::{ObjectStore, memory::InMemory, path::Path, signer::Signer};
use reqwest::{Client, Method, StatusCode, header, redirect};
use serde_json::{Value, json};
use url::Url;

#[derive(Debug)]
struct TestSigner;

#[async_trait::async_trait]
impl Signer for TestSigner {
    async fn signed_url(&self, method: Method, path: &Path, expires_in: Duration) -> object_store::Result<Url> {
        Ok(format!("https://bucket.test/{path}?method={method}&expires={}", expires_in.as_secs()).parse().unwrap())
    }
}

struct Server {
    base: String,
    admin: String,
    http: Client,
    meta: Arc<dyn MetaStore>,
    store: Arc<dyn ObjectStore>,
    _guard: Arc<Box<dyn std::any::Any + Send + Sync>>,
}

async fn serve(
    meta: Arc<dyn MetaStore>,
    store: Arc<dyn ObjectStore>,
    presign: bool,
    admin: Option<String>,
) -> (String, String) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let config = CarrackConfig { public_url: base.parse().unwrap(), trust_proxy_headers: false };
    let mut blobs = BlobStore::new(Bucket::new(store, ""));
    if presign {
        blobs = blobs.with_presigner(Presigner {
            signer: Arc::new(TestSigner),
            ttl: Duration::from_secs(300),
            public_base_url: None,
        });
    }
    let carrack = Carrack::new(meta, blobs, config).await.unwrap();
    let carrack = Arc::new(carrack.with_outbound(Policy::new(vec!["127.0.0.1/32".parse().unwrap()])));
    let admin = match admin {
        Some(admin) => admin,
        None => {
            let admin = carrack_core::auth::generate_token().2;
            carrack.ensure_bootstrap_token(&admin).await.unwrap();
            admin
        }
    };
    let app = carrack_server::app(carrack).into_make_service_with_connect_info::<SocketAddr>();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (base, admin)
}

async fn start(presign: bool) -> Server {
    let (guard, meta) = carrack_meta_tests::fixtures::from_env().await;
    let store: Arc<dyn ObjectStore> = Arc::new(InMemory::new());
    let (base, admin) = serve(meta.clone(), store.clone(), presign, None).await;
    let http = Client::builder().redirect(redirect::Policy::none()).build().unwrap();
    let server = Server { base, admin, http, meta, store, _guard: Arc::new(guard) };
    server.api(Method::POST, "/api/v1/orgs", Some(json!({ "slug": "acme" }))).await;
    server
}

impl Server {
    /// The same database and bucket behind a new process.
    async fn restart(&self) -> Server {
        let (base, admin) = serve(self.meta.clone(), self.store.clone(), false, Some(self.admin.clone())).await;
        Server {
            base,
            admin,
            http: self.http.clone(),
            meta: self.meta.clone(),
            store: self.store.clone(),
            _guard: self._guard.clone(),
        }
    }

    async fn api(&self, method: Method, path: &str, body: Option<Value>) -> Value {
        let mut request = self.http.request(method, format!("{}{path}", self.base)).bearer_auth(&self.admin);
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request.send().await.unwrap();
        assert!(response.status().is_success(), "{path}: {}", response.status());
        response.json().await.unwrap_or(Value::Null)
    }

    async fn registry(&self, slug: &str, upstream: Option<&str>) {
        let mut body = json!({ "slug": slug, "format": "luarocks" });
        if let Some(url) = upstream {
            body["upstream"] = json!({ "url": url, "ttl": "1h" });
        }
        self.api(Method::POST, "/api/v1/orgs/acme/registries", Some(body)).await;
    }

    async fn token(&self, actions: &[&str]) -> String {
        let grants = json!([{ "registries": "*", "actions": actions }]);
        let body =
            self.api(Method::POST, "/api/v1/orgs/acme/tokens", Some(json!({ "name": "t", "grants": grants }))).await;
        body["secret"].as_str().unwrap().to_owned()
    }

    async fn get(&self, path: &str, token: Option<&str>) -> reqwest::Response {
        let mut request = self.http.get(format!("{}/luarocks/acme/{path}", self.base));
        if let Some(token) = token {
            request = request.basic_auth("token", Some(token));
        }
        request.send().await.unwrap()
    }

    async fn text(&self, path: &str) -> String {
        let response = self.get(path, Some(&self.admin)).await;
        assert_eq!(response.status(), StatusCode::OK, "{path}");
        response.text().await.unwrap()
    }

    async fn put(&self, path: &str, token: &str, body: impl Into<Bytes>) -> (StatusCode, Value) {
        let response = self
            .http
            .put(format!("{}/luarocks/acme/{path}", self.base))
            .bearer_auth(token)
            .body(body.into())
            .send()
            .await
            .unwrap();
        (response.status(), response.json().await.unwrap_or(Value::Null))
    }

    /// A luarocks.org API call, with `files` as multipart fields.
    async fn call(
        &self,
        registry: &str,
        key: &str,
        method: &str,
        files: &[(&str, &str, &[u8])],
    ) -> (StatusCode, Value) {
        let url = format!("{}/luarocks/acme/{registry}/api/1/{key}/{method}", self.base);
        let response = if files.is_empty() {
            self.http.get(url).send().await.unwrap()
        } else {
            let boundary = "carrackboundary";
            let mut body = Vec::new();
            for (field, file, content) in files {
                write!(
                    body,
                    "--{boundary}\r\nContent-Disposition: form-data; name=\"{field}\"; filename=\"{file}\"\r\n\
                     Content-Type: application/octet-stream\r\n\r\n"
                )
                .unwrap();
                body.extend_from_slice(content);
                body.extend_from_slice(b"\r\n");
            }
            write!(body, "--{boundary}--\r\n").unwrap();
            self.http
                .post(url)
                .header(header::CONTENT_TYPE, format!("multipart/form-data; boundary={boundary}"))
                .body(body)
                .send()
                .await
                .unwrap()
        };
        (response.status(), response.json().await.unwrap())
    }
}

fn rockspec(name: &str, version: &str, deps: &str) -> Vec<u8> {
    format!(
        "package = \"{name}\"\nversion = \"{version}\"\nsource = {{ url = \"https://example.com/{name}.tar.gz\" }}\n\
         description = {{ summary = \"a rock\", license = \"MIT\" }}\ndependencies = {{ {deps} }}\n\
         build = {{ type = \"builtin\", modules = {{}} }}\n"
    )
    .into_bytes()
}

/// A rock: a zip holding the rockspec and something else.
fn rock(name: &str, version: &str, spec: &[u8], payload: &str) -> Vec<u8> {
    let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let options = zip::write::SimpleFileOptions::default();
    writer.start_file(format!("{name}-{version}.rockspec"), options).unwrap();
    writer.write_all(spec).unwrap();
    writer.start_file("rock_manifest", options).unwrap();
    writer.write_all(payload.as_bytes()).unwrap();
    writer.finish().unwrap().into_inner()
}

fn versions_in(manifest: &str, name: &str) -> Vec<String> {
    let start = format!("   [\"{name}\"] = {{\n");
    let Some(at) = manifest.find(&start) else { return Vec::new() };
    let body = &manifest[at + start.len()..];
    let end = body.find("\n   },").unwrap();
    body[..end]
        .lines()
        .filter_map(|line| line.strip_prefix("      [\"").and_then(|l| l.split_once('"')).map(|(v, _)| v.to_owned()))
        .collect()
}

#[tokio::test]
async fn upload_api_and_puts() {
    let server = start(false).await;
    server.registry("rocks", None).await;
    let writer = server.token(&["read", "write"]).await;
    let reader = server.token(&["read"]).await;

    let tool = server.http.get(format!("{}/luarocks/acme/rocks/api/tool_version?current=3.11.1", server.base));
    assert_eq!(tool.send().await.unwrap().json::<Value>().await.unwrap(), json!({ "version": "3.11.1" }));
    let (status, body) = server.call("rocks", "cky_nope", "status", &[]).await;
    assert_eq!((status, body), (StatusCode::UNAUTHORIZED, json!({ "errors": ["Invalid key"] })));
    let (status, body) = server.call("rocks", &writer, "status", &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["name"], "t");

    let (status, body) = server.call("rocks", &writer, "check_rockspec?package=LPeg&version=1.0-1", &[]).await;
    assert_eq!((status, body), (StatusCode::OK, json!({})));
    let (status, body) = server.call("rocks", &reader, "check_rockspec?package=lpeg&version=1.0-1", &[]).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

    let spec = rockspec("LPeg", "1.0-1", "\"lua >= 5.1\"");
    let (status, body) = server.call("rocks", &writer, "upload", &[("rockspec_file", "x.rockspec", &spec)]).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!((body["is_new"].clone(), body["manifests"].clone()), (json!(true), json!(["root"])));
    let id = body["version"]["id"].as_u64().unwrap();
    assert!(id <= i32::MAX as u64);
    let (_, body) = server.call("rocks", &writer, "check_rockspec?package=lpeg&version=1.0-1", &[]).await;
    assert_eq!(body["version"]["id"], id);

    let src = rock("lpeg", "1.0-1", &spec, "src");
    let (status, _) = server
        .call("rocks", &writer, &format!("upload_rock/{}", id + 1), &[("rock_file", "lpeg-1.0-1.src.rock", &src)])
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let wrong = rock("lpeg", "1.0-1", &rockspec("lpeg", "1.0-2", ""), "src");
    let (status, body) = server
        .call("rocks", &writer, &format!("upload_rock/{id}"), &[("rock_file", "lpeg-1.0-1.src.rock", &wrong)])
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let (status, body) = server
        .call("rocks", &writer, &format!("upload_rock/{id}"), &[("rock_file", "lpeg-1.0-1.src.rock", &src)])
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["rock"]["arch"], "src");

    // A different rockspec under the same revision is refused; the same one is fine.
    let changed = rockspec("lpeg", "1.0-1", "\"lua >= 5.3\"");
    let (status, body) = server.call("rocks", &writer, "upload", &[("rockspec_file", "x.rockspec", &changed)]).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(body["errors"][0].as_str().unwrap().contains("increment the revision"));
    let (status, _) = server.call("rocks", &writer, "upload", &[("rockspec_file", "x.rockspec", &spec)]).await;
    assert_eq!(status, StatusCode::OK);

    // A binary rock PUT for a version that does not exist yet publishes its rockspec.
    let spec2 = rockspec("lpeg", "1.1-1", "\"lua >= 5.3\"");
    let binary = rock("lpeg", "1.1-1", &spec2, "linux");
    assert_eq!(
        server.put("rocks/lpeg-1.1-1.linux-x86_64.rock", &reader, binary.clone()).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(server.put("rocks/lpeg-1.1-1.linux-x86_64.rock", &writer, binary.clone()).await.0, StatusCode::CREATED);
    assert_eq!(server.put("rocks/lpeg-1.1-1.linux-x86_64.rock", &writer, binary.clone()).await.0, StatusCode::OK);
    let other = rock("lpeg", "1.1-1", &spec2, "other");
    assert_eq!(server.put("rocks/lpeg-1.1-1.linux-x86_64.rock", &writer, other).await.0, StatusCode::CONFLICT);
    assert_eq!(server.put("rocks/lpeg-1.1-1.rockspec.asc", &writer, "sig").await.0, StatusCode::CREATED);
    assert_eq!(server.put("rocks/lpeg-1.1-1.src.rock.asc", &writer, "sig").await.0, StatusCode::NOT_FOUND);
    let (status, body) = server.put("rocks/lpeg-1.2-1.rockspec", &writer, spec2.clone()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(server.put("rocks/manifest", &writer, "x").await.0, StatusCode::METHOD_NOT_ALLOWED);

    // Downloads: anonymous requests are asked for Basic credentials.
    let anonymous = server.get("rocks/manifest", None).await;
    assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(anonymous.headers()[header::WWW_AUTHENTICATE], "Basic realm=\"Carrack\"");
    let file = server.get("rocks/lpeg-1.1-1.linux-x86_64.rock", Some(&reader)).await;
    assert_eq!(file.bytes().await.unwrap(), binary);
    assert_eq!(server.text("rocks/LPeg-1.0-1.rockspec").await.as_bytes(), spec);
    assert_eq!(server.text("rocks/lpeg-1.1-1.rockspec.asc").await, "sig");
    assert_eq!(server.get("rocks/lpeg-1.0-1.all.rock", Some(&reader)).await.status(), StatusCode::NOT_FOUND);

    let manifest = server.text("rocks/manifest-5.1").await;
    assert_eq!(versions_in(&manifest, "lpeg"), ["1.0-1"]);
    let manifest = server.text("rocks/manifest-5.4").await;
    assert_eq!(versions_in(&manifest, "lpeg"), ["1.1-1", "1.0-1"]);
    assert!(manifest.contains("[\"1.1-1\"] = {\n         {\n            arch = \"rockspec\"\n         },\n         {\n            arch = \"linux-x86_64\"\n"), "{manifest}");
    assert!(!manifest.contains(".asc"));
    let json: Value = server.get("rocks/manifest.json", Some(&reader)).await.json().await.unwrap();
    assert_eq!(json["repository"]["lpeg"]["1.0-1"], json!([{ "arch": "rockspec" }, { "arch": "src" }]));
    let zipped = server.get("rocks/manifest-5.4.zip", Some(&reader)).await.bytes().await.unwrap();
    let mut archive = zip::ZipArchive::new(Cursor::new(zipped)).unwrap();
    let mut unzipped = String::new();
    archive.by_name("manifest-5.4").unwrap().read_to_string(&mut unzipped).unwrap();
    assert_eq!(unzipped, manifest);

    // Caching: an unchanged manifest is a 304 by ETag or Last-Modified.
    let response = server.get("rocks/manifest-5.4", Some(&reader)).await;
    let etag = response.headers()[header::ETAG].to_str().unwrap().to_owned();
    let modified = response.headers()[header::LAST_MODIFIED].to_str().unwrap().to_owned();
    for (name, value) in [(header::IF_NONE_MATCH, etag), (header::IF_MODIFIED_SINCE, modified)] {
        let request = server.http.get(format!("{}/luarocks/acme/rocks/manifest-5.4", server.base));
        let response = request.bearer_auth(&reader).header(name, value).send().await.unwrap();
        assert_eq!(response.status(), StatusCode::NOT_MODIFIED);
    }

    // Uploads are audited as publishes, one per file, with webhooks' targets.
    let audit = server.api(Method::GET, "/api/v1/orgs/acme/audit?action=version.publish", None).await;
    let files: Vec<&str> = audit.as_array().unwrap().iter().map(|e| e["details"]["file"].as_str().unwrap()).collect();
    assert_eq!(
        files,
        [
            "lpeg-1.1-1.rockspec.asc",
            "lpeg-1.1-1.linux-x86_64.rock",
            "lpeg-1.1-1.rockspec",
            "lpeg-1.0-1.src.rock",
            "lpeg-1.0-1.rockspec"
        ]
    );
    // Sizes count every file of a version.
    let versions = server.api(Method::GET, "/api/v1/orgs/acme/registries/rocks/packages/lpeg/versions", None).await;
    let newest = versions.as_array().unwrap().iter().find(|v| v["version"] == "1.1-1").unwrap();
    assert_eq!(newest["total_size"], json!(spec2.len() + binary.len() + 3));
}

#[tokio::test]
async fn manifests_follow_deletes_retention_and_restarts() {
    let server = start(false).await;
    server.registry("rocks", None).await;
    server.registry("other", None).await;
    let writer = server.token(&["read", "write"]).await;
    for (name, version) in [("a", "1.0-1"), ("a", "1.1-1"), ("a", "1.2-1"), ("b", "1.0-1")] {
        let status =
            server.put(&format!("rocks/{name}-{version}.rockspec"), &writer, rockspec(name, version, "")).await.0;
        assert_eq!(status, StatusCode::CREATED);
    }
    server.put("other/c-1.0-1.rockspec", &writer, rockspec("c", "1.0-1", "")).await;
    let manifest = server.text("rocks/manifest").await;
    assert_eq!(versions_in(&manifest, "a"), ["1.2-1", "1.1-1", "1.0-1"]);
    assert!(versions_in(&manifest, "c").is_empty(), "other registries stay out");

    server.api(Method::DELETE, "/api/v1/orgs/acme/registries/rocks/packages/a/versions/1.2-1", None).await;
    assert_eq!(versions_in(&server.text("rocks/manifest").await, "a"), ["1.1-1", "1.0-1"]);
    let (status, body) = server.put("rocks/a-1.2-1.rockspec", &writer, rockspec("a", "1.2-1", "")).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(body["errors"][0].as_str().unwrap().contains("deleted"), "{body}");

    server.api(Method::DELETE, "/api/v1/orgs/acme/registries/rocks/packages/b", None).await;
    assert!(versions_in(&server.text("rocks/manifest").await, "b").is_empty());

    let policy = json!({ "keep_latest": 1 });
    server.api(Method::PUT, "/api/v1/orgs/acme/registries/rocks/retention", Some(policy)).await;
    server.api(Method::POST, "/api/v1/orgs/acme/registries/rocks/retention/run", None).await;
    assert_eq!(versions_in(&server.text("rocks/manifest").await, "a"), ["1.1-1"]);

    // Another process reads the stored state, and catches up from there.
    let restarted = server.restart().await;
    assert_eq!(restarted.text("rocks/manifest").await, server.text("rocks/manifest").await);
    restarted.put("rocks/a-2.0-1.rockspec", &writer, rockspec("a", "2.0-1", "")).await;
    assert_eq!(versions_in(&server.text("rocks/manifest").await, "a"), ["2.0-1", "1.1-1"]);
    assert_eq!(versions_in(&restarted.text("rocks/manifest").await, "a"), ["2.0-1", "1.1-1"]);
}

/// A rocks server serving fixed files, counting requests.
#[derive(Clone, Default)]
struct Upstream {
    base: String,
    files: Arc<Mutex<HashMap<String, Bytes>>>,
    hits: Arc<Mutex<Vec<String>>>,
    down: Arc<AtomicBool>,
}

impl Upstream {
    async fn start() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream = Self { base: format!("http://{}", listener.local_addr().unwrap()), ..Default::default() };
        let (files, hits, down) = (upstream.files.clone(), upstream.hits.clone(), upstream.down.clone());
        let app = axum::Router::new().fallback(move |request: Request| {
            let path = request.uri().path().to_owned();
            hits.lock().unwrap().push(path.clone());
            let file = files.lock().unwrap().get(&path).cloned();
            let down = down.load(Ordering::SeqCst);
            async move {
                match file {
                    _ if down => Response::builder().status(503).body(Body::empty()).unwrap(),
                    Some(body) => Response::builder().body(Body::from(body)).unwrap(),
                    None => Response::builder().status(404).body(Body::empty()).unwrap(),
                }
            }
        });
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        upstream
    }

    fn put(&self, path: &str, body: impl Into<Bytes>) {
        self.files.lock().unwrap().insert(path.to_owned(), body.into());
    }

    fn hits(&self, path: &str) -> usize {
        self.hits.lock().unwrap().iter().filter(|p| *p == path).count()
    }
}

#[tokio::test]
async fn caches_a_rocks_server() {
    let upstream = Upstream::start().await;
    let server = start(false).await;
    server.registry("lr", Some(&upstream.base)).await;
    let reader = server.token(&["read"]).await;
    let writer = server.token(&["read", "write"]).await;
    let manifest = "repository = { inspect = { [\"3.1.3-0\"] = { { arch = \"rockspec\" }, { arch = \"src\" } } } }\n";
    upstream.put("/manifest-5.4", manifest);
    let spec = rockspec("inspect", "3.1.3-0", "\"lua >= 5.1\"");
    upstream.put("/inspect-3.1.3-0.rockspec", spec.clone());
    let src = rock("inspect", "3.1.3-0", &spec, "src");
    upstream.put("/inspect-3.1.3-0.src.rock", src.clone());

    let response = server.get("lr/manifest-5.4", Some(&reader)).await;
    assert_eq!(response.headers()["x-carrack-cache"], "miss");
    assert_eq!(response.text().await.unwrap(), manifest);
    let response = server.get("lr/manifest-5.4", Some(&reader)).await;
    assert_eq!(response.headers()["x-carrack-cache"], "hit");
    assert_eq!(server.get("lr/manifest-5.3", Some(&reader)).await.status(), StatusCode::NOT_FOUND);

    let response = server.get("lr/inspect-3.1.3-0.src.rock", Some(&reader)).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.bytes().await.unwrap(), src);
    assert_eq!(server.get("lr/inspect-3.1.3-0.src.rock", Some(&reader)).await.bytes().await.unwrap(), src);
    assert_eq!(server.text("lr/inspect-3.1.3-0.rockspec").await.as_bytes(), spec);
    assert_eq!(
        (upstream.hits("/inspect-3.1.3-0.src.rock"), upstream.hits("/inspect-3.1.3-0.rockspec")),
        (1, 1),
        "cached files are fetched once"
    );
    assert_eq!(server.get("lr/inspect-9.9-1.rockspec", Some(&reader)).await.status(), StatusCode::NOT_FOUND);

    // A rock that does not hold its version's rockspec is not cached: the
    // client that asked sees the response cut off.
    upstream.put("/inspect-3.1.3-0.all.rock", rock("inspect", "3.1.3-0", &rockspec("inspect", "9.0-1", ""), "x"));
    let url = format!("{}/luarocks/acme/lr/inspect-3.1.3-0.all.rock", server.base);
    if let Ok(response) = server.http.get(url).basic_auth("token", Some(&reader)).send().await {
        assert!(response.bytes().await.is_err());
    }
    // Nor is one holding another rockspec for the same version.
    let other = rock("inspect", "3.1.3-0", &rockspec("inspect", "3.1.3-0", ""), "x");
    upstream.put("/inspect-3.1.3-0.linux-x86_64.rock", other);
    let url = format!("{}/luarocks/acme/lr/inspect-3.1.3-0.linux-x86_64.rock", server.base);
    if let Ok(response) = server.http.get(url).basic_auth("token", Some(&reader)).send().await {
        assert!(response.bytes().await.is_err());
    }
    let versions = server.api(Method::GET, "/api/v1/orgs/acme/registries/lr/packages/inspect/versions", None).await;
    assert!(versions[0]["metadata"]["files"].get("all").is_none());
    assert!(versions[0]["metadata"]["files"].get("linux-x86_64").is_none());
    assert!(versions[0]["metadata"]["files"].get("src").is_some());

    // Caches take no uploads.
    let (status, body) = server.put("lr/x-1.0-1.rockspec", &writer, rockspec("x", "1.0-1", "")).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(body["errors"][0].as_str().unwrap().contains("pull-through cache"));
    let audit = server.api(Method::GET, "/api/v1/orgs/acme/audit?action=version.cache", None).await;
    assert_eq!(audit.as_array().unwrap().len(), 2);
    assert_eq!(audit[0]["actor"]["kind"], "system");

    // With the upstream failing and no manifest cached for Lua 5.1, the
    // cached rocks are listed.
    upstream.down.store(true, Ordering::SeqCst);
    let response = server.get("lr/manifest-5.1", Some(&reader)).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["x-carrack-cache"], "stale");
    assert_eq!(versions_in(&response.text().await.unwrap(), "inspect"), ["3.1.3-0"]);
    upstream.down.store(false, Ordering::SeqCst);
    assert_eq!(
        server.get("lr/manifest-5.1", Some(&reader)).await.status(),
        StatusCode::NOT_FOUND,
        "an upstream 404 is a 404"
    );
}

/// Manifests list only the rocks the caller may read, in every form; a
/// cache's upstream manifest, which cannot be narrowed, is served only to
/// callers who may read every rock.
#[tokio::test]
async fn manifests_follow_package_grants() {
    let upstream = Upstream::start().await;
    let server = start(false).await;
    server.registry("rocks", None).await;
    server.registry("lr", Some(&upstream.base)).await;
    let writer = server.token(&["read", "write"]).await;
    let reader = server.token(&["read"]).await;
    let grants = json!([{ "registries": "*", "packages": "team-*", "actions": ["read"] }]);
    let narrow = server
        .api(Method::POST, "/api/v1/orgs/acme/tokens", Some(json!({ "name": "narrow", "grants": grants })))
        .await["secret"]
        .as_str()
        .unwrap()
        .to_owned();
    for name in ["lpeg", "team-a"] {
        let (status, body) =
            server.put(&format!("rocks/{name}-1.0-1.rockspec"), &writer, rockspec(name, "1.0-1", "")).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
    }
    let listed = |text: &str| (text.contains("team-a"), text.contains("lpeg"));
    for path in ["rocks/manifest", "rocks/manifest-5.4", "rocks/manifest.json", "rocks/manifest-5.4.zip"] {
        let full = server.get(path, Some(&reader)).await.bytes().await.unwrap();
        let narrowed = server.get(path, Some(&narrow)).await.bytes().await.unwrap();
        let (full, narrowed) = if path.ends_with(".zip") {
            let unzip = |zipped: Bytes| {
                let mut archive = zip::ZipArchive::new(Cursor::new(zipped)).unwrap();
                let mut text = String::new();
                archive.by_index(0).unwrap().read_to_string(&mut text).unwrap();
                text
            };
            (unzip(full), unzip(narrowed))
        } else {
            (String::from_utf8(full.to_vec()).unwrap(), String::from_utf8(narrowed.to_vec()).unwrap())
        };
        assert_eq!(listed(&full), (true, true), "{path}: {full}");
        assert_eq!(listed(&narrowed), (true, false), "{path}: {narrowed}");
    }
    // The full manifest is still the one rendered for everyone.
    assert_eq!(versions_in(&server.text("rocks/manifest").await, "lpeg"), ["1.0-1"]);

    let manifest = "repository = { inspect = { [\"3.1.3-0\"] = { { arch = \"rockspec\" } } } }\n";
    upstream.put("/manifest", manifest);
    let spec = rockspec("inspect", "3.1.3-0", "");
    upstream.put("/inspect-3.1.3-0.rockspec", spec.clone());
    assert_eq!(server.get("lr/manifest", Some(&reader)).await.text().await.unwrap(), manifest);
    assert_eq!(server.text("lr/inspect-3.1.3-0.rockspec").await.as_bytes(), spec);
    let response = server.get("lr/manifest", Some(&narrow)).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(response.headers().get("x-carrack-cache").is_none(), "not the upstream's manifest");
    let text = response.text().await.unwrap();
    assert!(text.starts_with("commands = {}") && !text.contains("inspect"), "{text}");
    assert_eq!(upstream.hits("/manifest"), 1);
}

/// Versions luarocks cannot tell apart (`1.0-1`, `1.0.0-1`, `1.0-01`) are one
/// version: a lookalike of a published version is refused, and so is a
/// lookalike of a deleted one, which would otherwise revive it.
#[tokio::test]
async fn lookalike_versions_are_one_version() {
    let server = start(false).await;
    server.registry("rocks", None).await;
    let writer = server.token(&["read", "write"]).await;
    let upload = |version: &'static str| {
        let (server, writer) = (&server, &writer);
        async move { server.put(&format!("rocks/lpeg-{version}.rockspec"), writer, rockspec("lpeg", version, "")).await }
    };
    assert_eq!(upload("1.0-1").await.0, StatusCode::CREATED);
    for lookalike in ["1.0.0-1", "1.0-01"] {
        let (status, body) = upload(lookalike).await;
        assert_eq!(status, StatusCode::CONFLICT, "{lookalike}: {body}");
        assert!(body.to_string().contains("1.0-1"), "{body}");
    }
    let (_, body) = server.call("rocks", &writer, "check_rockspec?package=lpeg&version=1.0.0-1", &[]).await;
    assert_eq!(body["version"]["version_name"], "1.0-1", "{body}");
    server.api(Method::DELETE, "/api/v1/orgs/acme/registries/rocks/packages/lpeg/versions/1.0-1", None).await;
    for lookalike in ["1.0-1", "1.0.0-1", "1.0-01"] {
        let (status, body) = upload(lookalike).await;
        assert_eq!(status, StatusCode::CONFLICT, "{lookalike}: {body}");
        assert!(body.to_string().contains("deleted"), "{body}");
    }
    let src = rock("lpeg", "1.0.0-1", &rockspec("lpeg", "1.0.0-1", ""), "src");
    assert_eq!(server.put("rocks/lpeg-1.0.0-1.src.rock", &writer, src).await.0, StatusCode::CONFLICT);
    assert_eq!(upload("1.0-2").await.0, StatusCode::CREATED);
}

/// A rock for a published version must hold that version's rockspec, byte
/// for byte, whichever way it is uploaded.
#[tokio::test]
async fn rocks_hold_their_versions_rockspec() {
    let server = start(false).await;
    server.registry("rocks", None).await;
    let writer = server.token(&["read", "write"]).await;
    let spec = rockspec("lpeg", "1.0-1", "");
    let (status, body) =
        server.call("rocks", &writer, "upload", &[("rockspec_file", "lpeg-1.0-1.rockspec", &spec)]).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let id = body["version"]["id"].as_u64().unwrap();
    let other = rockspec("lpeg", "1.0-1", "\"lua >= 5.1\"");
    let (status, body) = server.put("rocks/lpeg-1.0-1.src.rock", &writer, rock("lpeg", "1.0-1", &other, "src")).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert!(body.to_string().contains("different rockspec"), "{body}");
    let bad = rock("lpeg", "1.0-1", &other, "all");
    let method = format!("upload_rock/{id}");
    let (status, body) = server.call("rocks", &writer, &method, &[("rock_file", "lpeg-1.0-1.all.rock", &bad)]).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    let good = rock("lpeg", "1.0-1", &spec, "src");
    assert_eq!(server.put("rocks/lpeg-1.0-1.src.rock", &writer, good).await.0, StatusCode::CREATED);
    let versions = server.api(Method::GET, "/api/v1/orgs/acme/registries/rocks/packages/lpeg/versions", None).await;
    let files = versions[0]["metadata"]["files"].as_object().unwrap();
    assert_eq!(files.keys().collect::<Vec<_>>(), ["rockspec", "src"]);
}

#[tokio::test]
async fn downloads_redirect_with_a_302() {
    let server = start(true).await;
    server.registry("rocks", None).await;
    let writer = server.token(&["read", "write"]).await;
    let spec = rockspec("lpeg", "1.0-1", "");
    server.put("rocks/lpeg-1.0-1.src.rock", &writer, rock("lpeg", "1.0-1", &spec, "src")).await;
    let response = server.get("rocks/lpeg-1.0-1.src.rock", Some(&writer)).await;
    // LuaRocks' own HTTP client follows 301 and 302 only.
    assert_eq!(response.status(), StatusCode::FOUND);
    assert!(response.headers()[header::LOCATION].to_str().unwrap().starts_with("https://bucket.test/blobs/sha256/"));
    assert_eq!(server.get("rocks/lpeg-1.0-1.src.rock", None).await.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(server.get("rocks/manifest", Some(&writer)).await.status(), StatusCode::OK);
}

/// Sends `head` and then a body that never ends: only an answer given before
/// the body is read arrives at all.
async fn endless(request: reqwest::RequestBuilder, head: &'static str) -> StatusCode {
    let body = futures::StreamExt::chain(
        futures::stream::once(async move { Ok::<_, std::io::Error>(Bytes::from(head)) }),
        futures::stream::pending(),
    );
    let response = tokio::time::timeout(Duration::from_secs(10), request.body(reqwest::Body::wrap_stream(body)).send());
    response.await.expect("answered before the body was read").unwrap().status()
}

const ROCK_FIELD: &str =
    "--b\r\nContent-Disposition: form-data; name=\"rock_file\"; filename=\"lpeg-1.0-1.src.rock\"\r\n\r\nPK";

/// Grants are checked before a body is read, and nothing past a field's cap is
/// buffered: a refused request gets 401 or 403 without its body being read,
/// and an oversized field 413.
#[tokio::test]
async fn authorizes_before_reading_bodies() {
    let upstream = Upstream::start().await;
    let server = start(false).await;
    server.registry("rocks", None).await;
    server.registry("lr", Some(&upstream.base)).await;
    let writer = server.token(&["read", "write"]).await;
    let reader = server.token(&["read"]).await;
    let url = |path: &str| format!("{}/luarocks/acme/{path}", server.base);
    let multipart =
        |path: &str| server.http.post(url(path)).header(header::CONTENT_TYPE, "multipart/form-data; boundary=b");

    let put = server.http.put(url("rocks/big-1.0-1.rockspec"));
    assert_eq!(endless(put, "package = ").await, StatusCode::UNAUTHORIZED);
    let put = server.http.put(url("rocks/big-1.0-1.rockspec")).bearer_auth(&reader);
    assert_eq!(endless(put, "package = ").await, StatusCode::FORBIDDEN);
    let put = server.http.put(url("lr/big-1.0-1.src.rock")).bearer_auth(&writer);
    assert_eq!(endless(put, "PK").await, StatusCode::FORBIDDEN, "caches refuse uploads before reading them");
    assert_eq!(endless(multipart("rocks/api/1/cky_nope/upload"), ROCK_FIELD).await, StatusCode::UNAUTHORIZED);
    let path = format!("lr/api/1/{writer}/upload");
    assert_eq!(endless(multipart(&path), ROCK_FIELD).await, StatusCode::FORBIDDEN, "nor through the upload API");

    // Another org's key, even one that may write every registry of its own
    // org, is refused before the body is read or an upload slot taken.
    server.api(Method::POST, "/api/v1/orgs", Some(json!({ "slug": "other" }))).await;
    let grants = json!([{ "registries": "*", "actions": ["read", "write"] }]);
    let foreign = server
        .api(Method::POST, "/api/v1/orgs/other/tokens", Some(json!({ "name": "t", "grants": grants })))
        .await["secret"]
        .as_str()
        .unwrap()
        .to_owned();
    let path = format!("rocks/api/1/{foreign}/upload");
    assert_eq!(endless(multipart(&path), ROCK_FIELD).await, StatusCode::FORBIDDEN);
    let path = format!("rocks/api/1/{foreign}/upload_rock/1");
    assert_eq!(endless(multipart(&path), ROCK_FIELD).await, StatusCode::FORBIDDEN);
    let put = server.http.put(url("rocks/big-1.0-1.rockspec")).bearer_auth(&foreign);
    assert_eq!(endless(put, "package = ").await, StatusCode::FORBIDDEN);
    assert_eq!(server.get("rocks/manifest", Some(&foreign)).await.status(), StatusCode::FORBIDDEN);
    let (status, _) = server.call("rocks", &foreign, "status", &[]).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // One byte over a field's cap is refused.
    let over = |cap: usize| vec![b'x'; cap + 1];
    let (status, _) = server.put("rocks/big-1.0-1.rockspec", &writer, over(1024 * 1024)).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    let rockspec_over = over(1024 * 1024);
    let (status, body) =
        server.call("rocks", &writer, "upload", &[("rockspec_file", "x.rockspec", &rockspec_over)]).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{body}");
    let signature_over = over(64 * 1024);
    let (status, body) = server.call("rocks", &writer, "upload", &[("rockspec_sig", "x.asc", &signature_over)]).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{body}");
    let (status, body) = server.call("rocks", &writer, "upload", &[("other", "x", b"x")]).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let spec = rockspec("lpeg", "1.0-1", "");
    let fields: &[(&str, &str, &[u8])] =
        &[("rockspec_file", "a.rockspec", &spec), ("rockspec_file", "b.rockspec", &spec)];
    assert_eq!(server.call("rocks", &writer, "upload", fields).await.0, StatusCode::BAD_REQUEST);

    // The rock's file name names its package and version: a reader, or a
    // wrong version id, is refused from the field's headers alone.
    let (status, body) = server.call("rocks", &writer, "upload", &[("rockspec_file", "x.rockspec", &spec)]).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let id = body["version"]["id"].as_u64().unwrap();
    let path = format!("rocks/api/1/{reader}/upload_rock/{id}");
    assert_eq!(endless(multipart(&path), ROCK_FIELD).await, StatusCode::FORBIDDEN);
    let path = format!("rocks/api/1/{writer}/upload_rock/{}", id ^ 1);
    assert_eq!(endless(multipart(&path), ROCK_FIELD).await, StatusCode::NOT_FOUND);
}

/// Names from the URL are checked against LuaRocks' grammar before they reach
/// a lookup, a storage key, or an upstream URL; encoded traversal never does.
#[tokio::test]
async fn validates_names_from_urls() {
    let upstream = Upstream::start().await;
    let server = start(false).await;
    server.registry("rocks", None).await;
    server.registry("lr", Some(&upstream.base)).await;
    let writer = server.token(&["read", "write"]).await;
    let bad = [
        "..%2f..%2fx-1.0-1.rockspec",
        "%2e%2e%2fx-1.0-1.rockspec",
        "x%2fy-1.0-1.rockspec",
        "x-1.0-1.%2e%2e%2fsrc.rock",
        "x-1.0-1.src%2f.rock",
        "x%00-1.0-1.rockspec",
        "x-1..0-1.rockspec",
        "x-1.0-1.rockspec%3f",
        "manifest-..%2f5.4",
    ];
    for path in bad {
        for registry in ["rocks", "lr"] {
            let response = server.get(&format!("{registry}/{path}"), Some(&writer)).await;
            assert_eq!(response.status(), StatusCode::NOT_FOUND, "{registry}/{path}");
        }
        let (status, _) = server.put(&format!("rocks/{path}"), &writer, rockspec("x", "1.0-1", "")).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "PUT {path}");
    }
    assert!(
        upstream.hits.lock().unwrap().is_empty(),
        "nothing reached the upstream: {:?}",
        upstream.hits.lock().unwrap()
    );
    let packages = server.api(Method::GET, "/api/v1/orgs/acme/registries/rocks/packages", None).await;
    assert_eq!(packages["packages"], json!([]));

    for query in
        ["package=..%2fx&version=1.0-1", "package=x&version=..%2f1", "package=x%2fy&version=1.0-1", "package=x"]
    {
        let (status, body) = server.call("rocks", &writer, &format!("check_rockspec?{query}"), &[]).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{query}: {body}");
    }
    let (status, body) = server.call("rocks", &writer, "upload_rock/1", &[("rock_file", "..%2fx.rock", b"x")]).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");

    // Org and registry segments that are not slugs are not looked up.
    for path in
        ["/luarocks/ACME/rocks/manifest", "/luarocks/acme/..%2frocks/manifest", "/luarocks/acme/ro%20cks/manifest"]
    {
        let anonymous = server.http.get(format!("{}{path}", server.base)).send().await.unwrap();
        assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED, "{path}");
        let known = server.http.get(format!("{}{path}", server.base)).bearer_auth(&writer).send().await.unwrap();
        assert_eq!(known.status(), StatusCode::NOT_FOUND, "{path}");
    }
}
