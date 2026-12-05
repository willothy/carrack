//! Downloads redirected to presigned URLs, as with CARRACK_STORAGE_REDIRECTS=on,
//! with a test signer: whole OCI blobs, npm tarballs, .crate files, and PyPI files are
//! 307s to the object's URL once authorized; HEAD, ranges, and manifests are
//! served here; a denied request never sees a URL; and a pull-through cache
//! streams a miss and redirects only once the content is cached.
//! scripts/redirect-e2e.sh runs the real clients against MinIO.

use std::{
    collections::HashMap,
    net::SocketAddr,
    process::Stdio,
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{body::Body, extract::Request, response::Response};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use bytes::Bytes;
use carrack_core::{
    Carrack,
    blob::{BlobStore, Bucket, Presigner},
    outbound::Policy,
    service::CarrackConfig,
};
use object_store::{memory::InMemory, path::Path, signer::Signer};
use reqwest::{Client, Method, StatusCode, header, redirect};
use serde_json::{Value, json};
use sha1::Sha1;
use sha2::{Digest as _, Sha256, Sha512};
use url::Url;

/// Signs nothing: the URL names the object and the TTL, which is what the
/// tests check.
#[derive(Debug)]
struct TestSigner;

#[async_trait::async_trait]
impl Signer for TestSigner {
    async fn signed_url(&self, method: Method, path: &Path, expires_in: Duration) -> object_store::Result<Url> {
        Ok(format!("https://bucket.test/{path}?method={method}&expires={}", expires_in.as_secs()).parse().unwrap())
    }
}

fn sha256(data: &[u8]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(data)))
}

/// The presigned URL of a blob, given its algorithm and hex digest.
fn object_url(algorithm: &str, hex: &str) -> String {
    format!("https://bucket.test/blobs/{algorithm}/{}/{hex}?method=GET&expires=300", &hex[..2])
}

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
    let presigner = Presigner { signer: Arc::new(TestSigner), ttl: Duration::from_secs(300), public_base_url: None };
    let blobs = BlobStore::new(Bucket::new(Arc::new(InMemory::new()), "")).with_presigner(presigner);
    let carrack = Carrack::new(meta, blobs, config).await.unwrap();
    let carrack = Arc::new(carrack.with_outbound(Policy::new(vec!["127.0.0.1/32".parse().unwrap()])));
    let admin = carrack_core::auth::generate_token().2;
    carrack.ensure_bootstrap_token(&admin).await.unwrap();
    let app = carrack_server::app(carrack).into_make_service_with_connect_info::<SocketAddr>();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let http = Client::builder().redirect(redirect::Policy::none()).build().unwrap();
    let server = Server { base, admin, http, _meta: guard };
    server.api(Method::POST, "/api/v1/orgs", json!({ "slug": "acme" })).await;
    server
}

impl Server {
    async fn api(&self, method: Method, path: &str, body: Value) -> Value {
        let response =
            self.http.request(method, format!("{}{path}", self.base)).bearer_auth(&self.admin).json(&body).send().await;
        let response = response.unwrap();
        assert!(response.status().is_success(), "{path}: {}", response.status());
        response.json().await.unwrap()
    }

    async fn registry(&self, slug: &str, format: &str, upstream: Option<&str>) {
        let mut body = json!({ "slug": slug, "format": format });
        if let Some(url) = upstream {
            body["upstream"] = json!({ "url": url, "ttl": "1h" });
        }
        self.api(Method::POST, "/api/v1/orgs/acme/registries", body).await;
    }

    async fn token(&self, registries: &str) -> String {
        let grants = json!([{ "registries": registries, "actions": ["read", "write"] }]);
        let body = self.api(Method::POST, "/api/v1/orgs/acme/tokens", json!({ "name": "t", "grants": grants })).await;
        body["secret"].as_str().unwrap().to_owned()
    }

    async fn send(
        &self,
        method: Method,
        path: &str,
        token: Option<&str>,
        headers: &[(&str, &str)],
    ) -> reqwest::Response {
        let mut request = self.http.request(method, format!("{}{path}", self.base));
        if let Some(token) = token {
            request = request.bearer_auth(token);
        }
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        request.send().await.unwrap()
    }

    async fn get(&self, path: &str, token: Option<&str>) -> reqwest::Response {
        self.send(Method::GET, path, token, &[]).await
    }

    async fn push_blob(&self, repo: &str, blob: &[u8]) {
        let start = self.send(Method::POST, &format!("/v2/{repo}/blobs/uploads/"), Some(&self.admin), &[]).await;
        assert_eq!(start.status(), StatusCode::ACCEPTED);
        let location = start.headers()[header::LOCATION].to_str().unwrap().to_owned();
        let put = self
            .http
            .put(format!("{}{location}?digest={}", self.base, sha256(blob)))
            .bearer_auth(&self.admin)
            .body(blob.to_vec())
            .send()
            .await
            .unwrap();
        assert_eq!(put.status(), StatusCode::CREATED);
    }
}

fn location(response: &reqwest::Response) -> Option<&str> {
    response.headers().get(header::LOCATION).map(|v| v.to_str().unwrap())
}

fn cache_status(response: &reqwest::Response) -> Option<&str> {
    response.headers().get("x-carrack-cache").map(|v| v.to_str().unwrap())
}

/// An upstream serving fixed files.
#[derive(Clone, Default)]
struct Upstream {
    base: String,
    files: Arc<Mutex<HashMap<String, Bytes>>>,
}

impl Upstream {
    async fn start() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream = Self { base: format!("http://{}", listener.local_addr().unwrap()), ..Default::default() };
        let files = upstream.files.clone();
        let app = axum::Router::new().fallback(move |request: Request| {
            let file = files.lock().unwrap().get(request.uri().path()).cloned();
            async move {
                match file {
                    Some(body) => Response::builder()
                        .header("content-length", body.len())
                        .header("docker-content-digest", sha256(&body))
                        .body(if request.method() == Method::HEAD { Body::empty() } else { Body::from(body) })
                        .unwrap(),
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
}

#[tokio::test]
async fn oci_blob_gets_redirect() {
    let server = start().await;
    server.registry("c", "oci", None).await;
    server.registry("other", "oci", None).await;
    let layer = b"layer bytes".repeat(100);
    let config = br#"{"architecture":"arm64","os":"linux"}"#;
    server.push_blob("acme/c/app", &layer).await;
    server.push_blob("acme/c/app", config).await;
    let manifest = json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": { "mediaType": "application/vnd.oci.image.config.v1+json", "digest": sha256(config), "size": config.len() },
        "layers": [{ "mediaType": "application/vnd.oci.image.layer.v1.tar", "digest": sha256(&layer), "size": layer.len() }],
    })
    .to_string();
    let put = server
        .http
        .put(format!("{}/v2/acme/c/app/manifests/v1", server.base))
        .bearer_auth(&server.admin)
        .header(header::CONTENT_TYPE, "application/vnd.oci.image.manifest.v1+json")
        .body(manifest.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(put.status(), StatusCode::CREATED);
    let reader = server.token("c").await;
    let digest = sha256(&layer);
    let blob = format!("/v2/acme/c/app/blobs/{digest}");

    let response = server.get(&blob, Some(&reader)).await;
    assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
    assert_eq!(location(&response), Some(object_url("sha256", &digest[7..]).as_str()));
    assert_eq!(response.headers()["docker-content-digest"], digest.as_str());
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");

    let response = server.send(Method::HEAD, &blob, Some(&reader), &[]).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[header::CONTENT_LENGTH], layer.len().to_string().as_str());
    assert_eq!(location(&response), None);

    let response = server.send(Method::GET, &blob, Some(&reader), &[("range", "bytes=0-4")]).await;
    assert_eq!(response.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(response.bytes().await.unwrap(), &layer[..5]);

    for reference in ["v1".to_owned(), sha256(manifest.as_bytes())] {
        let response = server.get(&format!("/v2/acme/c/app/manifests/{reference}"), Some(&reader)).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.text().await.unwrap(), manifest);
    }

    // Denied, anonymous, and unknown requests never see a URL.
    let outsider = server.token("other").await;
    for token in [Some(outsider.as_str()), None] {
        let response = server.get(&blob, token).await;
        assert!(matches!(response.status(), StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN), "{}", response.status());
        assert_eq!(location(&response), None);
        assert!(!response.text().await.unwrap().contains("bucket.test"));
    }
    let response = server.get(&format!("/v2/acme/c/app/blobs/{}", sha256(b"nothing")), Some(&reader)).await;
    assert_eq!((response.status(), location(&response)), (StatusCode::NOT_FOUND, None));
    // A blob stored for another repository is not this one's to hand out.
    let response = server.get(&format!("/v2/acme/c/elsewhere/blobs/{digest}"), Some(&reader)).await;
    assert_eq!((response.status(), location(&response)), (StatusCode::NOT_FOUND, None));
}

fn npm_publish_doc(name: &str, version: &str, tarball: &[u8]) -> Value {
    json!({
        "_id": name,
        "name": name,
        "dist-tags": { "latest": version },
        "versions": { version: {
            "name": name,
            "version": version,
            "dist": {
                "integrity": format!("sha512-{}", B64.encode(Sha512::digest(tarball))),
                "shasum": hex::encode(Sha1::digest(tarball)),
                "tarball": format!("http://wherever/{name}-{version}.tgz"),
            },
        }},
        "_attachments": { format!("{name}-{version}.tgz"): {
            "content_type": "application/octet-stream",
            "data": B64.encode(tarball),
            "length": tarball.len(),
        }},
    })
}

#[tokio::test]
async fn npm_tarballs_redirect() {
    let server = start().await;
    server.registry("js", "npm", None).await;
    server.registry("other", "npm", None).await;
    let tarball = b"a tarball".as_slice();
    let writer = server.token("js").await;
    let publish = server
        .http
        .put(format!("{}/npm/acme/js/left-pad", server.base))
        .bearer_auth(&writer)
        .json(&npm_publish_doc("left-pad", "1.0.0", tarball))
        .send()
        .await
        .unwrap();
    assert_eq!(publish.status(), StatusCode::CREATED);

    let path = "/npm/acme/js/left-pad/-/left-pad-1.0.0.tgz";
    let response = server.get(path, Some(&writer)).await;
    assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
    assert_eq!(location(&response), Some(object_url("sha512", &hex::encode(Sha512::digest(tarball))).as_str()));
    let packument: Value = server.get("/npm/acme/js/left-pad", Some(&writer)).await.json().await.unwrap();
    assert_eq!(packument["versions"]["1.0.0"]["dist"]["tarball"], json!(format!("{}{path}", server.base)));

    let outsider = server.token("other").await;
    for token in [Some(outsider.as_str()), None] {
        let response = server.get(path, token).await;
        assert!(matches!(response.status(), StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN), "{}", response.status());
        assert_eq!(location(&response), None);
    }
    let response = server.get("/npm/acme/js/left-pad/-/left-pad-2.0.0.tgz", Some(&writer)).await;
    assert_eq!((response.status(), location(&response)), (StatusCode::NOT_FOUND, None));
}

fn cargo_publish_body(name: &str, version: &str, file: &[u8]) -> Vec<u8> {
    let metadata = json!({
        "name": name, "vers": version, "deps": [], "features": {}, "authors": [],
        "description": "a crate", "license": "MIT", "links": null
    })
    .to_string();
    let mut body = Vec::new();
    body.extend_from_slice(&(metadata.len() as u32).to_le_bytes());
    body.extend_from_slice(metadata.as_bytes());
    body.extend_from_slice(&(file.len() as u32).to_le_bytes());
    body.extend_from_slice(file);
    body
}

#[tokio::test]
async fn cargo_downloads_redirect() {
    let server = start().await;
    server.registry("crates", "cargo", None).await;
    server.registry("other", "cargo", None).await;
    let file = b"a crate file".as_slice();
    let writer = server.token("crates").await;
    let publish = server
        .http
        .put(format!("{}/cargo/acme/crates/api/v1/crates/new", server.base))
        .header(header::AUTHORIZATION, &writer)
        .body(cargo_publish_body("serde", "1.0.0", file))
        .send()
        .await
        .unwrap();
    assert_eq!(publish.status(), StatusCode::OK);

    let path = "/cargo/acme/crates/api/v1/crates/serde/1.0.0/download";
    let response = server.get(path, Some(&writer)).await;
    assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
    assert_eq!(location(&response), Some(object_url("sha256", &sha256(file)[7..]).as_str()));

    let outsider = server.token("other").await;
    for token in [Some(outsider.as_str()), None] {
        let response = server.get(path, token).await;
        assert!(matches!(response.status(), StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN), "{}", response.status());
        assert_eq!(location(&response), None);
    }
}

#[tokio::test]
async fn go_zips_redirect() {
    let server = start().await;
    server.registry("mods", "go", None).await;
    server.registry("other", "go", None).await;
    let files = [
        ("corp.example/m@v1.0.0/go.mod".to_owned(), b"module corp.example/m\n".to_vec()),
        ("corp.example/m@v1.0.0/m.go".to_owned(), b"package m\n".to_vec()),
    ];
    let zip = carrack_go::zip::write(&files);
    let writer = server.token("mods").await;
    let publish = server
        .http
        .put(format!("{}/go/acme/mods/corp.example/m/@v/v1.0.0.zip", server.base))
        .bearer_auth(&writer)
        .body(zip.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(publish.status(), StatusCode::CREATED);

    let path = "/go/acme/mods/corp.example/m/@v/v1.0.0.zip";
    let response = server.get(path, Some(&writer)).await;
    assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
    assert_eq!(location(&response), Some(object_url("sha256", &sha256(&zip)[7..]).as_str()));
    let go_mod = server.get("/go/acme/mods/corp.example/m/@v/v1.0.0.mod", Some(&writer)).await;
    assert_eq!((go_mod.status(), location(&go_mod)), (StatusCode::OK, None), "go.mod files are served directly");

    let outsider = server.token("other").await;
    for token in [Some(outsider.as_str()), None] {
        let response = server.get(path, token).await;
        assert!(matches!(response.status(), StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN), "{}", response.status());
        assert_eq!(location(&response), None);
    }
}

/// A miss streams through Carrack while the content is verified; once it is
/// cached, the same request redirects.
#[tokio::test]
async fn caches_redirect_only_once_cached() {
    let upstream = Upstream::start().await;
    let server = start().await;
    let token = server.token("*").await;

    server.registry("hub", "oci", Some(&upstream.base)).await;
    let layer = b"an upstream layer".as_slice();
    upstream.put(&format!("/v2/team/app/blobs/{}", sha256(layer)), layer);
    let blob = format!("/v2/acme/hub/team/app/blobs/{}", sha256(layer));
    let response = server.get(&blob, Some(&token)).await;
    assert_eq!((response.status(), cache_status(&response), location(&response)), (StatusCode::OK, Some("miss"), None));
    assert_eq!(response.bytes().await.unwrap(), layer);
    let response = server.get(&blob, Some(&token)).await;
    assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
    assert_eq!(location(&response), Some(object_url("sha256", &sha256(layer)[7..]).as_str()));
    // The blob is stored, but another repository must still confirm the
    // upstream has it before it is linked and handed out.
    let elsewhere = format!("/v2/acme/hub/team/other/blobs/{}", sha256(layer));
    assert_eq!(server.get(&elsewhere, Some(&token)).await.status(), StatusCode::NOT_FOUND);

    server.registry("npmjs", "npm", Some(&upstream.base)).await;
    let tarball = b"an upstream tarball".as_slice();
    upstream.put("/left-pad/-/left-pad-1.0.0.tgz", tarball);
    let packument = json!({
        "name": "left-pad",
        "dist-tags": { "latest": "1.0.0" },
        "versions": { "1.0.0": { "name": "left-pad", "version": "1.0.0", "dist": {
            "tarball": format!("{}/left-pad/-/left-pad-1.0.0.tgz", upstream.base),
            "integrity": format!("sha512-{}", B64.encode(Sha512::digest(tarball))),
        }}},
    });
    upstream.put("/left-pad", packument.to_string());
    let path = "/npm/acme/npmjs/left-pad/-/left-pad-1.0.0.tgz";
    let response = server.get(path, Some(&token)).await;
    assert_eq!((response.status(), cache_status(&response), location(&response)), (StatusCode::OK, Some("miss"), None));
    assert_eq!(response.bytes().await.unwrap(), tarball);
    let response = server.get(path, Some(&token)).await;
    assert_eq!((response.status(), cache_status(&response)), (StatusCode::TEMPORARY_REDIRECT, Some("hit")));
    assert_eq!(location(&response), Some(object_url("sha512", &hex::encode(Sha512::digest(tarball))).as_str()));

    server.registry("crates", "cargo", Some(&upstream.base)).await;
    let file = b"an upstream crate".as_slice();
    upstream.put("/config.json", json!({ "dl": format!("{}/dl", upstream.base) }).to_string());
    let line = json!({ "name": "serde", "vers": "1.0.0", "deps": [], "cksum": &sha256(file)[7..], "features": {} });
    upstream.put("/se/rd/serde", format!("{line}\n"));
    upstream.put("/dl/serde/1.0.0/download", file);
    let path = "/cargo/acme/crates/api/v1/crates/serde/1.0.0/download";
    let response = server.get(path, Some(&token)).await;
    assert_eq!((response.status(), cache_status(&response), location(&response)), (StatusCode::OK, Some("miss"), None));
    assert_eq!(response.bytes().await.unwrap(), file);
    let response = server.get(path, Some(&token)).await;
    assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
    assert_eq!(location(&response), Some(object_url("sha256", &sha256(file)[7..]).as_str()));
}

#[tokio::test]
async fn pypi_downloads_redirect() {
    let server = start().await;
    server.registry("py", "pypi", None).await;
    server.registry("other", "pypi", None).await;
    let file = b"an sdist".as_slice();
    let writer = server.token("py").await;
    let form = reqwest::multipart::Form::new()
        .text("name", "demo")
        .text("version", "1.0")
        .part("content", reqwest::multipart::Part::bytes(file.to_vec()).file_name("demo-1.0.tar.gz"));
    let upload =
        server.http.post(format!("{}/pypi/acme/py/legacy/", server.base)).basic_auth("__token__", Some(&writer));
    assert_eq!(upload.multipart(form).send().await.unwrap().status(), StatusCode::OK);

    let path = "/pypi/acme/py/files/demo/demo-1.0.tar.gz";
    let response = server.get(path, Some(&writer)).await;
    assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
    assert_eq!(location(&response), Some(object_url("sha256", &sha256(file)[7..]).as_str()));
    let page = server.get("/pypi/acme/py/simple/demo/", Some(&writer)).await;
    assert_eq!((page.status(), location(&page)), (StatusCode::OK, None), "index pages are served here");

    let outsider = server.token("other").await;
    for token in [Some(outsider.as_str()), None] {
        let response = server.get(path, token).await;
        assert!(matches!(response.status(), StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN), "{}", response.status());
        assert_eq!(location(&response), None);
    }
}

/// Startup refuses settings it cannot honor.
#[tokio::test]
async fn startup_refuses_what_cannot_redirect() {
    let work = tempfile::tempdir().unwrap();
    let file = format!("file://{}", work.path().join("bucket").display());
    let cases = [
        ("memory://", vec![("CARRACK_STORAGE_REDIRECTS", "on")], "needs a store that presigns URLs"),
        (file.as_str(), vec![("CARRACK_STORAGE_REDIRECTS", "on")], "needs a store that presigns URLs"),
        (
            "memory://",
            vec![("CARRACK_STORAGE_PUBLIC_BASE_URL", "https://cdn.example.com")],
            "CARRACK_STORAGE_PUBLIC_BASE_URL needs CARRACK_STORAGE_REDIRECTS=on",
        ),
        (
            "s3://bucket/carrack",
            vec![("CARRACK_STORAGE_REDIRECTS", "on"), ("CARRACK_STORAGE_REDIRECT_TTL", "8d")],
            "CARRACK_STORAGE_REDIRECT_TTL must be between 1s and 7d",
        ),
        ("memory://", vec![("CARRACK_STORAGE_REDIRECTS", "sometimes")], "invalid value 'sometimes'"),
    ];
    for (storage, env, message) in cases {
        let output = tokio::process::Command::new(env!("CARGO_BIN_EXE_carrack"))
            .env_clear()
            .env("CARRACK_DATA_DIR", work.path().join("data"))
            .env("CARRACK_LISTEN", "127.0.0.1:0")
            .env("CARRACK_STORAGE_URL", storage)
            .envs(env.iter().copied())
            .stdin(Stdio::null())
            .output()
            .await
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{storage} {env:?} started");
        assert!(stderr.contains(message), "{storage} {env:?}: {stderr}");
    }
}
