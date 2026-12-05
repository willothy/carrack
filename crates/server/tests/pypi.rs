//! The PyPI registry over HTTP: the legacy upload API, the simple API in HTML
//! and JSON, METADATA files, yanking and deleting releases, and permissions.
//! scripts/pypi-e2e.sh runs pip, uv, twine, and poetry.

use std::{net::SocketAddr, sync::Arc};

use carrack_core::{
    Carrack,
    blob::{BlobStore, Bucket},
    service::CarrackConfig,
};
use object_store::memory::InMemory;
use reqwest::{
    Client, Method, StatusCode, header,
    multipart::{Form, Part},
};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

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

/// A zip of stored entries, as a wheel builder writes it (CRCs are not checked).
fn zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let (mut out, mut directory) = (Vec::new(), Vec::new());
    for (name, content) in entries {
        let offset = out.len() as u32;
        let sizes = [(content.len() as u32).to_le_bytes(), (content.len() as u32).to_le_bytes()].concat();
        out.extend_from_slice(&[0x50, 0x4b, 3, 4, 20, 0, 0, 0, 0, 0]);
        out.extend_from_slice(&[0; 8]);
        out.extend_from_slice(&sizes);
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&[0, 0]);
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(content);
        directory.extend_from_slice(&[0x50, 0x4b, 1, 2, 20, 0, 20, 0, 0, 0, 0, 0]);
        directory.extend_from_slice(&[0; 8]);
        directory.extend_from_slice(&sizes);
        directory.extend_from_slice(&(name.len() as u16).to_le_bytes());
        directory.extend_from_slice(&[0; 12]);
        directory.extend_from_slice(&offset.to_le_bytes());
        directory.extend_from_slice(name.as_bytes());
    }
    let offset = out.len() as u32;
    out.extend_from_slice(&directory);
    out.extend_from_slice(&[0x50, 0x4b, 5, 6, 0, 0, 0, 0]);
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(directory.len() as u32).to_le_bytes());
    out.extend_from_slice(&offset.to_le_bytes());
    out.extend_from_slice(&[0, 0]);
    out
}

fn metadata(name: &str, version: &str, requires_python: Option<&str>) -> String {
    let mut metadata = format!("Metadata-Version: 2.3\nName: {name}\nVersion: {version}\n");
    if let Some(requires) = requires_python {
        metadata.push_str(&format!("Requires-Python: {requires}\n"));
    }
    metadata.push_str("Provides-Extra: fast\nRequires-Dist: other; extra == \"fast\"\n\nA description.\n");
    metadata
}

fn wheel(name: &str, version: &str, requires_python: Option<&str>) -> (String, Vec<u8>, String) {
    let dist = name.replace(['-', '.'], "_");
    let metadata = metadata(name, version, requires_python);
    let file = zip(&[
        (&format!("{dist}/__init__.py"), b"VERSION = 1\n"),
        (&format!("{dist}-{version}.dist-info/METADATA"), metadata.as_bytes()),
    ]);
    (format!("{dist}-{version}-py3-none-any.whl"), file, metadata)
}

fn sha256(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

impl Server {
    async fn api(&self, method: Method, path: &str, body: Value) -> Value {
        let response =
            self.http.request(method, format!("{}{path}", self.base)).bearer_auth(&self.admin).json(&body).send();
        let response = response.await.unwrap();
        assert!(response.status().is_success(), "{path}: {}", response.status());
        response.json().await.unwrap_or(Value::Null)
    }

    async fn token(&self, actions: Value) -> String {
        let grants = json!([{ "registries": "*", "actions": actions }]);
        let body = self.api(Method::POST, "/api/v1/orgs/acme/tokens", json!({ "name": "t", "grants": grants })).await;
        body["secret"].as_str().unwrap().to_owned()
    }

    fn url(&self, path: &str) -> String {
        format!("{}/pypi/acme/{path}", self.base)
    }

    /// Uploads the way twine does: basic auth as `__token__`, form fields, then the file.
    async fn upload(
        &self,
        registry: &str,
        token: Option<&str>,
        fields: &[(&str, &str)],
        filename: &str,
        file: Vec<u8>,
    ) -> (StatusCode, String) {
        let mut form = Form::new().text(":action", "file_upload").text("protocol_version", "1");
        for (key, value) in fields {
            form = form.text(key.to_string(), value.to_string());
        }
        form = form.part("content", Part::bytes(file).file_name(filename.to_owned()));
        let mut request = self.http.post(self.url(&format!("{registry}/legacy/"))).multipart(form);
        if let Some(token) = token {
            request = request.basic_auth("__token__", Some(token));
        }
        let response = request.send().await.unwrap();
        (response.status(), response.text().await.unwrap())
    }

    async fn get(&self, path: &str, token: Option<&str>, accept: Option<&str>) -> reqwest::Response {
        let mut request = self.http.get(self.url(path));
        if let Some(token) = token {
            request = request.basic_auth("__token__", Some(token));
        }
        if let Some(accept) = accept {
            request = request.header(header::ACCEPT, accept);
        }
        request.send().await.unwrap()
    }

    async fn page(&self, project: &str, token: &str) -> Value {
        let response = self.get(&format!("py/simple/{project}/"), Some(token), Some(JSON)).await;
        assert_eq!(response.status(), StatusCode::OK, "{:?}", response.text().await);
        response.json().await.unwrap()
    }
}

const JSON: &str = "application/vnd.pypi.simple.v1+json";

#[tokio::test]
async fn upload_index_download_yank_delete_and_permissions() {
    let server = start().await;
    server.api(Method::POST, "/api/v1/orgs", json!({ "slug": "acme" })).await;
    for (slug, visibility) in [("py", "private"), ("open", "public")] {
        let body = json!({ "slug": slug, "format": "pypi", "visibility": visibility });
        server.api(Method::POST, "/api/v1/orgs/acme/registries", body).await;
    }
    let writer = server.token(json!(["read", "write"])).await;
    let reader = server.token(json!(["read"])).await;
    let deleter = server.token(json!(["read", "delete"])).await;

    let (filename, file, metadata) = wheel("Demo.Pkg", "1.0.0", Some(">=3.9"));
    let fields =
        [("name", "Demo.Pkg"), ("version", "1.0.0"), ("filetype", "bdist_wheel"), ("requires_python", ">=3.9")];
    let (status, body) = server.upload("py", None, &fields, &filename, file.clone()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    let (status, body) = server.upload("py", Some(&reader), &fields, &filename, file.clone()).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(body.contains("cannot write project demo-pkg"), "{body}");
    let wrong = [("sha256_digest", "00"), ("name", "Demo.Pkg"), ("version", "1.0.0")];
    let (status, body) = server.upload("py", Some(&writer), &wrong, &filename, file.clone()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(body.contains("not the sha256_digest"), "{body}");

    let digest = sha256(&file);
    let with_digest = [fields.as_slice(), &[("sha256_digest", digest.as_str())]].concat();
    let (status, body) = server.upload("py", Some(&writer), &with_digest, &filename, file.clone()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let response = server.http.post(server.url("py/legacy/")).basic_auth("__token__", Some(&writer));
    let form = Form::new().text("name", "Demo.Pkg").text("version", "1.0.0");
    let form = form.part("content", Part::bytes(file.clone()).file_name(filename.clone()));
    let response = response.multipart(form).send().await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(response.text().await.unwrap().contains("File already exists"));

    for (fields, filename, file, why) in [
        (
            vec![("name", "demo-pkg"), ("version", "1.0.1")],
            filename.clone(),
            file.clone(),
            "is not the upload's version",
        ),
        (
            vec![("name", "other"), ("version", "1.0.0")],
            filename.clone(),
            file.clone(),
            "not a distribution of project",
        ),
        (
            vec![("name", "demo-pkg"), ("version", "2.0")],
            "demo_pkg-2.0-py3-none-any.whl".into(),
            b"zip".to_vec(),
            "not a valid wheel",
        ),
        (
            vec![("name", "demo-pkg"), ("version", "2.0")],
            "demo_pkg-2.0-py3-none-any.whl".into(),
            wheel("demo-pkg", "2.1", None).1,
            "has version",
        ),
        (vec![("name", "demo-pkg"), ("version", "2.0")], "demo_pkg-2.0.egg".into(), b"x".to_vec(), "upload a wheel"),
        (
            vec![("name", "demo-pkg"), ("version", "2.0"), ("filetype", "sdist")],
            "demo_pkg-2.0-py3-none-any.whl".into(),
            b"x".to_vec(),
            "is a bdist_wheel, not a sdist",
        ),
        (vec![("version", "2.0")], "demo_pkg-2.0.tar.gz".into(), b"x".to_vec(), "has no name field"),
        (
            vec![("name", "demo-pkg"), ("version", "two")],
            "demo_pkg-2.0.tar.gz".into(),
            b"x".to_vec(),
            "invalid version",
        ),
    ] {
        let (status, body) = server.upload("py", Some(&writer), &fields, &filename, file).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{why}: {body}");
        assert!(body.contains(why), "{why}: {body}");
    }

    let sdist = b"not really a tarball".to_vec();
    let fields = [("name", "demo_pkg"), ("version", "1.0"), ("filetype", "sdist"), ("summary", "A demo")];
    let (status, body) = server.upload("py", Some(&writer), &fields, "demo_pkg-1.0.tar.gz", sdist.clone()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (wheel2, file2, _) = wheel("demo-pkg", "2.0", Some(">=3.99"));
    let (status, _) =
        server.upload("py", Some(&writer), &[("name", "demo-pkg"), ("version", "2.0")], &wheel2, file2).await;
    assert_eq!(status, StatusCode::OK);

    let page = server.page("demo-pkg", &reader).await;
    let base = server.url("py/files/demo-pkg");
    assert_eq!(page["meta"], json!({ "api-version": "1.1" }));
    assert_eq!(page["name"], "demo-pkg");
    assert_eq!(page["versions"], json!(["1.0.0", "2.0"]));
    let first = &page["files"][0];
    assert_eq!(first["filename"], filename);
    assert_eq!(first["url"], format!("{base}/{filename}"));
    assert_eq!(first["hashes"], json!({ "sha256": digest }));
    assert_eq!(first["requires-python"], ">=3.9");
    assert_eq!(first["core-metadata"], json!({ "sha256": sha256(metadata.as_bytes()) }));
    assert_eq!(first["dist-info-metadata"], first["core-metadata"]);
    assert_eq!((&first["yanked"], &first["size"]), (&json!(false), &json!(file.len())));
    assert!(first["upload-time"].as_str().unwrap().ends_with('Z'));
    assert_eq!(page["files"][1]["core-metadata"], json!(false), "sdists have no METADATA file");
    assert_eq!(page["files"][1]["filename"], "demo_pkg-1.0.tar.gz");

    let html = server.get("py/simple/demo-pkg/", Some(&reader), None).await;
    assert_eq!(html.headers()[header::CONTENT_TYPE], "text/html; charset=utf-8");
    assert_eq!(html.headers()[header::VARY], "Accept");
    let html = html.text().await.unwrap();
    assert!(html.contains(&format!(
        "<a href=\"{base}/{filename}#sha256={digest}\" data-requires-python=\"&gt;=3.9\" data-dist-info-metadata=\"sha256={m}\" \
         data-core-metadata=\"sha256={m}\">{filename}</a>",
        m = sha256(metadata.as_bytes())
    )), "{html}");
    let pip = "application/vnd.pypi.simple.v1+json, application/vnd.pypi.simple.v1+html; q=0.1, text/html; q=0.01";
    let negotiated = server.get("py/simple/demo-pkg/", Some(&reader), Some(pip)).await;
    assert_eq!(negotiated.headers()[header::CONTENT_TYPE], JSON);
    let query =
        server.get("py/simple/demo-pkg/?format=application/vnd.pypi.simple.v1%2Bjson", Some(&reader), None).await;
    assert_eq!(query.headers()[header::CONTENT_TYPE], JSON);
    let refused = server.get("py/simple/demo-pkg/", Some(&reader), Some("application/json")).await;
    assert_eq!(refused.status(), StatusCode::NOT_ACCEPTABLE);

    let redirect = Client::builder().redirect(reqwest::redirect::Policy::none()).build().unwrap();
    for (from, to) in [
        ("py/simple/Demo_Pkg/", "py/simple/demo-pkg/"),
        ("py/simple/demo.pkg", "py/simple/demo-pkg/"),
        ("py/simple", "py/simple/"),
    ] {
        let response = redirect.get(server.url(from)).basic_auth("__token__", Some(&reader)).send().await.unwrap();
        assert_eq!(response.status(), StatusCode::PERMANENT_REDIRECT, "{from}");
        assert_eq!(response.headers()[header::LOCATION], server.url(to), "{from}");
    }

    let index: Value = server.get("py/simple/", Some(&reader), Some(JSON)).await.json().await.unwrap();
    assert_eq!(index["projects"], json!([{ "name": "demo-pkg" }]));
    let anonymous = server.get("py/simple/demo-pkg/", None, None).await;
    assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(anonymous.headers()[header::WWW_AUTHENTICATE], "Basic realm=\"Carrack\"");
    let bearer = server.http.get(server.url("py/simple/demo-pkg/")).bearer_auth(&reader).send().await.unwrap();
    assert_eq!(bearer.status(), StatusCode::OK, "bearer tokens work too");
    assert_eq!(server.get("py/simple/nothing/", Some(&reader), None).await.status(), StatusCode::NOT_FOUND);

    let download = server.get(&format!("py/files/demo-pkg/{filename}"), Some(&reader), None).await;
    assert_eq!(download.status(), StatusCode::OK);
    assert_eq!(download.bytes().await.unwrap(), file);
    let served = server.get(&format!("py/files/demo-pkg/{filename}.metadata"), Some(&reader), None).await;
    assert_eq!(served.text().await.unwrap(), metadata);
    let missing = server.get("py/files/demo-pkg/demo_pkg-1.0.tar.gz.metadata", Some(&reader), None).await;
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        server.get(&format!("py/files/demo-pkg/{filename}"), None, None).await.status(),
        StatusCode::UNAUTHORIZED
    );

    let yank = server.http.post(server.url("py/projects/demo-pkg/1.0/yank")).basic_auth("__token__", Some(&reader));
    assert_eq!(yank.send().await.unwrap().status(), StatusCode::FORBIDDEN);
    let yank = server.http.post(server.url("py/projects/Demo.Pkg/1.0/yank")).basic_auth("__token__", Some(&writer));
    let yanked: Value = yank.body(r#"{"reason": "broken"}"#).send().await.unwrap().json().await.unwrap();
    assert_eq!(yanked["files"], json!([filename, "demo_pkg-1.0.tar.gz"]), "1.0 and 1.0.0 are one release");
    let page = server.page("demo-pkg", &reader).await;
    assert_eq!(page["files"][0]["yanked"], "broken");
    assert_eq!(page["files"][2]["yanked"], false);
    let html = server.get("py/simple/demo-pkg/", Some(&reader), None).await.text().await.unwrap();
    assert!(html.contains(r#"data-yanked="broken">demo_pkg-1.0.tar.gz</a>"#), "{html}");
    let still = server.get(&format!("py/files/demo-pkg/{filename}"), Some(&reader), None).await;
    assert_eq!(still.status(), StatusCode::OK, "yanked files stay downloadable");
    let unyank =
        server.http.post(server.url("py/projects/demo-pkg/1.0.0/unyank")).basic_auth("__token__", Some(&writer));
    assert_eq!(unyank.send().await.unwrap().status(), StatusCode::OK);
    assert_eq!(server.page("demo-pkg", &reader).await["files"][0]["yanked"], false);

    let delete = server.http.delete(server.url("py/projects/demo-pkg/1.0")).basic_auth("__token__", Some(&writer));
    assert_eq!(delete.send().await.unwrap().status(), StatusCode::FORBIDDEN);
    let delete = server.http.delete(server.url("py/projects/demo-pkg/1.0")).basic_auth("__token__", Some(&deleter));
    let deleted: Value = delete.send().await.unwrap().json().await.unwrap();
    assert_eq!(deleted["deleted"].as_array().unwrap().len(), 2);
    let page = server.page("demo-pkg", &reader).await;
    assert_eq!(page["versions"], json!(["2.0"]));
    let gone = server.get(&format!("py/files/demo-pkg/{filename}"), Some(&reader), None).await;
    assert_eq!(gone.status(), StatusCode::NOT_FOUND);
    let fields = [("name", "demo-pkg"), ("version", "1.0")];
    let (status, body) = server.upload("py", Some(&writer), &fields, "demo_pkg-1.0.tar.gz", sdist).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body.contains("has already been used"), "{body}");
    let (_, rebuilt, _) = wheel("demo-pkg", "1.0", None);
    let build = "demo_pkg-1.0-1-py3-none-any.whl";
    let (status, body) = server.upload("py", Some(&writer), &fields, build, rebuilt).await;
    assert_eq!(status, StatusCode::OK, "another filename of a deleted release is fine: {body}");

    // The management API lists each file as a version and sizes it with its METADATA.
    let versions =
        server.api(Method::GET, "/api/v1/orgs/acme/registries/py/packages/demo-pkg/versions", Value::Null).await;
    let wheel2_size = versions.as_array().unwrap().iter().find(|v| v["version"] == wheel2.as_str()).unwrap();
    assert!(wheel2_size["total_size"].as_i64().unwrap() > wheel2_size["size"].as_i64().unwrap());
    assert_eq!(wheel2_size["metadata"]["requires_python"], ">=3.99");

    let audit = server.api(Method::GET, "/api/v1/orgs/acme/audit?limit=100", Value::Null).await;
    let actions: Vec<&str> = audit.as_array().unwrap().iter().map(|e| e["action"].as_str().unwrap()).collect();
    for action in ["version.publish", "version.yank", "version.unyank", "version.delete"] {
        assert!(actions.contains(&action), "{action} in {actions:?}");
    }

    // Public registries serve reads anonymously but take uploads only with a token.
    let (name, file, _) = wheel("open-pkg", "0.1", None);
    let (status, _) =
        server.upload("open", None, &[("name", "open-pkg"), ("version", "0.1")], &name, file.clone()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) =
        server.upload("open", Some(&writer), &[("name", "open-pkg"), ("version", "0.1")], &name, file).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(server.get("open/simple/open-pkg/", None, None).await.status(), StatusCode::OK);
}

#[tokio::test]
async fn package_grants_and_other_formats() {
    let server = start().await;
    server.api(Method::POST, "/api/v1/orgs", json!({ "slug": "acme" })).await;
    server.api(Method::POST, "/api/v1/orgs/acme/registries", json!({ "slug": "py", "format": "pypi" })).await;
    server.api(Method::POST, "/api/v1/orgs/acme/registries", json!({ "slug": "js", "format": "npm" })).await;
    let grants = json!([{ "registries": "py", "packages": "team-*", "actions": ["read", "write"] }]);
    let body = server.api(Method::POST, "/api/v1/orgs/acme/tokens", json!({ "name": "team", "grants": grants })).await;
    let team = body["secret"].as_str().unwrap().to_owned();

    let (name, file, _) = wheel("Team_App", "1.0", None);
    let (status, body) =
        server.upload("py", Some(&team), &[("name", "Team_App"), ("version", "1.0")], &name, file).await;
    assert_eq!(status, StatusCode::OK, "grants match the normalized name: {body}");
    let (name, file, _) = wheel("other", "1.0", None);
    let (status, _) = server.upload("py", Some(&team), &[("name", "other"), ("version", "1.0")], &name, file).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let index: Value = server.get("py/simple/", Some(&team), Some(JSON)).await.json().await.unwrap();
    assert_eq!(index["projects"], json!([{ "name": "team-app" }]));
    let npm = server.get("js/simple/", Some(&server.admin), None).await;
    assert_eq!(npm.status(), StatusCode::NOT_FOUND, "npm registries are not PyPI registries");
}

/// Later files of a release name its first file as their subject, so
/// `keep_latest` counts releases and deletes a release whole.
#[tokio::test]
async fn retention_keeps_and_deletes_whole_releases() {
    let server = start().await;
    server.api(Method::POST, "/api/v1/orgs", json!({ "slug": "acme" })).await;
    server.api(Method::POST, "/api/v1/orgs/acme/registries", json!({ "slug": "py", "format": "pypi" })).await;
    let writer = server.token(json!(["read", "write"])).await;
    for version in ["1.0", "2.0"] {
        let fields = [("name", "demo"), ("version", version)];
        let sdist = format!("demo-{version}.tar.gz");
        let (status, _) = server.upload("py", Some(&writer), &fields, &sdist, version.as_bytes().to_vec()).await;
        assert_eq!(status, StatusCode::OK);
        let (wheel, file, _) = wheel("demo", version, None);
        let (status, _) = server.upload("py", Some(&writer), &fields, &wheel, file).await;
        assert_eq!(status, StatusCode::OK);
    }
    let policy = json!({ "keep_latest": 1 });
    server.api(Method::PUT, "/api/v1/orgs/acme/registries/py/retention", policy).await;
    let report = server.api(Method::POST, "/api/v1/orgs/acme/registries/py/retention/run", Value::Null).await;
    assert_eq!(report["run"]["stats"]["versions_deleted"], 2, "{report}");
    let page = server.page("demo", &writer).await;
    let files: Vec<&str> = page["files"].as_array().unwrap().iter().map(|f| f["filename"].as_str().unwrap()).collect();
    assert_eq!(files, ["demo-2.0.tar.gz", "demo-2.0-py3-none-any.whl"]);
    let (status, body) = server
        .upload("py", Some(&writer), &[("name", "demo"), ("version", "1.0")], "demo-1.0.tar.gz", b"1.0".to_vec())
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "retention leaves tombstones: {body}");
}

/// The upload form is bounded and checked as it arrives: anonymous callers
/// are refused before it is read, the grant as soon as the name arrives,
/// and the fields besides the file are capped in number and total size.
#[tokio::test]
async fn uploads_are_bounded_and_checked_early() {
    let server = start().await;
    server.api(Method::POST, "/api/v1/orgs", json!({ "slug": "acme" })).await;
    server.api(Method::POST, "/api/v1/orgs/acme/registries", json!({ "slug": "py", "format": "pypi" })).await;
    let writer = server.token(json!(["read", "write"])).await;
    let reader = server.token(json!(["read"])).await;
    let post = |token: Option<&str>, form: Form| {
        let request = server.http.post(server.url("py/legacy/")).multipart(form);
        let request = match token {
            Some(token) => request.basic_auth("__token__", Some(token)),
            None => request,
        };
        async move {
            let response = request.send().await.unwrap();
            (response.status(), response.text().await.unwrap())
        }
    };
    let big = "x".repeat(900 << 10);

    let (status, _) = post(None, Form::new().text("name", "demo").text("description", big.clone())).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let form = Form::new().text("name", "demo").text("description", "y".repeat(3 << 20));
    let (status, body) = post(Some(&reader), form).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "the grant is checked before the next field is read: {body}");

    let mut many = Form::new().text("name", "demo");
    for i in 0..256 {
        many = many.text("classifiers", format!("Topic :: {i}"));
    }
    let (status, body) = post(Some(&writer), many).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body.contains("at most 256 form fields"), "{body}");
    let heavy = Form::new().text("name", "demo").text("a", big.clone()).text("b", big.clone()).text("c", big);
    let (status, body) = post(Some(&writer), heavy).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body.contains("2 MiB in all"), "{body}");

    // sha256_digest is checked wherever it is in the form.
    let (name, file, _) = wheel("demo", "1.0", None);
    let late = Form::new()
        .text("name", "demo")
        .text("version", "1.0")
        .part("content", Part::bytes(file.clone()).file_name(name.clone()))
        .text("sha256_digest", "0".repeat(64));
    let (status, body) = post(Some(&writer), late).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body.contains("not the sha256_digest"), "{body}");
    assert_eq!(server.get("py/simple/demo/", Some(&writer), None).await.status(), StatusCode::NOT_FOUND);
    let digest = sha256(&file);
    let late = Form::new()
        .text("name", "demo")
        .text("version", "1.0")
        .part("content", Part::bytes(file).file_name(name))
        .text("sha256_digest", digest);
    assert_eq!(post(Some(&writer), late).await.0, StatusCode::OK);

    // New sdists need PEP 625 names.
    for filename in ["Demo-1.0.0.tar.gz", "demo-1.0.0.zip", "demo-01.0.0.tar.gz"] {
        let (status, body) = server
            .upload("py", Some(&writer), &[("name", "Demo"), ("version", "1.0.0")], filename, b"x".to_vec())
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{filename}: {body}");
        assert!(body.contains("demo-1.0.0.tar.gz (PEP 625"), "{filename}: {body}");
    }
    let (status, body) = server
        .upload("py", Some(&writer), &[("name", "Demo"), ("version", "1.0.0")], "demo-1.0.0.tar.gz", b"x".to_vec())
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // Names in paths are only project names.
    for path in ["py/simple/%252e%252e%2F/", "py/files/%252e%252e%2F/x.whl", "py/simple/..%2F..%2Fapi/"] {
        assert_eq!(server.get(path, Some(&writer), None).await.status(), StatusCode::NOT_FOUND, "{path}");
    }
    let yank = server.http.post(server.url("py/projects/demo/1.0/yank")).basic_auth("__token__", Some(&writer));
    let long = json!({ "reason": "r".repeat(1001) }).to_string();
    assert_eq!(yank.body(long).send().await.unwrap().status(), StatusCode::BAD_REQUEST);
}
