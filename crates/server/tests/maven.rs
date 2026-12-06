//! The Maven repository over HTTP: deploys file by file, generated metadata
//! and checksums, snapshots, immutability, tombstones, listings, and
//! permissions. scripts/maven-e2e.sh runs mvn, Gradle, and coursier.

use std::{net::SocketAddr, sync::Arc};

use carrack_core::{
    Carrack,
    blob::{BlobStore, Bucket},
    service::CarrackConfig,
};
use object_store::memory::InMemory;
use reqwest::{Client, Method, StatusCode, header};
use serde_json::{Value, json};
use sha1::Sha1;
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
    let server = Server { base, admin, http: Client::new(), _meta: guard };
    server.api(Method::POST, "/api/v1/orgs", json!({ "slug": "acme" })).await;
    server.api(Method::POST, "/api/v1/orgs/acme/registries", json!({ "slug": "jvm", "format": "maven" })).await;
    server
}

const LIB: &str = "/maven/acme/jvm/com/acme/lib";

fn sha1(data: &[u8]) -> String {
    hex::encode(Sha1::digest(data))
}

impl Server {
    async fn api(&self, method: Method, path: &str, body: Value) -> Value {
        let mut request = self.http.request(method, format!("{}{path}", self.base)).bearer_auth(&self.admin);
        if !body.is_null() {
            request = request.json(&body);
        }
        let response = request.send().await.unwrap();
        assert!(response.status().is_success(), "{path}: {}", response.status());
        response.json().await.unwrap_or(Value::Null)
    }

    async fn token(&self, actions: Value) -> String {
        let grants = json!([{ "registries": "*", "actions": actions }]);
        let body = self.api(Method::POST, "/api/v1/orgs/acme/tokens", json!({ "name": "t", "grants": grants })).await;
        body["secret"].as_str().unwrap().to_owned()
    }

    /// A request with the token as Maven sends it: Basic auth's password.
    async fn send(&self, method: Method, path: &str, token: Option<&str>, body: &[u8]) -> (StatusCode, String) {
        let mut request = self.http.request(method, format!("{}{path}", self.base)).body(body.to_vec());
        if let Some(token) = token {
            request = request.basic_auth("deployer", Some(token));
        }
        let response = request.send().await.unwrap();
        (response.status(), response.text().await.unwrap())
    }

    async fn put(&self, path: &str, token: &str, body: &[u8]) -> StatusCode {
        self.send(Method::PUT, path, Some(token), body).await.0
    }

    async fn get(&self, path: &str, token: &str) -> (StatusCode, String) {
        self.send(Method::GET, path, Some(token), b"").await
    }

    /// Sends a request with `path` exactly as written (HTTP clients resolve
    /// `%2e%2e` and `..` before sending) and returns the status.
    async fn raw(&self, method: &str, path: &str, token: &str) -> u16 {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut stream = tokio::net::TcpStream::connect(self.base.trim_start_matches("http://")).await.unwrap();
        let auth = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, format!("ci:{token}"));
        let request = format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Basic {auth}\r\nContent-Length: 1\r\nConnection: close\r\n\r\nx"
        );
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).await.unwrap();
        response.split_whitespace().nth(1).unwrap().parse().unwrap()
    }

    /// Deploys a file and its SHA-1 the way mvn does.
    async fn deploy(&self, path: &str, token: &str, body: &[u8]) {
        assert_eq!(self.put(path, token, body).await, StatusCode::CREATED, "{path}");
        assert_eq!(self.put(&format!("{path}.sha1"), token, sha1(body).as_bytes()).await, StatusCode::CREATED);
    }
}

#[tokio::test]
async fn deploy_resolve_and_permissions() {
    let server = start().await;
    let writer = server.token(json!(["read", "write"])).await;
    let reader = server.token(json!(["read"])).await;
    let (jar, pom) = (b"jar bytes".as_slice(), b"<project/>".as_slice());

    let (status, _) = server.send(Method::GET, &format!("{LIB}/maven-metadata.xml"), None, b"").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let anonymous = server.http.get(format!("{}{LIB}/maven-metadata.xml", server.base)).send().await.unwrap();
    assert_eq!(anonymous.headers()[header::WWW_AUTHENTICATE], "Basic realm=\"Carrack\"", "Maven answers the challenge");
    let unknown = server.http.get(format!("{}/maven/acme/nope/x/y/z/f.jar", server.base)).send().await.unwrap();
    assert_eq!(unknown.status(), StatusCode::UNAUTHORIZED, "anonymous probes cannot tell which registries exist");
    assert_eq!(server.put(&format!("{LIB}/1.0/lib-1.0.jar"), &reader, jar).await, StatusCode::FORBIDDEN);
    let (status, _) = server.send(Method::PUT, &format!("{LIB}/1.0/lib-1.0.jar"), None, jar).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    server.deploy(&format!("{LIB}/1.0/lib-1.0.jar"), &writer, jar).await;
    server.deploy(&format!("{LIB}/1.0/lib-1.0.pom"), &writer, pom).await;
    server.deploy(&format!("{LIB}/1.0/lib-1.0-sources.jar"), &writer, b"sources").await;
    server.deploy(&format!("{LIB}/1.0/lib-1.0.jar.asc"), &writer, b"-----BEGIN PGP SIGNATURE-----").await;
    // The client's own metadata is accepted and ignored.
    assert_eq!(server.put(&format!("{LIB}/maven-metadata.xml"), &writer, b"<metadata/>").await, StatusCode::CREATED);
    assert_eq!(server.put(&format!("{LIB}/maven-metadata.xml.md5"), &writer, b"abc").await, StatusCode::CREATED);
    server.deploy(&format!("{LIB}/1.10/lib-1.10.pom"), &writer, pom).await;
    server.deploy(&format!("{LIB}/1.9/lib-1.9.pom"), &writer, pom).await;

    let (status, body) = server.get(&format!("{LIB}/1.0/lib-1.0.jar"), &reader).await;
    assert_eq!((status, body.as_bytes()), (StatusCode::OK, jar));
    for (checksum, value) in [("sha1", sha1(jar)), ("sha256", hex::encode(Sha256::digest(jar))), ("md5", "".into())] {
        let (status, body) = server.get(&format!("{LIB}/1.0/lib-1.0.jar.{checksum}"), &reader).await;
        assert_eq!(status, StatusCode::OK);
        assert!(value.is_empty() || body == value, "{checksum}: {body}");
    }
    let (_, metadata) = server.get(&format!("{LIB}/maven-metadata.xml"), &reader).await;
    assert!(
        metadata.contains("<groupId>com.acme</groupId>") && metadata.contains("<release>1.10</release>"),
        "{metadata}"
    );
    assert!(metadata.contains("<version>1.0</version>\n      <version>1.9</version>\n      <version>1.10</version>"));
    let (_, checksum) = server.get(&format!("{LIB}/maven-metadata.xml.sha1"), &reader).await;
    assert_eq!(checksum, sha1(metadata.as_bytes()), "metadata checksums match the generated document");

    // Releases are immutable; the same bytes again are fine.
    assert_eq!(server.put(&format!("{LIB}/1.0/lib-1.0.jar"), &writer, b"other").await, StatusCode::CONFLICT);
    assert_eq!(server.put(&format!("{LIB}/1.0/lib-1.0.jar"), &writer, jar).await, StatusCode::OK);
    // Checksums that do not match, in a file or a header, are refused; a
    // checksum file that disagrees with its deploy's file removes the file.
    assert_eq!(
        server.put(&format!("{LIB}/1.0/lib-1.0.pom.sha1"), &writer, sha1(b"x").as_bytes()).await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(server.get(&format!("{LIB}/1.0/lib-1.0.pom"), &reader).await.0, StatusCode::NOT_FOUND);
    let mismatch = server
        .http
        .put(format!("{}{LIB}/1.0/lib-1.0-javadoc.jar", server.base))
        .basic_auth("u", Some(&writer))
        .header("x-checksum-sha1", sha1(b"something else"))
        .body("javadoc")
        .send()
        .await
        .unwrap();
    assert_eq!(mismatch.status(), StatusCode::BAD_REQUEST);
    assert_eq!(server.get(&format!("{LIB}/1.0/lib-1.0-javadoc.jar"), &reader).await.0, StatusCode::NOT_FOUND);
    assert_eq!(server.put(&format!("{LIB}/1.0/other-1.0.jar"), &writer, jar).await, StatusCode::BAD_REQUEST);

    // The version lists its files, and its size counts each once.
    let version = server
        .api(Method::GET, "/api/v1/orgs/acme/registries/jvm/packages/com.acme:lib/versions/1.0", Value::Null)
        .await;
    let files = version["metadata"]["files"].as_object().unwrap();
    assert_eq!(files.keys().collect::<Vec<_>>(), ["lib-1.0-sources.jar", "lib-1.0.jar", "lib-1.0.jar.asc"]);
    assert_eq!(files["lib-1.0.jar"]["sha1"], sha1(jar));
    let total = jar.len() + "sources".len() + "-----BEGIN PGP SIGNATURE-----".len();
    assert_eq!(version["total_size"], json!(total), "{version}");

    // A deleted release cannot be deployed again.
    server
        .api(Method::DELETE, "/api/v1/orgs/acme/registries/jvm/packages/com.acme:lib/versions/1.9", Value::Null)
        .await;
    assert_eq!(server.get(&format!("{LIB}/1.9/lib-1.9.pom"), &reader).await.0, StatusCode::NOT_FOUND);
    let (status, message) = server.send(Method::PUT, &format!("{LIB}/1.9/lib-1.9.pom"), Some(&writer), pom).await;
    assert_eq!(status, StatusCode::CONFLICT, "{message}");
    assert!(message.contains("was deleted"), "{message}");
    let (_, metadata) = server.get(&format!("{LIB}/maven-metadata.xml"), &reader).await;
    assert!(!metadata.contains("<version>1.9</version>"), "{metadata}");

    // Listings.
    let (_, root) = server.get("/maven/acme/jvm/", &reader).await;
    assert!(root.contains("href=\"com/\""), "{root}");
    let (_, group) = server.get("/maven/acme/jvm/com/acme/", &reader).await;
    assert!(group.contains("href=\"lib/\""), "{group}");
    let (_, artifact) = server.get(&format!("{LIB}/"), &reader).await;
    assert!(artifact.contains("href=\"1.10/\"") && artifact.contains("maven-metadata.xml.sha1"), "{artifact}");
    let (_, files) = server.get(&format!("{LIB}/1.0/"), &reader).await;
    assert!(files.contains("href=\"lib-1.0.jar.asc.sha512\""), "{files}");
    assert_eq!(server.get("/maven/acme/jvm/org/", &reader).await.0, StatusCode::NOT_FOUND);

    // Search finds Maven packages by any part of their coordinates.
    let found = server.api(Method::GET, "/api/v1/orgs/acme/packages?q=acme:li", Value::Null).await;
    assert_eq!(found["packages"][0]["name"], "com.acme:lib", "{found}");
}

#[tokio::test]
async fn files_download_as_bytes_never_as_pages() {
    let server = start().await;
    let writer = server.token(json!(["read", "write"])).await;
    let pom = b"<project><script>alert(document.domain)</script></project>";
    server.deploy(&format!("{LIB}/1.0/lib-1.0.pom"), &writer, pom).await;
    let get = |path: String| server.http.get(format!("{}{path}", server.base)).basic_auth("ci", Some(&writer)).send();
    let file = get(format!("{LIB}/1.0/lib-1.0.pom")).await.unwrap();
    let headers = file.headers();
    assert_eq!(headers[header::CONTENT_TYPE], "application/octet-stream");
    assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    assert_eq!(headers[header::CONTENT_SECURITY_POLICY], "sandbox");
    assert_eq!(headers[header::CONTENT_DISPOSITION], "attachment");
    // Documents Carrack generates are not downloads, but are never sniffed either.
    for path in [format!("{LIB}/maven-metadata.xml"), format!("{LIB}/1.0/lib-1.0.pom.sha1"), format!("{LIB}/")] {
        let document = get(path.clone()).await.unwrap();
        assert_eq!(document.headers()[header::X_CONTENT_TYPE_OPTIONS], "nosniff", "{path}");
        assert!(document.headers().get(header::CONTENT_DISPOSITION).is_none(), "{path}");
    }
    // The management API's JSON is left alone.
    let api =
        server.http.get(format!("{}/api/v1/orgs/acme", server.base)).bearer_auth(&server.admin).send().await.unwrap();
    assert!(api.headers().get(header::CONTENT_SECURITY_POLICY).is_none());
}

#[tokio::test]
async fn published_releases_only_gain_classifiers_and_signatures() {
    let server = start().await;
    let first = server.token(json!(["read", "write"])).await;
    let second = server.token(json!(["read", "write"])).await;
    server.deploy(&format!("{LIB}/1.0/lib-1.0.jar"), &first, b"jar").await;
    // The deploy that published the release sends its POM and module after the jar.
    server.deploy(&format!("{LIB}/1.0/lib-1.0.pom"), &first, b"<project/>").await;
    server.deploy(&format!("{LIB}/1.0/lib-1.0.module"), &first, b"{}").await;
    // Anyone else, later, adds only classifier artifacts and signatures.
    for path in ["lib-1.0.war", "lib-1.0.zip"] {
        let (status, message) = server.send(Method::PUT, &format!("{LIB}/1.0/{path}"), Some(&second), b"x").await;
        assert_eq!(status, StatusCode::CONFLICT, "{path}: {message}");
        assert!(message.contains("classifier artifacts"), "{message}");
    }
    server.deploy(&format!("{LIB}/1.0/lib-1.0-javadoc.jar"), &second, b"javadoc").await;
    server.deploy(&format!("{LIB}/1.0/lib-1.0.jar.asc"), &second, b"signature").await;
    server.deploy(&format!("{LIB}/1.0/lib-1.0.pom.asc"), &second, b"signature").await;
    // Snapshots take anything.
    server.deploy(&format!("{LIB}/2.0-SNAPSHOT/lib-2.0-SNAPSHOT.jar"), &first, b"jar").await;
    server.deploy(&format!("{LIB}/2.0-SNAPSHOT/lib-2.0-SNAPSHOT.pom"), &second, b"<project/>").await;
}

#[tokio::test]
async fn a_disagreeing_checksum_removes_the_file_it_followed() {
    let server = start().await;
    let writer = server.token(json!(["read", "write"])).await;
    let other = server.token(json!(["read", "write"])).await;
    let jar = format!("{LIB}/1.0/lib-1.0.jar");
    assert_eq!(server.put(&jar, &writer, b"what was built").await, StatusCode::CREATED);
    let (status, message) =
        server.send(Method::PUT, &format!("{jar}.sha1"), Some(&writer), sha1(b"what was meant").as_bytes()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(message.contains("was removed"), "{message}");
    assert_eq!(server.get(&jar, &writer).await.0, StatusCode::NOT_FOUND);
    assert_eq!(
        server.get(&format!("{LIB}/maven-metadata.xml"), &writer).await.0,
        StatusCode::NOT_FOUND,
        "nothing to offer"
    );
    // The deploy is retried with the right bytes.
    server.deploy(&jar, &writer, b"what was meant").await;
    // Another token's wrong checksum leaves the file alone.
    let (status, message) = server.send(Method::PUT, &format!("{jar}.sha1"), Some(&other), sha1(b"x").as_bytes()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(message.contains("stays"), "{message}");
    assert_eq!(server.get(&jar, &writer).await.1, "what was meant");
    let events = server.api(Method::GET, "/api/v1/orgs/acme/audit?action=file.delete", Value::Null).await;
    assert_eq!(events.as_array().map(Vec::len), Some(1), "{events}");
}

#[tokio::test]
async fn coordinates_differing_only_in_case_are_refused() {
    let server = start().await;
    let writer = server.token(json!(["read", "write"])).await;
    server.deploy(&format!("{LIB}/1.0/lib-1.0.jar"), &writer, b"jar").await;
    let (status, message) =
        server.send(Method::PUT, "/maven/acme/jvm/com/Acme/Lib/1.0/Lib-1.0.jar", Some(&writer), b"jar").await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(message.contains("only in case"), "{message}");
    // Separators are part of a Maven name: lib_x and lib-x are different artifacts.
    server.deploy("/maven/acme/jvm/com/acme/lib-x/1.0/lib-x-1.0.jar", &writer, b"a").await;
    server.deploy("/maven/acme/jvm/com/acme/lib_x/1.0/lib_x-1.0.jar", &writer, b"b").await;
}

#[tokio::test]
async fn concurrent_builds_tag_the_highest() {
    let server = start().await;
    let writer = server.token(json!(["read", "write"])).await;
    let dir = format!("{LIB}/3.0-SNAPSHOT");
    let builds = (1..=6).map(|n| {
        let path = format!("{dir}/lib-3.0-20261205.1200{n:02}-{n}.jar");
        let writer = writer.clone();
        let server = &server;
        async move { server.put(&path, &writer, format!("build {n}").as_bytes()).await }
    });
    for status in futures::future::join_all(builds).await {
        assert_eq!(status, StatusCode::CREATED);
    }
    let tags =
        server.api(Method::GET, "/api/v1/orgs/acme/registries/jvm/packages/com.acme:lib/tags", Value::Null).await;
    assert_eq!(tags[0]["version"], "3.0-20261205.120006-6", "{tags}");
}

/// A body that never ends: answering at all proves the server decided
/// without reading it.
fn endless() -> reqwest::Body {
    let chunks = futures::stream::unfold((), |()| async {
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        Some((Ok::<_, std::io::Error>(bytes::Bytes::from_static(&[0u8; 8192])), ()))
    });
    reqwest::Body::wrap_stream(chunks)
}

#[tokio::test]
async fn deploys_are_authorized_before_their_bodies_are_read() {
    let server = start().await;
    let reader = server.token(json!(["read"])).await;
    let put = |path: &str, token: Option<&str>| {
        let request = server.http.put(format!("{}{LIB}/{path}", server.base)).body(endless());
        let request = match token {
            Some(token) => request.basic_auth("ci", Some(token)),
            None => request,
        };
        tokio::time::timeout(std::time::Duration::from_secs(10), request.send())
    };
    for path in ["1.0/lib-1.0.jar", "1.0/lib-1.0.jar.sha1", "maven-metadata.xml"] {
        let anonymous = put(path, None).await.expect("answered without reading the body").unwrap();
        assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED, "{path}");
        let refused = put(path, Some(&reader)).await.expect("answered without reading the body").unwrap();
        assert_eq!(refused.status(), StatusCode::FORBIDDEN, "{path}");
        let invalid = put(path, Some("cky_wrong")).await.expect("answered without reading the body").unwrap();
        assert_eq!(invalid.status(), StatusCode::UNAUTHORIZED, "{path}");
    }
    let elsewhere = server.http.put(format!("{}/maven/acme/nope/com/acme/lib/1.0/lib-1.0.jar", server.base));
    let elsewhere = tokio::time::timeout(std::time::Duration::from_secs(10), elsewhere.body(endless()).send());
    assert_eq!(elsewhere.await.unwrap().unwrap().status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn paths_are_validated_before_any_lookup() {
    let server = start().await;
    let writer = server.token(json!(["read", "write"])).await;
    for path in [
        "/maven/acme/jvm/com/%2e%2e/lib/1.0/lib-1.0.jar",
        "/maven/acme/jvm/com/acme/%2E%2E%2Flib/1.0/lib-1.0.jar",
        "/maven/acme/jvm/com/acme/lib/1.0/..%2flib-1.0.jar",
        "/maven/acme/jvm/com/acme/lib/%2e/lib-1.0.jar",
        "/maven/acme/jvm/com.acme/lib/1.0/lib-1.0.jar",
        "/maven/acme/jvm/com/acme/lib/1.0/lib-1.0.jar%00",
        "/maven/acme/jvm/com/acme/lib/1.0/lib 1.0.jar",
    ] {
        for method in ["PUT", "GET"] {
            assert_eq!(server.raw(method, path, &writer).await, 400, "{method} {path}");
        }
    }
    let packages = server.api(Method::GET, "/api/v1/orgs/acme/registries/jvm/packages", Value::Null).await;
    assert_eq!(packages["packages"], json!([]), "nothing was stored: {packages}");
}

#[tokio::test]
async fn deploys_are_capped_as_they_stream() {
    let (guard, meta) = carrack_meta_tests::fixtures::from_env().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let config = CarrackConfig { public_url: base.parse().unwrap(), trust_proxy_headers: false };
    let blobs = BlobStore::new(Bucket::new(Arc::new(InMemory::new()), ""));
    let limits = carrack_core::limits::BodyLimits { maven_file: 1024, ..Default::default() };
    let carrack = Carrack::new(meta, blobs, config).await.unwrap().with_limits(limits, Default::default());
    let carrack = Arc::new(carrack);
    let admin = carrack_core::auth::generate_token().2;
    carrack.ensure_bootstrap_token(&admin).await.unwrap();
    let app = carrack_server::app(carrack).into_make_service_with_connect_info::<SocketAddr>();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let server = Server { base, admin, http: Client::new(), _meta: guard };
    server.api(Method::POST, "/api/v1/orgs", json!({ "slug": "acme" })).await;
    server.api(Method::POST, "/api/v1/orgs/acme/registries", json!({ "slug": "jvm", "format": "maven" })).await;
    let writer = server.token(json!(["read", "write"])).await;

    assert_eq!(server.put(&format!("{LIB}/1.0/lib-1.0.pom"), &writer, &[1; 1024]).await, StatusCode::CREATED);
    assert_eq!(server.put(&format!("{LIB}/1.0/lib-1.0.jar"), &writer, &[1; 1025]).await, StatusCode::PAYLOAD_TOO_LARGE);
    let unending =
        server.http.put(format!("{}{LIB}/1.0/lib-1.0-sources.jar", server.base)).basic_auth("ci", Some(&writer));
    let unending = tokio::time::timeout(std::time::Duration::from_secs(10), unending.body(endless()).send()).await;
    assert_eq!(unending.unwrap().unwrap().status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(server.get(&format!("{LIB}/1.0/lib-1.0.jar"), &writer).await.0, StatusCode::NOT_FOUND);
    let files = server
        .api(Method::GET, "/api/v1/orgs/acme/registries/jvm/packages/com.acme:lib/versions/1.0", Value::Null)
        .await;
    assert_eq!(files["metadata"]["files"].as_object().unwrap().len(), 1, "{files}");
}

#[tokio::test]
async fn snapshots() {
    let server = start().await;
    let writer = server.token(json!(["read", "write"])).await;
    let dir = format!("{LIB}/2.0-SNAPSHOT");
    for (build, stamp) in [(1, "20261205.120000"), (2, "20261205.130000")] {
        let version = format!("2.0-{stamp}-{build}");
        server.deploy(&format!("{dir}/lib-{version}.jar"), &writer, format!("jar {build}").as_bytes()).await;
        server.deploy(&format!("{dir}/lib-{version}.pom"), &writer, b"<project/>").await;
        assert_eq!(
            server.put(&format!("{dir}/maven-metadata.xml"), &writer, b"<metadata/>").await,
            StatusCode::CREATED
        );
    }
    let (_, metadata) = server.get(&format!("{dir}/maven-metadata.xml"), &writer).await;
    assert!(
        metadata.contains("<timestamp>20261205.130000</timestamp>\n      <buildNumber>2</buildNumber>"),
        "{metadata}"
    );
    assert!(metadata.contains("<value>2.0-20261205.130000-2</value>"), "{metadata}");
    let (_, metadata) = server.get(&format!("{LIB}/maven-metadata.xml"), &writer).await;
    assert!(metadata.contains("<latest>2.0-SNAPSHOT</latest>") && !metadata.contains("<release>"), "{metadata}");
    // The non-unique name resolves to the newest build.
    assert_eq!(server.get(&format!("{dir}/lib-2.0-SNAPSHOT.jar"), &writer).await.1, "jar 2");
    let tags =
        server.api(Method::GET, "/api/v1/orgs/acme/registries/jvm/packages/com.acme:lib/tags", Value::Null).await;
    assert_eq!(tags[0]["name"], "2.0-SNAPSHOT");
    assert_eq!(tags[0]["version"], "2.0-20261205.130000-2");

    // Snapshot files may be replaced, and deleted builds deployed again.
    server.deploy(&format!("{dir}/lib-2.0-SNAPSHOT.jar"), &writer, b"legacy 1").await;
    assert_eq!(server.put(&format!("{dir}/lib-2.0-SNAPSHOT.jar"), &writer, b"legacy 2").await, StatusCode::CREATED);
    assert_eq!(server.get(&format!("{dir}/lib-2.0-SNAPSHOT.jar"), &writer).await.1, "legacy 2");
    let path = "/api/v1/orgs/acme/registries/jvm/packages/com.acme:lib/versions/2.0-20261205.120000-1";
    server.api(Method::DELETE, path, Value::Null).await;
    server.deploy(&format!("{dir}/lib-2.0-20261205.120000-1.jar"), &writer, b"again").await;

    // Retention keeps the newest build of each snapshot.
    let policy = json!({ "snapshot_keep_latest": 1 });
    server.api(Method::PUT, "/api/v1/orgs/acme/registries/jvm/retention", policy).await;
    let preview = server
        .api(Method::POST, "/api/v1/orgs/acme/registries/jvm/retention/preview", json!({ "snapshot_keep_latest": 1 }))
        .await;
    let planned: Vec<&str> =
        preview["versions"].as_array().unwrap().iter().map(|v| v["version"].as_str().unwrap()).collect();
    // Builds rank by when they were deployed; the tagged newest build stays.
    assert_eq!(planned, ["2.0-SNAPSHOT"], "{preview}");
    let tags =
        server.api(Method::GET, "/api/v1/orgs/acme/registries/jvm/packages/com.acme:lib/tags", Value::Null).await;
    assert_eq!(tags[0]["version"], "2.0-20261205.130000-2", "redeploying an older build leaves the tag");
}
