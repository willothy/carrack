//! Operations: metrics and their labels, /readyz, rate limits and body
//! limits in each format's shape, and upload slots. tests/shutdown.rs drains
//! a running binary; scripts/operations-e2e.sh runs the real clients, Postgres
//! and MinIO going down, and a Jaeger collector.

use std::{
    fmt,
    net::SocketAddr,
    ops::Range,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use bytes::Bytes;
use carrack_core::{
    Carrack,
    blob::{BlobStore, Bucket},
    client_ip::ClientIp,
    limits::{BodyLimits, UploadSlots},
    meta::MetaStore,
    service::CarrackConfig,
};
use carrack_server::{
    Settings,
    health::Draining,
    limits::Limits,
    observability::{InstrumentedMeta, InstrumentedStore},
};
use futures::stream::BoxStream;
use object_store::{
    CopyOptions, GetOptions, GetResult, ListResult, MultipartUpload, ObjectMeta, ObjectStore, PutMultipartOptions,
    PutOptions, PutPayload, PutResult, memory::InMemory, path::Path,
};
use reqwest::{Client, Method, StatusCode, header};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

const MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";

/// Memory storage whose reads fail while `down` is set.
#[derive(Debug, Default)]
struct Flaky {
    inner: InMemory,
    down: AtomicBool,
}

impl fmt::Display for Flaky {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("flaky")
    }
}

#[async_trait]
impl ObjectStore for Flaky {
    async fn put_opts(
        &self,
        location: &Path,
        payload: PutPayload,
        opts: PutOptions,
    ) -> object_store::Result<PutResult> {
        self.inner.put_opts(location, payload, opts).await
    }

    async fn put_multipart_opts(
        &self,
        location: &Path,
        opts: PutMultipartOptions,
    ) -> object_store::Result<Box<dyn MultipartUpload>> {
        self.inner.put_multipart_opts(location, opts).await
    }

    async fn get_opts(&self, location: &Path, options: GetOptions) -> object_store::Result<GetResult> {
        if self.down.load(Ordering::Relaxed) {
            return Err(object_store::Error::Generic { store: "flaky", source: "the bucket is down".into() });
        }
        self.inner.get_opts(location, options).await
    }

    async fn get_ranges(&self, location: &Path, ranges: &[Range<u64>]) -> object_store::Result<Vec<Bytes>> {
        self.inner.get_ranges(location, ranges).await
    }

    fn delete_stream(
        &self,
        locations: BoxStream<'static, object_store::Result<Path>>,
    ) -> BoxStream<'static, object_store::Result<Path>> {
        self.inner.delete_stream(locations)
    }

    fn list(&self, prefix: Option<&Path>) -> BoxStream<'static, object_store::Result<ObjectMeta>> {
        self.inner.list(prefix)
    }

    async fn list_with_delimiter(&self, prefix: Option<&Path>) -> object_store::Result<ListResult> {
        self.inner.list_with_delimiter(prefix).await
    }

    async fn copy_opts(&self, from: &Path, to: &Path, options: CopyOptions) -> object_store::Result<()> {
        self.inner.copy_opts(from, to, options).await
    }
}

struct Server {
    base: String,
    admin: String,
    http: Client,
    bucket: Arc<Flaky>,
    draining: Draining,
    _meta: Box<dyn std::any::Any + Send + Sync>,
}

#[derive(Default)]
struct Options {
    limits: Limits,
    body_limits: BodyLimits,
    upload_concurrency: usize,
    client_ip: ClientIp,
}

async fn start(options: Options) -> Server {
    let (guard, meta) = carrack_meta_tests::fixtures::from_env().await;
    start_with(options, guard, meta).await
}

async fn start_with(options: Options, guard: Box<dyn std::any::Any + Send + Sync>, meta: Arc<dyn MetaStore>) -> Server {
    carrack_server::observability::install();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let config = CarrackConfig { public_url: base.parse().unwrap(), trust_proxy_headers: false };
    let bucket = Arc::new(Flaky::default());
    let blobs = BlobStore::new(Bucket::new(Arc::new(InstrumentedStore::new(bucket.clone())), ""));
    let meta = Arc::new(InstrumentedMeta::new(meta, "test"));
    let carrack = Carrack::new(meta, blobs, config).await.unwrap();
    let carrack = carrack.with_limits(options.body_limits, UploadSlots::new(options.upload_concurrency));
    let carrack = Arc::new(carrack.with_client_ip(options.client_ip));
    carrack_server::health::mark(carrack.blobs.bucket()).await.unwrap();
    let admin = carrack_core::auth::generate_token().2;
    carrack.ensure_bootstrap_token(&admin).await.unwrap();
    let draining = Draining::default();
    let settings = Settings { limits: options.limits, draining: draining.clone(), ..Default::default() };
    let app = carrack_server::app_with(carrack, settings).into_make_service_with_connect_info::<SocketAddr>();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let server = Server { base, admin, http: Client::new(), bucket, draining, _meta: guard };
    server.api(Method::POST, "/api/v1/orgs", json!({ "slug": "acme" })).await;
    for (slug, format) in [("containers", "oci"), ("js", "npm"), ("crates", "cargo")] {
        server.api(Method::POST, "/api/v1/orgs/acme/registries", json!({ "slug": slug, "format": format })).await;
    }
    server
}

fn digest(data: &[u8]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(data)))
}

impl Server {
    async fn api(&self, method: Method, path: &str, body: Value) -> Value {
        let request = self.http.request(method, format!("{}{path}", self.base)).bearer_auth(&self.admin);
        let response = request.json(&body).send().await.unwrap();
        assert!(response.status().is_success(), "{path}: {}", response.status());
        response.json().await.unwrap()
    }

    async fn push_blob(&self, repo: &str, data: &[u8]) -> reqwest::Response {
        let url = format!("{}/v2/acme/containers/{repo}/blobs/uploads/?digest={}", self.base, digest(data));
        self.http.post(url).basic_auth("admin", Some(&self.admin)).body(data.to_vec()).send().await.unwrap()
    }

    async fn push_manifest(&self, repo: &str, tag: &str, doc: &[u8]) -> reqwest::Response {
        let url = format!("{}/v2/acme/containers/{repo}/manifests/{tag}", self.base);
        let request = self.http.put(url).basic_auth("admin", Some(&self.admin)).header(header::CONTENT_TYPE, MANIFEST);
        request.body(doc.to_vec()).send().await.unwrap()
    }

    async fn readyz(&self) -> (StatusCode, Value) {
        let response = self.http.get(format!("{}/readyz", self.base)).send().await.unwrap();
        (response.status(), response.json().await.unwrap())
    }
}

/// The document `npm publish` sends, for one version.
fn npm_publish(name: &str, tarball: &[u8]) -> Value {
    json!({
        "_id": name,
        "name": name,
        "dist-tags": { "latest": "1.0.0" },
        "versions": { "1.0.0": {
            "name": name,
            "version": "1.0.0",
            "dist": {
                "integrity": format!("sha512-{}", B64.encode(sha2::Sha512::digest(tarball))),
                "shasum": hex::encode(sha1::Sha1::digest(tarball)),
                "tarball": format!("http://wherever/{name}-1.0.0.tgz"),
            },
        }},
        "_attachments": { format!("{name}-1.0.0.tgz"): {
            "content_type": "application/octet-stream",
            "data": B64.encode(tarball),
            "length": tarball.len(),
        }},
    })
}

/// Splits a series line into its name, its labels, and its value.
fn series(line: &str) -> (&str, Vec<(&str, &str)>) {
    let Some((name, rest)) = line.split_once('{') else {
        return (line.split_whitespace().next().unwrap_or_default(), Vec::new());
    };
    let labels = rest.rsplit_once('}').unwrap().0;
    let mut pairs = Vec::new();
    let mut rest = labels;
    while let Some((key, after)) = rest.split_once("=\"") {
        let end = after.find('"').unwrap();
        pairs.push((key.trim_start_matches(','), &after[..end]));
        rest = &after[end + 1..];
    }
    (name, pairs)
}

const LABELS: &[&str] = &[
    "format", "route", "method", "status", "backend", "op", "outcome", "result", "kind", "trigger", "mode", "object",
    "limit", "version", "le",
];

#[tokio::test]
async fn metrics_name_routes_and_never_packages_digests_or_tokens() {
    let server = start(Options::default()).await;
    let layer = b"the zebra widget layer";
    assert_eq!(server.push_blob("zebra-widget", layer).await.status(), StatusCode::CREATED);
    let config = b"{}";
    assert_eq!(server.push_blob("zebra-widget", config).await.status(), StatusCode::CREATED);
    let manifest = serde_json::to_vec(&json!({
        "schemaVersion": 2,
        "mediaType": MANIFEST,
        "config": { "mediaType": "application/vnd.oci.image.config.v1+json", "digest": digest(config), "size": 2 },
        "layers": [{ "mediaType": "application/vnd.oci.image.layer.v1.tar", "digest": digest(layer), "size": layer.len() }],
    }))
    .unwrap();
    assert_eq!(server.push_manifest("zebra-widget", "v1", &manifest).await.status(), StatusCode::CREATED);
    let pulled = server
        .http
        .get(format!("{}/v2/acme/containers/zebra-widget/blobs/{}", server.base, digest(layer)))
        .basic_auth("admin", Some(&server.admin))
        .send()
        .await
        .unwrap();
    assert_eq!(pulled.bytes().await.unwrap().as_ref(), layer);
    let writer = server.api(
        Method::POST,
        "/api/v1/orgs/acme/tokens",
        json!({ "name": "ci", "grants": [{ "registries": "*", "actions": ["read", "write"] }] }),
    );
    let writer = writer.await["secret"].as_str().unwrap().to_owned();
    let response = server
        .http
        .put(format!("{}/npm/acme/js/quokka-tools", server.base))
        .bearer_auth(&writer)
        .json(&npm_publish("quokka-tools", b"quokka tarball"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
    let unknown = server.http.get(format!("{}/no/such/path-with-a-name", server.base)).send().await.unwrap();
    assert_eq!(unknown.status(), StatusCode::NOT_FOUND);

    let text = carrack_server::observability::install().render();
    for expected in [
        r#"carrack_http_requests_total{format="oci",route="/v2/{name}/manifests/{reference}",method="PUT",status="201"}"#,
        r#"carrack_http_requests_total{format="oci",route="/v2/{name}/blobs/{digest}",method="GET",status="200"}"#,
        r#"carrack_http_requests_total{format="oci",route="/v2/{name}/blobs/uploads/",method="POST",status="201"}"#,
        r#"carrack_http_requests_total{format="npm",route="/npm/{org}/{registry}/{package}",method="PUT",status="201"}"#,
        r#"carrack_http_requests_total{format="api",route="/api/v1/orgs/{org}/tokens",method="POST",status="201"}"#,
        r#"carrack_http_requests_total{format="other",route="unmatched",method="GET",status="404"}"#,
        r#"carrack_http_request_duration_seconds_bucket{format="oci",route="/v2/{name}/blobs/uploads/",method="POST",status="201",le="0.005"}"#,
        r#"carrack_http_request_bytes_total{format="npm"}"#,
        r#"carrack_http_response_bytes_total{format="oci"}"#,
        r#"carrack_http_requests_in_flight{format="oci"}"#,
        r#"carrack_uploads_in_flight{format="oci"}"#,
        r#"carrack_uploads_in_flight{format="npm"}"#,
        r#"carrack_meta_query_duration_seconds_count{backend="test",op="publish",outcome="ok"}"#,
        r#"carrack_storage_operation_duration_seconds_count{op="put",outcome="ok"}"#,
        r#"carrack_storage_operation_duration_seconds_count{op="get",outcome="ok"}"#,
        "carrack_build_info{version=",
    ] {
        assert!(text.contains(expected), "no {expected} in\n{text}");
    }
    let secrets = [server.admin.as_str(), writer.as_str()];
    let forbidden = ["zebra", "quokka", "acme", "containers", "no/such", &digest(layer)[7..], &digest(config)[7..]];
    for line in text.lines().filter(|line| !line.starts_with('#') && !line.is_empty()) {
        let (name, labels) = series(line);
        assert!(name.starts_with("carrack_"), "{line}");
        for (key, value) in labels {
            assert!(LABELS.contains(&key), "label {key} is not one of the allowed labels: {line}");
            for needle in forbidden.iter().chain(&secrets) {
                assert!(!value.contains(needle), "{needle} in a label value: {line}");
            }
        }
    }
}

#[tokio::test]
async fn readyz_fails_while_the_bucket_is_down_and_while_draining() {
    let server = start(Options::default()).await;
    let (status, body) = server.readyz().await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["checks"], json!({ "metadata": "ok", "storage": "ok", "cloud": null, "shutdown": "running" }));

    server.bucket.down.store(true, Ordering::Relaxed);
    let (status, body) = server.readyz().await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        (body["checks"]["storage"].as_str(), body["checks"]["metadata"].as_str()),
        (Some("failing"), Some("ok"))
    );
    let live = server.http.get(format!("{}/healthz", server.base)).send().await.unwrap();
    assert_eq!(live.status(), StatusCode::OK, "liveness does not depend on the bucket");
    server.bucket.down.store(false, Ordering::Relaxed);
    assert_eq!(server.readyz().await.0, StatusCode::OK);

    server.draining.start();
    let (status, body) = server.readyz().await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["checks"]["shutdown"], "draining");
}

/// Postgres going away fails /readyz: the test drops the store's schema, so
/// every query fails as it would against a database that is gone.
/// scripts/operations-e2e.sh stops a real Postgres.
#[tokio::test]
async fn readyz_fails_when_postgres_fails() {
    let Some((schema, meta)) = carrack_meta_tests::fixtures::postgres().await else { return };
    let server = start_with(Options::default(), Box::new(()), Arc::new(meta)).await;
    assert_eq!(server.readyz().await.0, StatusCode::OK);
    drop(schema);
    let (status, body) = server.readyz().await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(
        (body["checks"]["metadata"].as_str(), body["checks"]["storage"].as_str()),
        (Some("failing"), Some("ok"))
    );
}

/// Refused authentication attempts, then a 429 in each client's error shape.
#[tokio::test]
async fn failed_authentication_is_rate_limited_in_each_format() {
    let limits = Limits { auth_failure_rate: Some("3/1m".parse().unwrap()), ..Default::default() };
    let cases = [
        ("/v2/token?scope=repository:acme/containers/app:pull", "/errors/0/code"),
        ("/npm/acme/js/-/whoami", "/error"),
        ("/cargo/acme/crates/api/v1/crates?q=x", "/errors/0/detail"),
        ("/api/v1/orgs", "/error/code"),
    ];
    for (path, message) in cases {
        // Each format on a server of its own: a client IP that runs out is
        // refused everywhere.
        let server = start(Options { limits: limits.clone(), ..Default::default() }).await;
        let url = format!("{}{path}", server.base);
        for attempt in 0..3 {
            let response = server.http.get(&url).basic_auth("ci", Some(format!("wrong-{attempt}"))).send().await;
            assert_eq!(response.unwrap().status(), StatusCode::UNAUTHORIZED, "{path}");
        }
        let response = server.http.get(&url).basic_auth("ci", Some("wrong-again")).send().await.unwrap();
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS, "{path}");
        let retry_after: u64 = response.headers()[header::RETRY_AFTER].to_str().unwrap().parse().unwrap();
        assert!((1..=20).contains(&retry_after), "{path}: Retry-After {retry_after}");
        let body: Value = response.json().await.unwrap();
        let message = body.pointer(message).and_then(Value::as_str).unwrap_or_else(|| panic!("{path}: {body}"));
        assert!(
            message == "TOOMANYREQUESTS" || message == "rate_limited" || message.contains("too many failed"),
            "{path}: {body}"
        );
        // Anonymous requests carry no credentials to guess with.
        let anonymous = server.http.get(&url).send().await.unwrap();
        assert_ne!(anonymous.status(), StatusCode::TOO_MANY_REQUESTS, "{path}");
    }
    let text = carrack_server::observability::install().render();
    for format in ["oci", "npm", "cargo", "api"] {
        let series = format!(r#"carrack_rate_limited_total{{format="{format}",limit="auth_failures"}}"#);
        assert!(text.contains(&series), "no {series}");
        assert!(text.contains(&format!(r#"carrack_auth_failures_total{{format="{format}"}}"#)));
    }
}

/// Behind a proxy, a client's own X-Forwarded-For entries neither reset its
/// failed-authentication limit nor show up in audit events: only the entry
/// the proxy added (or a header it sets, such as Fly-Client-IP) counts.
#[tokio::test]
async fn spoofed_forwarded_for_neither_dodges_limits_nor_fakes_audit_ips() {
    let shapes = [(ClientIp::ForwardedFor, "x-forwarded-for"), ("fly-client-ip".parse().unwrap(), "fly-client-ip")];
    for (client_ip, header) in shapes {
        let limits = Limits { auth_failure_rate: Some("3/1m".parse().unwrap()), ..Default::default() };
        let server = start(Options { limits, client_ip, ..Default::default() }).await;
        let from = |request: reqwest::RequestBuilder, spoofed: &str, client: &str| match header {
            "x-forwarded-for" => request.header("x-forwarded-for", format!("{spoofed}, {client}")),
            _ => request.header("x-forwarded-for", spoofed).header(header, client),
        };
        let url = format!("{}/api/v1/orgs", server.base);
        let attempt = |i: u32, client: &str| {
            let request = server.http.get(&url).basic_auth("ci", Some(format!("wrong-{i}")));
            from(request, &format!("198.51.100.{i}"), client).send()
        };
        for i in 0..3 {
            assert_eq!(attempt(i, "203.0.113.7").await.unwrap().status(), StatusCode::UNAUTHORIZED, "{header}");
        }
        assert_eq!(attempt(3, "203.0.113.7").await.unwrap().status(), StatusCode::TOO_MANY_REQUESTS, "{header}");
        assert_eq!(
            attempt(4, "203.0.113.8").await.unwrap().status(),
            StatusCode::UNAUTHORIZED,
            "{header}: another client"
        );

        let request = server.http.post(format!("{}/api/v1/orgs/acme/tokens", server.base)).bearer_auth(&server.admin);
        let request =
            from(request, "6.6.6.6", "203.0.113.9").json(&json!({ "name": "ci", "grants": [{ "actions": ["read"] }] }));
        assert!(request.send().await.unwrap().status().is_success(), "{header}");
        let audit = server.http.get(format!("{}/api/v1/orgs/acme/audit?action=token.create", server.base));
        let events: Value = audit.bearer_auth(&server.admin).send().await.unwrap().json().await.unwrap();
        let events = events.as_array().or_else(|| events["events"].as_array()).unwrap_or_else(|| panic!("{events}"));
        assert_eq!(events[0]["ip"], "203.0.113.9", "{header}: {events:?}");
    }
}

#[tokio::test]
async fn the_management_api_is_rate_limited_per_token() {
    let limits = Limits { api_rate: Some("5/1m".parse().unwrap()), ..Default::default() };
    let server = start(Options { limits, ..Default::default() }).await;
    let get = |token: &str| server.http.get(format!("{}/api/v1/orgs", server.base)).bearer_auth(token).send();
    // start() spent four of the administrator's five.
    assert_eq!(get(&server.admin).await.unwrap().status(), StatusCode::OK);
    let limited = get(&server.admin).await.unwrap();
    assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(limited.headers().contains_key(header::RETRY_AFTER));
    assert_eq!(limited.json::<Value>().await.unwrap()["error"]["code"], "rate_limited");
    let other = carrack_core::auth::generate_token().2;
    assert_eq!(get(&other).await.unwrap().status(), StatusCode::UNAUTHORIZED, "another credential has its own bucket");
    let registry = server.http.get(format!("{}/v2/", server.base)).bearer_auth(&server.admin).send().await.unwrap();
    assert_ne!(registry.status(), StatusCode::TOO_MANY_REQUESTS, "the formats are not API requests");
}

#[tokio::test]
async fn body_limits_per_endpoint_class() {
    let limits = Limits { api_body: 1024, ..Default::default() };
    let body_limits = BodyLimits { manifest: 1024, npm_document: 2048, ..Default::default() };
    let server = start(Options { limits, body_limits, ..Default::default() }).await;
    let big = "x".repeat(4096);

    let response = server
        .http
        .post(format!("{}/api/v1/orgs", server.base))
        .bearer_auth(&server.admin)
        .json(&json!({ "slug": "big", "name": big }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);

    let manifest = serde_json::to_vec(&json!({ "schemaVersion": 2, "mediaType": MANIFEST, "padding": big })).unwrap();
    let response = server.push_manifest("app", "v1", &manifest).await;
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(response.json::<Value>().await.unwrap()["errors"][0]["code"], "SIZE_INVALID");
    let small = serde_json::to_vec(&json!({ "schemaVersion": 2, "mediaType": MANIFEST, "layers": [] })).unwrap();
    assert_ne!(server.push_manifest("app", "v1", &small).await.status(), StatusCode::PAYLOAD_TOO_LARGE);

    let response = server
        .http
        .put(format!("{}/npm/acme/js/big-package", server.base))
        .bearer_auth(&server.admin)
        .json(&npm_publish("big-package", big.as_bytes()))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let message = response.json::<Value>().await.unwrap()["error"].as_str().unwrap().to_owned();
    assert!(message.contains("package document exceeds"), "{message}");
}

#[tokio::test]
async fn uploads_beyond_the_concurrency_limit_get_503() {
    let server = start(Options { upload_concurrency: 1, ..Default::default() }).await;
    let start_upload = || {
        server
            .http
            .post(format!("{}/v2/acme/containers/app/blobs/uploads/", server.base))
            .basic_auth("admin", Some(&server.admin))
            .send()
    };
    let started = start_upload().await.unwrap();
    assert_eq!(started.status(), StatusCode::ACCEPTED);
    let location = started.headers()[header::LOCATION].to_str().unwrap().to_owned();

    let (chunks, receiver) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(1);
    let body = reqwest::Body::wrap_stream(futures::stream::unfold(receiver, |mut receiver| async move {
        receiver.recv().await.map(|chunk| (chunk, receiver))
    }));
    let patch = server
        .http
        .patch(format!("{}{location}", server.base))
        .basic_auth("admin", Some(&server.admin))
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .body(body)
        .send();
    let patch = tokio::spawn(patch);
    chunks.send(Ok(Bytes::from_static(b"first chunk"))).await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;

    let refused = start_upload().await.unwrap();
    assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(refused.headers()[header::RETRY_AFTER], "1");
    assert_eq!(refused.json::<Value>().await.unwrap()["errors"][0]["code"], "UNAVAILABLE");
    let text = carrack_server::observability::install().render();
    assert!(text.contains(r#"carrack_uploads_refused_total{format="oci"}"#), "{text}");

    chunks.send(Ok(Bytes::from_static(b" and the rest"))).await.unwrap();
    drop(chunks);
    assert_eq!(patch.await.unwrap().unwrap().status(), StatusCode::ACCEPTED);
    assert_eq!(start_upload().await.unwrap().status(), StatusCode::ACCEPTED, "the slot came back");
}
