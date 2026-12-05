//! Pull-through caches against in-process fake upstreams, one per format:
//! cache misses and hits, TTL revalidation, serving stale while the upstream
//! is down, refusing content that does not verify, and one upstream fetch
//! for many concurrent requests. scripts/proxy-e2e.sh runs the real clients
//! against Docker Hub, npmjs, and crates.io.

use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use axum::{
    body::Body,
    extract::{Request, State},
    http::StatusCode as AxumStatus,
    response::Response,
};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use bytes::Bytes;
use carrack_core::{
    Carrack,
    audit::{ActorKind, AuditQuery},
    blob::{BlobStore, Bucket},
    limits::BodyLimits,
    outbound::Policy,
    service::CarrackConfig,
};
use object_store::memory::InMemory;
use reqwest::{Client, Method, StatusCode};
use serde_json::{Value, json};
use sha1::Sha1;
use sha2::{Digest as _, Sha256, Sha512};
use tokio::sync::Notify;

fn sha256(data: &[u8]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(data)))
}

/// An upstream serving fixed files, counting requests per `METHOD /path`.
#[derive(Default)]
struct Upstream {
    files: Mutex<HashMap<String, (String, Bytes)>>,
    hits: Mutex<HashMap<String, usize>>,
    down: AtomicBool,
    /// While set, every request waits for `released` before it is answered.
    held: AtomicBool,
    released: Notify,
    /// When set, `/v2/` needs a bearer token from `/token`, which takes
    /// these Basic credentials.
    credentials: Option<(String, String)>,
}

struct Fake {
    base: String,
    state: Arc<Upstream>,
}

impl Fake {
    async fn start(credentials: Option<(&str, &str)>) -> Self {
        let state = Arc::new(Upstream {
            credentials: credentials.map(|(u, p)| (u.to_owned(), p.to_owned())),
            ..Default::default()
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let app = axum::Router::new().fallback(serve).with_state(state.clone());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Self { base, state }
    }

    fn put(&self, path: &str, content_type: &str, body: impl Into<Bytes>) {
        self.state.files.lock().unwrap().insert(path.to_owned(), (content_type.to_owned(), body.into()));
    }

    fn hits(&self, key: &str) -> usize {
        self.state.hits.lock().unwrap().get(key).copied().unwrap_or(0)
    }

    fn down(&self, down: bool) {
        self.state.down.store(down, Ordering::SeqCst);
    }

    fn hold(&self, held: bool) {
        self.state.held.store(held, Ordering::SeqCst);
        if !held {
            self.state.released.notify_waiters();
        }
    }
}

async fn serve(State(state): State<Arc<Upstream>>, request: Request) -> Response {
    let path = request.uri().path().to_owned();
    *state.hits.lock().unwrap().entry(format!("{} {path}", request.method())).or_default() += 1;
    let respond = |status: AxumStatus| Response::builder().status(status).body(Body::empty()).unwrap();
    if state.down.load(Ordering::SeqCst) {
        return respond(AxumStatus::SERVICE_UNAVAILABLE);
    }
    loop {
        let released = state.released.notified();
        if !state.held.load(Ordering::SeqCst) {
            break;
        }
        released.await;
    }
    let authorization = request.headers().get("authorization").and_then(|v| v.to_str().ok()).unwrap_or("");
    if let Some((user, password)) = &state.credentials {
        if path == "/token" {
            let expected = format!("Basic {}", B64.encode(format!("{user}:{password}")));
            let query = request.uri().query().unwrap_or("");
            if authorization != expected || !query.contains("scope=repository") {
                return respond(AxumStatus::UNAUTHORIZED);
            }
            let body = json!({ "token": "fake-token", "expires_in": 300 }).to_string();
            return Response::builder().body(Body::from(body)).unwrap();
        }
        if path.starts_with("/v2/") && authorization != "Bearer fake-token" {
            let host = request.headers().get("host").and_then(|v| v.to_str().ok()).unwrap_or("");
            let challenge = format!("Bearer realm=\"http://{host}/token\",service=\"fake\"");
            return Response::builder()
                .status(AxumStatus::UNAUTHORIZED)
                .header("www-authenticate", challenge)
                .body(Body::empty())
                .unwrap();
        }
    }
    let Some((content_type, body)) = state.files.lock().unwrap().get(&path).cloned() else {
        return respond(AxumStatus::NOT_FOUND);
    };
    let digest = sha256(&body);
    let etag = format!("\"{}\"", &digest[7..]);
    if request.headers().get("if-none-match").and_then(|v| v.to_str().ok()) == Some(etag.as_str()) {
        return respond(AxumStatus::NOT_MODIFIED);
    }
    let response = Response::builder()
        .header("content-type", content_type)
        .header("content-length", body.len())
        .header("etag", etag)
        .header("docker-content-digest", digest);
    let body = if request.method() == axum::http::Method::HEAD { Body::empty() } else { Body::from(body) };
    response.body(body).unwrap()
}

struct Server {
    base: String,
    admin: String,
    http: Client,
    carrack: Arc<Carrack>,
    _meta: Box<dyn std::any::Any + Send + Sync>,
}

async fn start() -> Server {
    let (guard, meta) = carrack_meta_tests::fixtures::from_env().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let config = CarrackConfig { public_url: base.parse().unwrap(), trust_proxy_headers: false };
    let blobs = BlobStore::new(Bucket::new(Arc::new(InMemory::new()), ""));
    let key = B64.encode([9u8; 32]).parse().unwrap();
    let carrack = Arc::new(
        Carrack::new(meta, blobs, config)
            .await
            .unwrap()
            .with_outbound(Policy::new(vec!["127.0.0.1/32".parse().unwrap()]))
            .with_encryption_key(key)
            .with_limits(BodyLimits { maven_file: 1 << 20, ..Default::default() }, Default::default()),
    );
    let admin = carrack_core::auth::generate_token().2;
    carrack.ensure_bootstrap_token(&admin).await.unwrap();
    let app = carrack_server::app(carrack.clone()).into_make_service_with_connect_info::<SocketAddr>();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let server = Server { base, admin, http: Client::new(), carrack, _meta: guard };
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

    async fn proxy(&self, slug: &str, format: &str, upstream: Value) -> Value {
        let body = json!({ "slug": slug, "format": format, "upstream": upstream });
        self.api(Method::POST, "/api/v1/orgs/acme/registries", body).await
    }

    async fn token(&self) -> String {
        let body = json!({ "name": "ci", "grants": [{ "registries": "*", "actions": ["read", "write", "delete"] }] });
        self.api(Method::POST, "/api/v1/orgs/acme/tokens", body).await["secret"].as_str().unwrap().to_owned()
    }

    async fn get(&self, path: &str, token: &str, headers: &[(&str, &str)]) -> reqwest::Response {
        let mut request = self.http.get(format!("{}{path}", self.base)).bearer_auth(token);
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        request.send().await.unwrap()
    }

    /// Whether a complete 200 response arrives. Content that fails
    /// verification is cut off, which clients see as an error.
    async fn arrives_whole(&self, path: &str, token: &str) -> bool {
        match self.http.get(format!("{}{path}", self.base)).bearer_auth(token).send().await {
            Ok(response) => response.status() == StatusCode::OK && response.bytes().await.is_ok(),
            Err(_) => false,
        }
    }

    /// Sends `count` identical requests while `fake` holds its responses, and
    /// lets the upstream answer only once every request but the one fetching
    /// has joined that fetch, so none can arrive after it finished. Returns
    /// each status and body. The timeout only turns a hang into a failure.
    async fn shared_fetch(&self, fake: &Fake, path: &str, token: &str, count: usize) -> Vec<(StatusCode, Bytes)> {
        let joined = self.carrack.upstream.joined() + count as u64 - 1;
        fake.hold(true);
        let release = async {
            let all_joined = async {
                while self.carrack.upstream.joined() < joined {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            };
            tokio::time::timeout(Duration::from_secs(30), all_joined).await.expect("every request joins one fetch");
            fake.hold(false);
        };
        let (results, ()) = tokio::join!(self.concurrently(path, token, count), release);
        results
    }

    /// Sends `count` identical requests at once and returns each status and body.
    async fn concurrently(&self, path: &str, token: &str, count: usize) -> Vec<(StatusCode, Bytes)> {
        let requests = (0..count).map(|_| async {
            let response = self.get(path, token, &[]).await;
            (response.status(), response.bytes().await.unwrap_or_default())
        });
        futures::future::join_all(requests).await
    }

    /// Audit actions recorded by the system (the cache) in the org.
    async fn cached_versions(&self) -> Vec<String> {
        let org = self.carrack.meta.org_by_slug("acme").await.unwrap().unwrap();
        let query = AuditQuery { org_id: Some(org.id), limit: 1000, ..Default::default() };
        let events = self.carrack.meta.list_audit(&query).await.unwrap();
        events
            .into_iter()
            .filter(|e| e.action == "version.cache")
            .inspect(|e| assert_eq!(e.actor.kind, ActorKind::System))
            .map(|e| e.target)
            .collect()
    }
}

fn cache_status(response: &reqwest::Response) -> &str {
    response.headers().get("x-carrack-cache").and_then(|v| v.to_str().ok()).unwrap_or("")
}

const INDEX: &str = "application/vnd.oci.image.index.v1+json";
const MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";

/// An image manifest over one layer and its config, and an index over it.
fn image(fake: &Fake, repository: &str, layer: &[u8], arch: &str) -> (Bytes, Bytes) {
    let config = format!("{{\"architecture\":\"{arch}\"}}");
    let manifest = json!({
        "schemaVersion": 2,
        "mediaType": MANIFEST,
        "config": { "mediaType": "application/vnd.oci.image.config.v1+json", "digest": sha256(config.as_bytes()), "size": config.len() },
        "layers": [{ "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": sha256(layer), "size": layer.len() }],
    })
    .to_string();
    let index = json!({
        "schemaVersion": 2,
        "mediaType": INDEX,
        "manifests": [{ "mediaType": MANIFEST, "digest": sha256(manifest.as_bytes()), "size": manifest.len(), "platform": { "os": "linux", "architecture": arch } }],
    })
    .to_string();
    let v2 = format!("/v2/{repository}");
    fake.put(&format!("{v2}/blobs/{}", sha256(config.as_bytes())), "application/octet-stream", config.clone());
    fake.put(&format!("{v2}/blobs/{}", sha256(layer)), "application/octet-stream", layer.to_vec());
    fake.put(&format!("{v2}/manifests/{}", sha256(manifest.as_bytes())), MANIFEST, manifest.clone());
    fake.put(&format!("{v2}/manifests/{}", sha256(index.as_bytes())), INDEX, index.clone());
    (Bytes::from(index), Bytes::from(manifest))
}

#[tokio::test]
async fn oci_pull_through() {
    let password = carrack_core::model::new_id();
    let fake = Fake::start(Some(("robot", &password))).await;
    let server = start().await;
    let upstream = json!({ "url": fake.base, "username": "robot", "password": password, "ttl": "1h" });
    let registry = server.proxy("hub", "oci", upstream).await;
    assert_eq!(registry["upstream"]["has_password"], json!(true), "{registry}");
    assert!(!registry.to_string().contains(&password), "{registry}");
    let token = server.token().await;
    let layer = vec![7u8; 300_000];
    let (index, manifest) = image(&fake, "team/app", &layer, "amd64");
    fake.put("/v2/team/app/manifests/latest", INDEX, index.clone());
    let repo = "/v2/acme/hub/team/app";

    // A tag: fetched once (resolved with HEAD, then GET by digest), then hit.
    let response = server.get(&format!("{repo}/manifests/latest"), &token, &[]).await;
    assert_eq!((response.status(), cache_status(&response)), (StatusCode::OK, "miss"));
    assert_eq!(response.bytes().await.unwrap(), index);
    assert_eq!(fake.hits("HEAD /v2/team/app/manifests/latest"), 2, "challenged once, then with the token");
    assert_eq!(fake.hits("GET /token"), 1);
    let response = server.get(&format!("{repo}/manifests/latest"), &token, &[]).await;
    assert_eq!((response.status(), cache_status(&response)), (StatusCode::OK, "hit"));
    assert_eq!(fake.hits("HEAD /v2/team/app/manifests/latest"), 2);

    // A manifest by digest, then concurrent pulls of an uncached layer.
    let digest = sha256(&manifest);
    let response = server.get(&format!("{repo}/manifests/{digest}"), &token, &[]).await;
    assert_eq!(cache_status(&response), "miss");
    assert_eq!(response.bytes().await.unwrap(), manifest);
    assert_eq!(cache_status(&server.get(&format!("{repo}/manifests/{digest}"), &token, &[]).await), "hit");
    let layer_path = format!("{repo}/blobs/{}", sha256(&layer));
    for (status, body) in server.shared_fetch(&fake, &layer_path, &token, 8).await {
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, layer);
    }
    assert_eq!(fake.hits(&format!("GET /v2/team/app/blobs/{}", sha256(&layer))), 1, "one upstream fetch");
    let response = server.get(&layer_path, &token, &[("range", "bytes=0-9")]).await;
    assert_eq!(response.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(response.bytes().await.unwrap(), layer[..10]);

    // Content that does not match its digest is refused and not cached.
    let promised = sha256(b"the real layer");
    fake.put(&format!("/v2/team/app/blobs/{promised}"), "application/octet-stream", b"a tampered layer".to_vec());
    assert!(!server.arrives_whole(&format!("{repo}/blobs/{promised}"), &token).await);
    assert!(!server.arrives_whole(&format!("{repo}/blobs/{promised}"), &token).await);
    assert_eq!(fake.hits(&format!("GET /v2/team/app/blobs/{promised}")), 2, "refused content is fetched again");
    let wanted = sha256(b"{\"schemaVersion\":2}");
    fake.put(&format!("/v2/team/app/manifests/{wanted}"), MANIFEST, b"{\"schemaVersion\":3}".to_vec());
    let response = server.get(&format!("{repo}/manifests/{wanted}"), &token, &[]).await;
    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
    let missing = server.get(&format!("{repo}/manifests/nope"), &token, &[]).await;
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);

    // Pushes are refused.
    let push = server
        .http
        .put(format!("{}{repo}/manifests/v2", server.base))
        .bearer_auth(&token)
        .header("content-type", MANIFEST)
        .body(manifest.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(push.status(), StatusCode::FORBIDDEN);
    assert!(push.text().await.unwrap().contains("pull-through cache"));

    // With a zero TTL every tag read revalidates; a moved tag is followed.
    let upstream = json!({ "url": fake.base, "username": "robot", "password": password, "ttl": "0" });
    server.proxy("fresh", "oci", upstream).await;
    let fresh = "/v2/acme/fresh/team/app/manifests/latest";
    assert_eq!(cache_status(&server.get(fresh, &token, &[]).await), "miss");
    assert_eq!(cache_status(&server.get(fresh, &token, &[]).await), "revalidated");
    let (moved, _) = image(&fake, "team/app", b"a new layer", "arm64");
    fake.put("/v2/team/app/manifests/latest", INDEX, moved.clone());
    let response = server.get(fresh, &token, &[]).await;
    assert_eq!(cache_status(&response), "miss");
    assert_eq!(response.bytes().await.unwrap(), moved);

    // The upstream goes down: cached tags are served stale, the rest fails.
    fake.down(true);
    let response = server.get(fresh, &token, &[]).await;
    assert_eq!((response.status(), cache_status(&response)), (StatusCode::OK, "stale"));
    assert_eq!(response.bytes().await.unwrap(), moved);
    assert_eq!(server.get(&format!("{repo}/manifests/{digest}"), &token, &[]).await.status(), StatusCode::OK);
    let uncached = server.get("/v2/acme/fresh/team/app/manifests/other", &token, &[]).await;
    assert_eq!(uncached.status(), StatusCode::BAD_GATEWAY);
    fake.down(false);

    // One audit event per version cached, by the system.
    let cached = server.cached_versions().await;
    assert_eq!(cached.len(), 4, "{cached:?}");
    assert!(cached.contains(&format!("acme/hub/team/app@{digest}")));
}

/// An abbreviated packument for `name` with one version per tarball.
fn packument(fake: &Fake, name: &str, versions: &[(&str, &[u8], Value)]) -> Value {
    let bare = name.rsplit('/').next().unwrap();
    let mut documents = serde_json::Map::new();
    for (version, tarball, dist) in versions {
        let path = format!("/{name}/-/{bare}-{version}.tgz");
        fake.put(&path, "application/octet-stream", tarball.to_vec());
        let mut dist = dist.clone();
        dist["tarball"] = json!(format!("{}{path}", fake.base));
        documents.insert((*version).to_owned(), json!({ "name": name, "version": version, "dist": dist }));
    }
    let latest = versions.last().unwrap().0;
    json!({ "name": name, "dist-tags": { "latest": latest }, "versions": documents })
}

fn integrity(data: &[u8]) -> String {
    format!("sha512-{}", B64.encode(Sha512::digest(data)))
}

#[tokio::test]
async fn npm_pull_through() {
    let fake = Fake::start(None).await;
    let server = start().await;
    server.proxy("npmjs", "npm", json!({ "url": fake.base, "ttl": "1h" })).await;
    let token = server.token().await;
    let (one, old, bad) = (b"tarball one".as_slice(), b"an old tarball".as_slice(), b"bad tarball".as_slice());
    let doc = packument(
        &fake,
        "left-pad",
        &[
            ("1.0.0", one, json!({ "integrity": integrity(one), "shasum": hex::encode(Sha1::digest(one)) })),
            ("0.9.0", old, json!({ "shasum": hex::encode(Sha1::digest(old)) })),
            ("2.0.0", bad, json!({ "integrity": integrity(b"something else") })),
        ],
    );
    fake.put("/left-pad", "application/json", doc.to_string());
    let scoped = packument(&fake, "@types/node", &[("1.0.0", one, json!({ "integrity": integrity(one) }))]);
    fake.put("/@types%2fnode", "application/json", scoped.to_string());
    let abbreviated = [("accept", "application/vnd.npm.install-v1+json; q=1.0, application/json; q=0.8")];

    // Packuments: fetched once within the TTL, tarballs rewritten to Carrack.
    let response = server.get("/npm/acme/npmjs/left-pad", &token, &abbreviated).await;
    assert_eq!((response.status(), cache_status(&response)), (StatusCode::OK, "miss"));
    let body: Value = response.json().await.unwrap();
    let tarball = body["versions"]["1.0.0"]["dist"]["tarball"].as_str().unwrap().to_owned();
    assert_eq!(tarball, format!("{}/npm/acme/npmjs/left-pad/-/left-pad-1.0.0.tgz", server.base));
    let response = server.get("/npm/acme/npmjs/left-pad", &token, &abbreviated).await;
    assert_eq!(cache_status(&response), "hit");
    assert_eq!(fake.hits("GET /left-pad"), 1);
    let response = server.get("/npm/acme/npmjs/@types%2fnode", &token, &abbreviated).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: Value = response.json().await.unwrap();
    assert_eq!(
        body["versions"]["1.0.0"]["dist"]["tarball"],
        json!(format!("{}/npm/acme/npmjs/@types/node/-/node-1.0.0.tgz", server.base))
    );
    assert_eq!(server.get("/npm/acme/npmjs/@types/node/-/node-1.0.0.tgz", &token, &[]).await.status(), StatusCode::OK);

    // Tarballs: one upstream fetch for concurrent installs, verified, then hits.
    for (status, body) in server.shared_fetch(&fake, "/npm/acme/npmjs/left-pad/-/left-pad-1.0.0.tgz", &token, 6).await {
        assert_eq!((status, body.as_ref()), (StatusCode::OK, one));
    }
    assert_eq!(fake.hits("GET /left-pad/-/left-pad-1.0.0.tgz"), 1);
    let response = server.get("/npm/acme/npmjs/left-pad/-/left-pad-1.0.0.tgz", &token, &[]).await;
    assert_eq!(cache_status(&response), "hit");
    let response = server.get("/npm/acme/npmjs/left-pad/-/left-pad-0.9.0.tgz", &token, &[]).await;
    assert_eq!(response.bytes().await.unwrap(), old, "verified by shasum alone");
    assert!(!server.arrives_whole("/npm/acme/npmjs/left-pad/-/left-pad-2.0.0.tgz", &token).await);
    assert!(!server.arrives_whole("/npm/acme/npmjs/left-pad/-/left-pad-2.0.0.tgz", &token).await);
    assert_eq!(fake.hits("GET /left-pad/-/left-pad-2.0.0.tgz"), 2, "refused tarballs are not cached");
    assert_eq!(
        server.get("/npm/acme/npmjs/left-pad/-/left-pad-3.0.0.tgz", &token, &[]).await.status(),
        StatusCode::NOT_FOUND
    );
    let mut cached = server.cached_versions().await;
    cached.sort();
    assert_eq!(cached, ["acme/npmjs/@types/node@1.0.0", "acme/npmjs/left-pad@0.9.0", "acme/npmjs/left-pad@1.0.0"]);

    // Cached packages are listed and searchable like any others; a cache's
    // latest version is the one it cached most recently.
    let found = server.api(Method::GET, "/api/v1/orgs/acme/packages?q=LEFT_pad", json!(null)).await;
    let found = &found["packages"];
    assert_eq!(found.as_array().unwrap().len(), 1, "{found}");
    assert_eq!((found[0]["name"].as_str(), found[0]["registry"].as_str()), (Some("left-pad"), Some("npmjs")));
    assert_eq!(found[0]["latest_version"], json!("0.9.0"), "{found}");
    let listed = server.api(Method::GET, "/api/v1/orgs/acme/registries/npmjs/packages", json!(null)).await;
    let names: Vec<_> = listed["packages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| (p["name"].clone(), p["latest_version"].clone()))
        .collect();
    assert_eq!(names, [(json!("@types/node"), json!("1.0.0")), (json!("left-pad"), json!("0.9.0"))]);

    // Cached versions are ordinary versions in the management API.
    let versions =
        server.api(Method::GET, "/api/v1/orgs/acme/registries/npmjs/packages/left-pad/versions", json!(null)).await;
    assert_eq!(versions.as_array().unwrap().len(), 2, "{versions}");

    // Publishing is refused.
    let publish = server
        .http
        .put(format!("{}/npm/acme/npmjs/left-pad", server.base))
        .bearer_auth(&token)
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(publish.status(), StatusCode::FORBIDDEN);

    // A zero TTL revalidates with If-None-Match; a down upstream serves stale.
    server.proxy("fresh", "npm", json!({ "url": fake.base, "ttl": "0" })).await;
    assert_eq!(cache_status(&server.get("/npm/acme/fresh/left-pad", &token, &[]).await), "miss");
    assert_eq!(cache_status(&server.get("/npm/acme/fresh/left-pad", &token, &[]).await), "revalidated");
    fake.down(true);
    let response = server.get("/npm/acme/fresh/left-pad", &token, &[]).await;
    assert_eq!((response.status(), cache_status(&response)), (StatusCode::OK, "stale"));
    let body: Value = response.json().await.unwrap();
    assert!(body["versions"]["1.0.0"]["dist"]["tarball"].as_str().unwrap().starts_with(&server.base));
    assert_eq!(server.get("/npm/acme/fresh/express", &token, &[]).await.status(), StatusCode::BAD_GATEWAY);
    // A package whose document was never cached falls back to its cached versions.
    let response = server.get("/npm/acme/npmjs/left-pad", &token, &[]).await;
    assert_eq!((response.status(), cache_status(&response)), (StatusCode::OK, "stale"));
    let body: Value = response.json().await.unwrap();
    assert_eq!(body["versions"].as_object().unwrap().len(), 2, "{body}");
    fake.down(false);
}

#[tokio::test]
async fn cargo_pull_through() {
    let fake = Fake::start(None).await;
    let server = start().await;
    server.proxy("crates", "cargo", json!({ "url": fake.base, "ttl": "1h" })).await;
    let token = server.token().await;
    let (good, bad) = (b"a crate file".as_slice(), b"a tampered crate".as_slice());
    fake.put("/config.json", "application/json", json!({ "dl": format!("{}/dl", fake.base) }).to_string());
    let line = |version: &str, cksum: &str| {
        json!({ "name": "Serde", "vers": version, "deps": [], "cksum": cksum, "features": {}, "yanked": false })
            .to_string()
    };
    let lines = format!("{}\n{}\n", line("1.0.0", &sha256(good)[7..]), line("1.0.1", &sha256(b"the real crate")[7..]));
    fake.put("/se/rd/serde", "text/plain", lines.clone());
    fake.put("/dl/Serde/1.0.0/download", "application/gzip", good.to_vec());
    fake.put("/dl/Serde/1.0.1/download", "application/gzip", bad.to_vec());

    let index = "/cargo/acme/crates/index/se/rd/serde";
    let response = server.get(index, &token, &[]).await;
    assert_eq!((response.status(), cache_status(&response)), (StatusCode::OK, "miss"));
    let etag = response.headers()["etag"].to_str().unwrap().to_owned();
    assert_eq!(response.text().await.unwrap(), lines);
    let response = server.get(index, &token, &[("if-none-match", &etag)]).await;
    assert_eq!(response.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(cache_status(&server.get(index, &token, &[]).await), "hit");
    assert_eq!(fake.hits("GET /se/rd/serde"), 1);

    let download = "/cargo/acme/crates/api/v1/crates/serde/1.0.0/download";
    for (status, body) in server.shared_fetch(&fake, download, &token, 6).await {
        assert_eq!((status, body.as_ref()), (StatusCode::OK, good));
    }
    assert_eq!(fake.hits("GET /dl/Serde/1.0.0/download"), 1);
    assert_eq!(server.get(download, &token, &[]).await.bytes().await.unwrap(), good);
    assert_eq!(fake.hits("GET /dl/Serde/1.0.0/download"), 1);
    let tampered = "/cargo/acme/crates/api/v1/crates/serde/1.0.1/download";
    assert!(!server.arrives_whole(tampered, &token).await);
    assert!(!server.arrives_whole(tampered, &token).await);
    assert_eq!(fake.hits("GET /dl/Serde/1.0.1/download"), 2, "refused crates are not cached");
    assert_eq!(server.cached_versions().await, ["acme/crates/Serde@1.0.0"]);

    let publish = server
        .http
        .put(format!("{}/cargo/acme/crates/api/v1/crates/new", server.base))
        .header("authorization", &token)
        .body(vec![0u8; 8])
        .send()
        .await
        .unwrap();
    assert_eq!(publish.status(), StatusCode::FORBIDDEN);

    server.proxy("fresh", "cargo", json!({ "url": fake.base, "ttl": "0" })).await;
    let fresh = "/cargo/acme/fresh/index/se/rd/serde";
    assert_eq!(cache_status(&server.get(fresh, &token, &[]).await), "miss");
    assert_eq!(cache_status(&server.get(fresh, &token, &[]).await), "revalidated");
    fake.down(true);
    let response = server.get(fresh, &token, &[]).await;
    assert_eq!((response.status(), cache_status(&response)), (StatusCode::OK, "stale"));
    assert_eq!(response.text().await.unwrap(), lines);
    assert_eq!(server.get("/cargo/acme/fresh/index/to/ki/tokio", &token, &[]).await.status(), StatusCode::BAD_GATEWAY);
    // Cached crates still download while the upstream is down.
    assert_eq!(server.get(download, &token, &[]).await.bytes().await.unwrap(), good);
    fake.down(false);
}

#[tokio::test]
async fn maven_pull_through() {
    let fake = Fake::start(None).await;
    let server = start().await;
    server.proxy("central", "maven", json!({ "url": format!("{}/maven2", fake.base), "ttl": "1h" })).await;
    let token = server.token().await;
    let sha1 = |data: &[u8]| hex::encode(Sha1::digest(data));
    let (jar, pom, bad) = (b"a jar".as_slice(), b"<project/>".as_slice(), b"a tampered jar".as_slice());
    let dir = "/maven2/org/example/lib";
    let metadata = "<metadata><groupId>org.example</groupId><artifactId>lib</artifactId></metadata>";
    fake.put(&format!("{dir}/maven-metadata.xml"), "text/xml", metadata);
    fake.put(&format!("{dir}/1.0/lib-1.0.jar"), "application/java-archive", jar.to_vec());
    // Central's checksum files sometimes carry the file name after the hash.
    fake.put(&format!("{dir}/1.0/lib-1.0.jar.sha1"), "text/plain", format!("{}  lib-1.0.jar", sha1(jar)));
    fake.put(&format!("{dir}/1.0/lib-1.0.pom"), "text/xml", pom.to_vec());
    fake.put(&format!("{dir}/1.0/lib-1.0.pom.sha1"), "text/plain", sha1(pom));
    fake.put(&format!("{dir}/1.1/lib-1.1.jar"), "application/java-archive", bad.to_vec());
    fake.put(&format!("{dir}/1.1/lib-1.1.jar.sha1"), "text/plain", sha1(b"the real jar"));
    // Published SHA-256s are checked too, and a file without any checksum is never cached.
    fake.put(&format!("{dir}/1.2/lib-1.2.jar"), "application/java-archive", jar.to_vec());
    fake.put(&format!("{dir}/1.2/lib-1.2.jar.sha1"), "text/plain", sha1(jar));
    fake.put(&format!("{dir}/1.2/lib-1.2.jar.sha256"), "text/plain", sha256(b"something else")[7..].to_owned());
    fake.put(&format!("{dir}/1.3/lib-1.3.jar"), "application/java-archive", jar.to_vec());
    let big = vec![7u8; (1 << 20) + 1];
    fake.put(&format!("{dir}/1.4/lib-1.4.jar"), "application/java-archive", big.clone());
    fake.put(&format!("{dir}/1.4/lib-1.4.jar.sha1"), "text/plain", sha1(&big));

    let local = "/maven/acme/central/org/example/lib";
    let response = server.get(&format!("{local}/maven-metadata.xml"), &token, &[]).await;
    assert_eq!((response.status(), cache_status(&response)), (StatusCode::OK, "miss"));
    assert_eq!(response.text().await.unwrap(), metadata);
    let response = server.get(&format!("{local}/maven-metadata.xml.sha1"), &token, &[]).await;
    assert_eq!(cache_status(&response), "hit");
    assert_eq!(response.text().await.unwrap(), sha1(metadata.as_bytes()));
    assert_eq!(fake.hits("GET /maven2/org/example/lib/maven-metadata.xml"), 1);

    let path = format!("{local}/1.0/lib-1.0.jar");
    for (status, body) in server.shared_fetch(&fake, &path, &token, 6).await {
        assert_eq!((status, body.as_ref()), (StatusCode::OK, jar));
    }
    let response = server.get(&path, &token, &[]).await;
    assert_eq!(cache_status(&response), "hit");
    assert_eq!(response.bytes().await.unwrap(), jar);
    assert_eq!(fake.hits("GET /maven2/org/example/lib/1.0/lib-1.0.jar"), 1);
    let response = server.get(&format!("{path}.sha256"), &token, &[]).await;
    assert_eq!(response.text().await.unwrap(), &sha256(jar)[7..], "cached files have every checksum");
    assert_eq!(server.get(&format!("{local}/1.0/lib-1.0.pom"), &token, &[]).await.bytes().await.unwrap(), pom);
    assert!(!server.arrives_whole(&format!("{local}/1.1/lib-1.1.jar"), &token).await);
    assert!(!server.arrives_whole(&format!("{local}/1.2/lib-1.2.jar"), &token).await, "a wrong SHA-256 is refused");
    let unverifiable = server.get(&format!("{local}/1.3/lib-1.3.jar"), &token, &[]).await;
    assert_eq!(unverifiable.status(), StatusCode::BAD_GATEWAY, "no checksum, no cache");
    let too_big = server.get(&format!("{local}/1.4/lib-1.4.jar"), &token, &[]).await;
    assert_eq!(too_big.status(), StatusCode::BAD_GATEWAY, "files over CARRACK_MAVEN_FILE_LIMIT are refused");
    // Encoded traversal is refused before any lookup (tests/maven.rs sends it raw); a dotted group segment would be
    // another spelling of a group upstream.
    let dotted = "/maven/acme/central/org.example/lib/maven-metadata.xml";
    assert_eq!(server.get(dotted, &token, &[]).await.status(), StatusCode::BAD_REQUEST);
    assert!(
        fake.state
            .hits
            .lock()
            .unwrap()
            .keys()
            .all(|k| !k.contains("..") && !k.contains("%2") && !k.contains("org.example")),
        "invalid paths never reach the upstream"
    );
    assert_eq!(server.get(&format!("{local}/2.0/lib-2.0.jar"), &token, &[]).await.status(), StatusCode::NOT_FOUND);
    assert_eq!(server.cached_versions().await, ["acme/central/org.example:lib@1.0"]);
    let versions = server
        .api(Method::GET, "/api/v1/orgs/acme/registries/central/packages/org.example:lib/versions", json!(null))
        .await;
    let files = &versions[0]["metadata"]["files"];
    assert_eq!(files.as_object().unwrap().len(), 2, "{versions}");
    assert_eq!(versions[0]["total_size"], json!(jar.len() + pom.len()), "{versions}");

    let deploy = server.http.put(format!("{}{local}/3.0/lib-3.0.jar", server.base)).bearer_auth(&token).body("x");
    assert_eq!(deploy.send().await.unwrap().status(), StatusCode::FORBIDDEN, "caches take no deploys");

    // The upstream goes down: cached metadata is served stale, and an
    // artifact with none cached gets metadata built from the cached versions.
    server.proxy("fresh", "maven", json!({ "url": format!("{}/maven2", fake.base), "ttl": "0" })).await;
    let fresh = "/maven/acme/fresh/org/example/lib";
    assert_eq!(server.get(&format!("{fresh}/1.0/lib-1.0.jar"), &token, &[]).await.bytes().await.unwrap(), jar);
    assert_eq!(cache_status(&server.get(&format!("{local}/maven-metadata.xml"), &token, &[]).await), "hit");
    fake.down(true);
    let response = server.get(&format!("{fresh}/maven-metadata.xml"), &token, &[]).await;
    assert_eq!((response.status(), cache_status(&response)), (StatusCode::OK, "stale"));
    assert!(response.text().await.unwrap().contains("<release>1.0</release>"));
    assert_eq!(server.get(&format!("{fresh}/1.0/lib-1.0.jar"), &token, &[]).await.bytes().await.unwrap(), jar);
    assert_eq!(server.get(&format!("{fresh}/1.1/lib-1.1.jar"), &token, &[]).await.status(), StatusCode::BAD_GATEWAY);
    fake.down(false);
}

/// The first client receives fetched content as it arrives, but never all of
/// it before it verifies, even when the upstream's body ends in an empty chunk.
#[tokio::test]
async fn unverified_content_never_arrives_whole() {
    use carrack_core::{
        Error,
        digest::Algorithm,
        upstream::{Fetched, Source, fetch_blob},
    };
    use futures::StreamExt;

    let server = start().await;
    for (key, verifies) in [("good", true), ("bad", false)] {
        let chunks = [Bytes::from_static(b"first "), Bytes::from_static(b"last"), Bytes::new()];
        let open = move || async move {
            let body = futures::stream::iter(chunks.map(Ok::<_, Error>)).boxed();
            Ok(Source { size: Some(10), body })
        };
        let check = move |_: &carrack_core::Digest, _: u64| match verifies {
            true => Ok(()),
            false => Err(Error::upstream("does not verify")),
        };
        let fetched =
            fetch_blob(&server.carrack, key.to_owned(), Algorithm::Sha256, open, check, |_, _| async { Ok(()) }).await;
        let Ok(Fetched::Streaming { body, .. }) = fetched else { panic!("{key}: the first request streams") };
        let received: Vec<Result<Bytes, Error>> = body.collect().await;
        let bytes: Vec<u8> = received.iter().filter_map(|c| c.as_ref().ok()).flat_map(|c| c.to_vec()).collect();
        if verifies {
            assert_eq!(bytes, b"first last");
            assert!(received.iter().all(Result::is_ok));
        } else {
            assert_eq!(bytes, b"first ", "the last chunk waits for verification");
            assert!(received.last().unwrap().is_err());
        }
    }
}

#[tokio::test]
async fn npm_pull_through_versions_search_and_audits() {
    let fake = Fake::start(None).await;
    let server = start().await;
    server.proxy("npmjs", "npm", json!({ "url": fake.base, "ttl": "1h" })).await;
    let token = server.token().await;
    let one = b"tarball one".as_slice();
    let doc = packument(&fake, "left-pad", &[("1.0.0", one, json!({ "integrity": integrity(one) }))]);
    fake.put("/left-pad", "application/json", doc.to_string());

    let response = server.get("/npm/acme/npmjs/left-pad/latest", &token, &[]).await;
    assert_eq!(response.status(), StatusCode::OK);
    let manifest: Value = response.json().await.unwrap();
    assert_eq!(manifest["version"], "1.0.0");
    assert_eq!(manifest["dist"]["tarball"], format!("{}/npm/acme/npmjs/left-pad/-/left-pad-1.0.0.tgz", server.base));
    assert_eq!(server.get("/npm/acme/npmjs/left-pad/9.9.9", &token, &[]).await.status(), StatusCode::NOT_FOUND);

    let results = json!({
        "objects": [{ "package": { "name": "left-pad", "version": "1.0.0" } }, { "package": { "name": "secret" } }],
        "total": 2,
        "time": "now",
    });
    fake.put("/-/v1/search", "application/json", results.to_string());
    let body =
        json!({ "name": "narrow", "grants": [{ "registries": "npmjs", "packages": "left-*", "actions": ["read"] }] });
    let narrow =
        server.api(Method::POST, "/api/v1/orgs/acme/tokens", body).await["secret"].as_str().unwrap().to_owned();
    let response = server.get("/npm/acme/npmjs/-/v1/search?text=pad&size=5", &narrow, &[]).await;
    assert_eq!(response.status(), StatusCode::OK);
    let found: Value = response.json().await.unwrap();
    assert_eq!(found["objects"], json!([{ "package": { "name": "left-pad", "version": "1.0.0" } }]));
    assert_eq!(fake.hits("GET /-/v1/search"), 1);

    let advisories = json!({ "left-pad": [{ "id": 1, "severity": "high", "vulnerable_versions": "<2.0.0" }] });
    fake.put("/-/npm/v1/security/advisories/bulk", "application/json", advisories.to_string());
    let response = server
        .http
        .post(format!("{}/npm/acme/npmjs/-/npm/v1/security/advisories/bulk", server.base))
        .bearer_auth(&token)
        .header("content-type", "application/json")
        .body(json!({ "left-pad": ["1.0.0"] }).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.json::<Value>().await.unwrap(), advisories);
    assert_eq!(fake.hits("POST /-/npm/v1/security/advisories/bulk"), 1);
}

#[tokio::test]
async fn pypi_pull_through() {
    let server = start().await;
    let fake = Fake::start(None).await;
    let good = b"a wheel".as_slice();
    let metadata = b"Metadata-Version: 2.1\nName: demo\nVersion: 1.0\n".as_slice();
    let huge = vec![b'x'; (16 << 20) + 1];
    let page = json!({
        "meta": { "api-version": "1.1" },
        "name": "demo",
        "files": [
            {
                "filename": "demo-1.0-py3-none-any.whl",
                "url": "../../files/demo-1.0-py3-none-any.whl",
                "hashes": { "sha256": &sha256(good)[7..] },
                "requires-python": ">=3.8",
                "core-metadata": { "sha256": &sha256(metadata)[7..] },
                "yanked": false,
                "size": good.len(),
            },
            {
                "filename": "demo-1.1.tar.gz",
                "url": format!("{}/files/demo-1.1.tar.gz", fake.base),
                "hashes": { "sha256": &sha256(b"what the index promised")[7..] },
                "yanked": "bad release",
            },
            {
                "filename": "demo-1.2-py3-none-any.whl",
                "url": "/files/demo-1.2-py3-none-any.whl",
                "hashes": { "sha256": &sha256(good)[7..] },
                "core-metadata": true,
            },
            {
                "filename": "demo-1.3-py3-none-any.whl",
                "url": "/files/demo-1.3-py3-none-any.whl",
                "hashes": { "sha256": &sha256(good)[7..] },
                "core-metadata": { "sha256": &sha256(b"other metadata")[7..] },
            },
            {
                "filename": "demo-1.4.tar.gz",
                "url": "/files/demo-1.4.tar.gz",
                "hashes": { "sha256": &sha256(good)[7..] },
                "size": 3,
            },
            {
                "filename": "demo-1.5-py3-none-any.whl",
                "url": "/files/demo-1.5-py3-none-any.whl",
                "hashes": { "sha256": &sha256(good)[7..] },
                "core-metadata": { "sha256": &sha256(&huge)[7..] },
            },
        ],
    })
    .to_string();
    fake.put("/simple/demo/", "application/vnd.pypi.simple.v1+json", page);
    fake.put("/files/demo-1.0-py3-none-any.whl", "application/octet-stream", good.to_vec());
    fake.put("/files/demo-1.0-py3-none-any.whl.metadata", "application/octet-stream", metadata.to_vec());
    fake.put("/files/demo-1.1.tar.gz", "application/octet-stream", b"something else".to_vec());
    fake.put("/files/demo-1.2-py3-none-any.whl.metadata", "application/octet-stream", metadata.to_vec());
    fake.put("/files/demo-1.3-py3-none-any.whl.metadata", "application/octet-stream", metadata.to_vec());
    fake.put("/files/demo-1.4.tar.gz", "application/octet-stream", good.to_vec());
    fake.put("/files/demo-1.5-py3-none-any.whl.metadata", "application/octet-stream", huge.clone());
    server.proxy("pypi", "pypi", json!({ "url": format!("{}/simple", fake.base), "ttl": "1h" })).await;
    let token = server.token().await;
    let json = [("accept", "application/vnd.pypi.simple.v1+json")];

    let response = server.get("/pypi/acme/pypi/simple/Demo/", &token, &json).await;
    assert_eq!((response.status(), cache_status(&response)), (StatusCode::OK, "miss"));
    let body: Value = response.json().await.unwrap();
    let files = format!("{}/pypi/acme/pypi/files/demo", server.base);
    assert_eq!(body["files"][0]["url"], format!("{files}/demo-1.0-py3-none-any.whl"));
    assert_eq!(body["files"][0]["requires-python"], ">=3.8");
    assert_eq!(body["files"][1]["yanked"], "bad release");
    assert_eq!(body["versions"], json!(["1.0", "1.1", "1.2", "1.3", "1.4", "1.5"]));
    assert_eq!(body["files"][2]["core-metadata"], false, "metadata without a hash is not offered");
    let html = server.get("/pypi/acme/pypi/simple/demo/", &token, &[]).await;
    assert_eq!(cache_status(&html), "hit");
    assert!(html.text().await.unwrap().contains(r#"data-yanked="bad release">demo-1.1.tar.gz</a>"#));
    assert_eq!(fake.hits("GET /simple/demo/"), 1);
    assert_eq!(server.get("/pypi/acme/pypi/simple/nothing/", &token, &[]).await.status(), StatusCode::NOT_FOUND);

    let metadata_path = "/pypi/acme/pypi/files/demo/demo-1.0-py3-none-any.whl.metadata";
    assert_eq!(server.get(metadata_path, &token, &[]).await.bytes().await.unwrap(), metadata);
    assert_eq!(server.get(metadata_path, &token, &[]).await.bytes().await.unwrap(), metadata);
    assert_eq!(fake.hits("GET /files/demo-1.0-py3-none-any.whl.metadata"), 1);
    let files_path = "/pypi/acme/pypi/files/demo";
    let unhashed = server.get(&format!("{files_path}/demo-1.2-py3-none-any.whl.metadata"), &token, &[]).await;
    assert_eq!(unhashed.status(), StatusCode::NOT_FOUND);
    assert_eq!(fake.hits("GET /files/demo-1.2-py3-none-any.whl.metadata"), 0);
    let mismatched = format!("{files_path}/demo-1.3-py3-none-any.whl.metadata");
    assert!(!server.arrives_whole(&mismatched, &token).await);
    assert!(!server.arrives_whole(&mismatched, &token).await);
    assert_eq!(
        fake.hits("GET /files/demo-1.3-py3-none-any.whl.metadata"),
        2,
        "metadata that does not verify is not cached"
    );
    assert!(
        !server.arrives_whole(&format!("{files_path}/demo-1.5-py3-none-any.whl.metadata"), &token).await,
        "metadata is capped"
    );
    assert!(
        !server.arrives_whole(&format!("{files_path}/demo-1.4.tar.gz"), &token).await,
        "the page's size is enforced"
    );
    for path in [
        "/pypi/acme/pypi/simple/%252e%252e%2F/",
        "/pypi/acme/pypi/files/%252e%252e%2F/x.whl",
        "/pypi/acme/pypi/simple/a%2F..%2F..%2Fx/",
    ] {
        assert_eq!(server.get(path, &token, &[]).await.status(), StatusCode::NOT_FOUND, "{path}");
    }
    let hits = fake.state.hits.lock().unwrap().clone();
    assert!(
        hits.keys().all(|k| !k.contains("%2") && !k.contains("..")),
        "nothing but a project name reaches the upstream: {hits:?}"
    );

    let download = "/pypi/acme/pypi/files/demo/demo-1.0-py3-none-any.whl";
    for (status, body) in server.shared_fetch(&fake, download, &token, 6).await {
        assert_eq!((status, body.as_ref()), (StatusCode::OK, good));
    }
    assert_eq!(server.get(download, &token, &[]).await.bytes().await.unwrap(), good);
    assert_eq!(fake.hits("GET /files/demo-1.0-py3-none-any.whl"), 1);
    let tampered = "/pypi/acme/pypi/files/demo/demo-1.1.tar.gz";
    assert!(!server.arrives_whole(tampered, &token).await);
    assert!(!server.arrives_whole(tampered, &token).await);
    assert_eq!(fake.hits("GET /files/demo-1.1.tar.gz"), 2, "refused files are not cached");
    assert_eq!(
        server.cached_versions().await,
        ["acme/pypi/demo@demo-1.0-py3-none-any.whl"],
        "refused files are not recorded"
    );

    let upload = server
        .http
        .post(format!("{}/pypi/acme/pypi/legacy/", server.base))
        .basic_auth("__token__", Some(&token))
        .body("x")
        .send()
        .await
        .unwrap();
    assert_eq!(upload.status(), StatusCode::FORBIDDEN);

    // With the upstream down, a fresh cache lists the files it has.
    server.proxy("fresh", "pypi", json!({ "url": format!("{}/simple", fake.base), "ttl": "0" })).await;
    let fresh = "/pypi/acme/fresh/files/demo/demo-1.0-py3-none-any.whl";
    assert_eq!(server.get(fresh, &token, &[]).await.bytes().await.unwrap(), good);
    fake.down(true);
    let response = server.get("/pypi/acme/fresh/simple/demo/", &token, &json).await;
    assert_eq!((response.status(), cache_status(&response)), (StatusCode::OK, "stale"));
    assert_eq!(server.get(fresh, &token, &[]).await.bytes().await.unwrap(), good);
    assert_eq!(server.get("/pypi/acme/fresh/simple/other/", &token, &[]).await.status(), StatusCode::BAD_GATEWAY);
    fake.down(false);
}

/// `document_within` refuses an upstream document past its limit, by
/// `Content-Length` or while it streams, and keeps nothing.
#[tokio::test]
async fn documents_within_a_limit() {
    let server = start().await;
    let fake = Fake::start(None).await;
    fake.put("/small", "text/plain", b"0123456789".to_vec());
    fake.put("/large", "text/plain", b"0123456789A".to_vec());
    server.proxy("docs", "pypi", json!({ "url": fake.base, "ttl": "1h" })).await;
    let org = server.carrack.meta.org_by_slug("acme").await.unwrap().unwrap();
    let registry = server.carrack.meta.registry(&org.id, "docs").await.unwrap().unwrap();
    let fetch = |path: &'static str| {
        let url = format!("{}{path}", fake.base);
        carrack_core::upstream::document_within(&server.carrack, &registry, path, 10, move |http| {
            http.get(&url).map_err(carrack_core::Error::upstream)
        })
    };
    let small = fetch("/small").await.unwrap().unwrap();
    assert_eq!(small.body.as_ref(), b"0123456789");
    let large = fetch("/large").await;
    assert!(
        matches!(large, Err(carrack_core::Error::Upstream(ref m)) if m.contains("larger than 10 bytes")),
        "{:?}",
        large.err()
    );
    assert!(server.carrack.meta.upstream_entry(&registry.id, "/large").await.unwrap().is_none());
}
