//! An in-process Carrack for the fuzz targets that go through the real HTTP handlers: Turso metadata in a temporary
//! directory, an in-memory bucket, the router `carrack_server::app` serves, and a stub upstream on loopback for the
//! pull-through caches. Requests run on one current-thread runtime, so a fuzz input is one deterministic exchange.
//!
//! The org `acme` has a hosted OCI (`containers`), npm (`js`), and cargo (`crates`) registry, each holding a
//! seeded package, and an OCI (`hub`), npm (`npmjs`), and cargo (`cratesio`) pull-through cache of the stub with
//! a zero TTL, so every read revalidates.

use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Arc, Mutex, OnceLock},
};

use axum::{
    Router,
    body::{Body, to_bytes},
    extract::{ConnectInfo, Request, State},
    http::{HeaderMap, Method, StatusCode, header},
    response::Response,
};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use bytes::Bytes;
use carrack_core::{
    Carrack,
    blob::{BlobStore, Bucket},
    outbound::Policy,
    service::CarrackConfig,
};
use carrack_meta_turso::TursoMeta;
use object_store::memory::InMemory;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256, Sha512};
use tempfile::TempDir;
use tower::ServiceExt as _;

/// What the fuzz targets' requests see.
pub struct Harness {
    runtime: tokio::runtime::Runtime,
    app: Router,
    /// The bootstrap instance administrator token.
    pub admin: String,
    /// The stub upstream's base URL (`http://127.0.0.1:<port>`).
    pub upstream_base: String,
    upstream: Arc<Mutex<Upstream>>,
    _dir: TempDir,
}

/// One answer per path; anything else is a 404. A `401` entry answers with its body as the
/// `WWW-Authenticate` challenge.
#[derive(Default)]
struct Upstream {
    files: HashMap<String, (StatusCode, String, Bytes)>,
}

/// The two blobs every seeded and fuzzed manifest may refer to.
pub const CONFIG_BLOB: &[u8] = b"{\"architecture\":\"amd64\",\"os\":\"linux\"}";
pub const LAYER_BLOB: &[u8] = b"fuzz layer";

pub fn sha256(data: &[u8]) -> String {
    format!("sha256:{}", hex(&Sha256::digest(data)))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn harness() -> &'static Harness {
    static HARNESS: OnceLock<Harness> = OnceLock::new();
    HARNESS.get_or_init(Harness::start)
}

impl Harness {
    fn start() -> Self {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("a runtime");
        let dir = tempfile::tempdir().expect("a temporary directory");
        let upstream = Arc::new(Mutex::new(Upstream::default()));
        let (app, admin, upstream_base) = runtime.block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("a loopback port");
            let upstream_base = format!("http://{}", listener.local_addr().expect("its address"));
            let stub = Router::new().fallback(serve_upstream).with_state(upstream.clone());
            tokio::spawn(async move { axum::serve(listener, stub).await.expect("the stub upstream") });

            let meta = TursoMeta::open(dir.path().join("meta.db")).await.expect("Turso metadata");
            let blobs = BlobStore::new(Bucket::new(Arc::new(InMemory::new()), ""));
            let config =
                CarrackConfig { public_url: "http://carrack.test".parse().expect("a URL"), trust_proxy_headers: false };
            let carrack = Carrack::new(Arc::new(meta), blobs, config)
                .await
                .expect("Carrack")
                .with_outbound(Policy::new(vec!["127.0.0.1/32".parse().expect("a range")]));
            let admin = carrack_core::auth::generate_token().2;
            carrack.ensure_bootstrap_token(&admin).await.expect("the bootstrap token");
            (carrack_server::app(Arc::new(carrack)), admin, upstream_base)
        });
        let harness = Self { runtime, app, admin, upstream_base, upstream, _dir: dir };
        harness.seed();
        harness
    }

    fn seed(&self) {
        let api = |path: &str, body: Value| {
            let request = self.request(Method::POST, path).header(header::CONTENT_TYPE, "application/json");
            let (status, _, body) = self.send(request.body(Body::from(body.to_string())).expect("a request"));
            assert!(status.is_success(), "{path}: {status} {}", String::from_utf8_lossy(&body));
        };
        api("/api/v1/orgs", json!({ "slug": "acme" }));
        for (slug, format) in [("containers", "oci"), ("js", "npm"), ("crates", "cargo")] {
            api("/api/v1/orgs/acme/registries", json!({ "slug": slug, "format": format }));
        }
        for (slug, format) in [("hub", "oci"), ("npmjs", "npm"), ("cratesio", "cargo")] {
            let upstream = json!({ "url": self.upstream_base, "ttl": "0" });
            api("/api/v1/orgs/acme/registries", json!({ "slug": slug, "format": format, "upstream": upstream }));
        }

        for blob in [CONFIG_BLOB, LAYER_BLOB] {
            let path = format!("/v2/acme/containers/app/blobs/uploads/?digest={}", sha256(blob));
            let (status, ..) = self.send(self.request(Method::POST, &path).body(Body::from(blob)).expect("a request"));
            assert_eq!(status, StatusCode::CREATED, "seeding a blob");
        }
        let manifest = oci_manifest();
        let request = self
            .request(Method::PUT, "/v2/acme/containers/app/manifests/v1")
            .header(header::CONTENT_TYPE, "application/vnd.oci.image.manifest.v1+json")
            .body(Body::from(manifest))
            .expect("a request");
        assert_eq!(self.send(request).0, StatusCode::CREATED, "seeding a manifest");

        let request = self
            .request(Method::PUT, "/npm/acme/js/seeded")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(npm_publish("seeded", "1.0.0", b"seeded tarball").to_string()))
            .expect("a request");
        assert_eq!(self.send(request).0, StatusCode::CREATED, "seeding an npm package");

        let request = self
            .request(Method::PUT, "/cargo/acme/crates/api/v1/crates/new")
            .body(Body::from(cargo_publish(&cargo_metadata("seeded", "1.0.0"), b"seeded crate")))
            .expect("a request");
        assert_eq!(self.send(request).0, StatusCode::OK, "seeding a crate");
    }

    /// A request with the administrator token.
    pub fn request(&self, method: Method, path: &str) -> axum::http::request::Builder {
        Request::builder().method(method).uri(path).header(header::AUTHORIZATION, format!("Bearer {}", self.admin))
    }

    /// Serves one request and reads its whole response. A body that fails midway (a proxied blob that does not
    /// verify is cut off) reads as empty.
    pub fn send(&self, mut request: Request) -> (StatusCode, HeaderMap, Bytes) {
        request.extensions_mut().insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
        self.runtime.block_on(async {
            let response = self.app.clone().oneshot(request).await.expect("the router is infallible");
            let (parts, body) = response.into_parts();
            (parts.status, parts.headers, to_bytes(body, 256 << 20).await.unwrap_or_default())
        })
    }

    /// Sets what the stub upstream answers for `path`; `content_type` names the challenge for a 401.
    pub fn upstream(&self, path: &str, status: StatusCode, content_type: &str, body: impl Into<Bytes>) {
        let mut upstream = self.upstream.lock().expect("the stub's state");
        upstream.files.insert(path.to_owned(), (status, content_type.to_owned(), body.into()));
    }

    pub fn clear_upstream(&self) {
        self.upstream.lock().expect("the stub's state").files.clear();
    }
}

async fn serve_upstream(State(state): State<Arc<Mutex<Upstream>>>, request: Request) -> Response {
    let path = request.uri().path().to_owned();
    let answer = state.lock().expect("the stub's state").files.get(&path).cloned();
    let Some((status, content_type, body)) = answer else {
        return Response::builder().status(StatusCode::NOT_FOUND).body(Body::empty()).expect("a response");
    };
    let mut response = Response::builder().status(status);
    if status == StatusCode::UNAUTHORIZED {
        response = response.header(header::WWW_AUTHENTICATE, content_type);
    } else {
        response = response
            .header(header::CONTENT_TYPE, content_type)
            .header("docker-content-digest", sha256(&body))
            .header(header::CONTENT_LENGTH, body.len());
    }
    let body = if request.method() == Method::HEAD { Body::empty() } else { Body::from(body) };
    response.body(body).unwrap_or_else(|_| Response::new(Body::empty()))
}

/// An image manifest of the seeded config and layer.
pub fn oci_manifest() -> String {
    json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": { "mediaType": "application/vnd.oci.image.config.v1+json", "digest": sha256(CONFIG_BLOB),
                    "size": CONFIG_BLOB.len() },
        "layers": [{ "mediaType": "application/vnd.oci.image.layer.v1.tar", "digest": sha256(LAYER_BLOB),
                     "size": LAYER_BLOB.len() }],
    })
    .to_string()
}

/// The document `npm publish` sends for one version.
pub fn npm_publish(name: &str, version: &str, tarball: &[u8]) -> Value {
    let bare = name.rsplit('/').next().unwrap_or(name);
    let integrity = format!("sha512-{}", B64.encode(Sha512::digest(tarball)));
    json!({
        "_id": name,
        "name": name,
        "dist-tags": { "latest": version },
        "versions": { version: { "name": name, "version": version,
                                 "dist": { "integrity": integrity, "tarball": format!("http://x/{bare}-{version}.tgz") } } },
        "_attachments": { format!("{bare}-{version}.tgz"): { "content_type": "application/octet-stream",
                                                            "data": B64.encode(tarball), "length": tarball.len() } },
    })
}

pub fn cargo_metadata(name: &str, version: &str) -> Value {
    json!({ "name": name, "vers": version, "deps": [], "features": {}, "links": null })
}

/// cargo's publish body: the metadata and the `.crate` file, each after its `u32` little-endian length.
pub fn cargo_publish(metadata: &Value, crate_file: &[u8]) -> Vec<u8> {
    frame(&metadata.to_string().into_bytes(), crate_file)
}

pub fn frame(metadata: &[u8], crate_file: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(8 + metadata.len() + crate_file.len());
    body.extend_from_slice(&(metadata.len() as u32).to_le_bytes());
    body.extend_from_slice(metadata);
    body.extend_from_slice(&(crate_file.len() as u32).to_le_bytes());
    body.extend_from_slice(crate_file);
    body
}

/// A crate's path in the sparse index.
pub fn index_path(name: &str) -> String {
    let name = name.to_ascii_lowercase();
    match name.len() {
        0 => String::new(),
        1 => format!("1/{name}"),
        2 => format!("2/{name}"),
        3 => format!("3/{}/{name}", &name[..1]),
        _ => format!("{}/{}/{name}", &name[..2], &name[2..4]),
    }
}
