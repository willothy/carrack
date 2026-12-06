//! Go registries over HTTP: publishing module zips, the GOPROXY endpoints,
//! permissions and tombstones, and a pull-through cache whose go.mod files
//! and zips are checked against a fake checksum database. scripts/go-e2e.sh
//! runs the real go command against proxy.golang.org and sum.golang.org.

use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Arc, Mutex},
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
    audit::AuditQuery,
    blob::{BlobStore, Bucket},
    outbound::Policy,
    service::CarrackConfig,
};
use carrack_go::{GoConfig, SumDb, modzip, sumdb::Verifier, zip};
use ed25519_dalek::{Signer, SigningKey};
use object_store::memory::InMemory;
use reqwest::{Client, Method, StatusCode, header};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

struct Server {
    base: String,
    admin: String,
    http: Client,
    carrack: Arc<Carrack>,
    _meta: Box<dyn std::any::Any + Send + Sync>,
}

async fn start(go: GoConfig) -> Server {
    let (guard, meta) = carrack_meta_tests::fixtures::from_env().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let config = CarrackConfig { public_url: base.parse().unwrap(), trust_proxy_headers: false };
    let blobs = BlobStore::new(Bucket::new(Arc::new(InMemory::new()), ""));
    let carrack = Arc::new(
        Carrack::new(meta, blobs, config)
            .await
            .unwrap()
            .with_outbound(Policy::new(vec!["127.0.0.1/32".parse().unwrap()])),
    );
    let admin = carrack_core::auth::generate_token().2;
    carrack.ensure_bootstrap_token(&admin).await.unwrap();
    let settings = carrack_server::Settings { go, ..Default::default() };
    let app = carrack_server::app_with(carrack.clone(), settings).into_make_service_with_connect_info::<SocketAddr>();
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
        response.json().await.unwrap_or(Value::Null)
    }

    async fn token(&self, actions: Value) -> String {
        let grants = json!([{ "registries": "*", "actions": actions }]);
        let body = self.api(Method::POST, "/api/v1/orgs/acme/tokens", json!({ "name": "t", "grants": grants })).await;
        body["secret"].as_str().unwrap().to_owned()
    }

    /// A request carrying the token the way the go command sends netrc
    /// credentials: Basic, with the token as the password.
    fn go(&self, method: Method, path: &str, token: Option<&str>) -> reqwest::RequestBuilder {
        let request = self.http.request(method, format!("{}/go/acme/{path}", self.base));
        match token {
            Some(token) => request.basic_auth("go", Some(token)),
            None => request,
        }
    }

    async fn fetch(&self, path: &str, token: Option<&str>) -> (StatusCode, String) {
        let response = self.go(Method::GET, path, token).send().await.unwrap();
        (response.status(), response.text().await.unwrap())
    }

    async fn publish(
        &self,
        registry: &str,
        module: &str,
        version: &str,
        zip: Vec<u8>,
        token: &str,
    ) -> (StatusCode, String) {
        let path =
            format!("{registry}/{}/@v/{}.zip", carrack_go::path::escape(module), carrack_go::path::escape(version));
        let response = self.go(Method::PUT, &path, Some(token)).body(zip).send().await.unwrap();
        (response.status(), response.text().await.unwrap())
    }

    async fn actions(&self) -> Vec<String> {
        let org = self.carrack.meta.org_by_slug("acme").await.unwrap().unwrap();
        let query = AuditQuery { org_id: Some(org.id), limit: 1000, ..Default::default() };
        self.carrack.meta.list_audit(&query).await.unwrap().into_iter().map(|e| e.action).collect()
    }
}

fn module_zip(module: &str, version: &str, files: &[(&str, &str)]) -> Vec<u8> {
    let files: Vec<(String, Vec<u8>)> =
        files.iter().map(|(name, body)| (format!("{module}@{version}/{name}"), body.as_bytes().to_vec())).collect();
    zip::write(&files)
}

#[tokio::test]
async fn publish_resolve_and_permissions() {
    let server = start(GoConfig::default()).await;
    server.api(Method::POST, "/api/v1/orgs/acme/registries", json!({ "slug": "mods", "format": "go" })).await;
    let writer = server.token(json!(["read", "write"])).await;
    let reader = server.token(json!(["read"])).await;
    let module = "corp.example/Greet";
    let escaped = "corp.example/!greet";
    let go_mod = "module corp.example/Greet\n\ngo 1.22\n";
    let v1 = module_zip(module, "v1.0.0", &[("go.mod", go_mod), ("greet.go", "package greet\n")]);

    let anonymous = server.go(Method::GET, &format!("mods/{escaped}/@v/list"), None).send().await.unwrap();
    assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(anonymous.headers()[header::WWW_AUTHENTICATE], "Basic realm=\"carrack\"");
    let (status, body) = server.fetch("nope/corp.example/x/@v/list", None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "anonymous callers learn nothing about missing registries: {body}");
    let (status, _) = server.fetch("nope/corp.example/x/@v/list", Some(&reader)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let (status, body) = server.publish("mods", module, "v1.0.0", v1.clone(), &reader).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(body.contains("cannot write"), "{body}");
    let (status, body) = server.publish("mods", module, "v1.0.0", v1.clone(), &writer).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let published: Value = serde_json::from_str(&body).unwrap();
    let hash = modzip::check(module, "v1.0.0", &v1).unwrap().hash;
    assert_eq!(published["go.sum"][0], format!("{module} v1.0.0 {hash}"));
    assert_eq!(published["go.sum"][1], format!("{module} v1.0.0/go.mod {}", modzip::hash_go_mod(go_mod.as_bytes())));
    let (status, _) = server.publish("mods", module, "v1.0.0", v1.clone(), &writer).await;
    assert_eq!(status, StatusCode::OK, "publishing the same zip again is a no-op");
    let other = module_zip(module, "v1.0.0", &[("go.mod", go_mod), ("greet.go", "package greet // changed\n")]);
    let (status, body) = server.publish("mods", module, "v1.0.0", other, &writer).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");

    for (version, zip, problem) in [
        ("v1.1.0", module_zip(module, "v1.0.0", &[("go.mod", go_mod)]), "does not have prefix"),
        ("v1.1.0", module_zip(module, "v1.1.0", &[("go.mod", "module corp.example/other\n")]), "declares module"),
        ("v2.0.0", module_zip(module, "v2.0.0", &[("go.mod", go_mod)]), "should be v0 or v1"),
        ("v1.1", module_zip(module, "v1.1", &[("go.mod", go_mod)]), "canonical"),
        ("v1.1.0", b"not a zip".to_vec(), "not a valid zip"),
    ] {
        let (status, body) = server.publish("mods", module, version, zip, &writer).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{problem}: {body}");
        assert!(body.contains(problem), "{problem}: {body}");
    }

    let retracting = "module corp.example/Greet\n\ngo 1.22\n\nretract v1.0.0 // Broken.\n";
    let v11 = module_zip(module, "v1.1.0", &[("go.mod", retracting), ("greet.go", "package greet\n")]);
    assert_eq!(server.publish("mods", module, "v1.1.0", v11.clone(), &writer).await.0, StatusCode::CREATED);
    let pseudo = "v1.1.1-0.20261205120000-abcdef123456";
    let zip = module_zip(module, pseudo, &[("go.mod", go_mod), ("greet.go", "package greet\n")]);
    assert_eq!(server.publish("mods", module, pseudo, zip, &writer).await.0, StatusCode::CREATED);

    assert_eq!(
        server.fetch(&format!("mods/{escaped}/@v/list"), Some(&reader)).await,
        (StatusCode::OK, "v1.0.0\nv1.1.0\n".into())
    );
    let (status, body) = server.fetch(&format!("mods/{escaped}/@latest"), Some(&reader)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(serde_json::from_str::<Value>(&body).unwrap()["Version"], "v1.1.0");
    let (_, body) = server.fetch(&format!("mods/{escaped}/@v/{pseudo}.info"), Some(&reader)).await;
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["Time"],
        "2026-12-05T12:00:00Z",
        "a pseudo-version's time"
    );
    assert_eq!(
        server.fetch(&format!("mods/{escaped}/@v/v1.1.0.mod"), Some(&reader)).await,
        (StatusCode::OK, retracting.into())
    );
    let zip = server.go(Method::GET, &format!("mods/{escaped}/@v/v1.1.0.zip"), Some(&reader)).send().await.unwrap();
    assert_eq!(zip.status(), StatusCode::OK);
    assert_eq!(zip.bytes().await.unwrap(), Bytes::from(v11));
    let (status, body) = server.fetch("mods/corp.example/!greet/@v/v9.9.9.info", Some(&reader)).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "a module this registry owns never falls through to another proxy");
    assert!(body.contains("owns corp.example/Greet"), "{body}");
    let (status, _) = server.fetch("mods/corp.example/other/@v/v1.0.0.info", Some(&reader)).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "modules it has never seen are 404");
    let (status, _) = server.fetch("mods/corp.example/Greet/@v/list", Some(&reader)).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "paths must be case-encoded");

    let versions = server
        .api(Method::GET, "/api/v1/orgs/acme/registries/mods/packages/corp.example%2FGreet/versions", json!(null))
        .await;
    let v110 = versions.as_array().unwrap().iter().find(|v| v["version"] == "v1.1.0").unwrap();
    assert_eq!(v110["metadata"]["retract"], json!([{ "low": "v1.0.0", "high": "v1.0.0", "rationale": "Broken." }]));
    assert!(v110["total_size"].as_i64().unwrap() > v110["size"].as_i64().unwrap(), "sizes count the go.mod too");

    server
        .api(
            Method::DELETE,
            "/api/v1/orgs/acme/registries/mods/packages/corp.example%2FGreet/versions/v1.0.0",
            json!(null),
        )
        .await;
    let (status, body) = server.fetch(&format!("mods/{escaped}/@v/v1.0.0.info"), Some(&reader)).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(body.contains("was deleted"), "{body}");
    let (status, body) = server.publish("mods", module, "v1.0.0", v1, &writer).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(body.contains("cannot be published again"), "{body}");
    assert_eq!(server.fetch(&format!("mods/{escaped}/@v/list"), Some(&reader)).await.1, "v1.1.0\n");

    let (status, _) = server.fetch("mods/sumdb/sum.golang.org/supported", Some(&reader)).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "hosted registries send the go command to the database itself");
    let actions = server.actions().await;
    assert_eq!(actions.iter().filter(|a| *a == "version.publish").count(), 3);
    assert!(actions.contains(&"version.delete".to_owned()));
}

/// A fake proxy.golang.org and sum.golang.org in one server.
#[derive(Default)]
struct Upstream {
    files: Mutex<HashMap<String, (u16, Bytes)>>,
    hits: Mutex<HashMap<String, usize>>,
}

async fn serve(State(state): State<Arc<Upstream>>, request: Request) -> Response {
    let path = request.uri().path().to_owned();
    *state.hits.lock().unwrap().entry(path.clone()).or_default() += 1;
    let (status, body) =
        state.files.lock().unwrap().get(&path).cloned().unwrap_or((404, Bytes::from("not found: fake")));
    Response::builder().status(AxumStatus::from_u16(status).unwrap()).body(Body::from(body)).unwrap()
}

fn leaf(data: &[u8]) -> [u8; 32] {
    Sha256::new().chain_update([0]).chain_update(data).finalize().into()
}

fn node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    Sha256::new().chain_update([1]).chain_update(left).chain_update(right).finalize().into()
}

/// The RFC 6962 root of `leaves`.
fn root_of(leaves: &[[u8; 32]]) -> [u8; 32] {
    if leaves.len() == 1 {
        return leaves[0];
    }
    let split = 1usize << (usize::BITS - 1 - (leaves.len() - 1).leading_zeros());
    node(&root_of(&leaves[..split]), &root_of(&leaves[split..]))
}

/// A test checksum database's key: its verifier key string and a signer of
/// tree heads over records.
struct TestSumDb {
    key: SigningKey,
    hash: Vec<u8>,
    vkey: String,
}

impl TestSumDb {
    fn new(seed: u8) -> Self {
        let key = SigningKey::from_bytes(&[seed; 32]);
        let mut public = vec![1];
        public.extend_from_slice(key.verifying_key().as_bytes());
        let hash = Sha256::new().chain_update("sum.test").chain_update(b"\n").chain_update(&public).finalize();
        let vkey = format!("sum.test+{}+{}", hex::encode(&hash[..4]), B64.encode(&public));
        Self { key, hash: hash[..4].to_vec(), vkey }
    }

    /// The signed tree head over `records` and the leaf hashes its tiles hold.
    fn sign(&self, records: &[String]) -> (String, Vec<[u8; 32]>) {
        let leaves: Vec<[u8; 32]> = records.iter().map(|r| leaf(r.as_bytes())).collect();
        let tree = format!("go.sum database tree\n{}\n{}\n", records.len(), B64.encode(root_of(&leaves)));
        let mut signature = self.hash.clone();
        signature.extend_from_slice(&self.key.sign(tree.as_bytes()).to_bytes());
        (format!("{tree}\n\u{2014} sum.test {}\n", B64.encode(signature)), leaves)
    }
}

#[tokio::test]
async fn pull_through_cache_verifies_against_the_checksum_database() {
    let upstream = Arc::new(Upstream::default());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fake = format!("http://{}", listener.local_addr().unwrap());
    let app = axum::Router::new().fallback(serve).with_state(upstream.clone());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let put = |path: &str, status: u16, body: Vec<u8>| {
        upstream.files.lock().unwrap().insert(path.to_owned(), (status, Bytes::from(body)));
    };

    // Two modules upstream; the database knows the true contents of both,
    // but the upstream serves a tampered zip for the second.
    let dep_mod = "module example.com/dep\n\ngo 1.21\n";
    let dep = module_zip("example.com/dep", "v1.0.0", &[("go.mod", dep_mod), ("dep.go", "package dep\n")]);
    let evil_mod = "module example.com/evil\n";
    let evil = module_zip("example.com/evil", "v1.0.0", &[("go.mod", evil_mod), ("evil.go", "package evil\n")]);
    let tampered =
        module_zip("example.com/evil", "v1.0.0", &[("go.mod", evil_mod), ("evil.go", "package evil // owned\n")]);
    let record = |module: &str, zip: &[u8], go_mod: &str| {
        let hash = modzip::check(module, "v1.0.0", zip).unwrap().hash;
        format!("{module} v1.0.0 {hash}\n{module} v1.0.0/go.mod {}\n", modzip::hash_go_mod(go_mod.as_bytes()))
    };
    let records = [
        record("example.com/dep", &dep, dep_mod),
        record("example.com/evil", &evil, evil_mod),
        "example.com/other v1.0.0 h1:x\n".to_owned(),
    ];
    let db = TestSumDb::new(3);
    let vkey = db.vkey.clone();
    let (note, leaves) = db.sign(&records);
    for (id, (module, record)) in ["example.com/dep", "example.com/evil"].iter().zip(&records).enumerate() {
        put(&format!("/sumdb/lookup/{module}@v1.0.0"), 200, format!("{id}\n{record}\n{note}").into_bytes());
    }
    put("/sumdb/tile/8/0/000.p/3", 200, leaves.concat());
    put("/sumdb/latest", 200, note.clone().into_bytes());
    for (module, zip, go_mod) in [("example.com/dep", &dep, dep_mod), ("example.com/evil", &tampered, evil_mod)] {
        put(&format!("/proxy/{module}/@v/list"), 200, b"v1.0.0\n".to_vec());
        put(
            &format!("/proxy/{module}/@v/v1.0.0.info"),
            200,
            br#"{"Version":"v1.0.0","Time":"2026-01-02T03:04:05Z"}"#.to_vec(),
        );
        put(&format!("/proxy/{module}/@v/v1.0.0.mod"), 200, go_mod.as_bytes().to_vec());
        put(&format!("/proxy/{module}/@v/v1.0.0.zip"), 200, zip.clone());
    }
    put(
        "/proxy/example.com/gone/@v/list",
        410,
        b"not found: module example.com/gone is retracted from the mirror".to_vec(),
    );

    let go = GoConfig {
        sumdb: Some(SumDb { verifier: Verifier::parse(&vkey).unwrap(), url: format!("{fake}/sumdb").parse().unwrap() }),
        nosumdb: Vec::new(),
        private: vec!["corp.example".to_owned()],
    };
    let server = start(go).await;
    let body = json!({ "slug": "golang", "format": "go", "upstream": { "url": format!("{fake}/proxy"), "ttl": "1h" } });
    server.api(Method::POST, "/api/v1/orgs/acme/registries", body).await;
    server.api(Method::POST, "/api/v1/orgs/acme/registries", json!({ "slug": "mods", "format": "go" })).await;
    let secret = server.token(json!(["read", "write"])).await;
    let token = Some(secret.as_str());

    let list = server.go(Method::GET, "golang/example.com/dep/@v/list", token).send().await.unwrap();
    assert_eq!(list.headers()["x-carrack-cache"], "miss");
    assert_eq!(list.text().await.unwrap(), "v1.0.0\n");
    let (status, body) = server.fetch("golang/example.com/gone/@v/list", token).await;
    assert_eq!(
        (status, body.trim()),
        (StatusCode::NOT_FOUND, format!("not found: {fake}/proxy/example.com/gone/@v/list").as_str())
    );
    let (status, body) = server.fetch("golang/example.com/missing/@v/v1.0.0.info", token).await;
    assert_eq!(
        (status, body.trim()),
        (StatusCode::NOT_FOUND, "not found: fake"),
        "the upstream's message is passed on"
    );

    assert_eq!(server.fetch("golang/example.com/dep/@v/v1.0.0.mod", token).await, (StatusCode::OK, dep_mod.into()));
    assert_eq!(server.fetch("golang/example.com/dep/@v/v1.0.0.mod", token).await.0, StatusCode::OK);
    assert_eq!(upstream.hits.lock().unwrap()["/proxy/example.com/dep/@v/v1.0.0.mod"], 1, ".mod files are kept");
    assert_eq!(upstream.hits.lock().unwrap()["/sumdb/lookup/example.com/dep@v1.0.0"], 1);
    let zip = server.go(Method::GET, "golang/example.com/dep/@v/v1.0.0.zip", token).send().await.unwrap();
    assert_eq!(zip.status(), StatusCode::OK);
    assert_eq!(zip.bytes().await.unwrap(), Bytes::from(dep.clone()));
    let again = server.go(Method::GET, "golang/example.com/dep/@v/v1.0.0.zip", token).send().await.unwrap();
    assert_eq!(again.bytes().await.unwrap(), Bytes::from(dep));
    assert_eq!(upstream.hits.lock().unwrap()["/proxy/example.com/dep/@v/v1.0.0.zip"], 1, "zips become versions");
    let (_, info) = server.fetch("golang/example.com/dep/@v/v1.0.0.info", token).await;
    assert_eq!(serde_json::from_str::<Value>(&info).unwrap()["Time"], "2026-01-02T03:04:05Z");

    // The go.mod verifies; the zip does not, so it is cut off and never cached.
    assert_eq!(server.fetch("golang/example.com/evil/@v/v1.0.0.mod", token).await.0, StatusCode::OK);
    let tampered = server.go(Method::GET, "golang/example.com/evil/@v/v1.0.0.zip", token).send().await;
    let whole = match tampered {
        Ok(response) => response.status() == StatusCode::OK && response.bytes().await.is_ok(),
        Err(_) => false,
    };
    assert!(!whole, "a zip that does not match the checksum database must not arrive whole");
    let package = format!("{}/api/v1/orgs/acme/registries/golang/packages/example.com%2Fevil", server.base);
    let package = server.http.get(package).bearer_auth(&server.admin).send().await.unwrap();
    assert_eq!(package.status(), StatusCode::NOT_FOUND, "nothing unverified is recorded");
    let cached: Vec<String> = server.actions().await.into_iter().filter(|a| a == "version.cache").collect();
    assert_eq!(cached.len(), 1);

    // The database itself, through the cache.
    let (status, _) = server.fetch("golang/sumdb/sum.test/supported", token).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(server.fetch("golang/sumdb/sum.test/latest", token).await, (StatusCode::OK, note));
    assert_eq!(server.fetch("golang/sumdb/sum.golang.org/supported", token).await.0, StatusCode::NOT_FOUND);
    assert_eq!(server.fetch("mods/sumdb/sum.test/supported", token).await.0, StatusCode::NOT_FOUND);
    let supported = server.go(Method::GET, "golang/sumdb/sum.test/supported", token).send().await.unwrap();
    assert_eq!(supported.headers()["x-content-type-options"], "nosniff");

    // CARRACK_GO_PRIVATE: private paths are never asked of the upstream.
    for path in [
        "golang/corp.example/secret/@v/list",
        "golang/corp.example/secret/@v/v1.0.0.info",
        "golang/corp.example/@latest",
    ] {
        let (status, body) = server.fetch(path, token).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}: {body}");
        assert!(body.contains("CARRACK_GO_PRIVATE"), "{body}");
    }
    assert!(upstream.hits.lock().unwrap().keys().all(|path| !path.contains("corp.example")), "nothing private left");

    // The cache remembers the tree head it verified: a larger tree that
    // extends it is accepted, a fork the database signed later is refused.
    let next_mod = "module example.com/next\n";
    let fork_mod = "module example.com/fork\n";
    let next = module_zip("example.com/next", "v1.0.0", &[("go.mod", next_mod)]);
    let fork = module_zip("example.com/fork", "v1.0.0", &[("go.mod", fork_mod)]);
    let mut extended = records.to_vec();
    extended.push(record("example.com/next", &next, next_mod));
    let (extended_note, extended_leaves) = db.sign(&extended);
    put("/sumdb/lookup/example.com/next@v1.0.0", 200, format!("3\n{}\n{extended_note}", extended[3]).into_bytes());
    put("/sumdb/tile/8/0/000.p/4", 200, extended_leaves.concat());
    put("/proxy/example.com/next/@v/v1.0.0.mod", 200, next_mod.as_bytes().to_vec());
    assert_eq!(server.fetch("golang/example.com/next/@v/v1.0.0.mod", token).await, (StatusCode::OK, next_mod.into()));

    let mut forked = records.to_vec();
    forked[2] = record("example.com/fork", &fork, fork_mod);
    forked.push("example.com/padding v1.0.0 h1:y\n".to_owned());
    let (forked_note, forked_leaves) = db.sign(&forked);
    put("/sumdb/lookup/example.com/fork@v1.0.0", 200, format!("2\n{}\n{forked_note}", forked[2]).into_bytes());
    put("/sumdb/tile/8/0/000.p/4", 200, forked_leaves.concat());
    put("/proxy/example.com/fork/@v/v1.0.0.mod", 200, fork_mod.as_bytes().to_vec());
    let (status, body) = server.fetch("golang/example.com/fork/@v/v1.0.0.mod", token).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{body}");
    assert!(body.contains("inconsistent"), "{body}");

    // A shorter fork, which the stored tree must contain as a prefix, is refused too.
    let short: Vec<String> = vec![records[0].clone(), record("example.com/fork", &fork, fork_mod)];
    let (short_note, short_leaves) = db.sign(&short);
    put("/sumdb/lookup/example.com/fork@v1.0.0", 200, format!("1\n{}\n{short_note}", short[1]).into_bytes());
    put("/sumdb/tile/8/0/000.p/2", 200, short_leaves.concat());
    put("/sumdb/tile/8/0/000.p/4", 200, extended_leaves.concat());
    let (status, body) = server.fetch("golang/example.com/fork/@v/v1.0.0.mod", token).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{body}");
    assert!(body.contains("inconsistent"), "{body}");
    let (status, body) = server.publish("golang", "example.com/dep", "v1.0.1", Vec::new(), &secret).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(body.contains("read-only pull-through cache"), "{body}");
}

/// Sends a PUT announcing a 400 MiB body, writes 1 KiB of it, and returns the
/// status line: a server that read the body before checking credentials
/// would never answer.
async fn put_without_body(base: &str, path: &str, authorization: Option<String>) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::TcpStream::connect(base.trim_start_matches("http://")).await.unwrap();
    let authorization = authorization.map(|a| format!("Authorization: {a}\r\n")).unwrap_or_default();
    let head = format!("PUT {path} HTTP/1.1\r\nHost: carrack\r\nContent-Length: {}\r\n{authorization}\r\n", 400 << 20);
    stream.write_all(head.as_bytes()).await.unwrap();
    stream.write_all(&[0; 1024]).await.unwrap();
    let mut response = Vec::new();
    let read = async {
        let mut buf = [0; 1024];
        while !response.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = stream.read(&mut buf).await.unwrap();
            assert!(n > 0, "the connection closed without a response");
            response.extend_from_slice(&buf[..n]);
        }
    };
    tokio::time::timeout(std::time::Duration::from_secs(10), read).await.expect("refused without reading the body");
    String::from_utf8_lossy(&response).lines().next().unwrap().to_owned()
}

#[tokio::test]
async fn publishes_are_refused_before_their_body_is_read() {
    let server = start(GoConfig::default()).await;
    server.api(Method::POST, "/api/v1/orgs/acme/registries", json!({ "slug": "mods", "format": "go" })).await;
    let reader = server.token(json!(["read"])).await;
    let basic = |token: &str| Some(format!("Basic {}", B64.encode(format!("go:{token}"))));
    for (path, authorization, status) in [
        ("/go/acme/mods/corp.example/m/@v/v1.0.0.zip", None, "401"),
        ("/go/acme/mods/corp.example/m/@v/v1.0.0.zip", basic(&reader), "403"),
        ("/go/acme/mods/corp.example/m/@v/v1.0.0.zip", basic("cky_bogus"), "401"),
        ("/go/acme/nope/corp.example/m/@v/v1.0.0.zip", None, "401"),
        ("/go/acme/mods/corp.example/m/@v/..%2fx.zip", basic(&reader), "400"),
    ] {
        let line = put_without_body(&server.base, path, authorization).await;
        assert!(line.starts_with(&format!("HTTP/1.1 {status}")), "{path}: {line}");
    }
}

#[tokio::test]
async fn names_are_validated_before_any_lookup_or_upstream_request() {
    let upstream = Arc::new(Upstream::default());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fake = format!("http://{}", listener.local_addr().unwrap());
    let app = axum::Router::new().fallback(serve).with_state(upstream.clone());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let mut public = vec![1];
    public.extend_from_slice(SigningKey::from_bytes(&[5; 32]).verifying_key().as_bytes());
    let hash = Sha256::new().chain_update("sum.test").chain_update(b"\n").chain_update(&public).finalize();
    let vkey = format!("sum.test+{}+{}", hex::encode(&hash[..4]), B64.encode(&public));
    let go = GoConfig {
        sumdb: Some(SumDb { verifier: Verifier::parse(&vkey).unwrap(), url: format!("{fake}/sumdb").parse().unwrap() }),
        nosumdb: Vec::new(),
        private: Vec::new(),
    };
    let server = start(go).await;
    let body = json!({ "slug": "golang", "format": "go", "upstream": { "url": format!("{fake}/proxy") } });
    server.api(Method::POST, "/api/v1/orgs/acme/registries", body).await;
    server.api(Method::POST, "/api/v1/orgs/acme/registries", json!({ "slug": "mods", "format": "go" })).await;
    let token = server.token(json!(["read", "write"])).await;

    for path in [
        "golang/rsc.io/quote/@v/..%2f..%2fadmin.info",
        "golang/rsc.io/quote/@v/..%2F..%2Fadmin.mod",
        "golang/rsc.io/quote/@v/v1.0.0%00.zip",
        "golang/rsc.io/%2e%2e/x/@v/list",
        "golang/rsc.io/quote%2f..%2f..%2fx/@v/list",
        "golang/Rsc.io/quote/@v/list",
        "golang/rsc.io//quote/@latest",
        "golang/sumdb/sum.test/lookup/..%2f..%2fadmin",
        "golang/sumdb/sum.test/lookup/rsc.io/quote@..%2f..%2fx",
        "golang/sumdb/sum.test/tile/8/0/..%2f..%2fx",
        "golang/sumdb/sum.test/latest%2f..%2f..%2fx",
    ] {
        let (status, body) = server.fetch(path, Some(&token)).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}: {body}");
    }
    assert!(
        upstream.hits.lock().unwrap().is_empty(),
        "nothing reached the upstream: {:?}",
        upstream.hits.lock().unwrap()
    );

    let zip = module_zip("corp.example/m", "v1.0.0", &[("go.mod", "module corp.example/m\n")]);
    for (module, version) in
        [("corp.example/%2e%2e/m", "v1.0.0"), ("corp.example/m", "..%2fv1.0.0"), ("corp.example/m%2f..", "v1.0.0")]
    {
        let path = format!("mods/{module}/@v/{version}.zip");
        let response = server.go(Method::PUT, &path, Some(&token)).body(zip.clone()).send().await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{path}");
    }
    let package = format!("{}/api/v1/orgs/acme/registries/mods/packages", server.base);
    let listed: Value = server.http.get(package).bearer_auth(&server.admin).send().await.unwrap().json().await.unwrap();
    assert_eq!(listed["packages"], json!([]), "nothing was recorded");
}

#[tokio::test]
async fn sumdb_support_says_nothing_before_auth() {
    let db = TestSumDb::new(9);
    let go = GoConfig {
        sumdb: Some(SumDb {
            verifier: Verifier::parse(&db.vkey).unwrap(),
            url: "http://127.0.0.1:9/sumdb".parse().unwrap(),
        }),
        ..Default::default()
    };
    let server = start(go).await;
    for (slug, visibility, upstream) in
        [("mods", "private", false), ("open", "public", false), ("golang", "private", true), ("mirror", "public", true)]
    {
        let mut body = json!({ "slug": slug, "format": "go", "visibility": visibility });
        if upstream {
            body["upstream"] = json!({ "url": "http://127.0.0.1:9/proxy" });
        }
        server.api(Method::POST, "/api/v1/orgs/acme/registries", body).await;
    }
    server.api(Method::POST, "/api/v1/orgs/acme/registries", json!({ "slug": "js", "format": "npm" })).await;
    for (registry, status) in [
        ("nope", StatusCode::UNAUTHORIZED),
        ("js", StatusCode::UNAUTHORIZED),
        ("mods", StatusCode::UNAUTHORIZED),
        ("golang", StatusCode::UNAUTHORIZED),
        ("open", StatusCode::NOT_FOUND),
        ("mirror", StatusCode::OK),
    ] {
        let (got, body) = server.fetch(&format!("{registry}/sumdb/sum.test/supported"), None).await;
        assert_eq!(got, status, "{registry}: {body}");
    }
}
