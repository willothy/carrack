//! Management API reads the dashboard builds on: package search, latest
//! versions in listings, OCI image sizes and layers, and audit filters.

use std::{net::SocketAddr, sync::Arc};

use carrack_core::{
    Carrack,
    blob::{BlobStore, Bucket},
    service::CarrackConfig,
};
use object_store::memory::InMemory;
use reqwest::{Client, Method, StatusCode, header};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

const MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
const INDEX: &str = "application/vnd.oci.image.index.v1+json";
const LAYER: &str = "application/vnd.oci.image.layer.v1.tar+gzip";
const CONFIG: &str = "application/vnd.oci.image.config.v1+json";

struct Server {
    base: String,
    admin: String,
    http: Client,
    _meta: Box<dyn std::any::Any + Send + Sync>,
}

fn digest(data: &[u8]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(data)))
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
    server.api(Method::POST, "/api/v1/orgs", Some(json!({ "slug": "acme" }))).await;
    for slug in ["containers", "charts"] {
        let body = json!({ "slug": slug, "format": "oci" });
        server.api(Method::POST, "/api/v1/orgs/acme/registries", Some(body)).await;
    }
    server
}

impl Server {
    async fn request(&self, method: Method, path: &str, token: &str, body: Option<Value>) -> (StatusCode, Value) {
        let mut request = self.http.request(method, format!("{}{path}", self.base)).bearer_auth(token);
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request.send().await.unwrap();
        let status = response.status();
        (status, response.json().await.unwrap_or(Value::Null))
    }

    async fn api(&self, method: Method, path: &str, body: Option<Value>) -> Value {
        let (status, body) = self.request(method, path, &self.admin, body).await;
        assert!(status.is_success(), "{path}: {status} {body}");
        body
    }

    async fn get(&self, path: &str) -> Value {
        self.api(Method::GET, path, None).await
    }

    async fn token(&self, name: &str, grants: Value) -> String {
        let body = json!({ "name": name, "grants": grants });
        self.api(Method::POST, "/api/v1/orgs/acme/tokens", Some(body)).await["secret"].as_str().unwrap().to_owned()
    }

    async fn push_blob(&self, repo: &str, data: &[u8]) -> String {
        let d = digest(data);
        let response = self
            .http
            .post(format!("{}/v2/acme/{repo}/blobs/uploads/?digest={d}", self.base))
            .basic_auth("admin", Some(&self.admin))
            .body(data.to_vec())
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
        d
    }

    async fn push_manifest(&self, repo: &str, reference: Option<&str>, doc: &Value) -> (String, usize) {
        let bytes = serde_json::to_vec(doc).unwrap();
        let d = digest(&bytes);
        let response = self
            .http
            .put(format!("{}/v2/acme/{repo}/manifests/{}", self.base, reference.unwrap_or(&d)))
            .basic_auth("admin", Some(&self.admin))
            .header(header::CONTENT_TYPE, doc["mediaType"].as_str().unwrap())
            .body(bytes.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED, "{}", response.text().await.unwrap());
        (d, bytes.len())
    }

    /// Pushes an image of `config` and `layers` and returns its digest and
    /// manifest size.
    async fn push_image(&self, repo: &str, tag: Option<&str>, config: &[u8], layers: &[&[u8]]) -> (String, usize) {
        let config_digest = self.push_blob(repo, config).await;
        let mut descriptors = Vec::new();
        for layer in layers {
            let d = self.push_blob(repo, layer).await;
            descriptors.push(json!({ "mediaType": LAYER, "digest": d, "size": layer.len() }));
        }
        let doc = json!({
            "schemaVersion": 2,
            "mediaType": MANIFEST,
            "config": { "mediaType": CONFIG, "digest": config_digest, "size": config.len() },
            "layers": descriptors,
        });
        self.push_manifest(repo, tag, &doc).await
    }
}

fn names(page: &Value) -> Vec<String> {
    page["packages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| format!("{}/{}", p["registry"].as_str().unwrap(), p["name"].as_str().unwrap()))
        .collect()
}

#[tokio::test]
async fn package_search_and_latest_versions() {
    let server = start().await;
    let (first, _) = server.push_image("containers/web-api", Some("v1"), b"{\"v\":1}", &[b"one"]).await;
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    let (second, _) = server.push_image("containers/web-api", Some("v2"), b"{\"v\":2}", &[b"two"]).await;
    server.push_image("containers/worker", Some("v1"), b"{\"w\":1}", &[b"w"]).await;
    server.push_image("charts/web", Some("v1"), b"{\"c\":1}", &[b"c"]).await;

    let listing = server.get("/api/v1/orgs/acme/registries/containers/packages").await;
    let web_api = &listing["packages"][0];
    assert_eq!(web_api["name"], "web-api");
    assert_eq!(web_api["latest_version"], json!(second));
    assert_ne!(web_api["latest_version"], json!(first));
    assert!(web_api["latest_published_at"].is_string());
    assert_eq!((web_api["registry"].as_str(), web_api["format"].as_str()), (Some("containers"), Some("oci")));
    assert!(web_api["id"].is_string() && web_api["updated_at"].is_string(), "the package fields stay");

    let found = server.get("/api/v1/orgs/acme/packages?q=WEB").await;
    assert_eq!(names(&found), ["charts/web", "containers/web-api"]);
    assert_eq!(found["next"], Value::Null);
    assert_eq!(names(&server.get("/api/v1/orgs/acme/packages?q=b_a").await), ["containers/web-api"]);
    assert_eq!(
        names(&server.get("/api/v1/orgs/acme/registries/containers/packages?q=w").await),
        ["containers/web-api", "containers/worker"]
    );

    let page = server.get("/api/v1/orgs/acme/packages?q=w&limit=2").await;
    assert_eq!(names(&page), ["charts/web", "containers/web-api"]);
    let next = page["next"].as_str().unwrap();
    let rest = server.get(&format!("/api/v1/orgs/acme/packages?q=w&limit=2&after={}", urlencode(next))).await;
    assert_eq!(names(&rest), ["containers/worker"]);
    assert_eq!(rest["next"], Value::Null);

    let (status, _) = server.request(Method::GET, "/api/v1/orgs/acme/packages?q=", &server.admin, None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) =
        server.request(Method::GET, "/api/v1/orgs/acme/packages?q=w&after=nocolon", &server.admin, None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let reader =
        server.token("reader", json!([{ "registries": "containers", "packages": "web-*", "actions": ["read"] }])).await;
    let (status, limited) = server.request(Method::GET, "/api/v1/orgs/acme/packages?q=w", &reader, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(names(&limited), ["containers/web-api"], "only what the token can read");
}

fn urlencode(value: &str) -> String {
    value
        .bytes()
        .map(|b| if b.is_ascii_alphanumeric() { (b as char).to_string() } else { format!("%{b:02X}") })
        .collect()
}

#[tokio::test]
async fn oci_sizes_layers_and_platforms() {
    let server = start().await;
    let base = b"base layer".repeat(100);
    let amd_config = br#"{"architecture":"amd64","os":"linux"}"#;
    let arm_config = br#"{"architecture":"arm64","os":"linux"}"#;
    let (amd, amd_size) = server.push_image("containers/app", None, amd_config, &[&base, b"amd64 app"]).await;
    let (arm, arm_size) = server.push_image("containers/app", None, arm_config, &[&base, b"arm64 app!"]).await;
    let index = json!({
        "schemaVersion": 2,
        "mediaType": INDEX,
        "manifests": [
            { "mediaType": MANIFEST, "digest": amd, "size": amd_size, "platform": { "architecture": "amd64", "os": "linux" } },
            { "mediaType": MANIFEST, "digest": arm, "size": arm_size, "platform": { "architecture": "arm64", "os": "linux" } },
        ],
    });
    let (index_digest, index_size) = server.push_manifest("containers/app", Some("latest"), &index).await;

    let path = "/api/v1/orgs/acme/registries/containers/packages/app/versions";
    let amd_total = amd_size + amd_config.len() + base.len() + 9;
    let arm_total = arm_size + arm_config.len() + base.len() + 10;
    let image = server.get(&format!("{path}/{amd}")).await;
    assert_eq!(image["version"], json!(amd), "the version fields stay");
    assert_eq!(image["size"], json!(amd_size));
    assert_eq!(image["total_size"], json!(amd_total));
    assert_eq!(image["manifests"], json!([]));
    let blobs = image["blobs"].as_array().unwrap();
    let summary: Vec<_> = blobs
        .iter()
        .map(|b| (b["role"].as_str().unwrap(), b["media_type"].as_str().unwrap(), b["size"].as_i64().unwrap()))
        .collect();
    assert_eq!(
        summary,
        [("config", CONFIG, amd_config.len() as i64), ("layer", LAYER, base.len() as i64), ("layer", LAYER, 9)]
    );
    assert!(blobs.iter().all(|b| b["stored"] == json!(true)));
    assert_eq!(blobs[1]["digest"], json!(digest(&base)));

    let detail = server.get(&format!("{path}/{index_digest}")).await;
    let shared = base.len();
    assert_eq!(
        detail["total_size"],
        json!(index_size + amd_total + arm_total - shared),
        "the shared layer counts once"
    );
    assert_eq!(detail["blobs"], json!([]));
    let manifests = detail["manifests"].as_array().unwrap();
    assert_eq!(manifests.len(), 2);
    assert_eq!(manifests[0]["digest"], json!(amd));
    assert_eq!(manifests[0]["platform"]["architecture"], "amd64");
    assert_eq!(manifests[1]["platform"]["architecture"], "arm64");
    assert_eq!(
        (manifests[0]["total_size"].clone(), manifests[1]["total_size"].clone()),
        (json!(amd_total), json!(arm_total))
    );
    assert_eq!(manifests[0]["size"], json!(amd_size));

    let versions = server.get(path).await;
    let totals: Vec<_> =
        versions.as_array().unwrap().iter().map(|v| (v["version"].clone(), v["total_size"].clone())).collect();
    assert_eq!(
        totals,
        [
            (json!(amd), json!(amd_total)),
            (json!(arm), json!(arm_total)),
            (json!(index_digest), json!(index_size + amd_total + arm_total - shared)),
        ]
    );
}

#[tokio::test]
async fn audit_filters() {
    let server = start().await;
    let ci = server.token("ci", json!([{ "registries": "*", "actions": ["read", "write"] }])).await;
    server.token("deploy", json!([{ "registries": "charts", "actions": ["read"] }])).await;
    let response = server
        .http
        .post(format!("{}/v2/acme/containers/app/blobs/uploads/?digest={}", server.base, digest(b"x")))
        .basic_auth("ci", Some(&ci))
        .body(b"x".to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
    let doc = json!({
        "schemaVersion": 2,
        "mediaType": MANIFEST,
        "config": { "mediaType": CONFIG, "digest": digest(b"x"), "size": 1 },
        "layers": [],
    });
    let response = server
        .http
        .put(format!("{}/v2/acme/containers/app/manifests/v1", server.base))
        .basic_auth("ci", Some(&ci))
        .header(header::CONTENT_TYPE, MANIFEST)
        .body(serde_json::to_vec(&doc).unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);

    let actions = |events: &Value| -> Vec<String> {
        events.as_array().unwrap().iter().map(|e| e["action"].as_str().unwrap().to_owned()).collect()
    };
    let audit = "/api/v1/orgs/acme/audit";
    assert_eq!(actions(&server.get(&format!("{audit}?action_prefix=token.")).await), ["token.create", "token.create"]);
    assert_eq!(actions(&server.get(&format!("{audit}?actor=ci")).await), ["version.publish"]);
    let ci_id = ci.split('_').nth(1).unwrap();
    assert_eq!(actions(&server.get(&format!("{audit}?actor={ci_id}")).await), ["version.publish"]);
    assert_eq!(actions(&server.get(&format!("{audit}?target_prefix=acme/containers/")).await), ["version.publish"]);
    assert_eq!(actions(&server.get(&format!("{audit}?target_prefix=acme/")).await).len(), 2 + 1);
    let future = "2999-01-01T00:00:00Z";
    assert!(actions(&server.get(&format!("{audit}?since={future}")).await).is_empty());
    assert_eq!(
        actions(&server.get(&format!("{audit}?until={future}&action_prefix=registry.&actor=")).await),
        ["registry.create", "registry.create"]
    );
    let (status, _) = server.request(Method::GET, &format!("{audit}?since=yesterday"), &server.admin, None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

/// The dashboard's own top-level paths cannot be org slugs.
#[tokio::test]
async fn reserved_org_slugs_are_refused() {
    let server = start().await;
    for slug in ["orgs", "self-host", "sign-in", "sso", "cloud", "carrack"] {
        let (status, body) =
            server.request(Method::POST, "/api/v1/orgs", &server.admin, Some(json!({ "slug": slug }))).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{slug}: {body}");
        assert!(body["error"]["message"].as_str().unwrap().contains("reserved"));
    }
}

/// Sign-in rules are for Carrack Cloud sign-ins: a self-hosted server shows
/// none and refuses to save them, since the org's identity provider owns them.
#[tokio::test]
async fn self_hosted_orgs_have_no_sign_in_rules() {
    let server = start().await;
    let security = server.get("/api/v1/orgs/acme/security").await;
    assert_eq!(
        (security["require_two_factor"].clone(), security["allowed_methods"].clone()),
        (json!(false), Value::Null)
    );
    let rules = json!({ "require_two_factor": true, "allowed_methods": null });
    let (status, body) = server.request(Method::PUT, "/api/v1/orgs/acme/security", &server.admin, Some(rules)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(body["error"]["message"].as_str().unwrap().contains("identity provider"), "{body}");
}
