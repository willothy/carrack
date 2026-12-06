//! Retention and garbage collection over HTTP: what each rule deletes, the
//! grace period, orphans, stale uploads, dry runs, the lease, and blobs
//! linked while a sweep runs. scripts/gc-e2e.sh runs the real clients.

use std::{collections::BTreeSet, net::SocketAddr, sync::Arc, time::Duration};

use base64::{Engine, engine::general_purpose::STANDARD as B64};
use carrack_core::{
    Carrack,
    blob::{BlobStore, Bucket},
    digest::Algorithm,
    gc::GcConfig,
    model::BlobLink,
    service::CarrackConfig,
};
use chrono::{TimeDelta, Utc};
use futures::TryStreamExt;
use object_store::{ObjectStore, ObjectStoreExt, PutPayload, memory::InMemory, path::Path};
use reqwest::{Client, Method, StatusCode, header};
use serde_json::{Value, json};
use sha1::Sha1;
use sha2::{Digest as _, Sha256, Sha512};

const MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
const INDEX: &str = "application/vnd.oci.image.index.v1+json";

struct Server {
    base: String,
    admin: String,
    http: Client,
    store: Arc<InMemory>,
    carrack: Arc<Carrack>,
    _meta: Box<dyn std::any::Any + Send + Sync>,
}

fn digest(data: &[u8]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(data)))
}

const NO_GRACE: GcConfig = GcConfig { grace: TimeDelta::zero(), upload_ttl: TimeDelta::zero() };

async fn start(gc: GcConfig) -> Server {
    let (guard, meta) = carrack_meta_tests::fixtures::from_env().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let config = CarrackConfig { public_url: base.parse().unwrap(), trust_proxy_headers: false };
    let store = Arc::new(InMemory::new());
    let blobs = BlobStore::new(Bucket::new(store.clone(), ""));
    let carrack = Arc::new(Carrack::new(meta, blobs, config).await.unwrap());
    let admin = carrack_core::auth::generate_token().2;
    carrack.ensure_bootstrap_token(&admin).await.unwrap();
    let settings = carrack_server::Settings { gc, ..Default::default() };
    let app = carrack_server::app_with(carrack.clone(), settings).into_make_service_with_connect_info::<SocketAddr>();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let server = Server { base, admin, http: Client::new(), store, carrack, _meta: guard };
    server.api(Method::POST, "/api/v1/orgs", Some(json!({ "slug": "acme" }))).await;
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

    async fn registry(&self, slug: &str, format: &str) {
        self.api(Method::POST, "/api/v1/orgs/acme/registries", Some(json!({ "slug": slug, "format": format }))).await;
    }

    async fn gc(&self, dry_run: bool) -> Value {
        self.api(Method::POST, &format!("/api/v1/gc?dry_run={dry_run}"), None).await
    }

    async fn retention(&self, registry: &str, dry_run: bool) -> Value {
        let path = format!("/api/v1/orgs/acme/registries/{registry}/retention/run?dry_run={dry_run}");
        self.api(Method::POST, &path, None).await
    }

    async fn put_policy(&self, registry: &str, policy: Value) -> (StatusCode, Value) {
        let path = format!("/api/v1/orgs/acme/registries/{registry}/retention");
        self.request(Method::PUT, &path, &self.admin, Some(policy)).await
    }

    /// Keys of every object under `prefix`.
    async fn objects(&self, prefix: &str) -> BTreeSet<String> {
        let list: Vec<_> = self.store.list(Some(&Path::from(prefix))).try_collect().await.unwrap();
        list.into_iter().map(|meta| meta.location.to_string()).collect()
    }

    /// The object keys of blobs with these digests.
    fn keys(digests: &[&str]) -> BTreeSet<String> {
        digests
            .iter()
            .map(|d| {
                let (algorithm, hex) = d.split_once(':').unwrap();
                format!("blobs/{algorithm}/{}/{hex}", &hex[..2])
            })
            .collect()
    }

    async fn oci(&self, method: Method, path: &str) -> reqwest::RequestBuilder {
        self.http.request(method, format!("{}/v2/acme/{path}", self.base)).basic_auth("admin", Some(&self.admin))
    }

    async fn push_blob(&self, repo: &str, data: &[u8]) -> (StatusCode, String) {
        let d = digest(data);
        let response = self
            .oci(Method::POST, &format!("{repo}/blobs/uploads/?digest={d}"))
            .await
            .body(data.to_vec())
            .send()
            .await
            .unwrap();
        (response.status(), d)
    }

    async fn push_manifest(&self, repo: &str, reference: Option<&str>, doc: &Value) -> (StatusCode, String) {
        let bytes = serde_json::to_vec(doc).unwrap();
        let d = digest(&bytes);
        let media_type = doc["mediaType"].as_str().unwrap();
        let response = self
            .oci(Method::PUT, &format!("{repo}/manifests/{}", reference.unwrap_or(&d)))
            .await
            .header(header::CONTENT_TYPE, media_type)
            .body(bytes)
            .send()
            .await
            .unwrap();
        (response.status(), d)
    }

    /// Pushes an image with these layers and returns its manifest digest and
    /// every blob digest it consists of, manifest included.
    async fn push_image(&self, repo: &str, tag: Option<&str>, layers: &[&[u8]]) -> (StatusCode, String, Vec<String>) {
        let config = format!(r#"{{"architecture":"arm64","os":"linux","layers":{}}}"#, layers.len());
        let mut blobs = Vec::new();
        for data in layers.iter().copied().chain([config.as_bytes()]) {
            let (status, d) = self.push_blob(repo, data).await;
            if status != StatusCode::CREATED {
                return (status, String::new(), blobs);
            }
            blobs.push(d);
        }
        let doc = image_manifest(&blobs[layers.len()], config.len(), &blobs[..layers.len()], layers, None);
        let (status, manifest) = self.push_manifest(repo, tag, &doc).await;
        blobs.push(manifest.clone());
        (status, manifest, blobs)
    }

    /// Pulls a manifest and every blob it names, checking their digests.
    async fn pull(&self, repo: &str, reference: &str) -> StatusCode {
        let response = self.oci(Method::GET, &format!("{repo}/manifests/{reference}")).await.send().await.unwrap();
        if response.status() != StatusCode::OK {
            return response.status();
        }
        let doc: Value = response.json().await.unwrap();
        let descriptors = doc["layers"].as_array().into_iter().flatten().chain([&doc["config"]]);
        for d in descriptors.filter_map(|d| d["digest"].as_str()) {
            let response = self.oci(Method::GET, &format!("{repo}/blobs/{d}")).await.send().await.unwrap();
            if response.status() != StatusCode::OK {
                return response.status();
            }
            assert_eq!(digest(&response.bytes().await.unwrap()), d);
        }
        StatusCode::OK
    }
}

fn image_manifest(
    config: &str,
    config_size: usize,
    layers: &[String],
    data: &[&[u8]],
    subject: Option<(&str, usize)>,
) -> Value {
    let mut doc = json!({
        "schemaVersion": 2,
        "mediaType": MANIFEST,
        "config": { "mediaType": "application/vnd.oci.image.config.v1+json", "digest": config, "size": config_size },
        "layers": layers.iter().zip(data).map(|(d, data)| json!({
            "mediaType": "application/vnd.oci.image.layer.v1.tar", "digest": d, "size": data.len(),
        })).collect::<Vec<_>>(),
    });
    if let Some((subject, size)) = subject {
        doc["subject"] = json!({ "mediaType": MANIFEST, "digest": subject, "size": size });
        doc["artifactType"] = json!("application/vnd.example.signature");
    }
    doc
}

#[tokio::test]
async fn deleted_images_free_exactly_their_blobs() {
    let server = start(NO_GRACE).await;
    server.registry("c", "oci").await;
    let shared = b"shared base layer".repeat(100);
    let (status, a, a_blobs) = server.push_image("c/app", Some("v1"), &[&shared, b"layer only in a"]).await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, b, b_blobs) = server.push_image("c/app", Some("v2"), &[&shared, b"layer only in b"]).await;
    assert_eq!(status, StatusCode::CREATED);
    // A blob pushed and never used, and one unlinked with DELETE.
    let (_, stray) = server.push_blob("c/app", b"stray upload").await;
    let (_, unlinked) = server.push_blob("c/other", b"unlinked").await;
    let deleted = server.oci(Method::DELETE, &format!("c/other/blobs/{unlinked}")).await.send().await.unwrap();
    assert_eq!(deleted.status(), StatusCode::ACCEPTED);
    let deleted = server.oci(Method::DELETE, &format!("c/app/manifests/{b}")).await.send().await.unwrap();
    assert_eq!(deleted.status(), StatusCode::ACCEPTED);
    // The two images share their config.
    assert_eq!(server.objects("blobs").await.len(), 8);

    let dry = server.gc(true).await;
    assert_eq!(dry["run"]["dry_run"], true);
    assert_eq!(dry["run"]["stats"]["blobs_deleted"], 4, "{dry}");
    assert_eq!(server.objects("blobs").await.len(), 8, "a dry run deletes nothing");

    let report = server.gc(false).await;
    assert_eq!(report["run"]["status"], "succeeded", "{report}");
    let freed: BTreeSet<String> =
        report["blobs"].as_array().unwrap().iter().map(|b| b["digest"].as_str().unwrap().to_owned()).collect();
    let expected: BTreeSet<String> = [&b_blobs[1], &b_blobs[3], &stray, &unlinked].into_iter().cloned().collect();
    assert_eq!(freed, expected);
    let a_refs: Vec<&str> = a_blobs.iter().map(String::as_str).collect();
    assert_eq!(server.objects("blobs").await, Server::keys(&a_refs), "exactly image a's blobs remain");
    assert_eq!(server.pull("c/app", "v1").await, StatusCode::OK);
    assert_eq!(server.pull("c/app", &a).await, StatusCode::OK);
    assert_eq!(server.pull("c/app", &b).await, StatusCode::NOT_FOUND);

    let again = server.gc(false).await;
    assert_eq!(again["run"]["stats"]["blobs_deleted"], 0);
    let runs = server.api(Method::GET, "/api/v1/gc/runs", None).await;
    let kinds: Vec<(&str, bool)> =
        runs.as_array().unwrap().iter().map(|r| (r["status"].as_str().unwrap(), r["dry_run"] == true)).collect();
    assert_eq!(kinds, [("succeeded", false), ("succeeded", false), ("succeeded", true)]);
    assert!(runs[1]["finished_at"].is_string());
    let audit = server.api(Method::GET, "/api/v1/audit?action=gc.sweep", None).await;
    assert_eq!(audit.as_array().unwrap().len(), 2, "one instance event per real run");
    assert_eq!(audit[1]["details"]["stats"]["blobs_deleted"], 4);
    assert_eq!(audit[1]["actor"]["kind"], "system");
}

#[tokio::test]
async fn grace_period_protects_recent_blobs_and_objects() {
    let server = start(GcConfig::default()).await;
    server.registry("c", "oci").await;
    let (_, image, _) = server.push_image("c/app", None, &[b"layer"]).await;
    server.oci(Method::DELETE, &format!("c/app/manifests/{image}")).await.send().await.unwrap();
    server
        .store
        .put(&Path::from(Server::keys(&[&digest(b"orphan")]).pop_first().unwrap()), "orphan".into())
        .await
        .unwrap();
    let before = server.objects("blobs").await;

    for dry_run in [true, false] {
        let report = server.gc(dry_run).await;
        let stats = &report["run"]["stats"];
        assert_eq!((stats["blobs_deleted"].as_u64(), stats["orphans_deleted"].as_u64()), (Some(0), Some(0)));
    }
    assert_eq!(server.objects("blobs").await, before);
}

#[tokio::test]
async fn orphans_and_stale_uploads() {
    let server = start(NO_GRACE).await;
    server.registry("c", "oci").await;
    let orphan = digest(b"left by a crash");
    let orphan_key = Server::keys(&[&orphan]).pop_first().unwrap();
    server.store.put(&Path::from(orphan_key.clone()), "left by a crash".into()).await.unwrap();
    server.store.put(&Path::from("blobs/sha256/zz/not-a-digest"), "junk".into()).await.unwrap();
    server.store.put(&Path::from("uploads/ghost/0000000000"), PutPayload::from_static(b"part")).await.unwrap();

    let started = server.oci(Method::POST, "c/app/blobs/uploads/").await.send().await.unwrap();
    assert_eq!(started.status(), StatusCode::ACCEPTED);
    let location = started.headers()[header::LOCATION].to_str().unwrap().to_owned();
    let url = if location.starts_with("http") { location } else { format!("{}{location}", server.base) };
    let patched = server
        .http
        .patch(&url)
        .basic_auth("admin", Some(&server.admin))
        .header(header::CONTENT_RANGE, "0-9")
        .body(b"0123456789".to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(patched.status(), StatusCode::ACCEPTED);
    assert_eq!(server.objects("uploads").await.len(), 2);

    let dry = server.gc(true).await;
    assert_eq!(dry["run"]["stats"]["orphans_deleted"], 1, "{dry}");
    assert_eq!(dry["run"]["stats"]["uploads_deleted"], 2);
    assert!(server.objects("blobs").await.contains(&orphan_key));

    let report = server.gc(false).await;
    let stats = &report["run"]["stats"];
    assert_eq!((stats["orphans_deleted"].as_u64(), stats["uploads_deleted"].as_u64()), (Some(1), Some(2)));
    assert_eq!(report["blobs"], json!([{ "digest": orphan, "size": 15, "orphan": true }]));
    assert_eq!(server.objects("blobs").await, BTreeSet::from(["blobs/sha256/zz/not-a-digest".to_owned()]));
    assert!(server.objects("uploads").await.is_empty());
    let status = server.http.get(&url).basic_auth("admin", Some(&server.admin)).send().await.unwrap();
    assert_eq!(status.status(), StatusCode::NOT_FOUND, "the session is gone");
}

/// The sweep's decision is a claim that re-checks references in one
/// transaction. These replay the three ways a link can interleave with it.
#[tokio::test]
async fn links_racing_the_sweep() {
    let server = start(NO_GRACE).await;
    server.registry("c", "oci").await;
    let meta = &server.carrack.meta;
    let registry = server.carrack.resolve("acme", "c").await.unwrap().1;
    let layer: &[u8] = b"layer racing the sweep";
    let config = br#"{"os":"linux"}"#;
    let (_, config_digest) = server.push_blob("c/app", config).await;

    // 1. The sweep lists the layer, then a push links and publishes it
    //    before the sweep claims it: the claim refuses and the image lives.
    let (_, x) = server.push_blob("c/app", layer).await;
    tokio::time::sleep(Duration::from_millis(5)).await;
    let cutoff = Utc::now();
    let listed = meta.unreferenced_blobs(cutoff, None, 100).await.unwrap();
    assert!(listed.iter().any(|c| c.digest.as_str() == x));
    let doc = image_manifest(&config_digest, config.len(), std::slice::from_ref(&x), &[layer], None);
    assert_eq!(server.push_manifest("c/app", Some("v1"), &doc).await.0, StatusCode::CREATED);
    assert!(!meta.claim_blob(&x.parse().unwrap(), 0, cutoff).await.unwrap(), "the concurrent link wins");
    server.gc(false).await;
    assert_eq!(server.pull("c/app", "v1").await, StatusCode::OK);

    // 2. The sweep claims a blob first: a push of it fails cleanly until the
    //    sweep finishes, then succeeds.
    let other: &[u8] = b"claimed layer";
    let (_, y) = server.push_blob("c/app", other).await;
    tokio::time::sleep(Duration::from_millis(5)).await;
    assert!(meta.claim_blob(&y.parse().unwrap(), 0, Utc::now()).await.unwrap());
    assert_eq!(server.push_blob("c/app", other).await.0, StatusCode::CONFLICT);
    let doc = image_manifest(&config_digest, config.len(), std::slice::from_ref(&y), &[other], None);
    assert_eq!(server.push_manifest("c/app", Some("v2"), &doc).await.0, StatusCode::BAD_REQUEST);
    let report = server.gc(false).await;
    assert!(report["blobs"].as_array().unwrap().iter().any(|b| b["digest"] == y), "the claim completes: {report}");
    assert_eq!(server.push_blob("c/app", other).await.0, StatusCode::CREATED);
    assert_eq!(server.push_manifest("c/app", Some("v2"), &doc).await.0, StatusCode::CREATED);
    assert_eq!(server.pull("c/app", "v2").await, StatusCode::OK);

    // 3. An uploader writes the object, the sweep collects it as an orphan,
    //    then the uploader links it: the link notices and is undone.
    let late =
        server.carrack.blobs.put_bytes(bytes::Bytes::from_static(b"late link"), Algorithm::Sha256).await.unwrap();
    let report = server.gc(false).await;
    assert_eq!(report["run"]["stats"]["orphans_deleted"], 1, "{report}");
    let link = BlobLink { digest: late.clone(), size: 9, media_type: None };
    let linked = server.carrack.link_blob(&registry, "app", &link).await;
    assert!(matches!(linked, Err(carrack_core::Error::Conflict(_))), "{linked:?}");
    let package = meta.package(&registry.id, "app").await.unwrap().unwrap();
    assert!(meta.package_blob(&package.id, &late).await.unwrap().is_none());
    let head = server.oci(Method::HEAD, &format!("c/app/blobs/{late}")).await.send().await.unwrap();
    assert_eq!(head.status(), StatusCode::NOT_FOUND, "a retry uploads the blob again");
}

/// Pushes keep landing while garbage collection runs back to back, with a
/// grace period just long enough for one push. A push that loses a race fails
/// and is retried, but every pushed image pulls and the bucket ends with
/// exactly the live blobs.
#[tokio::test]
async fn pushes_survive_continuous_collection() {
    let grace = TimeDelta::milliseconds(300);
    let server = Arc::new(start(GcConfig { grace, upload_ttl: grace }).await);
    server.registry("c", "oci").await;
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let collector = {
        let (server, stop) = (server.clone(), stop.clone());
        tokio::spawn(async move {
            let mut runs = 0;
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                let (status, _) = server.request(Method::POST, "/api/v1/gc", &server.admin, None).await;
                assert!(status == StatusCode::OK || status == StatusCode::CONFLICT, "{status}");
                runs += 1;
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            runs
        })
    };
    let base = b"shared base".repeat(50);
    let mut live = BTreeSet::new();
    let mut retries = 0;
    for i in 0..12 {
        let unique = format!("layer {i}").into_bytes();
        let tag = format!("t{i}");
        let (manifest, blobs) = loop {
            let (status, manifest, blobs) = server.push_image("c/app", Some(&tag), &[&base, &unique]).await;
            if status == StatusCode::CREATED {
                break (manifest, blobs);
            }
            retries += 1;
            assert!(retries < 200, "pushes keep failing: {status}");
        };
        if i % 3 == 0 {
            server.oci(Method::DELETE, &format!("c/app/manifests/{manifest}")).await.send().await.unwrap();
        } else {
            live.insert(tag);
            live.extend(blobs.iter().map(|d| format!("@{d}")));
        }
    }
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let runs = collector.await.unwrap();
    assert!(runs > 5, "collection ran during the pushes ({runs} runs)");
    tokio::time::sleep(grace.to_std().unwrap()).await;
    server.gc(false).await;

    let digests: Vec<&str> = live.iter().filter_map(|d| d.strip_prefix('@')).collect();
    assert_eq!(server.objects("blobs").await, Server::keys(&digests));
    for tag in live.iter().filter(|t| t.starts_with('t')) {
        assert_eq!(server.pull("c/app", tag).await, StatusCode::OK, "{tag}");
    }
}

#[tokio::test]
async fn oci_untagged_retention_keeps_what_tags_need() {
    let server = start(NO_GRACE).await;
    server.registry("c", "oci").await;
    server.registry("js", "npm").await;
    let push = |tag: Option<&'static str>, layer: &'static [u8]| {
        let server = &server;
        async move {
            let (status, manifest, _) = server.push_image("c/app", tag, &[layer]).await;
            assert_eq!(status, StatusCode::CREATED);
            manifest
        }
    };
    let img1 = push(Some("v1"), b"one").await;
    let _img2 = push(Some("v2"), b"two").await;
    let img3 = push(None, b"three").await;
    let amd64 = push(None, b"amd64").await;
    let arm64 = push(None, b"arm64").await;
    let manifest_size = |d: &str| {
        let server = &server;
        let d = d.to_owned();
        async move {
            let response = server.oci(Method::GET, &format!("c/app/manifests/{d}")).await.send().await.unwrap();
            response.bytes().await.unwrap().len()
        }
    };
    let index = json!({
        "schemaVersion": 2,
        "mediaType": INDEX,
        "manifests": [
            { "mediaType": MANIFEST, "digest": amd64, "size": manifest_size(&amd64).await, "platform": { "architecture": "amd64", "os": "linux" } },
            { "mediaType": MANIFEST, "digest": arm64, "size": manifest_size(&arm64).await, "platform": { "architecture": "arm64", "os": "linux" } },
        ],
    });
    let (status, index_digest) = server.push_manifest("c/app", None, &index).await;
    assert_eq!(status, StatusCode::CREATED);
    let (_, config) = server.push_blob("c/app", b"{}").await;
    let (_, sig_layer) = server.push_blob("c/app", b"signature").await;
    let sign = |subject: String| {
        let (config, sig_layer) = (config.clone(), sig_layer.clone());
        let server = &server;
        async move {
            let size = manifest_size(&subject).await;
            let doc = image_manifest(&config, 2, &[sig_layer], &[b"signature"], Some((&subject, size)));
            let (status, d) = server.push_manifest("c/app", None, &doc).await;
            assert_eq!(status, StatusCode::CREATED);
            d
        }
    };
    let sig1 = sign(img1.clone()).await;
    let sig3 = sign(img3.clone()).await;

    let path = "/api/v1/orgs/acme/registries/c/retention";
    assert_eq!(server.request(Method::GET, path, &server.admin, None).await.0, StatusCode::NOT_FOUND);
    let member = server.api(
        Method::POST,
        "/api/v1/orgs/acme/tokens",
        Some(json!({ "name": "dev", "grants": [{ "registries": "*", "actions": ["read", "write", "delete"] }] })),
    );
    let member = member.await["secret"].as_str().unwrap().to_owned();
    assert_eq!(server.request(Method::GET, path, &member, None).await.0, StatusCode::FORBIDDEN);
    let run = format!("{path}/run");
    assert_eq!(server.request(Method::POST, &run, &member, None).await.0, StatusCode::FORBIDDEN);
    assert_eq!(server.put_policy("c", json!({ "keep_latest": 0 })).await.0, StatusCode::BAD_REQUEST);
    assert_eq!(server.put_policy("js", json!({ "untagged_max_age": "1d" })).await.0, StatusCode::BAD_REQUEST);
    let (status, policy) = server.put_policy("c", json!({ "untagged_max_age": "1s" })).await;
    assert_eq!((status, &policy), (StatusCode::OK, &json!({ "enabled": true, "untagged_max_age": "1s" })));
    assert_eq!(server.api(Method::GET, path, None).await, policy);
    tokio::time::sleep(Duration::from_millis(1100)).await;

    let mut expected = vec![
        (img3.clone(), "untagged_max_age"),
        (sig3.clone(), "dependent"),
        (index_digest.clone(), "untagged_max_age"),
        (amd64.clone(), "dependent"),
        (arm64.clone(), "dependent"),
    ];
    expected.sort();
    let planned = |report: &Value| {
        let mut list: Vec<(String, &'static str)> = report["versions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| {
                let rule = match v["rule"].as_str().unwrap() {
                    "untagged_max_age" => "untagged_max_age",
                    "dependent" => "dependent",
                    other => panic!("unexpected rule {other}"),
                };
                (v["version"].as_str().unwrap().to_owned(), rule)
            })
            .collect();
        list.sort();
        list
    };
    let dry = server.retention("c", true).await;
    assert_eq!(planned(&dry), expected);
    let versions = "/api/v1/orgs/acme/registries/c/packages/app/versions";
    assert_eq!(server.api(Method::GET, versions, None).await.as_array().unwrap().len(), 8, "dry runs delete nothing");

    let report = server.retention("c", false).await;
    assert_eq!(planned(&report), expected);
    assert_eq!(report["run"]["kind"], "retention");
    assert_eq!(report["run"]["stats"]["versions_deleted"], 5);
    let remaining: BTreeSet<String> = server
        .api(Method::GET, versions, None)
        .await
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["version"].as_str().unwrap().to_owned())
        .collect();
    assert!(remaining.contains(&sig1) && remaining.contains(&img1), "a tagged image keeps its signature");
    assert_eq!(remaining.len(), 3);

    let audit = server.api(Method::GET, "/api/v1/orgs/acme/audit?action=version.delete", None).await;
    let events = audit.as_array().unwrap();
    assert_eq!(events.len(), 5);
    for event in events {
        assert_eq!(event["actor"]["kind"], "system");
        assert_eq!(event["details"]["reason"], "retention");
        assert_eq!(event["details"]["policy"]["untagged_max_age"], "1s");
        assert_eq!(event["details"]["registry"], "acme/c");
    }
    assert_eq!(server.api(Method::GET, "/api/v1/orgs/acme/audit/verify", None).await["broken_at"], Value::Null);

    let swept = server.gc(false).await;
    assert!(swept["run"]["stats"]["blobs_deleted"].as_u64().unwrap() >= 7, "{swept}");
    assert_eq!(server.pull("c/app", "v1").await, StatusCode::OK);
    assert_eq!(server.pull("c/app", "v2").await, StatusCode::OK);
    assert_eq!(server.pull("c/app", &img3).await, StatusCode::NOT_FOUND);
    let referrers = server.oci(Method::GET, &format!("c/app/referrers/{img1}")).await.send().await.unwrap();
    let referrers: Value = referrers.json().await.unwrap();
    assert_eq!(referrers["manifests"][0]["digest"], sig1);
}

/// The document `npm publish` sends for one version.
fn npm_publish(name: &str, version: &str, tag: &str) -> Value {
    let tarball = format!("{name} {version} tarball").into_bytes();
    json!({
        "_id": name,
        "name": name,
        "dist-tags": { tag: version },
        "versions": { version: {
            "name": name,
            "version": version,
            "dist": {
                "integrity": format!("sha512-{}", B64.encode(Sha512::digest(&tarball))),
                "shasum": hex::encode(Sha1::digest(&tarball)),
            },
        }},
        "_attachments": { format!("{name}-{version}.tgz"): {
            "content_type": "application/octet-stream",
            "data": B64.encode(&tarball),
            "length": tarball.len(),
        }},
    })
}

#[tokio::test]
async fn npm_keep_latest_max_age_globs_and_schedule() {
    let server = start(NO_GRACE).await;
    server.registry("js", "npm").await;
    let publish = |version: &'static str, tag: &'static str| {
        let server = &server;
        async move {
            let path = "/npm/acme/js/hello";
            let (status, body) =
                server.request(Method::PUT, path, &server.admin, Some(npm_publish("hello", version, tag))).await;
            assert_eq!(status, StatusCode::CREATED, "{body}");
        }
    };
    publish("0.9.0", "legacy").await;
    for version in ["1.0.0", "1.1.0", "1.2.0", "1.3.0"] {
        publish(version, "latest").await;
    }
    let versions = || {
        let server = &server;
        async move {
            let (_, packument) = server.request(Method::GET, "/npm/acme/js/hello", &server.admin, None).await;
            packument["versions"].as_object().unwrap().keys().cloned().collect::<Vec<_>>()
        }
    };
    let tarballs = || {
        let server = &server;
        async move { server.objects("blobs/sha512").await.len() }
    };
    assert_eq!(tarballs().await, 5);

    server.put_policy("js", json!({ "keep_latest": 1, "packages": "other-*" })).await;
    assert_eq!(server.retention("js", false).await["run"]["stats"]["versions_deleted"], 0, "the glob matches nothing");

    // A preview plans an unsaved policy and changes nothing.
    let runs = server.api(Method::GET, "/api/v1/gc/runs", None).await;
    let preview_path = "/api/v1/orgs/acme/registries/js/retention/preview";
    let preview = server.api(Method::POST, preview_path, Some(json!({ "keep_latest": 2 }))).await;
    let planned: Vec<_> = preview["versions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| (v["package"].as_str().unwrap(), v["version"].as_str().unwrap(), v["rule"].as_str().unwrap()))
        .collect();
    assert_eq!(planned, [("hello", "1.0.0", "keep_latest"), ("hello", "1.1.0", "keep_latest")]);
    assert_eq!((preview["total"].clone(), preview["packages"].clone()), (json!(2), json!(1)));
    assert!(preview["versions"][0]["created_at"].is_string() && preview["versions"][0]["size"].as_i64() > Some(0));
    assert_eq!(server.api(Method::GET, "/api/v1/gc/runs", None).await, runs, "a preview records no run");
    assert_eq!(versions().await.len(), 5);
    let (status, _) =
        server.request(Method::POST, preview_path, &server.admin, Some(json!({ "untagged_max_age": "1d" }))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let reader = server
        .api(
            Method::POST,
            "/api/v1/orgs/acme/tokens",
            Some(json!({ "name": "r", "grants": [{ "registries": "js", "actions": ["read"] }] })),
        )
        .await["secret"]
        .as_str()
        .unwrap()
        .to_owned();
    let (status, _) = server.request(Method::POST, preview_path, &reader, Some(json!({ "keep_latest": 2 }))).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    server.put_policy("js", json!({ "keep_latest": 2 })).await;
    let report = server.retention("js", false).await;
    let deleted: Vec<_> = report["versions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| (v["version"].as_str().unwrap(), v["rule"].as_str().unwrap()))
        .collect();
    assert_eq!(deleted, [("1.0.0", "keep_latest"), ("1.1.0", "keep_latest")]);
    assert_eq!(versions().await, ["0.9.0", "1.2.0", "1.3.0"], "dist-tags keep 0.9.0");
    server.gc(false).await;
    assert_eq!(tarballs().await, 3);
    let gone = server
        .http
        .get(format!("{}/npm/acme/js/hello/-/hello-1.0.0.tgz", server.base))
        .bearer_auth(&server.admin)
        .send()
        .await
        .unwrap();
    assert_eq!(gone.status(), StatusCode::NOT_FOUND);

    // A disabled policy is skipped by scheduled (instance) runs.
    server.put_policy("js", json!({ "max_age": "1s", "enabled": false })).await;
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert_eq!(server.gc(false).await["run"]["stats"]["versions_deleted"], 0);
    server.put_policy("js", json!({ "max_age": "1s" })).await;
    let report = server.gc(false).await;
    assert_eq!(report["versions"][0]["version"], "1.2.0");
    assert_eq!(report["versions"][0]["rule"], "max_age");
    assert_eq!(report["run"]["stats"]["blobs_deleted"], 1, "the same run frees the tarball");
    assert_eq!(versions().await, ["0.9.0", "1.3.0"]);
    assert_eq!(tarballs().await, 2);
    let installed = server
        .http
        .get(format!("{}/npm/acme/js/hello/-/hello-1.3.0.tgz", server.base))
        .bearer_auth(&server.admin)
        .send()
        .await
        .unwrap();
    assert_eq!(installed.bytes().await.unwrap(), "hello 1.3.0 tarball".as_bytes());
}

#[tokio::test]
async fn one_run_at_a_time_and_instance_admins_only() {
    let server = start(NO_GRACE).await;
    let token = server
        .api(
            Method::POST,
            "/api/v1/orgs/acme/tokens",
            Some(json!({ "name": "org-admin", "grants": [{ "registries": "*", "actions": ["admin"] }] })),
        )
        .await["secret"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(server.request(Method::POST, "/api/v1/gc", &token, None).await.0, StatusCode::FORBIDDEN);
    assert_eq!(server.request(Method::GET, "/api/v1/gc/runs", &token, None).await.0, StatusCode::FORBIDDEN);

    let meta = &server.carrack.meta;
    assert!(meta.acquire_lease("gc", "another-replica", TimeDelta::minutes(5)).await.unwrap());
    assert_eq!(server.request(Method::POST, "/api/v1/gc", &server.admin, None).await.0, StatusCode::CONFLICT);
    meta.release_lease("gc", "another-replica").await.unwrap();
    assert_eq!(server.gc(false).await["run"]["status"], "succeeded");
    assert!(
        meta.acquire_lease("gc", "another-replica", TimeDelta::minutes(5)).await.unwrap(),
        "runs release the lease"
    );
}

#[tokio::test]
async fn deleting_a_registry_frees_only_the_blobs_no_other_registry_uses() {
    let server = start(NO_GRACE).await;
    server.registry("c", "oci").await;
    server.registry("d", "oci").await;
    let shared = b"base layer both registries use".repeat(50);
    let (status, _, c_blobs) = server.push_image("c/app", Some("v1"), &[&shared, b"only in c"]).await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _, d_blobs) = server.push_image("d/app", Some("v1"), &[&shared, b"only in d"]).await;
    assert_eq!(status, StatusCode::CREATED);
    // Layers, the config (the same in both), and two manifests.
    assert_eq!(server.objects("blobs").await.len(), 6);

    let (status, _) = server.request(Method::DELETE, "/api/v1/orgs/acme/registries/c", &server.admin, None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(server.objects("blobs").await.len(), 6, "deleting only changes metadata");
    let report = server.gc(false).await;
    let freed: BTreeSet<String> =
        report["blobs"].as_array().unwrap().iter().map(|b| b["digest"].as_str().unwrap().to_owned()).collect();
    assert_eq!(freed, [&c_blobs[1], &c_blobs[3]].into_iter().cloned().collect(), "c's own layer and manifest");
    let d_refs: Vec<&str> = d_blobs.iter().map(String::as_str).collect();
    assert_eq!(server.objects("blobs").await, Server::keys(&d_refs), "the shared layer and config stay");
    assert_eq!(server.pull("d/app", "v1").await, StatusCode::OK);

    // A new registry with the same name starts empty.
    server.registry("c", "oci").await;
    assert_eq!(server.pull("c/app", "v1").await, StatusCode::NOT_FOUND);
    let response = server.oci(Method::GET, &format!("c/app/blobs/{}", c_blobs[0])).await.send().await.unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND, "the shared layer is not linked to the new registry");
}

/// A snapshot file replaced by a newer deploy loses its version's ref, but a
/// client may still be downloading it: it is kept for the grace period
/// counted from the replacement, not from its own upload.
#[tokio::test]
async fn replaced_maven_snapshot_files_get_a_fresh_grace_period() {
    let grace = TimeDelta::milliseconds(800);
    let server = start(GcConfig { grace, upload_ttl: grace }).await;
    server.registry("jvm", "maven").await;
    let path = "/maven/acme/jvm/com/acme/lib/1.0-SNAPSHOT/lib-1.0-SNAPSHOT.jar";
    let deploy = |body: &'static [u8]| {
        server.http.put(format!("{}{path}", server.base)).basic_auth("ci", Some(&server.admin)).body(body).send()
    };
    assert_eq!(deploy(b"first build").await.unwrap().status(), StatusCode::CREATED);
    tokio::time::sleep(grace.to_std().unwrap() * 2).await;
    assert_eq!(deploy(b"second build").await.unwrap().status(), StatusCode::CREATED);
    let first = Server::keys(&[&digest(b"first build")]);
    server.gc(false).await;
    assert!(server.objects("blobs").await.is_superset(&first), "collected right after the replacement");
    tokio::time::sleep(grace.to_std().unwrap() * 2).await;
    server.gc(false).await;
    let left = server.objects("blobs").await;
    assert!(left.is_disjoint(&first) && left.is_superset(&Server::keys(&[&digest(b"second build")])), "{left:?}");
}
