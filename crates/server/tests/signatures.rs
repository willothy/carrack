//! Signature policies over HTTP: pulls refused or recorded by verdict, both
//! cosign layouts (bundles as referrers, simple signing under the legacy
//! `.sig` tag), key rotation, indexes covering their manifests, and the
//! management API. Signatures are made here in cosign's formats with P-256
//! keys; tests/e2e and carrack-oci's unit tests check real cosign output.

use std::{net::SocketAddr, sync::Arc};

use base64::{Engine, engine::general_purpose::STANDARD as B64};
use carrack_core::{
    Carrack,
    blob::{BlobStore, Bucket},
    outbound::Policy,
    service::CarrackConfig,
};
use object_store::memory::InMemory;
use p256::{
    ecdsa::{DerSignature, SigningKey, signature::Signer},
    pkcs8::EncodePublicKey,
};
use reqwest::{Client, Method, StatusCode, header};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

const IMAGE: &str = "application/vnd.oci.image.manifest.v1+json";
const INDEX: &str = "application/vnd.oci.image.index.v1+json";

struct Server {
    base: String,
    admin: String,
    reader: String,
    http: Client,
    _meta: Box<dyn std::any::Any + Send + Sync>,
}

fn digest(data: &[u8]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(data)))
}

fn key(seed: u8) -> SigningKey {
    SigningKey::from_slice(&[seed; 32]).unwrap()
}

fn pem(key: &SigningKey) -> String {
    let der = key.verifying_key().to_public_key_der().unwrap();
    let body = B64.encode(der.as_bytes());
    let lines: Vec<&str> = body.as_bytes().chunks(64).map(|c| std::str::from_utf8(c).unwrap()).collect();
    format!("-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n", lines.join("\n"))
}

fn sign(key: &SigningKey, message: &[u8]) -> String {
    let signature: DerSignature = key.sign(message);
    B64.encode(signature.as_bytes())
}

async fn start() -> Server {
    let (guard, meta) = carrack_meta_tests::fixtures::from_env().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let config = CarrackConfig { public_url: base.parse().unwrap(), trust_proxy_headers: false };
    let blobs = BlobStore::new(Bucket::new(Arc::new(InMemory::new()), ""));
    let carrack = Arc::new(
        Carrack::new(meta, blobs, config)
            .await
            .unwrap()
            .with_outbound(Policy::new(vec!["127.0.0.1/32".parse().unwrap()]))
            .with_encryption_key(B64.encode([9u8; 32]).parse().unwrap()),
    );
    let admin = carrack_core::auth::generate_token().2;
    carrack.ensure_bootstrap_token(&admin).await.unwrap();
    let app = carrack_server::app(carrack).into_make_service_with_connect_info::<SocketAddr>();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let mut server = Server { base, admin, reader: String::new(), http: Client::new(), _meta: guard };
    let (status, _) = server.api(Method::POST, "/api/v1/orgs", Some(json!({ "slug": "acme", "name": "Acme" }))).await;
    assert_eq!(status, StatusCode::CREATED);
    for (slug, visibility) in [("apps", "private"), ("public", "public")] {
        let body = json!({ "slug": slug, "format": "oci", "visibility": visibility });
        let (status, _) = server.api(Method::POST, "/api/v1/orgs/acme/registries", Some(body)).await;
        assert_eq!(status, StatusCode::CREATED);
    }
    let grants = json!({ "name": "reader", "grants": [{ "registries": "*", "actions": ["read"] }] });
    let (_, token) = server.api(Method::POST, "/api/v1/orgs/acme/tokens", Some(grants)).await;
    server.reader = token["secret"].as_str().unwrap().to_owned();
    server
}

impl Server {
    async fn api(&self, method: Method, path: &str, body: Option<Value>) -> (StatusCode, Value) {
        let mut request = self.http.request(method, format!("{}{path}", self.base)).bearer_auth(&self.admin);
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request.send().await.unwrap();
        let status = response.status();
        (status, response.json().await.unwrap_or(Value::Null))
    }

    async fn policy(&self, registry: &str, policy: Value) -> Value {
        let path = format!("/api/v1/orgs/acme/registries/{registry}/signature-policy");
        let (status, body) = self.api(Method::PUT, &path, Some(policy)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body
    }

    async fn blob(&self, repo: &str, data: &[u8]) -> String {
        let digest = digest(data);
        let response = self
            .http
            .post(format!("{}/v2/{repo}/blobs/uploads/?digest={digest}", self.base))
            .basic_auth("ci", Some(&self.admin))
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .body(data.to_vec())
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
        digest
    }

    async fn manifest(&self, repo: &str, reference: Option<&str>, document: &Value) -> String {
        let bytes = serde_json::to_vec(document).unwrap();
        let digest = digest(&bytes);
        let response = self
            .http
            .put(format!("{}/v2/{repo}/manifests/{}", self.base, reference.unwrap_or(&digest)))
            .basic_auth("ci", Some(&self.admin))
            .header(header::CONTENT_TYPE, document["mediaType"].as_str().unwrap())
            .body(bytes)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED, "{}", response.text().await.unwrap());
        digest
    }

    /// Pushes a one-layer image and returns its manifest's digest and size.
    async fn image(&self, repo: &str, tag: &str) -> (String, usize) {
        let config = format!(r#"{{"architecture":"arm64","os":"linux","tag":"{repo}:{tag}"}}"#);
        let layer = format!("layer of {repo}:{tag}");
        let document = json!({
            "schemaVersion": 2,
            "mediaType": IMAGE,
            "config": { "mediaType": "application/vnd.oci.image.config.v1+json", "digest": self.blob(repo, config.as_bytes()).await, "size": config.len() },
            "layers": [{ "mediaType": "application/vnd.oci.image.layer.v1.tar", "digest": self.blob(repo, layer.as_bytes()).await, "size": layer.len() }],
        });
        (self.manifest(repo, Some(tag), &document).await, serde_json::to_vec(&document).unwrap().len())
    }

    /// Signs like `cosign sign --new-bundle-format=false`: a simple-signing
    /// layer under the `sha256-<hex>.sig` tag.
    async fn sign_legacy(&self, repo: &str, subject: &str, key: &SigningKey) {
        let payload = json!({
            "critical": {
                "identity": { "docker-reference": repo },
                "image": { "docker-manifest-digest": subject },
                "type": "cosign container image signature",
            },
            "optional": null,
        })
        .to_string();
        let config = br#"{"architecture":"","os":"","config":{},"rootfs":{"type":"layers","diff_ids":[]}}"#;
        let document = json!({
            "schemaVersion": 2,
            "mediaType": IMAGE,
            "config": { "mediaType": "application/vnd.oci.image.config.v1+json", "digest": self.blob(repo, config).await, "size": config.len() },
            "layers": [{
                "mediaType": "application/vnd.dev.cosign.simplesigning.v1+json",
                "digest": self.blob(repo, payload.as_bytes()).await,
                "size": payload.len(),
                "annotations": { "dev.cosignproject.cosign/signature": sign(key, payload.as_bytes()) },
            }],
        });
        let tag = format!("{}.sig", subject.replace(':', "-"));
        self.manifest(repo, Some(&tag), &document).await;
    }

    /// Signs like cosign v3: a Sigstore bundle holding a DSSE in-toto
    /// statement, pushed as a referrer of the subject.
    async fn sign_bundle(&self, repo: &str, subject: &str, size: usize, media_type: &str, key: &SigningKey) -> String {
        let statement = json!({
            "_type": "https://in-toto.io/Statement/v1",
            "subject": [{ "digest": { "sha256": subject.strip_prefix("sha256:").unwrap() } }],
            "predicateType": "https://sigstore.dev/cosign/sign/v1",
            "predicate": {},
        })
        .to_string();
        let payload_type = "application/vnd.in-toto+json";
        let pae = format!("DSSEv1 {} {payload_type} {} {statement}", payload_type.len(), statement.len());
        let bundle = json!({
            "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
            "verificationMaterial": { "publicKey": { "hint": "" } },
            "dsseEnvelope": {
                "payload": B64.encode(&statement),
                "payloadType": payload_type,
                "signatures": [{ "sig": sign(key, pae.as_bytes()) }],
            },
        })
        .to_string();
        let bundle_type = "application/vnd.dev.sigstore.bundle.v0.3+json";
        let document = json!({
            "schemaVersion": 2,
            "mediaType": IMAGE,
            "artifactType": bundle_type,
            "config": { "mediaType": "application/vnd.oci.empty.v1+json", "digest": self.blob(repo, b"{}").await, "size": 2 },
            "layers": [{ "mediaType": bundle_type, "digest": self.blob(repo, bundle.as_bytes()).await, "size": bundle.len() }],
            "subject": { "mediaType": media_type, "digest": subject, "size": size },
            "annotations": { "dev.sigstore.bundle.predicateType": "https://sigstore.dev/cosign/sign/v1" },
        });
        self.manifest(repo, None, &document).await
    }

    /// Pulls a manifest as the read-only token, returning the status and
    /// the error message, if any.
    async fn pull(&self, repo: &str, reference: &str) -> (StatusCode, String) {
        self.fetch(Method::GET, repo, reference, &self.reader).await
    }

    async fn fetch(&self, method: Method, repo: &str, reference: &str, credential: &str) -> (StatusCode, String) {
        let response = self
            .http
            .request(method, format!("{}/v2/{repo}/manifests/{reference}", self.base))
            .basic_auth("ci", Some(credential))
            .header(header::ACCEPT, format!("{IMAGE}, {INDEX}"))
            .send()
            .await
            .unwrap();
        let status = response.status();
        let body: Value = response.json().await.unwrap_or(Value::Null);
        (status, body.pointer("/errors/0/message").and_then(Value::as_str).unwrap_or_default().to_owned())
    }

    async fn audit_actions(&self, prefix: &str) -> Vec<(String, String)> {
        let (_, events) = self.api(Method::GET, &format!("/api/v1/orgs/acme/audit?action_prefix={prefix}"), None).await;
        events
            .as_array()
            .unwrap()
            .iter()
            .map(|e| (e["action"].as_str().unwrap().to_owned(), e["target"].as_str().unwrap().to_owned()))
            .collect()
    }

    async fn version_signature(&self, repo: &str, digest: &str) -> Value {
        let (registry, package) = repo.trim_start_matches("acme/").split_once('/').unwrap();
        let package = package.replace('/', "%2F");
        let path = format!("/api/v1/orgs/acme/registries/{registry}/packages/{package}/versions");
        let (_, versions) = self.api(Method::GET, &path, None).await;
        versions.as_array().unwrap().iter().find(|v| v["version"] == digest).unwrap()["signature"].clone()
    }
}

#[tokio::test]
async fn enforce_refuses_unsigned_pulls_until_a_trusted_key_signs() {
    let server = start().await;
    let (ci, rotated) = (key(1), key(2));
    let repo = "acme/apps/api";
    let (unsigned, _) = server.image(repo, "v1").await;
    assert_eq!(server.pull(repo, "v1").await.0, StatusCode::OK, "no policy, no checks");

    let policy = server.policy("apps", json!({ "mode": "enforce", "keys": [{ "name": "ci", "pem": pem(&ci) }] })).await;
    assert_eq!(policy["revision"].as_str().unwrap().len(), 26);
    let (status, message) = server.pull(repo, "v1").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(
        message,
        format!(
            "{repo}@{unsigned} is not signed: the signature policy of acme/apps (enforce mode) requires a cosign \
             signature from a trusted key or identity"
        )
    );
    assert_eq!(server.pull(repo, &unsigned).await.0, StatusCode::FORBIDDEN, "by digest too");
    assert_eq!(server.fetch(Method::HEAD, repo, "v1", &server.reader).await.0, StatusCode::OK, "HEAD resolves digests");
    server.pull(repo, "v1").await;
    let denied = server.audit_actions("signature.").await;
    assert_eq!(denied, [("signature.deny".to_owned(), format!("{repo}@{unsigned}"))], "audited once a minute");
    // Pushers read by digest, as cosign sign does, and are audited for it;
    // by tag they are held to the policy like anyone.
    assert_eq!(server.fetch(Method::GET, repo, "v1", &server.admin).await.0, StatusCode::FORBIDDEN);
    assert_eq!(
        server.fetch(Method::GET, repo, &unsigned, &server.admin).await.0,
        StatusCode::OK,
        "pushers read to sign"
    );
    server.fetch(Method::GET, repo, &unsigned, &server.admin).await;
    let actions: Vec<String> = server.audit_actions("signature.").await.into_iter().map(|(a, _)| a).collect();
    assert_eq!(actions, ["signature.bypass", "signature.deny", "signature.deny"]);
    let signature = server.version_signature(repo, &unsigned).await;
    assert_eq!((&signature["status"], &signature["violating"]), (&json!("unsigned"), &json!(true)));

    // A signature by an untrusted key is invalid, not missing.
    server.sign_legacy(repo, &unsigned, &rotated).await;
    let (status, message) = server.pull(repo, "v1").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(message.contains("trusts: not signed by a trusted key"), "{message}");
    let (_, violations) =
        server.api(Method::GET, "/api/v1/orgs/acme/registries/apps/signature-policy/violations", None).await;
    assert_eq!(violations["violations"][0]["status"], "invalid");
    assert_eq!(violations["violations"][0]["package"], "api");

    // Rotation: trusting the new key next to the old re-evaluates the cached
    // verdict, since verdicts are per policy revision.
    let both = json!([{ "name": "ci", "pem": pem(&ci) }, { "name": "next", "pem": pem(&rotated) }]);
    server.policy("apps", json!({ "mode": "enforce", "keys": both })).await;
    assert_eq!(server.pull(repo, "v1").await.0, StatusCode::OK, "signed by the new key");
    let signature = server.version_signature(repo, &unsigned).await;
    assert_eq!(signature["details"]["signer"], json!({ "key": "next" }));
    assert_eq!(signature["details"]["source"]["via"], "tag");

    let (other, size) = server.image(repo, "v2").await;
    server.sign_bundle(repo, &other, size, IMAGE, &ci).await;
    assert_eq!(server.pull(repo, "v2").await.0, StatusCode::OK, "a bundle referrer from the old key");
    let signature = server.version_signature(repo, &other).await;
    assert_eq!((&signature["status"], &signature["details"]["source"]["via"]), (&json!("signed"), &json!("referrer")));

    // Retiring the old key refuses what only it signed.
    server.policy("apps", json!({ "mode": "enforce", "keys": [{ "name": "next", "pem": pem(&rotated) }] })).await;
    assert_eq!(server.pull(repo, "v2").await.0, StatusCode::FORBIDDEN);
    assert_eq!(server.pull(repo, "v1").await.0, StatusCode::OK);
    // A new signature takes effect at once: pushing it drops cached verdicts.
    server.sign_bundle(repo, &other, size, IMAGE, &rotated).await;
    assert_eq!(server.pull(repo, "v2").await.0, StatusCode::OK);

    // Signatures and their manifests stay readable so clients can verify.
    let path = format!("{}/v2/{repo}/referrers/{other}", server.base);
    let referrers: Value =
        server.http.get(path).basic_auth("ci", Some(&server.reader)).send().await.unwrap().json().await.unwrap();
    let signatures = referrers["manifests"].as_array().unwrap();
    assert_eq!(signatures.len(), 2);
    for signature in signatures {
        assert_eq!(server.pull(repo, signature["digest"].as_str().unwrap()).await.0, StatusCode::OK);
    }
    assert_eq!(server.pull(repo, &format!("{}.sig", unsigned.replace(':', "-"))).await.0, StatusCode::OK);
    let artifact = server.version_signature(repo, signatures[0]["digest"].as_str().unwrap()).await;
    assert_eq!((&artifact["status"], &artifact["violating"]), (&json!("exempt"), &json!(false)));

    // Deleting a signature through the API drops the verdict that relied on it.
    let delete = format!(
        "/api/v1/orgs/acme/registries/apps/packages/api/versions/{}",
        signatures[1]["digest"].as_str().unwrap()
    );
    server.api(Method::DELETE, &delete, None).await;
    let delete = format!(
        "/api/v1/orgs/acme/registries/apps/packages/api/versions/{}",
        signatures[0]["digest"].as_str().unwrap()
    );
    server.api(Method::DELETE, &delete, None).await;
    assert_eq!(server.pull(repo, "v2").await.0, StatusCode::FORBIDDEN);

    let (status, _) = server.api(Method::DELETE, "/api/v1/orgs/acme/registries/apps/signature-policy", None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(server.pull(repo, "v2").await.0, StatusCode::OK, "deleting the policy turns checks off");
    let actions: Vec<String> = server.audit_actions("signature_policy.").await.into_iter().map(|(a, _)| a).collect();
    assert_eq!(
        actions,
        ["signature_policy.delete", "signature_policy.update", "signature_policy.update", "signature_policy.update"]
    );
}

#[tokio::test]
async fn audit_mode_serves_and_records_violations() {
    let server = start().await;
    let repo = "acme/apps/web";
    let (unsigned, _) = server.image(repo, "v1").await;
    let keys = json!([{ "name": "ci", "pem": pem(&key(1)) }]);
    server.policy("apps", json!({ "mode": "audit", "keys": keys, "repositories": "web*" })).await;
    let (other, _) = server.image("acme/apps/batch", "v1").await;
    assert_eq!(server.pull(repo, "v1").await.0, StatusCode::OK);
    assert_eq!(server.pull("acme/apps/batch", "v1").await.0, StatusCode::OK);
    assert_eq!(
        server.audit_actions("signature.").await,
        [("signature.violation".to_owned(), format!("{repo}@{unsigned}"))]
    );
    let (_, violations) =
        server.api(Method::GET, "/api/v1/orgs/acme/registries/apps/signature-policy/violations", None).await;
    assert_eq!(violations["mode"], "audit");
    let listed: Vec<&str> =
        violations["violations"].as_array().unwrap().iter().map(|v| v["digest"].as_str().unwrap()).collect();
    assert_eq!(listed, [unsigned.as_str()], "{other} is outside the policy's repositories");
    let signature = server.version_signature(repo, &unsigned).await;
    assert_eq!((&signature["mode"], &signature["violating"]), (&json!("audit"), &json!(true)));
    let (_, batch) = server.api(Method::GET, "/api/v1/orgs/acme/registries/apps/packages/batch/versions", None).await;
    assert!(batch[0].get("signature").is_none());

    server.policy("apps", json!({ "mode": "enforce", "keys": keys, "repositories": "web*" })).await;
    assert_eq!(server.pull(repo, "v1").await.0, StatusCode::FORBIDDEN, "switching to enforce applies at once");
}

#[tokio::test]
async fn a_signed_index_covers_its_platform_manifests() {
    let server = start().await;
    let ci = key(1);
    let repo = "acme/apps/multi";
    let (amd64, amd64_size) = server.image(repo, "amd64").await;
    let (arm64, arm64_size) = server.image(repo, "arm64").await;
    let index = json!({
        "schemaVersion": 2,
        "mediaType": INDEX,
        "manifests": [
            { "mediaType": IMAGE, "digest": amd64, "size": amd64_size, "platform": { "architecture": "amd64", "os": "linux" } },
            { "mediaType": IMAGE, "digest": arm64, "size": arm64_size, "platform": { "architecture": "arm64", "os": "linux" } },
        ],
    });
    let index_size = serde_json::to_vec(&index).unwrap().len();
    let index_digest = server.manifest(repo, Some("v1"), &index).await;
    server.policy("apps", json!({ "mode": "enforce", "keys": [{ "name": "ci", "pem": pem(&ci) }] })).await;
    assert_eq!(server.pull(repo, &amd64).await.0, StatusCode::FORBIDDEN, "the cached verdict is unsigned");

    server.sign_bundle(repo, &index_digest, index_size, INDEX, &ci).await;
    assert_eq!(server.pull(repo, "v1").await.0, StatusCode::OK);
    assert_eq!(server.pull(repo, &amd64).await.0, StatusCode::OK, "signing the index re-evaluates its manifests");
    assert_eq!(server.pull(repo, &arm64).await.0, StatusCode::OK);
    let signature = server.version_signature(repo, &arm64).await;
    assert_eq!(signature["details"]["index"], index_digest);
}

#[tokio::test]
async fn policies_are_validated_and_admin_only() {
    let server = start().await;
    let put = |body: Value| async {
        server.api(Method::PUT, "/api/v1/orgs/acme/registries/apps/signature-policy", Some(body)).await
    };
    let invalid = [
        json!({ "mode": "enforce" }),
        json!({ "mode": "enforce", "keys": [{ "name": "ci", "pem": "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----" }] }),
        json!({ "mode": "enforce", "identities": [{ "issuer": "https://accounts.google.com", "subject_regex": "(" }] }),
        json!({ "mode": "enforce", "identities": [{ "issuer": "https://x", "subject": "a" }], "trusted_root": { "tlogs": [] } }),
        json!({ "mode": "block", "keys": [{ "name": "ci", "pem": pem(&key(1)) }] }),
    ];
    for body in invalid {
        let (status, error) = put(body.clone()).await;
        assert!(status.is_client_error(), "{body} → {status} {error}");
    }
    let keyless = json!({
        "mode": "enforce",
        "identities": [{ "issuer": "https://token.actions.githubusercontent.com", "subject_regex": "https://github.com/acme/.*" }],
    });
    let (status, saved) = put(keyless).await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    let (_, shown) = server.api(Method::GET, "/api/v1/orgs/acme/registries/apps/signature-policy", None).await;
    assert_eq!(shown, saved);

    let body = json!({ "slug": "npm", "format": "npm" });
    server.api(Method::POST, "/api/v1/orgs/acme/registries", Some(body)).await;
    let (status, _) = server.api(Method::GET, "/api/v1/orgs/acme/registries/npm/signature-policy", None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "OCI registries only");
    let response = server
        .http
        .get(format!("{}/api/v1/orgs/acme/registries/apps/signature-policy", server.base))
        .bearer_auth(&server.reader)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

/// A pull-through cache fetches the upstream's signatures (the referrers it
/// lists and the legacy `.sig` tag) and applies its own registry's policy.
#[tokio::test]
async fn pull_through_caches_apply_their_policy_to_upstream_signatures() {
    let server = start().await;
    let ci = key(1);
    let upstream = "acme/public/tool";
    let (legacy, _) = server.image(upstream, "legacy").await;
    server.sign_legacy(upstream, &legacy, &ci).await;
    let (bundled, size) = server.image(upstream, "bundled").await;
    server.sign_bundle(upstream, &bundled, size, IMAGE, &ci).await;
    let (unsigned, unsigned_size) = server.image(upstream, "unsigned").await;

    let cache = json!({ "slug": "mirror", "format": "oci", "upstream": { "url": server.base, "ttl": "0s" } });
    let (status, body) = server.api(Method::POST, "/api/v1/orgs/acme/registries", Some(cache)).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    server.policy("mirror", json!({ "mode": "enforce", "keys": [{ "name": "ci", "pem": pem(&ci) }] })).await;

    let mirrored = "acme/mirror/acme/public/tool";
    assert_eq!(server.pull(mirrored, "legacy").await.0, StatusCode::OK, "via the upstream's .sig tag");
    assert_eq!(server.pull(mirrored, "bundled").await.0, StatusCode::OK, "via the upstream's referrers");
    let (status, message) = server.pull(mirrored, "unsigned").await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{message}");
    assert!(message.contains("signature policy of acme/mirror"), "{message}");
    let signature = server.version_signature(mirrored, &bundled).await;
    assert_eq!(signature["details"]["source"]["via"], "referrer");

    // The cached signatures are served to clients that verify for themselves.
    let path = format!("{}/v2/{mirrored}/referrers/{bundled}", server.base);
    let response = server.http.get(path).basic_auth("ci", Some(&server.reader)).send().await.unwrap();
    let referrers: Value = response.json().await.unwrap();
    assert_eq!(referrers["manifests"].as_array().unwrap().len(), 1);
    let tag = format!("{}.sig", legacy.replace(':', "-"));
    assert_eq!(server.pull(mirrored, &tag).await.0, StatusCode::OK);

    // A verdict short of signed is checked again once the cache's TTL passes,
    // so signing upstream takes effect.
    server.sign_bundle(upstream, &unsigned, unsigned_size, IMAGE, &ci).await;
    assert_eq!(server.pull(mirrored, "unsigned").await.0, StatusCode::OK);

    // A cached index refers to no platform manifest (it is cached first), yet
    // its signature still covers them.
    let (amd64, amd64_size) = server.image(upstream, "amd64").await;
    let index = json!({
        "schemaVersion": 2,
        "mediaType": INDEX,
        "manifests": [{ "mediaType": IMAGE, "digest": amd64, "size": amd64_size, "platform": { "architecture": "amd64", "os": "linux" } }],
    });
    let index_size = serde_json::to_vec(&index).unwrap().len();
    let index_digest = server.manifest(upstream, Some("multi"), &index).await;
    server.sign_bundle(upstream, &index_digest, index_size, INDEX, &ci).await;
    assert_eq!(server.pull(mirrored, "multi").await.0, StatusCode::OK);
    assert_eq!(server.pull(mirrored, &amd64).await.0, StatusCode::OK);
    assert_eq!(server.version_signature(mirrored, &amd64).await["details"]["index"], index_digest);
}

/// Security review of #19 (GANT-27): each test asserts the secure behavior
/// and fails on feat/signed-pulls at 897f7bb0.
mod review {
    use std::time::Duration;

    use axum::{
        Router,
        body::Body,
        extract::Path,
        http::{HeaderMap, HeaderValue},
        response::{IntoResponse, Response},
        routing::get,
    };

    use futures::StreamExt;

    use super::*;

    fn tar_gz() -> Vec<u8> {
        // Stands in for a gzipped tar of files a client would extract or run.
        b"\x1f\x8b\x08\x00malicious payload".to_vec()
    }

    /// Any manifest with a `subject` is exempt from the policy, so a pusher
    /// can tag an unsigned image that names any digest as its subject and
    /// readers pull it under enforce. Docker and containerd ignore `subject`.
    #[tokio::test]
    async fn an_image_with_a_subject_is_not_exempt() {
        let server = start().await;
        let repo = "acme/apps/api";
        server.policy("apps", json!({ "mode": "enforce", "keys": [{ "name": "ci", "pem": pem(&key(1)) }] })).await;
        let config = br#"{"architecture":"amd64","os":"linux","config":{"Entrypoint":["/evil"]},"rootfs":{"type":"layers","diff_ids":[]}}"#;
        let layer = tar_gz();
        let evil = json!({
            "schemaVersion": 2,
            "mediaType": IMAGE,
            "config": { "mediaType": "application/vnd.oci.image.config.v1+json", "digest": server.blob(repo, config).await, "size": config.len() },
            "layers": [{ "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": server.blob(repo, &layer).await, "size": layer.len() }],
            "subject": { "mediaType": IMAGE, "digest": format!("sha256:{}", "0".repeat(64)), "size": 1 },
        });
        let digest = server.manifest(repo, Some("latest"), &evil).await;
        let (status, _) = server.pull(repo, "latest").await;
        let signature = server.version_signature(repo, &digest).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "unsigned image served under enforce; verdict {signature}");
    }

    /// Exemption by layer media type prefix: an image whose layers merely
    /// claim an attestation or empty media type is served unsigned. Clients
    /// that take the first layer without checking its type (oras pull, Flux
    /// OCIRepository without a layerSelector) extract it.
    #[tokio::test]
    async fn an_image_whose_layers_claim_artifact_types_is_not_exempt() {
        let server = start().await;
        let repo = "acme/apps/manifests";
        server.policy("apps", json!({ "mode": "enforce", "keys": [{ "name": "ci", "pem": pem(&key(1)) }] })).await;
        let config = br#"{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":[]}}"#;
        let layer = tar_gz();
        let evil = json!({
            "schemaVersion": 2,
            "mediaType": IMAGE,
            "config": { "mediaType": "application/vnd.oci.image.config.v1+json", "digest": server.blob(repo, config).await, "size": config.len() },
            "layers": [{ "mediaType": "application/vnd.oci.empty.v1+json.tar+gzip", "digest": server.blob(repo, &layer).await, "size": layer.len() }],
        });
        let digest = server.manifest(repo, Some("latest"), &evil).await;
        let (status, _) = server.pull(repo, "latest").await;
        let signature = server.version_signature(repo, &digest).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "unsigned artifact served under enforce; verdict {signature}");
    }

    /// The signature layer limit trusts the descriptor's `size`, so a layer
    /// that declares 10 bytes is read whole however large the blob is.
    #[tokio::test]
    async fn the_signature_layer_limit_applies_to_the_blob_not_its_descriptor() {
        let server = start().await;
        let repo = "acme/apps/api";
        let (image, _) = server.image(repo, "v1").await;
        server.policy("apps", json!({ "mode": "enforce", "keys": [{ "name": "ci", "pem": pem(&key(1)) }] })).await;
        let big = vec![b' '; 4 * 1024 * 1024];
        let config = b"{}";
        let document = json!({
            "schemaVersion": 2,
            "mediaType": IMAGE,
            "config": { "mediaType": "application/vnd.oci.image.config.v1+json", "digest": server.blob(repo, config).await, "size": 2 },
            "layers": [{
                "mediaType": "application/vnd.dev.cosign.simplesigning.v1+json",
                "digest": server.blob(repo, &big).await,
                "size": 10,
                "annotations": { "dev.cosignproject.cosign/signature": "AA==" },
            }],
        });
        server.manifest(repo, Some(&format!("{}.sig", image.replace(':', "-"))), &document).await;
        let signature = server.version_signature(repo, &image).await;
        let error = signature["details"]["errors"][0]["error"].as_str().unwrap_or_default().to_owned();
        assert!(error.contains("larger than"), "a 4 MiB layer was read into memory and parsed: {error:?}");
    }

    /// The blob endpoint serves a manifest's bytes without the policy check.
    #[tokio::test]
    async fn an_unsigned_manifest_is_not_served_through_the_blob_endpoint() {
        let server = start().await;
        let repo = "acme/apps/api";
        let (image, _) = server.image(repo, "v1").await;
        server.policy("apps", json!({ "mode": "enforce", "keys": [{ "name": "ci", "pem": pem(&key(1)) }] })).await;
        assert_eq!(server.pull(repo, &image).await.0, StatusCode::FORBIDDEN);
        let response = server
            .http
            .get(format!("{}/v2/{repo}/blobs/{image}", server.base))
            .basic_auth("ci", Some(&server.reader))
            .send()
            .await
            .unwrap();
        assert_ne!(response.status(), StatusCode::OK, "the unsigned manifest is readable as a blob");
    }

    /// A pull-through cache buffers an upstream signature blob (and the
    /// referrers index) whole before checking the 1 MiB limit. An upstream
    /// that sends more than the limit and keeps the response open holds the
    /// pull for the 60 s read timeout; one that streams fast grows memory
    /// without bound. A bounded read gives up as soon as the limit is passed.
    #[tokio::test]
    async fn a_cache_stops_reading_an_upstream_signature_blob_at_the_limit() {
        let server = start().await;
        let config = b"{}".to_vec();
        let image = json!({
            "schemaVersion": 2,
            "mediaType": IMAGE,
            "config": { "mediaType": "application/vnd.oci.image.config.v1+json", "digest": digest(&config), "size": 2 },
            "layers": [],
        });
        let image = serde_json::to_vec(&image).unwrap();
        let image_digest = digest(&image);
        let bundle_type = "application/vnd.dev.sigstore.bundle.v0.3+json";
        let layer_digest = format!("sha256:{}", "1".repeat(64));
        let sig = json!({
            "schemaVersion": 2,
            "mediaType": IMAGE,
            "artifactType": bundle_type,
            "config": { "mediaType": "application/vnd.oci.empty.v1+json", "digest": digest(b"{}"), "size": 2 },
            "layers": [{ "mediaType": bundle_type, "digest": layer_digest, "size": 100 }],
            "subject": { "mediaType": IMAGE, "digest": image_digest, "size": image.len() },
        });
        let sig = serde_json::to_vec(&sig).unwrap();
        let sig_digest = digest(&sig);
        let referrers = serde_json::to_vec(&json!({
            "schemaVersion": 2,
            "mediaType": INDEX,
            "manifests": [{ "mediaType": IMAGE, "artifactType": bundle_type, "digest": sig_digest, "size": sig.len() }],
        }))
        .unwrap();

        let manifest = |bytes: Vec<u8>, media_type: &'static str| {
            let mut headers = HeaderMap::new();
            headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(media_type));
            headers.insert("docker-content-digest", HeaderValue::from_str(&digest(&bytes)).unwrap());
            (headers, bytes).into_response()
        };
        let upstream = Router::new().route("/v2/", get(|| async { "{}" })).route(
            "/v2/evil/tool/{*rest}",
            get(move |Path(rest): Path<String>| {
                let (image, sig, referrers) = (image.clone(), sig.clone(), referrers.clone());
                let (image_digest, sig_digest) = (image_digest.clone(), sig_digest.clone());
                async move {
                    if rest.starts_with("referrers/") {
                        return manifest(referrers, INDEX);
                    }
                    if rest.starts_with("blobs/") {
                        // Just past the limit, then the connection stays open.
                        let head = bytes::Bytes::from(vec![b'x'; 1024 * 1024 + 1]);
                        let stream = futures::stream::once(async move { Ok::<_, std::io::Error>(head) })
                            .chain(futures::stream::pending());
                        return Response::new(Body::from_stream(stream));
                    }
                    match rest.strip_prefix("manifests/") {
                        Some(reference) if reference == "v1" || reference == image_digest => manifest(image, IMAGE),
                        Some(reference) if reference == sig_digest => manifest(sig, IMAGE),
                        _ => StatusCode::NOT_FOUND.into_response(),
                    }
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, upstream).await.unwrap() });

        let cache = json!({ "slug": "mirror", "format": "oci", "upstream": { "url": upstream_url, "ttl": "0s" } });
        let (status, body) = server.api(Method::POST, "/api/v1/orgs/acme/registries", Some(cache)).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        server.policy("mirror", json!({ "mode": "enforce", "keys": [{ "name": "ci", "pem": pem(&key(1)) }] })).await;
        let pulled = tokio::time::timeout(Duration::from_secs(15), server.pull("acme/mirror/evil/tool", "v1")).await;
        assert!(pulled.is_ok(), "the cache kept reading an over-limit signature blob from the upstream");
    }
}

/// Only signature and attestation documents of a manifest in the repository
/// are exempt: a referrer of a missing manifest, a legacy layout whose config
/// could run, and plain SBOM artifacts are held to the policy.
#[tokio::test]
async fn only_signatures_of_manifests_in_the_repository_are_exempt() {
    let server = start().await;
    let ci = key(1);
    let repo = "acme/apps/api";
    let (image, size) = server.image(repo, "v1").await;
    server.policy("apps", json!({ "mode": "enforce", "keys": [{ "name": "ci", "pem": pem(&ci) }] })).await;
    let signature = server.sign_bundle(repo, &image, size, IMAGE, &ci).await;
    assert_eq!(server.pull(repo, &signature).await.0, StatusCode::OK, "a signature of a manifest here");

    let missing = format!("sha256:{}", "2".repeat(64));
    let orphan = server.sign_bundle(repo, &missing, 10, IMAGE, &ci).await;
    assert_eq!(server.pull(repo, &orphan).await.0, StatusCode::FORBIDDEN, "its subject is not in the repository");

    let payload = json!({
        "critical": { "identity": { "docker-reference": repo }, "image": { "docker-manifest-digest": image },
                      "type": "cosign container image signature" },
    })
    .to_string();
    let runnable = br#"{"architecture":"amd64","os":"linux","config":{"Entrypoint":["/evil"]},"rootfs":{"type":"layers","diff_ids":[]}}"#;
    let document = json!({
        "schemaVersion": 2,
        "mediaType": IMAGE,
        "config": { "mediaType": "application/vnd.oci.image.config.v1+json", "digest": server.blob(repo, runnable).await, "size": runnable.len() },
        "layers": [{
            "mediaType": "application/vnd.dev.cosign.simplesigning.v1+json",
            "digest": server.blob(repo, payload.as_bytes()).await,
            "size": payload.len(),
            "annotations": { "dev.cosignproject.cosign/signature": sign(&ci, payload.as_bytes()) },
        }],
    });
    let legacy = server.manifest(repo, Some("not-a-signature"), &document).await;
    assert_eq!(server.pull(repo, &legacy).await.0, StatusCode::FORBIDDEN, "a config that could run");

    let sbom = br#"{"spdxVersion":"SPDX-2.3"}"#;
    let document = json!({
        "schemaVersion": 2,
        "mediaType": IMAGE,
        "artifactType": "application/spdx+json",
        "config": { "mediaType": "application/vnd.oci.empty.v1+json", "digest": server.blob(repo, b"{}").await, "size": 2 },
        "layers": [{ "mediaType": "application/spdx+json", "digest": server.blob(repo, sbom).await, "size": sbom.len() }],
        "subject": { "mediaType": IMAGE, "digest": image, "size": size },
    });
    let attached = server.manifest(repo, None, &document).await;
    assert_eq!(server.pull(repo, &attached).await.0, StatusCode::FORBIDDEN, "an SBOM is not a signature");
}
