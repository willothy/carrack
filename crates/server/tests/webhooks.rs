//! Webhooks end to end against an in-process receiver: signatures, retries
//! with backoff, auto-disabling, redelivery, pings, secret rotation, and
//! several replicas delivering each event once.

use std::{
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use axum::{
    Router,
    body::Bytes,
    http::{HeaderMap, StatusCode as AxumStatus},
    routing::post,
};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use carrack_core::{
    Carrack,
    blob::{BlobStore, Bucket},
    encryption::EncryptionKey,
    meta::MetaStore,
    outbound::Policy,
    service::CarrackConfig,
    webhook::verify_signature,
};
use carrack_server::{
    Settings,
    health::Draining,
    webhooks::{Deliverer, WebhookConfig},
};
use chrono::TimeDelta;
use object_store::memory::InMemory;
use reqwest::{Client, Method, StatusCode};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

#[derive(Clone, Debug)]
struct Received {
    at: Instant,
    event: String,
    event_id: String,
    delivery: String,
    signature: String,
    body: Bytes,
}

/// An endpoint that records what it receives and answers 500 to the first
/// `fail_first` requests (all of them while `fail_first` is `usize::MAX`).
#[derive(Clone, Default)]
struct Receiver {
    received: Arc<Mutex<Vec<Received>>>,
    fail_first: Arc<AtomicUsize>,
    delay: Duration,
}

impl Receiver {
    async fn start(self) -> (String, Self) {
        let state = self.clone();
        let app = Router::new().route(
            "/hook",
            post(move |headers: HeaderMap, body: Bytes| {
                let state = state.clone();
                async move {
                    tokio::time::sleep(state.delay).await;
                    let header = |name: &str| headers.get(name).and_then(|v| v.to_str().ok()).unwrap_or("").to_owned();
                    let mut received = state.received.lock().unwrap();
                    received.push(Received {
                        at: Instant::now(),
                        event: header("carrack-event"),
                        event_id: header("carrack-event-id"),
                        delivery: header("carrack-delivery"),
                        signature: header("carrack-signature"),
                        body,
                    });
                    if received.len() <= state.fail_first.load(Ordering::SeqCst) {
                        (AxumStatus::INTERNAL_SERVER_ERROR, "receiver down for maintenance")
                    } else {
                        (AxumStatus::OK, "thanks")
                    }
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/hook", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (url, self)
    }

    fn received(&self) -> Vec<Received> {
        self.received.lock().unwrap().clone()
    }

    async fn wait_for(&self, n: usize) -> Vec<Received> {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let received = self.received();
            if received.len() >= n {
                return received;
            }
            assert!(Instant::now() < deadline, "received {} of {n} requests", received.len());
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

fn config() -> WebhookConfig {
    WebhookConfig {
        retry_for: TimeDelta::seconds(30),
        first_retry: TimeDelta::milliseconds(400),
        max_retry: TimeDelta::seconds(5),
        disable_after_failures: 1000,
        disable_after: TimeDelta::zero(),
        timeout: Duration::from_secs(2),
        poll: Duration::from_millis(50),
        ..WebhookConfig::default()
    }
}

struct Server {
    base: String,
    admin: String,
    http: Client,
    carrack: Arc<Carrack>,
    _meta: Box<dyn std::any::Any + Send + Sync>,
}

fn key() -> EncryptionKey {
    B64.encode([7u8; 32]).parse().unwrap()
}

/// A server whose webhook worker runs with `config`.
async fn start(config: WebhookConfig) -> Server {
    let (guard, meta) = carrack_meta_tests::fixtures::from_env().await;
    start_on(meta, guard, config, None).await
}

async fn start_on(
    meta: Arc<dyn MetaStore>,
    guard: Box<dyn std::any::Any + Send + Sync>,
    config: WebhookConfig,
    admin: Option<String>,
) -> Server {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let carrack_config = CarrackConfig { public_url: base.parse().unwrap(), trust_proxy_headers: false };
    let blobs = BlobStore::new(Bucket::new(Arc::new(InMemory::new()), ""));
    let carrack = Carrack::new(meta, blobs, carrack_config)
        .await
        .unwrap()
        .with_outbound(Policy::new(vec!["127.0.0.0/8".parse().unwrap()]))
        .with_encryption_key(key());
    let carrack = Arc::new(carrack);
    let first = admin.is_none();
    let admin = admin.unwrap_or_else(|| carrack_core::auth::generate_token().2);
    carrack.ensure_bootstrap_token(&admin).await.unwrap();
    tokio::spawn(Arc::new(Deliverer::new(carrack.clone(), Some(key()), config.clone())).run(Draining::default()));
    let settings = Settings { encryption_key: Some(key()), webhooks: config, ..Settings::default() };
    let app = carrack_server::app_with(carrack.clone(), settings).into_make_service_with_connect_info::<SocketAddr>();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let server = Server { base, admin, http: Client::new(), carrack, _meta: guard };
    if first {
        server.api(Method::POST, "/api/v1/orgs", Some(json!({ "slug": "acme" }))).await;
        for slug in ["containers", "charts"] {
            server
                .api(Method::POST, "/api/v1/orgs/acme/registries", Some(json!({ "slug": slug, "format": "oci" })))
                .await;
        }
    }
    server
}

impl Server {
    async fn request(&self, method: Method, path: &str, body: Option<Value>) -> (StatusCode, Value) {
        let mut request = self.http.request(method, format!("{}{path}", self.base)).bearer_auth(&self.admin);
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request.send().await.unwrap();
        let status = response.status();
        (status, response.json().await.unwrap_or(Value::Null))
    }

    async fn api(&self, method: Method, path: &str, body: Option<Value>) -> Value {
        let (status, body) = self.request(method, path, body).await;
        assert!(status.is_success(), "{path}: {status} {body}");
        body
    }

    async fn webhook(&self, url: &str, events: &[&str], filter: Option<&str>) -> (String, String) {
        let body = json!({ "url": url, "events": events, "filter": filter, "description": "test" });
        let created = self.api(Method::POST, "/api/v1/orgs/acme/webhooks", Some(body)).await;
        (created["id"].as_str().unwrap().to_owned(), created["secret"].as_str().unwrap().to_owned())
    }

    /// Creates and revokes a token: `token.create`, then `token.revoke`.
    async fn token_events(&self) {
        let body = json!({ "name": "ci", "grants": [{ "registry": "*", "actions": ["read"] }], "user_bound": false });
        let token = self.api(Method::POST, "/api/v1/orgs/acme/tokens", Some(body)).await;
        let id = token["token"]["id"].as_str().or(token["id"].as_str()).unwrap().to_owned();
        self.api(Method::DELETE, &format!("/api/v1/orgs/acme/tokens/{id}"), None).await;
    }

    async fn push_image(&self, repo: &str, tag: &str) -> String {
        let layer = format!("layer of {repo}:{tag}").into_bytes();
        let layer_digest = format!("sha256:{}", hex::encode(Sha256::digest(&layer)));
        let response = self
            .http
            .post(format!("{}/v2/acme/{repo}/blobs/uploads/?digest={layer_digest}", self.base))
            .basic_auth("admin", Some(&self.admin))
            .body(layer.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
        let doc = json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": { "mediaType": "application/vnd.oci.image.config.v1+json", "digest": layer_digest, "size": layer.len() },
            "layers": [],
        });
        let bytes = serde_json::to_vec(&doc).unwrap();
        let response = self
            .http
            .put(format!("{}/v2/acme/{repo}/manifests/{tag}", self.base))
            .basic_auth("admin", Some(&self.admin))
            .header("content-type", "application/vnd.oci.image.manifest.v1+json")
            .body(bytes.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
        format!("sha256:{}", hex::encode(Sha256::digest(&bytes)))
    }

    async fn log(&self, webhook: &str) -> Vec<Value> {
        let log = self.api(Method::GET, &format!("/api/v1/orgs/acme/webhooks/{webhook}/deliveries"), None).await;
        log.as_array().unwrap().clone()
    }

    async fn audit(&self, action: &str) -> Vec<Value> {
        let page = self.api(Method::GET, &format!("/api/v1/orgs/acme/audit?action={action}&limit=100"), None).await;
        page.get("events").unwrap_or(&page).as_array().unwrap().clone()
    }
}

fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

/// A push and token changes reach a subscribed endpoint signed with the
/// webhook's secret, carrying the audit event's id; a filtered webhook gets
/// only its registry's packages, and the subscription only its events.
#[tokio::test]
async fn deliveries_are_signed_and_carry_the_audit_event() {
    let server = start(config()).await;
    let (url, receiver) = Receiver::default().start().await;
    let (_, secret) = server.webhook(&url, &["version.publish", "token.*"], Some("containers/*")).await;
    let (other_url, other) = Receiver::default().start().await;
    server.webhook(&other_url, &["version.publish"], Some("charts/*")).await;

    let digest = server.push_image("containers/app", "v1").await;
    server.token_events().await;
    let received = receiver.wait_for(3).await;
    let events: Vec<&str> = received.iter().map(|r| r.event.as_str()).collect();
    assert_eq!(events.iter().filter(|e| **e == "version.publish").count(), 1, "{events:?}");
    assert!(events.contains(&"token.create") && events.contains(&"token.revoke"), "{events:?}");

    let published = server.audit("version.publish").await;
    let push = received.iter().find(|r| r.event == "version.publish").unwrap();
    assert!(verify_signature(&push.signature, &secret, &push.body, now(), 300), "{}", push.signature);
    assert!(!verify_signature(&push.signature, "ckw_wrong", &push.body, now(), 300));
    let payload: Value = serde_json::from_slice(&push.body).unwrap();
    assert_eq!(payload["id"], published[0]["id"]);
    assert_eq!(push.event_id, payload["id"].as_str().unwrap());
    assert!(!push.delivery.is_empty());
    assert_eq!(payload["org"], "acme");
    assert_eq!((payload["registry"].as_str(), payload["package"].as_str()), (Some("containers"), Some("app")));
    assert_eq!(payload["version"], json!(digest));
    assert_eq!(payload["data"]["tag"], "v1");

    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(other.received().is_empty(), "the charts/* filter excludes containers/app");
    assert_eq!(receiver.received().len(), 3, "nothing is delivered twice");
}

/// A failing endpoint is retried with doubling waits until it answers 2xx;
/// every attempt is in the delivery log with its status and response, and
/// every retry carries the same event.
#[tokio::test]
async fn failed_deliveries_retry_with_backoff() {
    let server = start(config()).await;
    let receiver = Receiver { fail_first: Arc::new(AtomicUsize::new(3)), ..Receiver::default() };
    let (url, receiver) = receiver.start().await;
    let (id, secret) = server.webhook(&url, &["token.create"], None).await;
    let body = json!({ "name": "ci", "grants": [{ "registry": "*", "actions": ["read"] }], "user_bound": false });
    server.api(Method::POST, "/api/v1/orgs/acme/tokens", Some(body)).await;

    let received = receiver.wait_for(4).await;
    assert!(received.iter().all(|r| r.event_id == received[0].event_id && r.delivery == received[0].delivery));
    assert!(received.iter().all(|r| verify_signature(&r.signature, &secret, &r.body, now(), 300)));
    let gaps: Vec<Duration> = received.windows(2).map(|w| w[1].at - w[0].at).collect();
    // 400 ms, 800 ms, 1.6 s, each within the 10% jitter.
    for (gap, expected) in gaps.iter().zip([400u64, 800, 1600]) {
        assert!(*gap >= Duration::from_millis(expected * 9 / 10), "{gaps:?}");
        assert!(*gap < Duration::from_millis(expected * 11 / 10 + 400), "{gaps:?}");
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    let log = server.log(&id).await;
    let statuses: Vec<i64> = log.iter().map(|a| a["status"].as_i64().unwrap()).collect();
    assert_eq!(statuses, [200, 500, 500, 500], "newest first");
    assert_eq!(log[1]["response"], "receiver down for maintenance");
    assert_eq!(log[0]["success"], true);
    assert!(log.iter().all(|a| a["latency_ms"].as_i64().is_some() && a["event_type"] == "token.create"));
}

/// An endpoint that keeps failing is disabled once its streak is long
/// enough, with an audit event; it then gets nothing until an administrator
/// enables it, though a ping still tests it. Deliveries whose retry window
/// closes are given up.
#[tokio::test]
async fn failing_webhooks_are_disabled_and_can_be_pinged() {
    let config = WebhookConfig {
        disable_after_failures: 4,
        retry_for: TimeDelta::milliseconds(1500),
        first_retry: TimeDelta::milliseconds(200),
        ..config()
    };
    let server = start(config).await;
    let receiver = Receiver { fail_first: Arc::new(AtomicUsize::new(usize::MAX)), ..Receiver::default() };
    let (url, receiver) = receiver.start().await;
    let (id, _) = server.webhook(&url, &["token.*"], None).await;
    server.token_events().await;

    let path = format!("/api/v1/orgs/acme/webhooks/{id}");
    let deadline = Instant::now() + Duration::from_secs(15);
    let webhook = loop {
        let webhook = server.api(Method::GET, &path, None).await;
        if webhook["enabled"] == false {
            break webhook;
        }
        assert!(Instant::now() < deadline, "never disabled: {webhook}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    assert_eq!(webhook["disabled_reason"], "failing");
    assert!(webhook["failures"].as_i64().unwrap() >= 4);
    let disables = server.audit("webhook.disable").await;
    assert_eq!(disables.len(), 1);
    assert_eq!(disables[0]["target"], json!(id));
    assert_eq!(disables[0]["actor"]["kind"], "system");

    tokio::time::sleep(Duration::from_millis(500)).await;
    let before = receiver.received().len();
    server.token_events().await;
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert_eq!(receiver.received().len(), before, "a disabled webhook gets nothing");

    let (status, attempt) = server.request(Method::POST, &format!("{path}/ping"), None).await;
    assert_eq!(status, StatusCode::OK, "{attempt}");
    assert_eq!((attempt["event_type"].as_str(), attempt["status"].as_i64()), (Some("ping"), Some(500)));
    assert_eq!(receiver.received().last().unwrap().event, "ping");

    let enabled = server.api(Method::PATCH, &path, Some(json!({ "enabled": true }))).await;
    assert_eq!((enabled["enabled"].as_bool(), enabled["failures"].as_i64()), (Some(true), Some(0)));
    assert!(enabled["disabled_reason"].is_null());
    // The retry windows have closed: what was pending is given up, not sent.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let after_enable = receiver.received().len();
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert_eq!(receiver.received().len(), after_enable);
}

/// Redelivering sends the same event again; rotating the secret signs with
/// both secrets while the old one is still valid, then with the new alone.
#[tokio::test]
async fn redelivery_pings_and_secret_rotation() {
    let server = start(config()).await;
    let (url, receiver) = Receiver::default().start().await;
    let (id, old) = server.webhook(&url, &["token.create"], None).await;
    let path = format!("/api/v1/orgs/acme/webhooks/{id}");
    let body = json!({ "name": "ci", "grants": [{ "registry": "*", "actions": ["read"] }], "user_bound": false });
    server.api(Method::POST, "/api/v1/orgs/acme/tokens", Some(body)).await;
    let first = receiver.wait_for(1).await[0].clone();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let delivery = server.log(&id).await[0]["delivery_id"].as_str().unwrap().to_owned();

    let (status, redelivered) =
        server.request(Method::POST, &format!("{path}/deliveries/{delivery}/redeliver"), None).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{redelivered}");
    let second = receiver.wait_for(2).await[1].clone();
    assert_eq!((second.event_id, second.delivery, second.body), (first.event_id, delivery.clone(), first.body));
    assert_eq!(server.audit("webhook.redeliver").await.len(), 1);
    let (status, _) = server.request(Method::POST, &format!("{path}/deliveries/nope/redeliver"), None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let rotated = server.api(Method::POST, &format!("{path}/secret"), Some(json!({}))).await;
    let new = rotated["secret"].as_str().unwrap().to_owned();
    assert_ne!(new, old);
    assert!(rotated["previous_secret_until"].is_string());
    let (status, ping) = server.request(Method::POST, &format!("{path}/ping"), None).await;
    assert_eq!((status, ping["success"].as_bool()), (StatusCode::OK, Some(true)), "{ping}");
    let signed = receiver.received().last().unwrap().clone();
    assert_eq!(signed.event, "ping");
    assert_eq!(signed.signature.matches("v1=").count(), 2);
    assert!(verify_signature(&signed.signature, &new, &signed.body, now(), 300));
    assert!(verify_signature(&signed.signature, &old, &signed.body, now(), 300));

    let rotated =
        server.api(Method::POST, &format!("{path}/secret"), Some(json!({ "previous_valid_for": "0s" }))).await;
    let newest = rotated["secret"].as_str().unwrap().to_owned();
    server.request(Method::POST, &format!("{path}/ping"), None).await;
    let signed = receiver.received().last().unwrap().clone();
    assert_eq!(signed.signature.matches("v1=").count(), 1);
    assert!(verify_signature(&signed.signature, &newest, &signed.body, now(), 300));
    assert!(!verify_signature(&signed.signature, &new, &signed.body, now(), 300));
    assert_eq!(server.audit("webhook.secret.rotate").await.len(), 2);
    let listed = server.api(Method::GET, "/api/v1/orgs/acme/webhooks", None).await;
    assert!(listed[0].get("secret").is_none(), "secrets are shown once");
}

/// Webhooks are for org administrators, refuse unknown events and URLs
/// Carrack may not reach, and need the keyring.
#[tokio::test]
async fn webhook_settings_are_validated() {
    let server = start(config()).await;
    let create = |body: Value| server.request(Method::POST, "/api/v1/orgs/acme/webhooks", Some(body));
    let (status, body) = create(json!({ "url": "http://127.0.0.1:9/x", "events": ["registry.create"] })).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let (status, _) = create(json!({ "url": "http://127.0.0.1:9/x", "events": [] })).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, body) = create(json!({ "url": "http://169.254.169.254/latest", "events": ["*"] })).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let (status, _) = create(json!({ "url": "ftp://example.com", "events": ["*"] })).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let events = server.api(Method::GET, "/api/v1/webhook-events", None).await;
    assert!(events.as_array().unwrap().contains(&json!("version.publish")));

    let token = server
        .api(
            Method::POST,
            "/api/v1/orgs/acme/tokens",
            Some(json!({ "name": "reader", "grants": [{ "registry": "*", "actions": ["read", "write"] }], "user_bound": false })),
        )
        .await;
    let response = server
        .http
        .get(format!("{}/api/v1/orgs/acme/webhooks", server.base))
        .bearer_auth(token["secret"].as_str().unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

/// Replicas sharing one database each run a worker: every event is
/// delivered exactly once while their claims last. On Postgres
/// (`CARRACK_TEST_POSTGRES_URL`) these are separate connection pools, as
/// separate processes would have.
#[tokio::test]
async fn replicas_deliver_each_event_once() {
    let (guard, meta) = carrack_meta_tests::fixtures::from_env().await;
    let second_meta: Arc<dyn MetaStore> = match std::env::var(carrack_meta_tests::fixtures::POSTGRES_URL) {
        Ok(_) => {
            let schema = guard.downcast_ref::<carrack_meta_tests::fixtures::Schema>().unwrap();
            Arc::new(carrack_meta_postgres::PostgresMeta::connect(&schema.url(), 8).await.unwrap())
        }
        Err(_) => meta.clone(),
    };
    let config = WebhookConfig { batch: 4, ..config() };
    let first = start_on(meta, guard, config.clone(), None).await;
    let mut replicas = vec![first];
    for _ in 0..2 {
        let admin = replicas[0].admin.clone();
        let meta = if replicas.len() == 1 { second_meta.clone() } else { replicas[0].carrack.meta.clone() };
        replicas.push(start_on(meta, Box::new(()), config.clone(), Some(admin)).await);
    }
    let receiver = Receiver { delay: Duration::from_millis(30), ..Receiver::default() };
    let (url, receiver) = receiver.start().await;
    replicas[0].webhook(&url, &["token.create"], None).await;
    for i in 0..60 {
        let body = json!({ "name": format!("t{i}"), "grants": [{ "registry": "*", "actions": ["read"] }], "user_bound": false });
        replicas[i % 3].api(Method::POST, "/api/v1/orgs/acme/tokens", Some(body)).await;
    }
    receiver.wait_for(60).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let received = receiver.received();
    let mut ids: Vec<&str> = received.iter().map(|r| r.event_id.as_str()).collect();
    ids.sort();
    ids.dedup();
    assert_eq!((received.len(), ids.len()), (60, 60), "every event once");
}

/// The worker stops claiming once the drain starts, finishing the batch it
/// holds, so shutdown can wait for it.
#[tokio::test]
async fn the_worker_stops_when_the_drain_starts() {
    let server = start(config()).await;
    let receiver = Receiver { delay: Duration::from_millis(300), ..Receiver::default() };
    let (url, receiver) = receiver.start().await;
    server.webhook(&url, &["token.create"], None).await;
    let draining = Draining::default();
    let worker =
        tokio::spawn(Arc::new(Deliverer::new(server.carrack.clone(), Some(key()), config())).run(draining.clone()));
    let body = json!({ "name": "ci", "grants": [{ "registry": "*", "actions": ["read"] }], "user_bound": false });
    server.api(Method::POST, "/api/v1/orgs/acme/tokens", Some(body)).await;
    receiver.wait_for(1).await;
    draining.start();
    tokio::time::timeout(Duration::from_secs(3), worker).await.expect("the worker stopped").unwrap();
}
