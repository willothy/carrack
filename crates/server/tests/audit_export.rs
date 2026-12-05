//! Audit export: bucket objects that roll by count and age and verify
//! offline, a cursor that resumes in order across restarts (including after a
//! crash between writing an object and moving the cursor), and HTTP sinks
//! that keep order through failures.

use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
};

use axum::{Router, body::Bytes, http::HeaderMap, http::StatusCode, routing::post};
use carrack_config::Secret;
use carrack_core::{
    Carrack,
    audit::{Actor, AuditEvent, AuditQuery, AuditRecord, GENESIS_HASH},
    blob::{BlobStore, Bucket},
    model::{Org, new_id},
    service::CarrackConfig,
};
use carrack_server::audit_export::{BucketSink, ExportFormat, Exporter, HttpSink, Sink, verify_export};
use chrono::{TimeDelta, Utc};
use object_store::{ObjectStoreExt, PutPayload, local::LocalFileSystem};
use serde_json::{Value, json};

struct Fixture {
    carrack: Arc<Carrack>,
    dir: tempfile::TempDir,
    bucket: Bucket,
    orgs: Vec<Org>,
    _meta: Box<dyn std::any::Any + Send + Sync>,
}

async fn fixture() -> Fixture {
    let (guard, meta) = carrack_meta_tests::fixtures::from_env().await;
    let dir = tempfile::tempdir().unwrap();
    let bucket = Bucket::new(Arc::new(LocalFileSystem::new_with_prefix(dir.path()).unwrap()), "registry");
    let config = CarrackConfig { public_url: "http://localhost".parse().unwrap(), trust_proxy_headers: false };
    let carrack = Arc::new(Carrack::new(meta, BlobStore::new(bucket.clone()), config).await.unwrap());
    let mut orgs = Vec::new();
    for slug in ["acme", "globex"] {
        let org = Org { id: new_id(), slug: slug.into(), name: slug.into(), created_at: Utc::now() };
        carrack.meta.create_org(&org, &record(None, "org.create")).await.unwrap();
        orgs.push(org);
    }
    Fixture { carrack, dir, bucket, orgs, _meta: guard }
}

fn record(org_id: Option<&str>, action: &str) -> AuditRecord {
    AuditRecord {
        org_id: org_id.map(str::to_owned),
        actor: Actor::system(),
        action: action.into(),
        target: "acme/js/left-pad@1.0.0".into(),
        details: json!({ "n": [1, 2], "s": "x" }),
        ip: Some("10.0.0.1".into()),
        user_agent: Some("npm/11".into()),
    }
}

impl Fixture {
    async fn events(&self, org: usize, n: usize) {
        for _ in 0..n {
            self.carrack.meta.record_audit(&record(Some(&self.orgs[org].id), "version.publish")).await.unwrap();
        }
    }

    async fn chain(&self, org_id: Option<&str>) -> Vec<AuditEvent> {
        self.carrack
            .meta
            .list_audit(&AuditQuery {
                org_id: org_id.map(str::to_owned),
                ascending: true,
                limit: 10_000,
                ..Default::default()
            })
            .await
            .unwrap()
    }

    fn exporter(&self, roll_events: usize, roll_after: TimeDelta) -> Exporter {
        let sink = BucketSink { bucket: self.bucket.clone(), roll_events, roll_after };
        Exporter::new(self.carrack.clone(), vec![Sink::Bucket(sink)])
    }

    /// Every exported object of a chain, by name.
    fn objects(&self, chain: &str) -> Vec<String> {
        let mut found = Vec::new();
        let root = self.dir.path().join("registry/audit").join(chain);
        for date in std::fs::read_dir(&root).into_iter().flatten() {
            let date = date.unwrap();
            for file in std::fs::read_dir(date.path()).unwrap() {
                found.push(format!(
                    "{}/{}",
                    date.file_name().to_str().unwrap(),
                    file.unwrap().file_name().to_str().unwrap()
                ));
            }
        }
        found.sort();
        found
    }

    /// Every exported event of a chain, in object order.
    fn exported(&self, chain: &str) -> Vec<AuditEvent> {
        let root = self.dir.path().join("registry/audit").join(chain);
        self.objects(chain)
            .iter()
            .flat_map(|name| {
                std::fs::read_to_string(root.join(name))
                    .unwrap()
                    .lines()
                    .map(|line| serde_json::from_str::<AuditEvent>(line).unwrap())
                    .collect::<Vec<_>>()
            })
            .collect()
    }
}

fn ids(events: &[AuditEvent]) -> Vec<&str> {
    events.iter().map(|e| e.id.as_str()).collect()
}

/// Objects roll every N events, wait for the age limit before writing a
/// partial one, and together hold each chain in order, verifying offline
/// from genesis; editing one event breaks verification there.
#[tokio::test]
async fn bucket_objects_roll_and_verify_offline() {
    let fx = fixture().await;
    fx.events(0, 12).await;
    fx.events(1, 3).await;
    let acme = fx.orgs[0].id.clone();

    let instance = fx.chain(None).await;
    assert!(instance.len() < 5, "the instance chain fills no object yet");
    let exported = fx.exporter(5, TimeDelta::hours(1)).export().await.unwrap();
    assert_eq!(exported, 10, "two full objects of acme; the rest waits");
    assert_eq!(fx.objects(&acme).len(), 2);
    assert!(fx.objects(&fx.orgs[1].id).is_empty());
    assert!(fx.objects("instance").is_empty());

    let exported = fx.exporter(5, TimeDelta::zero()).export().await.unwrap();
    assert_eq!(exported, 2 + 3 + instance.len(), "aged out: acme's last 2, globex's 3, the instance's");
    assert_eq!(fx.exporter(5, TimeDelta::zero()).export().await.unwrap(), 0, "nothing twice");

    let chain = fx.chain(Some(&acme)).await;
    assert_eq!(chain.len(), 12);
    assert_eq!(ids(&fx.exported(&acme)), ids(&chain));
    let names = fx.objects(&acme);
    let date = chain[0].at.date_naive();
    assert_eq!(names[0], format!("{date}/{:020}-{:020}.jsonl", chain[0].seq, chain[4].seq));
    assert_eq!(ids(&fx.exported("instance")), ids(&instance));
    let first = &fx.exported(&acme)[0];
    assert_eq!((first.prev_hash.as_str(), first.ip.as_deref()), (GENESIS_HASH, Some("10.0.0.1")));

    let reports = verify_export(fx.dir.path()).unwrap();
    assert_eq!(reports.len(), 3);
    for report in &reports {
        assert!(report.error.is_none(), "{report:?}");
    }
    let acme_report = reports.iter().find(|r| r.chain == acme).unwrap();
    assert_eq!((acme_report.events, acme_report.files), (12, 3));
    assert_eq!(acme_report.head, chain.last().unwrap().hash);

    // Tamper with one event in the middle object.
    let path = fx.dir.path().join("registry/audit").join(&acme).join(&names[1]);
    let text = std::fs::read_to_string(&path).unwrap().replacen("left-pad", "evil-pad", 1);
    std::fs::write(&path, text).unwrap();
    let reports = verify_export(&fx.dir.path().join("registry/audit")).unwrap();
    let broken = reports.iter().find(|r| r.chain == acme).unwrap();
    assert!(broken.error.as_deref().unwrap().contains("breaks the hash chain"), "{broken:?}");
    assert_eq!(broken.events, 5, "verified up to the edited object");
    // Removing an object leaves a gap the next one cannot link across.
    std::fs::remove_file(&path).unwrap();
    let reports = verify_export(fx.dir.path()).unwrap();
    assert!(reports.iter().find(|r| r.chain == acme).unwrap().error.is_some());
}

/// A new exporter (a restart) resumes from the stored cursor; one that
/// finds the object it was about to write (a crash after the write, before
/// the cursor moved) takes it as written. Nothing is skipped, repeated, or
/// reordered.
#[tokio::test]
async fn the_cursor_resumes_in_order_across_restarts() {
    let fx = fixture().await;
    let acme = fx.orgs[0].id.clone();
    fx.events(0, 7).await;
    fx.exporter(3, TimeDelta::hours(1)).export().await.unwrap();
    assert_eq!(fx.exported(&acme).len(), 6);
    fx.events(0, 5).await;

    // The "crash": an object for the next three events exists, the cursor
    // does not know it.
    let chain = fx.chain(Some(&acme)).await;
    let pending = &chain[6..9];
    let key =
        format!("audit/{acme}/{}/{:020}-{:020}.jsonl", pending[0].at.date_naive(), pending[0].seq, pending[2].seq);
    let body: String = pending.iter().map(|e| serde_json::to_string(e).unwrap() + "\n").collect();
    fx.bucket.store.put(&fx.bucket.path(&key), PutPayload::from(body)).await.unwrap();

    let restarted = fx.exporter(3, TimeDelta::hours(1));
    restarted.export().await.unwrap();
    assert_eq!(fx.objects(&acme).len(), 4, "the found object, then the next full one");
    assert_eq!(fx.exported(&acme).len(), 12);
    fx.events(0, 1).await;
    fx.exporter(3, TimeDelta::zero()).export().await.unwrap();
    let chain = fx.chain(Some(&acme)).await;
    assert_eq!(chain.len(), 13);
    let exported = fx.exported(&acme);
    assert_eq!(ids(&exported), ids(&chain));
    assert!(exported.windows(2).all(|w| w[1].seq > w[0].seq && w[1].prev_hash == w[0].hash));
    let cursors = fx.carrack.meta.audit_export_cursors("bucket").await.unwrap();
    let cursor = cursors.iter().find(|c| c.chain == acme).unwrap();
    assert_eq!((cursor.seq, cursor.hash.as_str()), (chain[12].seq, chain[12].hash.as_str()));
    assert!(verify_export(fx.dir.path()).unwrap().iter().all(|r| r.error.is_none()));
}

#[derive(Clone, Default)]
struct Endpoint {
    requests: Arc<Mutex<Vec<(HeaderMap, Bytes)>>>,
    failures: Arc<Mutex<usize>>,
}

async fn endpoint(fail: usize) -> (String, Endpoint) {
    let state = Endpoint { failures: Arc::new(Mutex::new(fail)), ..Endpoint::default() };
    let shared = state.clone();
    let app = Router::new().route(
        "/collect",
        post(move |headers: HeaderMap, body: Bytes| {
            let state = shared.clone();
            async move {
                let mut failures = state.failures.lock().unwrap();
                if *failures > 0 {
                    *failures -= 1;
                    return StatusCode::SERVICE_UNAVAILABLE;
                }
                state.requests.lock().unwrap().push((headers, body));
                StatusCode::OK
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/collect", listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>()).await.unwrap()
    });
    (url, state)
}

fn http(url: &str, format: ExportFormat) -> Sink {
    Sink::Http(HttpSink {
        url: url.parse().unwrap(),
        format,
        token: Some(Secret::from("s3cret")),
        client: reqwest::Client::new(),
    })
}

/// An endpoint that fails holds the cursor where it was; the retry sends the
/// same events, and every chain arrives complete and in order.
#[tokio::test]
async fn http_sinks_keep_order_through_failures() {
    let fx = fixture().await;
    fx.events(0, 600).await;
    let (url, endpoint) = endpoint(1).await;
    let exporter = Exporter::new(fx.carrack.clone(), vec![http(&url, ExportFormat::Jsonl)]);
    // The instance chain goes first and meets the failure; the others go on.
    assert!(exporter.export().await.is_err(), "the first request fails");
    let sink = http(&url, ExportFormat::Jsonl).name();
    assert_eq!(sink, format!("http:{url}"));
    let cursors = fx.carrack.meta.audit_export_cursors(&sink).await.unwrap();
    assert!(cursors.iter().all(|c| !c.chain.is_empty()), "the instance cursor stays put");
    assert!(cursors.iter().any(|c| c.chain == fx.orgs[0].id));
    let instance = fx.chain(None).await;
    assert_eq!(exporter.export().await.unwrap(), instance.len(), "then the instance chain");
    let requests = endpoint.requests.lock().unwrap().clone();
    let (headers, _) = &requests[0];
    assert_eq!(headers["authorization"], "Bearer s3cret");
    assert_eq!(headers["content-type"], "application/x-ndjson");
    let received: Vec<AuditEvent> = requests
        .iter()
        .flat_map(|(_, body)| {
            std::str::from_utf8(body).unwrap().lines().map(|l| serde_json::from_str(l).unwrap()).collect::<Vec<_>>()
        })
        .collect();
    let acme: Vec<AuditEvent> =
        received.iter().filter(|e| e.org_id.as_deref() == Some(fx.orgs[0].id.as_str())).cloned().collect();
    assert_eq!(ids(&acme), ids(&fx.chain(Some(&fx.orgs[0].id)).await));
    assert_eq!(carrack_core::audit::verify_events(&acme, GENESIS_HASH.into()).map(|_| ()), Ok(()));
    let first: Vec<AuditEvent> = received.iter().filter(|e| e.org_id.is_none()).cloned().collect();
    assert_eq!(ids(&first), ids(&instance));
    assert_eq!(received.len(), 600 + fx.chain(Some(&fx.orgs[1].id)).await.len() + instance.len(), "nothing twice");
}

/// Splunk gets HEC events with its token scheme; Datadog an array of logs
/// with the API key header.
#[tokio::test]
async fn splunk_and_datadog_formats() {
    let fx = fixture().await;
    fx.events(0, 2).await;
    let (splunk_url, splunk) = endpoint(0).await;
    Exporter::new(fx.carrack.clone(), vec![http(&splunk_url, ExportFormat::Splunk)]).export().await.unwrap();
    let requests = splunk.requests.lock().unwrap().clone();
    assert_eq!(requests[0].0["authorization"], "Splunk s3cret");
    let events: Vec<Value> = requests
        .iter()
        .flat_map(|(_, b)| {
            std::str::from_utf8(b).unwrap().lines().map(|l| serde_json::from_str(l).unwrap()).collect::<Vec<Value>>()
        })
        .collect();
    let total = 2 + fx.chain(None).await.len() + fx.chain(Some(&fx.orgs[1].id)).await.len();
    assert_eq!(events.len(), total);
    assert_eq!(events[0]["sourcetype"], "carrack:audit");
    assert!(events[0]["time"].is_f64() && events[0]["event"]["hash"].is_string());

    // Cursors are per endpoint, so Datadog starts from the beginning.
    let (dd_url, datadog) = endpoint(0).await;
    Exporter::new(fx.carrack.clone(), vec![http(&dd_url, ExportFormat::Datadog)]).export().await.unwrap();
    let requests = datadog.requests.lock().unwrap().clone();
    assert_eq!(requests[0].0["dd-api-key"], "s3cret");
    let logs: Vec<Value> =
        requests.iter().flat_map(|(_, b)| serde_json::from_slice::<Vec<Value>>(b).unwrap()).collect();
    assert_eq!(logs.len(), total);
    assert_eq!((logs[0]["ddsource"].as_str(), logs[0]["service"].as_str()), (Some("carrack"), Some("carrack")));
    assert!(logs.iter().any(|l| l["message"] == "version.publish acme/js/left-pad@1.0.0"));
    assert!(logs[0]["prev_hash"].is_string());
}

/// A cursor whose hash disagrees with the chain stops that chain's export
/// rather than skip ahead.
#[tokio::test]
async fn a_cursor_that_does_not_link_stops_the_export() {
    let fx = fixture().await;
    fx.events(0, 2).await;
    let chain = fx.chain(Some(&fx.orgs[0].id)).await;
    let cursor = carrack_core::audit::AuditExportCursor {
        sink: "bucket".into(),
        chain: fx.orgs[0].id.clone(),
        seq: chain[0].seq,
        hash: "not-the-hash".into(),
        updated_at: Utc::now(),
    };
    fx.carrack.meta.advance_audit_export_cursor(None, &cursor).await.unwrap();
    let err = fx.exporter(1, TimeDelta::zero()).export().await.unwrap_err();
    assert!(err.to_string().contains("does not follow"), "{err}");
    assert!(fx.objects(&fx.orgs[0].id).is_empty());
}

/// The exporter stops when the drain starts and gives up its lease, so the
/// next replica (or start) exports at once.
#[tokio::test]
async fn the_exporter_releases_its_lease_when_draining() {
    let fx = fixture().await;
    fx.events(0, 2).await;
    let draining = carrack_server::health::Draining::default();
    let run =
        tokio::spawn(fx.exporter(1, TimeDelta::zero()).run(std::time::Duration::from_millis(50), draining.clone()));
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert!(!fx.carrack.meta.acquire_lease("audit-export", "someone-else", TimeDelta::seconds(30)).await.unwrap());
    draining.start();
    tokio::time::timeout(std::time::Duration::from_secs(3), run).await.expect("the exporter stopped").unwrap();
    assert!(fx.carrack.meta.acquire_lease("audit-export", "someone-else", TimeDelta::seconds(30)).await.unwrap());
    assert_eq!(fx.exported(&fx.orgs[0].id).len(), 2);
}
