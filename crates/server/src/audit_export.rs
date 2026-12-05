//! Streams the audit log to SIEMs: every org chain and the instance chain,
//! as JSON lines to the storage bucket and/or an HTTP endpoint.
//!
//! Each sink keeps a cursor per chain in the metadata store: the sequence
//! number and hash of the last event it delivered. An export reads the
//! events after the cursor in sequence order (which, within a chain, is
//! commit order), checks that the first one links to the cursor's hash,
//! delivers them, and only then moves the cursor, with a compare-and-swap.
//! So a restart resumes where the last delivery ended, and nothing is skipped
//! or reordered; a crash between delivering and moving the cursor sends a
//! batch to the HTTP endpoint again, and finds the bucket object it already
//! wrote. Records keep `hash` and `prev_hash`, so a SIEM (or
//! `carrack audit verify-export`) can verify each chain.
//!
//! One replica exports at a time, under the `audit-export` lease.

use std::{collections::BTreeMap, path::Path, sync::Arc, time::Duration};

use anyhow::{Context, bail};
use carrack_config::Secret;
use carrack_core::{
    Carrack,
    audit::{AuditEvent, AuditExportCursor, AuditQuery, GENESIS_HASH, verify_events},
    blob::Bucket,
    model::new_id,
};
use chrono::{NaiveDate, TimeDelta, Utc};
use futures::TryStreamExt;
use object_store::{ObjectStoreExt, PutMode, PutPayload};
use serde::Serialize;
use serde_json::json;
use url::Url;

use crate::health::Draining;

/// The key under which bucket objects live, and the instance chain's name
/// in it (org chains use the org id).
const PREFIX: &str = "audit";
const INSTANCE: &str = "instance";
const LEASE: &str = "audit-export";
/// Events per request to an HTTP endpoint.
const HTTP_BATCH: usize = 500;

/// What an HTTP endpoint expects.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum ExportFormat {
    /// One event per line, `Content-Type: application/x-ndjson`.
    Jsonl,
    /// Splunk HTTP Event Collector events.
    Splunk,
    /// A JSON array for Datadog's log intake.
    Datadog,
}

pub struct BucketSink {
    pub bucket: Bucket,
    pub roll_events: usize,
    pub roll_after: TimeDelta,
}

pub struct HttpSink {
    pub url: Url,
    pub format: ExportFormat,
    pub token: Option<Secret>,
    pub client: reqwest::Client,
}

pub enum Sink {
    Bucket(BucketSink),
    Http(HttpSink),
}

impl Sink {
    fn kind(&self) -> &'static str {
        match self {
            Self::Bucket(_) => "bucket",
            Self::Http(_) => "http",
        }
    }

    /// The name its cursors are stored under: `bucket`, or `http:` and the
    /// endpoint without credentials or query, so a new endpoint receives every
    /// chain from its first event.
    pub fn name(&self) -> String {
        match self {
            Self::Bucket(_) => self.kind().to_owned(),
            Self::Http(http) => {
                let url = &http.url;
                let port = url.port().map(|p| format!(":{p}")).unwrap_or_default();
                format!("http:{}://{}{port}{}", url.scheme(), url.host_str().unwrap_or_default(), url.path())
            }
        }
    }
}

pub struct Exporter {
    carrack: Arc<Carrack>,
    sinks: Vec<Sink>,
    holder: String,
}

/// A chain's name in the store (`""` for the instance) and in the bucket.
fn chain_key(chain: &str) -> &str {
    if chain.is_empty() { INSTANCE } else { chain }
}

fn object_key(chain: &str, date: NaiveDate, first: i64, last: i64) -> String {
    format!("{PREFIX}/{}/{date}/{first:020}-{last:020}.jsonl", chain_key(chain))
}

fn jsonl(events: &[AuditEvent]) -> String {
    events.iter().map(|e| serde_json::to_string(e).expect("events serialize") + "\n").collect()
}

impl Exporter {
    pub fn new(carrack: Arc<Carrack>, sinks: Vec<Sink>) -> Self {
        Self { carrack, sinks, holder: new_id() }
    }

    /// Exports every `interval` while holding the lease, until `draining` is
    /// set; then gives the lease up, so a replacement exports at once. The
    /// lease outlives a pass by far, and a replica that dies without
    /// releasing it holds exports up for at most its 30 seconds.
    pub async fn run(self, interval: Duration, draining: Draining) {
        while !draining.is_draining() {
            match self.carrack.meta.acquire_lease(LEASE, &self.holder, TimeDelta::seconds(30)).await {
                Ok(true) => {
                    if let Err(err) = self.export().await {
                        tracing::warn!(error = %err, "exporting the audit log");
                    }
                }
                Ok(false) => {}
                Err(err) => tracing::warn!(error = %err, "taking the audit export lease"),
            }
            tokio::time::sleep(interval).await;
        }
        if let Err(err) = self.carrack.meta.release_lease(LEASE, &self.holder).await {
            tracing::warn!(error = %err, "releasing the audit export lease");
        }
    }

    /// Exports what each sink has not yet received, chain by chain; returns
    /// how many events went out. A chain that fails is reported and the
    /// others go on.
    pub async fn export(&self) -> anyhow::Result<usize> {
        let mut chains = vec![String::new()];
        chains.extend(self.carrack.meta.list_orgs().await?.into_iter().map(|org| org.id));
        let mut exported = 0;
        let mut failed = None;
        for sink in &self.sinks {
            let cursors: BTreeMap<String, AuditExportCursor> = self
                .carrack
                .meta
                .audit_export_cursors(&sink.name())
                .await?
                .into_iter()
                .map(|c| (c.chain.clone(), c))
                .collect();
            for chain in &chains {
                match self.export_chain(sink, chain, cursors.get(chain).cloned()).await {
                    Ok(n) => exported += n,
                    Err(err) => {
                        tracing::warn!(sink = %sink.name(), chain = chain_key(chain), error = %err, "exporting an audit chain");
                        failed = Some(err);
                    }
                }
            }
        }
        match failed {
            Some(err) => Err(err),
            None => Ok(exported),
        }
    }

    async fn export_chain(
        &self,
        sink: &Sink,
        chain: &str,
        mut cursor: Option<AuditExportCursor>,
    ) -> anyhow::Result<usize> {
        let limit = match sink {
            Sink::Bucket(bucket) => bucket.roll_events,
            Sink::Http(_) => HTTP_BATCH,
        };
        let mut exported = 0;
        loop {
            let events = self
                .carrack
                .meta
                .list_audit(&AuditQuery {
                    org_id: (!chain.is_empty()).then(|| chain.to_owned()),
                    after: cursor.as_ref().map(|c| c.seq),
                    ascending: true,
                    limit,
                    ..Default::default()
                })
                .await?;
            let Some(first) = events.first() else { return Ok(exported) };
            let expected = cursor.as_ref().map_or(GENESIS_HASH, |c| c.hash.as_str());
            if first.prev_hash != expected {
                bail!(
                    "event {} does not follow the last exported event (prev_hash {} is not {expected}); export stopped",
                    first.seq,
                    first.prev_hash
                );
            }
            let delivered = match sink {
                Sink::Bucket(bucket) => match self.write_object(bucket, chain, &events).await? {
                    Some(last) => last,
                    None => return Ok(exported),
                },
                Sink::Http(http) => {
                    send(http, &events).await?;
                    let last = events.last().expect("not empty");
                    (last.seq, last.hash.clone(), events.len())
                }
            };
            let (seq, hash, count) = delivered;
            let next =
                AuditExportCursor { sink: sink.name(), chain: chain.to_owned(), seq, hash, updated_at: Utc::now() };
            if !self.carrack.meta.advance_audit_export_cursor(cursor.as_ref().map(|c| c.seq), &next).await? {
                bail!("another exporter moved the {} cursor of chain {}", sink.name(), chain_key(chain));
            }
            exported += count;
            metrics::counter!("carrack_audit_exported_events_total", "sink" => sink.kind()).increment(count as u64);
            cursor = Some(next);
        }
    }

    /// Writes the next object of a chain if it is due: `roll_events` events,
    /// events up to a change of date, or events whose oldest has waited
    /// `roll_after`. Returns the last sequence number and hash it covers and
    /// how many events it holds, or `None` when nothing is due yet.
    async fn write_object(
        &self,
        sink: &BucketSink,
        chain: &str,
        events: &[AuditEvent],
    ) -> anyhow::Result<Option<(i64, String, usize)>> {
        let date = events[0].at.date_naive();
        let same_day = events.iter().take_while(|e| e.at.date_naive() == date).count();
        let full = same_day == sink.roll_events || same_day < events.len();
        if !full && Utc::now() - events[0].at < sink.roll_after {
            return Ok(None);
        }
        let batch = &events[..same_day];
        let (first, last) = (batch[0].seq, batch[same_day - 1].seq);
        // An object starting here already exists when an earlier export wrote
        // it but did not get to move the cursor: take it as written.
        if let Some(existing) = self.existing_object(sink, chain, date, first).await? {
            return Ok(Some(existing));
        }
        let path = sink.bucket.path(&object_key(chain, date, first, last));
        match sink.bucket.store.put_opts(&path, PutPayload::from(jsonl(batch)), PutMode::Create.into()).await {
            Ok(_) => {}
            Err(object_store::Error::AlreadyExists { .. }) => {
                return Ok(Some(self.existing_object(sink, chain, date, first).await?.context("object vanished")?));
            }
            Err(err) => return Err(err.into()),
        }
        let last_event = &batch[same_day - 1];
        Ok(Some((last, last_event.hash.clone(), batch.len())))
    }

    /// The last event of an object of `chain` starting at sequence `first`.
    async fn existing_object(
        &self,
        sink: &BucketSink,
        chain: &str,
        date: NaiveDate,
        first: i64,
    ) -> anyhow::Result<Option<(i64, String, usize)>> {
        let dir = format!("{PREFIX}/{}/{date}", chain_key(chain));
        let start = format!("{dir}/{first:020}-");
        let found: Vec<_> = sink
            .bucket
            .list(&dir)
            .try_filter(|(key, _)| std::future::ready(key.starts_with(&start)))
            .try_collect()
            .await?;
        let Some((key, meta)) = found.into_iter().next() else { return Ok(None) };
        let bytes = sink.bucket.store.get(&meta.location).await?.bytes().await?;
        let events = parse_lines(&bytes).with_context(|| format!("reading {key}"))?;
        let last = events.last().with_context(|| format!("{key} is empty"))?;
        tracing::info!(key, "found an audit export object already written; continuing after it");
        Ok(Some((last.seq, last.hash.clone(), events.len())))
    }
}

/// Sends one batch, in order, in the endpoint's format; fails unless it
/// answers 2xx.
async fn send(sink: &HttpSink, events: &[AuditEvent]) -> anyhow::Result<()> {
    let token = sink.token.as_ref().map(|t| t.get());
    let request = sink.client.post(sink.url.clone());
    let request = match sink.format {
        ExportFormat::Jsonl => {
            let request = request.header(reqwest::header::CONTENT_TYPE, "application/x-ndjson").body(jsonl(events));
            match &token {
                Some(token) => request.bearer_auth(token),
                None => request,
            }
        }
        ExportFormat::Splunk => {
            let body: String = events
                .iter()
                .map(|e| {
                    json!({
                        "time": e.at.timestamp_millis() as f64 / 1000.0,
                        "source": "carrack",
                        "sourcetype": "carrack:audit",
                        "event": e,
                    })
                    .to_string()
                        + "\n"
                })
                .collect();
            let request = request.header(reqwest::header::CONTENT_TYPE, "application/json").body(body);
            match &token {
                Some(token) => request.header(reqwest::header::AUTHORIZATION, format!("Splunk {token}")),
                None => request,
            }
        }
        ExportFormat::Datadog => {
            let logs: Vec<_> = events
                .iter()
                .map(|e| {
                    let mut log = json!(e);
                    log["ddsource"] = json!("carrack");
                    log["service"] = json!("carrack");
                    log["message"] = json!(format!("{} {}", e.action, e.target));
                    log
                })
                .collect();
            let request = request.json(&logs);
            match &token {
                Some(token) => request.header("DD-API-KEY", token.as_ref()),
                None => request,
            }
        }
    };
    let started = std::time::Instant::now();
    let sent = request.send().await;
    let outcome = match &sent {
        Ok(response) if response.status().is_success() => "2xx",
        Ok(response) if response.status().is_client_error() => "4xx",
        Ok(_) => "5xx",
        Err(_) => "error",
    };
    metrics::histogram!(
        "carrack_audit_export_request_duration_seconds",
        "format" => match sink.format {
            ExportFormat::Jsonl => "jsonl",
            ExportFormat::Splunk => "splunk",
            ExportFormat::Datadog => "datadog",
        },
        "outcome" => outcome
    )
    .record(started.elapsed().as_secs_f64());
    let response = sent.context("sending audit events")?;
    let status = response.status();
    if !status.is_success() {
        let body = response.text().await.unwrap_or_default();
        bail!("the audit export endpoint answered {status}: {}", body.chars().take(300).collect::<String>());
    }
    Ok(())
}

fn parse_lines(bytes: &[u8]) -> anyhow::Result<Vec<AuditEvent>> {
    let text = std::str::from_utf8(bytes).context("not UTF-8")?;
    text.lines()
        .filter(|line| !line.is_empty())
        .enumerate()
        .map(|(i, line)| serde_json::from_str(line).with_context(|| format!("line {}", i + 1)))
        .collect()
}

/// What verifying one chain's exported objects found.
#[derive(Debug, Serialize)]
pub struct ChainReport {
    pub chain: String,
    pub files: usize,
    pub events: usize,
    pub first_seq: Option<i64>,
    pub last_seq: Option<i64>,
    /// The hash of the newest event: compare it with the server's
    /// (`GET /api/v1/orgs/{org}/audit?limit=1`) to know nothing is missing at
    /// the end.
    pub head: String,
    /// Why the chain does not verify; `None` when it does.
    pub error: Option<String>,
}

/// Verifies exported objects offline: under `root` (a copy of the bucket,
/// its `audit/` directory, or one chain's directory), every
/// `<chain>/<date>/<first>-<last>.jsonl` object, chain by chain in sequence
/// order. Each must hold the events its name says, dated as its directory,
/// with each event's hash recomputed from its contents and linked to the one
/// before it, from the chain's first event (genesis) on, with no object
/// overlapping another.
pub fn verify_export(root: &Path) -> anyhow::Result<Vec<ChainReport>> {
    let mut files = Vec::new();
    collect(root, &mut files)?;
    let mut chains: BTreeMap<String, Vec<(i64, i64, NaiveDate, std::path::PathBuf)>> = BTreeMap::new();
    for path in files {
        let parsed = (|| {
            let name = path.file_name()?.to_str()?.strip_suffix(".jsonl")?;
            let (first, last) = name.split_once('-')?;
            let date_dir = path.parent()?;
            let date: NaiveDate = date_dir.file_name()?.to_str()?.parse().ok()?;
            let chain = date_dir.parent()?.file_name()?.to_str()?.to_owned();
            Some((chain, first.parse::<i64>().ok()?, last.parse::<i64>().ok()?, date))
        })();
        match parsed {
            Some((chain, first, last, date)) => chains.entry(chain).or_default().push((first, last, date, path)),
            None => bail!("{} is not named <chain>/<date>/<first seq>-<last seq>.jsonl", path.display()),
        }
    }
    if chains.is_empty() {
        bail!("no exported audit objects under {}", root.display());
    }
    let mut reports = Vec::new();
    for (chain, mut objects) in chains {
        objects.sort();
        let mut report = ChainReport {
            chain,
            files: objects.len(),
            events: 0,
            first_seq: None,
            last_seq: None,
            head: GENESIS_HASH.to_owned(),
            error: None,
        };
        let mut previous_last = None;
        for (first, last, date, path) in &objects {
            let result = (|| {
                if previous_last.is_some_and(|p| *first <= p) {
                    bail!("overlaps the object before it");
                }
                let events = parse_lines(&std::fs::read(path)?)?;
                let (Some(head), Some(tail)) = (events.first(), events.last()) else { bail!("is empty") };
                if (head.seq, tail.seq) != (*first, *last) {
                    bail!("holds events {} to {}, not what its name says", head.seq, tail.seq);
                }
                if head.at.date_naive() != *date {
                    bail!("starts on {}, not {date}", head.at.date_naive());
                }
                if events.windows(2).any(|w| w[1].seq <= w[0].seq) {
                    bail!("is not in sequence order");
                }
                let hash = verify_events(&events, report.head.clone())
                    .map_err(|seq| anyhow::anyhow!("breaks the hash chain at event {seq}"))?;
                Ok((events.len(), hash))
            })();
            match result {
                Ok((count, hash)) => {
                    report.events += count;
                    report.first_seq.get_or_insert(*first);
                    report.last_seq = Some(*last);
                    report.head = hash;
                    previous_last = Some(*last);
                }
                Err(err) => {
                    report.error = Some(format!("{}: {err}", path.display()));
                    break;
                }
            }
        }
        reports.push(report);
    }
    Ok(reports)
}

fn collect(dir: &Path, out: &mut Vec<std::path::PathBuf>) -> anyhow::Result<()> {
    for entry in std::fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))? {
        let path = entry?.path();
        if path.is_dir() {
            collect(&path, out)?;
        } else if path.extension().is_some_and(|e| e == "jsonl") {
            out.push(path);
        }
    }
    Ok(())
}

/// When the next export pass runs: often enough to roll objects on time.
pub fn interval(roll_after: TimeDelta) -> Duration {
    (roll_after / 2).to_std().unwrap_or_default().clamp(Duration::from_secs(1), Duration::from_secs(5))
}
