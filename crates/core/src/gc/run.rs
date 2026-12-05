//! One garbage collection or retention run: the lease, the steps, and the
//! record of what happened.

use std::{sync::Arc, time::Instant};

use chrono::{DateTime, TimeDelta, Utc};
use serde::Serialize;
use serde_json::json;

use super::{GC_LEASE, GcKind, GcRun, GcStats, GcStatus, GcTrigger, Planned, Rule};
use crate::{
    Carrack, Digest, Error, Result,
    audit::{Actor, AuditRecord},
    model::{Org, Registry, new_id},
};

/// How long a run's lease lasts without renewal. Runs renew it at least every
/// `LEASE_RENEW`, so a crashed run blocks others for at most this long.
const LEASE_TTL: TimeDelta = TimeDelta::minutes(5);
const LEASE_RENEW: std::time::Duration = std::time::Duration::from_secs(60);
/// Reports list at most this many blobs; the stats count all of them.
const REPORTED_BLOBS: usize = 1000;

#[derive(Clone, Copy, Debug)]
pub struct GcConfig {
    /// Blobs and objects created or referenced more recently than this are
    /// never collected.
    pub grace: TimeDelta,
    /// Upload sessions idle for longer than this are deleted.
    pub upload_ttl: TimeDelta,
}

impl Default for GcConfig {
    fn default() -> Self {
        Self { grace: TimeDelta::hours(24), upload_ttl: TimeDelta::hours(24) }
    }
}

pub enum Scope {
    /// Retention for every registry with an enabled policy, then the sweep.
    Instance,
    /// Retention for one registry, whatever its policy's `enabled` says.
    Registry(Org, Box<Registry>),
}

pub struct RunRequest {
    pub scope: Scope,
    pub trigger: GcTrigger,
    /// The token asking, for API-triggered runs.
    pub requested_by: Option<String>,
    pub dry_run: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct VersionReport {
    /// `org/registry`.
    pub registry: String,
    pub package: String,
    pub version: String,
    pub rule: Rule,
}

#[derive(Clone, Debug, Serialize)]
pub struct BlobReport {
    pub digest: Digest,
    pub size: u64,
    /// The object had no blob row.
    pub orphan: bool,
}

/// A run's record with what it deleted, or would delete in a dry run.
#[derive(Clone, Debug, Serialize)]
pub struct GcReport {
    pub run: GcRun,
    pub versions: Vec<VersionReport>,
    /// The first blobs deleted; `run.stats` counts all of them.
    pub blobs: Vec<BlobReport>,
}

pub struct Collector {
    carrack: Arc<Carrack>,
    config: GcConfig,
}

pub(super) struct Run<'a> {
    pub(super) carrack: &'a Carrack,
    pub(super) config: GcConfig,
    pub(super) now: DateTime<Utc>,
    pub(super) record: GcRun,
    pub(super) report: GcReport,
    holder: String,
    renewed: Instant,
}

impl Collector {
    pub fn new(carrack: Arc<Carrack>, config: GcConfig) -> Self {
        Self { carrack, config }
    }

    /// Runs garbage collection or retention under the lease. Fails with
    /// `Error::Conflict` while another run holds it, and with
    /// `Error::NotFound` for a registry without a retention policy. Failures
    /// of individual steps do not stop the run; they are recorded in
    /// `errors` and mark it failed.
    pub async fn run(&self, request: RunRequest) -> Result<GcReport> {
        let meta = &self.carrack.meta;
        let (kind, org_id, registry_id) = match &request.scope {
            Scope::Instance => (GcKind::Full, None, None),
            Scope::Registry(org, registry) => (GcKind::Retention, Some(org.id.clone()), Some(registry.id.clone())),
        };
        let registry_policy = match &request.scope {
            Scope::Instance => None,
            Scope::Registry(org, registry) => Some(
                meta.retention_policy(&registry.id)
                    .await?
                    .ok_or_else(|| Error::not_found(format!("retention policy for {}/{}", org.slug, registry.slug)))?,
            ),
        };
        let holder = new_id();
        if !meta.acquire_lease(GC_LEASE, &holder, LEASE_TTL).await? {
            return Err(Error::conflict("another garbage collection or retention run is in progress"));
        }
        let now = Utc::now();
        let record = GcRun {
            id: new_id(),
            kind,
            org_id,
            registry_id,
            trigger: request.trigger,
            requested_by: request.requested_by,
            dry_run: request.dry_run,
            status: GcStatus::Running,
            started_at: now,
            finished_at: None,
            stats: GcStats::default(),
            errors: Vec::new(),
        };
        let mut run = Run {
            carrack: &self.carrack,
            config: self.config,
            now,
            report: GcReport { run: record.clone(), versions: Vec::new(), blobs: Vec::new() },
            record,
            holder,
            renewed: Instant::now(),
        };
        let result = async {
            meta.put_gc_run(&run.record).await?;
            match (&request.scope, registry_policy) {
                (Scope::Registry(org, registry), Some(policy)) => run.retention(org, registry, &policy).await,
                _ => run.everything().await,
            }
        }
        .await;
        if let Err(err) = result {
            run.fail("run", err);
        }
        run.finish().await
    }

    /// Runs garbage collection every `interval`, starting one interval from
    /// now. Ticks while another replica holds the lease are skipped.
    pub async fn run_every(self: Arc<Self>, interval: std::time::Duration) {
        let mut ticker = tokio::time::interval_at(tokio::time::Instant::now() + interval, interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            let request =
                RunRequest { scope: Scope::Instance, trigger: GcTrigger::Schedule, requested_by: None, dry_run: false };
            match self.run(request).await {
                Ok(report) => tracing::info!(
                    run = report.run.id,
                    status = report.run.status.as_str(),
                    stats = ?report.run.stats,
                    "garbage collection finished"
                ),
                Err(Error::Conflict(_)) => tracing::debug!("garbage collection already running elsewhere"),
                Err(err) => tracing::warn!(error = %err, "garbage collection failed to start"),
            }
        }
    }
}

impl Run<'_> {
    /// Renews the lease once it is due, and fails if another run took it.
    pub(super) async fn keep_lease(&mut self) -> Result<()> {
        if self.renewed.elapsed() < LEASE_RENEW {
            return Ok(());
        }
        if !self.carrack.meta.acquire_lease(GC_LEASE, &self.holder, LEASE_TTL).await? {
            return Err(Error::conflict("lost the garbage collection lease"));
        }
        self.renewed = Instant::now();
        Ok(())
    }

    pub(super) fn fail(&mut self, step: &str, err: Error) {
        tracing::warn!(run = self.record.id, step, error = %err, "garbage collection step failed");
        self.record.errors.push(format!("{step}: {err}"));
    }

    pub(super) fn report_version(&mut self, org: &Org, registry: &Registry, package: &str, planned: &Planned) {
        self.report.versions.push(VersionReport {
            registry: format!("{}/{}", org.slug, registry.slug),
            package: package.to_owned(),
            version: planned.version.clone(),
            rule: planned.rule,
        });
    }

    pub(super) fn report_blob(&mut self, digest: &Digest, size: u64, orphan: bool) {
        if orphan {
            self.record.stats.orphans_deleted += 1;
        } else {
            self.record.stats.blobs_deleted += 1;
        }
        self.record.stats.bytes_freed += size;
        if self.report.blobs.len() < REPORTED_BLOBS {
            self.report.blobs.push(BlobReport { digest: digest.clone(), size, orphan });
        }
    }

    /// Retention for every registry with an enabled policy, then the sweep.
    /// Each registry and each sweep step fails on its own.
    async fn everything(&mut self) -> Result<()> {
        for org in self.carrack.meta.list_orgs().await? {
            for registry in self.carrack.meta.list_registries(&org.id).await? {
                let step = format!("retention {}/{}", org.slug, registry.slug);
                let result = match self.carrack.meta.retention_policy(&registry.id).await {
                    Ok(Some(policy)) if policy.enabled => self.retention(&org, &registry, &policy).await,
                    Ok(_) => Ok(()),
                    Err(err) => Err(err),
                };
                if let Err(err) = result {
                    self.fail(&step, err);
                }
            }
        }
        if let Err(err) = self.sweep_uploads().await {
            self.fail("uploads", err);
        }
        if let Err(err) = self.sweep_blobs().await {
            self.fail("blobs", err);
        }
        if let Err(err) = self.sweep_orphans().await {
            self.fail("orphans", err);
        }
        Ok(())
    }

    /// Records the outcome, audits a sweep, and releases the lease.
    async fn finish(mut self) -> Result<GcReport> {
        let meta = &self.carrack.meta;
        self.record.status = if self.record.errors.is_empty() { GcStatus::Succeeded } else { GcStatus::Failed };
        self.record.finished_at = Some(Utc::now());
        if self.record.kind == GcKind::Full && !self.record.dry_run {
            let audit = AuditRecord {
                org_id: None,
                actor: Actor::system(),
                action: "gc.sweep".to_owned(),
                target: self.record.id.clone(),
                details: json!({
                    "trigger": self.record.trigger,
                    "requested_by": self.record.requested_by,
                    "stats": self.record.stats,
                    "errors": self.record.errors.len(),
                }),
                ip: None,
                user_agent: None,
            };
            if let Err(err) = meta.record_audit(&audit).await {
                self.fail("audit", err);
                self.record.status = GcStatus::Failed;
            }
        }
        let saved = meta.put_gc_run(&self.record).await;
        let released = meta.release_lease(GC_LEASE, &self.holder).await;
        self.observe();
        saved?;
        released?;
        self.report.run = self.record;
        Ok(self.report)
    }

    /// Records the finished run in the `carrack_gc_*` metrics. Dry runs count
    /// as runs but delete nothing.
    fn observe(&self) {
        let run = &self.record;
        let (kind, status) = (run.kind.as_str(), run.status.as_str());
        let mode = if run.dry_run { "dry_run" } else { "delete" };
        metrics::counter!(
            "carrack_gc_runs_total",
            "kind" => kind, "trigger" => run.trigger.as_str(), "status" => status, "mode" => mode
        )
        .increment(1);
        let finished = run.finished_at.unwrap_or(self.now);
        let seconds = (finished - run.started_at).as_seconds_f64();
        metrics::histogram!("carrack_gc_run_duration_seconds", "kind" => kind).record(seconds);
        metrics::gauge!("carrack_gc_last_run_timestamp_seconds", "kind" => kind, "status" => status)
            .set(finished.timestamp() as f64);
        if run.dry_run {
            return;
        }
        let stats = &run.stats;
        for (object, count) in [
            ("versions", stats.versions_deleted),
            ("blobs", stats.blobs_deleted),
            ("orphans", stats.orphans_deleted),
            ("uploads", stats.uploads_deleted),
        ] {
            metrics::counter!("carrack_gc_deleted_total", "kind" => kind, "object" => object).increment(count);
        }
        metrics::counter!("carrack_gc_freed_bytes_total", "kind" => kind).increment(stats.bytes_freed);
    }
}
