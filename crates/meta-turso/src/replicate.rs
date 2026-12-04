//! Durability for the embedded database through object storage.
//!
//! A [`Replicator`] uploads a consistent snapshot of the database to
//! `meta/snapshots/` whenever it changed, and points `meta/snapshots/LATEST`
//! at it. A container starting on an empty disk restores that snapshot with
//! [`restore_if_missing`]. A crash loses at most the writes since the last
//! snapshot; a graceful shutdown takes a final one.
//!
//! A [`Lease`] in the bucket keeps two containers from writing snapshots for
//! the same database: it is taken and renewed with conditional writes, and a
//! container that loses it must stop.

use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use chrono::Utc;
use futures::StreamExt;
use gantry_core::{Error, Result, blob::Bucket};
use object_store::{ObjectStoreExt, PutMode, PutOptions, PutPayload, UpdateVersion, WriteMultipart};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::TursoMeta;

const SNAPSHOTS: &str = "meta/snapshots";
const LATEST: &str = "meta/snapshots/LATEST";
const LEASE: &str = "meta/lease.json";
const UPLOAD_CHUNK: usize = 8 * 1024 * 1024;

fn io_err(context: &str, err: std::io::Error) -> Error {
    Error::Database(format!("{context}: {err}"))
}

/// Restores the newest snapshot to `path` when no database exists there.
/// Returns whether a snapshot was restored.
pub async fn restore_if_missing(bucket: &Bucket, path: &Path) -> Result<bool> {
    if tokio::fs::try_exists(path).await.map_err(|e| io_err("checking database file", e))? {
        return Ok(false);
    }
    let key = match bucket.store.get(&bucket.path(LATEST)).await {
        Ok(result) => String::from_utf8(result.bytes().await?.to_vec())
            .map_err(|_| Error::Database("snapshot pointer is not UTF-8".to_owned()))?,
        Err(object_store::Error::NotFound { .. }) => return Ok(false),
        Err(err) => return Err(err.into()),
    };
    if let Some(parent) = path.parent() {
        tokio::fs::create_dir_all(parent).await.map_err(|e| io_err("creating data directory", e))?;
    }
    let partial = path.with_extension("restoring");
    let mut file = tokio::fs::File::create(&partial).await.map_err(|e| io_err("creating restore file", e))?;
    let mut stream = bucket.store.get(&bucket.path(key.trim())).await?.into_stream();
    while let Some(chunk) = stream.next().await {
        file.write_all(&chunk?).await.map_err(|e| io_err("writing restore file", e))?;
    }
    file.sync_all().await.map_err(|e| io_err("syncing restore file", e))?;
    tokio::fs::rename(&partial, path).await.map_err(|e| io_err("moving restored database into place", e))?;
    tracing::info!(snapshot = key.trim(), "restored metadata from object storage");
    Ok(true)
}

pub struct Replicator {
    bucket: Bucket,
    meta: Arc<TursoMeta>,
    retain: usize,
    uploaded_generation: Option<u64>,
}

impl Replicator {
    pub fn new(bucket: Bucket, meta: Arc<TursoMeta>, retain: usize) -> Self {
        Self { bucket, meta, retain: retain.max(1), uploaded_generation: None }
    }

    /// Uploads a snapshot if anything was written since the last upload.
    /// Returns the snapshot's key when one was taken.
    pub async fn snapshot(&mut self) -> Result<Option<String>> {
        let generation = self.meta.generation();
        if self.uploaded_generation == Some(generation) {
            return Ok(None);
        }
        let stamp = Utc::now().timestamp_millis();
        let local: PathBuf = self.meta.path().with_extension(format!("snapshot-{stamp}"));
        self.meta.snapshot_to(&local).await?;
        let key = format!("{SNAPSHOTS}/{stamp:013}.db");
        let uploaded = self.upload(&local, &key).await;
        let _ = tokio::fs::remove_file(&local).await;
        uploaded?;
        self.bucket.store.put(&self.bucket.path(LATEST), PutPayload::from(key.clone())).await?;
        self.uploaded_generation = Some(generation);
        self.prune().await?;
        tracing::debug!(snapshot = key, generation, "uploaded metadata snapshot");
        Ok(Some(key))
    }

    async fn upload(&self, local: &Path, key: &str) -> Result<()> {
        let mut file = tokio::fs::File::open(local).await.map_err(|e| io_err("opening snapshot", e))?;
        let upload = self.bucket.store.put_multipart(&self.bucket.path(key)).await?;
        let mut writer = WriteMultipart::new_with_chunk_size(upload, UPLOAD_CHUNK);
        let mut buffer = vec![0u8; 1024 * 1024];
        loop {
            let read = match file.read(&mut buffer).await {
                Ok(read) => read,
                Err(err) => {
                    let _ = writer.abort().await;
                    return Err(io_err("reading snapshot", err));
                }
            };
            if read == 0 {
                break;
            }
            writer.wait_for_capacity(4).await?;
            writer.write(&buffer[..read]);
        }
        writer.finish().await?;
        Ok(())
    }

    async fn prune(&self) -> Result<()> {
        let prefix = self.bucket.path(SNAPSHOTS);
        let mut snapshots: Vec<_> = self
            .bucket
            .store
            .list(Some(&prefix))
            .filter_map(|meta| async move { meta.ok() })
            .map(|meta| meta.location)
            .filter(|location| std::future::ready(location.as_ref().ends_with(".db")))
            .collect()
            .await;
        snapshots.sort_by(|a, b| a.as_ref().cmp(b.as_ref()));
        let excess = snapshots.len().saturating_sub(self.retain);
        for location in &snapshots[..excess] {
            self.bucket.delete_if_exists(location).await?;
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
struct LeaseBody {
    holder: String,
    expires_at: i64,
}

pub struct Lease {
    bucket: Bucket,
    holder: String,
    ttl: Duration,
    version: UpdateVersion,
}

impl Lease {
    fn body(&self, expires_at: i64) -> PutPayload {
        let body = LeaseBody { holder: self.holder.clone(), expires_at };
        PutPayload::from(serde_json::to_vec(&body).expect("lease serializes"))
    }

    /// Waits until the lease is free (or held by `holder`) and takes it.
    /// Returns `None` when the object store cannot do conditional writes, in
    /// which case nothing prevents a second writer.
    pub async fn acquire(bucket: Bucket, holder: String, ttl: Duration) -> Result<Option<Self>> {
        let path = bucket.path(LEASE);
        loop {
            let expires_at = Utc::now().timestamp_millis() + ttl.as_millis() as i64;
            let body = serde_json::to_vec(&LeaseBody { holder: holder.clone(), expires_at }).expect("lease serializes");
            let (mode, current) = match bucket.store.get(&path).await {
                Err(object_store::Error::NotFound { .. }) => (PutMode::Create, None),
                Err(err) => return Err(err.into()),
                Ok(result) => {
                    let version =
                        UpdateVersion { e_tag: result.meta.e_tag.clone(), version: result.meta.version.clone() };
                    let current: Option<LeaseBody> = serde_json::from_slice(&result.bytes().await?).ok();
                    (PutMode::Update(version), current)
                }
            };
            if let Some(current) = &current {
                let remaining = current.expires_at - Utc::now().timestamp_millis();
                if current.holder != holder && remaining > 0 {
                    tracing::warn!(
                        holder = current.holder,
                        remaining_ms = remaining,
                        "metadata lease is held elsewhere; waiting"
                    );
                    tokio::time::sleep(Duration::from_millis(remaining as u64).min(ttl)).await;
                    continue;
                }
            }
            let options = PutOptions { mode, ..Default::default() };
            match bucket.store.put_opts(&path, PutPayload::from(body), options).await {
                Ok(result) => {
                    let version = UpdateVersion { e_tag: result.e_tag, version: result.version };
                    let mut lease = Self { bucket: bucket.clone(), holder: holder.clone(), ttl, version };
                    let probe = PutOptions { mode: PutMode::Update(lease.version.clone()), ..Default::default() };
                    match lease.bucket.store.put_opts(&path, lease.body(expires_at), probe).await {
                        Ok(result) => lease.version = UpdateVersion { e_tag: result.e_tag, version: result.version },
                        Err(object_store::Error::NotImplemented { .. } | object_store::Error::NotSupported { .. }) => {
                            tracing::warn!("object store cannot renew leases; running without a metadata lease");
                            lease.bucket.delete_if_exists(&path).await?;
                            return Ok(None);
                        }
                        Err(object_store::Error::Precondition { .. }) => continue,
                        Err(err) => return Err(err.into()),
                    }
                    tracing::info!(holder = lease.holder, "acquired metadata lease");
                    return Ok(Some(lease));
                }
                Err(object_store::Error::AlreadyExists { .. } | object_store::Error::Precondition { .. }) => continue,
                Err(object_store::Error::NotImplemented { .. } | object_store::Error::NotSupported { .. }) => {
                    tracing::warn!("object store lacks conditional writes; running without a metadata lease");
                    return Ok(None);
                }
                Err(err) => return Err(err.into()),
            }
        }
    }

    pub fn ttl(&self) -> Duration {
        self.ttl
    }

    /// Extends the lease. Fails if another holder took it, after which this
    /// process must stop writing.
    pub async fn renew(&mut self) -> Result<()> {
        let expires_at = Utc::now().timestamp_millis() + self.ttl.as_millis() as i64;
        let options = PutOptions { mode: PutMode::Update(self.version.clone()), ..Default::default() };
        match self.bucket.store.put_opts(&self.bucket.path(LEASE), self.body(expires_at), options).await {
            Ok(result) => {
                self.version = UpdateVersion { e_tag: result.e_tag, version: result.version };
                Ok(())
            }
            Err(object_store::Error::Precondition { .. }) => Err(Error::conflict("lost the metadata lease")),
            Err(err) => Err(err.into()),
        }
    }

    /// Expires the lease so a successor can take it without waiting.
    pub async fn release(self) -> Result<()> {
        let options = PutOptions { mode: PutMode::Update(self.version.clone()), ..Default::default() };
        self.bucket.store.put_opts(&self.bucket.path(LEASE), self.body(0), options).await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use gantry_core::{
        audit::{Actor, AuditRecord},
        meta::MetaStore,
        model::{Org, new_id},
    };
    use object_store::memory::InMemory;

    use super::*;

    #[tokio::test]
    async fn snapshot_and_restore() {
        let bucket = Bucket::new(Arc::new(InMemory::new()), "gantry");
        let dir = tempfile::tempdir().unwrap();
        let meta = Arc::new(TursoMeta::open(dir.path().join("a/meta.db")).await.unwrap());
        let mut replicator = Replicator::new(bucket.clone(), meta.clone(), 2);
        assert!(replicator.snapshot().await.unwrap().is_some());
        assert!(replicator.snapshot().await.unwrap().is_none(), "unchanged database is not re-uploaded");

        let org = Org { id: new_id(), slug: "acme".into(), name: "Acme".into(), created_at: Utc::now() };
        let audit = AuditRecord {
            org_id: None,
            actor: Actor::system(),
            action: "org.create".into(),
            target: "acme".into(),
            details: serde_json::json!({}),
            ip: None,
            user_agent: None,
        };
        meta.create_org(&org, &audit).await.unwrap();
        tokio::time::sleep(Duration::from_millis(5)).await;
        assert!(replicator.snapshot().await.unwrap().is_some());
        tokio::time::sleep(Duration::from_millis(5)).await;
        meta.record_audit(&audit).await.unwrap();
        assert!(replicator.snapshot().await.unwrap().is_some());
        let kept: Vec<_> = bucket.store.list(Some(&bucket.path(SNAPSHOTS))).collect().await;
        assert_eq!(kept.len(), 3, "two snapshots plus LATEST");

        let restored_path = dir.path().join("b/meta.db");
        assert!(restore_if_missing(&bucket, &restored_path).await.unwrap());
        assert!(!restore_if_missing(&bucket, &restored_path).await.unwrap());
        let restored = TursoMeta::open(&restored_path).await.unwrap();
        assert_eq!(restored.org_by_slug("acme").await.unwrap().unwrap().id, org.id);
    }

    #[tokio::test]
    async fn lease_excludes_other_holders() {
        let bucket = Bucket::new(Arc::new(InMemory::new()), "");
        let ttl = Duration::from_millis(300);
        let mut first = Lease::acquire(bucket.clone(), "a".into(), ttl).await.unwrap().unwrap();
        first.renew().await.unwrap();

        let started = std::time::Instant::now();
        let mut second = Lease::acquire(bucket.clone(), "b".into(), ttl).await.unwrap().unwrap();
        assert!(started.elapsed() >= Duration::from_millis(200), "second holder waited for expiry");
        assert!(first.renew().await.is_err(), "first holder lost the lease");
        second.renew().await.unwrap();
        second.release().await.unwrap();

        let started = std::time::Instant::now();
        Lease::acquire(bucket, "c".into(), ttl).await.unwrap().unwrap();
        assert!(started.elapsed() < Duration::from_millis(100), "released lease is free at once");
    }
}
