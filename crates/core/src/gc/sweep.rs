//! The sweep: stale uploads, unreferenced blobs, and orphaned objects.

use std::collections::HashMap;

use futures::StreamExt;

use super::run::Run;
use crate::{Digest, Result};

const PAGE: usize = 500;

impl Run<'_> {
    /// Deletes upload sessions idle past the upload TTL, then parts in the
    /// bucket whose session no longer exists, once they are as old.
    pub(super) async fn sweep_uploads(&mut self) -> Result<()> {
        let before = self.now - self.config.upload_ttl;
        let meta = &self.carrack.meta;
        let mut after: Option<String> = None;
        loop {
            self.keep_lease().await?;
            let stale = meta.stale_uploads(before, after.as_deref(), PAGE).await?;
            let Some(last) = stale.last() else { break };
            after = Some(last.id.clone());
            for upload in stale {
                let freed = if self.record.dry_run {
                    upload.size as u64
                } else {
                    let freed = self.carrack.blobs.purge_upload(&upload.id).await?;
                    meta.delete_upload(&upload.id).await?;
                    freed
                };
                self.record.stats.uploads_deleted += 1;
                self.record.stats.bytes_freed += freed;
            }
        }

        let mut leftovers: HashMap<String, (u64, bool)> = HashMap::new();
        let mut parts = self.carrack.blobs.list_upload_parts();
        while let Some(part) = parts.next().await {
            let (id, object) = part?;
            let entry = leftovers.entry(id).or_insert((0, true));
            entry.0 += object.size;
            entry.1 &= object.last_modified < before;
        }
        for (id, (size, old)) in leftovers {
            self.keep_lease().await?;
            if !old || meta.upload(&id).await?.is_some() {
                continue;
            }
            if !self.record.dry_run {
                self.carrack.blobs.purge_upload(&id).await?;
            }
            self.record.stats.uploads_deleted += 1;
            self.record.stats.bytes_freed += size;
        }
        Ok(())
    }

    /// Deletes blobs that nothing has referenced within the grace period.
    pub(super) async fn sweep_blobs(&mut self) -> Result<()> {
        let cutoff = self.now - self.config.grace;
        let mut after: Option<Digest> = None;
        loop {
            self.keep_lease().await?;
            let candidates = self.carrack.meta.unreferenced_blobs(cutoff, after.as_ref(), PAGE).await?;
            let Some(last) = candidates.last() else { break };
            after = Some(last.digest.clone());
            for candidate in candidates {
                if self.record.dry_run {
                    self.report_blob(&candidate.digest, candidate.size as u64, false);
                    continue;
                }
                match self.collect(&candidate.digest, candidate.size).await {
                    Ok(true) => self.report_blob(&candidate.digest, candidate.size as u64, false),
                    Ok(false) => {}
                    Err(err) => self.fail(&format!("blob {}", candidate.digest), err),
                }
            }
        }
        Ok(())
    }

    /// Deletes objects under `blobs/` that have no blob row and were last
    /// written before the grace period.
    pub(super) async fn sweep_orphans(&mut self) -> Result<()> {
        let cutoff = self.now - self.config.grace;
        let mut objects = self.carrack.blobs.list_blobs();
        let mut batch = Vec::new();
        loop {
            let next = objects.next().await.transpose()?;
            if let Some((digest, object)) = next.as_ref()
                && object.last_modified < cutoff
            {
                batch.push((digest.clone(), object.size));
            }
            if batch.len() < PAGE && next.is_some() {
                continue;
            }
            self.keep_lease().await?;
            let digests: Vec<Digest> = batch.iter().map(|(digest, _)| digest.clone()).collect();
            let missing = self.carrack.meta.missing_blobs(&digests).await?;
            for (digest, size) in batch.drain(..).filter(|(digest, _)| missing.contains(digest)) {
                if self.record.dry_run {
                    self.report_blob(&digest, size, true);
                    continue;
                }
                match self.collect(&digest, size as i64).await {
                    Ok(true) => self.report_blob(&digest, size, true),
                    Ok(false) => {}
                    Err(err) => self.fail(&format!("orphan {digest}"), err),
                }
            }
            if next.is_none() {
                return Ok(());
            }
        }
    }

    /// Claims a blob, then deletes its object and its row. Returns false when
    /// the claim finds the blob referenced again. A failure after the claim
    /// leaves the blob claimed for the next run to finish.
    async fn collect(&self, digest: &Digest, size: i64) -> Result<bool> {
        if !self.carrack.meta.claim_blob(digest, size, self.now - self.config.grace).await? {
            return Ok(false);
        }
        self.carrack.blobs.delete(digest).await?;
        self.carrack.meta.delete_claimed_blob(digest).await?;
        Ok(true)
    }
}
