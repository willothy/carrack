//! Per-instance limits the formats enforce: request body sizes for documents
//! they read whole, and how many uploads stream at once; and how much
//! CPU-bound work on untrusted input runs at once.

use std::{sync::Arc, time::Duration};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::{Error, Result, model::RegistryFormat};

/// How many [`cpu_bound`] jobs run at once, per process.
const CPU_BOUND_SLOTS: usize = 4;

/// How long a [`cpu_bound`] job waits for a slot before it is refused.
const CPU_BOUND_WAIT: Duration = Duration::from_secs(10);

/// Runs CPU-bound work on untrusted input (verifying a SAML response,
/// parsing IdP metadata, evaluating a rockspec) on the blocking pool, at most [`CPU_BOUND_SLOTS`]
/// jobs at once, so it never stalls the async runtime that serves every
/// other request and a flood queues for a slot instead of taking every
/// blocking thread. A job that waits longer than [`CPU_BOUND_WAIT`] is
/// refused as `Error::Upstream` (busy), which the caller reports as a failed
/// attempt to retry.
pub async fn cpu_bound<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> Result<T> {
    static SLOTS: Semaphore = Semaphore::const_new(CPU_BOUND_SLOTS);
    let _slot = tokio::time::timeout(CPU_BOUND_WAIT, SLOTS.acquire())
        .await
        .map_err(|_| Error::Upstream("the server is busy with other requests; try again".into()))?
        .map_err(|_| Error::internal("the CPU-bound work pool closed"))?;
    tokio::task::spawn_blocking(work).await.map_err(|e| Error::internal(format!("CPU-bound work failed: {e}")))
}

/// Largest bodies the formats read into memory.
#[derive(Clone, Copy, Debug)]
pub struct BodyLimits {
    /// An OCI manifest or index pushed with `PUT`.
    pub manifest: usize,
    /// An npm package document: `npm publish` (with its tarballs inlined),
    /// deprecate, and unpublish.
    pub npm_document: usize,
    /// One Maven file, streamed: a deploy's `PUT`, or a file a pull-through
    /// cache fetches.
    pub maven_file: u64,
}

impl Default for BodyLimits {
    fn default() -> Self {
        Self { manifest: 4 << 20, npm_document: 256 << 20, maven_file: 2 << 30 }
    }
}

/// Slots for requests that stream content in (OCI blob uploads, npm and
/// cargo publishes), shared by every format on this instance. Unlimited by
/// default.
#[derive(Clone, Default)]
pub struct UploadSlots(Option<Arc<Semaphore>>);

impl UploadSlots {
    /// At most `limit` uploads at once; 0 is unlimited.
    pub fn new(limit: usize) -> Self {
        Self((limit > 0).then(|| Arc::new(Semaphore::new(limit))))
    }

    /// A slot for one upload of `format`, held until dropped, or `None`
    /// when every slot is taken: answer 503 with `Retry-After`, which
    /// clients retry.
    pub fn try_acquire(&self, format: RegistryFormat) -> Option<UploadSlot> {
        let permit = match &self.0 {
            Some(semaphore) => match semaphore.clone().try_acquire_owned() {
                Ok(permit) => Some(permit),
                Err(_) => {
                    metrics::counter!("carrack_uploads_refused_total", "format" => format.as_str()).increment(1);
                    return None;
                }
            },
            None => None,
        };
        metrics::gauge!("carrack_uploads_in_flight", "format" => format.as_str()).increment(1);
        Some(UploadSlot { format, _permit: permit })
    }
}

/// One upload in flight.
pub struct UploadSlot {
    format: RegistryFormat,
    _permit: Option<OwnedSemaphorePermit>,
}

impl Drop for UploadSlot {
    fn drop(&mut self) {
        metrics::gauge!("carrack_uploads_in_flight", "format" => self.format.as_str()).decrement(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slots_run_out_and_come_back() {
        let slots = UploadSlots::new(1);
        let held = slots.try_acquire(RegistryFormat::Oci).unwrap();
        assert!(slots.try_acquire(RegistryFormat::Npm).is_none());
        drop(held);
        assert!(slots.try_acquire(RegistryFormat::Npm).is_some());
        let unlimited = UploadSlots::new(0);
        let _held: Vec<_> = (0..100).map(|_| unlimited.try_acquire(RegistryFormat::Cargo).unwrap()).collect();
    }
}
