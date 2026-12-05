//! Per-instance limits the formats enforce: request body sizes for documents
//! they read whole, and how many uploads stream at once.

use std::sync::Arc;

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::model::RegistryFormat;

/// Largest bodies the formats read into memory.
#[derive(Clone, Copy, Debug)]
pub struct BodyLimits {
    /// An OCI manifest or index pushed with `PUT`.
    pub manifest: usize,
    /// An npm package document: `npm publish` (with its tarballs inlined),
    /// deprecate, and unpublish.
    pub npm_document: usize,
}

impl Default for BodyLimits {
    fn default() -> Self {
        Self { manifest: 4 << 20, npm_document: 256 << 20 }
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
                    metrics::counter!("gantry_uploads_refused_total", "format" => format.as_str()).increment(1);
                    return None;
                }
            },
            None => None,
        };
        metrics::gauge!("gantry_uploads_in_flight", "format" => format.as_str()).increment(1);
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
        metrics::gauge!("gantry_uploads_in_flight", "format" => self.format.as_str()).decrement(1);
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
