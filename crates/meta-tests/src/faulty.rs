//! An object store that fails or holds writes on demand, for crash and race
//! tests of bucket-logged stores.

use std::{
    fmt,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU8, Ordering},
    },
};

use async_trait::async_trait;
use futures::stream::BoxStream;
use object_store::{
    CopyOptions, GetOptions, GetResult, ListResult, MultipartUpload, ObjectMeta, ObjectStore, PutMultipartOptions,
    PutOptions, PutPayload, PutResult, Result, path::Path,
};
use tokio::sync::Notify;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Fault {
    None,
    /// Every PUT fails without writing, as when the bucket is unreachable.
    FailPuts,
    /// Every PUT writes, then reports failure, as when a response is lost.
    LandThenFail,
}

/// A snapshot upload stopped at its PUT until the test releases it.
#[derive(Debug, Default)]
pub struct SnapshotHold {
    reached: Notify,
    released: Notify,
}

impl SnapshotHold {
    /// Waits until the held snapshot's PUT has started.
    pub async fn reached(&self) {
        self.reached.notified().await;
    }

    /// Lets the held PUT write.
    pub fn release(&self) {
        self.released.notify_one();
    }
}

#[derive(Debug)]
pub struct Faulty {
    inner: Arc<dyn ObjectStore>,
    fault: AtomicU8,
    /// Stops the next snapshot PUT before it writes.
    snapshot_hold: Mutex<Option<Arc<SnapshotHold>>>,
}

impl Faulty {
    pub fn new(inner: Arc<dyn ObjectStore>) -> Arc<Self> {
        Arc::new(Self { inner, fault: AtomicU8::new(Fault::None as u8), snapshot_hold: Mutex::default() })
    }

    pub fn set(&self, fault: Fault) {
        self.fault.store(fault as u8, Ordering::SeqCst);
    }

    /// Holds the next snapshot upload at its PUT until the returned hold is
    /// released.
    pub fn hold_next_snapshot(&self) -> Arc<SnapshotHold> {
        let hold = Arc::new(SnapshotHold::default());
        *self.snapshot_hold.lock().expect("hold poisoned") = Some(hold.clone());
        hold
    }

    fn fault(&self) -> Fault {
        match self.fault.load(Ordering::SeqCst) {
            1 => Fault::FailPuts,
            2 => Fault::LandThenFail,
            _ => Fault::None,
        }
    }
}

fn injected(location: &Path) -> object_store::Error {
    object_store::Error::Generic { store: "faulty", source: format!("injected failure writing {location}").into() }
}

impl fmt::Display for Faulty {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Faulty({})", self.inner)
    }
}

#[async_trait]
impl ObjectStore for Faulty {
    async fn put_opts(&self, location: &Path, payload: PutPayload, opts: PutOptions) -> Result<PutResult> {
        let hold = match location.as_ref().ends_with(".snap") {
            true => self.snapshot_hold.lock().expect("hold poisoned").take(),
            false => None,
        };
        if let Some(hold) = hold {
            hold.reached.notify_one();
            hold.released.notified().await;
        }
        match self.fault() {
            Fault::None => self.inner.put_opts(location, payload, opts).await,
            Fault::FailPuts => Err(injected(location)),
            Fault::LandThenFail => {
                self.inner.put_opts(location, payload, opts).await?;
                Err(injected(location))
            }
        }
    }

    async fn put_multipart_opts(&self, location: &Path, opts: PutMultipartOptions) -> Result<Box<dyn MultipartUpload>> {
        self.inner.put_multipart_opts(location, opts).await
    }

    async fn get_opts(&self, location: &Path, options: GetOptions) -> Result<GetResult> {
        self.inner.get_opts(location, options).await
    }

    fn delete_stream(&self, locations: BoxStream<'static, Result<Path>>) -> BoxStream<'static, Result<Path>> {
        self.inner.delete_stream(locations)
    }

    fn list(&self, prefix: Option<&Path>) -> BoxStream<'static, Result<ObjectMeta>> {
        self.inner.list(prefix)
    }

    async fn list_with_delimiter(&self, prefix: Option<&Path>) -> Result<ListResult> {
        self.inner.list_with_delimiter(prefix).await
    }

    async fn copy_opts(&self, from: &Path, to: &Path, options: CopyOptions) -> Result<()> {
        self.inner.copy_opts(from, to, options).await
    }
}
