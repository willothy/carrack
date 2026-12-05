//! Times every object store call and runs it in a span.

use std::{fmt, ops::Range, sync::Arc, time::Instant};

use async_trait::async_trait;
use bytes::Bytes;
use futures::{FutureExt, StreamExt, stream::BoxStream};
use object_store::{
    CopyOptions, Error, GetOptions, GetResult, ListResult, MultipartUpload, ObjectMeta, ObjectStore,
    PutMultipartOptions, PutOptions, PutPayload, PutResult, RenameOptions, Result, UploadPart, path::Path,
};
use tracing::Instrument;

/// An [`ObjectStore`] that records each call's latency in
/// `carrack_storage_operation_duration_seconds`, labeled by operation and
/// outcome, inside a `storage` span. Listings and batch deletes are counted
/// in `carrack_storage_operations_total` per item instead.
#[derive(Debug)]
pub struct InstrumentedStore {
    inner: Arc<dyn ObjectStore>,
}

impl InstrumentedStore {
    pub fn new(inner: Arc<dyn ObjectStore>) -> Self {
        Self { inner }
    }
}

impl fmt::Display for InstrumentedStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.inner.fmt(f)
    }
}

fn outcome<T>(result: &Result<T>) -> &'static str {
    match result {
        Ok(_) => "ok",
        Err(Error::NotFound { .. }) => "not_found",
        Err(Error::AlreadyExists { .. } | Error::Precondition { .. } | Error::NotModified { .. }) => "precondition",
        Err(_) => "error",
    }
}

/// Runs `call`, the operation `op`, in a span named `span`.
async fn observe<T>(op: &'static str, span: &'static str, call: impl Future<Output = Result<T>>) -> Result<T> {
    let started = Instant::now();
    let result = call.instrument(tracing::debug_span!("storage", otel.name = span, op)).await;
    metrics::histogram!("carrack_storage_operation_duration_seconds", "op" => op, "outcome" => outcome(&result))
        .record(started.elapsed().as_secs_f64());
    result
}

fn count<T>(op: &'static str, item: &Result<T>) {
    metrics::counter!("carrack_storage_operations_total", "op" => op, "outcome" => outcome(item)).increment(1);
}

#[async_trait]
impl ObjectStore for InstrumentedStore {
    async fn put_opts(&self, location: &Path, payload: PutPayload, opts: PutOptions) -> Result<PutResult> {
        observe("put", "storage.put", self.inner.put_opts(location, payload, opts)).await
    }

    async fn put_multipart_opts(&self, location: &Path, opts: PutMultipartOptions) -> Result<Box<dyn MultipartUpload>> {
        let upload =
            observe("multipart_start", "storage.multipart_start", self.inner.put_multipart_opts(location, opts));
        Ok(Box::new(InstrumentedUpload { inner: upload.await? }))
    }

    async fn get_opts(&self, location: &Path, options: GetOptions) -> Result<GetResult> {
        let (op, span) = if options.head { ("head", "storage.head") } else { ("get", "storage.get") };
        observe(op, span, self.inner.get_opts(location, options)).await
    }

    async fn get_ranges(&self, location: &Path, ranges: &[Range<u64>]) -> Result<Vec<Bytes>> {
        observe("get_ranges", "storage.get_ranges", self.inner.get_ranges(location, ranges)).await
    }

    fn delete_stream(&self, locations: BoxStream<'static, Result<Path>>) -> BoxStream<'static, Result<Path>> {
        self.inner.delete_stream(locations).inspect(|deleted| count("delete", deleted)).boxed()
    }

    fn list(&self, prefix: Option<&Path>) -> BoxStream<'static, Result<ObjectMeta>> {
        self.inner.list(prefix).inspect(|listed| count("list", listed)).boxed()
    }

    fn list_with_offset(&self, prefix: Option<&Path>, offset: &Path) -> BoxStream<'static, Result<ObjectMeta>> {
        self.inner.list_with_offset(prefix, offset).inspect(|listed| count("list", listed)).boxed()
    }

    async fn list_with_delimiter(&self, prefix: Option<&Path>) -> Result<ListResult> {
        observe("list_with_delimiter", "storage.list_with_delimiter", self.inner.list_with_delimiter(prefix)).await
    }

    async fn copy_opts(&self, from: &Path, to: &Path, options: CopyOptions) -> Result<()> {
        observe("copy", "storage.copy", self.inner.copy_opts(from, to, options)).await
    }

    async fn rename_opts(&self, from: &Path, to: &Path, options: RenameOptions) -> Result<()> {
        observe("rename", "storage.rename", self.inner.rename_opts(from, to, options)).await
    }
}

#[derive(Debug)]
struct InstrumentedUpload {
    inner: Box<dyn MultipartUpload>,
}

#[async_trait]
impl MultipartUpload for InstrumentedUpload {
    fn put_part(&mut self, data: PutPayload) -> UploadPart {
        observe("multipart_part", "storage.multipart_part", self.inner.put_part(data)).boxed()
    }

    async fn complete(&mut self) -> Result<PutResult> {
        observe("multipart_complete", "storage.multipart_complete", self.inner.complete()).await
    }

    async fn abort(&mut self) -> Result<()> {
        observe("multipart_abort", "storage.multipart_abort", self.inner.abort()).await
    }
}
