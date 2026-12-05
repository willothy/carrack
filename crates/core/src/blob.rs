//! Content-addressed blob storage on any object store.
//!
//! Blobs live at `blobs/<algorithm>/<first two hex>/<hex>` and are shared by
//! every registry, so identical layers or tarballs are stored once. Uploads are
//! written as numbered parts under `uploads/<id>/` and only become blobs once
//! their digest is verified.
//!
//! With a [`Presigner`], downloads can be redirected to short-lived presigned
//! URLs so clients fetch blob content from the bucket instead of through Carrack.

use std::{collections::HashMap, fmt::Display, ops::Range, sync::Arc, sync::Mutex, time::Duration};

use bytes::{Bytes, BytesMut};
use futures::{Stream, StreamExt, TryStreamExt, stream::BoxStream};
use object_store::{
    GetOptions, GetRange, ObjectMeta, ObjectStore, ObjectStoreExt, PutMode, PutOptions, PutPayload, WriteMultipart,
    path::Path, signer::Signer,
};
use reqwest::Method;
use url::Url;

use crate::{
    Digest, Error, Result,
    digest::{Algorithm, Hasher},
};

const PART_SIZE: usize = 8 * 1024 * 1024;
const MAX_SERVER_SIDE_COPY: u64 = 5 * 1024 * 1024 * 1024;

/// An object store and the key prefix Carrack owns inside it.
#[derive(Clone, Debug)]
pub struct Bucket {
    pub store: Arc<dyn ObjectStore>,
    pub prefix: String,
}

impl Bucket {
    pub fn new(store: Arc<dyn ObjectStore>, prefix: impl Into<String>) -> Self {
        Self { store, prefix: prefix.into().trim_matches('/').to_owned() }
    }

    pub fn path(&self, relative: &str) -> Path {
        if self.prefix.is_empty() { Path::from(relative) } else { Path::from(format!("{}/{relative}", self.prefix)) }
    }

    pub async fn size(&self, path: &Path) -> Result<Option<u64>> {
        match self.store.head(path).await {
            Ok(meta) => Ok(Some(meta.size)),
            Err(object_store::Error::NotFound { .. }) => Ok(None),
            Err(err) => Err(err.into()),
        }
    }

    pub async fn delete_if_exists(&self, path: &Path) -> Result<()> {
        match self.store.delete(path).await {
            Ok(()) | Err(object_store::Error::NotFound { .. }) => Ok(()),
            Err(err) => Err(err.into()),
        }
    }

    /// Lists the objects under `relative`, yielding each one's key relative to
    /// the prefix along with its metadata.
    pub fn list(&self, relative: &str) -> BoxStream<'static, Result<(String, ObjectMeta)>> {
        let strip = if self.prefix.is_empty() { String::new() } else { format!("{}/", self.prefix) };
        self.store
            .list(Some(&self.path(relative)))
            .map(move |meta| {
                let meta = meta?;
                let key = meta.location.as_ref().strip_prefix(strip.as_str()).unwrap_or(meta.location.as_ref());
                Ok((key.to_owned(), meta))
            })
            .boxed()
    }
}

pub struct BlobRead {
    /// Size of the whole blob.
    pub size: u64,
    /// The byte range `stream` yields.
    pub range: Range<u64>,
    pub stream: BoxStream<'static, Result<Bytes>>,
}

/// Signs blob downloads for the bucket's own credentials, so a client can
/// fetch one object for a short time without holding any.
#[derive(Clone, Debug)]
pub struct Presigner {
    pub signer: Arc<dyn Signer>,
    /// How long a presigned URL stays valid.
    pub ttl: Duration,
    /// A CDN in front of the bucket: presigned URLs get its scheme, host, and
    /// port, and its path before theirs. The query, which carries the
    /// signature, is kept.
    pub public_base_url: Option<Url>,
}

pub struct BlobStore {
    bucket: Bucket,
    /// Running SHA-256 state of in-progress uploads, keyed by upload id, so
    /// finalizing does not re-read the parts. Lost on restart, in which case
    /// finalize hashes the parts from storage instead.
    hashes: Mutex<HashMap<String, (Hasher, u64)>>,
    presigner: Option<Presigner>,
}

impl BlobStore {
    pub fn new(bucket: Bucket) -> Self {
        Self { bucket, hashes: Mutex::default(), presigner: None }
    }

    /// Redirects downloads to presigned URLs (see [`BlobStore::download_url`]).
    pub fn with_presigner(mut self, presigner: Presigner) -> Self {
        self.presigner = Some(presigner);
        self
    }

    pub fn bucket(&self) -> &Bucket {
        &self.bucket
    }

    fn blob_path(&self, digest: &Digest) -> Path {
        let hex = digest.hex();
        self.bucket.path(&format!("blobs/{}/{}/{hex}", digest.algorithm().name(), &hex[..2]))
    }

    fn part_path(&self, upload_id: &str, part: i64) -> Path {
        self.bucket.path(&format!("uploads/{upload_id}/{part:010}"))
    }

    pub async fn size(&self, digest: &Digest) -> Result<Option<u64>> {
        self.bucket.size(&self.blob_path(digest)).await
    }

    pub async fn get(&self, digest: &Digest, range: Option<Range<u64>>) -> Result<BlobRead> {
        let options = GetOptions { range: range.map(GetRange::Bounded), ..Default::default() };
        let result = match self.bucket.store.get_opts(&self.blob_path(digest), options).await {
            Err(object_store::Error::NotFound { .. }) => return Err(Error::not_found(format!("blob {digest}"))),
            other => other?,
        };
        Ok(BlobRead {
            size: result.meta.size,
            range: result.range.clone(),
            stream: result.into_stream().map_err(Error::from).boxed(),
        })
    }

    /// A presigned URL that downloads the whole blob from the bucket, when
    /// downloads are redirected. Callers authorize the request first: the URL
    /// grants a GET of this one object, to anyone holding it, until the TTL
    /// runs out. `None` means serve the blob directly, including when signing
    /// fails (such as a credential refresh error), which is logged.
    pub async fn download_url(&self, digest: &Digest) -> Option<Url> {
        let presigner = self.presigner.as_ref()?;
        let url = match presigner.signer.signed_url(Method::GET, &self.blob_path(digest), presigner.ttl).await {
            Ok(url) => url,
            Err(err) => {
                tracing::warn!(%digest, error = %err, "presigning a blob download failed; serving it directly");
                return None;
            }
        };
        let Some(base) = &presigner.public_base_url else { return Some(url) };
        let mut public = base.clone();
        public.set_path(&format!("{}{}", base.path().trim_end_matches('/'), url.path()));
        public.set_query(url.query());
        Some(public)
    }

    pub async fn read(&self, digest: &Digest) -> Result<Bytes> {
        match self.bucket.store.get(&self.blob_path(digest)).await {
            Ok(result) => Ok(result.bytes().await?),
            Err(object_store::Error::NotFound { .. }) => Err(Error::not_found(format!("blob {digest}"))),
            Err(err) => Err(err.into()),
        }
    }

    /// Stores a small in-memory blob such as a manifest and returns its digest.
    pub async fn put_bytes(&self, data: Bytes, algorithm: Algorithm) -> Result<Digest> {
        let mut hasher = Hasher::new(algorithm);
        hasher.update(&data);
        let digest = hasher.finish();
        let path = self.blob_path(&digest);
        if self.bucket.size(&path).await?.is_none() {
            let options = PutOptions { mode: PutMode::Create, ..Default::default() };
            match self.bucket.store.put_opts(&path, PutPayload::from(data), options).await {
                Ok(_) | Err(object_store::Error::AlreadyExists { .. }) => {}
                Err(err) => return Err(err.into()),
            }
        }
        Ok(digest)
    }

    /// Writes one chunk of an upload as part number `part`, which starts at
    /// byte `offset` of the blob. Returns the number of bytes written.
    pub async fn write_part<S, E>(&self, upload_id: &str, part: i64, offset: u64, mut body: S) -> Result<u64>
    where
        S: Stream<Item = std::result::Result<Bytes, E>> + Unpin + Send,
        E: Display,
    {
        let mut hasher = {
            let mut hashes = self.hashes.lock().expect("hash map poisoned");
            match hashes.remove(upload_id) {
                Some((hasher, size)) if size == offset => Some(hasher),
                _ if offset == 0 => Some(Hasher::new(Algorithm::Sha256)),
                _ => None,
            }
        };
        let path = self.part_path(upload_id, part);
        let mut buffer = BytesMut::new();
        let mut writer: Option<WriteMultipart> = None;
        let mut written = 0u64;
        let result: Result<()> = async {
            while let Some(chunk) = body.next().await {
                let chunk = chunk.map_err(|err| Error::invalid(format!("reading request body: {err}")))?;
                if let Some(hasher) = hasher.as_mut() {
                    hasher.update(&chunk);
                }
                written += chunk.len() as u64;
                match writer.as_mut() {
                    Some(writer) => {
                        writer.wait_for_capacity(4).await?;
                        writer.write(&chunk);
                    }
                    None => {
                        buffer.extend_from_slice(&chunk);
                        if buffer.len() >= PART_SIZE {
                            let upload = self.bucket.store.put_multipart(&path).await?;
                            let mut started = WriteMultipart::new_with_chunk_size(upload, PART_SIZE);
                            started.write(&buffer);
                            buffer.clear();
                            writer = Some(started);
                        }
                    }
                }
            }
            Ok(())
        }
        .await;
        match (result, writer) {
            (Err(err), Some(writer)) => {
                let _ = writer.abort().await;
                Err(err)
            }
            (Err(err), None) => Err(err),
            (Ok(()), Some(writer)) => {
                writer.finish().await?;
                self.store_hash(upload_id, hasher, offset + written);
                Ok(written)
            }
            (Ok(()), None) => {
                if !buffer.is_empty() {
                    self.bucket.store.put(&path, PutPayload::from(buffer.freeze())).await?;
                }
                self.store_hash(upload_id, hasher, offset + written);
                Ok(written)
            }
        }
    }

    fn store_hash(&self, upload_id: &str, hasher: Option<Hasher>, size: u64) {
        if let Some(hasher) = hasher {
            self.hashes.lock().expect("hash map poisoned").insert(upload_id.to_owned(), (hasher, size));
        }
    }

    /// Verifies an upload against `expected` and moves it into place as a blob.
    /// `parts` counts the non-empty parts written; `size` is the total length.
    pub async fn finalize(&self, upload_id: &str, parts: i64, size: u64, expected: &Digest) -> Result<()> {
        let cached = self.hashes.lock().expect("hash map poisoned").remove(upload_id);
        let actual = match cached {
            Some((hasher, hashed)) if hashed == size && hasher.algorithm() == expected.algorithm() => hasher.finish(),
            _ => {
                let mut hasher = Hasher::new(expected.algorithm());
                for part in 0..parts {
                    let mut stream = self.bucket.store.get(&self.part_path(upload_id, part)).await?.into_stream();
                    while let Some(chunk) = stream.next().await {
                        hasher.update(&chunk?);
                    }
                }
                hasher.finish()
            }
        };
        if &actual != expected {
            return Err(Error::DigestMismatch { expected: expected.to_string(), actual: actual.to_string() });
        }
        let target = self.blob_path(expected);
        if self.bucket.size(&target).await?.is_none() {
            match parts {
                0 => {
                    self.bucket.store.put(&target, PutPayload::default()).await?;
                }
                1 if size <= MAX_SERVER_SIDE_COPY => {
                    self.bucket.store.copy(&self.part_path(upload_id, 0), &target).await?;
                }
                _ => {
                    let upload = self.bucket.store.put_multipart(&target).await?;
                    let mut writer = WriteMultipart::new_with_chunk_size(upload, PART_SIZE);
                    let copied: Result<()> = async {
                        for part in 0..parts {
                            let mut stream =
                                self.bucket.store.get(&self.part_path(upload_id, part)).await?.into_stream();
                            while let Some(chunk) = stream.next().await {
                                writer.wait_for_capacity(4).await?;
                                writer.write(&chunk?);
                            }
                        }
                        Ok(())
                    }
                    .await;
                    match copied {
                        Ok(()) => {
                            writer.finish().await?;
                        }
                        Err(err) => {
                            let _ = writer.abort().await;
                            return Err(err);
                        }
                    }
                }
            }
        }
        self.discard_upload(upload_id, parts).await
    }

    /// Streams content of unknown digest into a blob, hashing it with
    /// `algorithm` as it is written. `check` sees the digest and size before
    /// the blob is moved into place; when it fails, nothing becomes visible
    /// and the written parts are deleted. Returns the digest and size.
    pub async fn write_checked<S, E>(
        &self,
        algorithm: Algorithm,
        body: S,
        check: impl FnOnce(&Digest, u64) -> Result<()>,
    ) -> Result<(Digest, u64)>
    where
        S: Stream<Item = std::result::Result<Bytes, E>> + Unpin + Send,
        E: Display,
    {
        let upload_id = format!("fetch-{}", crate::model::new_id());
        self.hashes.lock().expect("hash map poisoned").insert(upload_id.clone(), (Hasher::new(algorithm), 0));
        let result = async {
            let size = self.write_part(&upload_id, 0, 0, body).await?;
            let hasher =
                self.hashes.lock().expect("hash map poisoned").get(&upload_id).map(|(hasher, _)| hasher.clone());
            let digest = hasher.ok_or_else(|| Error::internal("the fetch's hash state was lost"))?.finish();
            check(&digest, size)?;
            self.finalize(&upload_id, i64::from(size > 0), size, &digest).await?;
            Ok((digest, size))
        }
        .await;
        if result.is_err() {
            self.purge_upload(&upload_id).await?;
        }
        result
    }

    /// Deletes a blob's object, if it exists.
    pub async fn delete(&self, digest: &Digest) -> Result<()> {
        self.bucket.delete_if_exists(&self.blob_path(digest)).await
    }

    /// Every object under `blobs/` whose key names a digest, with its metadata.
    /// Other objects, such as a store's temporary files, are skipped.
    pub fn list_blobs(&self) -> BoxStream<'static, Result<(Digest, ObjectMeta)>> {
        self.bucket
            .list("blobs")
            .filter_map(|item| async move {
                match item {
                    Err(err) => Some(Err(err)),
                    Ok((key, meta)) => match key.split('/').collect::<Vec<_>>()[..] {
                        ["blobs", algorithm, fanout, hex] if hex.starts_with(fanout) && fanout.len() == 2 => {
                            format!("{algorithm}:{hex}").parse::<Digest>().ok().map(|digest| Ok((digest, meta)))
                        }
                        _ => None,
                    },
                }
            })
            .boxed()
    }

    /// Every part under `uploads/`, with the id of the upload it belongs to.
    pub fn list_upload_parts(&self) -> BoxStream<'static, Result<(String, ObjectMeta)>> {
        self.bucket
            .list("uploads")
            .filter_map(|item| async move {
                match item {
                    Err(err) => Some(Err(err)),
                    Ok((key, meta)) => match key.split('/').collect::<Vec<_>>()[..] {
                        ["uploads", id, _] => Some(Ok((id.to_owned(), meta))),
                        _ => None,
                    },
                }
            })
            .boxed()
    }

    /// Deletes every part stored for an upload, however many were written,
    /// and returns the bytes freed.
    pub async fn purge_upload(&self, upload_id: &str) -> Result<u64> {
        self.hashes.lock().expect("hash map poisoned").remove(upload_id);
        let parts: Vec<_> = self.bucket.list(&format!("uploads/{upload_id}")).try_collect().await?;
        let mut freed = 0;
        for (_, meta) in parts {
            self.bucket.delete_if_exists(&meta.location).await?;
            freed += meta.size;
        }
        Ok(freed)
    }

    pub async fn discard_upload(&self, upload_id: &str, parts: i64) -> Result<()> {
        self.hashes.lock().expect("hash map poisoned").remove(upload_id);
        for part in 0..parts {
            self.bucket.delete_if_exists(&self.part_path(upload_id, part)).await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use object_store::memory::InMemory;

    use super::*;

    fn store() -> BlobStore {
        BlobStore::new(Bucket::new(Arc::new(InMemory::new()), "test"))
    }

    fn body(chunks: &[&'static [u8]]) -> impl Stream<Item = std::result::Result<Bytes, std::io::Error>> + Unpin + Send {
        futures::stream::iter(chunks.iter().map(|c| Ok(Bytes::from_static(c))).collect::<Vec<_>>())
    }

    #[tokio::test]
    async fn chunked_upload_round_trips() {
        let blobs = store();
        let n0 = blobs.write_part("u1", 0, 0, body(&[b"hello ", b"wor"])).await.unwrap();
        let n1 = blobs.write_part("u1", 1, n0, body(&[b"ld"])).await.unwrap();
        let digest = Digest::sha256(b"hello world");
        blobs.finalize("u1", 2, n0 + n1, &digest).await.unwrap();
        assert_eq!(blobs.read(&digest).await.unwrap(), Bytes::from_static(b"hello world"));
        let read = blobs.get(&digest, Some(6..11)).await.unwrap();
        let bytes: Vec<Bytes> = read.stream.try_collect().await.unwrap();
        assert_eq!(bytes.concat(), b"world");
        assert_eq!(read.size, 11);
    }

    #[tokio::test]
    async fn verifies_from_storage_after_restart() {
        let blobs = store();
        blobs.write_part("u2", 0, 0, body(&[b"abc"])).await.unwrap();
        blobs.hashes.lock().unwrap().clear();
        let wrong = Digest::sha256(b"abd");
        assert!(matches!(blobs.finalize("u2", 1, 3, &wrong).await, Err(Error::DigestMismatch { .. })));
        blobs.finalize("u2", 1, 3, &Digest::sha256(b"abc")).await.unwrap();
        assert_eq!(blobs.size(&Digest::sha256(b"abc")).await.unwrap(), Some(3));
    }

    #[derive(Debug)]
    struct FakeSigner {
        fail: bool,
    }

    #[async_trait::async_trait]
    impl Signer for FakeSigner {
        async fn signed_url(&self, method: Method, path: &Path, expires_in: Duration) -> object_store::Result<Url> {
            if self.fail {
                return Err(object_store::Error::Generic { store: "fake", source: "no credentials".into() });
            }
            Ok(format!("https://bucket.example/{path}?method={method}&expires={}", expires_in.as_secs())
                .parse()
                .unwrap())
        }
    }

    #[tokio::test]
    async fn download_urls() {
        let digest = Digest::sha256(b"x");
        let hex = digest.hex();
        let key = format!("test/blobs/sha256/{}/{hex}", &hex[..2]);
        assert_eq!(store().download_url(&digest).await, None);

        let presigner = Presigner {
            signer: Arc::new(FakeSigner { fail: false }),
            ttl: Duration::from_secs(300),
            public_base_url: None,
        };
        let blobs = store().with_presigner(presigner.clone());
        let url = blobs.download_url(&digest).await.unwrap();
        assert_eq!(url.as_str(), format!("https://bucket.example/{key}?method=GET&expires=300"));

        for base in ["http://cdn.example:8080/mirror/", "http://cdn.example:8080/mirror"] {
            let cdn = Presigner { public_base_url: Some(base.parse().unwrap()), ..presigner.clone() };
            let url = store().with_presigner(cdn).download_url(&digest).await.unwrap();
            assert_eq!(url.as_str(), format!("http://cdn.example:8080/mirror/{key}?method=GET&expires=300"));
        }

        let failing = Presigner { signer: Arc::new(FakeSigner { fail: true }), ..presigner };
        assert_eq!(store().with_presigner(failing).download_url(&digest).await, None);
    }

    #[tokio::test]
    async fn empty_blob() {
        let blobs = store();
        let digest = Digest::sha256(b"");
        blobs.finalize("u3", 0, 0, &digest).await.unwrap();
        assert_eq!(blobs.size(&digest).await.unwrap(), Some(0));
    }
}
