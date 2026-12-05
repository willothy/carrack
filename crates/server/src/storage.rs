use std::sync::Arc;

use anyhow::{Context, bail};
use carrack_core::blob::Bucket;
use carrack_server::observability::InstrumentedStore;
use object_store::{
    ObjectStore, aws::AmazonS3Builder, azure::MicrosoftAzureBuilder, gcp::GoogleCloudStorageBuilder,
    local::LocalFileSystem, memory::InMemory, signer::Signer,
};
use url::Url;

/// An opened storage URL.
pub struct Storage {
    pub bucket: Bucket,
    /// The URL stripped of any credentials, for logging.
    pub location: String,
    /// Presigns URLs with the store's credentials: S3 (and S3-compatible
    /// stores), GCS, and Azure. Local disk and memory cannot.
    pub signer: Option<Arc<dyn Signer>>,
}

/// Opens the bucket named by a storage URL.
pub fn open(url: &str) -> anyhow::Result<Storage> {
    let mut parsed = Url::parse(url).with_context(|| format!("invalid storage URL {url:?}"))?;
    let prefix = parsed.path().trim_matches('/').to_owned();
    let (bucket, signer) = match parsed.scheme() {
        "file" => {
            std::fs::create_dir_all(parsed.path()).with_context(|| format!("creating {}", parsed.path()))?;
            (Bucket::new(Arc::new(LocalFileSystem::new_with_prefix(parsed.path())?), ""), None)
        }
        "memory" => (Bucket::new(Arc::new(InMemory::new()), prefix), None),
        scheme => {
            let (store, signer): (Arc<dyn ObjectStore>, Arc<dyn Signer>) = match scheme {
                "s3" | "s3a" => {
                    let store = Arc::new(AmazonS3Builder::from_env().with_url(url).build()?);
                    (store.clone(), store)
                }
                "gs" => {
                    let store = Arc::new(GoogleCloudStorageBuilder::from_env().with_url(url).build()?);
                    (store.clone(), store)
                }
                "az" | "azure" | "abfs" | "abfss" => {
                    let store = Arc::new(MicrosoftAzureBuilder::from_env().with_url(url).build()?);
                    (store.clone(), store)
                }
                other => bail!("unsupported storage scheme {other:?}"),
            };
            (Bucket::new(store, prefix), Some(signer))
        }
    };
    let bucket = Bucket::new(Arc::new(InstrumentedStore::new(bucket.store)), bucket.prefix);
    parsed.set_query(None);
    let _ = parsed.set_password(None);
    Ok(Storage { bucket, location: parsed.to_string(), signer })
}
