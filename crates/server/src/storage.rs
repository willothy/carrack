use std::sync::Arc;

use anyhow::{Context, bail};
use gantry_core::blob::Bucket;
use object_store::{
    ObjectStore, aws::AmazonS3Builder, azure::MicrosoftAzureBuilder, gcp::GoogleCloudStorageBuilder,
    local::LocalFileSystem, memory::InMemory,
};
use url::Url;

/// Opens the bucket named by a storage URL. Returns it with the URL stripped
/// of any credentials, for logging.
pub fn open(url: &str) -> anyhow::Result<(Bucket, String)> {
    let mut parsed = Url::parse(url).with_context(|| format!("invalid storage URL {url:?}"))?;
    let prefix = parsed.path().trim_matches('/').to_owned();
    let bucket = match parsed.scheme() {
        "file" => {
            std::fs::create_dir_all(parsed.path()).with_context(|| format!("creating {}", parsed.path()))?;
            Bucket::new(Arc::new(LocalFileSystem::new_with_prefix(parsed.path())?), "")
        }
        scheme => {
            let store: Arc<dyn ObjectStore> = match scheme {
                "memory" => Arc::new(InMemory::new()),
                "s3" | "s3a" => Arc::new(AmazonS3Builder::from_env().with_url(url).build()?),
                "gs" => Arc::new(GoogleCloudStorageBuilder::from_env().with_url(url).build()?),
                "az" | "azure" | "abfs" | "abfss" => Arc::new(MicrosoftAzureBuilder::from_env().with_url(url).build()?),
                other => bail!("unsupported storage scheme {other:?}"),
            };
            Bucket::new(store, prefix)
        }
    };
    parsed.set_query(None);
    let _ = parsed.set_password(None);
    Ok((bucket, parsed.to_string()))
}
