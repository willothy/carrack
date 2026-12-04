//! The metadata store: everything transactional that is not blob content.
//!
//! Each mutating method takes the audit record describing it and must commit
//! the change and the audit event atomically.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde_json::Value;

use crate::{
    Digest, Result,
    audit::{AuditEvent, AuditQuery, AuditRecord},
    auth::Token,
    model::{BlobLink, Org, Package, Publish, Published, Registry, Tag, Upload, Version},
};

#[async_trait]
pub trait MetaStore: Send + Sync + 'static {
    async fn create_org(&self, org: &Org, audit: &AuditRecord) -> Result<()>;
    async fn org_by_slug(&self, slug: &str) -> Result<Option<Org>>;
    async fn org_by_id(&self, id: &str) -> Result<Option<Org>>;
    async fn list_orgs(&self) -> Result<Vec<Org>>;

    async fn create_registry(&self, registry: &Registry, audit: &AuditRecord) -> Result<()>;
    async fn registry(&self, org_id: &str, slug: &str) -> Result<Option<Registry>>;
    async fn list_registries(&self, org_id: &str) -> Result<Vec<Registry>>;
    async fn delete_registry(&self, registry_id: &str, audit: &AuditRecord) -> Result<()>;

    async fn package(&self, registry_id: &str, name: &str) -> Result<Option<Package>>;
    /// Finds a package whose name matches ignoring ASCII case and treating `-`
    /// and `_` as the same character, the way crates.io matches crate names.
    async fn package_by_folded_name(&self, registry_id: &str, name: &str) -> Result<Option<Package>>;
    /// Packages ordered by name, starting after `after`.
    async fn list_packages(&self, registry_id: &str, after: Option<&str>, limit: usize) -> Result<Vec<Package>>;
    async fn delete_package(&self, package_id: &str, audit: &AuditRecord) -> Result<()>;

    /// Records that a package may serve a blob, creating the package if needed.
    async fn link_blob(&self, registry_id: &str, package_name: &str, blob: &BlobLink) -> Result<Package>;
    async fn package_blob(&self, package_id: &str, digest: &Digest) -> Result<Option<BlobLink>>;
    async fn unlink_blob(&self, package_id: &str, digest: &Digest, audit: &AuditRecord) -> Result<bool>;

    /// Records a version, its references, and its tags. Publishing a version
    /// that exists with the same digest only moves the tags; a different
    /// digest under the same version is a conflict.
    async fn publish(&self, publish: &Publish, audit: &AuditRecord) -> Result<Published>;
    async fn version(&self, package_id: &str, version: &str) -> Result<Option<Version>>;
    async fn list_versions(&self, package_id: &str) -> Result<Vec<Version>>;
    async fn delete_version(&self, version_id: &str, audit: &AuditRecord) -> Result<()>;
    async fn set_yanked(&self, version_id: &str, yanked: bool, audit: &AuditRecord) -> Result<()>;
    /// Replaces a version's format metadata, for changes a format allows after
    /// publishing such as an npm deprecation message. Content stays immutable.
    async fn set_version_metadata(&self, version_id: &str, metadata: &Value, audit: &AuditRecord) -> Result<()>;
    /// Versions in the package that declare `subject` as their subject.
    async fn referrers(&self, package_id: &str, subject: &Digest) -> Result<Vec<Version>>;

    async fn tag(&self, package_id: &str, name: &str) -> Result<Option<Tag>>;
    /// Tags ordered by name, starting after `after`.
    async fn list_tags(&self, package_id: &str, after: Option<&str>, limit: usize) -> Result<Vec<Tag>>;
    async fn delete_tag(&self, package_id: &str, name: &str, audit: &AuditRecord) -> Result<bool>;

    async fn create_upload(&self, upload: &Upload) -> Result<()>;
    async fn upload(&self, id: &str) -> Result<Option<Upload>>;
    async fn update_upload(&self, id: &str, size: i64, parts: i64) -> Result<()>;
    async fn delete_upload(&self, id: &str) -> Result<()>;

    async fn create_token(&self, token: &Token, secret_hash: &str, audit: &AuditRecord) -> Result<()>;
    /// The token and its stored secret hash.
    async fn token(&self, id: &str) -> Result<Option<(Token, String)>>;
    /// Tokens of one org, or instance tokens when `org_id` is `None`.
    async fn list_tokens(&self, org_id: Option<&str>) -> Result<Vec<Token>>;
    async fn revoke_token(&self, id: &str, audit: &AuditRecord) -> Result<bool>;
    async fn touch_token(&self, id: &str, at: DateTime<Utc>) -> Result<()>;

    async fn record_audit(&self, audit: &AuditRecord) -> Result<()>;
    async fn list_audit(&self, query: &AuditQuery) -> Result<Vec<AuditEvent>>;

    /// Returns the named secret, storing `init` first if it does not exist.
    async fn secret(&self, name: &str, init: Vec<u8>) -> Result<Vec<u8>>;
}
