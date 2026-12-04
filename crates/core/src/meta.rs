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
    identity::{
        Membership, Role, SsoCode, SsoConnection, SsoState, Team, TeamMember, TeamSource, TrustPolicy, User,
        UserIdentity,
    },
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

    async fn user(&self, id: &str) -> Result<Option<User>>;
    async fn user_by_identity(&self, issuer: &str, subject: &str) -> Result<Option<User>>;
    /// Creates a user with their first identity.
    async fn create_user(&self, user: &User, identity: &UserIdentity, audit: &AuditRecord) -> Result<()>;
    /// Refreshes a user's email and name from their IdP; audited only when
    /// `audit` is given (the profile changed).
    async fn update_user(&self, user: &User, audit: Option<&AuditRecord>) -> Result<()>;

    async fn membership(&self, org_id: &str, user_id: &str) -> Result<Option<Membership>>;
    async fn user_memberships(&self, user_id: &str) -> Result<Vec<Membership>>;
    async fn list_members(&self, org_id: &str) -> Result<Vec<(Membership, User)>>;
    /// Adds a member or changes their role.
    async fn set_membership(&self, org_id: &str, user_id: &str, role: Role, audit: &AuditRecord) -> Result<()>;
    /// Removes a member and their team memberships in the org.
    async fn remove_membership(&self, org_id: &str, user_id: &str, audit: &AuditRecord) -> Result<bool>;

    async fn create_team(&self, team: &Team, audit: &AuditRecord) -> Result<()>;
    async fn team(&self, org_id: &str, slug: &str) -> Result<Option<Team>>;
    async fn list_teams(&self, org_id: &str) -> Result<Vec<Team>>;
    /// Replaces a team's name, IdP group, and grants.
    async fn update_team(&self, team: &Team, audit: &AuditRecord) -> Result<()>;
    async fn delete_team(&self, team_id: &str, audit: &AuditRecord) -> Result<()>;
    async fn team_members(&self, team_id: &str) -> Result<Vec<TeamMember>>;
    /// The user's teams in an org, with how they joined each.
    async fn user_teams(&self, org_id: &str, user_id: &str) -> Result<Vec<(Team, TeamSource)>>;
    /// Adds a team member or changes how they joined.
    async fn add_team_member(
        &self,
        team_id: &str,
        user_id: &str,
        source: TeamSource,
        audit: &AuditRecord,
    ) -> Result<()>;
    async fn remove_team_member(&self, team_id: &str, user_id: &str, audit: &AuditRecord) -> Result<bool>;

    async fn sso_connection(&self, org_id: &str) -> Result<Option<SsoConnection>>;
    /// Creates or replaces the org's SSO connection.
    async fn put_sso_connection(&self, connection: &SsoConnection, audit: &AuditRecord) -> Result<()>;
    async fn delete_sso_connection(&self, org_id: &str, audit: &AuditRecord) -> Result<bool>;

    /// Records a sign-in waiting for its IdP callback, dropping expired ones.
    async fn create_sso_state(&self, state: &SsoState) -> Result<()>;
    /// Removes and returns a pending sign-in, so it can be used once.
    async fn take_sso_state(&self, id: &str) -> Result<Option<SsoState>>;
    /// Records a one-time code, dropping expired ones.
    async fn create_sso_code(&self, code: &SsoCode) -> Result<()>;
    /// Removes and returns a one-time code, so it can be redeemed once.
    async fn take_sso_code(&self, id: &str) -> Result<Option<SsoCode>>;

    async fn create_trust_policy(&self, policy: &TrustPolicy, audit: &AuditRecord) -> Result<()>;
    async fn trust_policy(&self, org_id: &str, id: &str) -> Result<Option<TrustPolicy>>;
    async fn list_trust_policies(&self, org_id: &str) -> Result<Vec<TrustPolicy>>;
    async fn delete_trust_policy(&self, id: &str, audit: &AuditRecord) -> Result<()>;
}
