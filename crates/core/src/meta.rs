//! The metadata store: everything transactional that is not blob content.
//!
//! Each mutating method takes the audit record describing it and must commit
//! the change and the audit event atomically.

use async_trait::async_trait;
use chrono::{DateTime, TimeDelta, Utc};
use serde_json::Value;

use crate::{
    Digest, Result,
    audit::{AuditEvent, AuditExportCursor, AuditQuery, AuditRecord},
    auth::{SessionKey, Token},
    encryption::SealedSecret,
    gc::{BlobCandidate, GcRun, RetentionPolicy, RetentionVersion},
    identity::{
        AutoJoinDomain, CloudLink, Invitation, Membership, Role, SamlConnection, SignIn, SsoCode, SsoConnection,
        SsoPolicy, SsoState, Team, TeamMember, TeamSource, TrustPolicy, User, UserIdentity, VerifiedDomain,
    },
    model::{
        BlobLink, Org, Package, Publish, Published, Registry, Tag, Upload, Version, VersionBlob, VersionTombstone,
        VersionUpdate,
    },
    scim::{NewScimMember, ScimGroup, ScimMember, ScimMemberFilter, ScimUser},
    search::PackageCursor,
    security::{AdminRevoke, InstanceAdmin, OrgSecurity},
    signing::{SignaturePolicy, SignatureVerdict},
    upstream::UpstreamEntry,
    webhook::{AttemptOutcome, AttemptRecorded, Webhook, WebhookAttempt, WebhookDelivery},
};

#[async_trait]
pub trait MetaStore: Send + Sync + 'static {
    async fn create_org(&self, org: &Org, audit: &AuditRecord) -> Result<()>;
    /// Creates an org and makes `user_id` its administrator in one
    /// transaction, so the org never exists without them. `org_audit` goes to
    /// the instance chain, `member_audit` to the new org's. Fails with
    /// `Error::Conflict`, changing nothing, when the slug is taken.
    async fn create_org_with_admin(
        &self,
        org: &Org,
        user_id: &str,
        org_audit: &AuditRecord,
        member_audit: &AuditRecord,
    ) -> Result<()>;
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
    /// Packages in any of `registry_ids` whose folded name (see
    /// [`crate::search`]) contains the folded `query`, ordered by name then id
    /// and starting after `after`. Answered from the name grams, so the cost
    /// follows the packages that share a gram with the query rather than the
    /// size of the registries. An empty query matches nothing.
    async fn search_packages(
        &self,
        registry_ids: &[String],
        query: &str,
        after: Option<&PackageCursor>,
        limit: usize,
    ) -> Result<Vec<Package>>;
    /// The most recently published version of each of `package_ids` that has
    /// one (newest `created_at`, then highest id), in any order.
    async fn latest_versions(&self, package_ids: &[String]) -> Result<Vec<Version>>;
    /// Every reference of every version of a package, with the referenced
    /// blob's size (`None` without a blob row) and the media type the package
    /// linked it with, in any order.
    async fn version_blobs(&self, package_id: &str) -> Result<Vec<VersionBlob>>;
    async fn delete_package(&self, package_id: &str, audit: &AuditRecord) -> Result<()>;

    /// Records that a package may serve a blob, creating the package if needed.
    /// Fails with `Error::Conflict` while garbage collection has claimed the
    /// blob (see below); callers write the object before linking it.
    async fn link_blob(&self, registry_id: &str, package_name: &str, blob: &BlobLink) -> Result<Package>;
    async fn package_blob(&self, package_id: &str, digest: &Digest) -> Result<Option<BlobLink>>;
    async fn unlink_blob(&self, package_id: &str, digest: &Digest, audit: &AuditRecord) -> Result<bool>;

    /// Records a version, its references, and its tags. Publishing a version
    /// that exists with the same digest only moves the tags; a different
    /// digest under the same version is a conflict. Creating a version also
    /// fails with `Error::Conflict` when its digest or a ref names a blob that
    /// garbage collection has claimed, or a `manifest` ref names no version of
    /// the package, or its version number has a tombstone.
    async fn publish(&self, publish: &Publish, audit: &AuditRecord) -> Result<Published>;
    async fn version(&self, package_id: &str, version: &str) -> Result<Option<Version>>;
    async fn list_versions(&self, package_id: &str) -> Result<Vec<Version>>;
    /// Deletes a version. In a hosted npm, cargo, PyPI, or Go registry, whose version
    /// numbers may never be reused (and for Maven releases; see
    /// `RegistryFormat::tombstones`), it also records a tombstone for the number
    /// in the same transaction, as `delete_package` does for each of its
    /// versions and `delete_version_if_unreferenced` for the version it
    /// deletes; `publish` then refuses the number. OCI registries (versions
    /// are digests) and pull-through caches keep none.
    async fn delete_version(&self, version_id: &str, audit: &AuditRecord) -> Result<()>;
    async fn set_yanked(&self, version_id: &str, yanked: bool, audit: &AuditRecord) -> Result<()>;
    /// The tombstones of a package name in a registry, ordered by version: the
    /// numbers of its deleted versions, for hosted npm, cargo, PyPI, and Go registries
    /// (see `delete_version`). They outlive the package; deleting the registry
    /// deletes them.
    async fn version_tombstones(&self, registry_id: &str, package_name: &str) -> Result<Vec<VersionTombstone>>;
    /// Replaces a version's format metadata, for changes a format allows after
    /// publishing such as an npm deprecation message. Content stays immutable.
    async fn set_version_metadata(&self, version_id: &str, metadata: &Value, audit: &AuditRecord) -> Result<()>;
    /// Changes the files of a version whose format publishes them one at a
    /// time (Maven): replaces its metadata and size, adds `update.add` to its
    /// references and removes `update.remove`, in one transaction with the
    /// audit event. It is a compare-and-swap: when the version's metadata is no
    /// longer `update.expected` it changes nothing and returns false, so a
    /// writer whose lease lapsed cannot overwrite another's change. New
    /// references are recorded as `publish` records them: their blobs and
    /// links are marked referenced, and a reference to a blob garbage
    /// collection has claimed fails with `Error::Conflict`, changing nothing.
    /// Fails with `Error::NotFound` when the version does not exist.
    async fn update_version(&self, version_id: &str, update: &VersionUpdate, audit: &AuditRecord) -> Result<bool>;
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
    /// The subject at `issuer` of each of `user_ids` that has an identity
    /// there, as `(user id, subject)`.
    async fn identity_subjects(&self, issuer: &str, user_ids: &[String]) -> Result<Vec<(String, String)>>;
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
    /// Removes a member, their team memberships and SCIM record in the org,
    /// and revokes their tokens and sessions there (see "User lifecycle").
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
    /// Creates or replaces the org's OIDC connection, deleting its SAML
    /// connection in the same transaction (an org has one SSO connection).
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

    // SAML connections, verified domains, and SSO enforcement.

    async fn saml_connection(&self, org_id: &str) -> Result<Option<SamlConnection>>;
    /// Creates or replaces the org's SAML connection, deleting its OIDC
    /// connection in the same transaction.
    async fn put_saml_connection(&self, connection: &SamlConnection, audit: &AuditRecord) -> Result<()>;
    async fn delete_saml_connection(&self, org_id: &str, audit: &AuditRecord) -> Result<bool>;
    /// Records that an assertion `id` from `issuer` was consumed, keeping
    /// the record until `expires_at` and dropping expired ones. Returns
    /// false, changing nothing, when it is already recorded: a replay. The
    /// check and the insert are one atomic step, so replicas sharing the
    /// store accept an assertion once between them. Not audited.
    async fn record_saml_assertion(&self, issuer: &str, id: &str, expires_at: DateTime<Utc>) -> Result<bool>;
    /// The org's domains, verified or not, by domain.
    async fn verified_domains(&self, org_id: &str) -> Result<Vec<VerifiedDomain>>;
    /// Creates or replaces the org's record for `domain.domain`.
    async fn put_verified_domain(&self, domain: &VerifiedDomain, audit: &AuditRecord) -> Result<()>;
    async fn delete_verified_domain(&self, org_id: &str, domain: &str, audit: &AuditRecord) -> Result<bool>;
    async fn sso_policy(&self, org_id: &str) -> Result<Option<SsoPolicy>>;
    /// Creates or replaces the org's SSO policy.
    async fn put_sso_policy(&self, policy: &SsoPolicy, audit: &AuditRecord) -> Result<()>;
    /// Records how the session `token_id` was signed in, or for a
    /// user-bound token, how the session that created or authorized it was,
    /// and drops the records of credentials that have expired. Not audited
    /// here: the credential's creation or authorization is.
    async fn put_session_sign_in(&self, token_id: &str, sign_in: &SignIn) -> Result<()>;
    /// How the session (or the session behind a user-bound token) was signed
    /// in; `None` for credentials without a record.
    async fn session_sign_in(&self, token_id: &str) -> Result<Option<SignIn>>;

    async fn create_trust_policy(&self, policy: &TrustPolicy, audit: &AuditRecord) -> Result<()>;
    async fn trust_policy(&self, org_id: &str, id: &str) -> Result<Option<TrustPolicy>>;
    async fn list_trust_policies(&self, org_id: &str) -> Result<Vec<TrustPolicy>>;
    async fn delete_trust_policy(&self, id: &str, audit: &AuditRecord) -> Result<()>;

    // Retention and garbage collection. docs/architecture.md ("Garbage
    // collection") explains how these methods make the sweep safe against
    // concurrent uploads, mounts, and publishes.
    //
    // Every blob row and every package link carries a `referenced_at` time.
    // `link_blob` sets both to now (inserting or not), `publish` sets both for
    // the version's digest and refs, and `touch_blob_links` sets them for the
    // links it finds. Rows created before these columns existed take their
    // `created_at`. A blob row may be *claimed* by garbage collection; while
    // it is claimed, `link_blob` and a `publish` whose digest or refs name it
    // fail with `Error::Conflict` and change nothing. A claim is never undone:
    // the claimed blob's object is deleted, then its row.
    //
    // A blob is *referenced* when a package links it with `referenced_at` at or
    // after the cutoff, or any version (in any registry) has it as its digest
    // or in its refs. Links older than the cutoff whose blob no version
    // references are stale: no version of their package uses them.

    /// Marks the package's links to `digests` as referenced now (and their blob
    /// rows) and returns the digests the package links, in any order. Formats
    /// call it to check that a version's content is linked right before
    /// publishing the version: a link returned here cannot become stale, and so
    /// cannot be collected, until the grace period passes.
    async fn touch_blob_links(&self, package_id: &str, digests: &[Digest]) -> Result<Vec<Digest>>;
    /// Blobs that garbage collection may delete, ordered by digest and starting
    /// after `after`: claimed blobs, and unclaimed blobs that are not
    /// referenced and whose own `referenced_at` is before `cutoff`. A read;
    /// the decision is made again by `claim_blob`.
    async fn unreferenced_blobs(
        &self,
        cutoff: DateTime<Utc>,
        after: Option<&Digest>,
        limit: usize,
    ) -> Result<Vec<BlobCandidate>>;
    /// The subset of `digests` that have no blob row, in any order.
    async fn missing_blobs(&self, digests: &[Digest]) -> Result<Vec<Digest>>;
    /// Decides, in one transaction, whether garbage collection may delete a
    /// blob, and claims it if so. Returns true when the blob is now claimed:
    /// - it was already claimed (an interrupted run; only the lease holder
    ///   collects, so a claimed blob is never in use by another run's caller);
    /// - it has a row that is not referenced and whose `referenced_at` is
    ///   before `cutoff`: its stale links are deleted and the row claimed;
    /// - it has no row and no version references it: a row of `size` is
    ///   inserted, already claimed. Callers pass only objects whose last
    ///   modification is before `cutoff`.
    ///
    /// Otherwise it changes nothing and returns false.
    async fn claim_blob(&self, digest: &Digest, size: i64, cutoff: DateTime<Utc>) -> Result<bool>;
    /// Deletes a claimed blob's row once its object is gone. Does nothing for
    /// an unclaimed or missing row.
    async fn delete_claimed_blob(&self, digest: &Digest) -> Result<()>;
    /// Upload sessions whose last chunk (or creation, if none) is before
    /// `before`, ordered by id and starting after the id `after`.
    async fn stale_uploads(&self, before: DateTime<Utc>, after: Option<&str>, limit: usize) -> Result<Vec<Upload>>;
    /// Every version of a package, oldest first, with its tags and refs.
    async fn retention_versions(&self, package_id: &str) -> Result<Vec<RetentionVersion>>;
    /// Deletes a version, recording `audit`, unless (checked in the same
    /// transaction) a tag points at it or another version of the package has
    /// its digest among its refs (an index containing it, or a referrer of it).
    /// Returns whether it was deleted; a missing version is not.
    async fn delete_version_if_unreferenced(&self, version_id: &str, audit: &AuditRecord) -> Result<bool>;
    async fn retention_policy(&self, registry_id: &str) -> Result<Option<RetentionPolicy>>;
    /// Creates or replaces a registry's retention policy. Deleting the
    /// registry deletes its policy.
    async fn put_retention_policy(
        &self,
        registry_id: &str,
        policy: &RetentionPolicy,
        audit: &AuditRecord,
    ) -> Result<()>;
    /// Creates or replaces the run with `run.id`.
    async fn put_gc_run(&self, run: &GcRun) -> Result<()>;
    /// Runs newest first, starting after (older than) the run `before`.
    async fn list_gc_runs(&self, before: Option<&str>, limit: usize) -> Result<Vec<GcRun>>;
    /// Takes or renews the named lease for `holder` until now plus `ttl`, in
    /// one transaction. Succeeds when nobody holds the lease, the holder's lease
    /// has expired, or `holder` already holds it; returns false, changing
    /// nothing, while another holder's lease is unexpired. Expiry compares
    /// times from the calling process's clock, so replicas need clocks that
    /// agree to well within `ttl`.
    async fn acquire_lease(&self, name: &str, holder: &str, ttl: TimeDelta) -> Result<bool>;
    /// Gives up the lease if `holder` holds it.
    async fn release_lease(&self, name: &str, holder: &str) -> Result<()>;

    /// What a pull-through cache registry last fetched for `key`.
    async fn upstream_entry(&self, registry_id: &str, key: &str) -> Result<Option<UpstreamEntry>>;
    /// Creates or replaces a cache entry and marks its blob referenced,
    /// inserting the blob's row if it has none. An entry references its blob
    /// for garbage collection the way a version does, so `claim_blob` never
    /// takes it; like `link_blob`, this fails with `Error::Conflict` while
    /// the blob is claimed. Not audited: an entry records what the upstream
    /// said, not a change anyone made. Deleting the registry deletes its
    /// entries.
    async fn put_upstream_entry(&self, entry: &UpstreamEntry) -> Result<()>;

    // Signature policies (see `crate::signing`) and the verdicts cached
    // under them.

    async fn signature_policy(&self, registry_id: &str) -> Result<Option<SignaturePolicy>>;
    /// Creates or replaces a registry's signature policy and drops the
    /// registry's cached verdicts. Deleting the registry deletes its policy.
    async fn put_signature_policy(
        &self,
        registry_id: &str,
        policy: &SignaturePolicy,
        audit: &AuditRecord,
    ) -> Result<()>;
    /// Deletes the policy and the registry's verdicts; returns whether there
    /// was a policy.
    async fn delete_signature_policy(&self, registry_id: &str, audit: &AuditRecord) -> Result<bool>;
    /// The cached verdict for a manifest of a package, under any revision.
    async fn signature_verdict(&self, package_id: &str, digest: &Digest) -> Result<Option<SignatureVerdict>>;
    /// Every cached verdict of a package, in any order.
    async fn signature_verdicts(&self, package_id: &str) -> Result<Vec<SignatureVerdict>>;
    /// Creates or replaces the verdict for `(package_id, digest)`. Not
    /// audited: it caches a computation. Does nothing when the version no
    /// longer exists; deleting the version deletes its verdict.
    async fn put_signature_verdict(&self, verdict: &SignatureVerdict) -> Result<()>;
    /// Drops a package's cached verdicts for `digests`, or all of them.
    async fn delete_signature_verdicts(&self, package_id: &str, digests: Option<&[Digest]>) -> Result<()>;
    /// Unsigned and invalid verdicts of the registry under `revision`, with
    /// their package names, newest check first.
    async fn signature_violations(
        &self,
        registry_id: &str,
        revision: &str,
        limit: usize,
    ) -> Result<Vec<(String, SignatureVerdict)>>;
    /// Versions of the package that list `digest` as a `manifest` ref (the
    /// image indexes containing it), oldest first.
    async fn manifest_parents(&self, package_id: &str, digest: &Digest) -> Result<Vec<Version>>;

    /// Fails with `Error::Conflict` while the org has an invitation for the
    /// same email.
    async fn create_invitation(&self, invitation: &Invitation, audit: &AuditRecord) -> Result<()>;
    async fn invitation(&self, id: &str) -> Result<Option<Invitation>>;
    /// The org's invitations, expired ones included, oldest first.
    async fn list_invitations(&self, org_id: &str) -> Result<Vec<Invitation>>;
    /// Invitations to `email` (lowercased) in every org, expired ones
    /// included, oldest first.
    async fn invitations_for_email(&self, email: &str) -> Result<Vec<Invitation>>;
    async fn delete_invitation(&self, id: &str, audit: &AuditRecord) -> Result<bool>;
    /// In one transaction: takes the unexpired invitation `id`, makes the
    /// user a member with its role (a current member keeps their role), and
    /// adds them by hand to its teams that still exist. Returns the role the
    /// user now has, or `None` (changing nothing) when the invitation is
    /// missing or expired.
    async fn accept_invitation(&self, id: &str, user_id: &str, audit: &AuditRecord) -> Result<Option<Role>>;

    /// The org's auto-join domains, by domain.
    async fn org_domains(&self, org_id: &str) -> Result<Vec<AutoJoinDomain>>;
    /// Replaces the org's auto-join domains.
    async fn put_org_domains(&self, org_id: &str, domains: &[AutoJoinDomain], audit: &AuditRecord) -> Result<()>;
    /// Orgs that auto-join `domain` (lowercased), as `(org_id, role)`.
    async fn domain_orgs(&self, domain: &str) -> Result<Vec<(String, Role)>>;

    // User lifecycle and SCIM. Suspending a member, removing one
    // (`remove_membership`), suspending a user, or deleting one also revokes,
    // in the same transaction, the API tokens and sessions bound to that user
    // (in that org, or everywhere for a user), recording one `token.revoke`
    // event per token in the token's chain with the caller's actor and the
    // cause as `details.reason`. Org-owned tokens they created, trusted
    // publishing tokens, and SCIM tokens are not bound to a user and stay.

    /// Every user, by email then id.
    async fn list_users(&self) -> Result<Vec<User>>;
    /// Users with `email` (lowercased), each with the issuers of their
    /// identities: none for a user provisioned by SCIM who has not signed in.
    async fn users_by_email(&self, email: &str) -> Result<Vec<(User, Vec<String>)>>;
    /// Gives an existing user another identity (a pending user's first
    /// sign-in). Fails with `Error::Conflict` when the identity belongs to
    /// someone.
    async fn add_user_identity(&self, identity: &UserIdentity, audit: &AuditRecord) -> Result<()>;
    /// In one transaction, folds a pending user (one with no identity, which
    /// SCIM provisioned for one org) into `into`, then deletes it: each of
    /// its memberships moves to `into` with its role, creation time, and
    /// suspension, or, where `into` is already a member, leaves `into`'s
    /// role and suspends it too if the pending membership was suspended. Its
    /// SCIM records and team memberships move the same way. Records `audit`
    /// once in the chain of each org the pending user belonged to. Returns
    /// false for a missing pending user; fails with `Error::Conflict` for one
    /// that has an identity.
    async fn merge_pending_user(&self, pending_id: &str, into: &str, audit: &AuditRecord) -> Result<bool>;
    /// Suspends or reactivates a user everywhere; suspending revokes their
    /// tokens and sessions. Returns false for a missing user; a user already
    /// in that state is left alone, unaudited.
    async fn set_user_suspended(&self, user_id: &str, suspended: bool, audit: &AuditRecord) -> Result<bool>;
    /// Deletes a user with their identities, memberships (recording a
    /// `member.remove` event in each org's chain), and team memberships, and
    /// revokes their tokens and sessions. Returns false for a missing user.
    async fn delete_user(&self, user_id: &str, audit: &AuditRecord) -> Result<bool>;
    /// Suspends or reactivates an org member, keeping their role and teams;
    /// suspending revokes their tokens and sessions in the org. Returns false
    /// for a missing member; a member already in that state is left alone,
    /// unaudited.
    async fn set_member_suspended(
        &self,
        org_id: &str,
        user_id: &str,
        suspended: bool,
        audit: &AuditRecord,
    ) -> Result<bool>;
    /// The org's members matching `filter`, oldest membership first.
    async fn scim_members(&self, org_id: &str, filter: &ScimMemberFilter) -> Result<Vec<ScimMember>>;
    /// In one transaction: inserts the user if asked, makes them a member
    /// (suspended if asked), and stores their SCIM record. Fails with
    /// `Error::Conflict`, changing nothing, when they are already a member or
    /// another member has the user name.
    async fn create_scim_member(&self, member: &NewScimMember, audit: &AuditRecord) -> Result<()>;
    /// Creates or replaces a member's SCIM record. Fails with
    /// `Error::Conflict` when another member has the user name, and
    /// `Error::NotFound` when the user is not a member. Removing the member
    /// deletes it.
    async fn put_scim_user(&self, scim: &ScimUser, audit: &AuditRecord) -> Result<()>;
    /// The org's teams that SCIM described, in any order.
    async fn scim_groups(&self, org_id: &str) -> Result<Vec<ScimGroup>>;
    /// Creates or replaces a team's SCIM record; deleting the team deletes it.
    async fn put_scim_group(&self, group: &ScimGroup, audit: &AuditRecord) -> Result<()>;

    /// This server's Carrack Cloud registration, if it has one.
    async fn cloud_link(&self) -> Result<Option<CloudLink>>;
    /// Creates or replaces the registration.
    async fn put_cloud_link(&self, link: &CloudLink, audit: &AuditRecord) -> Result<()>;

    /// Every value sealed with the encryption keyring (SSO client secrets,
    /// upstream passwords, the cloud link's secret and key), in any order.
    async fn sealed_secrets(&self) -> Result<Vec<SealedSecret>>;
    /// Replaces a sealed value with `value` if it still is `secret.value`,
    /// recording `audit`; returns whether it did. A value changed meanwhile
    /// (an administrator saved a new one) is left alone.
    async fn reseal_secret(&self, secret: &SealedSecret, value: &[u8], audit: &AuditRecord) -> Result<bool>;

    /// The keys that sign protocol sessions, in any order.
    async fn session_keys(&self) -> Result<Vec<SessionKey>>;
    /// In one transaction: keys still signing (no `verify_until`) get
    /// `previous_until`, keys whose `verify_until` has passed are deleted,
    /// and `key` is added, recording `audit`.
    async fn add_session_key(&self, key: &SessionKey, previous_until: DateTime<Utc>, audit: &AuditRecord)
    -> Result<()>;

    // Webhooks (see `crate::webhook`). Appending an audit event whose action
    // is a webhook event type also enqueues, in the same transaction, one
    // pending delivery per enabled webhook of its org that wants it, with
    // `retry_from` and `next_attempt_at` now. A webhook gets at most one
    // delivery per event.

    async fn create_webhook(&self, webhook: &Webhook, audit: &AuditRecord) -> Result<()>;
    async fn webhook(&self, org_id: &str, id: &str) -> Result<Option<Webhook>>;
    /// The org's webhooks, oldest first.
    async fn list_webhooks(&self, org_id: &str) -> Result<Vec<Webhook>>;
    /// Replaces a webhook's URL, description, events, filter, enabled flag,
    /// disabled reason, and secrets, recording `audit`. Enabling a disabled
    /// webhook clears its failure streak. Returns false for a missing one.
    async fn update_webhook(&self, webhook: &Webhook, audit: &AuditRecord) -> Result<bool>;
    /// Deletes a webhook with its deliveries and their attempts.
    async fn delete_webhook(&self, id: &str, audit: &AuditRecord) -> Result<bool>;
    /// Adds a delivery that no audit event caused (a test ping). Not audited.
    async fn enqueue_webhook_delivery(&self, delivery: &WebhookDelivery) -> Result<()>;
    async fn webhook_delivery(&self, id: &str) -> Result<Option<WebhookDelivery>>;
    /// Claims up to `limit` pending deliveries that are due at `now`, whose
    /// webhook is enabled (or that are pings, which test a disabled webhook
    /// too) and that no unexpired claim holds, for `claim`
    /// until `now + lease`, oldest due first. Replicas sharing a database
    /// never claim the same delivery while a claim lasts.
    async fn claim_webhook_deliveries(
        &self,
        claim: &str,
        now: DateTime<Utc>,
        lease: TimeDelta,
        limit: usize,
    ) -> Result<Vec<WebhookDelivery>>;
    /// In one transaction, if `outcome.claim` still holds the delivery:
    /// records the attempt (keeping the newest `keep_attempts` of the
    /// webhook), makes the delivery succeeded, failed, or pending until
    /// `retry_at`, releases the claim, and moves the webhook's failure
    /// streak. A failed attempt that brings the streak to
    /// `disable_after_failures` attempts over at least `disable_after`
    /// disables an enabled webhook (reason `failing`), recording
    /// `disable_audit`.
    async fn record_webhook_attempt(&self, outcome: &AttemptOutcome) -> Result<AttemptRecorded>;
    /// The webhook's newest attempts, newest first.
    async fn webhook_attempts(&self, webhook_id: &str, limit: usize) -> Result<Vec<WebhookAttempt>>;
    /// Makes a delivery pending again now, with a new retry window, recording
    /// `audit`. Returns false for a missing one.
    async fn redeliver_webhook(&self, delivery_id: &str, audit: &AuditRecord) -> Result<bool>;

    // Instance administrators (users holding the role), orgs' sign-in
    // rules, and what a user holds.

    /// Users holding the instance administrator role, by email.
    async fn instance_admins(&self) -> Result<Vec<InstanceAdmin>>;
    async fn is_instance_admin(&self, user_id: &str) -> Result<bool>;
    /// Grants the role, recording `audit`. Returns false, changing nothing
    /// and recording nothing, when the user already holds it; fails with
    /// `Error::NotFound` for a missing user.
    async fn grant_instance_admin(&self, user_id: &str, granted_by: Option<&str>, audit: &AuditRecord) -> Result<bool>;
    /// Revokes the role. Returns false, unaudited, when the user did not
    /// hold it.
    async fn revoke_instance_admin(&self, user_id: &str, audit: &AuditRecord) -> Result<bool>;
    /// Revokes the role unless the user is the last one holding it, as one
    /// atomic step: of two concurrent revokes of the last two holders, one
    /// is refused. Audited only when revoked.
    async fn revoke_instance_admin_unless_last(&self, user_id: &str, audit: &AuditRecord) -> Result<AdminRevoke>;
    async fn org_security(&self, org_id: &str) -> Result<Option<OrgSecurity>>;
    /// Creates or replaces the org's sign-in rules.
    async fn put_org_security(&self, security: &OrgSecurity, audit: &AuditRecord) -> Result<()>;
    /// Every token and session bound to the user, in any org, revoked and
    /// expired ones included, oldest first.
    async fn user_tokens(&self, user_id: &str) -> Result<Vec<Token>>;

    /// Where the audit export `sink` has got to in each chain, by chain.
    async fn audit_export_cursors(&self, sink: &str) -> Result<Vec<AuditExportCursor>>;
    /// Moves a sink's cursor in a chain to `to` if it is still at sequence
    /// `from` (`None`: no cursor yet); returns whether it moved. Not
    /// audited: it records the export's progress, not a change.
    async fn advance_audit_export_cursor(&self, from: Option<i64>, to: &AuditExportCursor) -> Result<bool>;
}
