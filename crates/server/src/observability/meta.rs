//! Times every metadata store call and runs it in a span.

use std::{sync::Arc, time::Instant};

use async_trait::async_trait;
use carrack_core::{
    Digest, Error, Result,
    audit::{AuditEvent, AuditExportCursor, AuditQuery, AuditRecord},
    auth::{SessionKey, Token},
    encryption::SealedSecret,
    gc::{BlobCandidate, GcRun, RetentionPolicy, RetentionVersion},
    identity::{
        AutoJoinDomain, CloudLink, Invitation, Membership, Role, SamlConnection, SignIn, SsoCode, SsoConnection,
        SsoPolicy, SsoState, Team, TeamMember, TeamSource, TrustPolicy, User, UserIdentity, VerifiedDomain,
    },
    meta::MetaStore,
    model::{
        BlobLink, Org, Package, Publish, Published, Registry, Tag, Upload, Version, VersionBlob, VersionRef,
        VersionTombstone,
    },
    scim::{NewScimMember, ScimGroup, ScimMember, ScimMemberFilter, ScimUser},
    search::PackageCursor,
    security::{AdminRevoke, InstanceAdmin, OrgSecurity},
    signing::{SignaturePolicy, SignatureVerdict},
    upstream::UpstreamEntry,
    webhook::{AttemptOutcome, AttemptRecorded, Webhook, WebhookAttempt, WebhookDelivery},
};
use chrono::{DateTime, TimeDelta, Utc};
use serde_json::Value;
use tracing::Instrument;

/// A [`MetaStore`] that records each call's latency in
/// `carrack_meta_query_duration_seconds`, labeled by method (`op`) and
/// outcome, inside a `meta` span. A new `MetaStore` method needs a line in
/// the list below.
pub struct InstrumentedMeta {
    inner: Arc<dyn MetaStore>,
    backend: &'static str,
}

impl InstrumentedMeta {
    /// `backend` labels every series: `turso` or `postgres`.
    pub fn new(inner: Arc<dyn MetaStore>, backend: &'static str) -> Self {
        Self { inner, backend }
    }

    /// Runs `call`, the method `op`, in a span named `span`.
    async fn observe<T>(
        &self,
        op: &'static str,
        span: &'static str,
        call: impl Future<Output = Result<T>>,
    ) -> Result<T> {
        let span = tracing::debug_span!("meta", otel.name = span, db.system = self.backend, db.operation = op);
        let started = Instant::now();
        let result = call.instrument(span).await;
        let outcome = match &result {
            Err(Error::Database(_) | Error::Storage(_) | Error::Internal(_)) => "error",
            _ => "ok",
        };
        metrics::histogram!(
            "carrack_meta_query_duration_seconds",
            "backend" => self.backend, "op" => op, "outcome" => outcome
        )
        .record(started.elapsed().as_secs_f64());
        result
    }
}

macro_rules! instrumented {
    ($($name:ident($($arg:ident: $ty:ty),*) -> $ret:ty;)*) => {
        #[async_trait]
        impl MetaStore for InstrumentedMeta {
            $(
                async fn $name(&self, $($arg: $ty),*) -> Result<$ret> {
                    let span = concat!("meta.", stringify!($name));
                    self.observe(stringify!($name), span, self.inner.$name($($arg),*)).await
                }
            )*
        }
    };
}

instrumented! {
    create_org(org: &Org, audit: &AuditRecord) -> ();
    create_org_with_admin(org: &Org, user_id: &str, org_audit: &AuditRecord, member_audit: &AuditRecord) -> ();
    org_by_slug(slug: &str) -> Option<Org>;
    org_by_id(id: &str) -> Option<Org>;
    list_orgs() -> Vec<Org>;
    create_registry(registry: &Registry, audit: &AuditRecord) -> ();
    registry(org_id: &str, slug: &str) -> Option<Registry>;
    list_registries(org_id: &str) -> Vec<Registry>;
    delete_registry(registry_id: &str, audit: &AuditRecord) -> ();
    package(registry_id: &str, name: &str) -> Option<Package>;
    package_by_folded_name(registry_id: &str, name: &str) -> Option<Package>;
    list_packages(registry_id: &str, after: Option<&str>, limit: usize) -> Vec<Package>;
    search_packages(registry_ids: &[String], query: &str, after: Option<&PackageCursor>, limit: usize) -> Vec<Package>;
    latest_versions(package_ids: &[String]) -> Vec<Version>;
    version_blobs(package_id: &str) -> Vec<VersionBlob>;
    delete_package(package_id: &str, audit: &AuditRecord) -> ();
    link_blob(registry_id: &str, package_name: &str, blob: &BlobLink) -> Package;
    package_blob(package_id: &str, digest: &Digest) -> Option<BlobLink>;
    unlink_blob(package_id: &str, digest: &Digest, audit: &AuditRecord) -> bool;
    publish(publish: &Publish, audit: &AuditRecord) -> Published;
    version(package_id: &str, version: &str) -> Option<Version>;
    list_versions(package_id: &str) -> Vec<Version>;
    delete_version(version_id: &str, audit: &AuditRecord) -> ();
    set_yanked(version_id: &str, yanked: bool, audit: &AuditRecord) -> ();
    version_tombstones(registry_id: &str, package_name: &str) -> Vec<VersionTombstone>;
    set_version_metadata(version_id: &str, metadata: &Value, audit: &AuditRecord) -> ();
    add_version_refs(version_id: &str, refs: &[VersionRef], metadata: &Value, audit: &AuditRecord) -> ();
    referrers(package_id: &str, subject: &Digest) -> Vec<Version>;
    tag(package_id: &str, name: &str) -> Option<Tag>;
    list_tags(package_id: &str, after: Option<&str>, limit: usize) -> Vec<Tag>;
    delete_tag(package_id: &str, name: &str, audit: &AuditRecord) -> bool;
    create_upload(upload: &Upload) -> ();
    upload(id: &str) -> Option<Upload>;
    update_upload(id: &str, size: i64, parts: i64) -> ();
    delete_upload(id: &str) -> ();
    create_token(token: &Token, secret_hash: &str, audit: &AuditRecord) -> ();
    token(id: &str) -> Option<(Token, String)>;
    list_tokens(org_id: Option<&str>) -> Vec<Token>;
    revoke_token(id: &str, audit: &AuditRecord) -> bool;
    touch_token(id: &str, at: DateTime<Utc>) -> ();
    record_audit(audit: &AuditRecord) -> ();
    list_audit(query: &AuditQuery) -> Vec<AuditEvent>;
    secret(name: &str, init: Vec<u8>) -> Vec<u8>;
    user(id: &str) -> Option<User>;
    user_by_identity(issuer: &str, subject: &str) -> Option<User>;
    identity_subjects(issuer: &str, user_ids: &[String]) -> Vec<(String, String)>;
    create_user(user: &User, identity: &UserIdentity, audit: &AuditRecord) -> ();
    update_user(user: &User, audit: Option<&AuditRecord>) -> ();
    membership(org_id: &str, user_id: &str) -> Option<Membership>;
    user_memberships(user_id: &str) -> Vec<Membership>;
    list_members(org_id: &str) -> Vec<(Membership, User)>;
    set_membership(org_id: &str, user_id: &str, role: Role, audit: &AuditRecord) -> ();
    remove_membership(org_id: &str, user_id: &str, audit: &AuditRecord) -> bool;
    create_team(team: &Team, audit: &AuditRecord) -> ();
    team(org_id: &str, slug: &str) -> Option<Team>;
    list_teams(org_id: &str) -> Vec<Team>;
    update_team(team: &Team, audit: &AuditRecord) -> ();
    delete_team(team_id: &str, audit: &AuditRecord) -> ();
    team_members(team_id: &str) -> Vec<TeamMember>;
    user_teams(org_id: &str, user_id: &str) -> Vec<(Team, TeamSource)>;
    add_team_member(team_id: &str, user_id: &str, source: TeamSource, audit: &AuditRecord) -> ();
    remove_team_member(team_id: &str, user_id: &str, audit: &AuditRecord) -> bool;
    sso_connection(org_id: &str) -> Option<SsoConnection>;
    put_sso_connection(connection: &SsoConnection, audit: &AuditRecord) -> ();
    delete_sso_connection(org_id: &str, audit: &AuditRecord) -> bool;
    create_sso_state(state: &SsoState) -> ();
    take_sso_state(id: &str) -> Option<SsoState>;
    create_sso_code(code: &SsoCode) -> ();
    take_sso_code(id: &str) -> Option<SsoCode>;
    saml_connection(org_id: &str) -> Option<SamlConnection>;
    put_saml_connection(connection: &SamlConnection, audit: &AuditRecord) -> ();
    delete_saml_connection(org_id: &str, audit: &AuditRecord) -> bool;
    record_saml_assertion(issuer: &str, id: &str, expires_at: DateTime<Utc>) -> bool;
    verified_domains(org_id: &str) -> Vec<VerifiedDomain>;
    put_verified_domain(domain: &VerifiedDomain, audit: &AuditRecord) -> ();
    delete_verified_domain(org_id: &str, domain: &str, audit: &AuditRecord) -> bool;
    sso_policy(org_id: &str) -> Option<SsoPolicy>;
    put_sso_policy(policy: &SsoPolicy, audit: &AuditRecord) -> ();
    put_session_sign_in(token_id: &str, sign_in: &SignIn) -> ();
    session_sign_in(token_id: &str) -> Option<SignIn>;
    create_trust_policy(policy: &TrustPolicy, audit: &AuditRecord) -> ();
    trust_policy(org_id: &str, id: &str) -> Option<TrustPolicy>;
    list_trust_policies(org_id: &str) -> Vec<TrustPolicy>;
    delete_trust_policy(id: &str, audit: &AuditRecord) -> ();
    touch_blob_links(package_id: &str, digests: &[Digest]) -> Vec<Digest>;
    unreferenced_blobs(cutoff: DateTime<Utc>, after: Option<&Digest>, limit: usize) -> Vec<BlobCandidate>;
    missing_blobs(digests: &[Digest]) -> Vec<Digest>;
    claim_blob(digest: &Digest, size: i64, cutoff: DateTime<Utc>) -> bool;
    delete_claimed_blob(digest: &Digest) -> ();
    stale_uploads(before: DateTime<Utc>, after: Option<&str>, limit: usize) -> Vec<Upload>;
    retention_versions(package_id: &str) -> Vec<RetentionVersion>;
    delete_version_if_unreferenced(version_id: &str, audit: &AuditRecord) -> bool;
    retention_policy(registry_id: &str) -> Option<RetentionPolicy>;
    put_retention_policy(registry_id: &str, policy: &RetentionPolicy, audit: &AuditRecord) -> ();
    put_gc_run(run: &GcRun) -> ();
    list_gc_runs(before: Option<&str>, limit: usize) -> Vec<GcRun>;
    acquire_lease(name: &str, holder: &str, ttl: TimeDelta) -> bool;
    release_lease(name: &str, holder: &str) -> ();
    upstream_entry(registry_id: &str, key: &str) -> Option<UpstreamEntry>;
    put_upstream_entry(entry: &UpstreamEntry) -> ();
    signature_policy(registry_id: &str) -> Option<SignaturePolicy>;
    put_signature_policy(registry_id: &str, policy: &SignaturePolicy, audit: &AuditRecord) -> ();
    delete_signature_policy(registry_id: &str, audit: &AuditRecord) -> bool;
    signature_verdict(package_id: &str, digest: &Digest) -> Option<SignatureVerdict>;
    signature_verdicts(package_id: &str) -> Vec<SignatureVerdict>;
    put_signature_verdict(verdict: &SignatureVerdict) -> ();
    delete_signature_verdicts(package_id: &str, digests: Option<&[Digest]>) -> ();
    signature_violations(registry_id: &str, revision: &str, limit: usize) -> Vec<(String, SignatureVerdict)>;
    manifest_parents(package_id: &str, digest: &Digest) -> Vec<Version>;
    create_invitation(invitation: &Invitation, audit: &AuditRecord) -> ();
    invitation(id: &str) -> Option<Invitation>;
    list_invitations(org_id: &str) -> Vec<Invitation>;
    invitations_for_email(email: &str) -> Vec<Invitation>;
    delete_invitation(id: &str, audit: &AuditRecord) -> bool;
    accept_invitation(id: &str, user_id: &str, audit: &AuditRecord) -> Option<Role>;
    org_domains(org_id: &str) -> Vec<AutoJoinDomain>;
    put_org_domains(org_id: &str, domains: &[AutoJoinDomain], audit: &AuditRecord) -> ();
    domain_orgs(domain: &str) -> Vec<(String, Role)>;
    list_users() -> Vec<User>;
    users_by_email(email: &str) -> Vec<(User, Vec<String>)>;
    add_user_identity(identity: &UserIdentity, audit: &AuditRecord) -> ();
    merge_pending_user(pending_id: &str, into: &str, audit: &AuditRecord) -> bool;
    set_user_suspended(user_id: &str, suspended: bool, audit: &AuditRecord) -> bool;
    delete_user(user_id: &str, audit: &AuditRecord) -> bool;
    set_member_suspended(org_id: &str, user_id: &str, suspended: bool, audit: &AuditRecord) -> bool;
    scim_members(org_id: &str, filter: &ScimMemberFilter) -> Vec<ScimMember>;
    create_scim_member(member: &NewScimMember, audit: &AuditRecord) -> ();
    put_scim_user(scim: &ScimUser, audit: &AuditRecord) -> ();
    scim_groups(org_id: &str) -> Vec<ScimGroup>;
    put_scim_group(group: &ScimGroup, audit: &AuditRecord) -> ();
    cloud_link() -> Option<CloudLink>;
    put_cloud_link(link: &CloudLink, audit: &AuditRecord) -> ();
    sealed_secrets() -> Vec<SealedSecret>;
    reseal_secret(secret: &SealedSecret, value: &[u8], audit: &AuditRecord) -> bool;
    session_keys() -> Vec<SessionKey>;
    add_session_key(key: &SessionKey, previous_until: DateTime<Utc>, audit: &AuditRecord) -> ();
    create_webhook(webhook: &Webhook, audit: &AuditRecord) -> ();
    webhook(org_id: &str, id: &str) -> Option<Webhook>;
    list_webhooks(org_id: &str) -> Vec<Webhook>;
    update_webhook(webhook: &Webhook, audit: &AuditRecord) -> bool;
    delete_webhook(id: &str, audit: &AuditRecord) -> bool;
    enqueue_webhook_delivery(delivery: &WebhookDelivery) -> ();
    webhook_delivery(id: &str) -> Option<WebhookDelivery>;
    claim_webhook_deliveries(claim: &str, now: DateTime<Utc>, lease: TimeDelta, limit: usize) -> Vec<WebhookDelivery>;
    record_webhook_attempt(outcome: &AttemptOutcome) -> AttemptRecorded;
    webhook_attempts(webhook_id: &str, limit: usize) -> Vec<WebhookAttempt>;
    redeliver_webhook(delivery_id: &str, audit: &AuditRecord) -> bool;
    instance_admins() -> Vec<InstanceAdmin>;
    is_instance_admin(user_id: &str) -> bool;
    grant_instance_admin(user_id: &str, granted_by: Option<&str>, audit: &AuditRecord) -> bool;
    revoke_instance_admin(user_id: &str, audit: &AuditRecord) -> bool;
    revoke_instance_admin_unless_last(user_id: &str, audit: &AuditRecord) -> AdminRevoke;
    org_security(org_id: &str) -> Option<OrgSecurity>;
    put_org_security(security: &OrgSecurity, audit: &AuditRecord) -> ();
    user_tokens(user_id: &str) -> Vec<Token>;
    audit_export_cursors(sink: &str) -> Vec<AuditExportCursor>;
    advance_audit_export_cursor(from: Option<i64>, to: &AuditExportCursor) -> bool;
}
