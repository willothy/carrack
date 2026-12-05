//! Row shapes for each query, as tuples sqlx decodes, and their conversions
//! into the model. Each `*_cols!` lists the columns its tuple expects, in order.

use carrack_core::{
    Error, Result,
    audit::{Actor, AuditEvent, AuditExportCursor},
    auth::{Grant, Token},
    gc::{BlobCandidate, GcRun, GcStats, Period},
    identity::{
        CloudLink, Invitation, Membership, SamlConnection, SignIn, SsoCode, SsoConnection, SsoPolicy, SsoState, Team,
        TeamMember, TeamSource, TrustPolicy, User, VerifiedDomain,
    },
    model::{BlobLink, Org, Package, RefKind, Registry, Tag, Upload, Upstream, Version, VersionBlob, VersionRef},
    scim::{ScimGroup, ScimMember, ScimUser},
    signing::{SignaturePolicy, SignatureVerdict},
    upstream::UpstreamEntry,
    webhook::{DeliveryState, Webhook, WebhookAttempt, WebhookDelivery},
};
use chrono::{DateTime, TimeDelta, Utc};
use ipnet::IpNet;
use serde_json::Value;
use sqlx::{Row, postgres::PgRow, types::Json};

type Ts = DateTime<Utc>;

pub fn db_err(err: sqlx::Error) -> Error {
    match &err {
        sqlx::Error::Database(e) if e.is_unique_violation() => Error::Conflict(e.to_string()),
        _ => Error::Database(err.to_string()),
    }
}

macro_rules! org_cols {
    () => {
        "id, slug, name, created_at"
    };
}
pub type OrgRow = (String, String, String, Ts);

pub fn org((id, slug, name, created_at): OrgRow) -> Result<Org> {
    Ok(Org { id, slug, name, created_at })
}

macro_rules! registry_cols {
    () => {
        "id, org_id, slug, format, visibility, description, created_at, \
         upstream_url, upstream_username, upstream_password, upstream_ttl"
    };
}
pub type RegistryRow = (
    String,
    String,
    String,
    String,
    String,
    Option<String>,
    Ts,
    Option<String>,
    Option<String>,
    Option<Vec<u8>>,
    Option<i64>,
);

pub fn registry(
    (id, org_id, slug, format, visibility, description, created_at, url, username, password, ttl): RegistryRow,
) -> Result<Registry> {
    let upstream =
        url.map(|url| Upstream { url, username, password, ttl: Period(TimeDelta::seconds(ttl.unwrap_or(0))) });
    Ok(Registry {
        id,
        org_id,
        slug,
        format: format.parse()?,
        visibility: visibility.parse()?,
        description,
        created_at,
        upstream,
    })
}

macro_rules! upstream_entry_cols {
    () => {
        "registry_id, key, digest, size, etag, fetched_at"
    };
}
pub type UpstreamEntryRow = (String, String, String, i64, Option<String>, Ts);

pub fn upstream_entry((registry_id, key, digest, size, etag, fetched_at): UpstreamEntryRow) -> Result<UpstreamEntry> {
    Ok(UpstreamEntry { registry_id, key, digest: digest.parse()?, size, etag, fetched_at })
}

pub type SignaturePolicyRow = (Json<SignaturePolicy>, String, Ts);

pub fn signature_policy((policy, revision, updated_at): SignaturePolicyRow) -> SignaturePolicy {
    SignaturePolicy { revision, updated_at: Some(updated_at), ..policy.0 }
}

macro_rules! verdict_cols {
    () => {
        "s.package_id, s.digest, s.registry_id, s.version_id, s.revision, s.status, s.details, s.checked_at"
    };
}
pub type VerdictRow = (String, String, String, String, String, String, Json<Value>, Ts);

pub fn signature_verdict(
    (package_id, digest, registry_id, version_id, revision, status, details, checked_at): VerdictRow,
) -> Result<SignatureVerdict> {
    Ok(SignatureVerdict {
        registry_id,
        package_id,
        version_id,
        digest: digest.parse()?,
        revision,
        status: status.parse()?,
        details: details.0,
        checked_at,
    })
}

macro_rules! package_cols {
    () => {
        "id, registry_id, name, created_at, updated_at"
    };
}
pub type PackageRow = (String, String, String, Ts, Ts);

pub fn package((id, registry_id, name, created_at, updated_at): PackageRow) -> Result<Package> {
    Ok(Package { id, registry_id, name, created_at, updated_at })
}

macro_rules! version_cols {
    () => {
        "v.id, v.package_id, v.version, v.digest, v.size, v.metadata, v.yanked, v.created_at, v.created_by"
    };
}
pub type VersionRow = (String, String, String, Option<String>, i64, Json<Value>, bool, Ts, Option<String>);

pub fn version(
    (id, package_id, version, digest, size, metadata, yanked, created_at, created_by): VersionRow,
) -> Result<Version> {
    Ok(Version {
        id,
        package_id,
        version,
        digest: digest.map(|d| d.parse()).transpose()?,
        size,
        metadata: metadata.0,
        yanked,
        created_at,
        created_by,
    })
}

macro_rules! tag_cols {
    () => {
        "t.name, t.version_id, v.version, t.updated_at"
    };
}
pub type TagRow = (String, String, String, Ts);

pub fn tag((name, version_id, version, updated_at): TagRow) -> Result<Tag> {
    Ok(Tag { name, version_id, version, updated_at })
}

pub type BlobLinkRow = (String, i64, Option<String>);

pub fn blob_link((digest, size, media_type): BlobLinkRow) -> Result<BlobLink> {
    Ok(BlobLink { digest: digest.parse()?, size, media_type })
}

macro_rules! upload_cols {
    () => {
        "id, registry_id, package_name, size, parts, created_at"
    };
}
pub type UploadRow = (String, String, String, i64, i64, Ts);

pub fn upload((id, registry_id, package_name, size, parts, created_at): UploadRow) -> Result<Upload> {
    Ok(Upload { id, registry_id, package_name, size, parts, created_at })
}

macro_rules! token_cols {
    () => {
        "id, kind, org_id, user_id, name, description, grants, instance_admin, allowed_cidrs, \
     expires_at, created_at, created_by, last_used_at, revoked_at, secret_hash"
    };
}
pub type TokenRow = (
    String,
    String,
    Option<String>,
    Option<String>,
    String,
    Option<String>,
    Json<Vec<Grant>>,
    bool,
    Json<Vec<IpNet>>,
    Option<Ts>,
    Ts,
    Option<String>,
    Option<Ts>,
    Option<Ts>,
    String,
);

pub fn token(
    (
        id,
        kind,
        org_id,
        user_id,
        name,
        description,
        grants,
        instance_admin,
        allowed_cidrs,
        expires_at,
        created_at,
        created_by,
        last_used_at,
        revoked_at,
        secret_hash,
    ): TokenRow,
) -> Result<(Token, String)> {
    let token = Token {
        id,
        kind: kind.parse()?,
        org_id,
        user_id,
        name,
        description,
        grants: grants.0,
        instance_admin,
        allowed_cidrs: allowed_cidrs.0,
        expires_at,
        created_at,
        created_by,
        last_used_at,
        revoked_at,
    };
    Ok((token, secret_hash))
}

macro_rules! audit_cols {
    () => {
        "seq, id, at, org_id, actor, action, target, details, ip, user_agent, prev_hash, hash"
    };
}
pub type AuditRow = (
    i64,
    String,
    Ts,
    Option<String>,
    Json<Actor>,
    String,
    String,
    Json<Value>,
    Option<String>,
    Option<String>,
    String,
    String,
);

pub fn audit_event(
    (seq, id, at, org_id, actor, action, target, details, ip, user_agent, prev_hash, hash): AuditRow,
) -> Result<AuditEvent> {
    Ok(AuditEvent {
        seq,
        id,
        at,
        org_id,
        actor: actor.0,
        action,
        target,
        details: details.0,
        ip,
        user_agent,
        prev_hash,
        hash,
    })
}

macro_rules! user_cols {
    () => {
        "u.id, u.email, u.name, u.created_at, u.last_login_at, u.suspended_at"
    };
}
pub type UserRow = (String, String, Option<String>, Ts, Option<Ts>, Option<Ts>);

pub fn user((id, email, name, created_at, last_login_at, suspended_at): UserRow) -> Result<User> {
    Ok(User { id, email, name, created_at, last_login_at, suspended_at })
}

macro_rules! membership_cols {
    () => {
        "m.org_id, m.user_id, m.role, m.created_at, m.suspended_at"
    };
}
pub type MembershipRow = (String, String, String, Ts, Option<Ts>);

pub fn membership((org_id, user_id, role, created_at, suspended_at): MembershipRow) -> Result<Membership> {
    Ok(Membership { org_id, user_id, role: role.parse()?, created_at, suspended_at })
}

/// `membership_cols!` followed by `user_cols!`.
pub type MemberRow =
    (String, String, String, Ts, Option<Ts>, String, String, Option<String>, Ts, Option<Ts>, Option<Ts>);

pub fn member(
    (
        org_id,
        user_id,
        role,
        created_at,
        suspended_at,
        id,
        email,
        name,
        user_created_at,
        last_login_at,
        user_suspended_at,
    ): MemberRow,
) -> Result<(Membership, User)> {
    Ok((
        membership((org_id, user_id, role, created_at, suspended_at))?,
        User { id, email, name, created_at: user_created_at, last_login_at, suspended_at: user_suspended_at },
    ))
}

macro_rules! scim_user_cols {
    () => {
        "s.org_id, s.user_id, s.user_name, s.external_id, s.attributes, s.created_at, s.updated_at, s.id"
    };
}

/// `membership_cols!`, `user_cols!`, `scim_user_cols!` (null without a
/// record), then whether the user has an identity.
pub fn scim_member(row: PgRow) -> Result<ScimMember> {
    let get = |e: sqlx::Error| Error::Database(e.to_string());
    let membership = membership((
        row.try_get(0).map_err(get)?,
        row.try_get(1).map_err(get)?,
        row.try_get(2).map_err(get)?,
        row.try_get(3).map_err(get)?,
        row.try_get(4).map_err(get)?,
    ))?;
    let user = user((
        row.try_get(5).map_err(get)?,
        row.try_get(6).map_err(get)?,
        row.try_get(7).map_err(get)?,
        row.try_get(8).map_err(get)?,
        row.try_get(9).map_err(get)?,
        row.try_get(10).map_err(get)?,
    ))?;
    let scim = match row.try_get::<Option<String>, _>(11).map_err(get)? {
        None => None,
        Some(org_id) => Some(ScimUser {
            id: row.try_get(18).map_err(get)?,
            org_id,
            user_id: row.try_get(12).map_err(get)?,
            user_name: row.try_get(13).map_err(get)?,
            external_id: row.try_get(14).map_err(get)?,
            attributes: row.try_get::<Json<Value>, _>(15).map_err(get)?.0,
            created_at: row.try_get(16).map_err(get)?,
            updated_at: row.try_get(17).map_err(get)?,
        }),
    };
    Ok(ScimMember { membership, user, scim, linked: row.try_get(19).map_err(get)? })
}

pub type ScimGroupRow = (String, String, Option<String>, Ts, Ts);

pub fn scim_group((team_id, org_id, external_id, created_at, updated_at): ScimGroupRow) -> Result<ScimGroup> {
    Ok(ScimGroup { team_id, org_id, external_id, created_at, updated_at })
}

macro_rules! team_cols {
    () => {
        "t.id, t.org_id, t.slug, t.name, t.idp_group, t.grants, t.created_at, t.updated_at"
    };
}
pub type TeamRow = (String, String, String, String, Option<String>, Json<Vec<Grant>>, Ts, Ts);

pub fn team((id, org_id, slug, name, idp_group, grants, created_at, updated_at): TeamRow) -> Result<Team> {
    Ok(Team { id, org_id, slug, name, idp_group, grants: grants.0, created_at, updated_at })
}

/// `team_cols!` followed by the membership's source.
pub type UserTeamRow = (String, String, String, String, Option<String>, Json<Vec<Grant>>, Ts, Ts, String);

pub fn user_team(
    (id, org_id, slug, name, idp_group, grants, created_at, updated_at, source): UserTeamRow,
) -> Result<(Team, TeamSource)> {
    Ok((team((id, org_id, slug, name, idp_group, grants, created_at, updated_at))?, source.parse()?))
}

/// `tm.team_id, tm.source, tm.created_at` followed by `user_cols!`.
pub type TeamMemberRow = (String, String, Ts, String, String, Option<String>, Ts, Option<Ts>, Option<Ts>);

pub fn team_member(
    (team_id, source, created_at, id, email, name, user_created_at, last_login_at, suspended_at): TeamMemberRow,
) -> Result<TeamMember> {
    Ok(TeamMember {
        team_id,
        source: source.parse()?,
        created_at,
        user: User { id, email, name, created_at: user_created_at, last_login_at, suspended_at },
    })
}

macro_rules! sso_connection_cols {
    () => {
        "org_id, issuer, client_id, client_secret, scopes, groups_claim, \
     allowed_domains, default_role, created_at, updated_at"
    };
}
pub type SsoConnectionRow =
    (String, String, String, Vec<u8>, Json<Vec<String>>, Option<String>, Json<Vec<String>>, String, Ts, Ts);

pub fn sso_connection(
    (
        org_id,
        issuer,
        client_id,
        client_secret,
        scopes,
        groups_claim,
        allowed_domains,
        default_role,
        created_at,
        updated_at,
    ): SsoConnectionRow,
) -> Result<SsoConnection> {
    Ok(SsoConnection {
        org_id,
        issuer,
        client_id,
        client_secret,
        scopes: scopes.0,
        groups_claim,
        allowed_domains: allowed_domains.0,
        default_role: default_role.parse()?,
        created_at,
        updated_at,
    })
}

macro_rules! sso_state_cols {
    () => {
        "id, org_id, nonce, idp_verifier, redirect_uri, client_state, code_challenge, expires_at, test"
    };
}
pub type SsoStateRow = (String, Option<String>, String, String, String, String, String, Ts, bool);

pub fn sso_state(
    (id, org_id, nonce, idp_verifier, redirect_uri, client_state, code_challenge, expires_at, test): SsoStateRow,
) -> Result<SsoState> {
    Ok(SsoState { id, org_id, nonce, idp_verifier, redirect_uri, client_state, code_challenge, expires_at, test })
}

macro_rules! sso_code_cols {
    () => {
        "id, org_id, user_id, code_challenge, expires_at, sign_in"
    };
}
pub type SsoCodeRow = (String, Option<String>, String, String, Ts, Option<Json<SignIn>>);

pub fn sso_code((id, org_id, user_id, code_challenge, expires_at, sign_in): SsoCodeRow) -> Result<SsoCode> {
    Ok(SsoCode { id, org_id, user_id, code_challenge, expires_at, sign_in: sign_in.map(|s| s.0) })
}

macro_rules! saml_connection_cols {
    () => {
        "org_id, idp_entity_id, sso_url, certificates, metadata_url, email_attribute, name_attribute, \
         groups_attribute, allowed_domains, default_role, idp_initiated, idp_initiated_redirect_uri, created_at, \
         updated_at"
    };
}
pub type SamlConnectionRow = (
    String,
    String,
    String,
    Json<Vec<String>>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Json<Vec<String>>,
    String,
    bool,
    Option<String>,
    Ts,
    Ts,
);

pub fn saml_connection(
    (
        org_id,
        idp_entity_id,
        sso_url,
        certificates,
        metadata_url,
        email_attribute,
        name_attribute,
        groups_attribute,
        allowed_domains,
        default_role,
        idp_initiated,
        idp_initiated_redirect_uri,
        created_at,
        updated_at,
    ): SamlConnectionRow,
) -> Result<SamlConnection> {
    Ok(SamlConnection {
        org_id,
        idp_entity_id,
        sso_url,
        certificates: certificates.0,
        metadata_url,
        email_attribute,
        name_attribute,
        groups_attribute,
        allowed_domains: allowed_domains.0,
        default_role: default_role.parse()?,
        idp_initiated,
        idp_initiated_redirect_uri,
        created_at,
        updated_at,
    })
}

macro_rules! verified_domain_cols {
    () => {
        "org_id, domain, token, verified_at, created_at"
    };
}
pub type VerifiedDomainRow = (String, String, String, Option<Ts>, Ts);

pub fn verified_domain((org_id, domain, token, verified_at, created_at): VerifiedDomainRow) -> VerifiedDomain {
    VerifiedDomain { org_id, domain, token, verified_at, created_at }
}

pub type SsoPolicyRow = (String, bool, Ts, Option<String>);

pub fn sso_policy((org_id, enforced, updated_at, updated_by): SsoPolicyRow) -> SsoPolicy {
    SsoPolicy { org_id, enforced, updated_at, updated_by }
}

macro_rules! trust_policy_cols {
    () => {
        "id, org_id, name, issuer, audience, claims, grants, ttl_seconds, created_at, created_by"
    };
}
pub type TrustPolicyRow = (
    String,
    String,
    String,
    String,
    Option<String>,
    Json<std::collections::BTreeMap<String, String>>,
    Json<Vec<Grant>>,
    i64,
    Ts,
    Option<String>,
);

pub fn trust_policy(
    (id, org_id, name, issuer, audience, claims, grants, ttl_seconds, created_at, created_by): TrustPolicyRow,
) -> Result<TrustPolicy> {
    Ok(TrustPolicy {
        id,
        org_id,
        name,
        issuer,
        audience,
        claims: claims.0,
        grants: grants.0,
        ttl_seconds,
        created_at,
        created_by,
    })
}

pub type BlobCandidateRow = (String, i64, Option<Ts>);

pub fn blob_candidate((digest, size, claimed_at): BlobCandidateRow) -> Result<BlobCandidate> {
    Ok(BlobCandidate { digest: digest.parse()?, size, claimed: claimed_at.is_some() })
}

pub fn version_ref(kind: &str, digest: &str) -> Result<VersionRef> {
    let kind = match kind {
        "blob" => RefKind::Blob,
        "manifest" => RefKind::Manifest,
        "subject" => RefKind::Subject,
        other => return Err(Error::Database(format!("unknown ref kind {other:?}"))),
    };
    Ok(VersionRef { kind, digest: digest.parse()? })
}

/// `version_id, kind, digest, size, media_type`.
pub type VersionBlobRow = (String, String, String, Option<i64>, Option<String>);

pub fn version_blob((version_id, kind, digest, size, media_type): VersionBlobRow) -> Result<VersionBlob> {
    let VersionRef { kind, digest } = version_ref(&kind, &digest)?;
    Ok(VersionBlob { version_id, kind, digest, size, media_type })
}

macro_rules! gc_run_cols {
    () => {
        "id, kind, org_id, registry_id, trigger, requested_by, dry_run, status, started_at, finished_at, stats, errors"
    };
}
pub type GcRunRow = (
    String,
    String,
    Option<String>,
    Option<String>,
    String,
    Option<String>,
    bool,
    String,
    Ts,
    Option<Ts>,
    Json<GcStats>,
    Json<Vec<String>>,
);

pub fn gc_run(
    (id, kind, org_id, registry_id, trigger, requested_by, dry_run, status, started_at, finished_at, stats, errors): GcRunRow,
) -> Result<GcRun> {
    Ok(GcRun {
        id,
        kind: kind.parse()?,
        org_id,
        registry_id,
        trigger: trigger.parse()?,
        requested_by,
        dry_run,
        status: status.parse()?,
        started_at,
        finished_at,
        stats: stats.0,
        errors: errors.0,
    })
}

macro_rules! invitation_cols {
    () => {
        "id, org_id, email, role, teams, created_at, expires_at, invited_by"
    };
}
pub type InvitationRow = (String, String, String, String, Json<Vec<String>>, Ts, Ts, Option<String>);

pub fn invitation(
    (id, org_id, email, role, teams, created_at, expires_at, invited_by): InvitationRow,
) -> Result<Invitation> {
    Ok(Invitation { id, org_id, email, role: role.parse()?, teams: teams.0, created_at, expires_at, invited_by })
}

macro_rules! cloud_link_cols {
    () => {
        "cloud_url, token_hash, public_url, tenant, issuer, client_id, client_secret, dashboard_origin, registered_at, \
         private_key"
    };
}
pub type CloudLinkRow = (String, String, String, String, String, String, Vec<u8>, Option<String>, Ts, Option<Vec<u8>>);

pub fn cloud_link(
    (
        cloud_url,
        token_hash,
        public_url,
        tenant,
        issuer,
        client_id,
        client_secret,
        dashboard_origin,
        registered_at,
        private_key,
    ): CloudLinkRow,
) -> Result<CloudLink> {
    Ok(CloudLink {
        cloud_url,
        token_hash,
        public_url,
        tenant,
        issuer,
        client_id,
        client_secret,
        dashboard_origin,
        registered_at,
        private_key,
    })
}

macro_rules! webhook_cols {
    () => {
        "id, org_id, url, description, events, filter, enabled, disabled_reason, secret, previous_secret, \
         previous_secret_until, failures, failing_since, created_at, updated_at, created_by"
    };
}
pub type WebhookRow = (
    String,
    String,
    String,
    Option<String>,
    Json<Vec<String>>,
    Option<String>,
    bool,
    Option<String>,
    Vec<u8>,
    Option<Vec<u8>>,
    Option<Ts>,
    i64,
    Option<Ts>,
    Ts,
    Ts,
    Option<String>,
);

pub fn webhook(
    (
        id,
        org_id,
        url,
        description,
        events,
        filter,
        enabled,
        disabled_reason,
        secret,
        previous_secret,
        previous_secret_until,
        failures,
        failing_since,
        created_at,
        updated_at,
        created_by,
    ): WebhookRow,
) -> Result<Webhook> {
    Ok(Webhook {
        id,
        org_id,
        url,
        description,
        events: events.0,
        filter,
        enabled,
        disabled_reason,
        secret,
        previous_secret,
        previous_secret_until,
        failures,
        failing_since,
        created_at,
        updated_at,
        created_by,
    })
}

macro_rules! delivery_cols {
    () => {
        "id, webhook_id, org_id, event_id, event_type, payload, state, attempts, created_at, retry_from, next_attempt_at"
    };
}
pub type DeliveryRow = (String, String, String, String, String, String, String, i64, Ts, Ts, Ts);

pub fn delivery(
    (id, webhook_id, org_id, event_id, event_type, payload, state, attempts, created_at, retry_from, next_attempt_at): DeliveryRow,
) -> Result<WebhookDelivery> {
    Ok(WebhookDelivery {
        id,
        webhook_id,
        org_id,
        event_id,
        event_type,
        payload,
        state: DeliveryState::parse(&state)
            .ok_or_else(|| Error::Database(format!("unknown delivery state {state}")))?,
        attempts,
        created_at,
        retry_from,
        next_attempt_at,
    })
}

macro_rules! attempt_cols {
    () => {
        "id, delivery_id, webhook_id, event_id, event_type, at, status, latency_ms, success, error, response"
    };
}
pub type AttemptRow =
    (String, String, String, String, String, Ts, Option<i64>, i64, bool, Option<String>, Option<String>);

pub fn attempt(
    (id, delivery_id, webhook_id, event_id, event_type, at, status, latency_ms, success, error, response): AttemptRow,
) -> Result<WebhookAttempt> {
    Ok(WebhookAttempt {
        id,
        delivery_id,
        webhook_id,
        event_id,
        event_type,
        at,
        status,
        latency_ms,
        success,
        error,
        response,
    })
}

pub type AuditExportCursorRow = (String, String, i64, String, Ts);

pub fn audit_export_cursor((sink, chain, seq, hash, updated_at): AuditExportCursorRow) -> Result<AuditExportCursor> {
    Ok(AuditExportCursor { sink, chain, seq, hash, updated_at })
}
