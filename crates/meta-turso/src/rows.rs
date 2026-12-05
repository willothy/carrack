use carrack_core::{
    Digest, Error, Result,
    audit::{Actor, AuditEvent, AuditExportCursor},
    auth::Token,
    gc::{BlobCandidate, GcRun, Period, RetentionPolicy},
    identity::{
        CloudLink, Invitation, Membership, SamlConnection, SsoCode, SsoConnection, SsoPolicy, SsoState, Team,
        TeamMember, TrustPolicy, User, VerifiedDomain,
    },
    model::{BlobLink, Org, Package, RefKind, Registry, Tag, Upload, Upstream, Version, VersionBlob, VersionRef},
    scim::{ScimGroup, ScimMember, ScimUser},
    security::{InstanceAdmin, OrgSecurity},
    signing::{SignaturePolicy, SignatureVerdict},
    upstream::UpstreamEntry,
    webhook::{DeliveryState, Webhook, WebhookAttempt, WebhookDelivery},
};
use chrono::{DateTime, TimeDelta, Utc};
use turso::{Row, Value};

pub fn db_err(err: turso::Error) -> Error {
    let message = err.to_string();
    if message.contains("UNIQUE constraint failed") { Error::Conflict(message) } else { Error::Database(message) }
}

pub fn text(row: &Row, idx: usize) -> Result<String> {
    opt_text(row, idx)?.ok_or_else(|| Error::Database(format!("column {idx} is null")))
}

pub fn opt_text(row: &Row, idx: usize) -> Result<Option<String>> {
    match row.get_value(idx).map_err(db_err)? {
        Value::Null => Ok(None),
        Value::Text(s) => Ok(Some(s)),
        other => Err(Error::Database(format!("column {idx}: expected text, got {other:?}"))),
    }
}

pub fn int(row: &Row, idx: usize) -> Result<i64> {
    opt_int(row, idx)?.ok_or_else(|| Error::Database(format!("column {idx} is null")))
}

pub fn opt_int(row: &Row, idx: usize) -> Result<Option<i64>> {
    match row.get_value(idx).map_err(db_err)? {
        Value::Null => Ok(None),
        Value::Integer(i) => Ok(Some(i)),
        other => Err(Error::Database(format!("column {idx}: expected integer, got {other:?}"))),
    }
}

pub fn blob(row: &Row, idx: usize) -> Result<Vec<u8>> {
    match row.get_value(idx).map_err(db_err)? {
        Value::Blob(b) => Ok(b),
        other => Err(Error::Database(format!("column {idx}: expected blob, got {other:?}"))),
    }
}

pub fn ts(row: &Row, idx: usize) -> Result<DateTime<Utc>> {
    opt_ts(row, idx)?.ok_or_else(|| Error::Database(format!("column {idx} is null")))
}

pub fn opt_ts(row: &Row, idx: usize) -> Result<Option<DateTime<Utc>>> {
    opt_int(row, idx)?
        .map(|ms| DateTime::from_timestamp_millis(ms).ok_or_else(|| Error::Database(format!("invalid timestamp {ms}"))))
        .transpose()
}

pub fn json<T: serde::de::DeserializeOwned>(row: &Row, idx: usize) -> Result<T> {
    serde_json::from_str(&text(row, idx)?).map_err(|e| Error::Database(format!("column {idx}: {e}")))
}

pub const ORG_COLS: &str = "id, slug, name, created_at";

pub fn org(row: &Row) -> Result<Org> {
    Ok(Org { id: text(row, 0)?, slug: text(row, 1)?, name: text(row, 2)?, created_at: ts(row, 3)? })
}

pub const REGISTRY_COLS: &str = "id, org_id, slug, format, visibility, description, created_at, \
    upstream_url, upstream_username, upstream_password, upstream_ttl";

pub fn registry(row: &Row) -> Result<Registry> {
    let upstream = match opt_text(row, 7)? {
        Some(url) => Some(Upstream {
            url,
            username: opt_text(row, 8)?,
            password: match row.get_value(9).map_err(db_err)? {
                Value::Null => None,
                _ => Some(blob(row, 9)?),
            },
            ttl: Period(TimeDelta::seconds(int(row, 10)?)),
        }),
        None => None,
    };
    Ok(Registry {
        id: text(row, 0)?,
        org_id: text(row, 1)?,
        slug: text(row, 2)?,
        format: text(row, 3)?.parse()?,
        visibility: text(row, 4)?.parse()?,
        description: opt_text(row, 5)?,
        created_at: ts(row, 6)?,
        upstream,
    })
}

pub const UPSTREAM_ENTRY_COLS: &str = "registry_id, key, digest, size, etag, fetched_at";

pub fn upstream_entry(row: &Row) -> Result<UpstreamEntry> {
    Ok(UpstreamEntry {
        registry_id: text(row, 0)?,
        key: text(row, 1)?,
        digest: text(row, 2)?.parse()?,
        size: int(row, 3)?,
        etag: opt_text(row, 4)?,
        fetched_at: ts(row, 5)?,
    })
}

pub const PACKAGE_COLS: &str = "id, registry_id, name, created_at, updated_at";

pub fn package(row: &Row) -> Result<Package> {
    Ok(Package {
        id: text(row, 0)?,
        registry_id: text(row, 1)?,
        name: text(row, 2)?,
        created_at: ts(row, 3)?,
        updated_at: ts(row, 4)?,
    })
}

pub const VERSION_COLS: &str =
    "v.id, v.package_id, v.version, v.digest, v.size, v.metadata, v.yanked, v.created_at, v.created_by";

pub fn version(row: &Row) -> Result<Version> {
    Ok(Version {
        id: text(row, 0)?,
        package_id: text(row, 1)?,
        version: text(row, 2)?,
        digest: opt_text(row, 3)?.map(|d| d.parse::<Digest>()).transpose()?,
        size: int(row, 4)?,
        metadata: json(row, 5)?,
        yanked: int(row, 6)? != 0,
        created_at: ts(row, 7)?,
        created_by: opt_text(row, 8)?,
    })
}

pub const TAG_COLS: &str = "t.name, t.version_id, v.version, t.updated_at";

pub fn tag(row: &Row) -> Result<Tag> {
    Ok(Tag { name: text(row, 0)?, version_id: text(row, 1)?, version: text(row, 2)?, updated_at: ts(row, 3)? })
}

/// \`version_id, kind, digest, size, media_type\`.
pub fn version_blob(row: &Row) -> Result<VersionBlob> {
    let VersionRef { kind, digest } = version_ref(row, 1)?;
    Ok(VersionBlob { version_id: text(row, 0)?, kind, digest, size: opt_int(row, 3)?, media_type: opt_text(row, 4)? })
}

pub fn blob_link(row: &Row) -> Result<BlobLink> {
    Ok(BlobLink { digest: text(row, 0)?.parse()?, size: int(row, 1)?, media_type: opt_text(row, 2)? })
}

pub const UPLOAD_COLS: &str = "id, registry_id, package_name, size, parts, created_at";

pub fn upload(row: &Row) -> Result<Upload> {
    Ok(Upload {
        id: text(row, 0)?,
        registry_id: text(row, 1)?,
        package_name: text(row, 2)?,
        size: int(row, 3)?,
        parts: int(row, 4)?,
        created_at: ts(row, 5)?,
    })
}

pub const TOKEN_COLS: &str = "id, org_id, name, description, grants, instance_admin, allowed_cidrs, \
     expires_at, created_at, created_by, last_used_at, revoked_at, secret_hash, kind, user_id";

pub fn token(row: &Row) -> Result<(Token, String)> {
    let token = Token {
        id: text(row, 0)?,
        kind: text(row, 13)?.parse()?,
        org_id: opt_text(row, 1)?,
        user_id: opt_text(row, 14)?,
        name: text(row, 2)?,
        description: opt_text(row, 3)?,
        grants: json(row, 4)?,
        instance_admin: int(row, 5)? != 0,
        allowed_cidrs: json(row, 6)?,
        expires_at: opt_ts(row, 7)?,
        created_at: ts(row, 8)?,
        created_by: opt_text(row, 9)?,
        last_used_at: opt_ts(row, 10)?,
        revoked_at: opt_ts(row, 11)?,
    };
    Ok((token, text(row, 12)?))
}

pub const AUDIT_COLS: &str = "seq, id, at, org_id, actor, action, target, details, ip, user_agent, prev_hash, hash";

pub fn audit_event(row: &Row) -> Result<AuditEvent> {
    let actor: Actor = json(row, 4)?;
    Ok(AuditEvent {
        seq: int(row, 0)?,
        id: text(row, 1)?,
        at: ts(row, 2)?,
        org_id: opt_text(row, 3)?,
        actor,
        action: text(row, 5)?,
        target: text(row, 6)?,
        details: json(row, 7)?,
        ip: opt_text(row, 8)?,
        user_agent: opt_text(row, 9)?,
        prev_hash: text(row, 10)?,
        hash: text(row, 11)?,
    })
}

pub const USER_COLS: &str = "u.id, u.email, u.name, u.created_at, u.last_login_at, u.suspended_at";

/// A user from the six `USER_COLS` starting at column `at`.
pub fn user_at(row: &Row, at: usize) -> Result<User> {
    Ok(User {
        id: text(row, at)?,
        email: text(row, at + 1)?,
        name: opt_text(row, at + 2)?,
        created_at: ts(row, at + 3)?,
        last_login_at: opt_ts(row, at + 4)?,
        suspended_at: opt_ts(row, at + 5)?,
    })
}

pub fn user(row: &Row) -> Result<User> {
    user_at(row, 0)
}

/// `USER_COLS`, then the grant's time and grantor.
pub fn instance_admin(row: &Row) -> Result<InstanceAdmin> {
    Ok(InstanceAdmin { user: user_at(row, 0)?, granted_at: ts(row, 6)?, granted_by: opt_text(row, 7)? })
}

pub const ORG_SECURITY_COLS: &str = "org_id, require_two_factor, allowed_methods, updated_at, updated_by";

pub fn org_security(row: &Row) -> Result<OrgSecurity> {
    let allowed_methods = opt_text(row, 2)?
        .map(|text| {
            serde_json::from_str(&text).map_err(|e| Error::Database(format!("org_security.allowed_methods: {e}")))
        })
        .transpose()?;
    Ok(OrgSecurity {
        org_id: text(row, 0)?,
        require_two_factor: int(row, 1)? != 0,
        allowed_methods,
        updated_at: ts(row, 3)?,
        updated_by: opt_text(row, 4)?,
    })
}

pub const MEMBERSHIP_COLS: &str = "m.org_id, m.user_id, m.role, m.created_at, m.suspended_at";

pub fn membership(row: &Row) -> Result<Membership> {
    Ok(Membership {
        org_id: text(row, 0)?,
        user_id: text(row, 1)?,
        role: text(row, 2)?.parse()?,
        created_at: ts(row, 3)?,
        suspended_at: opt_ts(row, 4)?,
    })
}

/// `MEMBERSHIP_COLS` followed by `USER_COLS`.
pub fn member(row: &Row) -> Result<(Membership, User)> {
    Ok((membership(row)?, user_at(row, 5)?))
}

pub const SCIM_USER_COLS: &str =
    "s.org_id, s.user_id, s.user_name, s.external_id, s.attributes, s.created_at, s.updated_at, s.id";

/// `MEMBERSHIP_COLS`, `USER_COLS`, `SCIM_USER_COLS` (null without a
/// record), then whether the user has an identity.
pub fn scim_member(row: &Row) -> Result<ScimMember> {
    let (membership, user) = member(row)?;
    let scim = match opt_text(row, 11)? {
        None => None,
        Some(org_id) => Some(ScimUser {
            id: text(row, 18)?,
            org_id,
            user_id: text(row, 12)?,
            user_name: text(row, 13)?,
            external_id: opt_text(row, 14)?,
            attributes: json(row, 15)?,
            created_at: ts(row, 16)?,
            updated_at: ts(row, 17)?,
        }),
    };
    Ok(ScimMember { membership, user, scim, linked: int(row, 19)? != 0 })
}

pub fn scim_group(row: &Row) -> Result<ScimGroup> {
    Ok(ScimGroup {
        team_id: text(row, 0)?,
        org_id: text(row, 1)?,
        external_id: opt_text(row, 2)?,
        created_at: ts(row, 3)?,
        updated_at: ts(row, 4)?,
    })
}

pub const TEAM_COLS: &str = "t.id, t.org_id, t.slug, t.name, t.idp_group, t.grants, t.created_at, t.updated_at";

pub fn team(row: &Row) -> Result<Team> {
    Ok(Team {
        id: text(row, 0)?,
        org_id: text(row, 1)?,
        slug: text(row, 2)?,
        name: text(row, 3)?,
        idp_group: opt_text(row, 4)?,
        grants: json(row, 5)?,
        created_at: ts(row, 6)?,
        updated_at: ts(row, 7)?,
    })
}

/// `TEAM_COLS` followed by the membership's source.
pub fn user_team(row: &Row) -> Result<(Team, carrack_core::identity::TeamSource)> {
    Ok((team(row)?, text(row, 8)?.parse()?))
}

/// `tm.team_id, tm.source, tm.created_at` followed by `USER_COLS`.
pub fn team_member(row: &Row) -> Result<TeamMember> {
    Ok(TeamMember {
        team_id: text(row, 0)?,
        source: text(row, 1)?.parse()?,
        created_at: ts(row, 2)?,
        user: user_at(row, 3)?,
    })
}

pub const SSO_CONNECTION_COLS: &str = "org_id, issuer, client_id, client_secret, scopes, groups_claim, \
     allowed_domains, default_role, created_at, updated_at";

pub fn sso_connection(row: &Row) -> Result<SsoConnection> {
    Ok(SsoConnection {
        org_id: text(row, 0)?,
        issuer: text(row, 1)?,
        client_id: text(row, 2)?,
        client_secret: blob(row, 3)?,
        scopes: json(row, 4)?,
        groups_claim: opt_text(row, 5)?,
        allowed_domains: json(row, 6)?,
        default_role: text(row, 7)?.parse()?,
        created_at: ts(row, 8)?,
        updated_at: ts(row, 9)?,
    })
}

pub const SSO_STATE_COLS: &str =
    "id, org_id, nonce, idp_verifier, redirect_uri, client_state, code_challenge, expires_at, test";

pub fn sso_state(row: &Row) -> Result<SsoState> {
    Ok(SsoState {
        id: text(row, 0)?,
        org_id: opt_text(row, 1)?,
        nonce: text(row, 2)?,
        idp_verifier: text(row, 3)?,
        redirect_uri: text(row, 4)?,
        client_state: text(row, 5)?,
        code_challenge: text(row, 6)?,
        expires_at: ts(row, 7)?,
        test: int(row, 8)? != 0,
    })
}

pub const SSO_CODE_COLS: &str = "id, org_id, user_id, code_challenge, expires_at, sign_in";

pub fn sso_code(row: &Row) -> Result<SsoCode> {
    Ok(SsoCode {
        id: text(row, 0)?,
        org_id: opt_text(row, 1)?,
        user_id: text(row, 2)?,
        code_challenge: text(row, 3)?,
        expires_at: ts(row, 4)?,
        sign_in: opt_text(row, 5)?.map(|s| serde_json::from_str(&s).map_err(Error::internal)).transpose()?,
    })
}

pub const SAML_CONNECTION_COLS: &str = "org_id, idp_entity_id, sso_url, certificates, metadata_url, email_attribute, \
     name_attribute, groups_attribute, allowed_domains, default_role, idp_initiated, idp_initiated_redirect_uri, \
     created_at, updated_at";

pub fn saml_connection(row: &Row) -> Result<SamlConnection> {
    Ok(SamlConnection {
        org_id: text(row, 0)?,
        idp_entity_id: text(row, 1)?,
        sso_url: text(row, 2)?,
        certificates: json(row, 3)?,
        metadata_url: opt_text(row, 4)?,
        email_attribute: opt_text(row, 5)?,
        name_attribute: opt_text(row, 6)?,
        groups_attribute: opt_text(row, 7)?,
        allowed_domains: json(row, 8)?,
        default_role: text(row, 9)?.parse()?,
        idp_initiated: int(row, 10)? != 0,
        idp_initiated_redirect_uri: opt_text(row, 11)?,
        created_at: ts(row, 12)?,
        updated_at: ts(row, 13)?,
    })
}

pub const VERIFIED_DOMAIN_COLS: &str = "org_id, domain, token, verified_at, created_at";

pub fn verified_domain(row: &Row) -> Result<VerifiedDomain> {
    Ok(VerifiedDomain {
        org_id: text(row, 0)?,
        domain: text(row, 1)?,
        token: text(row, 2)?,
        verified_at: opt_ts(row, 3)?,
        created_at: ts(row, 4)?,
    })
}

pub fn sso_policy(row: &Row) -> Result<SsoPolicy> {
    Ok(SsoPolicy {
        org_id: text(row, 0)?,
        enforced: int(row, 1)? != 0,
        updated_at: ts(row, 2)?,
        updated_by: opt_text(row, 3)?,
    })
}

pub const TRUST_POLICY_COLS: &str =
    "id, org_id, name, issuer, audience, claims, grants, ttl_seconds, created_at, created_by";

pub fn trust_policy(row: &Row) -> Result<TrustPolicy> {
    Ok(TrustPolicy {
        id: text(row, 0)?,
        org_id: text(row, 1)?,
        name: text(row, 2)?,
        issuer: text(row, 3)?,
        audience: opt_text(row, 4)?,
        claims: json(row, 5)?,
        grants: json(row, 6)?,
        ttl_seconds: int(row, 7)?,
        created_at: ts(row, 8)?,
        created_by: opt_text(row, 9)?,
    })
}

pub fn blob_candidate(row: &Row) -> Result<BlobCandidate> {
    Ok(BlobCandidate { digest: text(row, 0)?.parse()?, size: int(row, 1)?, claimed: opt_int(row, 2)?.is_some() })
}

/// A ref from its `kind` and `digest` columns at `at` and `at + 1`.
pub fn version_ref(row: &Row, at: usize) -> Result<VersionRef> {
    let kind = match text(row, at)?.as_str() {
        "blob" => RefKind::Blob,
        "manifest" => RefKind::Manifest,
        "subject" => RefKind::Subject,
        other => return Err(Error::Database(format!("unknown ref kind {other:?}"))),
    };
    Ok(VersionRef { kind, digest: text(row, at + 1)?.parse()? })
}

pub fn retention_policy(row: &Row) -> Result<RetentionPolicy> {
    json(row, 0)
}

/// `policy, revision, updated_at`.
pub fn signature_policy(row: &Row) -> Result<SignaturePolicy> {
    let mut policy: SignaturePolicy = json(row, 0)?;
    policy.revision = text(row, 1)?;
    policy.updated_at = Some(ts(row, 2)?);
    Ok(policy)
}

pub const VERDICT_COLS: &str =
    "s.package_id, s.digest, s.registry_id, s.version_id, s.revision, s.status, s.details, s.checked_at";

pub fn signature_verdict(row: &Row) -> Result<SignatureVerdict> {
    Ok(SignatureVerdict {
        package_id: text(row, 0)?,
        digest: text(row, 1)?.parse()?,
        registry_id: text(row, 2)?,
        version_id: text(row, 3)?,
        revision: text(row, 4)?,
        status: text(row, 5)?.parse()?,
        details: json(row, 6)?,
        checked_at: ts(row, 7)?,
    })
}

pub const GC_RUN_COLS: &str =
    "id, kind, org_id, registry_id, trigger, requested_by, dry_run, status, started_at, finished_at, stats, errors";

pub fn gc_run(row: &Row) -> Result<GcRun> {
    Ok(GcRun {
        id: text(row, 0)?,
        kind: text(row, 1)?.parse()?,
        org_id: opt_text(row, 2)?,
        registry_id: opt_text(row, 3)?,
        trigger: text(row, 4)?.parse()?,
        requested_by: opt_text(row, 5)?,
        dry_run: int(row, 6)? != 0,
        status: text(row, 7)?.parse()?,
        started_at: ts(row, 8)?,
        finished_at: opt_ts(row, 9)?,
        stats: json(row, 10)?,
        errors: json(row, 11)?,
    })
}

pub const INVITATION_COLS: &str = "id, org_id, email, role, teams, created_at, expires_at, invited_by";

pub fn invitation(row: &Row) -> Result<Invitation> {
    Ok(Invitation {
        id: text(row, 0)?,
        org_id: text(row, 1)?,
        email: text(row, 2)?,
        role: text(row, 3)?.parse()?,
        teams: json(row, 4)?,
        created_at: ts(row, 5)?,
        expires_at: ts(row, 6)?,
        invited_by: opt_text(row, 7)?,
    })
}

pub const CLOUD_LINK_COLS: &str = "cloud_url, token_hash, public_url, tenant, issuer, client_id, client_secret, \
     dashboard_origin, registered_at, private_key";

pub fn cloud_link(row: &Row) -> Result<CloudLink> {
    Ok(CloudLink {
        cloud_url: text(row, 0)?,
        token_hash: text(row, 1)?,
        public_url: text(row, 2)?,
        tenant: text(row, 3)?,
        issuer: text(row, 4)?,
        client_id: text(row, 5)?,
        client_secret: blob(row, 6)?,
        dashboard_origin: opt_text(row, 7)?,
        registered_at: ts(row, 8)?,
        private_key: match row.get_value(9).map_err(db_err)? {
            Value::Null => None,
            _ => Some(blob(row, 9)?),
        },
    })
}

fn opt_blob(row: &Row, idx: usize) -> Result<Option<Vec<u8>>> {
    match row.get_value(idx).map_err(db_err)? {
        Value::Null => Ok(None),
        _ => Ok(Some(blob(row, idx)?)),
    }
}

pub const WEBHOOK_COLS: &str = "id, org_id, url, description, events, filter, enabled, disabled_reason, secret, \
     previous_secret, previous_secret_until, failures, failing_since, created_at, updated_at, created_by";

pub fn webhook(row: &Row) -> Result<Webhook> {
    Ok(Webhook {
        id: text(row, 0)?,
        org_id: text(row, 1)?,
        url: text(row, 2)?,
        description: opt_text(row, 3)?,
        events: json(row, 4)?,
        filter: opt_text(row, 5)?,
        enabled: int(row, 6)? != 0,
        disabled_reason: opt_text(row, 7)?,
        secret: blob(row, 8)?,
        previous_secret: opt_blob(row, 9)?,
        previous_secret_until: opt_ts(row, 10)?,
        failures: int(row, 11)?,
        failing_since: opt_ts(row, 12)?,
        created_at: ts(row, 13)?,
        updated_at: ts(row, 14)?,
        created_by: opt_text(row, 15)?,
    })
}

pub const DELIVERY_COLS: &str = "id, webhook_id, org_id, event_id, event_type, payload, state, attempts, created_at, \
     retry_from, next_attempt_at";

pub fn delivery(row: &Row) -> Result<WebhookDelivery> {
    let state = text(row, 6)?;
    Ok(WebhookDelivery {
        id: text(row, 0)?,
        webhook_id: text(row, 1)?,
        org_id: text(row, 2)?,
        event_id: text(row, 3)?,
        event_type: text(row, 4)?,
        payload: text(row, 5)?,
        state: DeliveryState::parse(&state)
            .ok_or_else(|| Error::Database(format!("unknown delivery state {state}")))?,
        attempts: int(row, 7)?,
        created_at: ts(row, 8)?,
        retry_from: ts(row, 9)?,
        next_attempt_at: ts(row, 10)?,
    })
}

pub const ATTEMPT_COLS: &str =
    "id, delivery_id, webhook_id, event_id, event_type, at, status, latency_ms, success, error, response";

pub fn attempt(row: &Row) -> Result<WebhookAttempt> {
    Ok(WebhookAttempt {
        id: text(row, 0)?,
        delivery_id: text(row, 1)?,
        webhook_id: text(row, 2)?,
        event_id: text(row, 3)?,
        event_type: text(row, 4)?,
        at: ts(row, 5)?,
        status: opt_int(row, 6)?,
        latency_ms: int(row, 7)?,
        success: int(row, 8)? != 0,
        error: opt_text(row, 9)?,
        response: opt_text(row, 10)?,
    })
}

pub fn audit_export_cursor(row: &Row) -> Result<AuditExportCursor> {
    Ok(AuditExportCursor {
        sink: text(row, 0)?,
        chain: text(row, 1)?,
        seq: int(row, 2)?,
        hash: text(row, 3)?,
        updated_at: ts(row, 4)?,
    })
}
