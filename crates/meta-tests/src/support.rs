use carrack_core::{
    Digest,
    audit::{Actor, AuditEvent, AuditQuery, AuditRecord},
    identity::{User, UserIdentity},
    meta::MetaStore,
    model::{Org, Publish, RefKind, Registry, RegistryFormat, VersionRef, Visibility, new_id},
};
use chrono::Utc;
use serde_json::json;

pub fn audit(org_id: Option<&str>, action: &str) -> AuditRecord {
    AuditRecord {
        org_id: org_id.map(str::to_owned),
        actor: Actor::system(),
        action: action.to_owned(),
        target: "t".to_owned(),
        details: json!({ "k": [1, 2], "f": 1.5, "s": "x" }),
        ip: Some("127.0.0.1".to_owned()),
        user_agent: None,
    }
}

pub async fn org(meta: &dyn MetaStore, slug: &str) -> Org {
    let org = Org { id: new_id(), slug: slug.into(), name: slug.to_uppercase(), created_at: Utc::now() };
    meta.create_org(&org, &audit(None, "org.create")).await.unwrap();
    org
}

pub async fn registry(meta: &dyn MetaStore, org: &Org, slug: &str) -> Registry {
    let registry = Registry {
        id: new_id(),
        org_id: org.id.clone(),
        slug: slug.into(),
        format: RegistryFormat::Oci,
        visibility: Visibility::Private,
        description: Some("images".into()),
        created_at: Utc::now(),
        upstream: None,
    };
    meta.create_registry(&registry, &audit(Some(&org.id), "registry.create")).await.unwrap();
    registry
}

/// An org `acme` with one OCI registry.
pub async fn setup(meta: &dyn MetaStore) -> (Org, Registry) {
    let org = org(meta, "acme").await;
    let registry = registry(meta, &org, "containers").await;
    (org, registry)
}

pub fn publish(registry: &Registry, package: &str, version: &str, digest: &Digest, tags: &[&str]) -> Publish {
    Publish {
        registry_id: registry.id.clone(),
        package_name: package.into(),
        version: version.into(),
        digest: Some(digest.clone()),
        size: 10,
        metadata: json!({ "mediaType": "x", "n": 1 }),
        refs: vec![VersionRef { kind: RefKind::Blob, digest: Digest::sha256(b"layer") }],
        tags: tags.iter().map(|t| t.to_string()).collect(),
        created_by: None,
    }
}

pub async fn user(meta: &dyn MetaStore, org: &Org, email: &str) -> User {
    let now = Utc::now();
    let user = User {
        id: new_id(),
        email: email.into(),
        name: None,
        created_at: now,
        last_login_at: Some(now),
        suspended_at: None,
    };
    let identity =
        UserIdentity { issuer: "https://idp".into(), subject: email.into(), user_id: user.id.clone(), created_at: now };
    meta.create_user(&user, &identity, &audit(Some(&org.id), "user.create")).await.unwrap();
    user
}

/// Every event in a chain, oldest first.
pub async fn events(meta: &dyn MetaStore, org_id: Option<&str>) -> Vec<AuditEvent> {
    meta.list_audit(&AuditQuery {
        org_id: org_id.map(str::to_owned),
        limit: 10_000,
        ascending: true,
        ..Default::default()
    })
    .await
    .unwrap()
}

pub fn actions(events: &[AuditEvent]) -> Vec<&str> {
    events.iter().map(|e| e.action.as_str()).collect()
}
