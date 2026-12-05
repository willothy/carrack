//! The suite on a Turso store synced to a sync server, and the point of
//! syncing: a replacement replica on an empty disk comes back with
//! everything acknowledged before the old one went away.

use carrack_core::{
    Digest,
    audit::{Actor, AuditQuery, AuditRecord, GENESIS_HASH, verify_events},
    meta::MetaStore,
    model::{Org, Publish, RefKind, Registry, RegistryFormat, VersionRef, Visibility, new_id},
};
use carrack_meta_tests::fixtures;
use carrack_meta_turso::TursoMeta;
use serde_json::json;

carrack_meta_tests::suite!(fixtures::turso_synced);

fn record(org_id: Option<&str>, action: &str) -> AuditRecord {
    AuditRecord {
        org_id: org_id.map(str::to_owned),
        actor: Actor::system(),
        action: action.into(),
        target: "t".into(),
        details: json!({ "n": 1 }),
        ip: None,
        user_agent: None,
    }
}

async fn chain(meta: &dyn MetaStore, org_id: Option<&str>) -> Vec<carrack_core::audit::AuditEvent> {
    let query = AuditQuery { org_id: org_id.map(str::to_owned), limit: 1000, ascending: true, ..Default::default() };
    meta.list_audit(&query).await.unwrap()
}

#[tokio::test]
async fn an_empty_disk_restores_from_the_remote() {
    let Some(remote) = fixtures::turso_remote() else { return };
    let first_disk = tempfile::tempdir().unwrap();
    let org = Org { id: new_id(), slug: "acme".into(), name: "Acme".into(), created_at: chrono::Utc::now() };
    let registry = Registry {
        id: new_id(),
        org_id: org.id.clone(),
        slug: "containers".into(),
        format: RegistryFormat::Oci,
        visibility: Visibility::Private,
        description: None,
        created_at: chrono::Utc::now(),
        upstream: None,
    };
    let (package_id, kept_id) = {
        let meta = TursoMeta::open_synced(first_disk.path().join("meta.db"), &remote).await.unwrap();
        meta.create_org(&org, &record(None, "org.create")).await.unwrap();
        meta.create_registry(&registry, &record(Some(&org.id), "registry.create")).await.unwrap();
        let mut ids = Vec::new();
        for (version, tags) in [("1", &["old"][..]), ("2", &["latest", "stable"][..])] {
            let publish = Publish {
                registry_id: registry.id.clone(),
                package_name: "app".into(),
                version: version.into(),
                digest: Some(Digest::sha256(version.as_bytes())),
                size: 1,
                metadata: json!({ "v": version }),
                refs: vec![VersionRef { kind: RefKind::Blob, digest: Digest::sha256(b"layer") }],
                tags: tags.iter().map(|t| t.to_string()).collect(),
                created_by: None,
            };
            ids.push(meta.publish(&publish, &record(Some(&org.id), "version.publish")).await.unwrap());
        }
        // Deleting version 1 cascades to its tag and refs; the replica must
        // not bring them back.
        meta.delete_version(&ids[0].version.id, &record(Some(&org.id), "version.delete")).await.unwrap();
        meta.secret("session-signing-key", vec![7; 32]).await.unwrap();
        (ids[1].package.id.clone(), ids[1].version.id.clone())
    };
    drop(first_disk);

    let second_disk = tempfile::tempdir().unwrap();
    let path = second_disk.path().join("meta.db");
    let meta = TursoMeta::open_synced(&path, &remote).await.unwrap();
    assert_eq!(meta.org_by_slug("acme").await.unwrap().unwrap().id, org.id);
    assert_eq!(meta.registry(&org.id, "containers").await.unwrap().unwrap().id, registry.id);
    let versions: Vec<_> = meta.list_versions(&package_id).await.unwrap().into_iter().map(|v| v.id).collect();
    assert_eq!(versions, std::slice::from_ref(&kept_id));
    let tags: Vec<_> = meta.list_tags(&package_id, None, 10).await.unwrap().into_iter().map(|t| t.name).collect();
    assert_eq!(tags, ["latest", "stable"]);
    assert_eq!(meta.secret("session-signing-key", vec![]).await.unwrap(), vec![7; 32]);

    let events = chain(&meta, Some(&org.id)).await;
    assert_eq!(
        events.iter().map(|e| e.action.as_str()).collect::<Vec<_>>(),
        ["registry.create", "version.publish", "version.publish", "version.delete"]
    );
    assert!(verify_events(&events, GENESIS_HASH.to_owned()).is_ok());

    // The restored replica keeps writing on the same chain.
    meta.record_audit(&record(Some(&org.id), "audit.after-restore")).await.unwrap();
    let events = chain(&meta, Some(&org.id)).await;
    assert_eq!(events.len(), 5);
    assert!(verify_events(&events, GENESIS_HASH.to_owned()).is_ok());

    drop(meta);

    // Rows the API hides behind joins: cascaded deletes must have reached the
    // remote too, not just the rows deleted by name.
    let raw = turso::Builder::new_local(path.to_str().unwrap()).build().await.unwrap().connect().unwrap();
    for (table, expected) in [("versions", 1), ("tags", 2), ("version_refs", 1), ("audit_events", 6)] {
        let mut rows = raw.query(&format!("SELECT count(*) FROM {table}"), ()).await.unwrap();
        let count = rows.next().await.unwrap().unwrap().get::<i64>(0).unwrap();
        assert_eq!(count, expected, "{table}");
    }
}
