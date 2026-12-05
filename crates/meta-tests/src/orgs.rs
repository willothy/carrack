use carrack_core::{Digest, Error, meta::MetaStore, model::Org};

use crate::support::{actions, audit, events, org, publish, registry, setup};

pub async fn orgs_and_registries(meta: &dyn MetaStore) {
    let zeta = org(meta, "zeta").await;
    let acme = org(meta, "acme").await;
    let duplicate = Org { id: "other".into(), ..acme.clone() };
    assert!(matches!(meta.create_org(&duplicate, &audit(None, "org.create")).await, Err(Error::Conflict(_))));

    assert_eq!(meta.org_by_slug("acme").await.unwrap().unwrap().id, acme.id);
    let by_id = meta.org_by_id(&zeta.id).await.unwrap().unwrap();
    assert_eq!((by_id.slug.as_str(), by_id.name.as_str()), ("zeta", "ZETA"));
    assert_eq!(by_id.created_at.timestamp_millis(), zeta.created_at.timestamp_millis());
    assert!(meta.org_by_slug("nope").await.unwrap().is_none());
    let slugs: Vec<_> = meta.list_orgs().await.unwrap().into_iter().map(|o| o.slug).collect();
    assert_eq!(slugs, ["acme", "zeta"]);

    let web = registry(meta, &acme, "web").await;
    registry(meta, &acme, "containers").await;
    registry(meta, &zeta, "web").await;
    let again = carrack_core::model::Registry { id: "other".into(), ..web.clone() };
    let conflict = meta.create_registry(&again, &audit(Some(&acme.id), "registry.create")).await;
    assert!(matches!(conflict, Err(Error::Conflict(_))));

    let found = meta.registry(&acme.id, "web").await.unwrap().unwrap();
    assert_eq!(found.id, web.id);
    assert_eq!((found.format, found.visibility), (web.format, web.visibility));
    assert_eq!(found.description.as_deref(), Some("images"));
    let slugs: Vec<_> = meta.list_registries(&acme.id).await.unwrap().into_iter().map(|r| r.slug).collect();
    assert_eq!(slugs, ["containers", "web"]);

    assert_eq!(actions(&events(meta, None).await), ["org.create", "org.create"]);
    assert_eq!(actions(&events(meta, Some(&acme.id)).await), ["registry.create", "registry.create"]);
}

pub async fn deleting_a_registry_cascades(meta: &dyn MetaStore) {
    let (org, registry) = setup(meta).await;
    let digest = Digest::sha256(b"m");
    let published = meta
        .publish(&publish(&registry, "app", "1", &digest, &["latest"]), &audit(Some(&org.id), "version.publish"))
        .await
        .unwrap();
    meta.delete_registry(&registry.id, &audit(Some(&org.id), "registry.delete")).await.unwrap();
    assert!(meta.registry(&org.id, "containers").await.unwrap().is_none());
    assert!(meta.package(&registry.id, "app").await.unwrap().is_none());
    assert!(meta.version(&published.package.id, "1").await.unwrap().is_none());
    assert!(meta.tag(&published.package.id, "latest").await.unwrap().is_none());
    assert_eq!(actions(&events(meta, Some(&org.id)).await), ["registry.create", "version.publish", "registry.delete"]);
}
