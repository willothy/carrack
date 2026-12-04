use chrono::Utc;
use gantry_core::{
    Digest, Error,
    meta::MetaStore,
    model::{BlobLink, RefKind, Upload, VersionRef, new_id},
};
use serde_json::json;

use crate::support::{actions, audit, events, publish, setup};

pub async fn publish_tags_and_cascades(meta: &dyn MetaStore) {
    let (org, registry) = setup(meta).await;
    let d1 = Digest::sha256(b"m1");
    let first = meta
        .publish(&publish(&registry, "app", d1.as_str(), &d1, &["latest"]), &audit(Some(&org.id), "version.publish"))
        .await
        .unwrap();
    assert!(first.created);
    assert_eq!(first.version.digest.as_ref(), Some(&d1));
    assert_eq!(first.version.metadata, json!({ "mediaType": "x", "n": 1 }));
    let again = meta
        .publish(&publish(&registry, "app", d1.as_str(), &d1, &["v1"]), &audit(Some(&org.id), "version.publish"))
        .await
        .unwrap();
    assert!(!again.created);
    assert_eq!(again.version.id, first.version.id);
    assert_eq!(again.package.id, first.package.id);
    let tags = meta.list_tags(&first.package.id, None, 10).await.unwrap();
    assert_eq!(tags.iter().map(|t| t.name.as_str()).collect::<Vec<_>>(), ["latest", "v1"]);
    assert!(tags.iter().all(|t| t.version_id == first.version.id && t.version == d1.as_str()));

    let silent = meta
        .publish(&publish(&registry, "app", d1.as_str(), &d1, &[]), &audit(Some(&org.id), "version.publish"))
        .await
        .unwrap();
    assert!(!silent.created);

    let conflict = meta
        .publish(&publish(&registry, "app", d1.as_str(), &Digest::sha256(b"other"), &[]), &audit(Some(&org.id), "x"))
        .await;
    assert!(matches!(conflict, Err(Error::Conflict(_))));

    let d2 = Digest::sha256(b"m2");
    let second = meta
        .publish(&publish(&registry, "app", d2.as_str(), &d2, &["latest"]), &audit(Some(&org.id), "version.publish"))
        .await
        .unwrap();
    assert_eq!(meta.tag(&first.package.id, "latest").await.unwrap().unwrap().version_id, second.version.id);

    meta.delete_version(&first.version.id, &audit(Some(&org.id), "version.delete")).await.unwrap();
    let tags = meta.list_tags(&first.package.id, None, 10).await.unwrap();
    assert_eq!(tags.iter().map(|t| t.name.as_str()).collect::<Vec<_>>(), ["latest"]);
    assert!(meta.version(&first.package.id, d1.as_str()).await.unwrap().is_none());

    assert_eq!(
        actions(&events(meta, Some(&org.id)).await),
        ["registry.create", "version.publish", "version.publish", "version.publish", "version.delete"]
    );
}

pub async fn tags_and_packages_list_in_byte_order(meta: &dyn MetaStore) {
    let (org, registry) = setup(meta).await;
    let names = ["web", "Api", "api", "@acme/greet", "_x", "api-2"];
    let mut package_id = String::new();
    for name in names {
        let digest = Digest::sha256(name.as_bytes());
        let tags = ["b", "A", "a", "B", "latest", "1.0"];
        let published =
            meta.publish(&publish(&registry, name, "1", &digest, &tags), &audit(Some(&org.id), "v")).await.unwrap();
        package_id = published.package.id;
    }
    let all: Vec<_> = meta.list_packages(&registry.id, None, 100).await.unwrap().into_iter().map(|p| p.name).collect();
    assert_eq!(all, ["@acme/greet", "Api", "_x", "api", "api-2", "web"]);
    let page: Vec<_> =
        meta.list_packages(&registry.id, Some("Api"), 2).await.unwrap().into_iter().map(|p| p.name).collect();
    assert_eq!(page, ["_x", "api"]);

    let tags: Vec<_> = meta.list_tags(&package_id, None, 100).await.unwrap().into_iter().map(|t| t.name).collect();
    assert_eq!(tags, ["1.0", "A", "B", "a", "b", "latest"]);
    let page: Vec<_> = meta.list_tags(&package_id, Some("B"), 2).await.unwrap().into_iter().map(|t| t.name).collect();
    assert_eq!(page, ["a", "b"]);

    let before = events(meta, Some(&org.id)).await.len();
    assert!(meta.delete_tag(&package_id, "a", &audit(Some(&org.id), "tag.delete")).await.unwrap());
    assert!(!meta.delete_tag(&package_id, "a", &audit(Some(&org.id), "tag.delete")).await.unwrap());
    assert!(meta.tag(&package_id, "a").await.unwrap().is_none());
    assert_eq!(events(meta, Some(&org.id)).await.len(), before + 1);
}

pub async fn deleting_a_package_cascades(meta: &dyn MetaStore) {
    let (org, registry) = setup(meta).await;
    let digest = Digest::sha256(b"m");
    let published = meta
        .publish(&publish(&registry, "app", "1", &digest, &["latest"]), &audit(Some(&org.id), "version.publish"))
        .await
        .unwrap();
    let layer = BlobLink { digest: Digest::sha256(b"layer"), size: 5, media_type: Some("application/x".into()) };
    meta.link_blob(&registry.id, "app", &layer).await.unwrap();
    meta.delete_package(&published.package.id, &audit(Some(&org.id), "package.delete")).await.unwrap();
    assert!(meta.package(&registry.id, "app").await.unwrap().is_none());
    assert!(meta.version(&published.package.id, "1").await.unwrap().is_none());
    assert!(meta.list_tags(&published.package.id, None, 10).await.unwrap().is_empty());
    assert!(meta.package_blob(&published.package.id, &layer.digest).await.unwrap().is_none());

    let relinked = meta.link_blob(&registry.id, "app", &layer).await.unwrap();
    assert_ne!(relinked.id, published.package.id);
    assert_eq!(meta.package_blob(&relinked.id, &layer.digest).await.unwrap().unwrap().size, 5);
}

pub async fn folded_package_names(meta: &dyn MetaStore) {
    let (org, registry) = setup(meta).await;
    let crate_publish = publish(&registry, "Serde_Json-Ext", "1.0.0", &Digest::sha256(b"c"), &[]);
    meta.publish(&crate_publish, &audit(Some(&org.id), "version.publish")).await.unwrap();
    for name in ["serde-json-ext", "SERDE_JSON_EXT", "Serde_Json-Ext", "serde_json_ext"] {
        let found = meta.package_by_folded_name(&registry.id, name).await.unwrap().unwrap();
        assert_eq!(found.name, "Serde_Json-Ext");
    }
    assert!(meta.package_by_folded_name(&registry.id, "serde-json").await.unwrap().is_none());
    assert!(meta.package_by_folded_name(&registry.id, "serde%json%ext").await.unwrap().is_none());
    assert!(meta.package_by_folded_name(&registry.id, "serde.json.ext").await.unwrap().is_none());
    assert!(meta.package_by_folded_name("other-registry", "serde-json-ext").await.unwrap().is_none());
}

pub async fn referrers_and_blobs(meta: &dyn MetaStore) {
    let (org, registry) = setup(meta).await;
    let subject = Digest::sha256(b"image");
    let mut sig = publish(&registry, "app", Digest::sha256(b"sig").as_str(), &Digest::sha256(b"sig"), &[]);
    sig.refs.push(VersionRef { kind: RefKind::Subject, digest: subject.clone() });
    let published = meta.publish(&sig, &audit(Some(&org.id), "version.publish")).await.unwrap();
    let referrers = meta.referrers(&published.package.id, &subject).await.unwrap();
    assert_eq!(referrers.iter().map(|v| v.id.as_str()).collect::<Vec<_>>(), [published.version.id.as_str()]);
    assert!(meta.referrers(&published.package.id, &Digest::sha256(b"layer")).await.unwrap().is_empty());

    let layer = BlobLink { digest: Digest::sha256(b"layer"), size: 5, media_type: None };
    let package = meta.link_blob(&registry.id, "app", &layer).await.unwrap();
    assert_eq!(package.id, published.package.id);
    meta.link_blob(&registry.id, "app", &layer).await.unwrap();
    let link = meta.package_blob(&package.id, &layer.digest).await.unwrap().unwrap();
    assert_eq!((link.digest, link.size, link.media_type), (layer.digest.clone(), 5, None));

    let fresh = meta.link_blob(&registry.id, "other", &layer).await.unwrap();
    assert_eq!(fresh.name, "other");
    assert!(meta.package_blob(&fresh.id, &layer.digest).await.unwrap().is_some());

    assert!(meta.unlink_blob(&package.id, &layer.digest, &audit(Some(&org.id), "blob.delete")).await.unwrap());
    assert!(!meta.unlink_blob(&package.id, &layer.digest, &audit(Some(&org.id), "blob.delete")).await.unwrap());
    assert!(meta.package_blob(&package.id, &layer.digest).await.unwrap().is_none());
    assert!(meta.package_blob(&fresh.id, &layer.digest).await.unwrap().is_some());
}

pub async fn version_metadata_updates(meta: &dyn MetaStore) {
    let (org, registry) = setup(meta).await;
    let digest = Digest::sha256(b"tarball");
    let published = meta
        .publish(&publish(&registry, "app", "1.0.0", &digest, &[]), &audit(Some(&org.id), "version.publish"))
        .await
        .unwrap();
    let deprecated = json!({ "mediaType": "x", "deprecated": "use 2.x", "nested": { "b": [1, 2.5, null], "a": true } });
    meta.set_version_metadata(&published.version.id, &deprecated, &audit(Some(&org.id), "version.deprecate"))
        .await
        .unwrap();
    let version = meta.version(&published.package.id, "1.0.0").await.unwrap().unwrap();
    assert_eq!(version.metadata, deprecated);
    assert_eq!(version.digest, Some(digest));
    let missing = meta.set_version_metadata("nope", &deprecated, &audit(Some(&org.id), "version.deprecate")).await;
    assert!(matches!(missing, Err(Error::NotFound(_))));
}

pub async fn yanking_is_audited_once(meta: &dyn MetaStore) {
    let (org, registry) = setup(meta).await;
    let mut ids = Vec::new();
    for version in ["1.0.0", "1.1.0", "0.9.0"] {
        let p = publish(&registry, "app", version, &Digest::sha256(version.as_bytes()), &[]);
        ids.push(meta.publish(&p, &audit(Some(&org.id), "version.publish")).await.unwrap());
        tokio::time::sleep(std::time::Duration::from_millis(2)).await;
    }
    let package_id = ids[0].package.id.clone();
    let listed: Vec<_> = meta.list_versions(&package_id).await.unwrap().into_iter().map(|v| v.version).collect();
    assert_eq!(listed, ["1.0.0", "1.1.0", "0.9.0"]);

    let id = &ids[1].version.id;
    meta.set_yanked(id, true, &audit(Some(&org.id), "version.yank")).await.unwrap();
    meta.set_yanked(id, true, &audit(Some(&org.id), "version.yank")).await.unwrap();
    assert!(meta.version(&package_id, "1.1.0").await.unwrap().unwrap().yanked);
    meta.set_yanked(id, false, &audit(Some(&org.id), "version.unyank")).await.unwrap();
    assert!(!meta.version(&package_id, "1.1.0").await.unwrap().unwrap().yanked);
    let events = events(meta, Some(&org.id)).await;
    assert_eq!(actions(&events[4..]), ["version.yank", "version.unyank"]);
}

pub async fn uploads_round_trip(meta: &dyn MetaStore) {
    let (_, registry) = setup(meta).await;
    let upload = Upload {
        id: new_id(),
        registry_id: registry.id.clone(),
        package_name: "app".into(),
        size: 0,
        parts: 0,
        created_at: Utc::now(),
    };
    meta.create_upload(&upload).await.unwrap();
    meta.update_upload(&upload.id, 1024, 2).await.unwrap();
    let stored = meta.upload(&upload.id).await.unwrap().unwrap();
    assert_eq!((stored.package_name.as_str(), stored.size, stored.parts), ("app", 1024, 2));
    assert_eq!(stored.created_at.timestamp_millis(), upload.created_at.timestamp_millis());
    meta.delete_upload(&upload.id).await.unwrap();
    assert!(meta.upload(&upload.id).await.unwrap().is_none());
}

pub async fn unpublishing_leaves_tombstones(meta: &dyn MetaStore) {
    let (org, registry) = setup(meta).await;
    let release =
        |package: &str, version: &str| publish(&registry, package, version, &Digest::sha256(version.as_bytes()), &[]);
    let mut ids = Vec::new();
    for version in ["1.0.0", "1.1.0", "2.0.0"] {
        ids.push(
            meta.publish(&release("app", version), &audit(Some(&org.id), "version.publish")).await.unwrap().version,
        );
    }
    meta.publish(&release("other", "1.0.0"), &audit(Some(&org.id), "version.publish")).await.unwrap();
    let package_id = ids[0].package_id.clone();

    meta.unpublish_version(&ids[1].id, &audit(Some(&org.id), "version.unpublish")).await.unwrap();
    assert!(meta.version(&package_id, "1.1.0").await.unwrap().is_none());
    let tombstones = meta.version_tombstones(&registry.id, "app").await.unwrap();
    assert_eq!(tombstones.iter().map(|t| t.version.as_str()).collect::<Vec<_>>(), ["1.1.0"]);
    assert!((Utc::now() - tombstones[0].unpublished_at).num_seconds().abs() < 60);
    meta.unpublish_version(&ids[1].id, &audit(Some(&org.id), "version.unpublish")).await.unwrap();

    meta.unpublish_package(&package_id, &audit(Some(&org.id), "package.unpublish")).await.unwrap();
    assert!(meta.package(&registry.id, "app").await.unwrap().is_none());
    let tombstones = meta.version_tombstones(&registry.id, "app").await.unwrap();
    assert_eq!(tombstones.iter().map(|t| t.version.as_str()).collect::<Vec<_>>(), ["1.0.0", "1.1.0", "2.0.0"]);
    assert!(meta.version_tombstones(&registry.id, "other").await.unwrap().is_empty());
    meta.unpublish_package(&package_id, &audit(Some(&org.id), "package.unpublish")).await.unwrap();

    let again = meta.publish(&release("app", "3.0.0"), &audit(Some(&org.id), "version.publish")).await.unwrap();
    assert_ne!(again.package.id, package_id);
    assert_eq!(meta.version_tombstones(&registry.id, "app").await.unwrap().len(), 3);
    assert_eq!(
        actions(&events(meta, Some(&org.id)).await),
        [
            "registry.create",
            "version.publish",
            "version.publish",
            "version.publish",
            "version.publish",
            "version.unpublish",
            "package.unpublish",
            "version.publish"
        ]
    );

    meta.delete_registry(&registry.id, &audit(Some(&org.id), "registry.delete")).await.unwrap();
    assert!(meta.version_tombstones(&registry.id, "app").await.unwrap().is_empty());
}
