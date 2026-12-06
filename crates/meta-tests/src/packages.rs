use carrack_core::{
    Digest, Error,
    gc::Period,
    meta::MetaStore,
    model::{
        BlobLink, Org, Publish, RefKind, Registry, RegistryFormat, Upload, Upstream, VersionRef, VersionTombstone,
        VersionUpdate, Visibility, new_id,
    },
};
use chrono::{TimeDelta, Utc};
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

/// Maven publishes a version's files one at a time: `update_version` adds and
/// drops references with the metadata, as one audited change.
pub async fn version_files_update_in_place(meta: &dyn MetaStore) {
    let (org, _) = setup(meta).await;
    let maven = registry_of(meta, &org, "jvm", RegistryFormat::Maven, false).await;
    let blob = |name: &str| {
        let digest = Digest::sha256(name.as_bytes());
        (BlobLink { digest: digest.clone(), size: 10, media_type: None }, VersionRef { kind: RefKind::Blob, digest })
    };
    let (jar, jar_ref) = blob("jar");
    let (pom, pom_ref) = blob("pom");
    let (pom2, pom2_ref) = blob("pom 2");
    for link in [&jar, &pom, &pom2] {
        meta.link_blob(&maven.id, "com.acme:lib", link).await.unwrap();
    }
    let mut first = publish(&maven, "com.acme:lib", "1.0", &jar.digest, &[]);
    first.digest = None;
    first.metadata = json!({ "files": { "lib-1.0.jar": {} } });
    first.refs = vec![jar_ref.clone()];
    let version = meta.publish(&first, &audit(Some(&org.id), "version.publish")).await.unwrap().version;

    let update = VersionUpdate {
        expected: first.metadata.clone(),
        metadata: json!({ "files": { "lib-1.0.jar": {}, "lib-1.0.pom": {} } }),
        size: 20,
        add: vec![pom_ref.clone()],
        remove: Vec::new(),
    };
    assert!(meta.update_version(&version.id, &update, &audit(Some(&org.id), "file.publish")).await.unwrap());
    let stored = meta.version(&version.package_id, "1.0").await.unwrap().unwrap();
    assert_eq!((stored.metadata, stored.size, stored.digest), (update.metadata.clone(), 20, None));
    let mut refs: Vec<_> =
        meta.version_blobs(&version.package_id).await.unwrap().into_iter().map(|b| b.digest).collect();
    refs.sort();
    let mut want = vec![jar.digest.clone(), pom.digest.clone()];
    want.sort();
    assert_eq!(refs, want);

    // A writer whose view is stale (its lease lapsed) changes nothing.
    let stale = VersionUpdate {
        metadata: json!({ "files": { "lib-1.0.jar": {}, "lost.jar": {} } }),
        size: 99,
        add: vec![pom2_ref.clone()],
        ..update.clone()
    };
    assert!(!meta.update_version(&version.id, &stale, &audit(Some(&org.id), "file.publish")).await.unwrap());
    let unchanged = meta.version(&version.package_id, "1.0").await.unwrap().unwrap();
    assert_eq!((unchanged.metadata, unchanged.size), (update.metadata.clone(), 20), "a stale writer cannot overwrite");
    assert_eq!(meta.version_blobs(&version.package_id).await.unwrap().len(), 2, "nor add references");

    // Replacing a file swaps its reference.
    let replace = VersionUpdate {
        expected: update.metadata.clone(),
        add: vec![pom2_ref],
        remove: vec![pom_ref],
        ..update.clone()
    };
    assert!(meta.update_version(&version.id, &replace, &audit(Some(&org.id), "file.publish")).await.unwrap());
    let mut refs: Vec<_> =
        meta.version_blobs(&version.package_id).await.unwrap().into_iter().map(|b| b.digest).collect();
    refs.sort();
    let mut want = vec![jar.digest.clone(), pom2.digest.clone()];
    want.sort();
    assert_eq!(refs, want);

    // A claimed blob cannot be added, and the version is left as it was.
    let (late, late_ref) = blob("late");
    meta.link_blob(&maven.id, "com.acme:lib", &late).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    let cutoff = Utc::now();
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    assert!(meta.claim_blob(&late.digest, 10, cutoff).await.unwrap());
    let claimed = VersionUpdate {
        expected: update.metadata.clone(),
        metadata: json!({}),
        size: 99,
        add: vec![late_ref],
        remove: Vec::new(),
    };
    let refused = meta.update_version(&version.id, &claimed, &audit(Some(&org.id), "file.publish")).await;
    assert!(matches!(refused, Err(Error::Conflict(_))), "{refused:?}");
    assert_eq!(meta.version(&version.package_id, "1.0").await.unwrap().unwrap().size, 20);

    let missing = meta.update_version("nope", &update, &audit(Some(&org.id), "file.publish")).await;
    assert!(matches!(missing, Err(Error::NotFound(_))));
    let events = events(meta, Some(&org.id)).await;
    assert_eq!(actions(&events).into_iter().filter(|a| *a == "file.publish").count(), 2);
}

/// Maven releases keep their numbers; snapshots and their builds are mutable.
pub async fn maven_releases_leave_tombstones(meta: &dyn MetaStore) {
    let (org, _) = setup(meta).await;
    let maven = registry_of(meta, &org, "jvm", RegistryFormat::Maven, false).await;
    let a = || audit(Some(&org.id), "x");
    let mut package_id = String::new();
    for version in ["1.0", "1.1-SNAPSHOT", "1.1-20261205.123456-1"] {
        let published = meta.publish(&release(&maven, "com.acme:lib", version), &a()).await.unwrap().version;
        package_id = published.package_id.clone();
        meta.delete_version(&published.id, &audit(Some(&org.id), "version.delete")).await.unwrap();
    }
    assert_eq!(numbers(&meta.version_tombstones(&maven.id, "com.acme:lib").await.unwrap()), ["1.0"]);
    assert!(matches!(meta.publish(&release(&maven, "com.acme:lib", "1.0"), &a()).await, Err(Error::Conflict(_))));
    for version in ["1.1-SNAPSHOT", "1.1-20261205.123456-1", "2.0"] {
        assert!(meta.publish(&release(&maven, "com.acme:lib", version), &a()).await.unwrap().created, "{version}");
    }
    meta.delete_package(&package_id, &audit(Some(&org.id), "package.delete")).await.unwrap();
    assert_eq!(numbers(&meta.version_tombstones(&maven.id, "com.acme:lib").await.unwrap()), ["1.0", "2.0"]);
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

/// A registry of `format`, hosted or (with `upstream`) a pull-through cache.
async fn registry_of(meta: &dyn MetaStore, org: &Org, slug: &str, format: RegistryFormat, cache: bool) -> Registry {
    let registry = Registry {
        id: new_id(),
        org_id: org.id.clone(),
        slug: slug.into(),
        format,
        visibility: Visibility::Private,
        description: None,
        created_at: Utc::now(),
        upstream: cache.then(|| Upstream {
            url: "https://registry.npmjs.org".into(),
            username: None,
            password: None,
            ttl: Period(TimeDelta::hours(1)),
        }),
    };
    meta.create_registry(&registry, &audit(Some(&org.id), "registry.create")).await.unwrap();
    registry
}

fn release(registry: &Registry, package: &str, version: &str) -> Publish {
    let digest = Digest::sha256(format!("{package}@{version}").as_bytes());
    publish(registry, package, version, &digest, &[])
}

fn numbers(tombstones: &[VersionTombstone]) -> Vec<&str> {
    tombstones.iter().map(|t| t.version.as_str()).collect()
}

pub async fn deleted_versions_leave_tombstones(meta: &dyn MetaStore) {
    let (org, oci) = setup(meta).await;
    let npm = registry_of(meta, &org, "js", RegistryFormat::Npm, false).await;
    let a = || audit(Some(&org.id), "x");
    let mut ids = Vec::new();
    for version in ["1.0.0", "1.1.0", "2.0.0"] {
        ids.push(meta.publish(&release(&npm, "app", version), &a()).await.unwrap().version);
    }
    meta.publish(&release(&npm, "other", "1.0.0"), &a()).await.unwrap();
    let package_id = ids[0].package_id.clone();

    meta.delete_version(&ids[1].id, &audit(Some(&org.id), "version.delete")).await.unwrap();
    assert!(meta.version(&package_id, "1.1.0").await.unwrap().is_none());
    let tombstones = meta.version_tombstones(&npm.id, "app").await.unwrap();
    assert_eq!(numbers(&tombstones), ["1.1.0"]);
    assert!((Utc::now() - tombstones[0].deleted_at).num_seconds().abs() < 60);
    let again = meta.publish(&release(&npm, "app", "1.1.0"), &a()).await;
    assert!(matches!(again, Err(Error::Conflict(_))), "a deleted number cannot be published again");
    assert!(meta.version(&package_id, "1.1.0").await.unwrap().is_none());
    meta.delete_version(&ids[1].id, &audit(Some(&org.id), "version.delete")).await.unwrap();

    meta.delete_package(&package_id, &audit(Some(&org.id), "package.delete")).await.unwrap();
    assert!(meta.package(&npm.id, "app").await.unwrap().is_none());
    assert_eq!(numbers(&meta.version_tombstones(&npm.id, "app").await.unwrap()), ["1.0.0", "1.1.0", "2.0.0"]);
    assert!(meta.version_tombstones(&npm.id, "other").await.unwrap().is_empty());
    meta.delete_package(&package_id, &audit(Some(&org.id), "package.delete")).await.unwrap();
    for version in ["1.0.0", "2.0.0"] {
        assert!(matches!(meta.publish(&release(&npm, "app", version), &a()).await, Err(Error::Conflict(_))));
    }
    let fresh = meta.publish(&release(&npm, "app", "3.0.0"), &a()).await.unwrap();
    assert_ne!(fresh.package.id, package_id, "new numbers are fine");
    let deletes = events(meta, Some(&org.id)).await;
    let deletes: Vec<&str> = actions(&deletes).into_iter().filter(|a| a.ends_with(".delete")).collect();
    assert_eq!(deletes, ["version.delete", "package.delete"], "deleting what is gone is not audited");

    let cargo = registry_of(meta, &org, "crates", RegistryFormat::Cargo, false).await;
    let published = meta.publish(&release(&cargo, "serde", "1.0.0"), &a()).await.unwrap();
    meta.delete_version(&published.version.id, &a()).await.unwrap();
    assert_eq!(numbers(&meta.version_tombstones(&cargo.id, "serde").await.unwrap()), ["1.0.0"]);
    assert!(matches!(meta.publish(&release(&cargo, "serde", "1.0.0"), &a()).await, Err(Error::Conflict(_))));

    // PyPI versions are filenames: a deleted file's name is never reused.
    let pypi = registry_of(meta, &org, "py", RegistryFormat::Pypi, false).await;
    let wheel = "demo-1.0-py3-none-any.whl";
    let published = meta.publish(&release(&pypi, "demo", wheel), &a()).await.unwrap();
    meta.delete_version(&published.version.id, &a()).await.unwrap();
    assert_eq!(numbers(&meta.version_tombstones(&pypi.id, "demo").await.unwrap()), [wheel]);
    assert!(matches!(meta.publish(&release(&pypi, "demo", wheel), &a()).await, Err(Error::Conflict(_))));

    let go = registry_of(meta, &org, "mods", RegistryFormat::Go, false).await;
    let published = meta.publish(&release(&go, "example.com/m/v2", "v2.0.0"), &a()).await.unwrap();
    meta.delete_package(&published.package.id, &a()).await.unwrap();
    assert_eq!(numbers(&meta.version_tombstones(&go.id, "example.com/m/v2").await.unwrap()), ["v2.0.0"]);
    let republished = meta.publish(&release(&go, "example.com/m/v2", "v2.0.0"), &a()).await;
    assert!(matches!(republished, Err(Error::Conflict(_))), "go module versions are immutable");

    // OCI versions are digests, and caches follow their upstream: neither
    // keeps tombstones.
    let cache = registry_of(meta, &org, "npmjs", RegistryFormat::Npm, true).await;
    for registry in [&oci, &cache] {
        let published = meta.publish(&release(registry, "app", "1.0.0"), &a()).await.unwrap();
        meta.delete_version(&published.version.id, &a()).await.unwrap();
        assert!(meta.version_tombstones(&registry.id, "app").await.unwrap().is_empty());
        assert!(meta.publish(&release(registry, "app", "1.0.0"), &a()).await.unwrap().created);
    }

    meta.delete_registry(&npm.id, &audit(Some(&org.id), "registry.delete")).await.unwrap();
    assert!(meta.version_tombstones(&npm.id, "app").await.unwrap().is_empty());
}

pub async fn retention_deletes_leave_tombstones(meta: &dyn MetaStore) {
    let (org, _) = setup(meta).await;
    let npm = registry_of(meta, &org, "js", RegistryFormat::Npm, false).await;
    let a = || audit(Some(&org.id), "x");
    let old = meta.publish(&release(&npm, "app", "1.0.0"), &a()).await.unwrap().version;
    let mut current = release(&npm, "app", "1.1.0");
    current.tags = vec!["latest".into()];
    let current = meta.publish(&current, &a()).await.unwrap().version;

    assert!(meta.delete_version_if_unreferenced(&old.id, &audit(Some(&org.id), "version.retain")).await.unwrap());
    assert!(!meta.delete_version_if_unreferenced(&current.id, &a()).await.unwrap(), "tagged versions stay");
    assert_eq!(numbers(&meta.version_tombstones(&npm.id, "app").await.unwrap()), ["1.0.0"]);
    let republished = meta.publish(&release(&npm, "app", "1.0.0"), &a()).await;
    assert!(matches!(republished, Err(Error::Conflict(_))), "retention's deletes are permanent too");
    assert!(meta.version(&old.package_id, "1.0.0").await.unwrap().is_none());
}

pub async fn luarocks_versions_gain_files(meta: &dyn MetaStore) {
    let (org, _) = setup(meta).await;
    let rocks = registry_of(meta, &org, "rocks", RegistryFormat::LuaRocks, false).await;
    let spec = Digest::sha256(b"rockspec");
    let mut first = publish(&rocks, "lpeg", "1.0-1", &spec, &[]);
    first.refs.clear();
    first.metadata = json!({ "files": { "rockspec": 1 } });
    let published = meta.publish(&first, &audit(Some(&org.id), "version.publish")).await.unwrap();
    let rock = BlobLink { digest: Digest::sha256(b"src.rock"), size: 7, media_type: Some("application/zip".into()) };
    meta.link_blob(&rocks.id, "lpeg", &rock).await.unwrap();
    let update = VersionUpdate {
        expected: first.metadata.clone(),
        metadata: json!({ "files": { "rockspec": 1, "src": 2 } }),
        size: published.version.size,
        add: vec![VersionRef { kind: RefKind::Blob, digest: rock.digest.clone() }],
        remove: Vec::new(),
    };
    assert!(
        meta.update_version(&published.version.id, &update, &audit(Some(&org.id), "version.publish")).await.unwrap()
    );
    // The version keeps its rockspec digest, and the rock is referenced: garbage collection keeps it.
    let version = meta.version(&published.package.id, "1.0-1").await.unwrap().unwrap();
    assert_eq!((version.metadata, version.digest), (update.metadata.clone(), Some(spec.clone())));
    let blobs = meta.version_blobs(&published.package.id).await.unwrap();
    assert_eq!(blobs.iter().map(|b| (&b.digest, b.size)).collect::<Vec<_>>(), [(&rock.digest, Some(7))]);
    assert!(!meta.claim_blob(&rock.digest, 7, Utc::now() + TimeDelta::days(365)).await.unwrap());

    // Hosted LuaRocks registries keep tombstones, like npm and cargo.
    meta.delete_version(&published.version.id, &audit(Some(&org.id), "version.delete")).await.unwrap();
    assert_eq!(numbers(&meta.version_tombstones(&rocks.id, "lpeg").await.unwrap()), ["1.0-1"]);
    assert!(matches!(meta.publish(&first, &audit(Some(&org.id), "version.publish")).await, Err(Error::Conflict(_))));
}
